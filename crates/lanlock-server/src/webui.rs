use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    extract::{ConnectInfo, Form, Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use lanlock_core::{
    appliance::{
        format_fingerprint_short, format_server_fingerprint_sha256, AdminAccountRecord,
        ApplianceMetaRecord, EnrollmentDescriptor, SessionSecurityConfig, SessionSecurityPreset,
        WatchdogPairingConfig, MIN_AUDIT_MAX_ENTRIES,
    },
    audit::{AuditComponent, AuditEvent, AuditOutcome},
    model::{
        AttestationPolicy, ClientStatus, DuressAction, DuressMode, PanicScope, PanicStateRecord,
        PolicyVerdict, PostDuressAction, RegisteredBeaconRelay, RuleMode, SignalCategory,
        SignalKey, SignalRule,
    },
    store::{active_panic_for_client, ServerStateSnapshot},
    tokens::TokenScope,
};
use lanlock_proto::{
    crypto::{generate_ed25519_keypair, generate_secret32},
    error::ReasonCode,
};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    appliance::write_atomic_secret_file,
    auth::{
        decode_base32_nopad, decrypt_totp_secret, encode_base32_nopad, encrypt_totp_secret,
        generate_totp_secret, hash_admin_password, totp_provisioning_uri, verify_admin_password,
        verify_totp_code_now, ActiveSession,
    },
    backup::{
        decrypt_and_validate_backup, export_encrypted_backup_bytes, verify_encrypted_backup_bytes,
    },
    health::probe_all_beacons,
    management::{
        ClientBaselinePatch, IssueTokenRequest, LocalManagementService, ManagementError,
        PanicActionRequest, ServerManagementService, UpsertBeaconRequest,
    },
    metrics::{livez_handler, readyz_handler, ServerAuthSurface, ServerBackupOp},
    ServerRuntimeState,
};

const SESSION_COOKIE_NAME: &str = "lanlock_session";

const EMBEDDED_CSS: &str = r#"
:root { --bg:#0f172a; --card:#1e293b; --fg:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; --border:#334155; }
* { box-sizing:border-box; }
body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); line-height:1.45; }
nav { background:#020617; border-bottom:1px solid var(--border); padding:0.75rem 1.25rem; display:flex; gap:1rem; align-items:center; flex-wrap:wrap; }
nav a { color:var(--fg); text-decoration:none; font-weight:600; font-size:0.92rem; }
nav a:hover { color:var(--accent); }
nav .brand { color:var(--accent); margin-right:auto; font-size:1.05rem; }
main { max-width:1100px; margin:1.25rem auto; padding:0 1rem 2rem; }
.card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:1rem 1.25rem; margin-bottom:1rem; }
.grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:0.75rem; }
.stat { font-size:1.6rem; font-weight:700; }
.muted { color:var(--muted); font-size:0.86rem; }
.badge { display:inline-block; padding:0.15rem 0.45rem; border-radius:4px; font-size:0.78rem; font-weight:700; }
.ok { background:#14532d; color:#86efac; }
.warn { background:#78350f; color:#fde68a; }
.err { background:#7f1d1d; color:#fecaca; }
.banner-panic { background:#7f1d1d; border:2px solid var(--err); color:#fff; padding:0.9rem 1rem; border-radius:8px; margin-bottom:1rem; font-weight:700; }
table { width:100%; border-collapse:collapse; font-size:0.88rem; }
th,td { border-bottom:1px solid var(--border); padding:0.5rem 0.6rem; text-align:left; vertical-align:top; }
th { color:var(--muted); font-weight:600; }
input,select,textarea { background:#0f172a; color:var(--fg); border:1px solid var(--border); border-radius:5px; padding:0.45rem 0.6rem; width:100%; max-width:460px; margin:0.2rem 0 0.6rem; }
button { background:var(--accent); color:#020617; border:none; border-radius:5px; padding:0.45rem 0.85rem; font-weight:700; cursor:pointer; }
button.danger { background:var(--err); color:#fff; }
button.secondary { background:#475569; color:#fff; }
.inline-form { display:inline-block; margin-right:0.35rem; }
code,pre { background:#020617; padding:0.2rem 0.4rem; border-radius:4px; font-size:0.84rem; overflow-x:auto; }
"#;

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn render_page(title: &str, session: Option<&ActiveSession>, body: &str) -> Html<String> {
    let nav = if let Some(s) = session {
        format!(
            r#"<nav>
  <span class="brand">LAN Lock Appliance</span>
  <a href="/">Dashboard</a>
  <a href="/clients">Clients</a>
  <a href="/policies/default">Default Policy</a>
  <a href="/audit">Audit</a>
  <a href="/beacons">Beacons</a>
  <a href="/panic">Panic</a>
  <a href="/backup">Backup</a>
  <a href="/settings">Settings</a>
  <form class="inline-form" method="post" action="/logout">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <button class="secondary" type="submit">Logout ({user})</button>
  </form>
</nav>"#,
            csrf = html_escape(&s.csrf_token),
            user = html_escape(&s.username),
        )
    } else {
        r#"<nav><span class="brand">LAN Lock Appliance</span></nav>"#.to_string()
    };

    Html(format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} — LAN Lock</title>
<link rel="stylesheet" href="/assets/style.css">
</head>
<body>
{nav}
<main>
{body}
</main>
</body>
</html>"#,
        title = html_escape(title)
    ))
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            return Some(val.trim().to_string());
        }
    }
    None
}

fn require_auth(
    state: &ServerRuntimeState,
    headers: &HeaderMap,
    route_desc: &str,
) -> Result<ActiveSession, Response> {
    let sec = state.session_security();
    if let Some(cookie) = extract_session_cookie(headers) {
        if let Some(sess) = state.sessions.validate(&cookie, &sec) {
            return Ok(sess);
        }
    }
    // SC-013: Record every unauthorized management access attempt in the signed audit log!
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::UnauthorizedAdminAccess,
        ReasonCode::AuthFailed.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("webui_unauth:{route_desc}"));
    state.record_audit(ev);
    state
        .metrics
        .record_admin_auth_failure(ServerAuthSurface::WebUi);

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));
    if wants_json {
        Err(StatusCode::UNAUTHORIZED.into_response())
    } else {
        Err(Redirect::to("/login").into_response())
    }
}

fn check_csrf(session: &ActiveSession, supplied: &str) -> Result<(), Response> {
    if supplied.len() != session.csrf_token.len() {
        return Err((StatusCode::FORBIDDEN, "invalid CSRF token").into_response());
    }
    let mut diff = 0u8;
    for (a, b) in supplied.bytes().zip(session.csrf_token.bytes()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err((StatusCode::FORBIDDEN, "invalid CSRF token").into_response());
    }
    Ok(())
}

async fn css_handler() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        EMBEDDED_CSS,
    )
}

// ---------- First-Run One-Time-Token HTTPS Setup Wizard (`--allow-web-init`, `FR-025`) ----------

async fn setup_get(State(state): State<Arc<ServerRuntimeState>>) -> Response {
    if state.is_initialized() || state.pending_web_init_token.lock().unwrap().is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let body = r#"<div class="card">
<h1>First-Run Appliance Setup</h1>
<p class="muted">Enter the one-time setup token printed to the local server console to initialize unique keys and your administrator account.</p>
<form method="post" action="/setup">
  <label>One-Time Console Setup Token</label><br><input name="setup_token" required><br>
  <label>Server ID</label><br><input name="server_id" value="lanlock-server-1" required><br>
  <label>Administrator Username</label><br><input name="username" value="admin" required><br>
  <label>Administrator Password (&ge; 12 characters)</label><br><input type="password" name="password" minlength="12" required><br>
  <label>Session Security Profile</label><br>
  <select name="preset">
    <option value="strict" selected>Strict (15m idle / 1h max / 3 fails &rarr; 30m lockout)</option>
    <option value="balanced">Balanced (30m idle / 8h max / 5 fails &rarr; 15m lockout)</option>
    <option value="relaxed">Relaxed (2h idle / 24h max / 10 fails &rarr; 5m lockout)</option>
  </select><br>
  <button type="submit">Initialize Server</button>
</form>
</div>"#;
    render_page("Setup", None, body).into_response()
}

#[derive(Deserialize)]
struct SetupForm {
    setup_token: String,
    server_id: String,
    username: String,
    password: String,
    #[serde(default)]
    preset: String,
}

async fn setup_post(
    State(state): State<Arc<ServerRuntimeState>>,
    Form(form): Form<SetupForm>,
) -> Response {
    if state.is_initialized() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let expected_opt = state.pending_web_init_token.lock().unwrap().clone();
    let Some(expected) = expected_opt else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if form.setup_token.trim() != expected.as_str() {
        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::UnauthorizedAdminAccess,
            ReasonCode::AuthFailed.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some("web_setup_invalid_token".to_string());
        state.record_audit(ev);
        return (StatusCode::UNAUTHORIZED, "invalid setup token").into_response();
    }
    let password_hash = match hash_admin_password(&form.password) {
        Ok(h) => h,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let preset = match form.preset.as_str() {
        "balanced" => SessionSecurityPreset::Balanced,
        "relaxed" => SessionSecurityPreset::Relaxed,
        _ => SessionSecurityPreset::Strict,
    };

    let server_sk = generate_ed25519_keypair();
    let storage_key = generate_secret32();
    let (tls_cert, tls_key) = state.tls_pems();

    if let Some(ref paths) = state.data_paths {
        let sk_hex = Zeroizing::new(hex::encode(server_sk.to_bytes()));
        let vk_hex = Zeroizing::new(hex::encode(storage_key.as_bytes()));
        let _ = write_atomic_secret_file(&paths.server_key_path, sk_hex.as_bytes());
        let _ = write_atomic_secret_file(&paths.storage_key_path, vk_hex.as_bytes());
        let _ = write_atomic_secret_file(&paths.tls_cert_path, &tls_cert);
        let _ = write_atomic_secret_file(&paths.tls_key_path, &tls_key);
    }

    let default_policy = AttestationPolicy {
        name: "default-appliance".to_string(),
        ..AttestationPolicy::default()
    };
    let dpid = default_policy.policy_id;
    let _ = state.store.upsert_policy(default_policy);

    let now = Utc::now().to_rfc3339();
    let meta = ApplianceMetaRecord {
        schema_version: 1,
        server_id: if form.server_id.trim().is_empty() {
            "lanlock-server-1".to_string()
        } else {
            form.server_id.trim().to_string()
        },
        initialized: true,
        admin: AdminAccountRecord {
            username: form.username.trim().to_string(),
            password_hash,
            totp_enabled: false,
            totp_secret_encrypted: None,
            totp_nonce: None,
            updated_at_utc: now.clone(),
        },
        session_security: SessionSecurityConfig::from_preset(preset),
        audit_max_entries: lanlock_core::appliance::DEFAULT_AUDIT_MAX_ENTRIES,
        default_policy_id: Some(dpid),
        watchdog: None,
        created_at_utc: now.clone(),
        updated_at_utc: now,
    };
    if state.store.upsert_appliance_meta(meta.clone()).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Permanently lock `/setup` and hot-swap runtime identity keys!
    *state.pending_web_init_token.lock().unwrap() = None;
    state.reload_identity_and_keys(
        meta.server_id,
        server_sk,
        storage_key,
        tls_cert,
        tls_key,
        true,
    );

    Redirect::to("/login").into_response()
}

// ---------- Login / Logout (Argon2id + Optional TOTP 2FA + Strict Lockout) ----------

async fn login_get(State(state): State<Arc<ServerRuntimeState>>) -> Response {
    let totp_enabled = state.appliance_meta().is_some_and(|m| m.admin.totp_enabled);
    let totp_field = if totp_enabled {
        r#"<label>Authenticator 2FA Code (6 digits)</label><br><input name="totp_code" autocomplete="one-time-code" required><br>"#
    } else {
        r#"<input type="hidden" name="totp_code" value="">"#
    };
    let body = format!(
        r#"<div class="card">
<h1>Administrator Sign In</h1>
<form method="post" action="/login">
  <label>Username</label><br><input name="username" required><br>
  <label>Password</label><br><input type="password" name="password" required><br>
  {totp_field}
  <button type="submit">Sign In</button>
</form>
</div>"#
    );
    render_page("Sign In", None, &body).into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    totp_code: String,
}

async fn login_post(
    State(state): State<Arc<ServerRuntimeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Form(form): Form<LoginForm>,
) -> Response {
    let Some(meta) = state.appliance_meta().filter(|m| m.initialized) else {
        return (StatusCode::SERVICE_UNAVAILABLE, "server not initialized").into_response();
    };

    let ip_key = format!("ip:{}", peer.ip());
    let acct_key = format!("acct:{}", meta.admin.username);

    if let Err(rem) = state
        .login_throttle
        .check(&ip_key)
        .and_then(|_| state.login_throttle.check(&acct_key))
    {
        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::AdminLoginFailed,
            ReasonCode::RateLimited.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some(format!("webui_login_locked:{rem}s"));
        state.record_audit(ev);
        state
            .metrics
            .record_admin_auth_failure(ServerAuthSurface::WebUi);
        return (
            StatusCode::TOO_MANY_REQUESTS,
            format!("too many failed logins; locked out for {rem}s"),
        )
            .into_response();
    }

    let user_ok = form.username.trim() == meta.admin.username;
    let pass_ok = verify_admin_password(&form.password, &meta.admin.password_hash);
    let totp_ok = if meta.admin.totp_enabled {
        match (&meta.admin.totp_secret_encrypted, &meta.admin.totp_nonce) {
            (Some(ct), Some(nonce)) => {
                let sk = state.storage_key();
                decrypt_totp_secret(&sk, ct, nonce)
                    .map(|sec| verify_totp_code_now(&sec, &form.totp_code))
                    .unwrap_or(false)
            }
            _ => false,
        }
    } else {
        true
    };

    if !user_ok || !pass_ok || !totp_ok {
        let locked_ip = state
            .login_throttle
            .record_failure(&ip_key, &meta.session_security);
        let locked_acct = state
            .login_throttle
            .record_failure(&acct_key, &meta.session_security);

        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::AdminLoginFailed,
            ReasonCode::AuthFailed.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some(if locked_ip.is_some() || locked_acct.is_some() {
            "webui_login_lockout_triggered".to_string()
        } else {
            "webui_login_bad_credentials".to_string()
        });
        state.record_audit(ev);
        state
            .metrics
            .record_admin_auth_failure(ServerAuthSurface::WebUi);

        if let Some(secs) = locked_ip.or(locked_acct) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                format!("login locked out for {secs}s after repeated failures"),
            )
                .into_response();
        }
        return (StatusCode::UNAUTHORIZED, "invalid credentials").into_response();
    }

    state.login_throttle.record_success(&ip_key);
    state.login_throttle.record_success(&acct_key);

    let (cookie_hex, _csrf) = state.sessions.create(&meta.admin.username);
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::AdminLoginSuccess,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("webui_login:{}", meta.admin.username));
    state.record_audit(ev);

    let cookie_val = format!(
        "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Strict; Secure",
        *cookie_hex
    );
    let mut resp = Redirect::to("/").into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

#[derive(Deserialize)]
struct CsrfOnlyForm {
    csrf_token: String,
}

async fn logout_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /logout") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if let Some(c) = extract_session_cookie(&headers) {
        state.sessions.revoke(&c);
    }
    let mut resp = Redirect::to("/login").into_response();
    if let Ok(hv) = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure"
    )) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

// ---------- Dashboard (`GET /`) ----------

async fn dashboard_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, "GET /") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let clients = state.store.list_clients().unwrap_or_default();
    let active_cnt = clients
        .iter()
        .filter(|c| matches!(c.status, ClientStatus::Active | ClientStatus::DuressArmed))
        .count();
    let locked_cnt = clients
        .iter()
        .filter(|c| c.status == ClientStatus::LockedOut)
        .count();
    let revoked_cnt = clients
        .iter()
        .filter(|c| c.status == ClientStatus::Revoked)
        .count();

    let relays = state.store.list_beacon_relays().unwrap_or_default();
    let panics: Vec<_> = state
        .store
        .list_panic_states()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.armed)
        .collect();
    let panic_banner = if panics.is_empty() {
        String::new()
    } else {
        let scopes: Vec<String> = panics.iter().map(|p| html_escape(&p.scope_key)).collect();
        format!(
            r#"<div class="banner-panic">PANIC MODE ARMED — Active Scopes: {}</div>"#,
            scopes.join(", ")
        )
    };

    let audits = state.store.list_audits().unwrap_or_default();
    let mut recent_rows = String::new();
    for ev in audits.iter().rev().take(10) {
        let diag = format_signal_diagnostics(ev);
        recent_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{:?}</code></td><td>{}</td><td>{}</td></tr>",
            ev.seq,
            html_escape(&ev.recorded_at_utc),
            ev.outcome,
            ev.client_id
                .map(|u| html_escape(&u.to_string()))
                .unwrap_or_else(|| "-".to_string()),
            diag
        ));
    }

    let wd_snap = state.watchdog.snapshot(&state);
    let wd_card = if wd_snap.paired {
        let wd_state = wd_snap.state.as_deref().unwrap_or("PENDING");
        let badge_cls = match wd_state {
            "ARMED" => "ok",
            "WARNING" | "MAINTENANCE" => "warn",
            _ => "bad",
        };
        let rem_str = wd_snap
            .remaining_secs
            .map(|r| format!("{r}s remaining"))
            .unwrap_or_else(|| "awaiting check-in".to_string());
        let last_str = wd_snap.last_verified_utc.as_deref().unwrap_or("never");
        format!(
            r#"<div class="card"><div class="muted">Verification Watchdog (Read-Only)</div><div class="stat"><span class="badge {badge_cls}">{wd_state}</span></div><div class="muted">{rem} · Last verified: {last}</div></div>"#,
            wd_state = html_escape(wd_state),
            rem = html_escape(&rem_str),
            last = html_escape(last_str),
        )
    } else {
        r#"<div class="card"><div class="muted">Verification Watchdog</div><div class="stat">Unpaired</div><div class="muted"><a href="/settings" style="color:var(--accent)">Configure pairing</a></div></div>"#.to_string()
    };

    let body = format!(
        r#"{panic_banner}
<div class="grid">
  <div class="card"><div class="muted">Server ID</div><div class="stat">{srv}</div><div class="muted">Uptime: {up}s</div></div>
  <div class="card"><div class="muted">Enrolled Clients</div><div class="stat">{tot}</div><div class="muted">Active: {act} · Locked: {lck} · Revoked: {rev}</div></div>
  <div class="card"><div class="muted">Off-Site Beacons</div><div class="stat">{bcn}</div><div class="muted"><a href="/beacons" style="color:var(--accent)">Check live health</a></div></div>
  <div class="card"><div class="muted">Retained Audit Events</div><div class="stat">{aud}</div><div class="muted">Cap: {cap}</div></div>
  {wd_card}
</div>
<div class="card">
  <h2>Recent Audit &amp; Attestation Activity</h2>
  <table>
    <thead><tr><th>Seq</th><th>Time (UTC)</th><th>Outcome</th><th>Client</th><th>Diagnostics</th></tr></thead>
    <tbody>{recent_rows}</tbody>
  </table>
</div>"#,
        srv = html_escape(&state.server_id()),
        up = state.started_at.elapsed().as_secs(),
        tot = clients.len(),
        act = active_cnt,
        lck = locked_cnt,
        rev = revoked_cnt,
        bcn = relays.len(),
        aud = audits.len(),
        cap = state.audit_max_entries(),
    );
    render_page("Dashboard", Some(&sess), &body).into_response()
}

// ---------- Clients, Enrollment Tokens & Lifecycle (`/clients`) ----------

async fn clients_get(State(state): State<Arc<ServerRuntimeState>>, headers: HeaderMap) -> Response {
    let sess = match require_auth(&state, &headers, "GET /clients") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let clients = state.store.list_clients().unwrap_or_default();
    let csrf = html_escape(&sess.csrf_token);
    let mut rows = String::new();
    for c in &clients {
        let badge = match c.status {
            ClientStatus::Active => r#"<span class="badge ok">active</span>"#,
            ClientStatus::DuressArmed => r#"<span class="badge warn">duress_armed</span>"#,
            ClientStatus::LockedOut => r#"<span class="badge warn">locked_out</span>"#,
            ClientStatus::Revoked => r#"<span class="badge err">revoked</span>"#,
        };
        let cid = c.client_id.to_string();
        rows.push_str(&format!(
            r#"<tr>
  <td><code>{cid}</code><br><span class="muted">{name}</span></td>
  <td>{grp}</td>
  <td>{badge}</td>
  <td>{epoch}</td>
  <td>
    <a href="/clients/{cid}/policy" style="color:var(--accent);margin-right:0.5rem">Edit Policy</a>
    <form class="inline-form" method="post" action="/clients/{cid}/lockout"><input type="hidden" name="csrf_token" value="{csrf}"><button class="secondary" type="submit">Lockout</button></form>
    <form class="inline-form" method="post" action="/clients/{cid}/reauthorize"><input type="hidden" name="csrf_token" value="{csrf}"><button type="submit">Re-Enable</button></form>
    <form class="inline-form" method="post" action="/clients/{cid}/revoke"><input type="hidden" name="csrf_token" value="{csrf}"><button class="danger" type="submit">Revoke</button></form>
  </td>
</tr>"#,
            name = html_escape(&c.display_name),
            grp = html_escape(c.client_group.as_deref().unwrap_or("-")),
            epoch = c.share_epoch,
        ));
    }

    let active_tokens = state.token_store.list_active();
    let mut token_rows = String::new();
    for t in &active_tokens {
        let uses_txt = match (t.remaining_uses, t.max_uses) {
            (Some(rem), Some(max)) => format!("{rem} / {max}"),
            _ => "TTL-reusable".to_string(),
        };
        let label_txt = t.label.as_deref().unwrap_or("-");
        token_rows.push_str(&format!(
            r#"<tr>
  <td><code>{tid}</code></td>
  <td><code>{scope}</code></td>
  <td>{label}</td>
  <td>{uses}</td>
  <td>{exp}s</td>
  <td>
    <form class="inline" method="post" action="/clients/enrollment-token/{tid}/revoke">
      <input type="hidden" name="csrf_token" value="{csrf}">
      <button type="submit" class="danger">Revoke</button>
    </form>
  </td>
</tr>"#,
            tid = t.token_id,
            scope = html_escape(&t.scope.display_name()),
            label = html_escape(label_txt),
            uses = html_escape(&uses_txt),
            exp = t.expires_in_secs,
            csrf = html_escape(&sess.csrf_token),
        ));
    }
    if token_rows.is_empty() {
        token_rows.push_str(
            r#"<tr><td colspan="6" class="muted">No active enrollment or admin tokens.</td></tr>"#,
        );
    }

    let policies = state.store.list_policies().unwrap_or_default();
    let mut policy_options = String::from(r#"<option value="">(Server Default Policy)</option>"#);
    for p in &policies {
        policy_options.push_str(&format!(
            r#"<option value="{pid}">{name} ({pid})</option>"#,
            pid = p.policy_id,
            name = html_escape(&p.name),
        ));
    }

    let server_pk = state.server_sk().verifying_key().to_bytes();
    let server_fp = format_server_fingerprint_sha256(&server_pk);
    let server_fp_short = format_fingerprint_short(&server_fp);

    let body = format!(
        r#"<div class="card">
  <h1>Enrolled Clients</h1>
  <p class="muted">Server Fingerprint: <code>{fp_short}</code> (<code>{fp_full}</code>)</p>
  <table>
    <thead><tr><th>Client</th><th>Group</th><th>Status</th><th>Epoch</th><th>Actions</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<div class="card">
  <h2>Generate Enrollment / Admin Token &amp; Anaconda Descriptor</h2>
  <form method="post" action="/clients/enrollment-token">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Scope</label><br>
    <select name="scope">
      <option value="enroll">enroll (new client / Anaconda installer)</option>
      <option value="panic_admin">panic_admin (panic arm/clear/reauthorize)</option>
      <option value="policy_admin">policy_admin (duress policy update)</option>
      <option value="audit_read">audit_read (audit log export)</option>
    </select><br>
    <label>Max Uses (1 = single-use default; 2..100 for Kickstart fleet batches)</label><br>
    <input type="number" name="max_uses" value="1" min="1" max="100"><br>
    <label>TTL (seconds)</label><br><input type="number" name="ttl_secs" value="900" min="30" max="86400"><br>
    <label>Optional Label (e.g., rack-a-kickstart)</label><br><input type="text" name="label" maxlength="128" placeholder="single-host or batch label"><br>
    <label>Optional Policy Hint (for Enrollment Descriptor)</label><br>
    <select name="policy_id">{policy_options}</select><br>
    <label>Server Admin URL (for LLDESC1 descriptor)</label><br>
    <input type="text" name="server_admin_url" value="https://127.0.0.1:8443"><br>
    <label>Server Unlock Address (for LLDESC1 descriptor)</label><br>
    <input type="text" name="server_unlock_addr" value="127.0.0.1:7443"><br>
    <button type="submit">Generate Token</button>
  </form>
</div>
<div class="card">
  <h2>Active Tokens</h2>
  <table>
    <thead><tr><th>Token ID</th><th>Scope</th><th>Label</th><th>Uses Remaining</th><th>Expires In</th><th>Action</th></tr></thead>
    <tbody>{token_rows}</tbody>
  </table>
</div>"#,
        fp_short = html_escape(&server_fp_short),
        fp_full = html_escape(&server_fp),
        rows = rows,
        csrf = html_escape(&sess.csrf_token),
        policy_options = policy_options,
        token_rows = token_rows,
    );
    render_page("Clients", Some(&sess), &body).into_response()
}

#[derive(Deserialize)]
struct IssueTokenForm {
    csrf_token: String,
    scope: String,
    #[serde(default = "default_token_ttl")]
    ttl_secs: u64,
    #[serde(default = "default_token_max_uses")]
    max_uses: u32,
    #[serde(default)]
    label: String,
    #[serde(default)]
    policy_id: String,
    #[serde(default)]
    server_admin_url: String,
    #[serde(default)]
    server_unlock_addr: String,
}

fn default_token_ttl() -> u64 {
    900
}

fn default_token_max_uses() -> u32 {
    1
}

async fn issue_token_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<IssueTokenForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /clients/enrollment-token") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let ttl = Duration::from_secs(form.ttl_secs.clamp(30, 86_400));
    let label = if form.label.trim().is_empty() {
        None
    } else {
        Some(form.label.trim().to_string())
    };
    let (scope, reusable) = match form.scope.as_str() {
        "panic_admin" => (TokenScope::PanicAdmin, true),
        "policy_admin" => (TokenScope::PolicyAdmin, false),
        "audit_read" => (TokenScope::AuditRead, true),
        _ => (TokenScope::Enroll, false),
    };
    let (summary, tok) = if reusable {
        state
            .token_store
            .issue_reusable_with_summary(scope, ttl, label)
    } else {
        state
            .token_store
            .issue_bounded(scope, ttl, form.max_uses.clamp(1, 100), label)
    };

    // Record signed audit entry referencing metadata ONLY (never raw token bytes, FR-035 / U2)
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::EnrollmentTokenIssued,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!(
        "webui_token_issue:{}:id={}:scope={}:max_uses={}",
        sess.username,
        summary.token_id,
        summary.scope.display_name(),
        summary
            .max_uses
            .map(|m| m.to_string())
            .unwrap_or_else(|| "ttl".to_string())
    ));
    state.record_audit(ev);

    let descriptor_block = if scope == TokenScope::Enroll {
        let admin_url = if form.server_admin_url.trim().is_empty() {
            "https://127.0.0.1:8443".to_string()
        } else {
            form.server_admin_url.trim().to_string()
        };
        let unlock_addr = if form.server_unlock_addr.trim().is_empty() {
            "127.0.0.1:7443".to_string()
        } else {
            form.server_unlock_addr.trim().to_string()
        };
        let policy_uuid = Uuid::parse_str(form.policy_id.trim()).ok();
        let pk = state.server_sk().verifying_key().to_bytes();
        match EnrollmentDescriptor::new(
            admin_url,
            unlock_addr,
            &pk,
            tok.as_str().to_string(),
            policy_uuid,
        )
        .and_then(|d| d.encode())
        {
            Ok(encoded) => format!(
                r#"<h2>Anaconda Enrollment Descriptor (LLDESC1)</h2>
  <p class="muted">Paste directly into the LAN Lock Anaconda spoke for zero-typo setup (contains token; treat as secret):</p>
  <pre>{desc}</pre>"#,
                desc = html_escape(&encoded),
            ),
            Err(e) => format!(
                r#"<p class="muted">Descriptor unavailable: {err}</p>"#,
                err = html_escape(&e)
            ),
        }
    } else {
        String::new()
    };

    let uses_desc = summary
        .max_uses
        .map(|m| format!("Max uses: {m}"))
        .unwrap_or_else(|| "TTL-reusable".to_string());

    let body = format!(
        r#"<div class="card">
  <h1>Issued Bearer Token (Shown Once)</h1>
  <p class="muted">Token ID: <code>{tid}</code> · Scope: <code>{sc}</code> · {uses} · TTL: {ttl_s}s</p>
  <pre>{tok}</pre>
  {descriptor_block}
  <p><a href="/clients" style="color:var(--accent)">&larr; Back to Clients</a></p>
</div>"#,
        tid = summary.token_id,
        sc = html_escape(&form.scope),
        uses = html_escape(&uses_desc),
        ttl_s = ttl.as_secs(),
        tok = html_escape(&tok),
        descriptor_block = descriptor_block,
    );
    render_page("Enrollment Token", Some(&sess), &body).into_response()
}

async fn revoke_token_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(token_id): AxumPath<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let sess = match require_auth(
        &state,
        &headers,
        "POST /clients/enrollment-token/:id/revoke",
    ) {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if let Some(revoked) = state.token_store.revoke_by_id(token_id) {
        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::EnrollmentTokenRevoked,
            ReasonCode::Ok.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some(format!(
            "webui_token_revoke:{}:id={}:scope={}",
            sess.username,
            revoked.token_id,
            revoked.scope.display_name()
        ));
        state.record_audit(ev);
    }
    Redirect::to("/clients").into_response()
}

async fn client_lockout_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(client_id): AxumPath<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /clients/:id/lockout") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if let Ok(Some(mut c)) = state.store.get_client(&client_id) {
        if c.status != ClientStatus::Revoked {
            c.status = ClientStatus::LockedOut;
            c.locked_out_at_monotonic_ms = Some(state.monotonic_ms());
            c.updated_at_utc = Utc::now().to_rfc3339();
            let _ = state.store.upsert_client(c);
            let mut ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_id),
                AuditOutcome::DenyLockedOut,
                ReasonCode::ClientLockedOut.as_u16(),
                state.monotonic_ms(),
            );
            ev.verdict = Some(PolicyVerdict::Lockout);
            ev.trigger_source = Some(format!("webui_lockout:{}", sess.username));
            state.record_audit(ev);
        }
    }
    Redirect::to("/clients").into_response()
}

async fn client_reauthorize_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(client_id): AxumPath<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /clients/:id/reauthorize") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if let Ok(Some(mut c)) = state.store.get_client(&client_id) {
        let panics = state.store.list_panic_states().unwrap_or_default();
        if c.status == ClientStatus::Revoked
            || active_panic_for_client(&panics, &c.client_id, c.client_group.as_deref()).is_some()
        {
            return (
                StatusCode::CONFLICT,
                "cannot re-authorize revoked client or client covered by active panic",
            )
                .into_response();
        }
        let policy = state
            .store
            .get_policy(&c.policy_id)
            .ok()
            .flatten()
            .unwrap_or_default();
        c.status = if policy.duress_config.effective_mode() != DuressMode::FailClosedOnly {
            ClientStatus::DuressArmed
        } else {
            ClientStatus::Active
        };
        c.duress_panic_armed = false;
        c.strike_count = 0;
        c.soft_fail_count = 0;
        c.last_soft_fail_monotonic_ms = None;
        c.locked_out_at_monotonic_ms = None;
        c.updated_at_utc = Utc::now().to_rfc3339();
        let _ = state.store.upsert_client(c);
        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(client_id),
            AuditOutcome::ClientReauthorized,
            ReasonCode::Ok.as_u16(),
            state.monotonic_ms(),
        );
        ev.verdict = Some(PolicyVerdict::Allow);
        ev.trigger_source = Some(format!("webui_reauthorize:{}", sess.username));
        state.record_audit(ev);
    }
    Redirect::to("/clients").into_response()
}

async fn client_revoke_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(client_id): AxumPath<Uuid>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /clients/:id/revoke") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if let Ok(Some(mut c)) = state.store.get_client(&client_id) {
        c.status = ClientStatus::Revoked;
        c.updated_at_utc = Utc::now().to_rfc3339();
        let _ = state.store.upsert_client(c);
        let _ = state.store.delete_local_share(&client_id);
        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(client_id),
            AuditOutcome::DenyRevoked,
            ReasonCode::ClientRevoked.as_u16(),
            state.monotonic_ms(),
        );
        ev.verdict = Some(PolicyVerdict::Lockout);
        ev.trigger_source = Some(format!("webui_revoke:{}", sess.username));
        state.record_audit(ev);
    }
    Redirect::to("/clients").into_response()
}

// ---------- Per-Client & Default Attestation + Duress Policy Editing (`FR-026(b)`) ----------

fn render_policy_form(
    action_url: &str,
    heading: &str,
    policy: &AttestationPolicy,
    csrf: &str,
) -> String {
    let gw_macs = policy
        .signal_rules
        .iter()
        .find(|r| r.signal_key == SignalKey::GatewayMac && r.mode == RuleMode::Required)
        .map(|r| r.allowed_values.join(", "))
        .unwrap_or_default();
    let asns = policy
        .signal_rules
        .iter()
        .find(|r| r.signal_key == SignalKey::PublicAsn && r.mode == RuleMode::Required)
        .map(|r| r.allowed_values.join(", "))
        .unwrap_or_default();
    let cur_mode = match policy.duress_config.effective_mode() {
        DuressMode::FailClosedOnly => "fail_closed_only",
        DuressMode::WipeAutounlockSlot => "wipe_autounlock_slot",
        DuressMode::WipeAllSlots => "wipe_all_slots",
    };
    let sf_val = policy
        .soft_fail_lockout_threshold
        .map(|v| v.to_string())
        .unwrap_or_default();
    format!(
        r#"<div class="card">
  <h1>{heading}</h1>
  <form method="post" action="{action_url}">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Allowed Gateway MAC(s) (comma-separated)</label><br>
    <input name="allowed_gateway_macs" value="{gw}"><br>
    <label>Allowed Public ASN(s) (comma-separated, e.g. AS7922)</label><br>
    <input name="allowed_asns" value="{asns}"><br>
    <label>Optional Soft-Fail Lockout Threshold (leave blank to disable)</label><br>
    <input name="soft_fail_lockout_threshold" value="{sf}"><br>
    <label>Duress Mode (default: fail_closed_only)</label><br>
    <select name="duress_mode">
      <option value="fail_closed_only" {sel_fc}>fail_closed_only (Safe Default)</option>
      <option value="wipe_autounlock_slot" {sel_auto}>wipe_autounlock_slot</option>
      <option value="wipe_all_slots" {sel_all}>wipe_all_slots (IRREVERSIBLE)</option>
    </select><br>
    <label><input type="checkbox" name="breakglass_confirmed" value="true" style="width:auto"> Confirm verified offline Break-Glass Recovery Package exists</label><br>
    <label>Confirmation Phrase (required for destructive modes: CONFIRM-WIPE-AUTOUNLOCK-SLOT or CONFIRM-WIPE-ALL-SLOTS)</label><br>
    <input name="confirm_phrase" value=""><br>
    <button type="submit">Save Policy</button>
  </form>
</div>"#,
        heading = html_escape(heading),
        action_url = html_escape(action_url),
        csrf = html_escape(csrf),
        gw = html_escape(&gw_macs),
        asns = html_escape(&asns),
        sf = html_escape(&sf_val),
        sel_fc = if cur_mode == "fail_closed_only" {
            "selected"
        } else {
            ""
        },
        sel_auto = if cur_mode == "wipe_autounlock_slot" {
            "selected"
        } else {
            ""
        },
        sel_all = if cur_mode == "wipe_all_slots" {
            "selected"
        } else {
            ""
        },
    )
}

#[derive(Deserialize)]
struct PolicyEditForm {
    csrf_token: String,
    #[serde(default)]
    allowed_gateway_macs: String,
    #[serde(default)]
    allowed_asns: String,
    #[serde(default)]
    soft_fail_lockout_threshold: String,
    #[serde(default)]
    duress_mode: String,
    #[serde(default)]
    breakglass_confirmed: Option<String>,
    #[serde(default)]
    confirm_phrase: String,
}

fn apply_policy_form(policy: &mut AttestationPolicy, form: &PolicyEditForm) -> Result<(), String> {
    let mode = match form.duress_mode.as_str() {
        "wipe_autounlock_slot" => DuressMode::WipeAutounlockSlot,
        "wipe_all_slots" => DuressMode::WipeAllSlots,
        _ => DuressMode::FailClosedOnly,
    };
    let bg_confirmed = form.breakglass_confirmed.as_deref() == Some("true");
    if let Some(expected) = mode.confirmation_phrase() {
        if !bg_confirmed || form.confirm_phrase.trim() != expected {
            return Err(format!(
                "destructive duress mode requires breakglass_confirmed and exact phrase '{expected}'"
            ));
        }
    }

    let gw_vals: Vec<String> = form
        .allowed_gateway_macs
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if !gw_vals.is_empty() {
        if let Some(rule) = policy
            .signal_rules
            .iter_mut()
            .find(|r| r.signal_key == SignalKey::GatewayMac && r.mode == RuleMode::Required)
        {
            rule.allowed_values = gw_vals;
        } else {
            policy.signal_rules.push(SignalRule {
                category: SignalCategory::LocalLan,
                signal_key: SignalKey::GatewayMac,
                mode: RuleMode::Required,
                allowed_values: gw_vals,
                hostile_values: vec![],
            });
        }
    }

    let asn_vals: Vec<String> = form
        .allowed_asns
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if !asn_vals.is_empty() {
        if let Some(rule) = policy
            .signal_rules
            .iter_mut()
            .find(|r| r.signal_key == SignalKey::PublicAsn && r.mode == RuleMode::Required)
        {
            rule.allowed_values = asn_vals;
        } else {
            policy.signal_rules.push(SignalRule {
                category: SignalCategory::ExternalNet,
                signal_key: SignalKey::PublicAsn,
                mode: RuleMode::Required,
                allowed_values: asn_vals,
                hostile_values: vec![],
            });
        }
    }

    policy.soft_fail_lockout_threshold = if form.soft_fail_lockout_threshold.trim().is_empty() {
        None
    } else {
        let v: u32 = form
            .soft_fail_lockout_threshold
            .trim()
            .parse()
            .map_err(|_| "invalid soft_fail_lockout_threshold".to_string())?;
        if v == 0 {
            return Err("soft_fail_lockout_threshold must be >= 1".to_string());
        }
        Some(v)
    };

    policy.duress_config.mode = mode;
    policy.duress_config.enabled = mode != DuressMode::FailClosedOnly;
    policy.duress_config.action = match mode {
        DuressMode::WipeAllSlots => DuressAction::WipeAllKeyslots,
        DuressMode::FailClosedOnly | DuressMode::WipeAutounlockSlot => DuressAction::RevokeAutoSlot,
    };
    policy.duress_config.breakglass_confirmed = bg_confirmed;
    policy.duress_config.post_duress_action = if mode == DuressMode::WipeAllSlots {
        Some(PostDuressAction::Poweroff)
    } else {
        None
    };
    Ok(())
}

async fn client_policy_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(client_id): AxumPath<Uuid>,
) -> Response {
    let sess = match require_auth(&state, &headers, "GET /clients/:id/policy") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(client) = state.store.get_client(&client_id).ok().flatten() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let policy = state
        .store
        .get_policy(&client.policy_id)
        .ok()
        .flatten()
        .unwrap_or_default();
    let body = render_policy_form(
        &format!("/clients/{client_id}/policy"),
        &format!("Policy for {} ({})", client.display_name, client_id),
        &policy,
        &sess.csrf_token,
    );
    render_page("Client Policy", Some(&sess), &body).into_response()
}

async fn client_policy_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(client_id): AxumPath<Uuid>,
    Form(form): Form<PolicyEditForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /clients/:id/policy") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let Some(mut client) = state.store.get_client(&client_id).ok().flatten() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut policy = state
        .store
        .get_policy(&client.policy_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| AttestationPolicy {
            policy_id: client.policy_id,
            ..AttestationPolicy::default()
        });
    if let Err(msg) = apply_policy_form(&mut policy, &form) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    let mode = policy.duress_config.effective_mode();
    let _ = state.store.upsert_policy(policy);
    if client.status != ClientStatus::Revoked && client.status != ClientStatus::LockedOut {
        client.status = if mode != DuressMode::FailClosedOnly {
            ClientStatus::DuressArmed
        } else {
            ClientStatus::Active
        };
        client.updated_at_utc = Utc::now().to_rfc3339();
        let _ = state.store.upsert_client(client);
    }
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        Some(client_id),
        AuditOutcome::DuressPolicyChanged,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("webui_policy_edit:{}", sess.username));
    state.record_audit(ev);
    Redirect::to("/clients").into_response()
}

async fn default_policy_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, "GET /policies/default") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let policy = state
        .appliance_meta()
        .and_then(|m| m.default_policy_id)
        .and_then(|id| state.store.get_policy(&id).ok().flatten())
        .unwrap_or_default();
    let body = render_policy_form(
        "/policies/default",
        "Default Enrollment Policy Template",
        &policy,
        &sess.csrf_token,
    );
    render_page("Default Policy", Some(&sess), &body).into_response()
}

async fn default_policy_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<PolicyEditForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /policies/default") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let mut meta = match state.appliance_meta() {
        Some(m) => m,
        None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let dpid = meta.default_policy_id.unwrap_or_else(Uuid::new_v4);
    let mut policy = state
        .store
        .get_policy(&dpid)
        .ok()
        .flatten()
        .unwrap_or_else(|| AttestationPolicy {
            policy_id: dpid,
            name: "default-appliance".to_string(),
            ..AttestationPolicy::default()
        });
    if let Err(msg) = apply_policy_form(&mut policy, &form) {
        return (StatusCode::BAD_REQUEST, msg).into_response();
    }
    let _ = state.store.upsert_policy(policy);
    meta.default_policy_id = Some(dpid);
    meta.updated_at_utc = Utc::now().to_rfc3339();
    let _ = state.store.upsert_appliance_meta(meta);
    Redirect::to("/policies/default").into_response()
}

// ---------- Audit Log Viewer & Offline Export (`/audit`) ----------

fn format_signal_diagnostics(ev: &AuditEvent) -> String {
    if ev.signal_results.is_empty() {
        return ev
            .trigger_source
            .as_deref()
            .map(html_escape)
            .unwrap_or_else(|| "-".to_string());
    }
    let parts: Vec<String> = ev
        .signal_results
        .iter()
        .map(|s| format!("{:?}={:?}", s.signal_key, s.status))
        .collect();
    html_escape(&parts.join(", "))
}

async fn audit_get(State(state): State<Arc<ServerRuntimeState>>, headers: HeaderMap) -> Response {
    let sess = match require_auth(&state, &headers, "GET /audit") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let events = state.store.list_audits().unwrap_or_default();
    let cp = state.store.get_audit_checkpoint().ok().flatten();
    let cp_info = match cp {
        Some(c) => format!(
            "Signed pruning checkpoint: pruned_through_seq={} (anchor={}...)",
            c.pruned_through_seq,
            &c.anchor_hash_hex[..16.min(c.anchor_hash_hex.len())]
        ),
        None => "No pruning checkpoint yet (full log from seq 1)".to_string(),
    };
    let mut rows = String::new();
    for ev in events.iter().rev().take(100) {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><code>{:?}</code></td><td><code>{:?}</code></td><td>{}</td><td>{}</td></tr>",
            ev.seq,
            html_escape(&ev.recorded_at_utc),
            ev.verdict,
            ev.outcome,
            ev.client_id
                .map(|u| html_escape(&u.to_string()))
                .unwrap_or_else(|| "-".to_string()),
            format_signal_diagnostics(ev),
        ));
    }
    let body = format!(
        r#"<div class="card">
  <h1>Tamper-Evident Audit Log</h1>
  <p class="muted">{cp_info} · <a href="/audit/export" style="color:var(--accent)">Download Signed JSON Export</a></p>
  <table>
    <thead><tr><th>Seq</th><th>Time</th><th>Verdict</th><th>Outcome</th><th>Client</th><th>Per-Signal Diagnostics</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"#
    );
    render_page("Audit Log", Some(&sess), &body).into_response()
}

async fn audit_export_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    let _sess = match require_auth(&state, &headers, "GET /audit/export") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let events = state.store.list_audits().unwrap_or_default();
    let checkpoint = state.store.get_audit_checkpoint().ok().flatten();
    let payload = serde_json::json!({
        "node_ed25519_pk_hex": hex::encode(state.server_sk().verifying_key().to_bytes()),
        "event_count": events.len(),
        "audit_checkpoint": checkpoint,
        "events": events,
    });
    let body = serde_json::to_vec_pretty(&payload).unwrap_or_default();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"lanlock-audit-export.json\"",
            ),
        ],
        body,
    )
        .into_response()
}

// ---------- Off-Site Beacons & Live Health (`/beacons`) ----------

async fn beacons_get(State(state): State<Arc<ServerRuntimeState>>, headers: HeaderMap) -> Response {
    let sess = match require_auth(&state, &headers, "GET /beacons") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let relays = state.store.list_beacon_relays().unwrap_or_default();
    let health = probe_all_beacons(&state.http_client, &relays, Duration::from_secs(2)).await;
    state.metrics.update_beacon_health(health.clone());
    let mut rows = String::new();
    for h in &health {
        let badge = if h.reachable {
            r#"<span class="badge ok">reachable</span>"#
        } else {
            r#"<span class="badge err">unreachable</span>"#
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&h.beacon_id),
            html_escape(&h.exchange_url),
            badge,
            h.latency_ms
                .map(|m| format!("{m} ms"))
                .unwrap_or_else(|| "-".to_string()),
            html_escape(&h.status_detail),
        ));
    }
    let csrf = html_escape(&sess.csrf_token);
    let body = format!(
        r#"<div class="card">
  <h1>Off-Site Beacons &amp; Live Health</h1>
  <table>
    <thead><tr><th>Beacon ID</th><th>Exchange URL</th><th>Status</th><th>Latency</th><th>Diagnostic</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
<div class="card">
  <h2>Add / Update Off-Site Beacon</h2>
  <form method="post" action="/beacons">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Beacon ID</label><br><input name="beacon_id" required><br>
    <label>Exchange URL</label><br><input name="exchange_url" placeholder="https://beacon.example.net/v1/beacon/exchange" required><br>
    <label>Beacon Ed25519 Public Key (64-char hex)</label><br><input name="beacon_pk_hex" required><br>
    <button type="submit">Save Beacon</button>
  </form>
</div>"#
    );
    render_page("Beacons", Some(&sess), &body).into_response()
}

#[derive(Deserialize)]
struct BeaconUpsertForm {
    csrf_token: String,
    beacon_id: String,
    exchange_url: String,
    beacon_pk_hex: String,
}

async fn beacons_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<BeaconUpsertForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /beacons") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let pk_raw = match hex::decode(form.beacon_pk_hex.trim()) {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&v);
            arr
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "beacon_pk_hex must be 64 hex chars",
            )
                .into_response()
        }
    };
    let _ = state.store.upsert_beacon_relay(RegisteredBeaconRelay {
        beacon_id: form.beacon_id.trim().to_string(),
        exchange_url: form.exchange_url.trim().to_string(),
        beacon_ed25519_pk: pk_raw,
    });
    Redirect::to("/beacons").into_response()
}

// ---------- Scoped Panic Controls (`/panic`) ----------

async fn panic_get(State(state): State<Arc<ServerRuntimeState>>, headers: HeaderMap) -> Response {
    let sess = match require_auth(&state, &headers, "GET /panic") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let panics = state.store.list_panic_states().unwrap_or_default();
    let mut rows = String::new();
    for p in &panics {
        let badge = if p.armed {
            r#"<span class="badge err">ARMED</span>"#
        } else {
            r#"<span class="badge ok">cleared</span>"#
        };
        rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            html_escape(&p.scope_key),
            badge,
            html_escape(&p.reason),
            html_escape(&p.armed_at_utc),
        ));
    }
    let csrf = html_escape(&sess.csrf_token);
    let body = format!(
        r#"<div class="card">
  <h1>Emergency Panic Controls</h1>
  <table><thead><tr><th>Scope</th><th>State</th><th>Reason</th><th>Armed At</th></tr></thead><tbody>{rows}</tbody></table>
</div>
<div class="card">
  <h2>Arm Panic Mode</h2>
  <form method="post" action="/panic/arm">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Scope (<code>global</code>, <code>group:&lt;name&gt;</code>, or <code>client:&lt;uuid&gt;</code>)</label><br><input name="scope" value="global" required><br>
    <label>Incident Reason</label><br><input name="reason" required><br>
    <label><input type="checkbox" name="confirm_panic" value="true" style="width:auto" required> I confirm I want to immediately block auto-unlocks for this scope</label><br>
    <button class="danger" type="submit">ARM PANIC</button>
  </form>
</div>
<div class="card">
  <h2>Clear Panic Mode</h2>
  <form method="post" action="/panic/clear">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Scope</label><br><input name="scope" value="global" required><br>
    <label>Clear Reason</label><br><input name="reason" required><br>
    <button class="secondary" type="submit">Clear Panic (Clients Remain Suspended Until Re-Enabled)</button>
  </form>
</div>"#
    );
    render_page("Panic Controls", Some(&sess), &body).into_response()
}

#[derive(Deserialize)]
struct PanicForm {
    csrf_token: String,
    scope: String,
    reason: String,
    #[serde(default)]
    confirm_panic: Option<String>,
}

fn parse_scope_str(raw: &str) -> Result<PanicScope, String> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("global") {
        return Ok(PanicScope::Global);
    }
    if let Some(g) = t.strip_prefix("group:") {
        if !g.trim().is_empty() {
            return Ok(PanicScope::Group {
                group: g.trim().to_string(),
            });
        }
    }
    if let Some(c) = t.strip_prefix("client:") {
        if let Ok(id) = Uuid::parse_str(c.trim()) {
            return Ok(PanicScope::Client { client_id: id });
        }
    }
    Err("invalid scope".to_string())
}

async fn panic_arm_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<PanicForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /panic/arm") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if form.confirm_panic.as_deref() != Some("true") {
        return (
            StatusCode::BAD_REQUEST,
            "explicit panic confirmation required",
        )
            .into_response();
    }
    let scope = match parse_scope_str(&form.scope) {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    let scope_key = scope.scope_key();
    let now = Utc::now().to_rfc3339();
    let _ = state.store.upsert_panic_state(PanicStateRecord {
        scope_key: scope_key.clone(),
        scope: scope.clone(),
        armed: true,
        reason: form.reason,
        armed_at_utc: now.clone(),
        cleared_at_utc: None,
        triggered_by: format!("webui:{}", sess.username),
    });
    for mut c in state.store.list_clients().unwrap_or_default() {
        if scope.matches_client(&c.client_id, c.client_group.as_deref())
            && c.status != ClientStatus::Revoked
        {
            let pol = state
                .store
                .get_policy(&c.policy_id)
                .ok()
                .flatten()
                .unwrap_or_default();
            if pol.duress_config.effective_mode() != DuressMode::FailClosedOnly {
                c.status = ClientStatus::DuressArmed;
                c.duress_panic_armed = true;
            }
            c.updated_at_utc = now.clone();
            let _ = state.store.upsert_client(c);
        }
    }
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::PanicArmed,
        ReasonCode::AdminPanicActive.as_u16(),
        state.monotonic_ms(),
    );
    ev.verdict = Some(PolicyVerdict::Duress);
    ev.trigger_source = Some(format!("webui_panic:{scope_key}"));
    state.record_audit(ev);
    Redirect::to("/panic").into_response()
}

async fn panic_clear_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<PanicForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /panic/clear") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let scope = match parse_scope_str(&form.scope) {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    let scope_key = scope.scope_key();
    let now = Utc::now().to_rfc3339();
    let now_ms = state.monotonic_ms();
    let existing = state.store.get_panic_state(&scope_key).ok().flatten();
    let _ = state.store.upsert_panic_state(PanicStateRecord {
        scope_key: scope_key.clone(),
        scope: scope.clone(),
        armed: false,
        reason: form.reason,
        armed_at_utc: existing
            .map(|e| e.armed_at_utc)
            .unwrap_or_else(|| now.clone()),
        cleared_at_utc: Some(now.clone()),
        triggered_by: format!("webui:{}", sess.username),
    });
    for mut c in state.store.list_clients().unwrap_or_default() {
        if scope.matches_client(&c.client_id, c.client_group.as_deref())
            && c.status != ClientStatus::Revoked
        {
            c.duress_panic_armed = false;
            c.status = ClientStatus::LockedOut;
            c.locked_out_at_monotonic_ms = Some(now_ms);
            c.updated_at_utc = now.clone();
            let _ = state.store.upsert_client(c);
        }
    }
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::PanicCleared,
        ReasonCode::Ok.as_u16(),
        now_ms,
    );
    ev.verdict = Some(PolicyVerdict::Lockout);
    ev.trigger_source = Some(format!("webui_panic_clear:{scope_key}"));
    state.record_audit(ev);
    Redirect::to("/panic").into_response()
}

// ---------- Encrypted Backup Export, Verify & Live Restore (`/backup`, `FR-027`, `FR-028`) ----------

async fn backup_get(State(state): State<Arc<ServerRuntimeState>>, headers: HeaderMap) -> Response {
    let sess = match require_auth(&state, &headers, "GET /backup") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let csrf = html_escape(&sess.csrf_token);
    let body = format!(
        r#"<div class="card">
  <h1>Encrypted Backup &amp; Export (<code>.llbak</code>)</h1>
  <p class="muted">Archives are encrypted with Argon2id + ChaCha20-Poly1305 and NEVER contain complete client LUKS unlock keys.</p>
  <form method="post" action="/backup/export">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Backup Passphrase (&ge; 12 characters)</label><br><input type="password" name="passphrase" minlength="12" required><br>
    <button type="submit">Download Encrypted Backup (.llbak)</button>
  </form>
</div>
<div class="card">
  <h2>Dry-Run Verify Backup (Non-Destructive)</h2>
  <form method="post" action="/backup/verify">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Backup Archive Content (base64 or raw JSON)</label><br><textarea name="archive_data" rows="4" required></textarea><br>
    <label>Backup Passphrase</label><br><input type="password" name="passphrase" required><br>
    <button class="secondary" type="submit">Verify Archive Integrity</button>
  </form>
</div>
<div class="card">
  <h2>Restore Encrypted Backup (Replaces Live State)</h2>
  <form method="post" action="/backup/restore">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Backup Archive Content (base64 or raw JSON)</label><br><textarea name="archive_data" rows="4" required></textarea><br>
    <label>Backup Passphrase</label><br><input type="password" name="passphrase" required><br>
    <label><input type="checkbox" name="confirm_overwrite" value="true" style="width:auto" required> Confirm replacing current live server state</label><br>
    <button class="danger" type="submit">Validate &amp; Restore Server State</button>
  </form>
</div>"#
    );
    render_page("Backup & Restore", Some(&sess), &body).into_response()
}

#[derive(Deserialize)]
struct BackupExportForm {
    csrf_token: String,
    passphrase: String,
}

async fn backup_export_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<BackupExportForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /backup/export") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let Some(meta) = state.appliance_meta() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let server_sk = state.server_sk();
    let storage_key = state.storage_key();
    let (tls_cert, tls_key) = state.tls_pems();
    let bytes = match export_encrypted_backup_bytes(
        state.store.as_ref(),
        &meta,
        &server_sk,
        &storage_key,
        &tls_cert,
        &tls_key,
        &form.passphrase,
    ) {
        Ok(b) => {
            state.metrics.record_backup_op(ServerBackupOp::Export, true);
            b
        }
        Err(e) => {
            state
                .metrics
                .record_backup_op(ServerBackupOp::Export, false);
            return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
        }
    };
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::BackupExported,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("webui_backup_export:{}", sess.username));
    state.record_audit(ev);

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"lanlock-server-backup.llbak\"",
            ),
        ],
        bytes,
    )
        .into_response()
}

#[derive(Deserialize)]
struct BackupVerifyOrRestoreForm {
    csrf_token: String,
    archive_data: String,
    passphrase: String,
    #[serde(default)]
    confirm_overwrite: Option<String>,
}

fn decode_archive_input(raw: &str) -> Vec<u8> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        trimmed.as_bytes().to_vec()
    } else {
        B64.decode(trimmed)
            .unwrap_or_else(|_| trimmed.as_bytes().to_vec())
    }
}

async fn backup_verify_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<BackupVerifyOrRestoreForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /backup/verify") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let bytes = decode_archive_input(&form.archive_data);
    match verify_encrypted_backup_bytes(&bytes, &form.passphrase) {
        Ok(s) => {
            state.metrics.record_backup_op(ServerBackupOp::Verify, true);
            let body = format!(
                r#"<div class="card">
  <h1>Backup Verified OK (Dry-Run)</h1>
  <p>Server ID: <code>{sid}</code> · Clients: {c} · Policies: {p} · Beacons: {b} · Audits: {a}</p>
  <p><a href="/backup" style="color:var(--accent)">&larr; Back</a></p>
</div>"#,
                sid = html_escape(&s.server_id),
                c = s.client_count,
                p = s.policy_count,
                b = s.beacon_count,
                a = s.audit_event_count,
            );
            render_page("Backup Verified", Some(&sess), &body).into_response()
        }
        Err(e) => {
            state
                .metrics
                .record_backup_op(ServerBackupOp::Verify, false);
            (StatusCode::BAD_REQUEST, format!("verification failed: {e}")).into_response()
        }
    }
}

async fn backup_restore_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<BackupVerifyOrRestoreForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /backup/restore") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    if form.confirm_overwrite.as_deref() != Some("true") {
        return (
            StatusCode::BAD_REQUEST,
            "explicit overwrite confirmation checkbox is required",
        )
            .into_response();
    }

    // 1. Validate 100% of archive BEFORE modifying live state (`SC-012`)!
    let bytes = decode_archive_input(&form.archive_data);
    let (_hdr, payload, server_sk, storage_key) =
        match decrypt_and_validate_backup(&bytes, &form.passphrase) {
            Ok(v) => v,
            Err(e) => {
                state
                    .metrics
                    .record_backup_op(ServerBackupOp::Restore, false);
                return (StatusCode::BAD_REQUEST, format!("restore rejected: {e}")).into_response();
            }
        };

    let admin_changed = state
        .appliance_meta()
        .is_none_or(|m| m.admin != payload.admin);

    let tls_cert = payload.tls_cert_pem.into_bytes();
    let tls_key = payload.tls_key_pem.into_bytes();

    if let Some(ref paths) = state.data_paths {
        let sk_hex = Zeroizing::new(hex::encode(server_sk.to_bytes()));
        let vk_hex = Zeroizing::new(hex::encode(storage_key.as_bytes()));
        let _ = write_atomic_secret_file(&paths.server_key_path, sk_hex.as_bytes());
        let _ = write_atomic_secret_file(&paths.storage_key_path, vk_hex.as_bytes());
        let _ = write_atomic_secret_file(&paths.tls_cert_path, &tls_cert);
        let _ = write_atomic_secret_file(&paths.tls_key_path, &tls_key);
    }

    let meta = ApplianceMetaRecord {
        schema_version: 1,
        server_id: payload.server_id.clone(),
        initialized: true,
        admin: payload.admin,
        session_security: payload.session_security,
        audit_max_entries: payload.audit_max_entries,
        default_policy_id: payload.default_policy_id,
        watchdog: None,
        created_at_utc: payload.created_at_utc,
        updated_at_utc: Utc::now().to_rfc3339(),
    };
    if state
        .store
        .replace_all_state(ServerStateSnapshot {
            appliance_meta: Some(meta),
            policies: payload.policies,
            clients: payload.clients,
            local_shares: payload.local_shares,
            beacon_relays: payload.beacon_relays,
            panic_states: payload.panic_states,
            audit_checkpoint: payload.audit_checkpoint,
            audit_events: payload.audit_events,
        })
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // 2. Atomically hot-swap keys & re-anchor audit signer so restored clients unlock immediately (`U1`)!
    state.reload_identity_and_keys(
        payload.server_id,
        server_sk,
        storage_key,
        tls_cert,
        tls_key,
        admin_changed,
    );
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::BackupRestored,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("webui_backup_restore:{}", sess.username));
    state.record_audit(ev);
    state
        .metrics
        .record_backup_op(ServerBackupOp::Restore, true);

    if admin_changed {
        Redirect::to("/login").into_response()
    } else {
        Redirect::to("/").into_response()
    }
}

// ---------- Security Profile & Optional TOTP 2FA Settings (`/settings`) ----------

async fn settings_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    let sess = match require_auth(&state, &headers, "GET /settings") {
        Ok(s) => s,
        Err(r) => return r,
    };
    let meta = match state.appliance_meta() {
        Some(m) => m,
        None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let csrf = html_escape(&sess.csrf_token);
    let fresh_secret = generate_totp_secret();
    let fresh_b32 = encode_base32_nopad(fresh_secret.as_ref());
    let fresh_uri = totp_provisioning_uri("LANLock", &meta.admin.username, fresh_secret.as_ref());
    let totp_block = if meta.admin.totp_enabled {
        format!(
            r#"<p><span class="badge ok">TOTP 2FA Enabled</span></p>
<form method="post" action="/settings/totp">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <input type="hidden" name="action" value="disable">
  <button class="danger" type="submit">Disable TOTP 2FA</button>
</form>"#
        )
    } else {
        format!(
            r#"<p><span class="badge warn">TOTP 2FA Disabled</span></p>
<p class="muted">Secret (Base32): <code>{b32}</code><br>URI: <code>{uri}</code></p>
<form method="post" action="/settings/totp">
  <input type="hidden" name="csrf_token" value="{csrf}">
  <input type="hidden" name="action" value="enable">
  <input type="hidden" name="secret_b32" value="{b32}">
  <label>Verify 6-Digit Code from Authenticator App</label><br><input name="totp_code" required><br>
  <button type="submit">Enable TOTP 2FA</button>
</form>"#,
            b32 = html_escape(&fresh_b32),
            uri = html_escape(&fresh_uri),
        )
    };

    let wd_cfg = meta.watchdog.clone().unwrap_or_default();
    let wd_snap = state.watchdog.snapshot(&state);
    let wd_state_txt = wd_snap.state.as_deref().unwrap_or("UNPAIRED");
    let wd_last_txt = wd_snap.last_verified_utc.as_deref().unwrap_or("-");
    let wd_rem_txt = wd_snap
        .remaining_secs
        .map(|s| format!("{s}s"))
        .unwrap_or_else(|| "-".to_string());

    let body = format!(
        r#"<div class="card">
  <h1>Session Security &amp; Audit Retention Settings</h1>
  <form method="post" action="/settings/security">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label>Security Preset</label><br>
    <select name="preset">
      <option value="strict" {s_strict}>Strict (15m idle / 1h max / 3 fails &rarr; 30m lockout)</option>
      <option value="balanced" {s_bal}>Balanced (30m idle / 8h max / 5 fails &rarr; 15m lockout)</option>
      <option value="relaxed" {s_rel}>Relaxed (2h idle / 24h max / 10 fails &rarr; 5m lockout)</option>
    </select><br>
    <label>Max Retained Audit Entries (SD Card Wear Cap)</label><br>
    <input type="number" name="audit_max_entries" value="{cap}" min="100"><br>
    <button type="submit">Save Security Settings</button>
  </form>
</div>
<div class="card">
  <h2>Verification Watchdog Pairing &amp; Read-Only Status</h2>
  <p class="muted">State: <code>{wd_state}</code> · Last Verified: <code>{wd_last}</code> · Countdown Margin: <code>{wd_rem}</code></p>
  <p class="muted">Security note: Maintenance snooze and latched trip resets MUST be executed directly against the off-site Watchdog using its independent administrator credential (never exposed here).</p>
  <form method="post" action="/settings/watchdog">
    <input type="hidden" name="csrf_token" value="{csrf}">
    <label><input type="checkbox" name="enabled" value="true" {wd_chk}> Enable Watchdog Verification</label><br>
    <label>Watchdog Endpoint URL</label><br><input type="text" name="watchdog_url" value="{wd_url}" placeholder="https://watchdog.example.net:8553"><br>
    <label>Pinned Watchdog Ed25519 Public Key (64-hex)</label><br><input type="text" name="watchdog_ed25519_pk_hex" value="{wd_pk}"><br>
    <label>Periodic Heartbeat Interval (seconds)</label><br><input type="number" name="heartbeat_interval_secs" value="{wd_hb}" min="1" max="86400"><br>
    <label>Optional Unreachable Cached-Grace Window (seconds, 0 = strict fail-closed default)</label><br><input type="number" name="cached_grace_secs" value="{wd_grace}" min="0" max="3600"><br>
    <button type="submit">Save Watchdog Pairing</button>
  </form>
</div>
<div class="card">
  <h2>Optional TOTP 2FA</h2>
  {totp_block}
</div>"#,
        s_strict = if meta.session_security.preset == SessionSecurityPreset::Strict {
            "selected"
        } else {
            ""
        },
        s_bal = if meta.session_security.preset == SessionSecurityPreset::Balanced {
            "selected"
        } else {
            ""
        },
        s_rel = if meta.session_security.preset == SessionSecurityPreset::Relaxed {
            "selected"
        } else {
            ""
        },
        cap = meta.audit_max_entries,
        wd_state = html_escape(wd_state_txt),
        wd_last = html_escape(wd_last_txt),
        wd_rem = html_escape(&wd_rem_txt),
        wd_chk = if wd_cfg.enabled { "checked" } else { "" },
        wd_url = html_escape(&wd_cfg.watchdog_url),
        wd_pk = html_escape(&wd_cfg.watchdog_ed25519_pk_hex),
        wd_hb = wd_cfg.heartbeat_interval_secs,
        wd_grace = wd_cfg.cached_grace_secs,
    );
    render_page("Settings", Some(&sess), &body).into_response()
}

#[derive(Deserialize)]
struct WatchdogSettingsForm {
    csrf_token: String,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    watchdog_url: String,
    #[serde(default)]
    watchdog_ed25519_pk_hex: String,
    #[serde(default = "default_wd_hb")]
    heartbeat_interval_secs: u64,
    #[serde(default)]
    cached_grace_secs: u64,
}

fn default_wd_hb() -> u64 {
    300
}

async fn settings_watchdog_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<WatchdogSettingsForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /settings/watchdog") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let Some(mut meta) = state.appliance_meta() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let enabled = form.enabled.as_deref() == Some("true");
    if enabled {
        let valid_pk = hex::decode(form.watchdog_ed25519_pk_hex.trim())
            .map(|b| b.len() == 32)
            .unwrap_or(false);
        if form.watchdog_url.trim().is_empty() || !valid_pk {
            return (
                StatusCode::BAD_REQUEST,
                "enabled watchdog requires valid URL and 64-hex Ed25519 public key",
            )
                .into_response();
        }
    }
    meta.watchdog = Some(WatchdogPairingConfig {
        enabled,
        watchdog_url: form.watchdog_url.trim().to_string(),
        watchdog_ed25519_pk_hex: form.watchdog_ed25519_pk_hex.trim().to_ascii_lowercase(),
        heartbeat_interval_secs: form.heartbeat_interval_secs.clamp(1, 86_400),
        cached_grace_secs: form.cached_grace_secs.min(3_600),
        request_timeout_ms: 2_000,
        ca_bundle_pem_path: None,
    });
    meta.updated_at_utc = Utc::now().to_rfc3339();
    let _ = state.store.upsert_appliance_meta(meta);
    Redirect::to("/settings").into_response()
}

#[derive(Deserialize)]
struct SecuritySettingsForm {
    csrf_token: String,
    preset: String,
    audit_max_entries: usize,
}

async fn settings_security_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<SecuritySettingsForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /settings/security") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let Some(mut meta) = state.appliance_meta() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let preset = match form.preset.as_str() {
        "balanced" => SessionSecurityPreset::Balanced,
        "relaxed" => SessionSecurityPreset::Relaxed,
        _ => SessionSecurityPreset::Strict,
    };
    meta.session_security = SessionSecurityConfig::from_preset(preset);
    meta.audit_max_entries = form.audit_max_entries.max(MIN_AUDIT_MAX_ENTRIES);
    meta.updated_at_utc = Utc::now().to_rfc3339();
    let _ = state.store.upsert_appliance_meta(meta);
    Redirect::to("/settings").into_response()
}

#[derive(Deserialize)]
struct TotpSettingsForm {
    csrf_token: String,
    action: String,
    #[serde(default)]
    secret_b32: String,
    #[serde(default)]
    totp_code: String,
}

async fn settings_totp_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Form(form): Form<TotpSettingsForm>,
) -> Response {
    let sess = match require_auth(&state, &headers, "POST /settings/totp") {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = check_csrf(&sess, &form.csrf_token) {
        return r;
    }
    let Some(mut meta) = state.appliance_meta() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    if form.action == "disable" {
        meta.admin.totp_enabled = false;
        meta.admin.totp_secret_encrypted = None;
        meta.admin.totp_nonce = None;
    } else if form.action == "enable" {
        let secret = match decode_base32_nopad(&form.secret_b32) {
            Ok(s) if s.len() >= 10 => s,
            _ => return (StatusCode::BAD_REQUEST, "invalid Base32 TOTP secret").into_response(),
        };
        if !verify_totp_code_now(&secret, &form.totp_code) {
            return (
                StatusCode::BAD_REQUEST,
                "invalid 6-digit TOTP verification code",
            )
                .into_response();
        }
        let sk = state.storage_key();
        let (ct, nonce) = match encrypt_totp_secret(&sk, &secret) {
            Ok(p) => p,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
        meta.admin.totp_enabled = true;
        meta.admin.totp_secret_encrypted = Some(ct);
        meta.admin.totp_nonce = Some(nonce);
    } else {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let now = Utc::now().to_rfc3339();
    meta.admin.updated_at_utc = now.clone();
    meta.updated_at_utc = now;
    let _ = state.store.upsert_appliance_meta(meta);
    Redirect::to("/settings").into_response()
}

// ==================== Shared JSON Management API (`/api/v1/mgmt/*`, FR-047, U3) ====================

fn mgmt_err_response(err: ManagementError) -> Response {
    match err {
        ManagementError::Unauthorized(m) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": m })),
        )
            .into_response(),
        ManagementError::LockedOut(secs) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": format!("locked out for {secs}s"), "lockout_secs": secs })),
        )
            .into_response(),
        ManagementError::Validation(m) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": m })),
        )
            .into_response(),
        ManagementError::ConfirmationRequired(m) => (
            StatusCode::PRECONDITION_FAILED,
            Json(serde_json::json!({ "error": m })),
        )
            .into_response(),
        ManagementError::NotFound(m) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": m })),
        )
            .into_response(),
        ManagementError::Internal(m) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": m })),
        )
            .into_response(),
    }
}

fn require_mgmt_bearer(
    state: &ServerRuntimeState,
    headers: &HeaderMap,
) -> Result<ActiveSession, Response> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let sec_cfg = state.session_security();
    if let Some(session) = state.sessions.validate(raw, &sec_cfg) {
        return Ok(session);
    }
    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        None,
        AuditOutcome::UnauthorizedAdminAccess,
        ReasonCode::AuthFailed.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some("mgmt_api_unauthorized".to_string());
    state.record_audit(ev);
    state
        .metrics
        .record_admin_auth_failure(ServerAuthSurface::WebUi);
    Err(mgmt_err_response(ManagementError::Unauthorized(
        "invalid or expired session token".to_string(),
    )))
}

#[derive(Deserialize)]
struct MgmtLoginBody {
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
}

async fn mgmt_login_post(
    State(state): State<Arc<ServerRuntimeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<MgmtLoginBody>,
) -> Response {
    let svc = LocalManagementService::new(state);
    match svc
        .authenticate(
            &body.username,
            &body.password,
            body.totp_code.as_deref(),
            &peer.ip().to_string(),
        )
        .await
    {
        Ok(info) => Json(info).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_logout_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(tok) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    {
        state.sessions.revoke(tok);
    }
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn mgmt_dashboard_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.dashboard_snapshot().await {
        Ok(s) => Json(s).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_clients_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.list_clients().await {
        Ok(c) => Json(c).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtClientStatusBody {
    status: ClientStatus,
}

async fn mgmt_client_status_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<Uuid>,
    Json(body): Json<MgmtClientStatusBody>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc
        .set_client_status(&session.username, id, body.status)
        .await
    {
        Ok(c) => Json(c).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_client_baseline_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<Uuid>,
    Json(patch): Json<ClientBaselinePatch>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc
        .update_client_baseline(&session.username, id, patch)
        .await
    {
        Ok(c) => Json(c).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_tokens_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(req): Json<IssueTokenRequest>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.issue_enrollment_token(&session.username, req).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_policies_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.list_policies().await {
        Ok(p) => Json(p).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtPolicyPostBody {
    policy: AttestationPolicy,
    #[serde(default)]
    confirmation_phrase: Option<String>,
}

async fn mgmt_policies_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(body): Json<MgmtPolicyPostBody>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc
        .upsert_policy(
            &session.username,
            body.policy,
            body.confirmation_phrase.as_deref(),
        )
        .await
    {
        Ok(p) => Json(p).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtAuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
}

fn default_audit_limit() -> usize {
    100
}

async fn mgmt_audit_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Query(q): Query<MgmtAuditQuery>,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.list_audits(q.limit).await {
        Ok(a) => Json(a).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_beacons_get(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.list_beacons().await {
        Ok(b) => Json(b).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_beacons_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(req): Json<UpsertBeaconRequest>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.upsert_beacon(&session.username, req).await {
        Ok(b) => Json(b).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_beacons_delete(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.remove_beacon(&session.username, &id).await {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_beacons_probe_all_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.probe_beacons(None).await {
        Ok(h) => Json(h).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_beacons_probe_one_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let svc = LocalManagementService::new(state);
    match svc.probe_beacons(Some(&id)).await {
        Ok(h) => Json(h).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_watchdog_pairing_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(cfg): Json<WatchdogPairingConfig>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.update_watchdog_pairing(&session.username, cfg).await {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtBackupExportBody {
    passphrase: String,
}

async fn mgmt_backup_export_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(body): Json<MgmtBackupExportBody>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.export_backup(&session.username, &body.passphrase).await {
        Ok(bytes) => Json(serde_json::json!({ "data_b64": B64.encode(bytes) })).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtBackupVerifyBody {
    archive_b64: String,
    passphrase: String,
}

async fn mgmt_backup_verify_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(body): Json<MgmtBackupVerifyBody>,
) -> Response {
    if let Err(r) = require_mgmt_bearer(&state, &headers) {
        return r;
    }
    let bytes = match B64.decode(&body.archive_b64) {
        Ok(b) => b,
        Err(_) => {
            return mgmt_err_response(ManagementError::Validation(
                "invalid archive_b64".to_string(),
            ))
        }
    };
    let svc = LocalManagementService::new(state);
    match svc.verify_backup(&bytes, &body.passphrase).await {
        Ok(s) => Json(s).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtEsp32ExportBody {
    passphrase: String,
    #[serde(default)]
    client_ids: Option<Vec<Uuid>>,
}

async fn mgmt_esp32_export_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(body): Json<MgmtEsp32ExportBody>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc
        .export_esp32_bundle(&session.username, &body.passphrase, body.client_ids)
        .await
    {
        Ok(bytes) => Json(serde_json::json!({ "data_b64": B64.encode(bytes) })).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

async fn mgmt_panic_activate_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(req): Json<PanicActionRequest>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.activate_panic(&session.username, req).await {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

#[derive(Deserialize)]
struct MgmtPanicClearBody {
    scope: PanicScope,
}

async fn mgmt_panic_clear_post(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    Json(body): Json<MgmtPanicClearBody>,
) -> Response {
    let session = match require_mgmt_bearer(&state, &headers) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let svc = LocalManagementService::new(state);
    match svc.clear_panic(&session.username, body.scope).await {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => mgmt_err_response(e),
    }
}

pub fn build_webui_router(state: Arc<ServerRuntimeState>) -> Router {
    Router::new()
        .route("/livez", get(livez_handler))
        .route("/readyz", get(readyz_handler))
        .route("/assets/style.css", get(css_handler))
        .route("/setup", get(setup_get).post(setup_post))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout_post))
        .route("/", get(dashboard_get))
        .route("/clients", get(clients_get))
        .route("/clients/enrollment-token", post(issue_token_post))
        .route(
            "/clients/enrollment-token/:id/revoke",
            post(revoke_token_post),
        )
        .route("/clients/:id/lockout", post(client_lockout_post))
        .route("/clients/:id/reauthorize", post(client_reauthorize_post))
        .route("/clients/:id/revoke", post(client_revoke_post))
        .route(
            "/clients/:id/policy",
            get(client_policy_get).post(client_policy_post),
        )
        .route(
            "/policies/default",
            get(default_policy_get).post(default_policy_post),
        )
        .route("/audit", get(audit_get))
        .route("/audit/export", get(audit_export_get))
        .route("/beacons", get(beacons_get).post(beacons_post))
        .route("/panic", get(panic_get))
        .route("/panic/arm", post(panic_arm_post))
        .route("/panic/clear", post(panic_clear_post))
        .route("/backup", get(backup_get))
        .route("/backup/export", post(backup_export_post))
        .route("/backup/verify", post(backup_verify_post))
        .route("/backup/restore", post(backup_restore_post))
        .route("/settings", get(settings_get))
        .route("/settings/security", post(settings_security_post))
        .route("/settings/watchdog", post(settings_watchdog_post))
        .route("/settings/totp", post(settings_totp_post))
        // Shared JSON Management API for Remote TUI & Automation (`FR-047`, `U3`)
        .route("/api/v1/mgmt/login", post(mgmt_login_post))
        .route("/api/v1/mgmt/logout", post(mgmt_logout_post))
        .route("/api/v1/mgmt/dashboard", get(mgmt_dashboard_get))
        .route("/api/v1/mgmt/clients", get(mgmt_clients_get))
        .route(
            "/api/v1/mgmt/clients/:id/status",
            post(mgmt_client_status_post),
        )
        .route(
            "/api/v1/mgmt/clients/:id/baseline",
            post(mgmt_client_baseline_post),
        )
        .route("/api/v1/mgmt/tokens", post(mgmt_tokens_post))
        .route(
            "/api/v1/mgmt/policies",
            get(mgmt_policies_get).post(mgmt_policies_post),
        )
        .route("/api/v1/mgmt/audit", get(mgmt_audit_get))
        .route(
            "/api/v1/mgmt/beacons",
            get(mgmt_beacons_get).post(mgmt_beacons_post),
        )
        .route("/api/v1/mgmt/beacons/:id", delete(mgmt_beacons_delete))
        .route(
            "/api/v1/mgmt/beacons/probe",
            post(mgmt_beacons_probe_all_post),
        )
        .route(
            "/api/v1/mgmt/beacons/:id/probe",
            post(mgmt_beacons_probe_one_post),
        )
        .route(
            "/api/v1/mgmt/watchdog/pairing",
            post(mgmt_watchdog_pairing_post),
        )
        .route("/api/v1/mgmt/backup/export", post(mgmt_backup_export_post))
        .route("/api/v1/mgmt/backup/verify", post(mgmt_backup_verify_post))
        .route("/api/v1/mgmt/esp32/export", post(mgmt_esp32_export_post))
        .route(
            "/api/v1/mgmt/panic/activate",
            post(mgmt_panic_activate_post),
        )
        .route("/api/v1/mgmt/panic/clear", post(mgmt_panic_clear_post))
        .with_state(state)
}
