//! Stateful 7-tab LAN Lock Server TUI controller (`US2`, `FR-047`, `SC-021`).
//!
//! Enforces:
//! - Mandatory authentication before exposing operational tabs or mutating actions
//! - `Zeroizing<String>` masked inputs for passwords, TOTP codes, and backup passphrases
//! - Explicit typed confirmation modals (`CONFIRM PANIC` / destructive duress phrases)
//! - Read-only Watchdog telemetry on Dashboard with zero Watchdog reset/snooze controls

use std::sync::Arc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use lanlock_core::{
    audit::AuditEvent,
    model::{AttestationPolicy, ClientIdentity, ClientStatus, PanicScope, RegisteredBeaconRelay},
};
use lanlock_server::{
    health::BeaconHealthStatus,
    management::{
        DashboardSnapshot, IssueTokenRequest, PanicActionRequest, ServerManagementService,
    },
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Dashboard = 0,
    Clients = 1,
    Policies = 2,
    Audit = 3,
    BeaconsWatchdog = 4,
    BackupExport = 5,
    Panic = 6,
}

impl TuiTab {
    pub const ALL: [TuiTab; 7] = [
        TuiTab::Dashboard,
        TuiTab::Clients,
        TuiTab::Policies,
        TuiTab::Audit,
        TuiTab::BeaconsWatchdog,
        TuiTab::BackupExport,
        TuiTab::Panic,
    ];

    pub fn title(self) -> &'static str {
        match self {
            TuiTab::Dashboard => "1:Dashboard",
            TuiTab::Clients => "2:Clients",
            TuiTab::Policies => "3:Policies",
            TuiTab::Audit => "4:Audit",
            TuiTab::BeaconsWatchdog => "5:Beacons/WD",
            TuiTab::BackupExport => "6:Backup/ESP32",
            TuiTab::Panic => "7:Panic",
        }
    }

    pub fn next(self) -> Self {
        let idx = (self as usize + 1) % Self::ALL.len();
        Self::ALL[idx]
    }

    pub fn prev(self) -> Self {
        let idx = (self as usize + Self::ALL.len() - 1) % Self::ALL.len();
        Self::ALL[idx]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginField {
    Username,
    Password,
    Totp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiModal {
    IssueToken {
        token: String,
        descriptor: String,
    },
    BackupExport {
        export_esp32: bool,
        output_path: String,
        passphrase: Zeroizing<String>,
        editing_path: bool,
    },
    PanicConfirm {
        reason: String,
        confirmation: String,
        editing_reason: bool,
    },
    Help,
}

pub struct TuiApp {
    pub svc: Arc<dyn ServerManagementService>,
    pub mode_label: String,
    pub authenticated: bool,
    pub username: String,
    pub password_input: Zeroizing<String>,
    pub totp_input: Zeroizing<String>,
    pub login_field: LoginField,
    pub active_tab: TuiTab,
    pub selected_index: usize,
    pub snapshot: Option<DashboardSnapshot>,
    pub clients: Vec<ClientIdentity>,
    pub policies: Vec<AttestationPolicy>,
    pub audits: Vec<AuditEvent>,
    pub audit_chain_valid: bool,
    pub beacons: Vec<RegisteredBeaconRelay>,
    pub beacon_health: Vec<BeaconHealthStatus>,
    pub modal: Option<TuiModal>,
    pub status_banner: String,
    pub should_quit: bool,
}

impl TuiApp {
    pub fn new(svc: Arc<dyn ServerManagementService>, mode_label: String) -> Self {
        Self {
            svc,
            mode_label,
            authenticated: false,
            username: "admin".to_string(),
            password_input: Zeroizing::new(String::new()),
            totp_input: Zeroizing::new(String::new()),
            login_field: LoginField::Password,
            active_tab: TuiTab::Dashboard,
            selected_index: 0,
            snapshot: None,
            clients: Vec::new(),
            policies: Vec::new(),
            audits: Vec::new(),
            audit_chain_valid: true,
            beacons: Vec::new(),
            beacon_health: Vec::new(),
            modal: None,
            status_banner:
                "Authenticate with LAN Lock admin credentials (Tab switches fields, Enter submits)"
                    .to_string(),
            should_quit: false,
        }
    }

    pub async fn submit_login(&mut self) -> bool {
        let totp = if self.totp_input.trim().is_empty() {
            None
        } else {
            Some(self.totp_input.as_str())
        };
        let res = self
            .svc
            .authenticate(&self.username, &self.password_input, totp, &self.mode_label)
            .await;
        // Immediately scrub password & TOTP inputs from memory
        self.password_input = Zeroizing::new(String::new());
        self.totp_input = Zeroizing::new(String::new());
        match res {
            Ok(info) => {
                self.authenticated = true;
                self.username = info.username;
                self.status_banner = format!(
                    "Signed in as '{}' ({}). Press 1-7/Tab to navigate, ? for help, q to quit.",
                    self.username, self.mode_label
                );
                self.refresh_all().await;
                true
            }
            Err(e) => {
                self.status_banner = format!("Login denied: {e}");
                false
            }
        }
    }

    pub async fn refresh_all(&mut self) {
        if !self.authenticated {
            return;
        }
        if let Ok(snap) = self.svc.dashboard_snapshot().await {
            self.snapshot = Some(snap);
        }
        if let Ok(c) = self.svc.list_clients().await {
            self.clients = c;
        }
        if let Ok(p) = self.svc.list_policies().await {
            self.policies = p;
        }
        if let Ok(a) = self.svc.list_audits(100).await {
            self.audits = a.events;
            self.audit_chain_valid = a.chain_valid;
        }
        if let Ok(b) = self.svc.list_beacons().await {
            self.beacons = b;
        }
    }

    pub async fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if !self.authenticated {
            self.handle_login_key(key).await;
            return;
        }

        if self.modal.is_some() {
            self.handle_modal_key(key).await;
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('?') => self.modal = Some(TuiModal::Help),
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                self.selected_index = 0;
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.prev();
                self.selected_index = 0;
            }
            KeyCode::Char('1') => {
                self.active_tab = TuiTab::Dashboard;
                self.selected_index = 0;
            }
            KeyCode::Char('2') => {
                self.active_tab = TuiTab::Clients;
                self.selected_index = 0;
            }
            KeyCode::Char('3') => {
                self.active_tab = TuiTab::Policies;
                self.selected_index = 0;
            }
            KeyCode::Char('4') => {
                self.active_tab = TuiTab::Audit;
                self.selected_index = 0;
            }
            KeyCode::Char('5') => {
                self.active_tab = TuiTab::BeaconsWatchdog;
                self.selected_index = 0;
            }
            KeyCode::Char('6') => {
                self.active_tab = TuiTab::BackupExport;
                self.selected_index = 0;
            }
            KeyCode::Char('7') => {
                self.active_tab = TuiTab::Panic;
                self.selected_index = 0;
            }
            KeyCode::Char('r') => {
                self.refresh_all().await;
                self.status_banner = "Refreshed server state.".to_string();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                let max = self.current_list_len();
                if max > 0 {
                    self.selected_index = (self.selected_index + 1).min(max - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected_index = self.selected_index.saturating_sub(1);
            }
            KeyCode::Char('t') if self.active_tab == TuiTab::Clients => {
                let policy_id = self.policies.first().map(|p| p.policy_id);
                match self
                    .svc
                    .issue_enrollment_token(
                        &self.username,
                        IssueTokenRequest {
                            ttl_secs: 900,
                            max_uses: 1,
                            server_endpoint: "127.0.0.1:7443".to_string(),
                            policy_id,
                        },
                    )
                    .await
                {
                    Ok(resp) => {
                        self.modal = Some(TuiModal::IssueToken {
                            token: resp.token,
                            descriptor: resp.descriptor,
                        });
                        self.refresh_all().await;
                    }
                    Err(e) => self.status_banner = format!("Token error: {e}"),
                }
            }
            KeyCode::Char('l') if self.active_tab == TuiTab::Clients => {
                if let Some(c) = self.clients.get(self.selected_index).cloned() {
                    match self
                        .svc
                        .set_client_status(&self.username, c.client_id, ClientStatus::LockedOut)
                        .await
                    {
                        Ok(_) => {
                            self.status_banner = format!("Locked out client {}", c.display_name);
                            self.refresh_all().await;
                        }
                        Err(e) => self.status_banner = format!("Lockout error: {e}"),
                    }
                }
            }
            KeyCode::Char('a') if self.active_tab == TuiTab::Clients => {
                if let Some(c) = self.clients.get(self.selected_index).cloned() {
                    match self
                        .svc
                        .set_client_status(&self.username, c.client_id, ClientStatus::Active)
                        .await
                    {
                        Ok(_) => {
                            self.status_banner = format!("Re-enabled client {}", c.display_name);
                            self.refresh_all().await;
                        }
                        Err(e) => self.status_banner = format!("Re-enable error: {e}"),
                    }
                }
            }
            KeyCode::Char('p') if self.active_tab == TuiTab::BeaconsWatchdog => {
                match self.svc.probe_beacons(None).await {
                    Ok(res) => {
                        self.beacon_health = res;
                        self.status_banner = "Probed off-site beacon health.".to_string();
                    }
                    Err(e) => self.status_banner = format!("Probe error: {e}"),
                }
            }
            KeyCode::Char('b') if self.active_tab == TuiTab::BackupExport => {
                self.modal = Some(TuiModal::BackupExport {
                    export_esp32: false,
                    output_path: "/tmp/lanlock-backup.llbak".to_string(),
                    passphrase: Zeroizing::new(String::new()),
                    editing_path: false,
                });
            }
            KeyCode::Char('e') if self.active_tab == TuiTab::BackupExport => {
                self.modal = Some(TuiModal::BackupExport {
                    export_esp32: true,
                    output_path: "/tmp/lanlock-companion.llesp32".to_string(),
                    passphrase: Zeroizing::new(String::new()),
                    editing_path: false,
                });
            }
            KeyCode::Char('P') if self.active_tab == TuiTab::Panic => {
                self.modal = Some(TuiModal::PanicConfirm {
                    reason: "Emergency operator panic".to_string(),
                    confirmation: String::new(),
                    editing_reason: false,
                });
            }
            KeyCode::Char('C') if self.active_tab == TuiTab::Panic => {
                match self
                    .svc
                    .clear_panic(&self.username, PanicScope::Global)
                    .await
                {
                    Ok(_) => {
                        self.status_banner = "Cleared global panic state.".to_string();
                        self.refresh_all().await;
                    }
                    Err(e) => self.status_banner = format!("Clear panic error: {e}"),
                }
            }
            _ => {}
        }
    }

    async fn handle_login_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.should_quit = true,
            KeyCode::Tab => {
                self.login_field = match self.login_field {
                    LoginField::Username => LoginField::Password,
                    LoginField::Password => LoginField::Totp,
                    LoginField::Totp => LoginField::Username,
                };
            }
            KeyCode::Enter => {
                self.submit_login().await;
            }
            KeyCode::Backspace => match self.login_field {
                LoginField::Username => {
                    self.username.pop();
                }
                LoginField::Password => {
                    self.password_input.pop();
                }
                LoginField::Totp => {
                    self.totp_input.pop();
                }
            },
            KeyCode::Char(c) => match self.login_field {
                LoginField::Username => self.username.push(c),
                LoginField::Password => self.password_input.push(c),
                LoginField::Totp => self.totp_input.push(c),
            },
            _ => {}
        }
    }

    async fn handle_modal_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.modal = None;
            return;
        }
        let Some(mut modal) = self.modal.take() else {
            return;
        };
        match &mut modal {
            TuiModal::Help | TuiModal::IssueToken { .. } => {
                if matches!(key.code, KeyCode::Enter | KeyCode::Char('q')) {
                    return;
                }
                self.modal = Some(modal);
            }
            TuiModal::BackupExport {
                export_esp32,
                output_path,
                passphrase,
                editing_path,
            } => match key.code {
                KeyCode::Tab => {
                    *editing_path = !*editing_path;
                    self.modal = Some(modal);
                }
                KeyCode::Backspace => {
                    if *editing_path {
                        output_path.pop();
                    } else {
                        passphrase.pop();
                    }
                    self.modal = Some(modal);
                }
                KeyCode::Char(c) => {
                    if *editing_path {
                        output_path.push(c);
                    } else {
                        passphrase.push(c);
                    }
                    self.modal = Some(modal);
                }
                KeyCode::Enter => {
                    let res = if *export_esp32 {
                        self.svc
                            .export_esp32_bundle(&self.username, passphrase, None)
                            .await
                    } else {
                        self.svc.export_backup(&self.username, passphrase).await
                    };
                    match res {
                        Ok(bytes) => {
                            if let Err(e) = std::fs::write(&*output_path, &bytes) {
                                self.status_banner = format!("Write failed: {e}");
                            } else {
                                self.status_banner = format!(
                                    "Exported encrypted archive ({} bytes) to {}",
                                    bytes.len(),
                                    output_path
                                );
                                self.refresh_all().await;
                            }
                        }
                        Err(e) => self.status_banner = format!("Export failed: {e}"),
                    }
                }
                _ => self.modal = Some(modal),
            },
            TuiModal::PanicConfirm {
                reason,
                confirmation,
                editing_reason,
            } => match key.code {
                KeyCode::Tab => {
                    *editing_reason = !*editing_reason;
                    self.modal = Some(modal);
                }
                KeyCode::Backspace => {
                    if *editing_reason {
                        reason.pop();
                    } else {
                        confirmation.pop();
                    }
                    self.modal = Some(modal);
                }
                KeyCode::Char(c) => {
                    if *editing_reason {
                        reason.push(c);
                    } else {
                        confirmation.push(c);
                    }
                    self.modal = Some(modal);
                }
                KeyCode::Enter => {
                    let req = PanicActionRequest {
                        scope: PanicScope::Global,
                        reason: reason.clone(),
                        confirmation_phrase: confirmation.clone(),
                    };
                    match self.svc.activate_panic(&self.username, req).await {
                        Ok(_) => {
                            self.status_banner = "GLOBAL PANIC ARMED.".to_string();
                            self.refresh_all().await;
                        }
                        Err(e) => self.status_banner = format!("Panic rejected: {e}"),
                    }
                }
                _ => self.modal = Some(modal),
            },
        }
    }

    fn current_list_len(&self) -> usize {
        match self.active_tab {
            TuiTab::Clients => self.clients.len(),
            TuiTab::Policies => self.policies.len(),
            TuiTab::Audit => self.audits.len(),
            TuiTab::BeaconsWatchdog => self.beacons.len(),
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_core::{appliance::DEFAULT_AUDIT_MAX_ENTRIES, audit::MemoryAuditSink};
    use lanlock_server::{
        appliance::{init_appliance, InitApplianceRequest},
        management::LocalManagementService,
        ServerRuntimeState,
    };
    use ratatui::{backend::TestBackend, Terminal};

    #[tokio::test]
    async fn headless_tui_renders_80x24_login_and_all_7_tabs_without_watchdog_reset() {
        let tmp = tempfile::tempdir().unwrap();
        let loaded = init_appliance(
            tmp.path(),
            InitApplianceRequest {
                server_id: "tui-unit-1".to_string(),
                admin_username: "admin".to_string(),
                admin_password: Zeroizing::new("Strong-Tui-Password-99!".to_string()),
                custom_tls_cert_pem: None,
                custom_tls_key_pem: None,
                tls_sans: vec!["127.0.0.1".to_string()],
                session_security: Default::default(),
                audit_max_entries: DEFAULT_AUDIT_MAX_ENTRIES,
                force: true,
            },
        )
        .unwrap();
        let store =
            Arc::new(lanlock_core::store::SqliteServerStore::open(&loaded.paths.db_path).unwrap());
        let state = Arc::new(
            ServerRuntimeState::new(
                loaded.meta.server_id.clone(),
                loaded.server_sk,
                loaded.storage_key,
                store,
                Arc::new(MemoryAuditSink::new()),
            )
            .with_appliance_context(
                loaded.paths,
                loaded.tls_cert_pem,
                loaded.tls_key_pem,
                None,
            ),
        );
        let svc: Arc<dyn ServerManagementService> = Arc::new(LocalManagementService::new(state));
        let mut app = TuiApp::new(svc, "local-direct".to_string());

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();

        // Render unauthenticated login view with masked password
        app.password_input = Zeroizing::new("Strong-Tui-Password-99!".to_string());
        terminal.draw(|f| crate::ui::render(f, &app)).unwrap();
        let screen = format!("{:?}", terminal.backend().buffer());
        assert!(!screen.contains("Strong-Tui-Password-99!"));

        assert!(app.submit_login().await);
        assert!(app.authenticated);

        for tab in TuiTab::ALL {
            app.active_tab = tab;
            terminal.draw(|f| crate::ui::render(f, &app)).unwrap();
            let buf = format!("{:?}", terminal.backend().buffer());
            assert!(!buf.contains("Reset Watchdog"));
        }
    }
}
