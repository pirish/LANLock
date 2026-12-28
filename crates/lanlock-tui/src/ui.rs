//! Responsive 80x24 `ratatui` renderer for `lanlock-tui` (`US2`, `FR-047`, `SC-021`).

use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Tabs, Wrap},
    Frame,
};

use crate::app::{LoginField, TuiApp, TuiModal, TuiTab};

pub fn render(f: &mut Frame<'_>, app: &TuiApp) {
    let area = f.area();
    if !app.authenticated {
        render_login(f, area, app);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(area);

    let titles: Vec<Line<'_>> = TuiTab::ALL
        .iter()
        .map(|t| Line::from(Span::raw(t.title())))
        .collect();
    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" LAN Lock Server TUI [{}] ", app.mode_label)),
        )
        .select(app.active_tab as usize)
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, chunks[0]);

    match app.active_tab {
        TuiTab::Dashboard => render_dashboard(f, chunks[1], app),
        TuiTab::Clients => render_clients(f, chunks[1], app),
        TuiTab::Policies => render_policies(f, chunks[1], app),
        TuiTab::Audit => render_audit(f, chunks[1], app),
        TuiTab::BeaconsWatchdog => render_beacons_watchdog(f, chunks[1], app),
        TuiTab::BackupExport => render_backup_export(f, chunks[1], app),
        TuiTab::Panic => render_panic(f, chunks[1], app),
    }

    let footer = Paragraph::new(app.status_banner.as_str())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Status (1-7/Tab: nav, r: refresh, ?: help, q: quit) "),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(footer, chunks[2]);

    if let Some(ref modal) = app.modal {
        render_modal(f, area, modal);
    }
}

fn render_login(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let box_area = centered_rect(70, 55, area);
    let masked_pw = "*".repeat(app.password_input.len());
    let masked_totp = "*".repeat(app.totp_input.len());

    let u_mark = if app.login_field == LoginField::Username {
        "> "
    } else {
        "  "
    };
    let p_mark = if app.login_field == LoginField::Password {
        "> "
    } else {
        "  "
    };
    let t_mark = if app.login_field == LoginField::Totp {
        "> "
    } else {
        "  "
    };

    let lines = vec![
        Line::from(format!("Connection: {}", app.mode_label)),
        Line::from(""),
        Line::from(format!("{u_mark}Username : {}", app.username)),
        Line::from(format!("{p_mark}Password : {masked_pw}")),
        Line::from(format!("{t_mark}TOTP 2FA : {masked_totp} (optional)")),
        Line::from(""),
        Line::from(Span::styled(
            app.status_banner.as_str(),
            Style::default().fg(Color::Yellow),
        )),
        Line::from("Tab: next field | Enter: login | Esc: quit"),
    ];
    let widget = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" LAN Lock Administrator Sign-In "),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(Clear, box_area);
    f.render_widget(widget, box_area);
}

fn render_dashboard(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let text = if let Some(ref s) = app.snapshot {
        let wd_state = s.watchdog.state.as_deref().unwrap_or(if s.watchdog.paired {
            "UNKNOWN"
        } else {
            "UNPAIRED"
        });
        let wd_rem = s
            .watchdog
            .remaining_secs
            .map(|r| format!("{r}s"))
            .unwrap_or_else(|| "-".to_string());
        let wd_last = s.watchdog.last_verified_utc.as_deref().unwrap_or("never");
        vec![
            Line::from(format!(
                "Server ID : {}   PK: {}...",
                s.server_id,
                &s.server_ed25519_pk_hex[..16.min(s.server_ed25519_pk_hex.len())]
            )),
            Line::from(format!(
                "Clients   : total={} active={} locked_out={} revoked={}",
                s.total_clients, s.active_clients, s.locked_out_clients, s.revoked_clients
            )),
            Line::from(format!(
                "Beacons   : {} configured   Active Panics: {}   Audit Chain: {}",
                s.beacons.len(),
                s.active_panics.len(),
                if s.audit_chain_valid { "VALID" } else { "INVALID!" }
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Verification Watchdog (Read-Only)",
                Style::default().add_modifier(Modifier::BOLD),
            )),
            Line::from(format!(
                "  Paired: {} | State: {} | Remaining: {} | Last Verified: {}",
                s.watchdog.paired, wd_state, wd_rem, wd_last
            )),
            Line::from("  Note: Watchdog reset/snooze is intentionally isolated to the off-site Watchdog host."),
        ]
    } else {
        vec![Line::from("Loading server snapshot...")]
    };
    let p = Paragraph::new(text)
        .block(Block::default().borders(Borders::ALL).title(" Dashboard "))
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn render_clients(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let items: Vec<ListItem<'_>> = app
        .clients
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let prefix = if i == app.selected_index { "> " } else { "  " };
            ListItem::new(format!(
                "{prefix}{} [{}] status={:?} strikes={} epoch={}",
                c.display_name, c.client_id, c.status, c.strike_count, c.share_epoch
            ))
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Clients (t: issue token, l: lock out, a: re-enable) "),
    );
    f.render_widget(list, area);
}

fn render_policies(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let items: Vec<ListItem<'_>> = app
        .policies
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let prefix = if i == app.selected_index { "> " } else { "  " };
            ListItem::new(format!(
                "{prefix}{} [{}] beacon_m={}/{} lockout={} duress={:?}",
                p.name,
                p.policy_id,
                p.beacon_threshold_m,
                p.beacon_total_n,
                p.lockout_threshold,
                p.duress_config.effective_mode()
            ))
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Attestation & Duress Policies "),
    );
    f.render_widget(list, area);
}

fn render_audit(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let items: Vec<ListItem<'_>> = app
        .audits
        .iter()
        .enumerate()
        .map(|(i, ev)| {
            let prefix = if i == app.selected_index { "> " } else { "  " };
            let detail = ev.trigger_source.as_deref().unwrap_or("");
            ListItem::new(format!(
                "{prefix}#{} {:?} rc={} client={:?} {}",
                ev.seq, ev.outcome, ev.reason_code, ev.client_id, detail
            ))
        })
        .collect();
    let chain = if app.audit_chain_valid {
        "CHAIN OK"
    } else {
        "CHAIN TAMPERED"
    };
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Tamper-Evident Audit Log ({chain}) ")),
    );
    f.render_widget(list, area);
}

fn render_beacons_watchdog(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let mut lines = vec![Line::from(
        "Configured Off-Site Beacons (press 'p' to probe health):",
    )];
    for b in &app.beacons {
        let health = app
            .beacon_health
            .iter()
            .find(|h| h.beacon_id == b.beacon_id)
            .map(|h| format!(" -> {}", h.status_detail))
            .unwrap_or_default();
        lines.push(Line::from(format!(
            "  - {} ({}){}",
            b.beacon_id, b.exchange_url, health
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Watchdog Pairing (Read-Only Status):"));
    if let Some(ref s) = app.snapshot {
        lines.push(Line::from(format!(
            "  paired={} state={:?} remaining={:?}s",
            s.watchdog.paired, s.watchdog.state, s.watchdog.remaining_secs
        )));
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Beacons & Watchdog "),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn render_backup_export(f: &mut Frame<'_>, area: Rect, _app: &TuiApp) {
    let lines = vec![
        Line::from("Encrypted Disaster-Recovery & Companion Exports:"),
        Line::from(""),
        Line::from("  [b] Export encrypted Pi Zero appliance backup (.llbak)"),
        Line::from("  [e] Export encrypted ESP32 MicroPython companion bundle (.llesp32)"),
        Line::from(""),
        Line::from("All passphrases are masked, stored in Zeroizing buffers, and never written to scrollback."),
    ];
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Backup & ESP32 Export "),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn render_panic(f: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let active_count = app
        .snapshot
        .as_ref()
        .map(|s| s.active_panics.len())
        .unwrap_or(0);
    let mut lines = vec![
        Line::from(format!("Active Armed Panic Scopes: {active_count}")),
        Line::from(""),
        Line::from("  [Shift+P] Arm GLOBAL panic (requires typing 'CONFIRM PANIC')"),
        Line::from("  [Shift+C] Clear GLOBAL panic"),
    ];
    if let Some(ref s) = app.snapshot {
        for p in &s.active_panics {
            lines.push(Line::from(format!(
                "  ARMED: {} (reason: {}, by: {})",
                p.scope_key, p.reason, p.triggered_by
            )));
        }
    }
    let p = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Emergency Panic Control "),
        )
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn render_modal(f: &mut Frame<'_>, area: Rect, modal: &TuiModal) {
    let box_area = centered_rect(76, 55, area);
    f.render_widget(Clear, box_area);
    let (title, lines) = match modal {
        TuiModal::IssueToken { token, descriptor } => (
            " Issued Enrollment Token (Enter/Esc to close) ",
            vec![
                Line::from(format!("Token      : {token}")),
                Line::from(format!("Descriptor : {descriptor}")),
            ],
        ),
        TuiModal::BackupExport {
            export_esp32,
            output_path,
            passphrase,
            editing_path,
        } => {
            let kind = if *export_esp32 {
                "ESP32 Bundle (.llesp32)"
            } else {
                "Server Backup (.llbak)"
            };
            let mask = "*".repeat(passphrase.len());
            let pm = if *editing_path { "> " } else { "  " };
            let km = if !*editing_path { "> " } else { "  " };
            (
                " Encrypted Export (Tab: switch, Enter: export, Esc: cancel) ",
                vec![
                    Line::from(format!("Format     : {kind}")),
                    Line::from(format!("{pm}Output Path: {output_path}")),
                    Line::from(format!("{km}Passphrase : {mask} (>= 12 chars)")),
                ],
            )
        }
        TuiModal::PanicConfirm {
            reason,
            confirmation,
            editing_reason,
        } => {
            let rm = if *editing_reason { "> " } else { "  " };
            let cm = if !*editing_reason { "> " } else { "  " };
            (
                " Confirm Global Panic (Tab: switch, Enter: arm, Esc: cancel) ",
                vec![
                    Line::from(format!("{rm}Reason : {reason}")),
                    Line::from(format!("{cm}Type 'CONFIRM PANIC': {confirmation}")),
                ],
            )
        }
        TuiModal::Help => (
            " Keyboard Help (Enter/Esc to close) ",
            vec![
                Line::from("1-7 / Tab / Shift+Tab : Switch management views"),
                Line::from("Up/Down or j/k        : Move list cursor"),
                Line::from("r                     : Refresh server state"),
                Line::from("Clients tab           : t=issue token, l=lock out, a=re-enable"),
                Line::from("Beacons tab           : p=probe off-site beacon health"),
                Line::from("Backup tab            : b=export .llbak, e=export .llesp32"),
                Line::from("Panic tab             : P=arm panic, C=clear panic"),
                Line::from("q / Ctrl+C            : Cleanly exit and restore screen"),
            ],
        ),
    };
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: true });
    f.render_widget(p, box_area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
