use std::{
    io::{self, Stdout},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use clap::Parser;
use crossterm::{
    event::{self, Event},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use lanlock_core::audit::JsonlFileAuditSink;
use lanlock_server::{
    appliance::load_appliance,
    management::{LocalManagementService, ServerManagementService},
    ServerRuntimeState,
};
use lanlock_tui::{app::TuiApp, ui, RemoteManagementService};
use ratatui::{backend::CrosstermBackend, Terminal};

#[derive(Parser)]
#[command(
    name = "lanlock-tui",
    about = "LAN Lock Server Terminal User Interface (local-direct default, optional remote HTTPS)"
)]
struct Cli {
    /// Local appliance data directory (default mode; works over SSH/serial with Web UI disabled).
    #[arg(long, default_value = "/var/lib/lanlock-server")]
    data_dir: PathBuf,
    /// Optional remote LAN Lock HTTPS Web UI URL (switches to RemoteManagementService).
    #[arg(long)]
    remote_url: Option<String>,
    /// Required/recommended leaf TLS certificate SHA-256 fingerprint (64-hex) for --remote-url.
    #[arg(long)]
    server_fingerprint: Option<String>,
    /// Optional custom CA bundle PEM path for --remote-url.
    #[arg(long)]
    ca_bundle: Option<PathBuf>,
}

/// RAII guard restoring raw mode and leaving the alternate screen on normal exit or panic
/// so sensitive tokens and audit output never remain in terminal scrollback (`FR-047`).
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let (svc, mode_label): (Arc<dyn ServerManagementService>, String) =
        if let Some(url) = cli.remote_url {
            match RemoteManagementService::new(
                url.clone(),
                cli.server_fingerprint,
                cli.ca_bundle.as_deref(),
            ) {
                Ok(r) => (Arc::new(r), format!("remote:{url}")),
                Err(e) => {
                    eprintln!("lanlock-tui: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            let loaded = match load_appliance(&cli.data_dir) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!(
                        "lanlock-tui: failed opening local appliance at {}: {e}",
                        cli.data_dir.display()
                    );
                    return ExitCode::FAILURE;
                }
            };
            let audit_sink: Arc<dyn lanlock_core::audit::AuditSink> = Arc::new(
                JsonlFileAuditSink::new(loaded.paths.audit_jsonl_path.clone()),
            );
            let store = match lanlock_core::store::SqliteServerStore::open(&loaded.paths.db_path) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    eprintln!("lanlock-tui: failed opening SQLite store: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let state = Arc::new(
                ServerRuntimeState::new(
                    loaded.meta.server_id.clone(),
                    loaded.server_sk,
                    loaded.storage_key,
                    store,
                    audit_sink,
                )
                .with_appliance_context(
                    loaded.paths,
                    loaded.tls_cert_pem,
                    loaded.tls_key_pem,
                    None,
                ),
            );
            (
                Arc::new(LocalManagementService::new(state)),
                format!("local:{}", cli.data_dir.display()),
            )
        };

    let mut guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("lanlock-tui: failed initializing terminal: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut app = TuiApp::new(svc, mode_label);
    loop {
        if let Err(e) = guard.terminal.draw(|f| ui::render(f, &app)) {
            eprintln!("lanlock-tui: draw error: {e}");
            return ExitCode::FAILURE;
        }
        if app.should_quit {
            break;
        }
        if event::poll(Duration::from_millis(200)).unwrap_or(false) {
            if let Ok(Event::Key(key)) = event::read() {
                app.handle_key(key).await;
            }
        }
    }
    ExitCode::SUCCESS
}
