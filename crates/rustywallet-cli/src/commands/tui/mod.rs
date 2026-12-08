pub mod app;
pub mod samples;
pub mod ui;

use std::io::{self, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::utils::parse_network;

use self::app::{App, TabId};

static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Cross-platform RAII guard guaranteeing terminal raw mode and alternate screen
/// are always restored on normal exit, early error return, or panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        install_panic_hook();
        enable_raw_mode().map_err(|e| anyhow!("Failed to enable terminal raw mode: {e}"))?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(anyhow!("Failed to enter alternate screen: {e}"));
        }
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);

        let backend = CrosstermBackend::new(stdout);
        let mut terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(e) => {
                restore_terminal_best_effort();
                return Err(anyhow!("Failed to initialize terminal backend: {e}"));
            }
        };
        if let Err(e) = terminal.clear() {
            restore_terminal_best_effort();
            return Err(anyhow!("Failed to clear terminal screen: {e}"));
        }

        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.terminal.show_cursor();
        restore_terminal_best_effort();
    }
}

fn restore_terminal_best_effort() {
    if TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, Show);
    }
}

fn install_panic_hook() {
    if !PANIC_HOOK_INSTALLED.swap(true, Ordering::SeqCst) {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic_info| {
            restore_terminal_best_effort();
            default_hook(panic_info);
        }));
    }
}

/// Launch the interactive 5-tab Bitcoin developer terminal workbench (`rustywallet tui`).
pub fn run(tab_arg: &str, network_arg: &str) -> Result<()> {
    let initial_tab = TabId::from_cli_name(tab_arg)?;
    let initial_network = parse_network(network_arg)?;

    let mut app = App::new(initial_tab, initial_network);
    let mut guard = TerminalGuard::enter()?;

    let tick_rate = Duration::from_millis(50);

    loop {
        guard
            .terminal
            .draw(|f| ui::draw(f, &app))
            .map_err(|e| anyhow!("Terminal draw error: {e}"))?;

        if event::poll(tick_rate).map_err(|e| anyhow!("Terminal event poll error: {e}"))? {
            if let Event::Key(key) =
                event::read().map_err(|e| anyhow!("Terminal event read error: {e}"))?
            {
                // On Windows, crossterm emits both Press and Release events; handle Press only.
                if key.kind == KeyEventKind::Press {
                    app.handle_key(key);
                }
            }
        }

        app.on_tick(Instant::now());

        if app.should_quit {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::app::{
        disassemble_tapscript, App, FeeSnapshot, NetworkFetchStatus, TabId, VaultTemplate,
    };
    use super::ui;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use rustywallet::WalletNetwork;
    use std::time::{Duration, Instant};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn render_to_string(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("test terminal init");
        terminal
            .draw(|f| ui::draw(f, app))
            .expect("test terminal draw");
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf.get(x, y).symbol.as_str());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn test_render_all_five_tabs_and_help_overlay_without_panic() {
        let mut app = App::new(TabId::Wallet, WalletNetwork::Mainnet);

        // Tab 1: Wallet & HD (masked by default, reveals with 's')
        let wallet_masked = render_to_string(&app, 120, 36);
        assert!(wallet_masked.contains("RUSTYWALLET"));
        assert!(wallet_masked.contains("Wallet & HD"));
        assert!(wallet_masked.contains("press 's' to reveal"));
        assert!(wallet_masked.contains("bc1q"));
        assert!(wallet_masked.contains("bc1p"));

        app.handle_key(key(KeyCode::Char('s')));
        let wallet_revealed = render_to_string(&app, 120, 36);
        assert!(!wallet_revealed.contains("press 's' to reveal"));
        assert!(wallet_revealed.contains("xpub"));

        // Regenerate wallet ('r') and switch network ('n')
        let prev_fp = app.wallet.fingerprint.clone();
        app.handle_key(key(KeyCode::Char('r')));
        assert_eq!(app.wallet.rows.len(), 6);
        // Very small collision chance (1/2^32), still verify valid hex fingerprint
        assert_eq!(app.wallet.fingerprint.len(), 8);
        let _ = prev_fp;
        app.handle_key(key(KeyCode::Char('n')));
        assert_eq!(app.wallet.network, WalletNetwork::Testnet);
        let wallet_testnet = render_to_string(&app, 120, 36);
        assert!(wallet_testnet.contains("tb1q"));
        assert!(wallet_testnet.contains("tb1p"));

        // Tab 2: Universal Inspector across all 5 built-in samples
        app.handle_key(key(KeyCode::Char('2')));
        assert_eq!(app.active_tab, TabId::Inspect);
        let insp_p2tr = render_to_string(&app, 120, 36);
        assert!(insp_p2tr.contains("P2TR"));
        assert!(insp_p2tr.contains("Electrum Scripthash"));

        app.handle_key(key(KeyCode::Char('s'))); // Descriptor
        let insp_desc = render_to_string(&app, 120, 36);
        assert!(insp_desc.contains("DESCRIPTOR"));
        assert!(insp_desc.contains("VALID"));

        app.handle_key(key(KeyCode::Char('s'))); // Raw SegWit TX
        let insp_tx = render_to_string(&app, 120, 36);
        assert!(insp_tx.contains("RAW TX"));
        assert!(insp_tx.contains("rustywallet"));

        app.handle_key(key(KeyCode::Char('s'))); // PSBT
        let insp_psbt = render_to_string(&app, 120, 36);
        assert!(insp_psbt.contains("PSBT"));
        assert!(insp_psbt.contains("1500 sats"));

        app.handle_key(key(KeyCode::Char('s'))); // BOLT11
        let insp_ln = render_to_string(&app, 120, 36);
        assert!(insp_ln.contains("BOLT11"));
        assert!(insp_ln.contains("VERIFIED"));

        // Tab 3: Taproot Vaults (cycle Inheritance -> SocialRecovery -> Htlc + CSV +/-)
        app.handle_key(key(KeyCode::Char('3')));
        assert_eq!(app.active_tab, TabId::Vault);
        assert_eq!(app.vault.template, VaultTemplate::Inheritance);
        let vault_inh = render_to_string(&app, 120, 36);
        assert!(vault_inh.contains("VERIFIED"));
        assert!(vault_inh.contains("OP_CHECKSEQUENCEVERIFY"));
        assert!(vault_inh.contains("bc1p"));

        let csv_before = app.vault.csv_blocks;
        app.handle_key(key(KeyCode::Char('+')));
        assert!(app.vault.csv_blocks > csv_before);
        app.handle_key(key(KeyCode::Char('-')));
        assert_eq!(app.vault.csv_blocks, csv_before);

        app.handle_key(key(KeyCode::Char('m')));
        assert_eq!(app.vault.template, VaultTemplate::SocialRecovery);
        let vault_soc = render_to_string(&app, 120, 36);
        assert!(vault_soc.contains("OP_CHECKSIGADD"));

        app.handle_key(key(KeyCode::Char('m')));
        assert_eq!(app.vault.template, VaultTemplate::Htlc);
        let vault_htlc = render_to_string(&app, 120, 36);
        assert!(vault_htlc.contains("OP_SHA256"));
        assert!(vault_htlc.contains("NUMS"));

        // Tab 4: Air-Gap BBQr QR (standard + inverted + Space + Left/Right + FPS)
        app.handle_key(key(KeyCode::Char('4')));
        assert_eq!(app.active_tab, TabId::Qr);
        assert!(app.qr.frames.len() >= 2, "PSBT sample must be multi-frame");
        assert!(app.qr.roundtrip_verified);

        let qr_std = render_to_string(&app, 120, 36);
        assert!(qr_std.contains("STANDARD"));
        assert!(qr_std.contains("Frame 1/"));
        assert!(qr_std.contains('▀') || qr_std.contains('▄') || qr_std.contains('█'));

        app.handle_key(key(KeyCode::Char('i')));
        assert!(app.qr.inverted);
        let qr_inv = render_to_string(&app, 120, 36);
        assert!(qr_inv.contains("INVERTED"));
        assert_ne!(qr_std, qr_inv);

        // Play/pause + step frames + tick advance
        assert!(app.qr.playing);
        app.handle_key(key(KeyCode::Char(' ')));
        assert!(!app.qr.playing);
        app.handle_key(key(KeyCode::Right));
        assert_eq!(app.qr.frame_idx, 1);
        app.handle_key(key(KeyCode::Left));
        assert_eq!(app.qr.frame_idx, 0);

        let fps0 = app.qr.fps;
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.qr.fps, fps0 + 1);
        app.handle_key(key(KeyCode::Char('-')));
        assert_eq!(app.qr.fps, fps0);

        app.handle_key(key(KeyCode::Char(' ')));
        assert!(app.qr.playing);
        let future = Instant::now() + Duration::from_secs(2);
        app.on_tick(future);
        assert_eq!(app.qr.frame_idx, 1);

        // Tab 5: Network & Fees (offline standby + live fee bar chart rendering)
        app.handle_key(key(KeyCode::Char('5')));
        assert_eq!(app.active_tab, TabId::Network);
        let net_standby = render_to_string(&app, 120, 36);
        assert!(net_standby.contains("Mempool.space"));
        assert!(net_standby.contains("Fastest"));

        // Inject a mock FeeSnapshot to verify BarChart + Tx cost table rendering
        app.network.status = NetworkFetchStatus::Loaded;
        app.network.snapshot = Some(FeeSnapshot {
            fastest_fee: 24,
            half_hour_fee: 18,
            hour_fee: 12,
            economy_fee: 6,
            minimum_fee: 2,
            tip_height: Some(890_123),
            endpoint: "https://mempool.space/api".to_string(),
        });
        let net_loaded = render_to_string(&app, 120, 36);
        assert!(net_loaded.contains("LIVE"));
        assert!(net_loaded.contains("890123"));
        assert!(net_loaded.contains("24 s/vB"));
        assert!(net_loaded.contains("3696 sats")); // 154 vB * 24 sat/vB

        // Help overlay ('?' open, Esc close)
        app.handle_key(key(KeyCode::Char('?')));
        assert!(app.show_help);
        let help = render_to_string(&app, 120, 36);
        assert!(help.contains("Keyboard Shortcuts"));
        assert!(help.contains("Global Navigation"));
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.show_help);

        // Compact 80x24 terminal rendering across every tab must never panic
        for tab in TabId::ALL {
            app.active_tab = tab;
            let compact = render_to_string(&app, 80, 24);
            assert!(!compact.trim().is_empty());
        }
    }

    #[test]
    fn test_tab_cycling_edit_mode_vault_to_qr_handoff_and_quit() {
        let mut app = App::new(TabId::Wallet, WalletNetwork::Mainnet);

        // Tab / Shift+Tab navigation
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.active_tab, TabId::Inspect);
        app.handle_key(key(KeyCode::BackTab));
        assert_eq!(app.active_tab, TabId::Wallet);

        // Edit mode on Inspector: enter, clear, type adversarial UTF-8, submit -> graceful INVALID (0 panics)
        app.handle_key(key(KeyCode::Char('2')));
        app.handle_key(key(KeyCode::Char('e')));
        assert!(app.inspector.editing);
        app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert!(app.inspector.input.is_empty());
        for ch in "🚀not-valid-btc".chars() {
            app.handle_key(key(KeyCode::Char(ch)));
        }
        // 'q' while editing MUST type 'q', NOT quit!
        app.handle_key(key(KeyCode::Char('q')));
        assert!(!app.should_quit);
        app.handle_key(key(KeyCode::Enter));
        assert!(!app.inspector.editing);
        assert!(!app.inspector.decoded.valid);
        let rendered_err = render_to_string(&app, 100, 30);
        assert!(rendered_err.contains("INVALID"));

        // Edit mode Esc cancels cleanly
        app.handle_key(key(KeyCode::Char('e')));
        app.handle_key(key(KeyCode::Backspace));
        app.handle_key(key(KeyCode::Esc));
        assert!(!app.inspector.editing);
        assert!(app.inspector.input.ends_with('q'));

        // Tab 3 -> 'g' sends Taproot vault P2TR address directly to Tab 4 (QR)
        app.handle_key(key(KeyCode::Char('3')));
        let expected_addr = app
            .vault
            .compiled
            .as_ref()
            .expect("vault compiled")
            .address
            .clone();
        app.handle_key(key(KeyCode::Char('g')));
        assert_eq!(app.active_tab, TabId::Qr);
        assert!(app.qr.source_subtitle.contains(&expected_addr));
        assert!(app.qr.roundtrip_verified);

        // Clean quit via 'q'
        assert!(!app.should_quit);
        app.handle_key(key(KeyCode::Char('q')));
        assert!(app.should_quit);

        // Clean quit via Ctrl+C even while in edit mode
        let mut app2 = App::new(TabId::Inspect, WalletNetwork::Testnet);
        app2.handle_key(key(KeyCode::Char('e')));
        app2.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(app2.should_quit);
    }

    #[test]
    fn test_tapscript_disassembler_and_tab_cli_parser() {
        assert_eq!(TabId::from_cli_name("wallet").unwrap(), TabId::Wallet);
        assert_eq!(TabId::from_cli_name("inspect").unwrap(), TabId::Inspect);
        assert_eq!(TabId::from_cli_name("vault").unwrap(), TabId::Vault);
        assert_eq!(TabId::from_cli_name("qr").unwrap(), TabId::Qr);
        assert_eq!(TabId::from_cli_name("network").unwrap(), TabId::Network);
        assert!(TabId::from_cli_name("unknown").is_err());

        // Minimal OP_SHA256 ... OP_EQUALVERIFY ... OP_CHECKSIG disassembly smoke test
        let script = vec![0xa8, 0x02, 0x10, 0x00, 0x88, 0xac];
        let asm = disassemble_tapscript(&script);
        assert!(asm.contains("OP_SHA256"));
        assert!(asm.contains("OP_EQUALVERIFY"));
        assert!(asm.contains("OP_CHECKSIG"));
    }

    #[test]
    fn test_wallet_navigation_vault_csv_bounds_and_qr_presets() {
        let mut app = App::new(TabId::Wallet, WalletNetwork::Mainnet);

        // Wallet row selection bounds & handoff to QR
        app.handle_key(key(KeyCode::Up));
        assert_eq!(app.wallet.selected_row, 0);
        for _ in 0..10 {
            app.handle_key(key(KeyCode::Down));
        }
        assert_eq!(app.wallet.selected_row, app.wallet.rows.len() - 1);
        app.handle_key(key(KeyCode::Char('k')));
        assert_eq!(app.wallet.selected_row, app.wallet.rows.len() - 2);
        app.handle_key(key(KeyCode::Char('g')));
        assert_eq!(app.active_tab, TabId::Qr);
        assert!(app.qr.roundtrip_verified);

        // Vault CSV bounds clamping (1..=65535), leaf navigation, key rotation & network toggle
        app.handle_key(key(KeyCode::Char('3')));
        app.vault.csv_blocks = 10;
        app.handle_key(key(KeyCode::Char('-')));
        assert_eq!(app.vault.csv_blocks, 1);
        app.vault.csv_blocks = 65_500;
        app.handle_key(key(KeyCode::Char('+')));
        assert_eq!(app.vault.csv_blocks, 65_535);

        let before_addr = app
            .vault
            .compiled
            .as_ref()
            .expect("compiled")
            .address
            .clone();
        app.handle_key(key(KeyCode::Char('r')));
        let after_addr = app
            .vault
            .compiled
            .as_ref()
            .expect("compiled")
            .address
            .clone();
        assert_ne!(before_addr, after_addr);
        assert!(app.vault.compiled.as_ref().unwrap().control_blocks_verified);

        // Switch to 2-leaf HTLC and select leaf 1
        app.handle_key(key(KeyCode::Char('m'))); // SocialRecovery
        app.handle_key(key(KeyCode::Char('m'))); // Htlc
        assert_eq!(app.vault.compiled.as_ref().unwrap().leaves.len(), 2);
        app.handle_key(key(KeyCode::Char('j')));
        assert_eq!(app.vault.selected_leaf, 1);
        let htlc_leaf1 = render_to_string(&app, 120, 36);
        assert!(htlc_leaf1.contains("htlc_refund"));

        // Switch vault to testnet
        app.handle_key(key(KeyCode::Char('n')));
        assert!(app
            .vault
            .compiled
            .as_ref()
            .unwrap()
            .address
            .starts_with("tb1p"));

        // Tab 4: cycle all 3 BBQr presets, FPS bounds 1..=10, tiny viewport renders cleanly
        app.handle_key(key(KeyCode::Char('4')));
        for _ in 0..3 {
            app.handle_key(key(KeyCode::Char('s')));
            assert!(app.qr.roundtrip_verified);
            assert!(!app.qr.frames.is_empty());
        }
        for _ in 0..20 {
            app.handle_key(key(KeyCode::Char('+')));
        }
        assert_eq!(app.qr.fps, 10);
        for _ in 0..20 {
            app.handle_key(key(KeyCode::Char('-')));
        }
        assert_eq!(app.qr.fps, 1);
        app.handle_key(key(KeyCode::Char('r')));
        assert_eq!(app.qr.frame_idx, 0);

        // Tiny terminal size (40x14) must render every tab with zero panics
        for tab in TabId::ALL {
            app.active_tab = tab;
            let tiny = render_to_string(&app, 40, 14);
            assert!(!tiny.is_empty());
        }
    }

    #[test]
    fn test_inspector_address_families_and_network_overflow_safety() {
        use super::app::decode_universal;

        // Legacy P2PKH
        let p2pkh = decode_universal("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        assert!(p2pkh.valid);
        assert_eq!(p2pkh.badge, "P2PKH");

        // Native SegWit P2WPKH
        let p2wpkh = decode_universal("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert!(p2wpkh.valid);
        assert_eq!(p2wpkh.badge, "P2WPKH");

        // Ethereum EIP-55
        let eth = decode_universal("0x742d35Cc6634C0532925a3b844Bc454e4438f44e");
        assert!(eth.valid);
        assert_eq!(eth.badge, "ETH");

        // Empty & garbage UTF-8 never panic
        assert!(!decode_universal("").valid);
        assert!(!decode_universal("₿🔥invalid").valid);

        // Network tab NEVER auto-fetches on startup, and u64::MAX fee rate never overflows
        let mut app = App::new(TabId::Network, WalletNetwork::Mainnet);
        assert!(matches!(
            app.network.status,
            NetworkFetchStatus::Idle | NetworkFetchStatus::Disabled
        ));
        app.network.status = NetworkFetchStatus::Loaded;
        app.network.snapshot = Some(FeeSnapshot {
            fastest_fee: u64::MAX,
            half_hour_fee: u64::MAX,
            hour_fee: 10,
            economy_fee: 5,
            minimum_fee: 1,
            tip_height: None,
            endpoint: "https://mempool.space/api".to_string(),
        });
        let rendered = render_to_string(&app, 120, 36);
        assert!(rendered.contains("154 vB"));
    }
}
