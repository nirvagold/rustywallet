use ratatui::backend::Backend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Block, BorderType, Borders, Cell, Clear, Gauge, Paragraph, Row, Table,
    Tabs, Wrap,
};
use ratatui::Frame;
use rustywallet::WalletNetwork;

use super::app::{
    format_blocks_duration, truncate_chars, App, NetworkFetchStatus, TabId, VaultTemplate,
};

const AMBER: Color = Color::Rgb(247, 147, 26);
const AMBER_SOFT: Color = Color::Rgb(255, 184, 77);
const TEXT: Color = Color::Rgb(230, 237, 243);
const MUTED: Color = Color::Rgb(139, 148, 158);
const BORDER: Color = Color::Rgb(56, 66, 82);
const CYAN: Color = Color::Rgb(88, 166, 255);
const GREEN: Color = Color::Rgb(63, 185, 80);
const YELLOW: Color = Color::Rgb(227, 179, 65);
const RED: Color = Color::Rgb(248, 81, 73);
const ROW_HL_BG: Color = Color::Rgb(28, 35, 48);

const SPINNER_FRAMES: [&str; 8] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"];

/// Render the entire `rustywallet tui` frame.
pub fn draw<B: Backend>(f: &mut Frame<'_, B>, app: &App) {
    let area = f.size();

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(2),
        ])
        .split(area);

    render_header_and_tabs(f, app, outer[0]);

    match app.active_tab {
        TabId::Wallet => render_wallet_tab(f, app, outer[1]),
        TabId::Inspect => render_inspector_tab(f, app, outer[1]),
        TabId::Vault => render_vault_tab(f, app, outer[1]),
        TabId::Qr => render_qr_tab(f, app, outer[1]),
        TabId::Network => render_network_tab(f, app, outer[1]),
    }

    render_footer(f, app, outer[2]);

    if app.show_help {
        render_help_overlay(f, area);
    }
}

fn render_header_and_tabs<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(2)])
        .split(area);

    let active_net = match app.active_tab {
        TabId::Wallet => Some(app.wallet.network),
        TabId::Vault => Some(app.vault.network),
        TabId::Network => Some(app.network.network),
        _ => None,
    };

    let mut header_spans = vec![
        Span::styled(
            " ₿ RUSTYWALLET ",
            Style::default()
                .fg(Color::Black)
                .bg(AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" v{} ", env!("CARGO_PKG_VERSION")),
            Style::default().fg(MUTED),
        ),
        Span::styled("│ ", Style::default().fg(BORDER)),
        Span::styled(
            "BITCOIN WORKBENCH",
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ),
    ];

    if let Some(net) = active_net {
        let (label, color) = match net {
            WalletNetwork::Mainnet => ("MAINNET", GREEN),
            WalletNetwork::Testnet => ("TESTNET", YELLOW),
        };
        header_spans.push(Span::styled("  ", Style::default()));
        header_spans.push(Span::styled(
            format!(" {label} "),
            Style::default()
                .fg(Color::Black)
                .bg(color)
                .add_modifier(Modifier::BOLD),
        ));
    }

    header_spans.push(Span::styled("  ", Style::default()));
    header_spans.push(Span::styled(
        "OFFLINE-FIRST",
        Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
    ));

    let header = Paragraph::new(Line::from(header_spans));
    f.render_widget(header, chunks[0]);

    let titles: Vec<Line<'_>> = TabId::ALL
        .iter()
        .map(|tab| {
            let style = if *tab == app.active_tab {
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(MUTED)
            };
            Line::from(Span::styled(tab.title(), style))
        })
        .collect();

    let tabs = Tabs::new(titles)
        .select(app.active_tab.index())
        .divider(Span::styled(" │ ", Style::default().fg(BORDER)))
        .highlight_style(
            Style::default()
                .fg(AMBER)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
        )
        .block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(BORDER)),
        );
    f.render_widget(tabs, chunks[1]);
}

fn render_wallet_tab<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Min(7),
            Constraint::Length(5),
        ])
        .split(area);

    let w = &app.wallet;
    let mnemonic_display = if w.secrets_visible {
        w.mnemonic.as_str().to_string()
    } else {
        "•••• •••• •••• •••• •••• •••• •••• •••• •••• •••• •••• ••••  [press 's' to reveal]"
            .to_string()
    };
    let xpub_display = if w.secrets_visible {
        w.account_xpub_bip86.clone()
    } else {
        format!(
            "{}••••••••••••••••••••••••••••••••  [masked]",
            truncate_chars(&w.account_xpub_bip86, 12)
        )
    };
    let desc_display = if w.secrets_visible {
        w.descriptor_bip86.clone()
    } else {
        "tr([••••••••/86'/0'/0']xpub••••••••/0/*)#••••••••  [masked]".to_string()
    };

    let mut summary_lines = vec![
        Line::from(vec![
            Span::styled("Network: ", Style::default().fg(MUTED)),
            Span::styled(
                w.network.to_string(),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Fingerprint: ", Style::default().fg(MUTED)),
            Span::styled(
                &w.fingerprint,
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "   Ephemeral session wallet (zeroized on exit, never written to disk)",
                Style::default().fg(MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("BIP39 (12w): ", Style::default().fg(MUTED)),
            Span::styled(
                mnemonic_display,
                if w.secrets_visible {
                    Style::default().fg(AMBER_SOFT).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(MUTED)
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("BIP86 xpub:  ", Style::default().fg(MUTED)),
            Span::styled(xpub_display, Style::default().fg(CYAN)),
        ]),
        Line::from(vec![
            Span::styled("Descriptor:  ", Style::default().fg(MUTED)),
            Span::styled(desc_display, Style::default().fg(TEXT)),
        ]),
    ];

    if let Some(ref err) = w.error {
        summary_lines.push(Line::from(Span::styled(
            format!("Error: {err}"),
            Style::default().fg(RED).add_modifier(Modifier::BOLD),
        )));
    }

    let summary = Paragraph::new(summary_lines)
        .wrap(Wrap { trim: false })
        .block(panel_block(" Ephemeral BIP39 / HD Master Key ", true));
    f.render_widget(summary, chunks[0]);

    // Receive Addresses Table
    let header_cells = [
        "Idx",
        "BIP84 Native SegWit (P2WPKH)",
        "BIP86 Taproot (P2TR)",
        "BIP44 Legacy (P2PKH)",
    ]
    .into_iter()
    .map(|h| Cell::from(h).style(Style::default().fg(AMBER).add_modifier(Modifier::BOLD)));
    let header = Row::new(header_cells).height(1);

    let rows: Vec<Row<'_>> = w
        .rows
        .iter()
        .enumerate()
        .map(|(idx, row)| {
            let is_selected = idx == w.selected_row;
            let marker = if is_selected { "▶" } else { " " };
            let row_style = if is_selected {
                Style::default()
                    .bg(ROW_HL_BG)
                    .fg(TEXT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT)
            };
            Row::new(vec![
                Cell::from(format!("{marker} #{}", row.index))
                    .style(Style::default().fg(if is_selected { AMBER } else { MUTED })),
                Cell::from(row.segwit.as_str()).style(Style::default().fg(GREEN)),
                Cell::from(row.taproot.as_str()).style(Style::default().fg(CYAN)),
                Cell::from(row.legacy.as_str()).style(Style::default().fg(TEXT)),
            ])
            .style(row_style)
        })
        .collect();

    let table = Table::new(rows)
        .header(header)
        .widths(&[
            Constraint::Length(6),
            Constraint::Percentage(34),
            Constraint::Percentage(36),
            Constraint::Percentage(24),
        ])
        .column_spacing(1)
        .block(panel_block(
            " Live Receive Addresses (m/{84,86,44}'/{0,1}'/0'/0/i) ",
            false,
        ));
    f.render_widget(table, chunks[1]);

    // Selected index full-width detail card
    let detail_lines = if let Some(sel) = w.rows.get(w.selected_row) {
        let coin = w.network.coin_type();
        vec![
            Line::from(vec![
                Span::styled(
                    format!("BIP84 m/84'/{coin}'/0'/0/{}: ", sel.index),
                    Style::default().fg(MUTED),
                ),
                Span::styled(&sel.segwit, Style::default().fg(GREEN)),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("BIP86 m/86'/{coin}'/0'/0/{}: ", sel.index),
                    Style::default().fg(MUTED),
                ),
                Span::styled(
                    &sel.taproot,
                    Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    format!("BIP44 m/44'/{coin}'/0'/0/{}: ", sel.index),
                    Style::default().fg(MUTED),
                ),
                Span::styled(&sel.legacy, Style::default().fg(TEXT)),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            "No derived addresses available",
            Style::default().fg(MUTED),
        ))]
    };

    let detail = Paragraph::new(detail_lines).block(panel_block(
        " Selected Receive Address (press 'g' for BBQr QR) ",
        false,
    ));
    f.render_widget(detail, chunks[2]);
}

fn render_inspector_tab<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(8)])
        .split(area);

    let insp = &app.inspector;
    let input_title = if insp.editing {
        " Input Payload [EDITING — Enter: Decode · Ctrl+U: Clear · Esc: Cancel] ".to_string()
    } else {
        format!(
            " Input Payload [Sample {}/{}: {} — 's' Cycle · 'e' Edit] ",
            insp.sample_idx + 1,
            insp.samples.len().max(1),
            insp.current_sample_label()
        )
    };

    let display_input = if insp.editing {
        format!("{}▎", insp.input)
    } else {
        insp.input.clone()
    };

    let input_box = Paragraph::new(display_input)
        .style(Style::default().fg(if insp.editing { AMBER_SOFT } else { TEXT }))
        .wrap(Wrap { trim: false })
        .block(panel_block(&input_title, insp.editing));
    f.render_widget(input_box, chunks[0]);

    // Decoded Structured Output
    let dec = &insp.decoded;
    let mut lines: Vec<Line<'_>> = Vec::new();

    let (badge_bg, status_text) = if dec.valid {
        (GREEN, "VALID")
    } else {
        (RED, "INVALID")
    };

    lines.push(Line::from(vec![
        Span::styled(
            format!(" {} ", dec.badge),
            Style::default()
                .fg(Color::Black)
                .bg(AMBER)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            format!(" {status_text} "),
            Style::default()
                .fg(Color::Black)
                .bg(badge_bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        Span::styled(
            &dec.detected_type,
            Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
        ),
    ]));
    lines.push(Line::from(""));

    if let Some(ref err) = dec.error {
        lines.push(Line::from(vec![
            Span::styled(
                "Error: ",
                Style::default().fg(RED).add_modifier(Modifier::BOLD),
            ),
            Span::styled(err, Style::default().fg(RED)),
        ]));
        lines.push(Line::from(""));
    }

    for (k, v) in &dec.fields {
        let val_color = match k.as_str() {
            "TXID" | "Unsigned TXID" | "scriptPubKey" | "scriptPubKey [0]" | "Payment Hash" => CYAN,
            "Implied Fee" | "BIP380 Checksum" | "Amount" => AMBER_SOFT,
            "Signature" => GREEN,
            _ => TEXT,
        };
        lines.push(Line::from(vec![
            Span::styled(format!("  {k:<22} "), Style::default().fg(MUTED)),
            Span::styled(v, Style::default().fg(val_color)),
        ]));
    }

    if !dec.details.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "  Structured Entries:",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )));
        for item in &dec.details {
            lines.push(Line::from(Span::styled(
                format!("    {item}"),
                Style::default().fg(TEXT),
            )));
        }
    }

    let decoded_panel = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .scroll((insp.scroll, 0))
        .block(panel_block(
            " Decoded Cryptographic Breakdown (↑/↓ scroll · 'g' send to BBQr QR) ",
            !insp.editing,
        ));
    f.render_widget(decoded_panel, chunks[1]);
}

fn render_vault_tab<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(10)])
        .split(area);

    let v = &app.vault;
    let pill = |tpl: VaultTemplate, active: VaultTemplate| -> Span<'static> {
        if tpl == active {
            Span::styled(
                format!(" {} ", tpl.short_name()),
                Style::default()
                    .fg(Color::Black)
                    .bg(AMBER)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                format!(" {} ", tpl.short_name()),
                Style::default().fg(MUTED),
            )
        }
    };

    let policy_bar_lines = vec![
        Line::from(vec![
            Span::styled("Template [m]: ", Style::default().fg(MUTED)),
            pill(VaultTemplate::Inheritance, v.template),
            Span::raw(" "),
            pill(VaultTemplate::SocialRecovery, v.template),
            Span::raw(" "),
            pill(VaultTemplate::Htlc, v.template),
        ]),
        Line::from(vec![
            Span::styled("CSV Timelock [+/-]: ", Style::default().fg(MUTED)),
            Span::styled(
                format!("{} blocks", v.csv_blocks),
                Style::default().fg(YELLOW).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" ({})   ", format_blocks_duration(v.csv_blocks)),
                Style::default().fg(MUTED),
            ),
            Span::styled("Network [n]: ", Style::default().fg(MUTED)),
            Span::styled(
                v.network.to_string(),
                Style::default().fg(CYAN).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "   [r] Rotate Keys   [g] Send to BBQr QR",
                Style::default().fg(MUTED),
            ),
        ]),
    ];

    let policy_bar = Paragraph::new(policy_bar_lines).block(panel_block(
        " Taproot Vault Policy Compiler (BIP341 / BIP342 MAST) ",
        true,
    ));
    f.render_widget(policy_bar, chunks[0]);

    let body_direction = if area.width >= 96 {
        Direction::Horizontal
    } else {
        Direction::Vertical
    };
    let body = Layout::default()
        .direction(body_direction)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    if let Some(ref compiled) = v.compiled {
        let verify_span = if compiled.control_blocks_verified {
            Span::styled(
                "VERIFIED ✓ (all ControlBlocks match tweaked output key)",
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                "FAILED ✗",
                Style::default().fg(RED).add_modifier(Modifier::BOLD),
            )
        };

        let key_path_note = if compiled.internal_key_is_nums {
            " (BIP341 NUMS H — unspendable)"
        } else {
            " (Owner immediate key-path)"
        };

        let left_lines = vec![
            Line::from(vec![
                Span::styled("Policy:       ", Style::default().fg(MUTED)),
                Span::styled(
                    v.template.label(),
                    Style::default().fg(TEXT).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("P2TR Address: ", Style::default().fg(MUTED)),
                Span::styled(
                    &compiled.address,
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("scriptPubKey: ", Style::default().fg(MUTED)),
                Span::styled(&compiled.script_pubkey, Style::default().fg(CYAN)),
            ]),
            Line::from(vec![
                Span::styled("Internal Key: ", Style::default().fg(MUTED)),
                Span::styled(&compiled.internal_key, Style::default().fg(TEXT)),
            ]),
            Line::from(vec![
                Span::styled("Key-Path:     ", Style::default().fg(MUTED)),
                Span::styled(key_path_note.trim(), Style::default().fg(AMBER_SOFT)),
            ]),
            Line::from(vec![
                Span::styled("Output Key:   ", Style::default().fg(MUTED)),
                Span::styled(
                    format!("{} ({})", compiled.output_key, compiled.output_key_parity),
                    Style::default().fg(TEXT),
                ),
            ]),
            Line::from(vec![
                Span::styled("Merkle Root:  ", Style::default().fg(MUTED)),
                Span::styled(&compiled.merkle_root, Style::default().fg(CYAN)),
            ]),
            Line::from(vec![
                Span::styled("Proof Check:  ", Style::default().fg(MUTED)),
                verify_span,
            ]),
        ];

        let left = Paragraph::new(left_lines)
            .wrap(Wrap { trim: false })
            .block(panel_block(" Compiled BIP341 Taproot Output ", false));
        f.render_widget(left, body[0]);

        // Right panel: MAST Script Leaves & ControlBlock proof
        let mut right_lines: Vec<Line<'_>> = Vec::new();
        for (idx, leaf) in compiled.leaves.iter().enumerate() {
            let selected = idx == v.selected_leaf;
            let marker = if selected { "▶" } else { " " };
            right_lines.push(Line::from(vec![
                Span::styled(
                    format!("{marker} Leaf #{idx}: {} ", leaf.name),
                    Style::default()
                        .fg(if selected { AMBER } else { TEXT })
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "[ver={}, CB={}B]",
                        leaf.leaf_version, leaf.control_block_bytes
                    ),
                    Style::default().fg(MUTED),
                ),
            ]));
        }

        if let Some(leaf) = compiled.leaves.get(v.selected_leaf) {
            right_lines.push(Line::from(""));
            right_lines.push(Line::from(Span::styled(
                "Tapscript Disassembly:",
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            )));
            right_lines.push(Line::from(Span::styled(
                &leaf.script_asm,
                Style::default().fg(GREEN),
            )));
            right_lines.push(Line::from(""));
            right_lines.push(Line::from(vec![
                Span::styled("TapLeafHash:  ", Style::default().fg(MUTED)),
                Span::styled(&leaf.leaf_hash, Style::default().fg(CYAN)),
            ]));
            right_lines.push(Line::from(vec![
                Span::styled("Script Hex:   ", Style::default().fg(MUTED)),
                Span::styled(&leaf.script_hex, Style::default().fg(TEXT)),
            ]));
            right_lines.push(Line::from(vec![
                Span::styled(
                    format!("ControlBlock ({}B): ", leaf.control_block_bytes),
                    Style::default().fg(MUTED),
                ),
                Span::styled(&leaf.control_block_hex, Style::default().fg(AMBER_SOFT)),
            ]));
        }

        let right = Paragraph::new(right_lines)
            .wrap(Wrap { trim: false })
            .block(panel_block(
                " MAST Script Leaves & ControlBlock (↑/↓ select) ",
                false,
            ));
        f.render_widget(right, body[1]);
    } else {
        let err_msg = v
            .error
            .as_deref()
            .unwrap_or("Vault compilation unavailable");
        let err = Paragraph::new(err_msg)
            .style(Style::default().fg(RED))
            .block(panel_block(" Compilation Error ", false));
        f.render_widget(err, chunks[1]);
    }
}

fn render_qr_tab<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let qr_state = &app.qr;

    let body_direction = if area.width >= 96 {
        Direction::Horizontal
    } else {
        Direction::Vertical
    };
    let main_split = Layout::default()
        .direction(body_direction)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(area);

    // Left: Animated QR Matrix + Frame Gauge
    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(3)])
        .split(main_split[0]);

    let qr_block = panel_block(
        if qr_state.inverted {
            " Animated Coldcard BBQr QR [INVERTED] "
        } else {
            " Animated Coldcard BBQr QR [STANDARD] "
        },
        true,
    );
    let inner_qr_area = qr_block.inner(left_split[0]);

    if let Some(frame) = qr_state.current_frame() {
        let modules = frame.qr.size();
        // Pick the largest quiet zone (4 -> 2 -> 1) that fits the viewport cleanly
        let quiet_zone = [4usize, 2, 1]
            .into_iter()
            .find(|&qz| {
                let total = modules + 2 * qz;
                let rows = total.div_ceil(2);
                total <= usize::from(inner_qr_area.width)
                    && rows <= usize::from(inner_qr_area.height)
            })
            .unwrap_or(1);

        // With fg=White/bg=Black on dark terminals, dark QR modules should be spaces (Black)
        // when inverted==false, and bright blocks (White) when inverted==true, OR vice versa.
        // We render explicitly using White on Black so both modes have crisp high contrast.
        let art = frame
            .qr
            .render_unicode_with_options(quiet_zone, !qr_state.inverted);

        let qr_style = Style::default().fg(Color::White).bg(Color::Black);
        let qr_lines: Vec<Line<'_>> = art
            .lines()
            .map(|line| Line::from(Span::styled(line.to_string(), qr_style)))
            .collect();

        let qr_para = Paragraph::new(qr_lines)
            .alignment(Alignment::Center)
            .block(qr_block);
        f.render_widget(qr_para, left_split[0]);
    } else {
        let msg = qr_state
            .error
            .as_deref()
            .unwrap_or("No BBQr frames encoded");
        let empty = Paragraph::new(msg)
            .style(Style::default().fg(RED))
            .alignment(Alignment::Center)
            .block(qr_block);
        f.render_widget(empty, left_split[0]);
    }

    // Frame Progress Gauge
    let total = qr_state.frames.len().max(1);
    let current = (qr_state.frame_idx + 1).min(total);
    let ratio = (current as f64 / total as f64).clamp(0.0, 1.0);
    let play_badge = if qr_state.playing {
        "PLAYING"
    } else {
        "PAUSED"
    };
    let qr_meta = qr_state
        .current_frame()
        .map(|fr| {
            let sz = fr.qr.size();
            format!("QR v{} ({sz}×{sz})", fr.qr.version())
        })
        .unwrap_or_else(|| "QR --".to_string());
    let gauge_label = format!(
        "Frame {current}/{total} · {qr_meta} · {} FPS · {play_badge}",
        qr_state.fps
    );

    let gauge = Gauge::default()
        .block(panel_block(" BBQr Playback Progress ", false))
        .gauge_style(
            Style::default()
                .fg(AMBER)
                .bg(ROW_HL_BG)
                .add_modifier(Modifier::BOLD),
        )
        .ratio(ratio)
        .label(gauge_label);
    f.render_widget(gauge, left_split[1]);

    // Right: BBQr Frame Metadata & Controls Sidebar
    let mut info_lines = vec![
        Line::from(Span::styled(
            &qr_state.source_title,
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            &qr_state.source_subtitle,
            Style::default().fg(MUTED),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("File Type:   ", Style::default().fg(MUTED)),
            Span::styled(&qr_state.file_type_label, Style::default().fg(TEXT)),
        ]),
        Line::from(vec![
            Span::styled("Encoding:    ", Style::default().fg(MUTED)),
            Span::styled("Base32 (BBQr v1)", Style::default().fg(CYAN)),
        ]),
        Line::from(vec![
            Span::styled("Payload:     ", Style::default().fg(MUTED)),
            Span::styled(
                format!("{} bytes", qr_state.payload_bytes_len),
                Style::default().fg(TEXT),
            ),
        ]),
        Line::from(vec![
            Span::styled("Frames:      ", Style::default().fg(MUTED)),
            Span::styled(
                format!("{current} / {total}"),
                Style::default().fg(AMBER_SOFT).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Polarity:    ", Style::default().fg(MUTED)),
            Span::styled(
                if qr_state.inverted {
                    "Inverted (light on dark)"
                } else {
                    "Standard (dark on white)"
                },
                Style::default().fg(TEXT),
            ),
        ]),
        Line::from(vec![
            Span::styled("Integrity:   ", Style::default().fg(MUTED)),
            if qr_state.roundtrip_verified {
                Span::styled(
                    "BbqrJoiner VERIFIED ✓",
                    Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled("Unverified", Style::default().fg(YELLOW))
            },
        ]),
    ];

    if let Some(frame) = qr_state.current_frame() {
        let header_prefix = frame.raw_frame.get(..8).unwrap_or(&frame.raw_frame);
        info_lines.push(Line::from(""));
        info_lines.push(Line::from(vec![
            Span::styled("BBQr Header: ", Style::default().fg(MUTED)),
            Span::styled(
                header_prefix,
                Style::default().fg(GREEN).add_modifier(Modifier::BOLD),
            ),
        ]));
        info_lines.push(Line::from(Span::styled(
            truncate_chars(&frame.raw_frame, 72),
            Style::default().fg(CYAN),
        )));
    }

    info_lines.push(Line::from(""));
    info_lines.push(Line::from(Span::styled(
        "Player Controls:",
        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
    )));
    info_lines.push(Line::from(Span::styled(
        "  Space  Play / Pause animation",
        Style::default().fg(TEXT),
    )));
    info_lines.push(Line::from(Span::styled(
        "  ← / →  Step BBQr frame",
        Style::default().fg(TEXT),
    )));
    info_lines.push(Line::from(Span::styled(
        "  + / -  Adjust speed (1–10 FPS)",
        Style::default().fg(TEXT),
    )));
    info_lines.push(Line::from(Span::styled(
        "  i      Invert QR polarity",
        Style::default().fg(TEXT),
    )));
    info_lines.push(Line::from(Span::styled(
        "  s / e  Cycle built-in presets",
        Style::default().fg(TEXT),
    )));

    let info_panel = Paragraph::new(info_lines)
        .wrap(Wrap { trim: false })
        .block(panel_block(" Air-Gap BBQr Telemetry ", false));
    f.render_widget(info_panel, main_split[1]);
}

fn render_network_tab<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(7),
        ])
        .split(area);

    let net = &app.network;
    let (status_badge, status_color, status_detail) = match &net.status {
        NetworkFetchStatus::Idle => (
            "AIR-GAPPED STANDBY",
            CYAN,
            "No automatic network requests made — press 'f' to fetch live Mempool.space fees"
                .to_string(),
        ),
        NetworkFetchStatus::Loading => {
            let spin = SPINNER_FRAMES[net.spinner_tick % SPINNER_FRAMES.len()];
            (
                "FETCHING",
                YELLOW,
                format!("{spin} Querying Mempool.space ({}) in background...", net.network),
            )
        }
        NetworkFetchStatus::Loaded => (
            "LIVE",
            GREEN,
            match &net.snapshot {
                Some(snap) => format!(
                    "Endpoint: {} · Tip Height: {}",
                    snap.endpoint,
                    snap.tip_height
                        .map(|h| h.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                ),
                None => "Connected".to_string(),
            },
        ),
        NetworkFetchStatus::Error(err) => (
            "OFFLINE / UNREACHABLE",
            RED,
            format!("{err} — offline tools remain 100% functional"),
        ),
        NetworkFetchStatus::Disabled => (
            "AIR-GAPPED BUILD",
            AMBER,
            "Compiled without `network` feature (zero tokio/HTTP). Rebuild with `--features network` for live Mempool.space fees.".to_string(),
        ),
    };

    let status_lines = vec![
        Line::from(vec![
            Span::styled("Status: ", Style::default().fg(MUTED)),
            Span::styled(
                format!(" {status_badge} "),
                Style::default()
                    .fg(Color::Black)
                    .bg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Target [n]: ", Style::default().fg(MUTED)),
            Span::styled(
                net.network.to_string(),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ),
            Span::styled("   [f] Fetch Live Fees", Style::default().fg(MUTED)),
        ]),
        Line::from(Span::styled(status_detail, Style::default().fg(TEXT))),
    ];

    let status_panel = Paragraph::new(status_lines)
        .wrap(Wrap { trim: false })
        .block(panel_block(
            " Mempool.space Fee Monitor (Opt-In Network) ",
            true,
        ));
    f.render_widget(status_panel, chunks[0]);

    // Fee Bar Chart (live fetched data OR clean offline standby placeholder)
    if let Some(ref snap) = net.snapshot {
        // Clamp visual bar heights well below u64::MAX / (height * 8) so an untrusted
        // Mempool API response with huge u64 values can never overflow BarChart scaling.
        const MAX_CHART_VALUE: u64 = 1_000_000_000;
        let clamp_bar = |v: u64| v.min(MAX_CHART_VALUE);
        let max_val = clamp_bar(snap.fastest_fee)
            .max(clamp_bar(snap.half_hour_fee))
            .max(clamp_bar(snap.hour_fee))
            .max(clamp_bar(snap.economy_fee))
            .max(clamp_bar(snap.minimum_fee))
            .max(1);

        let bars = vec![
            Bar::default()
                .label(Line::from("Fastest"))
                .value(clamp_bar(snap.fastest_fee))
                .text_value(format!("{} s/vB", snap.fastest_fee))
                .style(Style::default().fg(AMBER))
                .value_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(AMBER)
                        .add_modifier(Modifier::BOLD),
                ),
            Bar::default()
                .label(Line::from("30m"))
                .value(clamp_bar(snap.half_hour_fee))
                .text_value(format!("{} s/vB", snap.half_hour_fee))
                .style(Style::default().fg(YELLOW))
                .value_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(YELLOW)
                        .add_modifier(Modifier::BOLD),
                ),
            Bar::default()
                .label(Line::from("60m"))
                .value(clamp_bar(snap.hour_fee))
                .text_value(format!("{} s/vB", snap.hour_fee))
                .style(Style::default().fg(CYAN))
                .value_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
            Bar::default()
                .label(Line::from("Economy"))
                .value(clamp_bar(snap.economy_fee))
                .text_value(format!("{} s/vB", snap.economy_fee))
                .style(Style::default().fg(GREEN))
                .value_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(GREEN)
                        .add_modifier(Modifier::BOLD),
                ),
            Bar::default()
                .label(Line::from("Minimum"))
                .value(clamp_bar(snap.minimum_fee))
                .text_value(format!("{} s/vB", snap.minimum_fee))
                .style(Style::default().fg(MUTED))
                .value_style(
                    Style::default()
                        .fg(Color::Black)
                        .bg(MUTED)
                        .add_modifier(Modifier::BOLD),
                ),
        ];

        let chart = BarChart::default()
            .block(panel_block(" Recommended Fee Rates (sat/vB) ", false))
            .data(BarGroup::default().bars(&bars))
            .bar_width(11)
            .bar_gap(3)
            .max(max_val)
            .label_style(Style::default().fg(TEXT).add_modifier(Modifier::BOLD));
        f.render_widget(chart, chunks[1]);
    } else {
        let placeholder_lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Offline / Air-Gapped Standby — Live Mempool.space Fee Chart",
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "Buckets displayed upon fetch:  Fastest (~10m) · 30m · 60m · Economy · Minimum",
                Style::default().fg(TEXT),
            )),
            Line::from(""),
            Line::from(Span::styled(
                if matches!(net.status, NetworkFetchStatus::Disabled) {
                    "This binary was built with --no-default-features (network disabled for strict air-gap safety)."
                } else {
                    "Press 'f' to fetch live fee rates asynchronously without blocking the terminal UI."
                },
                Style::default().fg(MUTED),
            )),
        ];
        let placeholder = Paragraph::new(placeholder_lines)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: false })
            .block(panel_block(" Recommended Fee Rates (sat/vB) ", false));
        f.render_widget(placeholder, chunks[1]);
    }

    // Bottom Transaction Cost Estimator Table
    let tx_shapes: [(&str, u64); 4] = [
        ("1-in 2-out P2TR (Taproot)", 154),
        ("1-in 2-out P2WPKH (Native SegWit)", 141),
        ("2-in 2-out P2TR (Consolidate/Spend)", 212),
        ("1-in 2-out P2PKH (Legacy)", 226),
    ];

    let fmt_sats = |vsize: u64, rate: Option<u64>| -> String {
        match rate.and_then(|r| vsize.checked_mul(r)) {
            Some(sats) => format!("{sats} sats"),
            None => "—".to_string(),
        }
    };

    let fee_header = Row::new(
        ["Tx Shape", "vSize", "Fastest", "30m", "60m", "Economy"]
            .into_iter()
            .map(|h| Cell::from(h).style(Style::default().fg(AMBER).add_modifier(Modifier::BOLD))),
    );

    let fee_rows: Vec<Row<'_>> = tx_shapes
        .iter()
        .skip(usize::from(net.scroll).min(tx_shapes.len().saturating_sub(1)))
        .map(|(label, vsize)| {
            let fastest = net.snapshot.as_ref().map(|s| s.fastest_fee);
            let half_h = net.snapshot.as_ref().map(|s| s.half_hour_fee);
            let hour = net.snapshot.as_ref().map(|s| s.hour_fee);
            let econ = net.snapshot.as_ref().map(|s| s.economy_fee);
            Row::new(vec![
                Cell::from(*label).style(Style::default().fg(TEXT)),
                Cell::from(format!("{vsize} vB")).style(Style::default().fg(MUTED)),
                Cell::from(fmt_sats(*vsize, fastest)).style(Style::default().fg(AMBER_SOFT)),
                Cell::from(fmt_sats(*vsize, half_h)).style(Style::default().fg(YELLOW)),
                Cell::from(fmt_sats(*vsize, hour)).style(Style::default().fg(CYAN)),
                Cell::from(fmt_sats(*vsize, econ)).style(Style::default().fg(GREEN)),
            ])
        })
        .collect();

    let fee_table = Table::new(fee_rows)
        .header(fee_header)
        .widths(&[
            Constraint::Percentage(36),
            Constraint::Length(9),
            Constraint::Percentage(14),
            Constraint::Percentage(13),
            Constraint::Percentage(14),
            Constraint::Percentage(14),
        ])
        .block(panel_block(" Estimated Transaction Cost Reference ", false));
    f.render_widget(fee_table, chunks[2]);
}

fn render_footer<B: Backend>(f: &mut Frame<'_, B>, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    let tab_hints: &[(&str, &str)] = match app.active_tab {
        TabId::Wallet => &[
            ("1-5/Tab", "Tabs"),
            ("r", "New Wallet"),
            ("s", "Show/Mask"),
            ("n", "Network"),
            ("↑/↓", "Select"),
            ("g", "-> QR"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        TabId::Inspect if app.inspector.editing => &[
            ("Enter", "Decode"),
            ("Ctrl+U", "Clear"),
            ("Backspace", "Del"),
            ("Esc", "Cancel"),
        ],
        TabId::Inspect => &[
            ("1-5/Tab", "Tabs"),
            ("s", "Next Sample"),
            ("e", "Edit Input"),
            ("↑/↓", "Scroll"),
            ("g", "-> QR"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        TabId::Vault => &[
            ("1-5/Tab", "Tabs"),
            ("m", "Policy"),
            ("+/-", "CSV Blocks"),
            ("n", "Network"),
            ("r", "New Keys"),
            ("g", "-> QR"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        TabId::Qr => &[
            ("1-5/Tab", "Tabs"),
            ("Space", "Play/Pause"),
            ("←/→", "Frame"),
            ("+/-", "FPS"),
            ("i", "Invert"),
            ("s", "Preset"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
        TabId::Network => &[
            ("1-5/Tab", "Tabs"),
            ("f", "Fetch Fees"),
            ("n", "Network"),
            ("↑/↓", "Scroll"),
            ("?", "Help"),
            ("q", "Quit"),
        ],
    };

    let mut spans = vec![Span::raw(" ")];
    for (idx, (key, desc)) in tab_hints.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("  ", Style::default()));
        }
        spans.push(Span::styled(
            format!("[{key}]"),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(format!(" {desc}"), Style::default().fg(TEXT)));
    }

    f.render_widget(Paragraph::new(Line::from(spans)), chunks[0]);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" › ", Style::default().fg(AMBER)),
            Span::styled(&app.status_notice, Style::default().fg(MUTED)),
        ])),
        chunks[1],
    );
}

fn render_help_overlay<B: Backend>(f: &mut Frame<'_, B>, area: Rect) {
    let popup = centered_rect(76, 78, area);
    f.render_widget(Clear, popup);

    let help_lines = vec![
        Line::from(Span::styled(
            "Global Navigation",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from("  1 - 5             Jump directly to tab 1..5"),
        Line::from("  Tab / Shift+Tab   Cycle next / previous tab"),
        Line::from("  ↑ / ↓ or k / j    Move selection or scroll panel"),
        Line::from("  ? / Esc           Toggle or close this help overlay"),
        Line::from("  q / Ctrl+C        Clean exit (restores terminal safely)"),
        Line::from(""),
        Line::from(Span::styled(
            "Tab 1: Wallet & HD   ·   Tab 2: Universal Inspector",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from("  r (Wallet)        Generate fresh ephemeral 12-word BIP39 wallet"),
        Line::from("  s (Wallet)        Toggle reveal/mask of mnemonic & account xpub"),
        Line::from("  n (Wallet/Vault)  Switch between mainnet and testnet"),
        Line::from("  s (Inspector)     Cycle 5 built-in samples (P2TR/Desc/TX/PSBT/BOLT11)"),
        Line::from("  e (Inspector)     Edit input bar (Enter submit, Ctrl+U clear, Esc cancel)"),
        Line::from(""),
        Line::from(Span::styled(
            "Tab 3: Taproot Vaults   ·   Tab 4: Air-Gap BBQr QR   ·   Tab 5: Network",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )),
        Line::from(
            "  m (Vault)         Cycle Inheritance / Social Recovery (OP_CHECKSIGADD) / HTLC",
        ),
        Line::from("  + / - (Vault)     Adjust BIP68 CSV relative timelock blocks (±144 blocks)"),
        Line::from("  g (1/2/3)         Send address / payload directly to Air-Gap BBQr QR tab"),
        Line::from("  Space (QR)        Play / pause animated BBQr sequence"),
        Line::from("  ← / → (QR)        Step previous / next BBQr frame manually"),
        Line::from("  + / - / i (QR)    Adjust animation FPS (1–10) / invert QR polarity"),
        Line::from("  f (Network)       Manual non-blocking Mempool.space fee refresh"),
    ];

    let modal = Paragraph::new(help_lines)
        .style(Style::default().fg(TEXT))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .title(" rustywallet tui — Keyboard Shortcuts (Esc or ? to close) ")
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(Style::default().fg(AMBER))
                .style(Style::default().bg(Color::Rgb(15, 19, 27))),
        );
    f.render_widget(modal, popup);
}

fn panel_block<'a>(title: &'a str, active: bool) -> Block<'a> {
    Block::default()
        .title(Span::styled(
            title,
            Style::default()
                .fg(if active { AMBER } else { TEXT })
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if active { AMBER } else { BORDER }))
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
