use iced::keyboard::{self, Key};
use iced::mouse;
use iced::widget::canvas::{Frame, Geometry, LineCap, LineJoin, Path, Stroke};
use iced::widget::{button, canvas, column, container, pick_list, row, scrollable, text, Space};
use iced::{Alignment, Border, Element, Length, Point, Rectangle, Renderer, Subscription, Task, Theme};
use mizn_common::ipc::{IPC_STATE_MAX_FRAME_SIZE, IpcState};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;

mod fonts;
mod graph;
mod state;
mod theme;
mod utils;

use fonts::FontPreset;
use graph::ThroughputGraph;
use state::{AppState, GraphType, ViewMode, decode_state};
use theme::{accent_color, danger_color, muted_text, panel_border, panel_style, rx_color, tx_color};
use utils::{format_bytes, format_rate};

#[derive(Debug, Clone)]
enum Message {
    TelemetryReceived(IpcState),
    TelemetryDisconnected(String),
    SwitchView(ViewMode),
    ToggleCustomization,
    ToggleGraphTypes,
    SelectTheme(Theme),
    CycleTheme(isize),
    SelectFont(FontPreset),
    CycleFont(isize),
    AdjustFontSize(i16),
    SelectGraphType(GraphType),
    CycleGraphType(isize),
    ResetCustomization,
    SelectRow(usize),
    BlockTopIp,
    UnblockLastIp,
    KillSelected,
    DropSelected,
    MoveUp,
    MoveDown,
    Quit,
}

fn main() -> iced::Result {
    iced::application("MIZN · Kernel Network Monitor", update, view)
        .font(fonts::UI_REGULAR_BYTES)
        .font(fonts::UI_SEMIBOLD_BYTES)
        .font(fonts::UI_BOLD_BYTES)
        .font(fonts::FIRA_REGULAR_BYTES)
        .font(fonts::FIRA_SEMIBOLD_BYTES)
        .font(fonts::ADWAITA_REGULAR_BYTES)
        .font(fonts::ADWAITA_BOLD_BYTES)
        .default_font(fonts::FontPreset::default().font_set().ui)
        .theme(|state: &AppState| state.theme.clone())
        .subscription(subscription)
        .window_size((1280.0, 800.0))
        .run_with(|| (AppState::new(), Task::none()))
}

fn subscription(_state: &AppState) -> Subscription<Message> {
    let telemetry = Subscription::run(telemetry_stream);
    let keys = keyboard::on_key_press(|key, _modifiers| match key.as_ref() {
        Key::Character("1") => Some(Message::SwitchView(ViewMode::Default)),
        Key::Character("2") => Some(Message::SwitchView(ViewMode::Table)),
        Key::Character("3") => Some(Message::SwitchView(ViewMode::Graph)),
        Key::Character("c") | Key::Character("C") => Some(Message::ToggleCustomization),
        Key::Character("g") | Key::Character("G") => Some(Message::CycleGraphType(1)),
        Key::Character("b") | Key::Character("B") => Some(Message::BlockTopIp),
        Key::Character("u") | Key::Character("U") => Some(Message::UnblockLastIp),
        Key::Character("k") | Key::Character("K") => Some(Message::KillSelected),
        Key::Character("d") | Key::Character("D") => Some(Message::DropSelected),
        Key::Character("q") | Key::Character("Q") => Some(Message::Quit),
        Key::Named(keyboard::key::Named::Escape) => Some(Message::Quit),
        Key::Named(keyboard::key::Named::ArrowUp) => Some(Message::MoveUp),
        Key::Named(keyboard::key::Named::ArrowDown) => Some(Message::MoveDown),
        _ => None,
    });

    Subscription::batch([telemetry, keys])
}

fn telemetry_stream() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(32, |mut output| async move {
        use iced::futures::SinkExt;

        let mut payload_buf = [0u8; 4];
        let mut state_buf = vec![0u8; IPC_STATE_MAX_FRAME_SIZE];

        loop {
            match UnixStream::connect("/run/miznd.sock").await {
                Ok(mut stream) => loop {
                    if stream.read_exact(&mut payload_buf).await.is_err() {
                        let _ = output
                            .send(Message::TelemetryDisconnected(
                                "Disconnected from /run/miznd.sock, reconnecting...".to_string(),
                            ))
                            .await;
                        break;
                    }

                    let sz = u32::from_be_bytes(payload_buf) as usize;
                    if sz == 0 || sz > IPC_STATE_MAX_FRAME_SIZE {
                        continue;
                    }

                    if stream.read_exact(&mut state_buf[..sz]).await.is_err() {
                        let _ = output
                            .send(Message::TelemetryDisconnected(
                                "Stream read error, reconnecting...".to_string(),
                            ))
                            .await;
                        break;
                    }

                    if let Ok(state) = decode_state(&state_buf[..sz]) {
                        let _ = output.send(Message::TelemetryReceived(state)).await;
                    }
                },
                Err(err) => {
                    let _ = output
                        .send(Message::TelemetryDisconnected(format!(
                            "Waiting for /run/miznd.sock ({err})"
                        )))
                        .await;
                }
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}

fn update(state: &mut AppState, message: Message) -> Task<Message> {
    match message {
        Message::TelemetryReceived(ipc_state) => state.ingest(ipc_state),
        Message::TelemetryDisconnected(msg) => {
            state.connected = false;
            state.status_message = msg;
        }
        Message::SwitchView(mode) => state.view_mode = mode,
        Message::ToggleCustomization => state.show_customization = !state.show_customization,
        Message::ToggleGraphTypes => state.show_graph_types = !state.show_graph_types,
        Message::SelectTheme(theme) => state.set_theme(theme),
        Message::CycleTheme(delta) => state.cycle_theme(delta),
        Message::SelectFont(preset) => state.set_font_preset(preset),
        Message::CycleFont(delta) => state.cycle_font(delta),
        Message::AdjustFontSize(delta) => state.adjust_font_size(delta),
        Message::SelectGraphType(graph_type) => state.set_graph_type(graph_type),
        Message::CycleGraphType(delta) => state.cycle_graph_type(delta),
        Message::ResetCustomization => state.reset_customization(),
        Message::SelectRow(idx) => state.selected_index = idx,
        Message::BlockTopIp => state.block_top_ip(),
        Message::UnblockLastIp => state.unblock_last_ip(),
        Message::KillSelected => state.kill_selected(),
        Message::DropSelected => state.drop_selected(),
        Message::MoveUp => state.move_up(),
        Message::MoveDown => state.move_down(),
        Message::Quit => return iced::exit(),
    }
    Task::none()
}

fn view(state: &AppState) -> Element<'_, Message> {
    let header = view_header(state);
    let footer = view_footer(state);

    let body: Element<'_, Message> = match state.view_mode {
        ViewMode::Default => column![
            row![
                container(view_graph(state))
                    .width(Length::FillPortion(1))
                    .height(Length::Fill),
                container(view_table(state))
                    .width(Length::FillPortion(1))
                    .height(Length::Fill),
            ]
            .spacing(12)
            .height(Length::FillPortion(3)),
            container(view_security(state))
                .width(Length::Fill)
                .height(Length::FillPortion(1)),
        ]
        .spacing(12)
        .height(Length::Fill)
        .into(),
        ViewMode::Table => container(view_table(state))
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
        ViewMode::Graph => container(view_graph(state))
            .width(Length::Fill)
            .height(Length::Fill)
            .into(),
    };

    let mut layout = column![header].spacing(12).padding(14).height(Length::Fill);
    if state.show_customization {
        layout = layout.push(view_customization_bar(state));
    }
    layout = layout.push(body).push(footer);

    container(layout)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn nav_button_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |theme, status| {
        let palette = theme.extended_palette();
        let bg = if active {
            if matches!(status, button::Status::Hovered) {
                palette.primary.strong.color
            } else {
                palette.primary.base.color
            }
        } else if matches!(status, button::Status::Hovered) {
            palette.secondary.base.color
        } else {
            palette.secondary.weak.color
        };
        let fg = if active {
            palette.primary.base.text
        } else {
            palette.secondary.weak.text
        };

        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: panel_border(palette),
                width: if active { 0.0 } else { 1.0 },
                radius: 6.0.into(),
            },
            ..Default::default()
        }
    }
}

fn view_header(state: &AppState) -> Element<'_, Message> {
    let fonts = state.font_preset.font_set();
    let base = state.font_size as f32;
    let palette = state.theme.extended_palette();
    let (rx_bps, tx_bps) = state.total_rates();
    let rx = rx_color(palette);
    let tx = tx_color(palette);
    let status_color = if state.connected { rx } else { tx };

    let tab_btn = |label: &'static str, mode: ViewMode| {
        let active = state.view_mode == mode;
        let label_font = if active {
            fonts.ui_bold
        } else {
            fonts.ui_semibold
        };
        button(text(label).size(base + 0.5).font(label_font))
            .padding([6, 12])
            .style(nav_button_style(active))
            .on_press(Message::SwitchView(mode))
    };

    let customize_font = if state.show_customization {
        fonts.ui_bold
    } else {
        fonts.ui_semibold
    };

    container(
        row![
            column![
                text("MIZN")
                    .size(base + 10.0)
                    .font(fonts.ui_bold)
                    .color(accent_color(palette)),
                text(format!("iface: {}  ·  {}", state.iface, state.status_message))
                    .size((base - 0.5).max(9.5))
                    .font(fonts.mono)
                    .color(status_color),
            ]
            .spacing(3),
            Space::with_width(Length::Fill),
            row![
                text(format!("RX {}", format_rate(rx_bps)))
                    .size(base + 2.0)
                    .font(fonts.mono_semibold)
                    .color(rx),
                text(format!("TX {}", format_rate(tx_bps)))
                    .size(base + 2.0)
                    .font(fonts.mono_semibold)
                    .color(tx),
            ]
            .spacing(18)
            .align_y(Alignment::Center),
            Space::with_width(18),
            row![
                tab_btn("[1] Overview", ViewMode::Default),
                tab_btn("[2] Table", ViewMode::Table),
                tab_btn("[3] Graph", ViewMode::Graph),
                button(text("[C] Customize").size(base + 0.5).font(customize_font))
                    .padding([6, 12])
                    .style(nav_button_style(state.show_customization))
                    .on_press(Message::ToggleCustomization),
            ]
            .spacing(6),
        ]
        .align_y(Alignment::Center),
    )
    .padding([10, 14])
    .style(panel_style)
    .width(Length::Fill)
    .into()
}

#[derive(Debug, Clone, Copy)]
enum ArrowDirection {
    Left,
    Right,
}

/// Vector left/right arrow icon for stepper buttons, independent of font glyph coverage.
struct StepArrow {
    direction: ArrowDirection,
    stroke_width: f32,
}

impl canvas::Program<Message> for StepArrow {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let color = theme.extended_palette().secondary.base.text;

        let cx = bounds.width * 0.5;
        let cy = bounds.height * 0.5;
        let half_len = (bounds.width * 0.38).max(3.5);
        let head = (half_len * 0.72).max(2.5);

        let (tip_x, tail_x, wing_x) = match self.direction {
            ArrowDirection::Left => (cx - half_len, cx + half_len, cx - half_len + head),
            ArrowDirection::Right => (cx + half_len, cx - half_len, cx + half_len - head),
        };

        let arrow = Path::new(|b| {
            b.move_to(Point::new(tail_x, cy));
            b.line_to(Point::new(tip_x, cy));
            b.move_to(Point::new(wing_x, cy - head));
            b.line_to(Point::new(tip_x, cy));
            b.line_to(Point::new(wing_x, cy + head));
        });

        frame.stroke(
            &arrow,
            Stroke::default()
                .with_width(self.stroke_width)
                .with_color(color)
                .with_line_cap(LineCap::Round)
                .with_line_join(LineJoin::Round),
        );

        vec![frame.into_geometry()]
    }
}

fn view_customization_bar(state: &AppState) -> Element<'_, Message> {
    let fonts = state.font_preset.font_set();
    let base = state.font_size as f32;
    let palette = state.theme.extended_palette();
    let label_color = muted_text(palette);

    let step_btn = |label: &'static str, msg: Message| {
        button(text(label).size(base).font(fonts.mono_semibold))
            .padding([5, 9])
            .style(button::secondary)
            .on_press(msg)
    };

    let arrow_btn = |direction: ArrowDirection, msg: Message| {
        let icon = canvas(StepArrow {
            direction,
            stroke_width: (base * 0.13).clamp(1.5, 2.2),
        })
        .width(Length::Fixed(base * 1.1))
        .height(Length::Fixed((base * 1.3).round()));

        button(icon)
            .padding([5, 8])
            .style(button::secondary)
            .on_press(msg)
    };

    let theme_picker = pick_list(Theme::ALL, Some(&state.theme), Message::SelectTheme)
        .font(fonts.ui)
        .text_size(base)
        .padding([5, 10])
        .width(Length::Fixed(170.0));

    let font_picker = pick_list(FontPreset::ALL, Some(state.font_preset), Message::SelectFont)
        .font(fonts.ui)
        .text_size(base)
        .padding([5, 10])
        .width(Length::Fixed(180.0));

    let graph_btn_font = if state.show_graph_types {
        fonts.ui_bold
    } else {
        fonts.ui_semibold
    };

    let main_row = row![
        row![
            text("Theme")
                .size(base)
                .font(fonts.ui_semibold)
                .color(label_color),
            arrow_btn(ArrowDirection::Left, Message::CycleTheme(-1)),
            theme_picker,
            arrow_btn(ArrowDirection::Right, Message::CycleTheme(1)),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
        Space::with_width(10),
        row![
            text("Font")
                .size(base)
                .font(fonts.ui_semibold)
                .color(label_color),
            arrow_btn(ArrowDirection::Left, Message::CycleFont(-1)),
            font_picker,
            arrow_btn(ArrowDirection::Right, Message::CycleFont(1)),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
        Space::with_width(10),
        row![
            text("Size")
                .size(base)
                .font(fonts.ui_semibold)
                .color(label_color),
            step_btn("-", Message::AdjustFontSize(-1)),
            text(format!("{}px", state.font_size))
                .size(base)
                .font(fonts.mono_semibold)
                .color(palette.background.weak.text),
            step_btn("+", Message::AdjustFontSize(1)),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
        Space::with_width(10),
        button(
            text(format!("Graph Type: {}", state.graph_type))
                .size(base)
                .font(graph_btn_font),
        )
        .padding([5, 11])
        .style(nav_button_style(state.show_graph_types))
        .on_press(Message::ToggleGraphTypes),
        Space::with_width(Length::Fill),
        button(text("Reset").size(base).font(fonts.ui_semibold))
            .padding([5, 12])
            .style(button::secondary)
            .on_press(Message::ResetCustomization),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut content = column![main_row].spacing(8);
    if state.show_graph_types {
        let mut type_buttons = row![
            text("Graph Type")
                .size(base)
                .font(fonts.ui_semibold)
                .color(label_color),
            arrow_btn(ArrowDirection::Left, Message::CycleGraphType(-1)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        for &gt in GraphType::ALL {
            let active = state.graph_type == gt;
            let btn_font = if active {
                fonts.ui_bold
            } else {
                fonts.ui_semibold
            };
            type_buttons = type_buttons.push(
                button(text(gt.to_string()).size(base).font(btn_font))
                    .padding([5, 10])
                    .style(nav_button_style(active))
                    .on_press(Message::SelectGraphType(gt)),
            );
        }

        type_buttons = type_buttons.push(arrow_btn(ArrowDirection::Right, Message::CycleGraphType(1)));
        content = content.push(type_buttons);
    }

    container(content)
        .padding([8, 14])
        .style(panel_style)
        .width(Length::Fill)
        .into()
}

fn view_graph(state: &AppState) -> Element<'_, Message> {
    let fonts = state.font_preset.font_set();
    let base = state.font_size as f32;
    let palette = state.theme.extended_palette();

    container(
        column![
            text(state.graph_type.panel_title())
                .size(base + 2.0)
                .font(fonts.ui_semibold)
                .color(palette.background.weak.text),
            canvas(ThroughputGraph {
                history: &state.history,
                telemetry: &state.telemetry,
                graph_type: state.graph_type,
                fonts,
                font_size: base,
            })
            .width(Length::Fill)
            .height(Length::Fill),
        ]
        .spacing(8),
    )
    .padding(12)
    .style(panel_style)
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn view_table(state: &AppState) -> Element<'_, Message> {
    let fonts = state.font_preset.font_set();
    let base = state.font_size as f32;
    let header_size = (base - 1.0).max(9.5);
    let pid_col_width = (base * 6.2).max(68.0);
    let palette = state.theme.extended_palette();
    let muted = muted_text(palette);
    let procs = state.sorted_processes();

    let header_row = row![
        text("PID")
            .size(header_size)
            .font(fonts.ui_bold)
            .width(Length::Fixed(pid_col_width))
            .color(muted),
        text("PROCESS")
            .size(header_size)
            .font(fonts.ui_bold)
            .width(Length::FillPortion(2))
            .color(muted),
        text("RX/s")
            .size(header_size)
            .font(fonts.ui_bold)
            .width(Length::FillPortion(1))
            .color(rx_color(palette)),
        text("TX/s")
            .size(header_size)
            .font(fonts.ui_bold)
            .width(Length::FillPortion(1))
            .color(tx_color(palette)),
        text("TOTAL")
            .size(header_size)
            .font(fonts.ui_bold)
            .width(Length::FillPortion(1))
            .color(muted),
        text("PEER")
            .size(header_size)
            .font(fonts.ui_bold)
            .width(Length::FillPortion(2))
            .color(muted),
    ]
    .spacing(8)
    .padding([4, 8]);

    let mut rows_col = column![].spacing(4);
    for (idx, p) in procs.iter().enumerate() {
        let selected = idx == state.selected_index;
        let peer = p
            .last_resolved_remote_peer_ipv4
            .map(|ip| std::net::Ipv4Addr::from(ip.to_ne_bytes()).to_string())
            .unwrap_or_else(|| "-".to_string());
        let total = p.cumulative_bytes_transmitted + p.cumulative_bytes_received;

        let r = button(
            row![
                text(p.process_identifier.to_string())
                    .size(base)
                    .font(fonts.mono)
                    .width(Length::Fixed(pid_col_width)),
                text(&p.process_nomenclature)
                    .size(base + 0.5)
                    .font(if selected { fonts.ui_semibold } else { fonts.ui })
                    .width(Length::FillPortion(2)),
                text(format_rate(p.reception_rate_bytes_per_second))
                    .size(base)
                    .font(fonts.mono)
                    .width(Length::FillPortion(1)),
                text(format_rate(p.transmission_rate_bytes_per_second))
                    .size(base)
                    .font(fonts.mono)
                    .width(Length::FillPortion(1)),
                text(format_bytes(total))
                    .size(base)
                    .font(fonts.mono)
                    .width(Length::FillPortion(1)),
                text(peer)
                    .size(base)
                    .font(fonts.mono)
                    .width(Length::FillPortion(2)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([6, 8])
        .style(move |theme: &Theme, status| {
            let palette = theme.extended_palette();
            let (bg, fg) = if selected {
                (palette.primary.weak.color, palette.primary.weak.text)
            } else if matches!(status, button::Status::Hovered) {
                (palette.secondary.weak.color, palette.secondary.weak.text)
            } else {
                (palette.background.base.color, palette.background.base.text)
            };

            button::Style {
                background: Some(bg.into()),
                text_color: fg,
                border: Border {
                    radius: 4.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            }
        })
        .on_press(Message::SelectRow(idx));

        rows_col = rows_col.push(r);
    }

    let actions = row![
        text(format!("Active Processes ({})", procs.len()))
            .size(base + 2.0)
            .font(fonts.ui_semibold)
            .color(palette.background.weak.text),
        Space::with_width(Length::Fill),
        button(text("[K] Kill").size(base).font(fonts.ui_semibold))
            .padding([4, 10])
            .style(button::secondary)
            .on_press(Message::KillSelected),
        button(text("[D] Drop IP").size(base).font(fonts.ui_semibold))
            .padding([4, 10])
            .style(button::secondary)
            .on_press(Message::DropSelected),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    container(
        column![actions, header_row, scrollable(rows_col).height(Length::Fill)]
            .spacing(8)
            .height(Length::Fill),
    )
    .padding(12)
    .style(panel_style)
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn view_security(state: &AppState) -> Element<'_, Message> {
    let fonts = state.font_preset.font_set();
    let base = state.font_size as f32;
    let palette = state.theme.extended_palette();

    let mut blocked_list = column![].spacing(4);
    if state.blocked_ips.is_empty() {
        blocked_list = blocked_list.push(
            text("No IPs currently blocked.")
                .size(base + 0.5)
                .font(fonts.ui)
                .color(muted_text(palette)),
        );
    } else {
        for (_, label) in state.blocked_ips.iter().rev() {
            blocked_list = blocked_list.push(
                text(format!("• {label}"))
                    .size(base)
                    .font(fonts.mono)
                    .color(danger_color(palette)),
            );
        }
    }

    container(
        column![
            row![
                text("Security & Blocked IPs")
                    .size(base + 2.0)
                    .font(fonts.ui_semibold)
                    .color(palette.background.weak.text),
                Space::with_width(Length::Fill),
                button(text("[B] Block Top IP").size(base).font(fonts.ui_semibold))
                    .padding([4, 10])
                    .style(button::secondary)
                    .on_press(Message::BlockTopIp),
                button(text("[U] Unblock Last").size(base).font(fonts.ui_semibold))
                    .padding([4, 10])
                    .style(button::secondary)
                    .on_press(Message::UnblockLastIp),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            scrollable(blocked_list).height(Length::Fill),
        ]
        .spacing(8),
    )
    .padding(12)
    .style(panel_style)
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn view_footer(state: &AppState) -> Element<'_, Message> {
    let fonts = state.font_preset.font_set();
    let base = state.font_size as f32;
    let palette = state.theme.extended_palette();

    container(
        row![
            text("[Q/Esc] Quit   [1/2/3] Views   [C] Customize   [G] Graph Type   [↑/↓] Select   [K] Kill   [D] Drop   [B] Block   [U] Unblock")
                .size((base - 0.5).max(9.5))
                .font(fonts.mono)
                .color(muted_text(palette)),
            Space::with_width(Length::Fill),
            text("MIZN · iced GUI")
                .size(base)
                .font(fonts.ui_semibold)
                .color(accent_color(palette)),
        ]
        .align_y(Alignment::Center),
    )
    .padding([8, 14])
    .style(panel_style)
    .width(Length::Fill)
    .into()
}
