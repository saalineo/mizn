use iced::keyboard::{self, Key};
use iced::widget::{button, canvas, column, container, row, scrollable, text, Space};
use iced::{Alignment, Border, Color, Element, Length, Subscription, Task, Theme};
use mizn_common::ipc::{IPC_STATE_MAX_FRAME_SIZE, IpcState};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;

mod graph;
mod state;
mod utils;

use graph::ThroughputGraph;
use state::{AppState, ViewMode, decode_state};
use utils::{format_bytes, format_rate};

#[derive(Debug, Clone)]
enum Message {
    TelemetryReceived(IpcState),
    TelemetryDisconnected(String),
    SwitchView(ViewMode),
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
        .theme(|_| Theme::TokyoNightStorm)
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

    container(
        column![header, body, footer]
            .spacing(12)
            .padding(14)
            .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn panel_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Color::from_rgb8(22, 27, 38).into()),
        border: Border {
            color: Color::from_rgb8(50, 60, 80),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

fn view_header(state: &AppState) -> Element<'_, Message> {
    let (rx_bps, tx_bps) = state.total_rates();
    let status_color = if state.connected {
        Color::from_rgb8(56, 211, 153)
    } else {
        Color::from_rgb8(245, 158, 11)
    };

    let tab_btn = |label: &'static str, mode: ViewMode| {
        let active = state.view_mode == mode;
        button(text(label).size(13))
            .padding([6, 12])
            .style(move |_theme, _status| button::Style {
                background: Some(
                    if active {
                        Color::from_rgb8(56, 139, 253)
                    } else {
                        Color::from_rgb8(33, 40, 56)
                    }
                    .into(),
                ),
                text_color: Color::WHITE,
                border: Border {
                    radius: 6.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .on_press(Message::SwitchView(mode))
    };

    container(
        row![
            column![
                text("MIZN").size(20).color(Color::from_rgb8(96, 165, 250)),
                text(format!("iface: {}  ·  {}", state.iface, state.status_message))
                    .size(12)
                    .color(status_color),
            ]
            .spacing(2),
            Space::with_width(Length::Fill),
            row![
                text(format!("RX {}", format_rate(rx_bps)))
                    .size(14)
                    .color(Color::from_rgb8(56, 211, 153)),
                text(format!("TX {}", format_rate(tx_bps)))
                    .size(14)
                    .color(Color::from_rgb8(245, 158, 11)),
            ]
            .spacing(18)
            .align_y(Alignment::Center),
            Space::with_width(18),
            row![
                tab_btn("[1] Overview", ViewMode::Default),
                tab_btn("[2] Table", ViewMode::Table),
                tab_btn("[3] Graph", ViewMode::Graph),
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

fn view_graph(state: &AppState) -> Element<'_, Message> {
    container(
        column![
            text("Throughput (RX / TX)")
                .size(14)
                .color(Color::from_rgb8(180, 195, 220)),
            canvas(ThroughputGraph {
                history: &state.history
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
    let procs = state.sorted_processes();

    let header_row = row![
        text("PID").size(12).width(Length::Fixed(64.0)).color(Color::from_rgb8(140, 155, 180)),
        text("PROCESS").size(12).width(Length::FillPortion(2)).color(Color::from_rgb8(140, 155, 180)),
        text("RX/s").size(12).width(Length::FillPortion(1)).color(Color::from_rgb8(56, 211, 153)),
        text("TX/s").size(12).width(Length::FillPortion(1)).color(Color::from_rgb8(245, 158, 11)),
        text("TOTAL").size(12).width(Length::FillPortion(1)).color(Color::from_rgb8(140, 155, 180)),
        text("PEER").size(12).width(Length::FillPortion(2)).color(Color::from_rgb8(140, 155, 180)),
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
                text(p.process_identifier.to_string()).size(12).width(Length::Fixed(64.0)),
                text(&p.process_nomenclature).size(12).width(Length::FillPortion(2)),
                text(format_rate(p.reception_rate_bytes_per_second)).size(12).width(Length::FillPortion(1)),
                text(format_rate(p.transmission_rate_bytes_per_second)).size(12).width(Length::FillPortion(1)),
                text(format_bytes(total)).size(12).width(Length::FillPortion(1)),
                text(peer).size(12).width(Length::FillPortion(2)),
            ]
            .spacing(8),
        )
        .width(Length::Fill)
        .padding([6, 8])
        .style(move |_theme, _status| button::Style {
            background: Some(
                if selected {
                    Color::from_rgb8(42, 58, 88)
                } else {
                    Color::from_rgb8(26, 32, 44)
                }
                .into(),
            ),
            text_color: Color::from_rgb8(226, 232, 240),
            border: Border {
                radius: 4.0.into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .on_press(Message::SelectRow(idx));

        rows_col = rows_col.push(r);
    }

    let actions = row![
        text(format!("Active Processes ({})", procs.len()))
            .size(14)
            .color(Color::from_rgb8(180, 195, 220)),
        Space::with_width(Length::Fill),
        button(text("[K] Kill").size(12))
            .padding([4, 10])
            .on_press(Message::KillSelected),
        button(text("[D] Drop IP").size(12))
            .padding([4, 10])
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
    let mut blocked_list = column![].spacing(4);
    if state.blocked_ips.is_empty() {
        blocked_list = blocked_list.push(
            text("No IPs currently blocked.")
                .size(12)
                .color(Color::from_rgb8(130, 145, 170)),
        );
    } else {
        for (_, label) in state.blocked_ips.iter().rev() {
            blocked_list = blocked_list.push(
                text(format!("• {label}"))
                    .size(12)
                    .color(Color::from_rgb8(248, 113, 113)),
            );
        }
    }

    container(
        column![
            row![
                text("Security & Blocked IPs")
                    .size(14)
                    .color(Color::from_rgb8(180, 195, 220)),
                Space::with_width(Length::Fill),
                button(text("[B] Block Top IP").size(12))
                    .padding([4, 10])
                    .on_press(Message::BlockTopIp),
                button(text("[U] Unblock Last").size(12))
                    .padding([4, 10])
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

fn view_footer(_state: &AppState) -> Element<'_, Message> {
    container(
        row![
            text("[Q / Esc] Quit   [1/2/3] Views   [↑/↓] Select   [K] Kill   [D] Drop IP   [B] Block Top   [U] Unblock")
                .size(12)
                .color(Color::from_rgb8(140, 155, 180)),
            Space::with_width(Length::Fill),
            text("MIZN · iced GUI")
                .size(12)
                .color(Color::from_rgb8(96, 165, 250)),
        ]
        .align_y(Alignment::Center),
    )
    .padding([8, 14])
    .style(panel_style)
    .width(Length::Fill)
    .into()
}
