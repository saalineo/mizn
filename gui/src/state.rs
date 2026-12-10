use std::collections::VecDeque;
use std::fmt;
use std::io::Write;
use std::path::PathBuf;
use iced::Theme;
use mizn_common::ipc::{IpcAddress, IpcCommand, IpcProcessMetrics, IpcState};
use rkyv::ser::Serializer;

use crate::fonts::FontPreset;

const HISTORY_CAPACITY: usize = 120;
pub const DEFAULT_FONT_SIZE: u16 = 12;
pub const MIN_FONT_SIZE: u16 = 10;
pub const MAX_FONT_SIZE: u16 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GraphType {
    #[default]
    Line,
    Area,
    Smooth,
    Mirrored,
    Stacked,
    Bars,
    Step,
    TopTalkers,
    ProtocolSplit,
}

impl GraphType {
    pub const ALL: &'static [Self] = &[
        Self::Line,
        Self::Area,
        Self::Smooth,
        Self::Mirrored,
        Self::Stacked,
        Self::Bars,
        Self::Step,
        Self::TopTalkers,
        Self::ProtocolSplit,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Line => "line",
            Self::Area => "area",
            Self::Smooth => "smooth",
            Self::Mirrored => "mirrored",
            Self::Stacked => "stacked",
            Self::Bars => "bars",
            Self::Step => "step",
            Self::TopTalkers => "top-talkers",
            Self::ProtocolSplit => "protocol-split",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|g| g.key() == key.trim())
    }

    pub fn panel_title(self) -> &'static str {
        match self {
            Self::Line => "Throughput (RX / TX) · Line",
            Self::Area => "Throughput (RX / TX) · Area",
            Self::Smooth => "Throughput (RX / TX) · Smooth",
            Self::Mirrored => "Throughput (RX / TX) · Mirrored",
            Self::Stacked => "Throughput (RX / TX) · Stacked",
            Self::Bars => "Throughput (RX / TX) · Bars",
            Self::Step => "Throughput (RX / TX) · Step",
            Self::TopTalkers => "Top Talkers (Live Processes)",
            Self::ProtocolSplit => "Protocol Split (TCP vs UDP)",
        }
    }
}

impl fmt::Display for GraphType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line => write!(f, "Line"),
            Self::Area => write!(f, "Area"),
            Self::Smooth => write!(f, "Smooth"),
            Self::Mirrored => write!(f, "Mirrored"),
            Self::Stacked => write!(f, "Stacked"),
            Self::Bars => write!(f, "Bars"),
            Self::Step => write!(f, "Step"),
            Self::TopTalkers => write!(f, "Top Talkers"),
            Self::ProtocolSplit => write!(f, "TCP / UDP"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Default,
    Table,
    Graph,
}

#[derive(Debug, Clone, Copy)]
pub struct ThroughputSample {
    pub rx_bps: u64,
    pub tx_bps: u64,
}

pub struct AppState {
    pub telemetry: IpcState,
    pub blocked_ips: VecDeque<(IpcAddress, String)>,
    pub iface: String,
    pub view_mode: ViewMode,
    pub selected_index: usize,
    pub connected: bool,
    pub status_message: String,
    pub history: VecDeque<ThroughputSample>,
    pub theme: Theme,
    pub font_preset: FontPreset,
    pub font_size: u16,
    pub graph_type: GraphType,
    pub show_customization: bool,
    pub show_graph_types: bool,
}

impl AppState {
    pub fn new() -> Self {
        let iface = std::env::var("MIZN_IFACE").unwrap_or_else(|_| {
            std::fs::read_dir("/sys/class/net")
                .ok()
                .and_then(|entries| {
                    entries
                        .filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .filter(|n| n != "lo")
                        .find(|n| {
                            std::fs::read_to_string(format!("/sys/class/net/{}/operstate", n))
                                .map(|s| s.trim() == "up")
                                .unwrap_or(false)
                        })
                })
                .unwrap_or_else(|| "unknown".to_string())
        });

        let prefs = Preferences::load();

        Self {
            telemetry: IpcState::default(),
            blocked_ips: VecDeque::with_capacity(64),
            iface,
            view_mode: ViewMode::Default,
            selected_index: 0,
            connected: false,
            status_message: "Connecting to /run/miznd.sock...".to_string(),
            history: VecDeque::with_capacity(HISTORY_CAPACITY),
            theme: prefs.theme,
            font_preset: prefs.font_preset,
            font_size: prefs.font_size,
            graph_type: prefs.graph_type,
            show_customization: false,
            show_graph_types: false,
        }
    }

    pub fn ingest(&mut self, new_state: IpcState) {
        let (rx_bps, tx_bps) = new_state
            .active_process_telemetry
            .values()
            .fold((0u64, 0u64), |(rx, tx), p| {
                (
                    rx.saturating_add(p.reception_rate_bytes_per_second),
                    tx.saturating_add(p.transmission_rate_bytes_per_second),
                )
            });

        if self.history.len() >= HISTORY_CAPACITY {
            self.history.pop_front();
        }
        self.history.push_back(ThroughputSample { rx_bps, tx_bps });

        self.telemetry = new_state;
        self.connected = true;
        self.status_message = "Connected to kernel agent".to_string();

        let len = self.telemetry.active_process_telemetry.len();
        if len > 0 && self.selected_index >= len {
            self.selected_index = len - 1;
        }
    }

    pub fn sorted_processes(&self) -> Vec<&IpcProcessMetrics> {
        let mut procs: Vec<_> = self.telemetry.active_process_telemetry.values().collect();
        procs.sort_by(|a, b| {
            let aw = ["sshd", "nginx", "systemd"].contains(&a.process_nomenclature.as_str());
            let bw = ["sshd", "nginx", "systemd"].contains(&b.process_nomenclature.as_str());
            if aw && !bw {
                return std::cmp::Ordering::Less;
            }
            if bw && !aw {
                return std::cmp::Ordering::Greater;
            }
            let bv = b.transmission_rate_bytes_per_second + b.reception_rate_bytes_per_second;
            let av = a.transmission_rate_bytes_per_second + a.reception_rate_bytes_per_second;
            bv.cmp(&av)
        });
        procs
    }

    pub fn total_rates(&self) -> (u64, u64) {
        self.telemetry
            .active_process_telemetry
            .values()
            .fold((0u64, 0u64), |(rx, tx), p| {
                (
                    rx.saturating_add(p.reception_rate_bytes_per_second),
                    tx.saturating_add(p.transmission_rate_bytes_per_second),
                )
            })
    }

    pub fn move_up(&mut self) {
        if self.selected_index > 0 {
            self.selected_index -= 1;
        }
    }

    pub fn move_down(&mut self) {
        let len = self.telemetry.active_process_telemetry.len();
        if len > 0 && self.selected_index < len - 1 {
            self.selected_index += 1;
        }
    }

    pub fn kill_selected(&mut self) {
        if let Some(pid) = self.sorted_processes().get(self.selected_index).map(|p| p.process_identifier) {
            let _ = std::process::Command::new("kill")
                .arg("-9")
                .arg(pid.to_string())
                .spawn();
            self.status_message = format!("Sent SIGKILL to PID {pid}");
        }
    }

    pub fn drop_selected(&mut self) {
        if let Some(ip) = self
            .sorted_processes()
            .get(self.selected_index)
            .and_then(|p| p.last_resolved_remote_peer_ipv4)
        {
            self.block_ip(ip);
        }
    }

    fn send_command(&self, cmd: IpcCommand) -> bool {
        if let Ok(mut sock) = std::os::unix::net::UnixStream::connect("/run/miznd_cmd.sock") {
            let mut buf = [0u8; 128];
            let mut scratch = [0u8; 128];

            let len = {
                let mut ser = rkyv::ser::serializers::CompositeSerializer::new(
                    rkyv::ser::serializers::BufferSerializer::new(&mut buf),
                    rkyv::ser::serializers::BufferScratch::new(&mut scratch),
                    rkyv::Infallible,
                );
                if ser.serialize_value(&cmd).is_ok() {
                    ser.pos()
                } else {
                    0
                }
            };

            if len > 0 {
                return sock.write_all(&(len as u32).to_be_bytes()).is_ok()
                    && sock.write_all(&buf[..len]).is_ok();
            }
        }
        false
    }

    pub fn block_ip(&mut self, ip: u32) {
        let address = IpcAddress::V4(ip.to_ne_bytes());
        if !self.send_command(IpcCommand::BlockIp(address.clone())) {
            self.status_message = "Failed to send BlockIp command".to_string();
            return;
        }
        let addr = std::net::Ipv4Addr::from(ip.to_ne_bytes());
        if self.blocked_ips.len() >= 64 {
            self.blocked_ips.pop_front();
        }
        self.blocked_ips.push_back((address, format!("{addr} (15m)")));
        self.status_message = format!("Blocked {addr} for 15m");
    }

    pub fn unblock_last_ip(&mut self) {
        let Some((address, label)) = self.blocked_ips.back().cloned() else {
            return;
        };
        if self.send_command(IpcCommand::UnblockIp(address)) {
            self.blocked_ips.pop_back();
            self.status_message = format!("Unblocked {label}");
        }
    }

    pub fn set_theme(&mut self, theme: Theme) {
        self.theme = theme;
        self.save_preferences();
    }

    pub fn cycle_theme(&mut self, delta: isize) {
        let len = Theme::ALL.len() as isize;
        let current = Theme::ALL
            .iter()
            .position(|t| t == &self.theme)
            .unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(len) as usize;
        self.set_theme(Theme::ALL[next].clone());
    }

    pub fn set_font_preset(&mut self, preset: FontPreset) {
        self.font_preset = preset;
        self.save_preferences();
    }

    pub fn cycle_font(&mut self, delta: isize) {
        let len = FontPreset::ALL.len() as isize;
        let current = FontPreset::ALL
            .iter()
            .position(|f| *f == self.font_preset)
            .unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(len) as usize;
        self.set_font_preset(FontPreset::ALL[next]);
    }

    pub fn adjust_font_size(&mut self, delta: i16) {
        let next = (self.font_size as i16 + delta).clamp(MIN_FONT_SIZE as i16, MAX_FONT_SIZE as i16) as u16;
        if next != self.font_size {
            self.font_size = next;
            self.save_preferences();
        }
    }

    pub fn set_graph_type(&mut self, graph_type: GraphType) {
        self.graph_type = graph_type;
        self.save_preferences();
    }

    pub fn cycle_graph_type(&mut self, delta: isize) {
        let len = GraphType::ALL.len() as isize;
        let current = GraphType::ALL
            .iter()
            .position(|g| *g == self.graph_type)
            .unwrap_or(0) as isize;
        let next = (current + delta).rem_euclid(len) as usize;
        self.set_graph_type(GraphType::ALL[next]);
    }

    pub fn reset_customization(&mut self) {
        self.theme = Theme::TokyoNightStorm;
        self.font_preset = FontPreset::default();
        self.font_size = DEFAULT_FONT_SIZE;
        self.graph_type = GraphType::default();
        self.save_preferences();
    }

    fn save_preferences(&self) {
        Preferences {
            theme: self.theme.clone(),
            font_preset: self.font_preset,
            font_size: self.font_size,
            graph_type: self.graph_type,
        }
        .save();
    }

    pub fn block_top_ip(&mut self) {
        if let Some(ip) = self
            .telemetry
            .active_process_telemetry
            .values()
            .max_by_key(|p| p.transmission_rate_bytes_per_second + p.reception_rate_bytes_per_second)
            .and_then(|p| p.last_resolved_remote_peer_ipv4)
        {
            self.block_ip(ip);
        }
    }
}

pub fn decode_state(bytes: &[u8]) -> Result<IpcState, String> {
    let archived = rkyv::check_archived_root::<IpcState>(bytes)
        .map_err(|error| format!("validation failed: {error}"))?;
    rkyv::Deserialize::deserialize(archived, &mut rkyv::Infallible)
        .map_err(|error| format!("deserialization failed: {error:?}"))
}

#[derive(Debug, Clone)]
struct Preferences {
    theme: Theme,
    font_preset: FontPreset,
    font_size: u16,
    graph_type: GraphType,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            theme: Theme::TokyoNightStorm,
            font_preset: FontPreset::default(),
            font_size: DEFAULT_FONT_SIZE,
            graph_type: GraphType::default(),
        }
    }
}

impl Preferences {
    fn config_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("mizn").join("gui.conf"))
    }

    fn parse(raw: &str) -> Self {
        let mut prefs = Self::default();
        for line in raw.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "theme" => {
                    if let Some(theme) = Theme::ALL.iter().find(|t| t.to_string() == value) {
                        prefs.theme = theme.clone();
                    }
                }
                "font" => {
                    if let Some(preset) = FontPreset::from_key(value) {
                        prefs.font_preset = preset;
                    }
                }
                "font_size" => {
                    if let Ok(size) = value.parse::<u16>() {
                        prefs.font_size = size.clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
                    }
                }
                "graph_type" => {
                    if let Some(graph_type) = GraphType::from_key(value) {
                        prefs.graph_type = graph_type;
                    }
                }
                _ => {}
            }
        }
        prefs
    }

    fn serialize(&self) -> String {
        format!(
            "theme={}\nfont={}\nfont_size={}\ngraph_type={}\n",
            self.theme,
            self.font_preset.key(),
            self.font_size,
            self.graph_type.key()
        )
    }

    fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        std::fs::read_to_string(path)
            .map(|raw| Self::parse(&raw))
            .unwrap_or_default()
    }

    fn save(&self) {
        let Some(path) = Self::config_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            if std::fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        let _ = std::fs::write(path, self.serialize());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_round_trip_and_clamp() {
        let prefs = Preferences {
            theme: Theme::CatppuccinMocha,
            font_preset: FontPreset::AdwaitaMono,
            font_size: 14,
            graph_type: GraphType::Mirrored,
        };
        let parsed = Preferences::parse(&prefs.serialize());
        assert_eq!(parsed.theme, Theme::CatppuccinMocha);
        assert_eq!(parsed.font_preset, FontPreset::AdwaitaMono);
        assert_eq!(parsed.font_size, 14);
        assert_eq!(parsed.graph_type, GraphType::Mirrored);

        let clamped = Preferences::parse("theme=Unknown\nfont=unknown\nfont_size=99\ngraph_type=nope\n");
        assert_eq!(clamped.theme, Theme::TokyoNightStorm);
        assert_eq!(clamped.font_preset, FontPreset::OpenSansFira);
        assert_eq!(clamped.font_size, MAX_FONT_SIZE);
        assert_eq!(clamped.graph_type, GraphType::Line);
    }

    #[test]
    fn cycling_wraps_around() {
        let mut state = AppState {
            telemetry: IpcState::default(),
            blocked_ips: VecDeque::new(),
            iface: "eth0".to_string(),
            view_mode: ViewMode::Default,
            selected_index: 0,
            connected: false,
            status_message: String::new(),
            history: VecDeque::new(),
            theme: Theme::ALL[0].clone(),
            font_preset: FontPreset::ALL[0],
            font_size: DEFAULT_FONT_SIZE,
            graph_type: GraphType::ALL[0],
            show_customization: false,
            show_graph_types: false,
        };
        state.cycle_theme(-1);
        assert_eq!(state.theme, Theme::ALL[Theme::ALL.len() - 1]);
        state.cycle_font(-1);
        assert_eq!(state.font_preset, FontPreset::ALL[FontPreset::ALL.len() - 1]);
        state.cycle_graph_type(-1);
        assert_eq!(state.graph_type, GraphType::ALL[GraphType::ALL.len() - 1]);
    }
}
