use std::collections::VecDeque;
use std::io::Write;
use mizn_common::ipc::{IpcAddress, IpcCommand, IpcProcessMetrics, IpcState};
use rkyv::ser::Serializer;

const HISTORY_CAPACITY: usize = 120;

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

        Self {
            telemetry: IpcState::default(),
            blocked_ips: VecDeque::with_capacity(64),
            iface,
            view_mode: ViewMode::Default,
            selected_index: 0,
            connected: false,
            status_message: "Connecting to /run/miznd.sock...".to_string(),
            history: VecDeque::with_capacity(HISTORY_CAPACITY),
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
