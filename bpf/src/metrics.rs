use crate::maps::{EMPTY_METRICS, FLOW_METRICS_RX, FLOW_METRICS_TX};
use crate::parsing::names::{extract_tc_hostname, extract_xdp_hostname};
use crate::parsing::{PORT_DNS, PROTO_TCP, PROTO_UDP};
use aya_ebpf::maps::LruPerCpuHashMap;
use aya_ebpf::programs::{TcContext, XdpContext};
use mizn_common::bpf::{FlowKey, FlowMetrics};

#[inline(always)]
fn may_carry_hostname(protocol: u8, dst_port: u16) -> bool {
    protocol == PROTO_TCP || (protocol == PROTO_UDP && dst_port == PORT_DNS)
}

#[inline(always)]
unsafe fn insert_fresh_metrics(
    map: &LruPerCpuHashMap<FlowKey, FlowMetrics>,
    template_slot: u32,
    key: &FlowKey,
    pkt_len: u64,
    flags: u8,
) {
    let Some(ptr) = EMPTY_METRICS.get_ptr_mut(template_slot) else {
        return;
    };
    // SAFETY: Each hook owns a dedicated per-CPU array slot with BH disabled, and
    // `sni` / padding bytes in `EMPTY_METRICS` remain zero-initialized from map creation.
    unsafe {
        (*ptr).bytes = pkt_len;
        (*ptr).packets = 1;
        (*ptr).tcp_flags = flags;
        let _ = map.insert(key, &*ptr, 0);
    }
}

#[inline(always)]
pub unsafe fn update_metrics(key: &FlowKey, pkt_len: u64, flags: u8) {
    if let Some(m) = FLOW_METRICS_RX.get_ptr_mut(key) {
        unsafe {
            (*m).bytes += pkt_len;
            (*m).packets += 1;
            (*m).tcp_flags |= flags;
        }
    } else {
        unsafe { insert_fresh_metrics(&FLOW_METRICS_RX, 0, key, pkt_len, flags) };
    }
}

#[inline(always)]
pub unsafe fn update_metrics_with_sni(
    ctx: &XdpContext,
    key: &FlowKey,
    pkt_len: u64,
    flags: u8,
    protocol: u8,
    dst_port: u16,
    payload_off: usize,
) {
    if let Some(m) = FLOW_METRICS_RX.get_ptr_mut(key) {
        unsafe {
            (*m).bytes += pkt_len;
            (*m).packets += 1;
            (*m).tcp_flags |= flags;
            if (*m).sni[0] == 0 && may_carry_hostname(protocol, dst_port) {
                let _ = extract_xdp_hostname(ctx, protocol, dst_port, payload_off, &mut (*m).sni);
            }
        }
    } else {
        unsafe { insert_fresh_metrics(&FLOW_METRICS_RX, 0, key, pkt_len, flags) };
        if may_carry_hostname(protocol, dst_port)
            && let Some(m) = FLOW_METRICS_RX.get_ptr_mut(key)
        {
            unsafe {
                let _ = extract_xdp_hostname(ctx, protocol, dst_port, payload_off, &mut (*m).sni);
            }
        }
    }
}

/// Account a packet seen by the TC egress hook. This deliberately does not
/// share the XDP map: XDP can only observe ingress packets.
#[inline(always)]
pub unsafe fn update_tx_metrics(key: &FlowKey, pkt_len: u64, flags: u8) {
    if let Some(m) = FLOW_METRICS_TX.get_ptr_mut(key) {
        unsafe {
            (*m).bytes += pkt_len;
            (*m).packets += 1;
            (*m).tcp_flags |= flags;
        }
    } else {
        unsafe { insert_fresh_metrics(&FLOW_METRICS_TX, 1, key, pkt_len, flags) };
    }
}

/// Account an egress packet and retain the first hostname observed for its
/// flow. Client TLS handshakes normally travel in this direction, so parsing
/// only at XDP ingress would never populate SNI for local clients.
#[inline(always)]
pub unsafe fn update_tx_metrics_with_sni(
    ctx: &TcContext,
    key: &FlowKey,
    pkt_len: u64,
    flags: u8,
    protocol: u8,
    dst_port: u16,
    payload_off: usize,
) {
    if let Some(m) = FLOW_METRICS_TX.get_ptr_mut(key) {
        unsafe {
            (*m).bytes += pkt_len;
            (*m).packets += 1;
            (*m).tcp_flags |= flags;
            if (*m).sni[0] == 0 && may_carry_hostname(protocol, dst_port) {
                let _ = extract_tc_hostname(ctx, protocol, dst_port, payload_off, &mut (*m).sni);
            }
        }
    } else {
        unsafe { insert_fresh_metrics(&FLOW_METRICS_TX, 1, key, pkt_len, flags) };
        if may_carry_hostname(protocol, dst_port)
            && let Some(m) = FLOW_METRICS_TX.get_ptr_mut(key)
        {
            unsafe {
                let _ = extract_tc_hostname(ctx, protocol, dst_port, payload_off, &mut (*m).sni);
            }
        }
    }
}
