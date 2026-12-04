//! Packet parsing for the TC egress classifier.
//!
//! TC packet data may be non-linear, so use `bpf_skb_load_bytes` through
//! `TcContext::load` instead of XDP's direct packet pointers.

use aya_ebpf::programs::TcContext;
use mizn_common::bpf::FlowKey;

use crate::headers::{EthernetHeader, IcmpHeader, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader};
use crate::maps::{NAME_SCRATCH, PORT_SCAN_TX};
use crate::metrics::{update_tx_metrics, update_tx_metrics_with_sni};
use crate::parsing::{
    ETH_IPV4, ETH_IPV6, ETH_QINQ, ETH_VLAN, PROTO_ICMP, PROTO_ICMP6, PROTO_TCP, PROTO_UDP,
    ipv4_to_v6_mapped, make_flow_key,
};
use crate::port_scan::record_probe;

#[inline(always)]
fn load<T>(ctx: &TcContext, offset: usize) -> Result<T, ()> {
    ctx.load(offset).map_err(|_| ())
}

#[inline(always)]
fn ethernet_payload(
    ctx: &TcContext,
    mut offset: usize,
    mut ether_type: u16,
) -> Result<(usize, u16), ()> {
    // shortcut: stacks deeper than two VLAN tags are skipped; raise the bound if used.
    let mut tags = 0;
    while (ether_type == ETH_VLAN || ether_type == ETH_QINQ) && tags < 2 {
        ether_type = u16::from_be(load(ctx, offset + 2)?);
        offset += 4;
        tags += 1;
    }
    Ok((offset, ether_type))
}

#[inline(always)]
pub fn process_packet(ctx: &TcContext) -> Result<(), ()> {
    let eth: EthernetHeader = load(ctx, 0)?;
    let (offset, ether_type) = ethernet_payload(
        ctx,
        core::mem::size_of::<EthernetHeader>(),
        u16::from_be(eth.ether_type),
    )?;
    match ether_type {
        ETH_IPV4 => process_ipv4(ctx, offset),
        ETH_IPV6 => process_ipv6(ctx, offset),
        _ => Ok(()),
    }
}

#[inline(always)]
fn process_ipv4(ctx: &TcContext, ip_offset: usize) -> Result<(), ()> {
    let ip: Ipv4Header = load(ctx, ip_offset)?;
    let ihl = ((ip.version_ihl & 0x0f) as usize) << 2;
    // Reject malformed headers before using their claimed transport offset.
    if ihl < core::mem::size_of::<Ipv4Header>() {
        return Err(());
    }
    if u16::from_be(ip.fragment_offset) & 0x1fff != 0 {
        return Ok(());
    }

    let src_ip = ipv4_to_v6_mapped(ip.source_address);
    let dst_ip = ipv4_to_v6_mapped(ip.destination_address);
    process_transport(ctx, ip_offset + ihl, ip.protocol, src_ip, dst_ip)
}

#[inline(always)]
fn process_ipv6(ctx: &TcContext, ip_offset: usize) -> Result<(), ()> {
    let ip: Ipv6Header = load(ctx, ip_offset)?;
    let mut protocol = ip.next_header;
    let mut offset = ip_offset + core::mem::size_of::<Ipv6Header>();
    // shortcut: chains deeper than six extension headers are skipped; raise the bound if used.
    let mut headers = 0;
    while matches!(protocol, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) && headers < 6 {
        let fields: [u8; 2] = load(ctx, offset)?;
        let length = match protocol {
            44 => {
                if u16::from_be(load::<u16>(ctx, offset + 2)?) & 0xfff8 != 0 {
                    return Ok(());
                }
                8
            }
            51 => (fields[1] as usize + 2) * 4,
            _ => (fields[1] as usize + 1) * 8,
        };
        if length < 8 || length > (ctx.len() as usize).saturating_sub(offset) {
            return Ok(());
        }
        let Ok(next_off) = u32::try_from(offset + length) else {
            return Ok(());
        };
        let Some(scratch) = NAME_SCRATCH.get_ptr_mut(1) else {
            return Ok(());
        };
        // Collapse `offset` per header so Frag/AH/other length branches merge instead of exploring 3^6 paths.
        // SAFETY: TC owns `NAME_SCRATCH[1]` with BH disabled until `extract_tc_hostname` runs later.
        offset = unsafe {
            core::ptr::write_volatile(&raw mut (*scratch).offset, next_off);
            core::ptr::read_volatile(&raw const (*scratch).offset) as usize
        };
        protocol = fields[0];
        headers += 1;
    }
    if matches!(protocol, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) {
        return Ok(());
    }
    process_transport(
        ctx,
        offset,
        protocol,
        ip.source_address,
        ip.destination_address,
    )
}

#[inline(always)]
fn process_transport(
    ctx: &TcContext,
    offset: usize,
    protocol: u8,
    source_ip: [u8; 16],
    destination_ip: [u8; 16],
) -> Result<(), ()> {
    let packet_len = ctx.len() as u64;
    let (source_port, destination_port, flags, payload_offset) = match protocol {
        PROTO_TCP => {
            let tcp: TcpHeader = load(ctx, offset)?;
            let header_len = ((tcp.data_offset_reserved >> 4) as usize) << 2;
            if header_len < core::mem::size_of::<TcpHeader>()
                || offset + header_len > ctx.len() as usize
            {
                return Err(());
            }
            (
                u16::from_be(tcp.source_port),
                u16::from_be(tcp.destination_port),
                tcp.flags,
                offset + header_len,
            )
        }
        PROTO_UDP => {
            let udp: UdpHeader = load(ctx, offset)?;
            (
                u16::from_be(udp.source_port),
                u16::from_be(udp.destination_port),
                0,
                offset + core::mem::size_of::<UdpHeader>(),
            )
        }
        PROTO_ICMP | PROTO_ICMP6 => {
            let icmp: IcmpHeader = load(ctx, offset)?;
            (icmp.icmp_type as u16, icmp.code as u16, 0, offset)
        }
        _ => return Ok(()),
    };

    if protocol == PROTO_TCP {
        record_probe(&PORT_SCAN_TX, 1, source_ip, destination_port, flags);
    }
    let key: FlowKey = unsafe {
        make_flow_key(
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol,
        )
    };
    unsafe {
        if protocol == PROTO_TCP || protocol == PROTO_UDP {
            update_tx_metrics_with_sni(
                ctx,
                &key,
                packet_len,
                flags,
                protocol,
                destination_port,
                payload_offset,
            );
        } else {
            update_tx_metrics(&key, packet_len, flags);
        }
    };
    Ok(())
}
