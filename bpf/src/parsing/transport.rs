use crate::headers::{EthernetHeader, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader, VxlanHeader};
use crate::maps::{BLOCKLIST, BLOCKLIST_V6, PORT_SCAN_RX};
use crate::metrics::update_metrics_with_sni;
use crate::parsing::{
    ETH_IPV4, ETH_IPV6, PORT_VXLAN, PROTO_TCP, PROTO_UDP, ethernet_payload, make_flow_key, ptr_at,
};
use crate::port_scan::record_probe;
use aya_ebpf::{bindings::xdp_action, programs::XdpContext};
use core::mem;
use mizn_common::bpf::FlowKey;

pub struct TransportArgs {
    pub xport_off: usize,
    pub protocol: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub pkt_len: u64,
}

#[inline(always)]
unsafe fn inner_ip_off_for_vxlan(ctx: &XdpContext, udp_off: usize) -> Option<(usize, u16)> {
    let inner_eth_off = udp_off + 8 + mem::size_of::<VxlanHeader>();
    let inner_eth: *const EthernetHeader = ptr_at(ctx, inner_eth_off).ok()?;
    let etype = u16::from_be((*inner_eth).ether_type);
    let offset = inner_eth_off + mem::size_of::<EthernetHeader>();
    ethernet_payload(ctx, offset, etype).ok()
}

#[inline(always)]
unsafe fn dispatch_flat(ctx: &XdpContext, ip_off: usize, etype: u16) -> Result<u32, ()> {
    let (ip_off, etype) = ethernet_payload(ctx, ip_off, etype)?;
    match etype {
        ETH_IPV4 => {
            let ip: *const Ipv4Header = ptr_at(ctx, ip_off)?;
            if BLOCKLIST.get(&(*ip).source_address).is_some()
                || BLOCKLIST.get(&(*ip).destination_address).is_some()
            {
                return Ok(xdp_action::XDP_DROP);
            }
            let proto = (*ip).protocol;
            let ihl = (((*ip).version_ihl & 0x0F) as usize) << 2;
            if ihl < mem::size_of::<Ipv4Header>()
                || u16::from_be((*ip).fragment_offset) & 0x1fff != 0
            {
                return Ok(xdp_action::XDP_PASS);
            }
            let xoff = ip_off + ihl;
            let pkt_len = (ctx.data_end() - ctx.data()) as u64;
            let src_ip = crate::parsing::ipv4_to_v6_mapped((*ip).source_address);
            let dst_ip = crate::parsing::ipv4_to_v6_mapped((*ip).destination_address);
            process_transport_flat(ctx, xoff, proto, src_ip, dst_ip, pkt_len)
        }
        ETH_IPV6 => {
            let ip6: *const Ipv6Header = ptr_at(ctx, ip_off)?;
            if BLOCKLIST_V6.get(&(*ip6).source_address).is_some()
                || BLOCKLIST_V6.get(&(*ip6).destination_address).is_some()
            {
                return Ok(xdp_action::XDP_DROP);
            }
            let mut proto = (*ip6).next_header;
            let mut xoff = ip_off + mem::size_of::<Ipv6Header>();
            // shortcut: chains deeper than six extension headers are skipped; raise the bound if used.
            let mut headers = 0;
            while matches!(proto, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) && headers < 6 {
                let fields: *const [u8; 2] = ptr_at(ctx, xoff)?;
                let following = (*fields)[0];
                let length = match proto {
                    44 => {
                        let fragment: *const u16 = ptr_at(ctx, xoff + 2)?;
                        if u16::from_be(*fragment) & 0xfff8 != 0 {
                            return Ok(xdp_action::XDP_PASS);
                        }
                        8
                    }
                    51 => ((*fields)[1] as usize + 2) * 4,
                    _ => ((*fields)[1] as usize + 1) * 8,
                };
                if xoff + length > ctx.data_end() - ctx.data() {
                    return Ok(xdp_action::XDP_PASS);
                }
                proto = following;
                xoff += length;
                headers += 1;
            }
            if matches!(proto, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) {
                return Ok(xdp_action::XDP_PASS);
            }
            let pkt_len = (ctx.data_end() - ctx.data()) as u64;
            process_transport_flat(
                ctx,
                xoff,
                proto,
                (*ip6).source_address,
                (*ip6).destination_address,
                pkt_len,
            )
        }
        _ => Ok(xdp_action::XDP_PASS),
    }
}

#[inline(always)]
unsafe fn process_transport_flat(
    ctx: &XdpContext,
    xoff: usize,
    proto: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    pkt_len: u64,
) -> Result<u32, ()> {
    if proto != PROTO_TCP && proto != PROTO_UDP {
        return Ok(xdp_action::XDP_PASS);
    }
    let (sp, dp, payload_off, flags) = if proto == PROTO_TCP {
        let tcp: *const TcpHeader = ptr_at(ctx, xoff)?;
        let thlen = (((*tcp).data_offset_reserved >> 4) as usize) << 2;
        if thlen < mem::size_of::<TcpHeader>() || xoff + thlen > ctx.data_end() - ctx.data() {
            return Ok(xdp_action::XDP_PASS);
        }
        (
            u16::from_be((*tcp).source_port),
            u16::from_be((*tcp).destination_port),
            xoff + thlen,
            (*tcp).flags,
        )
    } else {
        let udp: *const UdpHeader = ptr_at(ctx, xoff)?;
        (
            u16::from_be((*udp).source_port),
            u16::from_be((*udp).destination_port),
            xoff + 8,
            0u8,
        )
    };
    let key = make_flow_key(src_ip, dst_ip, sp, dp, proto);
    if proto == PROTO_TCP {
        record_probe(&PORT_SCAN_RX, 0, src_ip, dp, flags);
    }
    update_metrics_with_sni(ctx, &key, pkt_len, flags, proto, dp, payload_off);
    Ok(xdp_action::XDP_PASS)
}

#[inline(always)]
pub unsafe fn handle_transport_v4(ctx: &XdpContext, args: &TransportArgs) -> Result<u32, ()> {
    let (src_port, dst_port, payload_off, flags) = if args.protocol == PROTO_TCP {
        let tcp: *const TcpHeader = ptr_at(ctx, args.xport_off)?;
        let thlen = (((*tcp).data_offset_reserved >> 4) as usize) << 2;
        if thlen < mem::size_of::<TcpHeader>()
            || args.xport_off + thlen > ctx.data_end() - ctx.data()
        {
            return Ok(xdp_action::XDP_PASS);
        }
        (
            u16::from_be((*tcp).source_port),
            u16::from_be((*tcp).destination_port),
            args.xport_off + thlen,
            (*tcp).flags,
        )
    } else {
        let udp: *const UdpHeader = ptr_at(ctx, args.xport_off)?;
        let sp = u16::from_be((*udp).source_port);
        let dp = u16::from_be((*udp).destination_port);
        if dp == PORT_VXLAN || sp == PORT_VXLAN {
            if let Some((inner_ip_off, etype)) = inner_ip_off_for_vxlan(ctx, args.xport_off) {
                return dispatch_flat(ctx, inner_ip_off, etype);
            }
            return Ok(xdp_action::XDP_PASS);
        }
        (sp, dp, args.xport_off + 8, 0u8)
    };
    let key = make_flow_key(args.src_ip, args.dst_ip, src_port, dst_port, args.protocol);
    if args.protocol == PROTO_TCP {
        record_probe(&PORT_SCAN_RX, 0, args.src_ip, dst_port, flags);
    }
    update_metrics_with_sni(
        ctx,
        &key,
        args.pkt_len,
        flags,
        args.protocol,
        dst_port,
        payload_off,
    );
    Ok(xdp_action::XDP_PASS)
}
