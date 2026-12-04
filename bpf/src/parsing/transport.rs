use crate::headers::{EthernetHeader, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader, VxlanHeader};
use crate::maps::{BLOCKLIST, BLOCKLIST_V6, PORT_SCAN_RX};
use crate::metrics::update_metrics_with_sni;
use crate::parsing::ipv6::skip_extension_headers;
use crate::parsing::{
    ETH_IPV4, ETH_IPV6, PORT_VXLAN, PROTO_TCP, PROTO_UDP, collapse_pkt_offset, ethernet_payload,
    make_flow_key, ptr_at,
};
use crate::port_scan::record_probe;
use aya_ebpf::{bindings::xdp_action, programs::XdpContext};
use core::mem;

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
    let inner_eth: *const EthernetHeader = unsafe { ptr_at(ctx, inner_eth_off).ok()? };
    let etype = u16::from_be(unsafe { (*inner_eth).ether_type });
    let offset = inner_eth_off + mem::size_of::<EthernetHeader>();
    unsafe { ethernet_payload(ctx, offset, etype).ok() }
}

// Inline into `handle_transport_v4` and `dispatch_flat` so VXLAN + IPv6 call chains
// stay well below the kernel verifier's 512-byte total stack depth limit.
#[inline(always)]
unsafe fn finish_transport(ctx: &XdpContext, args: &TransportArgs) -> Result<u32, ()> {
    if args.protocol != PROTO_TCP && args.protocol != PROTO_UDP {
        return Ok(xdp_action::XDP_PASS);
    }
    let Some(xoff) = collapse_pkt_offset(0, args.xport_off) else {
        return Ok(xdp_action::XDP_PASS);
    };
    let (sp, dp, payload_off, flags) = if args.protocol == PROTO_TCP {
        let tcp: *const TcpHeader = unsafe { ptr_at(ctx, xoff)? };
        let thlen = (((unsafe { (*tcp).data_offset_reserved }) >> 4) as usize) << 2;
        if thlen < mem::size_of::<TcpHeader>() || xoff + thlen > ctx.data_end() - ctx.data() {
            return Ok(xdp_action::XDP_PASS);
        }
        (
            u16::from_be(unsafe { (*tcp).source_port }),
            u16::from_be(unsafe { (*tcp).destination_port }),
            xoff + thlen,
            unsafe { (*tcp).flags },
        )
    } else {
        let udp: *const UdpHeader = unsafe { ptr_at(ctx, xoff)? };
        (
            u16::from_be(unsafe { (*udp).source_port }),
            u16::from_be(unsafe { (*udp).destination_port }),
            xoff + 8,
            0u8,
        )
    };
    if args.protocol == PROTO_TCP {
        record_probe(&PORT_SCAN_RX, 0, args.src_ip, dp, flags);
    }
    let key = unsafe { make_flow_key(args.src_ip, args.dst_ip, sp, dp, args.protocol) };
    unsafe { update_metrics_with_sni(ctx, &key, args.pkt_len, flags, args.protocol, dp, payload_off) };
    Ok(xdp_action::XDP_PASS)
}

#[inline(never)]
unsafe fn dispatch_flat(ctx: &XdpContext, ip_off: usize, etype: u16) -> Result<u32, ()> {
    // Collapse outer header offset before entering VXLAN inner L3 so all outer encapsulation paths merge.
    let Some(ip_off) = collapse_pkt_offset(0, ip_off) else {
        return Ok(xdp_action::XDP_PASS);
    };
    match etype {
        ETH_IPV4 => {
            let ip: *const Ipv4Header = unsafe { ptr_at(ctx, ip_off)? };
            if unsafe {
                BLOCKLIST.get(&(*ip).source_address).is_some()
                    || BLOCKLIST.get(&(*ip).destination_address).is_some()
            } {
                return Ok(xdp_action::XDP_DROP);
            }
            let proto = unsafe { (*ip).protocol };
            let ihl = (((unsafe { (*ip).version_ihl }) & 0x0F) as usize) << 2;
            if ihl < mem::size_of::<Ipv4Header>()
                || u16::from_be(unsafe { (*ip).fragment_offset }) & 0x1fff != 0
            {
                return Ok(xdp_action::XDP_PASS);
            }
            let args = TransportArgs {
                xport_off: ip_off + ihl,
                protocol: proto,
                src_ip: crate::parsing::ipv4_to_v6_mapped(unsafe { (*ip).source_address }),
                dst_ip: crate::parsing::ipv4_to_v6_mapped(unsafe { (*ip).destination_address }),
                pkt_len: (ctx.data_end() - ctx.data()) as u64,
            };
            unsafe { finish_transport(ctx, &args) }
        }
        ETH_IPV6 => {
            let ip6: *const Ipv6Header = unsafe { ptr_at(ctx, ip_off)? };
            if unsafe {
                BLOCKLIST_V6.get(&(*ip6).source_address).is_some()
                    || BLOCKLIST_V6.get(&(*ip6).destination_address).is_some()
            } {
                return Ok(xdp_action::XDP_DROP);
            }
            let pkt_len = ctx.data_end() - ctx.data();
            let Some((proto, xoff)) = (unsafe {
                skip_extension_headers(
                    ctx,
                    (*ip6).next_header,
                    ip_off + mem::size_of::<Ipv6Header>(),
                    pkt_len,
                )
            }) else {
                return Ok(xdp_action::XDP_PASS);
            };
            let args = TransportArgs {
                xport_off: xoff,
                protocol: proto,
                src_ip: unsafe { (*ip6).source_address },
                dst_ip: unsafe { (*ip6).destination_address },
                pkt_len: pkt_len as u64,
            };
            unsafe { finish_transport(ctx, &args) }
        }
        _ => Ok(xdp_action::XDP_PASS),
    }
}

#[inline(always)]
pub unsafe fn handle_transport_v4(ctx: &XdpContext, args: &TransportArgs) -> Result<u32, ()> {
    if args.protocol == PROTO_UDP {
        let udp: *const UdpHeader = unsafe { ptr_at(ctx, args.xport_off)? };
        let sp = u16::from_be(unsafe { (*udp).source_port });
        let dp = u16::from_be(unsafe { (*udp).destination_port });
        if dp == PORT_VXLAN || sp == PORT_VXLAN {
            if let Some((inner_ip_off, etype)) =
                unsafe { inner_ip_off_for_vxlan(ctx, args.xport_off) }
            {
                return unsafe { dispatch_flat(ctx, inner_ip_off, etype) };
            }
            return Ok(xdp_action::XDP_PASS);
        }
    }
    unsafe { finish_transport(ctx, args) }
}
