use crate::headers::{IcmpHeader, Ipv6Header};
use crate::maps::BLOCKLIST_V6;
use crate::metrics::update_metrics;
use crate::parsing::transport::{TransportArgs, handle_transport_v4};
use crate::parsing::{
    PROTO_ICMP6, PROTO_TCP, PROTO_UDP, collapse_pkt_offset, make_flow_key, ptr_at,
};
use aya_ebpf::{bindings::xdp_action, programs::XdpContext};
use core::mem;

#[inline(always)]
pub unsafe fn skip_extension_headers(
    ctx: &XdpContext,
    mut next: u8,
    mut xoff: usize,
    pkt_len: usize,
) -> Option<(u8, usize)> {
    // shortcut: chains deeper than six extension headers are skipped; raise the bound if used.
    let mut headers = 0;
    while matches!(next, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) && headers < 6 {
        let fields: *const [u8; 2] = unsafe { ptr_at(ctx, xoff).ok()? };
        let following = unsafe { (*fields)[0] };
        let hdr_len = unsafe { (*fields)[1] as usize };
        let length = match next {
            44 => {
                let fragment: *const u16 = unsafe { ptr_at(ctx, xoff + 2).ok()? };
                if u16::from_be(unsafe { *fragment }) & 0xfff8 != 0 {
                    return None;
                }
                8
            }
            51 => (hdr_len + 2) * 4,
            _ => (hdr_len + 1) * 8,
        };
        if length < 8 || length > pkt_len.saturating_sub(xoff) {
            return None;
        }
        // Collapse `xoff` per header so Frag/AH/other length branches merge instead of exploring 3^6 paths.
        xoff = collapse_pkt_offset(0, xoff + length)?;
        next = following;
        headers += 1;
    }
    if matches!(next, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140) {
        return None;
    }
    Some((next, xoff))
}

#[inline(always)]
pub unsafe fn parse_ipv6(ctx: &XdpContext, ip_offset: usize, depth: u8) -> Result<u32, ()> {
    // Only support 1 level of encapsulation
    if depth > 0 {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip6: *const Ipv6Header = ptr_at(ctx, ip_offset)?;

    if BLOCKLIST_V6.get(&(*ip6).source_address).is_some()
        || BLOCKLIST_V6.get(&(*ip6).destination_address).is_some()
    {
        return Ok(xdp_action::XDP_DROP);
    }

    let pkt_len = ctx.data_end() - ctx.data();
    let Some((next, xport)) = skip_extension_headers(
        ctx,
        (*ip6).next_header,
        ip_offset + mem::size_of::<Ipv6Header>(),
        pkt_len,
    ) else {
        return Ok(xdp_action::XDP_PASS);
    };

    let src_ip = (*ip6).source_address;
    let dst_ip = (*ip6).destination_address;
    let pkt_len = pkt_len as u64;

    match next {
        PROTO_TCP | PROTO_UDP => handle_transport_v4(
            ctx,
            &TransportArgs {
                xport_off: xport,
                protocol: next,
                src_ip,
                dst_ip,
                pkt_len,
            },
        ),
        PROTO_ICMP6 => {
            let icmp: *const IcmpHeader = ptr_at(ctx, xport)?;
            let key = make_flow_key(
                src_ip,
                dst_ip,
                (*icmp).icmp_type as u16,
                (*icmp).code as u16,
                PROTO_ICMP6,
            );
            update_metrics(&key, pkt_len, 0);
            Ok(xdp_action::XDP_PASS)
        }
        _ => Ok(xdp_action::XDP_PASS),
    }
}
