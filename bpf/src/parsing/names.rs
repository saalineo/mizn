//! Bounded, best-effort application name extraction.
//!
//! XDP sees individual packets, not TCP streams. These parsers therefore only
//! inspect a complete name in the current packet; they intentionally do not
//! attempt TCP reassembly in eBPF.

use core::ffi::c_void;

use aya_ebpf::helpers::{bpf_skb_load_bytes, bpf_xdp_get_buff_len, bpf_xdp_load_bytes};
use aya_ebpf::programs::{TcContext, XdpContext};
use mizn_common::names::{
    MAX_DNS_WIRE_LEN, NAME_CAPACITY, NameScratch, SCRATCH_BUF_LEN, copy_validated_name,
    parse_dns_qname, parse_http_host,
};

use crate::maps::NAME_SCRATCH;
use crate::parsing::{PORT_DNS, PORT_HTTP, PROTO_TCP, PROTO_UDP};

// shortcut: skip records over 18 KiB, raise the cap if larger ClientHellos are needed.
const MAX_TLS_RECORD_LEN: usize = 18_432;
// shortcut: inspect only the first sixteen extensions, raise if SNI commonly appears later.
const MAX_TLS_EXTENSIONS: usize = 16;
// shortcut: inspect only the first server name, raise if clients need later entries.
const MAX_SERVER_NAMES: usize = 1;

trait PacketSource {
    fn packet_len(&self) -> usize;
    fn scratch_index(&self) -> u32;
    unsafe fn load_bytes_raw(&self, offset: u32, dst: *mut c_void, len: u32) -> bool;

    #[inline(always)]
    fn load_fixed<const N: usize>(&self, offset: usize, dst: &mut [u8; N]) -> bool {
        let Ok(offset) = u32::try_from(offset) else {
            return false;
        };
        let Ok(len) = u32::try_from(N) else {
            return false;
        };
        // SAFETY: `dst` points to `N` writable bytes on the caller stack.
        unsafe { self.load_bytes_raw(offset, dst.as_mut_ptr().cast(), len) }
    }
}

struct XdpSource<'a> {
    ctx: &'a XdpContext,
}

impl PacketSource for XdpSource<'_> {
    #[inline(always)]
    fn packet_len(&self) -> usize {
        // SAFETY: `self.ctx.ctx` is a live `xdp_md` pointer for the hook invocation.
        unsafe { bpf_xdp_get_buff_len(self.ctx.ctx) as usize }
    }

    #[inline(always)]
    fn scratch_index(&self) -> u32 {
        0
    }

    #[inline(always)]
    unsafe fn load_bytes_raw(&self, offset: u32, dst: *mut c_void, len: u32) -> bool {
        unsafe { bpf_xdp_load_bytes(self.ctx.ctx, offset, dst, len) == 0 }
    }
}

struct TcSource<'a> {
    ctx: &'a TcContext,
}

impl PacketSource for TcSource<'_> {
    #[inline(always)]
    fn packet_len(&self) -> usize {
        self.ctx.len() as usize
    }

    #[inline(always)]
    fn scratch_index(&self) -> u32 {
        1
    }

    #[inline(always)]
    unsafe fn load_bytes_raw(&self, offset: u32, dst: *mut c_void, len: u32) -> bool {
        unsafe { bpf_skb_load_bytes(self.ctx.skb.skb.cast(), offset, dst, len) == 0 }
    }
}

#[inline(never)]
pub unsafe fn extract_xdp_hostname(
    ctx: &XdpContext,
    protocol: u8,
    dst_port: u16,
    payload_off: usize,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    extract_hostname(&XdpSource { ctx }, protocol, dst_port, payload_off, output)
}

#[inline(never)]
pub fn extract_tc_hostname(
    ctx: &TcContext,
    protocol: u8,
    dst_port: u16,
    payload_off: usize,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    extract_hostname(&TcSource { ctx }, protocol, dst_port, payload_off, output)
}

#[inline(always)]
fn extract_hostname<P: PacketSource>(
    src: &P,
    protocol: u8,
    dst_port: u16,
    payload_off: usize,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    let Some(scratch_ptr) = NAME_SCRATCH.get_ptr_mut(src.scratch_index()) else {
        return false;
    };
    // SAFETY: Each hook uses its dedicated per-CPU array slot with BH disabled.
    let scratch = unsafe { &mut *scratch_ptr };
    let pkt_len = src.packet_len();
    let Ok(payload_u32) = u32::try_from(payload_off) else {
        return false;
    };
    // Collapse caller-derived `payload_off` bounds into a uniform `u32` scalar so IPv4/IPv6/VXLAN
    // paths share one verifier exploration of the name parsers.
    // SAFETY: Each hook owns `src.scratch_index()` with BH disabled.
    unsafe { core::ptr::write_volatile(&raw mut scratch.offset, payload_u32) };
    let payload_off = (unsafe { core::ptr::read_volatile(&raw const scratch.offset) }) as usize;
    if payload_off >= pkt_len {
        return false;
    }

    if protocol == PROTO_TCP && extract_tls_sni(src, pkt_len, payload_off, scratch, output) {
        return true;
    }
    if protocol == PROTO_TCP && dst_port == PORT_HTTP {
        return extract_http_host(src, pkt_len, payload_off, scratch, output);
    }
    if (protocol == PROTO_UDP || protocol == PROTO_TCP) && dst_port == PORT_DNS {
        // TCP DNS prefixes the DNS message with its two-byte length field.
        let header_skip = if protocol == PROTO_TCP { 14 } else { 12 };
        let Some(qname) = payload_off.checked_add(header_skip) else {
            return false;
        };
        return extract_dns_qname(src, pkt_len, qname, scratch, output);
    }
    false
}

#[inline(always)]
fn load_at<P: PacketSource, const N: usize>(
    src: &P,
    base_off: usize,
    dst_off: usize,
    scratch: &mut NameScratch,
) -> bool {
    if N > SCRATCH_BUF_LEN {
        return false;
    }
    let dst_off = dst_off & 0xff;
    if dst_off > SCRATCH_BUF_LEN - N {
        return false;
    }
    let Some(pkt_off) = base_off.checked_add(dst_off) else {
        return false;
    };
    let Ok(pkt_off) = u32::try_from(pkt_off) else {
        return false;
    };
    // SAFETY: `dst_off <= SCRATCH_BUF_LEN - N` guarantees `[dst_off .. dst_off + N]` lies within `scratch.buf`.
    unsafe {
        let dst = scratch.buf.as_mut_ptr().add(dst_off).cast();
        src.load_bytes_raw(pkt_off, dst, N as u32)
    }
}

#[inline(always)]
fn load_bucket<P: PacketSource, const N: usize>(
    src: &P,
    base_off: usize,
    avail: usize,
    scratch: &mut NameScratch,
) -> bool {
    if !load_at::<P, N>(src, base_off, 0, scratch) {
        return false;
    }
    if avail <= N {
        return true;
    }
    // Masking keeps the tail offset bounded to `[0, N - 1]` so the verifier accepts
    // the second overlapping constant-size load without binary-chunk branching.
    let tail = (avail - N) & (N - 1);
    load_at::<P, N>(src, base_off, tail, scratch)
}

/// Copy `avail` (`1..=SCRATCH_BUF_LEN`) bytes from `offset` into `scratch.buf` using
/// at most two overlapping constant-size helper calls so verifier paths stay linear.
#[inline(never)]
fn load_window<P: PacketSource>(
    src: &P,
    pkt_len: usize,
    offset: usize,
    max_len: usize,
    scratch: &mut NameScratch,
) -> bool {
    if offset >= pkt_len || max_len == 0 || max_len > SCRATCH_BUF_LEN {
        return false;
    }
    let avail = core::cmp::min(max_len, pkt_len - offset);
    if avail == 0 {
        return false;
    }
    if avail == SCRATCH_BUF_LEN {
        load_at::<P, SCRATCH_BUF_LEN>(src, offset, 0, scratch)
    } else if avail >= 128 {
        load_bucket::<P, 128>(src, offset, avail, scratch)
    } else if avail >= 64 {
        load_bucket::<P, 64>(src, offset, avail, scratch)
    } else if avail >= 32 {
        load_bucket::<P, 32>(src, offset, avail, scratch)
    } else if avail >= 16 {
        load_bucket::<P, 16>(src, offset, avail, scratch)
    } else if avail >= 8 {
        load_bucket::<P, 8>(src, offset, avail, scratch)
    } else if avail >= 4 {
        load_bucket::<P, 4>(src, offset, avail, scratch)
    } else if avail >= 2 {
        load_bucket::<P, 2>(src, offset, avail, scratch)
    } else {
        load_at::<P, 1>(src, offset, 0, scratch)
    }
}

/// Extract a host_name from a TLS ClientHello server_name extension. TLS is
/// recognized by its record type instead of assuming it is always on port 443.
#[inline(never)]
fn extract_tls_sni<P: PacketSource>(
    src: &P,
    pkt_len: usize,
    payload: usize,
    scratch: &mut NameScratch,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    if payload.checked_add(9).is_none_or(|end| end > pkt_len) {
        return false;
    }
    let mut hdr = [0u8; 9];
    if !src.load_fixed(payload, &mut hdr) {
        return false;
    }
    if hdr[0] != 22 || hdr[1] != 3 || hdr[5] != 1 {
        return false;
    }

    let record_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let handshake_len = ((hdr[6] as usize) << 16) | ((hdr[7] as usize) << 8) | (hdr[8] as usize);
    if record_len > MAX_TLS_RECORD_LEN || handshake_len > MAX_TLS_RECORD_LEN {
        return false;
    }
    let Some(record_end) = payload
        .checked_add(5)
        .and_then(|s| s.checked_add(record_len))
    else {
        return false;
    };
    if record_end > pkt_len {
        return false;
    }
    let Some(handshake_end) = payload
        .checked_add(9)
        .and_then(|s| s.checked_add(handshake_len))
    else {
        return false;
    };
    if handshake_end > record_end {
        return false;
    }

    // legacy_version (2) + random (32) + session_id length.
    let Some(mut offset) = payload.checked_add(9 + 34) else {
        return false;
    };
    if offset.checked_add(1).is_none_or(|end| end > handshake_end) {
        return false;
    }
    let mut len1 = [0u8; 1];
    if !src.load_fixed(offset, &mut len1) {
        return false;
    }
    let session_len = len1[0] as usize;
    let Some(next) = offset.checked_add(1 + session_len) else {
        return false;
    };
    if next.checked_add(2).is_none_or(|end| end > handshake_end) {
        return false;
    }
    offset = next;

    let mut len2 = [0u8; 2];
    if !src.load_fixed(offset, &mut len2) {
        return false;
    }
    let cipher_len = u16::from_be_bytes(len2) as usize;
    if cipher_len > MAX_TLS_RECORD_LEN {
        return false;
    }
    let Some(next) = offset.checked_add(2 + cipher_len) else {
        return false;
    };
    if next.checked_add(1).is_none_or(|end| end > handshake_end) {
        return false;
    }
    offset = next;

    if !src.load_fixed(offset, &mut len1) {
        return false;
    }
    let compression_len = len1[0] as usize;
    let Some(next) = offset.checked_add(1 + compression_len) else {
        return false;
    };
    if next.checked_add(2).is_none_or(|end| end > handshake_end) {
        return false;
    }
    offset = next;

    if !src.load_fixed(offset, &mut len2) {
        return false;
    }
    let extensions_len = u16::from_be_bytes(len2) as usize;
    if extensions_len > MAX_TLS_RECORD_LEN {
        return false;
    }
    let Some(extensions_start) = offset.checked_add(2) else {
        return false;
    };
    let Some(extensions_end) = extensions_start.checked_add(extensions_len) else {
        return false;
    };
    if extensions_end > handshake_end {
        return false;
    }

    offset = extensions_start;
    let mut extension_count = 0;
    while offset
        .checked_add(4)
        .is_some_and(|end| end <= extensions_end)
        && extension_count < MAX_TLS_EXTENSIONS
    {
        let mut ext_hdr = [0u8; 4];
        if !src.load_fixed(offset, &mut ext_hdr) {
            return false;
        }
        let ext_type = u16::from_be_bytes([ext_hdr[0], ext_hdr[1]]);
        let ext_len = u16::from_be_bytes([ext_hdr[2], ext_hdr[3]]) as usize;
        if ext_len > MAX_TLS_RECORD_LEN {
            return false;
        }
        let Some(ext_data) = offset.checked_add(4) else {
            return false;
        };
        let Some(next_ext) = ext_data.checked_add(ext_len) else {
            return false;
        };
        if next_ext > extensions_end {
            return false;
        }
        if ext_type == 0 {
            return extract_server_name_list(src, ext_data, next_ext, scratch, output);
        }
        offset = next_ext;
        extension_count += 1;
    }
    false
}

#[inline(always)]
fn extract_server_name_list<P: PacketSource>(
    src: &P,
    data_start: usize,
    data_end: usize,
    scratch: &mut NameScratch,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    if data_start.checked_add(2).is_none_or(|end| end > data_end) {
        return false;
    }
    let mut len2 = [0u8; 2];
    if !src.load_fixed(data_start, &mut len2) {
        return false;
    }
    let list_len = u16::from_be_bytes(len2) as usize;
    if list_len > MAX_TLS_RECORD_LEN {
        return false;
    }
    let Some(mut offset) = data_start.checked_add(2) else {
        return false;
    };
    let Some(list_end) = offset.checked_add(list_len) else {
        return false;
    };
    if list_end > data_end {
        return false;
    }

    let mut name_count = 0;
    while offset.checked_add(3).is_some_and(|end| end <= list_end) && name_count < MAX_SERVER_NAMES
    {
        let mut entry = [0u8; 3];
        if !src.load_fixed(offset, &mut entry) {
            return false;
        }
        let name_type = entry[0];
        let name_len = u16::from_be_bytes([entry[1], entry[2]]) as usize;
        if name_len > MAX_TLS_RECORD_LEN {
            return false;
        }
        let Some(name_start) = offset.checked_add(3) else {
            return false;
        };
        let Some(next_name) = name_start.checked_add(name_len) else {
            return false;
        };
        if next_name > list_end {
            return false;
        }
        if name_type == 0 {
            if name_len == 0 || name_len >= NAME_CAPACITY {
                return false;
            }
            // Collapse `name_len` through `scratch.meta` across chunked loads.
            unsafe { core::ptr::write_volatile(&raw mut scratch.meta, name_len as u8) };
            if !load_window(src, next_name, name_start, name_len, scratch) {
                return false;
            }
            let name_len = (unsafe { core::ptr::read_volatile(&raw const scratch.meta) }) as usize;
            return copy_validated_name(&scratch.buf, 0, name_len, output);
        }
        offset = next_name;
        name_count += 1;
    }
    false
}

#[inline(never)]
fn extract_http_host<P: PacketSource>(
    src: &P,
    pkt_len: usize,
    payload: usize,
    scratch: &mut NameScratch,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    if payload >= pkt_len {
        return false;
    }
    let avail = core::cmp::min(SCRATCH_BUF_LEN, pkt_len - payload);
    if avail < 6 {
        return false;
    }
    if !load_window(src, pkt_len, payload, SCRATCH_BUF_LEN, scratch) {
        return false;
    }
    if avail < SCRATCH_BUF_LEN {
        // Place a single NUL sentinel after the loaded bytes so `parse_http_host` stops at `avail`
        // without running a 256-byte memset loop.
        scratch.buf[avail & 0xff] = 0;
    }
    parse_http_host(scratch, output)
}

#[inline(never)]
fn extract_dns_qname<P: PacketSource>(
    src: &P,
    pkt_len: usize,
    qname: usize,
    scratch: &mut NameScratch,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    if qname >= pkt_len {
        return false;
    }
    let avail = core::cmp::min(MAX_DNS_WIRE_LEN, pkt_len - qname);
    if avail < 2 {
        return false;
    }

    // Collapse `avail` through `scratch.meta` so chunked loading does not split downstream states.
    // SAFETY: `scratch` is a valid per-CPU array slot.
    unsafe { core::ptr::write_volatile(&raw mut scratch.meta, avail as u8) };
    if !load_window(src, pkt_len, qname, avail, scratch) {
        return false;
    }
    let avail = (unsafe { core::ptr::read_volatile(&raw const scratch.meta) }) as usize;
    parse_dns_qname(scratch, avail, output)
}
