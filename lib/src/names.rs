pub const NAME_CAPACITY: usize = 64;
pub const SCRATCH_BUF_LEN: usize = 256;
pub const MAX_HTTP_SCAN: usize = 128;
pub const MAX_HTTP_OWS: usize = 16;
pub const MAX_DNS_LABELS: usize = 16;
pub const MAX_DNS_WIRE_LEN: usize = 65;

/// Fixed-size scratch buffer stored in a per-CPU eBPF map for bounded HTTP and DNS parsing.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NameScratch {
    pub buf: [u8; SCRATCH_BUF_LEN],
    pub meta: u8,
    pub _pad: [u8; 3],
    pub offset: u32,
}

impl Default for NameScratch {
    fn default() -> Self {
        Self {
            buf: [0; SCRATCH_BUF_LEN],
            meta: 0,
            _pad: [0; 3],
            offset: 0,
        }
    }
}

/// Copy `len` (`1..NAME_CAPACITY`) validated bytes from `buf[start..]` into `output`.
/// Callers must ensure `1 <= len < NAME_CAPACITY` before any volatile round-trip.
#[inline(always)]
pub fn copy_validated_name(
    buf: &[u8; SCRATCH_BUF_LEN],
    start: usize,
    len: usize,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    let bounded_len = len & (NAME_CAPACITY - 1);
    if bounded_len == 0 {
        return false;
    }
    let bounded_start = start & 0xff;
    if bounded_start > SCRATCH_BUF_LEN - NAME_CAPACITY {
        return false;
    }

    let mut i = 0;
    while i < NAME_CAPACITY - 1 && i < bounded_len {
        output[i] = buf[bounded_start + i];
        i += 1;
    }
    true
}

#[inline(always)]
fn matches_host_header(buf: &[u8; SCRATCH_BUF_LEN], offset: usize) -> bool {
    if offset + 4 >= SCRATCH_BUF_LEN {
        return false;
    }
    matches!(buf[offset], b'h' | b'H')
        && matches!(buf[offset + 1], b'o' | b'O')
        && matches!(buf[offset + 2], b's' | b'S')
        && matches!(buf[offset + 3], b't' | b'T')
        && buf[offset + 4] == b':'
}

/// Extract an HTTP `Host` header value from a zero-padded scratch window.
pub fn parse_http_host(scratch: &mut NameScratch, output: &mut [u8; NAME_CAPACITY]) -> bool {
    let mut line_start = true;
    let mut matched = false;
    let mut i = 0;
    while i < MAX_HTTP_SCAN {
        let b = scratch.buf[i];
        if b == 0 {
            return false;
        }
        if line_start && matches_host_header(&scratch.buf, i) {
            // Collapse concrete exit offsets via volatile map-scratch writes so the verifier
            // explores downstream loops once with a single bounded scalar.
            unsafe { core::ptr::write_volatile(&raw mut scratch.meta, (i + 5) as u8) };
            matched = true;
            break;
        }
        line_start = b == b'\n';
        i += 1;
    }
    if !matched {
        return false;
    }

    let host_off = (unsafe { core::ptr::read_volatile(&raw const scratch.meta) }) as usize;
    if host_off >= MAX_HTTP_SCAN + 5 {
        return false;
    }

    let mut val_start = host_off;
    let mut ws = 0;
    while ws < MAX_HTTP_OWS {
        let b = scratch.buf[val_start];
        if b != b' ' && b != b'\t' {
            break;
        }
        val_start += 1;
        ws += 1;
    }

    unsafe { core::ptr::write_volatile(&raw mut scratch.meta, val_start as u8) };
    let val_start = (unsafe { core::ptr::read_volatile(&raw const scratch.meta) }) as usize;
    if val_start >= MAX_HTTP_SCAN + 5 + MAX_HTTP_OWS {
        return false;
    }

    let mut val_len = 0;
    while val_len < NAME_CAPACITY - 1 {
        let b = scratch.buf[val_start + val_len];
        if b == 0 {
            return false;
        }
        if b == b'\r' || b == b'\n' || b == b' ' || b == b'\t' {
            break;
        }
        val_len += 1;
    }
    if val_len == 0 || val_len >= NAME_CAPACITY {
        return false;
    }

    unsafe { core::ptr::write_volatile(&raw mut scratch.meta, val_len as u8) };
    let val_len = (unsafe { core::ptr::read_volatile(&raw const scratch.meta) }) as usize;
    copy_validated_name(&scratch.buf, val_start, val_len, output)
}

/// Extract an uncompressed DNS QNAME from `scratch.buf[..avail]` in place and copy it to `output`.
pub fn parse_dns_qname(
    scratch: &mut NameScratch,
    avail: usize,
    output: &mut [u8; NAME_CAPACITY],
) -> bool {
    if avail < 2 || avail > MAX_DNS_WIRE_LEN {
        return false;
    }

    let mut off = 0usize;
    let mut labels = 0usize;
    let mut done = false;
    while labels < MAX_DNS_LABELS {
        if off >= avail || off >= MAX_DNS_WIRE_LEN {
            return false;
        }
        let label_len = scratch.buf[off] as usize;
        if label_len == 0 {
            done = off > 1;
            break;
        }
        if label_len > 63 {
            return false;
        }
        let next_off = off + 1 + label_len;
        // Printable name length equals `next_off - 1`; requiring `next_off < avail` guarantees
        // at least one more byte remains in the packet for the next label length or terminator.
        if next_off > NAME_CAPACITY || next_off >= avail {
            return false;
        }
        if labels > 0 {
            scratch.buf[off] = b'.';
        }
        off = next_off;
        labels += 1;
    }

    if !done {
        if off >= avail || off >= MAX_DNS_WIRE_LEN || scratch.buf[off] != 0 || off <= 1 {
            return false;
        }
    }

    let printable_len = off - 1;
    if printable_len == 0 || printable_len >= NAME_CAPACITY {
        return false;
    }
    unsafe { core::ptr::write_volatile(&raw mut scratch.meta, printable_len as u8) };
    let printable_len = (unsafe { core::ptr::read_volatile(&raw const scratch.meta) }) as usize;
    copy_validated_name(&scratch.buf, 1, printable_len, output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_with(bytes: &[u8]) -> NameScratch {
        let mut scratch = NameScratch::default();
        let n = bytes.len().min(SCRATCH_BUF_LEN);
        scratch.buf[..n].copy_from_slice(&bytes[..n]);
        scratch
    }

    fn output_str(output: &[u8; NAME_CAPACITY]) -> &str {
        let end = output.iter().position(|&b| b == 0).unwrap_or(NAME_CAPACITY);
        core::str::from_utf8(&output[..end]).unwrap()
    }

    #[test]
    fn http_host_extracts_header_after_request_line() {
        let req = b"GET / HTTP/1.1\r\nhOsT:  \t api.example.com \r\nUser-Agent: test\r\n\r\n";
        let mut scratch = scratch_with(req);
        let mut out = [0u8; NAME_CAPACITY];

        assert!(parse_http_host(&mut scratch, &mut out));
        assert_eq!(output_str(&out), "api.example.com");
    }

    #[test]
    fn http_host_rejects_truncated_or_empty_value_without_dirtying_output() {
        let mut out = [0u8; NAME_CAPACITY];
        let mut truncated = scratch_with(b"GET / HTTP/1.1\r\nHost: partial.example");
        assert!(!parse_http_host(&mut truncated, &mut out));
        assert_eq!(out[0], 0);

        let mut empty = scratch_with(b"Host:   \r\n");
        assert!(!parse_http_host(&mut empty, &mut out));
        assert_eq!(out[0], 0);
    }

    #[test]
    fn http_host_truncates_values_over_capacity_to_63_bytes() {
        let req = b"Host: 12345678901234567890123456789012345678901234567890123456789012345\r\n";
        let mut scratch = scratch_with(req);
        let mut out = [0u8; NAME_CAPACITY];

        assert!(parse_http_host(&mut scratch, &mut out));
        assert_eq!(output_str(&out).len(), 63);
    }

    #[test]
    fn dns_qname_extracts_labels_and_rejects_compression_or_truncation() {
        let qname = b"\x03www\x07example\x03com\x00\x00\x01";
        let mut scratch = scratch_with(qname);
        let mut out = [0u8; NAME_CAPACITY];
        assert!(parse_dns_qname(&mut scratch, qname.len(), &mut out));
        assert_eq!(output_str(&out), "www.example.com");

        let compressed = b"\x03www\xc0\x0c";
        let mut scratch = scratch_with(compressed);
        let mut out = [0u8; NAME_CAPACITY];
        assert!(!parse_dns_qname(&mut scratch, compressed.len(), &mut out));

        let truncated = b"\x03www\x03com";
        let mut scratch = scratch_with(truncated);
        let mut out = [0u8; NAME_CAPACITY];
        assert!(!parse_dns_qname(&mut scratch, truncated.len(), &mut out));

        let root_only = b"\x00";
        let mut scratch = scratch_with(root_only);
        let mut out = [0u8; NAME_CAPACITY];
        assert!(!parse_dns_qname(&mut scratch, root_only.len(), &mut out));
    }

    #[test]
    fn dns_qname_handles_max_63_char_name_and_16_labels() {
        let mut wire = [b'a'; 65];
        wire[0] = 63;
        wire[64] = 0;
        let mut scratch = scratch_with(&wire);
        let mut out = [0u8; NAME_CAPACITY];
        assert!(parse_dns_qname(&mut scratch, 65, &mut out));
        assert_eq!(output_str(&out).len(), 63);

        let mut sixteen = [0u8; 33];
        for i in 0..16 {
            sixteen[i * 2] = 1;
            sixteen[i * 2 + 1] = b'a' + (i as u8);
        }
        sixteen[32] = 0;
        let mut scratch = scratch_with(&sixteen);
        let mut out = [0u8; NAME_CAPACITY];
        assert!(parse_dns_qname(&mut scratch, sixteen.len(), &mut out));
        assert_eq!(output_str(&out), "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p");
    }
}
