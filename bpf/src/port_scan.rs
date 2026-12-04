use aya_ebpf::{helpers::bpf_ktime_get_ns, maps::HashMap};
use mizn_common::bpf::{ScanKey, ScanObservation};

use crate::maps::PORT_SCAN_DROPS;

const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

#[inline(always)]
pub fn record_probe(
    map: &HashMap<ScanKey, ScanObservation>,
    drop_slot: u32,
    source_ip: [u8; 16],
    destination_port: u16,
    flags: u8,
) {
    if flags & TCP_SYN == 0 || flags & TCP_ACK != 0 {
        return;
    }

    let mut key_uninit = core::mem::MaybeUninit::<ScanKey>::uninit();
    let ptr = key_uninit.as_mut_ptr();
    let dp_bytes = destination_port.to_ne_bytes();
    let tail = u64::from_ne_bytes([dp_bytes[0], dp_bytes[1], 0, 0, 0, 0, 0, 0]);
    // SAFETY: `ScanKey` is `#[repr(C)]` (`source_ip: [u8; 16]`, `destination_port: u16`, `_alignment_padding: [u8; 6]`),
    // so writing `source_ip` plus the 8-byte `tail` word initializes every field and padding byte.
    let key = unsafe {
        (*ptr).source_ip = source_ip;
        core::ptr::write_unaligned((ptr as *mut u8).add(16).cast::<u64>(), tail);
        key_uninit.assume_init()
    };
    let observation = ScanObservation {
        last_seen_ns: unsafe { bpf_ktime_get_ns() },
    };
    if map.insert(&key, &observation, 0).is_err()
        && let Some(drop_count) = PORT_SCAN_DROPS.get_ptr_mut(drop_slot)
    {
        unsafe { *drop_count = (*drop_count).saturating_add(1) };
    }
}
