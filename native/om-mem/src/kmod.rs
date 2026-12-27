//! Optional client for the strictly read-only GKI kernel module (`/dev/om_mem`).
//!
//! If `/dev/om_mem` is loaded and reports matching `OM_MEM_ABI_VERSION`, `om-mem`
//! uses kernel-side zero-copy AOB scanning (`kmap_local_page` + rare-byte anchor
//! + asm `memchr`), direct VMA tree walks, and single-ioctl pointer chains.
//! Otherwise, callers fall back cleanly to `process_vm_readv` + `pagemap`.

use crate::maps::Region;
use std::fs::File;
use std::mem::size_of;
use std::os::unix::io::AsRawFd;

pub const DEVICE_PATH: &str = "/dev/om_mem";
pub const ABI_VERSION: u32 = 1;

pub const MAX_READ: usize = 4 * 1024 * 1024;
pub const MAX_MAPS: usize = 8192;
pub const MAX_DEPTH: usize = 32;
pub const MAX_PAT: usize = 256;
pub const MAX_HITS: usize = 4096;
pub const PATH_MAX: usize = 192;

pub const VMA_READ: u32 = 1 << 0;
pub const VMA_WRITE: u32 = 1 << 1;
pub const VMA_EXEC: u32 = 1 << 2;
pub const VMA_SHARED: u32 = 1 << 3;
#[allow(dead_code)]
pub const VMA_ANON: u32 = 1 << 4;

const IOC_MAGIC: u64 = b'O' as u64;
const IOC_READ: u64 = 2;
const IOC_WRITE: u64 = 1;

const fn ioc(dir: u64, ty: u64, nr: u64, size: usize) -> libc::c_ulong {
    ((dir << 30) | ((size as u64) << 16) | (ty << 8) | nr) as libc::c_ulong
}

const IOC_INFO: libc::c_ulong = ioc(IOC_READ, IOC_MAGIC, 0x01, size_of::<Info>());
const IOC_MAPS: libc::c_ulong = ioc(IOC_READ | IOC_WRITE, IOC_MAGIC, 0x02, size_of::<MapsReq>());
const IOC_READ_MEM: libc::c_ulong = ioc(IOC_READ | IOC_WRITE, IOC_MAGIC, 0x03, size_of::<ReadReq>());
const IOC_CHAIN: libc::c_ulong = ioc(IOC_READ | IOC_WRITE, IOC_MAGIC, 0x04, size_of::<ChainReq>());
const IOC_SCAN: libc::c_ulong = ioc(IOC_READ | IOC_WRITE, IOC_MAGIC, 0x05, size_of::<ScanReq>());

#[repr(C)]
#[derive(Default)]
pub struct Info {
    pub abi_version: u32,
    pub flags: u32,
    pub page_size: u32,
    pub max_pattern: u32,
    pub max_hits: u32,
    pub max_depth: u32,
    pub max_read_bytes: u64,
    pub max_scan_bytes: u64,
}

#[repr(C)]
#[derive(Clone)]
struct RawVma {
    start: u64,
    end: u64,
    offset: u64,
    perms: u32,
    reserved: u32,
    path: [u8; PATH_MAX],
}

impl Default for RawVma {
    fn default() -> Self {
        Self {
            start: 0,
            end: 0,
            offset: 0,
            perms: 0,
            reserved: 0,
            path: [0u8; PATH_MAX],
        }
    }
}

#[repr(C)]
struct MapsReq {
    pid: u32,
    max_entries: u32,
    start_addr: u64,
    out_vmas: u64,
    out_count: u32,
    truncated: u32,
}

#[repr(C)]
struct ReadReq {
    pid: u32,
    len: u32,
    addr: u64,
    out_buf: u64,
    out_read: u64,
}

#[repr(C)]
struct ChainReq {
    pid: u32,
    depth: u32,
    ptr_size: u32,
    reserved: u32,
    base: u64,
    offsets: [u64; MAX_DEPTH],
    out_addr: u64,
    out_steps: u32,
    out_ok: u32,
}

#[repr(C)]
struct ScanReq {
    pid: u32,
    pat_len: u32,
    max_hits: u32,
    required_perms: u32,
    start_addr: u64,
    end_addr: u64,
    pattern: [u8; MAX_PAT],
    mask: [u8; MAX_PAT],
    out_hits: u64,
    out_count: u32,
    truncated: u32,
    out_bytes_scanned: u64,
    out_pages_skipped: u64,
}

pub struct KmodClient {
    file: File,
    #[allow(dead_code)]
    pub info: Info,
}

impl KmodClient {
    /// Open `/dev/om_mem` strictly read-only if the module is loaded and ABI-compatible.
    pub fn open_if_available() -> Option<Self> {
        let file = File::open(DEVICE_PATH).ok()?;
        let mut info = Info::default();
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), IOC_INFO as _, &mut info) };
        if rc != 0 || info.abi_version != ABI_VERSION {
            return None;
        }
        Some(Self { file, info })
    }

    /// Walk VMAs directly inside the kernel (`maple_tree` on 6.1+, list on 5.10/5.15).
    pub fn maps(&self, pid: i32) -> Option<Vec<Region>> {
        if pid <= 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut buf = vec![RawVma::default(); MAX_MAPS];
        let mut cursor = 0u64;
        for _ in 0..16 {
            let mut req = MapsReq {
                pid: pid as u32,
                max_entries: MAX_MAPS as u32,
                start_addr: cursor,
                out_vmas: buf.as_mut_ptr() as u64,
                out_count: 0,
                truncated: 0,
            };
            let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), IOC_MAPS as _, &mut req) };
            if rc != 0 {
                return None;
            }
            let count = (req.out_count as usize).min(MAX_MAPS);
            for raw in &buf[..count] {
                if raw.end <= raw.start {
                    continue;
                }
                let nul = raw.path.iter().position(|&b| b == 0).unwrap_or(PATH_MAX);
                let path = String::from_utf8_lossy(&raw.path[..nul]).to_string();
                out.push(Region {
                    start: raw.start,
                    end: raw.end,
                    read: (raw.perms & VMA_READ) != 0,
                    write: (raw.perms & VMA_WRITE) != 0,
                    exec: (raw.perms & VMA_EXEC) != 0,
                    private: (raw.perms & VMA_SHARED) == 0,
                    offset: raw.offset,
                    path,
                });
            }
            if req.truncated == 0 || count == 0 {
                break;
            }
            cursor = buf[count - 1].end;
        }
        Some(out)
    }

    /// Read memory via `OM_MEM_IOC_READ` (handles chunking if `dst.len() > MAX_READ`).
    pub fn read_at(&self, pid: i32, addr: u64, dst: &mut [u8]) -> Option<usize> {
        if pid <= 0 {
            return None;
        }
        let mut total = 0usize;
        while total < dst.len() {
            let chunk = (dst.len() - total).min(MAX_READ);
            let mut req = ReadReq {
                pid: pid as u32,
                len: chunk as u32,
                addr: addr.wrapping_add(total as u64),
                out_buf: dst[total..].as_mut_ptr() as u64,
                out_read: 0,
            };
            let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), IOC_READ_MEM as _, &mut req) };
            if rc != 0 {
                return if total > 0 { Some(total) } else { None };
            }
            let got = (req.out_read as usize).min(chunk);
            total += got;
            if got < chunk {
                break;
            }
        }
        Some(total)
    }

    /// Resolve a pointer chain in a single user<->kernel ioctl transition.
    pub fn chain(&self, pid: i32, base: u64, offsets: &[i64], ptr_size: u32) -> Option<(bool, u64, usize)> {
        if pid <= 0 || offsets.len() > MAX_DEPTH || (ptr_size != 4 && ptr_size != 8) {
            return None;
        }
        let mut raw_offsets = [0u64; MAX_DEPTH];
        for (i, &o) in offsets.iter().enumerate() {
            raw_offsets[i] = o as u64;
        }
        let mut req = ChainReq {
            pid: pid as u32,
            depth: offsets.len() as u32,
            ptr_size,
            reserved: 0,
            base,
            offsets: raw_offsets,
            out_addr: 0,
            out_steps: 0,
            out_ok: 0,
        };
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), IOC_CHAIN as _, &mut req) };
        if rc != 0 {
            return None;
        }
        Some((req.out_ok != 0, req.out_addr, req.out_steps as usize))
    }

    /// Zero-copy kernel AOB scan returning only matching virtual addresses.
    pub fn scan(
        &self,
        pid: i32,
        bytes: &[u8],
        mask: &[bool],
        required_perms: u32,
        limit: usize,
    ) -> Option<Vec<u64>> {
        if pid <= 0 || bytes.is_empty() || bytes.len() > MAX_PAT || bytes.len() != mask.len() {
            return None;
        }
        let max_hits = limit.clamp(1, MAX_HITS);
        let mut hits = vec![0u64; max_hits];
        let mut pat_buf = [0u8; MAX_PAT];
        let mut mask_buf = [0u8; MAX_PAT];
        for i in 0..bytes.len() {
            pat_buf[i] = bytes[i];
            mask_buf[i] = if mask[i] { 0xFF } else { 0x00 };
        }
        let mut req = ScanReq {
            pid: pid as u32,
            pat_len: bytes.len() as u32,
            max_hits: max_hits as u32,
            required_perms,
            start_addr: 0,
            end_addr: 0,
            pattern: pat_buf,
            mask: mask_buf,
            out_hits: hits.as_mut_ptr() as u64,
            out_count: 0,
            truncated: 0,
            out_bytes_scanned: 0,
            out_pages_skipped: 0,
        };
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), IOC_SCAN as _, &mut req) };
        if rc != 0 {
            return None;
        }
        hits.truncate((req.out_count as usize).min(max_hits));
        Some(hits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_struct_sizes_match_c_header() {
        assert_eq!(size_of::<Info>(), 40);
        assert_eq!(size_of::<RawVma>(), 224);
        assert_eq!(size_of::<MapsReq>(), 32);
        assert_eq!(size_of::<ReadReq>(), 32);
        assert_eq!(size_of::<ChainReq>(), 296);
        assert_eq!(size_of::<ScanReq>(), 576);
    }

    #[test]
    fn ioctl_numbers_encode_expected_magic_and_direction() {
        assert_eq!(IOC_INFO, 0x8028_4f01);
        assert_eq!(IOC_MAPS, 0xc020_4f02);
        assert_eq!(IOC_READ_MEM, 0xc020_4f03);
        assert_eq!(IOC_CHAIN, 0xc128_4f04);
        assert_eq!(IOC_SCAN, 0xc240_4f05);
    }
}
