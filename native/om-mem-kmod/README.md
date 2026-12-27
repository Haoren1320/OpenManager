# om-mem-kmod (Strictly Read-Only GKI Memory Reader)

Optional Linux/Android GKI kernel module accelerating `native/om-mem` on rooted devices whose kernel allows loading matching modules (e.g. KernelSU / custom GKI kernels).

## Security & Scope
- **Strictly read-only:** no write, patch, inject, or hooking ioctls (`FOLL_WRITE` is never used).
- **Access control:** `/dev/om_mem` (`0600`, `root:root`), `CAP_SYS_PTRACE` checked on `open()` and every `ioctl()`.
- **No exploit loaders / no evasion:** must be built cleanly against the matching official GKI KMI branch (`vermagic` + `MODVERSIONS`).

## Efficiency Design
1. **Zero-copy AOB scanner (`OM_MEM_IOC_SCAN`):** pins one page at a time (`get_user_pages_remote`), scans in-place via `kmap_local_page`, skips non-resident pages, and uses a **rare-byte anchor** backed by the kernel's asm `memchr()`. Only matched addresses (`8 * hits` bytes) cross `copy_to_user()`.
2. **Direct VMA walk (`OM_MEM_IOC_MAPS`):** walks `maple_tree` (`VMA_ITERATOR`, 6.1+) or `rb_tree` list (`5.10`/`5.15`) into compact binary structs instead of parsing `/proc/PID/maps` text.
3. **Single-ioctl pointer chain (`OM_MEM_IOC_CHAIN`):** chases up to 32 hops in one user↔kernel transition with ARM64 TBI pointer untagging.

## Build (out-of-tree)
```sh
make KDIR=/path/to/gki-kernel-build
```
Supported KMI targets for matrix builds:
- `android12-5.10`
- `android13-5.15`
- `android14-6.1`
- `android15-6.6`
- `android16-6.12`
