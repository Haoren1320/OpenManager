/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Stable binary UAPI for the read-only OpenManager GKI memory reader (om_mem_kmod).
 *
 * Strictly read-only: there are NO write, patch, inject, or hook commands.
 */
#ifndef _OM_MEM_UAPI_H
#define _OM_MEM_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t  __u8;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

#define OM_MEM_DEVICE_NAME   "om_mem"
#define OM_MEM_ABI_VERSION   1U

/* Hard safety caps to prevent watchdog stalls or unbounded kernel memory use. */
#define OM_MEM_MAX_READ      (4U * 1024U * 1024U)   /* 4 MiB per read ioctl */
#define OM_MEM_MAX_MAPS      8192U                  /* VMA entries per call */
#define OM_MEM_MAX_DEPTH     32U                    /* pointer chain hops   */
#define OM_MEM_MAX_PAT       256U                   /* AOB pattern length   */
#define OM_MEM_MAX_HITS      4096U                  /* matches per scan     */
#define OM_MEM_MAX_SCAN      (256ULL * 1024ULL * 1024ULL) /* 256 MiB per scan */
#define OM_MEM_PATH_MAX      192U

/* VMA permission flags (mirrors VM_READ/WRITE/EXEC/MAYSHARE). */
#define OM_VMA_READ          (1U << 0)
#define OM_VMA_WRITE         (1U << 1)
#define OM_VMA_EXEC          (1U << 2)
#define OM_VMA_SHARED        (1U << 3)
#define OM_VMA_ANON          (1U << 4)

/* Info flags. */
#define OM_INFO_READ_ONLY    (1U << 0)
#define OM_INFO_GUP_ZEROCOPY (1U << 1)
#define OM_INFO_ARM64_UNTAG  (1U << 2)

/* Fixed-size structs: natural 8-byte alignment, no pointers in ABI. */

struct om_mem_info {
	__u32 abi_version;
	__u32 flags;
	__u32 page_size;
	__u32 max_pattern;
	__u32 max_hits;
	__u32 max_depth;
	__u64 max_read_bytes;
	__u64 max_scan_bytes;
};

struct om_mem_vma {
	__u64 start;
	__u64 end;
	__u64 offset;
	__u32 perms;
	__u32 reserved;
	char  path[OM_MEM_PATH_MAX];
};

struct om_mem_maps_req {
	__u32 pid;
	__u32 max_entries;
	__u64 start_addr;   /* cursor for pagination (0 = beginning) */
	__u64 out_vmas;     /* user pointer to struct om_mem_vma[max_entries] */
	__u32 out_count;    /* kernel writes number of entries copied */
	__u32 truncated;    /* 1 if more VMAs exist past out_vmas */
};

struct om_mem_read_req {
	__u32 pid;
	__u32 len;          /* <= OM_MEM_MAX_READ */
	__u64 addr;
	__u64 out_buf;      /* user pointer to u8[len] */
	__u64 out_read;     /* kernel writes exact bytes read */
};

struct om_mem_chain_req {
	__u32 pid;
	__u32 depth;        /* 0..OM_MEM_MAX_DEPTH */
	__u32 ptr_size;     /* 4 or 8 */
	__u32 reserved;
	__u64 base;
	__u64 offsets[OM_MEM_MAX_DEPTH]; /* signed int64 stored as u64 */
	__u64 out_addr;     /* final resolved address */
	__u32 out_steps;    /* hops completed before error/end */
	__u32 out_ok;       /* 1 if full chain resolved */
};

struct om_mem_scan_req {
	__u32 pid;
	__u32 pat_len;      /* 1..OM_MEM_MAX_PAT */
	__u32 max_hits;     /* 1..OM_MEM_MAX_HITS */
	__u32 required_perms; /* e.g. OM_VMA_READ (0 = all readable) */
	__u64 start_addr;
	__u64 end_addr;     /* 0 = end of user address space */
	__u8  pattern[OM_MEM_MAX_PAT];
	__u8  mask[OM_MEM_MAX_PAT]; /* 0xFF = exact byte, 0x00 = wildcard */
	__u64 out_hits;     /* user pointer to u64[max_hits] */
	__u32 out_count;    /* kernel writes hit count */
	__u32 truncated;    /* 1 if stopped at max_hits or OM_MEM_MAX_SCAN */
	__u64 out_bytes_scanned;
	__u64 out_pages_skipped;
};

#define OM_MEM_IOC_MAGIC   'O'
#define OM_MEM_IOC_INFO    _IOR(OM_MEM_IOC_MAGIC, 0x01, struct om_mem_info)
#define OM_MEM_IOC_MAPS    _IOWR(OM_MEM_IOC_MAGIC, 0x02, struct om_mem_maps_req)
#define OM_MEM_IOC_READ    _IOWR(OM_MEM_IOC_MAGIC, 0x03, struct om_mem_read_req)
#define OM_MEM_IOC_CHAIN   _IOWR(OM_MEM_IOC_MAGIC, 0x04, struct om_mem_chain_req)
#define OM_MEM_IOC_SCAN    _IOWR(OM_MEM_IOC_MAGIC, 0x05, struct om_mem_scan_req)

#endif /* _OM_MEM_UAPI_H */
