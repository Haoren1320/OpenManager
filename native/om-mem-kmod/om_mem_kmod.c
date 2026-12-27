// SPDX-License-Identifier: GPL-2.0
/*
 * OpenManager read-only GKI memory reader kernel module (om_mem_kmod).
 *
 * Design principles:
 *   - Strictly READ-ONLY: zero write/patch/inject paths, FOLL_WRITE never used.
 *   - Zero-copy AOB scanner: pins one page at a time via get_user_pages_remote,
 *     maps it in place with kmap_local_page, skips unmapped/non-resident pages,
 *     and jumps using a rare-byte anchor backed by the kernel's asm memchr().
 *     Only matched virtual addresses (8 bytes each) cross copy_to_user().
 *   - Direct VMA walk: maple_tree (VMA_ITERATOR) on 6.1+, linked list on 5.10/5.15.
 *   - Single-ioctl pointer chain resolver with ARM64 TBI pointer untagging.
 *   - Root-only misc device (/dev/om_mem, 0600, CAP_SYS_PTRACE required).
 *   - Built cleanly out-of-tree against matching official GKI KMI branches.
 */

#include <linux/capability.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "om_mem_uapi.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("uamo11 <y@uam.lol>");
MODULE_DESCRIPTION("OpenManager strictly read-only GKI memory reader (zero-copy AOB scan, direct VMA walk, single-ioctl pointer chains)");
MODULE_VERSION("0.1.0");

/* Strip ARM64 top-byte tags (TBI / MTE / Scudo 0xb4...) before page lookups. */
static inline u64 om_untag(u64 addr)
{
#if defined(CONFIG_ARM64)
	return addr & ((1ULL << 56) - 1ULL);
#else
	return addr;
#endif
}

/* Kernel-version portable wrapper around get_user_pages_remote() (READ-ONLY). */
static long om_gup_read_page(struct mm_struct *mm, unsigned long page_addr,
			     struct page **page_out)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
	return get_user_pages_remote(mm, page_addr, 1, FOLL_FORCE, page_out, NULL);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
	return get_user_pages_remote(mm, page_addr, 1, FOLL_FORCE, page_out, NULL, NULL);
#else
	return get_user_pages_remote(NULL, mm, page_addr, 1, FOLL_FORCE, page_out, NULL, NULL);
#endif
}

static inline void *om_map_page(struct page *page)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	return kmap_local_page(page);
#else
	return kmap_atomic(page);
#endif
}

static inline void om_unmap_page(void *kaddr)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	kunmap_local(kaddr);
#else
	kunmap_atomic(kaddr);
#endif
}

static struct task_struct *om_acquire_task(u32 pid, struct mm_struct **mm_out)
{
	struct pid *vpid;
	struct task_struct *task;
	struct mm_struct *mm;

	if (pid == 0 || pid > INT_MAX)
		return ERR_PTR(-EINVAL);

	vpid = find_get_pid((pid_t)pid);
	if (!vpid)
		return ERR_PTR(-ESRCH);

	task = get_pid_task(vpid, PIDTYPE_PID);
	put_pid(vpid);
	if (!task)
		return ERR_PTR(-ESRCH);

	mm = get_task_mm(task);
	if (!mm) {
		put_task_struct(task);
		return ERR_PTR(-ESRCH);
	}

	*mm_out = mm;
	return task;
}

static void om_release_task(struct task_struct *task, struct mm_struct *mm)
{
	mmput(mm);
	put_task_struct(task);
}

static u32 om_vma_perms(struct vm_area_struct *vma)
{
	u32 p = 0;

	if (vma->vm_flags & VM_READ)
		p |= OM_VMA_READ;
	if (vma->vm_flags & VM_WRITE)
		p |= OM_VMA_WRITE;
	if (vma->vm_flags & VM_EXEC)
		p |= OM_VMA_EXEC;
	if (vma->vm_flags & VM_MAYSHARE)
		p |= OM_VMA_SHARED;
	if (!vma->vm_file)
		p |= OM_VMA_ANON;
	return p;
}

/* Strictly read-only copy from target mm into kernel buffer (caller holds mmap_read_lock). */
static size_t om_read_mm_locked(struct mm_struct *mm, u64 addr, void *dst, size_t len)
{
	size_t total = 0;
	u8 *out = (u8 *)dst;

	while (total < len) {
		unsigned long cur = (unsigned long)om_untag(addr + total);
		unsigned long page_addr = cur & PAGE_MASK;
		size_t page_off = cur & ~PAGE_MASK;
		size_t chunk = min(len - total, PAGE_SIZE - page_off);
		struct page *page = NULL;
		long got = om_gup_read_page(mm, page_addr, &page);

		if (got != 1 || !page)
			break;

		void *mapped = om_map_page(page);

		memcpy(out + total, (const u8 *)mapped + page_off, chunk);
		om_unmap_page(mapped);
		put_page(page);

		total += chunk;
		if ((total & 0xFFFFU) == 0)
			cond_resched();
	}
	return total;
}

/*
 * Rare-byte heuristic for selecting the best anchor byte in a masked AOB pattern.
 * Prefers non-common bytes (avoids 0x00, 0xFF, 0x20, 0x48, 0x90, 0xCC) so memchr()
 * skips the longest average stride across real code/heap pages.
 */
static u32 om_byte_cost(u8 b)
{
	switch (b) {
	case 0x00: return 1000;
	case 0xFF: return 600;
	case 0x20: return 400;
	case 0x01: return 350;
	case 0x02: return 250;
	case 0x48: return 300; /* x86_64 REX.W */
	case 0x90: return 300; /* x86 NOP */
	case 0xCC: return 300; /* x86 INT3 */
	case 0x1F: return 220; /* common ARM64 mask byte */
	case 0xE0: return 200;
	case 0xD5: return 240; /* ARM64 MSR/NOP prefix */
	case 0xAA: return 180;
	default:
		if (b >= 'a' && b <= 'z')
			return 220;
		return 10;
	}
}

static bool om_select_anchor(const u8 *pat, const u8 *mask, u32 len,
			     u32 *anchor_idx, u8 *anchor_byte)
{
	u32 best_cost = U32_MAX;
	bool found = false;
	u32 i;

	for (i = 0; i < len; i++) {
		if (mask[i] != 0xFF)
			continue;
		u32 cost = om_byte_cost(pat[i]);

		if (!found || cost < best_cost) {
			best_cost = cost;
			*anchor_idx = i;
			*anchor_byte = pat[i];
			found = true;
		}
	}
	return found;
}

static inline bool om_match_at(const u8 *buf, const u8 *pat, const u8 *mask, u32 len)
{
	u32 i;

	for (i = 0; i < len; i++) {
		if ((buf[i] & mask[i]) != (pat[i] & mask[i]))
			return false;
	}
	return true;
}

static void om_scan_buffer(const u8 *buf, size_t len, u64 base_addr,
			   const u8 *pat, const u8 *mask, u32 pat_len,
			   bool has_anchor, u32 anchor_idx, u8 anchor_byte,
			   size_t max_starts,
			   u64 *hits, u32 max_hits, u32 *hit_count, bool *truncated)
{
	size_t pos = 0;
	size_t limit;

	if (len < pat_len)
		return;
	limit = len - pat_len;
	if (max_starts && max_starts - 1 < limit)
		limit = max_starts - 1;

	if (!has_anchor) {
		/* All-wildcard or partial-bitmask fallback: direct linear check. */
		for (pos = 0; pos <= limit; pos++) {
			if (om_match_at(buf + pos, pat, mask, pat_len)) {
				if (*hit_count >= max_hits) {
					*truncated = true;
					return;
				}
				hits[(*hit_count)++] = base_addr + pos;
			}
		}
		return;
	}

	while (pos <= limit) {
		const u8 *found = memchr(buf + pos + anchor_idx, anchor_byte,
					 (limit - pos) + 1);
		size_t cand;

		if (!found)
			break;
		cand = (size_t)(found - buf) - anchor_idx;
		if (om_match_at(buf + cand, pat, mask, pat_len)) {
			if (*hit_count >= max_hits) {
				*truncated = true;
				return;
			}
			hits[(*hit_count)++] = base_addr + cand;
		}
		pos = cand + 1;
	}
}

/* ---- IOCTL handlers ---- */

static long om_ioctl_info(unsigned long arg)
{
	struct om_mem_info info = {
		.abi_version    = OM_MEM_ABI_VERSION,
		.flags          = OM_INFO_READ_ONLY | OM_INFO_GUP_ZEROCOPY
#if defined(CONFIG_ARM64)
				  | OM_INFO_ARM64_UNTAG
#endif
				  ,
		.page_size      = PAGE_SIZE,
		.max_pattern    = OM_MEM_MAX_PAT,
		.max_hits       = OM_MEM_MAX_HITS,
		.max_depth      = OM_MEM_MAX_DEPTH,
		.max_read_bytes = OM_MEM_MAX_READ,
		.max_scan_bytes = OM_MEM_MAX_SCAN,
	};

	if (copy_to_user((void __user *)arg, &info, sizeof(info)))
		return -EFAULT;
	return 0;
}

static long om_ioctl_maps(unsigned long arg)
{
	struct om_mem_maps_req req;
	struct task_struct *task;
	struct mm_struct *mm;
	struct om_mem_vma *out_buf;
	struct vm_area_struct *vma;
	u32 count = 0;
	u32 truncated = 0;
	char *path_tmp;
	int ret = 0;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.max_entries == 0 || req.max_entries > OM_MEM_MAX_MAPS || !req.out_vmas)
		return -EINVAL;

	out_buf = vzalloc(sizeof(*out_buf) * req.max_entries);
	path_tmp = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!out_buf || !path_tmp) {
		vfree(out_buf);
		kfree(path_tmp);
		return -ENOMEM;
	}

	task = om_acquire_task(req.pid, &mm);
	if (IS_ERR(task)) {
		vfree(out_buf);
		kfree(path_tmp);
		return PTR_ERR(task);
	}

	mmap_read_lock(mm);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	{
		VMA_ITERATOR(vmi, mm, (unsigned long)req.start_addr);
		for_each_vma(vmi, vma) {
			if (count >= req.max_entries) {
				truncated = 1;
				break;
			}
			out_buf[count].start = vma->vm_start;
			out_buf[count].end = vma->vm_end;
			out_buf[count].offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
			out_buf[count].perms = om_vma_perms(vma);
			if (vma->vm_file) {
				char *p = d_path(&vma->vm_file->f_path, path_tmp, PATH_MAX);

				if (!IS_ERR(p))
					strscpy(out_buf[count].path, p, OM_MEM_PATH_MAX);
			}
			count++;
		}
	}
#else
	for (vma = find_vma(mm, (unsigned long)req.start_addr); vma; vma = vma->vm_next) {
		if (count >= req.max_entries) {
			truncated = 1;
			break;
		}
		out_buf[count].start = vma->vm_start;
		out_buf[count].end = vma->vm_end;
		out_buf[count].offset = (u64)vma->vm_pgoff << PAGE_SHIFT;
		out_buf[count].perms = om_vma_perms(vma);
		if (vma->vm_file) {
			char *p = d_path(&vma->vm_file->f_path, path_tmp, PATH_MAX);

			if (!IS_ERR(p))
				strscpy(out_buf[count].path, p, OM_MEM_PATH_MAX);
		}
		count++;
	}
#endif
	mmap_read_unlock(mm);
	om_release_task(task, mm);

	if (count > 0 && copy_to_user((void __user *)(uintptr_t)req.out_vmas,
				      out_buf, sizeof(*out_buf) * count)) {
		ret = -EFAULT;
		goto out;
	}

	req.out_count = count;
	req.truncated = truncated;
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		ret = -EFAULT;

out:
	vfree(out_buf);
	kfree(path_tmp);
	return ret;
}

static long om_ioctl_read(unsigned long arg)
{
	struct om_mem_read_req req;
	struct task_struct *task;
	struct mm_struct *mm;
	void *kbuf;
	size_t n;
	int ret = 0;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.len == 0 || req.len > OM_MEM_MAX_READ || !req.out_buf)
		return -EINVAL;

	kbuf = vmalloc(req.len);
	if (!kbuf)
		return -ENOMEM;

	task = om_acquire_task(req.pid, &mm);
	if (IS_ERR(task)) {
		vfree(kbuf);
		return PTR_ERR(task);
	}

	mmap_read_lock(mm);
	n = om_read_mm_locked(mm, req.addr, kbuf, req.len);
	mmap_read_unlock(mm);
	om_release_task(task, mm);

	if (n > 0 && copy_to_user((void __user *)(uintptr_t)req.out_buf, kbuf, n)) {
		ret = -EFAULT;
		goto out;
	}

	req.out_read = n;
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		ret = -EFAULT;

out:
	vfree(kbuf);
	return ret;
}

static long om_ioctl_chain(unsigned long arg)
{
	struct om_mem_chain_req req;
	struct task_struct *task;
	struct mm_struct *mm;
	u64 addr;
	u32 step = 0;
	u32 ok = 1;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.depth > OM_MEM_MAX_DEPTH || (req.ptr_size != 4 && req.ptr_size != 8))
		return -EINVAL;

	task = om_acquire_task(req.pid, &mm);
	if (IS_ERR(task))
		return PTR_ERR(task);

	addr = om_untag(req.base);
	mmap_read_lock(mm);
	for (step = 0; step < req.depth; step++) {
		u64 ptr = 0;
		size_t got = om_read_mm_locked(mm, addr, &ptr, req.ptr_size);

		if (got != req.ptr_size || ptr == 0) {
			ok = 0;
			break;
		}
		addr = om_untag(ptr) + (s64)req.offsets[step];
		cond_resched();
	}
	mmap_read_unlock(mm);
	om_release_task(task, mm);

	req.out_addr = addr;
	req.out_steps = step;
	req.out_ok = ok;
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long om_ioctl_scan(unsigned long arg)
{
	struct om_mem_scan_req req;
	struct task_struct *task;
	struct mm_struct *mm;
	u64 *hits;
	u32 hit_count = 0;
	bool truncated = false;
	u64 bytes_scanned = 0;
	u64 pages_skipped = 0;
	u32 anchor_idx = 0;
	u8 anchor_byte = 0;
	bool has_anchor;
	u8 *overlap;
	struct vm_area_struct *vma;
	u64 end_limit;
	int ret = 0;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.pat_len == 0 || req.pat_len > OM_MEM_MAX_PAT ||
	    req.max_hits == 0 || req.max_hits > OM_MEM_MAX_HITS ||
	    !req.out_hits)
		return -EINVAL;

	hits = vmalloc(sizeof(u64) * req.max_hits);
	overlap = kmalloc(OM_MEM_MAX_PAT * 2, GFP_KERNEL);
	if (!hits || !overlap) {
		vfree(hits);
		kfree(overlap);
		return -ENOMEM;
	}

	has_anchor = om_select_anchor(req.pattern, req.mask, req.pat_len,
				      &anchor_idx, &anchor_byte);
	end_limit = req.end_addr ? req.end_addr : U64_MAX;

	task = om_acquire_task(req.pid, &mm);
	if (IS_ERR(task)) {
		vfree(hits);
		kfree(overlap);
		return PTR_ERR(task);
	}

	mmap_read_lock(mm);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	{
		VMA_ITERATOR(vmi, mm, (unsigned long)req.start_addr);
		for_each_vma(vmi, vma) {
#else
	for (vma = find_vma(mm, (unsigned long)req.start_addr); vma; vma = vma->vm_next) {
#endif
			u64 v_start, v_end, cur;
			u32 perms = om_vma_perms(vma);
			size_t carry = 0;

			if (vma->vm_start >= end_limit || truncated)
				break;
			if (!(perms & OM_VMA_READ))
				continue;
			if (req.required_perms && (perms & req.required_perms) != req.required_perms)
				continue;

			v_start = max((u64)vma->vm_start, req.start_addr);
			v_end = min((u64)vma->vm_end, end_limit);

			for (cur = v_start & PAGE_MASK; cur < v_end; cur += PAGE_SIZE) {
				struct page *page = NULL;
				size_t p_off = (cur < v_start) ? (size_t)(v_start - cur) : 0;
				size_t p_end = min((size_t)PAGE_SIZE, (size_t)(v_end - cur));
				size_t p_len = p_end - p_off;
				void *mapped;
				u64 chunk_addr = cur + p_off;

				if (bytes_scanned + p_len > OM_MEM_MAX_SCAN) {
					truncated = true;
					break;
				}
				if (om_gup_read_page(mm, (unsigned long)cur, &page) != 1 || !page) {
					pages_skipped++;
					carry = 0;
					continue;
				}

				mapped = om_map_page(page);
				if (carry > 0) {
					/* Cross-boundary window only (<= 2*pat_len bytes, no dupes). */
					size_t head = min((size_t)(req.pat_len - 1), p_len);

					memcpy(overlap + carry, (const u8 *)mapped + p_off, head);
					om_scan_buffer(overlap, carry + head, chunk_addr - carry,
						       req.pattern, req.mask, req.pat_len,
						       has_anchor, anchor_idx, anchor_byte, carry,
						       hits, req.max_hits, &hit_count, &truncated);
				}
				if (!truncated) {
					/* Pure zero-copy in-place scan directly on the mapped page. */
					om_scan_buffer((const u8 *)mapped + p_off, p_len, chunk_addr,
						       req.pattern, req.mask, req.pat_len,
						       has_anchor, anchor_idx, anchor_byte, 0,
						       hits, req.max_hits, &hit_count, &truncated);
				}

				if (req.pat_len > 1 && p_len > 0) {
					if (p_len >= req.pat_len - 1) {
						size_t keep = req.pat_len - 1;

						memcpy(overlap, (const u8 *)mapped + p_end - keep, keep);
						carry = keep;
					} else {
						/* Short tail page: keep previous carry if it fits. */
						size_t keep_prev = min(carry, (size_t)(req.pat_len - 1) - p_len);

						memmove(overlap, overlap + carry - keep_prev, keep_prev);
						memcpy(overlap + keep_prev, (const u8 *)mapped + p_off, p_len);
						carry = keep_prev + p_len;
					}
				} else {
					carry = 0;
				}

				om_unmap_page(mapped);
				put_page(page);
				bytes_scanned += p_len;

				if (truncated)
					break;
				if ((bytes_scanned & 0xFFFFU) == 0)
					cond_resched();
			}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
		}
	}
#else
	}
#endif
	mmap_read_unlock(mm);
	om_release_task(task, mm);

	if (hit_count > 0 && copy_to_user((void __user *)(uintptr_t)req.out_hits,
					  hits, sizeof(u64) * hit_count)) {
		ret = -EFAULT;
		goto out;
	}

	req.out_count = hit_count;
	req.truncated = truncated ? 1 : 0;
	req.out_bytes_scanned = bytes_scanned;
	req.out_pages_skipped = pages_skipped;
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		ret = -EFAULT;

out:
	vfree(hits);
	kfree(overlap);
	return ret;
}

static int om_open(struct inode *inode, struct file *file)
{
	if (!capable(CAP_SYS_PTRACE))
		return -EPERM;
	return 0;
}

static long om_unlocked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if (!capable(CAP_SYS_PTRACE))
		return -EPERM;

	switch (cmd) {
	case OM_MEM_IOC_INFO:  return om_ioctl_info(arg);
	case OM_MEM_IOC_MAPS:  return om_ioctl_maps(arg);
	case OM_MEM_IOC_READ:  return om_ioctl_read(arg);
	case OM_MEM_IOC_CHAIN: return om_ioctl_chain(arg);
	case OM_MEM_IOC_SCAN:  return om_ioctl_scan(arg);
	default:               return -ENOTTY;
	}
}

static const struct file_operations om_mem_fops = {
	.owner          = THIS_MODULE,
	.open           = om_open,
	.unlocked_ioctl = om_unlocked_ioctl,
	.llseek         = no_llseek,
};

static struct miscdevice om_mem_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = OM_MEM_DEVICE_NAME,
	.fops  = &om_mem_fops,
	.mode  = 0600,
};

static int __init om_mem_init(void)
{
	int ret = misc_register(&om_mem_misc);

	if (ret) {
		pr_err("om_mem: misc_register failed: %d\n", ret);
		return ret;
	}
	pr_info("om_mem: loaded read-only memory reader (ABI v%u)\n", OM_MEM_ABI_VERSION);
	return 0;
}

static void __exit om_mem_exit(void)
{
	misc_deregister(&om_mem_misc);
	pr_info("om_mem: unloaded\n");
}

module_init(om_mem_init);
module_exit(om_mem_exit);
