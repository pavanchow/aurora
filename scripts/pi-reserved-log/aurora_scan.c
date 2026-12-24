/*
 * Aurora lab-only physical RAM residue scanner.
 *
 * Build/load on a Raspberry Pi running Linux (needs its kernel headers). Pass
 * every top-level System RAM range from /proc/iomem as page-aligned,
 * end-exclusive starts=/ends=. The module reads the direct map and counts
 * occurrences of the amnesia sentinel, without writing memory.
 *
 * The needle is XOR-obfuscated so the scanner cannot find its own source; the
 * decoded copy is one kmalloc page and is skipped/reported. This is a
 * post-reset check, not an immediate post-wipe oracle: Linux has already run.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/sched.h>

#define MAX_RANGES 8
static unsigned long starts[MAX_RANGES];
static unsigned long ends[MAX_RANGES];
static int nranges;
module_param_array(starts, ulong, &nranges, 0444);
module_param_array(ends, ulong, NULL, 0444);

static const unsigned char enc_needle[] = { 0xc1, 0xd5, 0xd2, 0xcf, 0xd2, 0xc1, 0xdf, 0xd3, 0xc5, 0xce, 0xd4, 0xc9, 0xce, 0xc5, 0xcc, 0xdf, 0xc4, 0xcf, 0xdf, 0xce, 0xcf, 0xd4, 0xdf, 0xd0, 0xc5, 0xd2, 0xd3, 0xc9, 0xd3, 0xd4, 0xdf, 0xb7, 0xe6, 0xb3, 0xe1, 0xb9, 0xe3 };
static unsigned char *needle;
static unsigned long needle_page;
static unsigned long scanned, matches, reported, skipped;

static int scan_one(unsigned long start, unsigned long end)
{
    unsigned long pa;
    for (pa = start & PAGE_MASK; pa < end; pa += PAGE_SIZE) {
        unsigned char *v, *p, *endp;
        size_t len;
        if (pa == needle_page) { skipped++; continue; }
        v = __va(pa);
        len = min_t(size_t, end - pa, PAGE_SIZE);
        scanned += len;
        p = v; endp = p + len;
        while (p + sizeof(enc_needle) - 1 <= endp) {
            unsigned char *hit = memchr(p, needle[0], endp - p);
            if (!hit) break;
            if (hit + sizeof(enc_needle) - 1 <= endp &&
                !memcmp(hit, needle, sizeof(enc_needle) - 1)) {
                unsigned long hitpa = pa + (hit - v);
                if (reported < 10) {
                    pr_info("aurora_scan: match phys=%pa page_offset=%#lx\n", &hitpa,
                            (unsigned long)(hit - v));
                    reported++;
                }
                matches++;
            }
            p = hit + 1;
        }
        if ((pa & ((64UL << 20) - 1)) == 0) cond_resched();
    }
    return 0;
}

static int __init aurora_scan_init(void)
{
    int i;
    needle = kmalloc(sizeof(enc_needle), GFP_KERNEL);
    if (!needle) return -ENOMEM;
    for (i = 0; i < sizeof(enc_needle); i++)
        needle[i] = enc_needle[i] ^ 0x80;
    needle_page = virt_to_phys(needle) & PAGE_MASK;
    for (i = 0; i < nranges && i < MAX_RANGES; i++) {
        if (!starts[i] && !ends[i]) continue;
        if (ends[i] <= starts[i]) { pr_err("aurora_scan: bad range %d\n", i); kfree(needle); return -EINVAL; }
        scan_one(starts[i], ends[i]);
    }
    pr_info("aurora_scan: ranges=%d scanned=%lu matches=%lu reported=%lu skipped_needle_pages=%lu\n",
            nranges, scanned, matches, reported, skipped);
    kfree(needle);
    return 0;
}
static void __exit aurora_scan_exit(void) { pr_info("aurora_scan: unloaded\n"); }
module_init(aurora_scan_init); module_exit(aurora_scan_exit);
MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("Aurora physical RAM residue scanner");
