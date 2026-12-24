#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/io.h>
#include <linux/uaccess.h>
#include <linux/proc_fs.h>
#include <linux/slab.h>

static unsigned long addr = 0x50000000;
module_param(addr, ulong, 0444);
static unsigned long size = 0x100000;
module_param(size, ulong, 0444);
static void __iomem *base;
static struct proc_dir_entry *entry;

static ssize_t aurora_read(struct file *f, char __user *ubuf, size_t count, loff_t *ppos)
{
    char *kbuf;
    size_t n, i;
    if (*ppos < 0 || (unsigned long)*ppos >= size) return 0;
    n = min_t(size_t, count, size - (unsigned long)*ppos);
    n = min_t(size_t, n, 4096);
    kbuf = kmalloc(n, GFP_KERNEL);
    if (!kbuf) return -ENOMEM;
    for (i = 0; i < n; i++) kbuf[i] = ioread8(base + *ppos + i);
    if (copy_to_user(ubuf, kbuf, n)) { kfree(kbuf); return -EFAULT; }
    kfree(kbuf); *ppos += n; return n;
}
static ssize_t aurora_write(struct file *f, const char __user *ubuf, size_t count, loff_t *ppos)
{
    char *kbuf; size_t n, i;
    if (*ppos < 0 || (unsigned long)*ppos >= size) return 0;
    n = min_t(size_t, count, size - (unsigned long)*ppos);
    kbuf = kmalloc(n, GFP_KERNEL);
    if (!kbuf) return -ENOMEM;
    if (copy_from_user(kbuf, ubuf, n)) { kfree(kbuf); return -EFAULT; }
    for (i = 0; i < n; i++) iowrite8(kbuf[i], base + *ppos + i);
    kfree(kbuf); *ppos += n; return n;
}
static const struct proc_ops aurora_ops = {
    .proc_read = aurora_read,
    .proc_write = aurora_write,
};
static int __init aurora_init(void)
{
    base = ioremap(addr, size);
    if (!base) { pr_err("aurora_mem: ioremap failed\n"); return -ENOMEM; }
    entry = proc_create("aurora_mem", 0644, NULL, &aurora_ops);
    if (!entry) { iounmap(base); return -ENOMEM; }
    pr_info("aurora_mem: mapped %#lx..%#lx\n", addr, addr + size - 1);
    return 0;
}
static void __exit aurora_exit(void)
{
    if (entry) proc_remove(entry);
    if (base) iounmap(base);
}
module_init(aurora_init); module_exit(aurora_exit);
MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("Aurora reserved memory reader");
