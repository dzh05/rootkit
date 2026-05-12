// 这是一个最简单的kprobe示例，只打印了mkdir的调用次数和路径名。

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>


MODULE_LICENSE("GPL");

static int mkdir_count = 0;

/* Kprobe pre-handler: 在函数执行前调用 */
static int handler_pre_mkdir(struct kprobe *p, struct pt_regs *regs) {
    char buffer[256];
    char __user *pathname;

    mkdir_count++;
    printk(KERN_ALERT "!!! KPROBE: __x64_sys_mkdir called! #%d\n", mkdir_count);

    /*
     * 4.17+ 内核: __x64_sys_mkdir(struct pt_regs *regs) 只有一个参数。
     * regs->di = 指向「保存用户态 syscall 参数」的 pt_regs（内核地址）；
     * 真正的 pathname 在那个 pt_regs 的 di 里。
     */
    {
        struct pt_regs *syscall_regs = (struct pt_regs *)regs->di;
        pathname = (char __user *)syscall_regs->di;

        long ret = strncpy_from_user(buffer, pathname, sizeof(buffer));
        if (ret > 0) {
            printk(KERN_ALERT "mkdir called: %s\n", buffer);
        } else if (ret == 0) {
            printk(KERN_ALERT "pathname is empty string\n");
        } else {
            printk(KERN_ALERT "strncpy_from_user error: %ld (EFAULT=%d)\n", ret, -EFAULT);
        }
    }
    return 0;  // 继续执行原函数
}


/* 定义 kprobes */
static struct kprobe kp_mkdir = {
    .symbol_name = "__x64_sys_mkdir",
    .pre_handler = handler_pre_mkdir,
};


static int __init kprobe_init(void) {
    int ret;

    printk(KERN_ALERT "=== Using Kprobes to Hook ===\n");

    ret = register_kprobe(&kp_mkdir);
    if (ret < 0) {
        printk(KERN_ERR "register_kprobe mkdir failed: %d\n", ret);
        return ret;
    }
    printk(KERN_INFO "Kprobe registered on __x64_sys_mkdir\n");


    printk(KERN_ALERT "=== Kprobes Active ===\n");
    printk(KERN_ALERT "======================\n");

    return 0;
}

static void __exit kprobe_exit(void) {
    unregister_kprobe(&kp_mkdir);;

    printk(KERN_ALERT "=== Statistics ===\n");
    printk(KERN_ALERT "mkdir called: %d times\n", mkdir_count);
    printk(KERN_ALERT "==================\n");
}

module_init(kprobe_init);
module_exit(kprobe_exit);