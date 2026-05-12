#include <unistd.h>
#include <sys/syscall.h>
#include <stdio.h>

int main() {
    // 直接调用 mkdir (83)
    long ret = syscall(83, "/tmp/direct_mkdir", 0755);
    printf("syscall(83) = %ld\n", ret);

    // 直接调用 mkdirat (258)
    ret = syscall(258, -100, "/tmp/direct_mkdirat", 0755);
    printf("syscall(258) = %ld\n", ret);

    return 0;
}