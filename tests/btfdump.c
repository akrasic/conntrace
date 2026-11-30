/* PID 1 in a throwaway VM: copy the kernel's BTF out through QEMU's debug console port. */
#include <fcntl.h>
#include <stdio.h>
#include <sys/io.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void)
{
	static unsigned char buf[65536]; ssize_t n; long total = 0; int fd;
	mkdir("/sys", 0755); mount("sysfs", "/sys", "sysfs", 0, NULL);
	fd = open("/sys/kernel/btf/vmlinux", O_RDONLY);
	if (fd < 0 || ioperm(0xe9, 1, 1)) { perror("btfdump"); }
	else { while ((n = read(fd, buf, sizeof(buf))) > 0) { outsb(0xe9, buf, n); total += n; } }
	printf("BTFDUMP: %ld bytes\n", total); fflush(stdout);
	sync(); reboot(RB_POWER_OFF); for (;;) pause();
}
