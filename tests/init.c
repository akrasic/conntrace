/*
 * VM test driver. Runs as PID 1 in a throwaway QEMU VM: starts conntrace,
 * generates known traffic over loopback, and dumps conntrace's log to the
 * serial console, where check.py reads it. See run.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/io.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <linux/capability.h>
#include <time.h>
#include <unistd.h>

#define CONTAINER_ID "3f2a9c1b7d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8"

static void off(void) { sync(); reboot(RB_POWER_OFF); for (;;) pause(); }
static void fail(const char *m) { printf("TESTDRIVER FAIL: %s: %s\n", m, strerror(errno)); fflush(stdout); off(); }
static double now(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec / 1e9; }

static socklen_t mkaddr(struct sockaddr_storage *ss, int fam, const char *ip, int port)
{
	memset(ss, 0, sizeof(*ss));
	if (fam == AF_INET) { struct sockaddr_in *a = (void *)ss; a->sin_family = AF_INET; a->sin_port = htons(port); inet_pton(AF_INET, ip, &a->sin_addr); return sizeof(*a); }
	struct sockaddr_in6 *a = (void *)ss; a->sin6_family = AF_INET6; a->sin6_port = htons(port); inet_pton(AF_INET6, ip, &a->sin6_addr); return sizeof(*a);
}
static void xfer(int from, int to, size_t n)
{
	char buf[4096]; size_t left = n;
	memset(buf, 'x', sizeof(buf));
	while (left) { ssize_t w = write(from, buf, left < sizeof(buf) ? left : sizeof(buf)); if (w <= 0) fail("write"); left -= w; }
	left = n;
	while (left) { ssize_t r = read(to, buf, left < sizeof(buf) ? left : sizeof(buf)); if (r <= 0) fail("read"); left -= r; }
}
/* an open TCP connection over loopback: listener, client end, server end */
struct pair { int l, c, s; };
static struct pair tcp_open(int fam, const char *bindip, const char *ip, int port)
{
	struct sockaddr_storage ss; socklen_t sl; int one = 1; struct pair p;
	p.l = socket(fam, SOCK_STREAM, 0); p.c = socket(fam, SOCK_STREAM, 0);
	setsockopt(p.l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	sl = mkaddr(&ss, fam, bindip, port);
	if (bind(p.l, (void *)&ss, sl) || listen(p.l, 4)) fail("bind/listen");
	sl = mkaddr(&ss, fam, ip, port);
	if (connect(p.c, (void *)&ss, sl)) fail("connect");
	p.s = accept(p.l, NULL, NULL); if (p.s < 0) fail("accept");
	return p;
}
static void tcp_shut(struct pair p) { close(p.c); usleep(20000); close(p.s); close(p.l); }
/* one TCP connection: client sends `tx` bytes, server answers `rx` bytes */
static void tcp_roundtrip(int fam, const char *bindip, const char *ip, int port, size_t tx, size_t rx)
{
	struct pair p = tcp_open(fam, bindip, ip, port);
	xfer(p.c, p.s, tx); xfer(p.s, p.c, rx);
	tcp_shut(p);
}
static void *refused_thread(void *arg)
{
	struct sockaddr_storage ss; socklen_t sl = mkaddr(&ss, AF_INET, "127.0.0.1", 9);
	int c = socket(AF_INET, SOCK_STREAM, 0);
	(void)arg;
	prctl(PR_SET_NAME, "worker-thr");         /* comm in the log must still be the process name */
	if (connect(c, (void *)&ss, sl) == 0) fail("connect to closed port succeeded");
	close(c);
	return NULL;
}
/* UDP: client -> server `tx` bytes x2, server -> client `rx` bytes x1 */
static void udp_exchange(int fam, const char *srvbind, const char *dst, int port, int connected, size_t tx, size_t rx)
{
	struct sockaddr_storage ss, peer; socklen_t sl, pl = sizeof(peer); char buf[2048] = { 0 };
	int s = socket(fam, SOCK_DGRAM, 0), c = socket(fam, SOCK_DGRAM, 0);
	sl = mkaddr(&ss, fam, srvbind, port);
	if (bind(s, (void *)&ss, sl)) fail("udp bind");
	sl = mkaddr(&ss, fam, dst, port);
	if (connected) {
		if (connect(c, (void *)&ss, sl)) fail("udp connect");
		if (send(c, buf, tx, 0) < 0 || send(c, buf, tx, 0) < 0) fail("udp send");
	} else {
		if (sendto(c, buf, tx, 0, (void *)&ss, sl) < 0 || sendto(c, buf, tx, 0, (void *)&ss, sl) < 0) fail("udp sendto");
	}
	if (recvfrom(s, buf, sizeof(buf), 0, (void *)&peer, &pl) < 0) fail("udp recvfrom");
	pl = sizeof(peer);
	if (recvfrom(s, buf, sizeof(buf), 0, (void *)&peer, &pl) < 0) fail("udp recvfrom2");
	if (sendto(s, buf, rx, 0, (void *)&peer, pl) < 0) fail("udp reply");
	if (connected) { if (recv(c, buf, sizeof(buf), 0) < 0) fail("udp recv"); }
	else { pl = sizeof(peer); if (recvfrom(c, buf, sizeof(buf), 0, (void *)&peer, &pl) < 0) fail("udp recvfrom3"); }
	close(c); close(s);
}
/* a DNS response "www.example.com A 127.0.0.2" sent from 127.0.0.1:53 */
static void fake_dns(void)
{
	static const uint8_t msg[] = { 0x12,0x34, 0x81,0x80, 0,1, 0,1, 0,0, 0,0,
		3,'w','w','w',7,'e','x','a','m','p','l','e',3,'c','o','m',0, 0,1, 0,1,
		0xc0,12, 0,1, 0,1, 0,0,0,60, 0,4, 127,0,0,2 };
	struct sockaddr_storage ss; socklen_t sl; int one = 1; char buf[512];
	int s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 53); if (bind(s, (void *)&ss, sl)) fail("bind 53");
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 41000); if (bind(c, (void *)&ss, sl)) fail("bind 41000");
	if (sendto(s, msg, sizeof(msg), 0, (void *)&ss, sl) < 0) fail("dns send");
	if (recv(c, buf, sizeof(buf), 0) < 0) fail("dns recv");
	close(s); close(c);
}
/* a TLS ClientHello naming `host`, as the first bytes a client sends */
static size_t client_hello(uint8_t *out, const char *host)
{
	size_t hl = strlen(host), n = 0, rec_len, hs_len, ext_len;
	uint8_t body[512]; size_t b = 0;
	body[b++] = 3; body[b++] = 3;                               /* version */
	for (int i = 0; i < 32; i++) body[b++] = i;                 /* random */
	body[b++] = 0;                                              /* no session id */
	body[b++] = 0; body[b++] = 2; body[b++] = 0x13; body[b++] = 0x01; /* one cipher suite */
	body[b++] = 1; body[b++] = 0;                               /* null compression */
	ext_len = 8 + 9 + hl;
	body[b++] = ext_len >> 8; body[b++] = ext_len & 0xff;
	body[b++] = 0; body[b++] = 10; body[b++] = 0; body[b++] = 4; body[b++] = 0; body[b++] = 2; body[b++] = 0; body[b++] = 29; /* supported_groups */
	body[b++] = 0; body[b++] = 0;                               /* server_name */
	body[b++] = (hl + 5) >> 8; body[b++] = (hl + 5) & 0xff;
	body[b++] = (hl + 3) >> 8; body[b++] = (hl + 3) & 0xff;
	body[b++] = 0; body[b++] = hl >> 8; body[b++] = hl & 0xff;
	memcpy(body + b, host, hl); b += hl;
	hs_len = b; rec_len = hs_len + 4;
	out[n++] = 0x16; out[n++] = 3; out[n++] = 1; out[n++] = rec_len >> 8; out[n++] = rec_len & 0xff;
	out[n++] = 1; out[n++] = 0; out[n++] = hs_len >> 8; out[n++] = hs_len & 0xff;
	memcpy(out + n, body, b);
	return n + b;
}
/* stands in for the Docker daemon: answers the one API call conntrace makes */
static void *fake_docker(void *arg)
{
	struct sockaddr_un sun = { .sun_family = AF_UNIX, .sun_path = "/run/docker.sock" };
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	(void)arg;
	unlink(sun.sun_path);
	if (bind(l, (void *)&sun, sizeof(sun)) || listen(l, 8)) { printf("TESTDRIVER: fake docker: %s\n", strerror(errno)); return NULL; }
	for (;;) {
		char req[1024] = { 0 }, resp[512]; int c = accept(l, NULL, NULL), n;
		if (c < 0) continue;
		if (read(c, req, sizeof(req) - 1) > 0) {
			printf("TESTDRIVER: docker API asked: %.60s\n", req);
			n = snprintf(resp, sizeof(resp), "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n%s",
				strstr(req, CONTAINER_ID) && !strncmp(req, "GET /containers/json?", 21)
				? "[{\"Id\":\"" CONTAINER_ID "\",\"Names\":[\"/shop-web-1\"],\"Image\":\"nginx:1.27\",\"Labels\":{\"x\":\"\\\"Names\\\":[\\\"/evil\\\"]\"}}]\n" : "[]\n");
			if (write(c, resp, n) < 0) perror("fake docker write");
		}
		close(c);
	}
	return NULL;
}
/* one datagram of 10 bytes a second for 10 seconds on a connected socket */
static void *udp_stream(void *arg)
{
	struct sockaddr_storage ss; socklen_t sl; char buf[64] = { 0 };
	int s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
	(void)arg;
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 5300);
	if (bind(s, (void *)&ss, sl) || connect(c, (void *)&ss, sl)) fail("udp stream setup");
	for (int i = 0; i < 10; i++) {
		if (send(c, buf, 10, 0) < 0 || recv(s, buf, sizeof(buf), 0) < 0) fail("udp stream");
		sleep(1);
	}
	close(c); close(s);
	return NULL;
}
/* Files go out through QEMU's debug console port (0xe9), which run.sh
 * appends to the log: megabytes through the emulated serial port are slow
 * enough to trip the kernel's lockup detector. */
static void put(const char *buf, size_t n)
{
	static int port = -1;
	if (port < 0) port = ioperm(0xe9, 1, 1) == 0;
	if (port) outsb(0xe9, buf, n); else { fwrite(buf, 1, n, stdout); fflush(stdout); }
}
static void dump(const char *path, const char *tag)
{
	char buf[8192]; ssize_t n; int fd = open(path, O_RDONLY);
	n = snprintf(buf, sizeof(buf), "=====BEGIN %s=====\n", tag); put(buf, n);
	if (fd < 0) { n = snprintf(buf, sizeof(buf), "(cannot open %s: %s)\n", path, strerror(errno)); put(buf, n); }
	else { while ((n = read(fd, buf, sizeof(buf))) > 0) put(buf, n); close(fd); }
	n = snprintf(buf, sizeof(buf), "=====END %s=====\n", tag); put(buf, n);
}
static int run(const char *path, char *const argv[])
{
	int st; pid_t p = fork();
	if (p == 0) { execv(path, argv); _exit(127); }
	waitpid(p, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static void copy_file(const char *from, const char *to)
{
	char buf[65536]; ssize_t n; int in = open(from, O_RDONLY), out = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (in < 0 || out < 0) fail("copy");
	while ((n = read(in, buf, sizeof(buf))) > 0) if (write(out, buf, n) != n) fail("copy write");
	close(in); close(out);
}
/* modules listed in /modules/order (dependencies first), then the rules */
static int firewall_up(void)
{
	char line[256]; FILE *f = fopen("/modules/order", "r");
	while (f && fgets(line, sizeof(line), f)) {
		char path[300]; int fd;
		line[strcspn(line, "\n")] = 0;
		snprintf(path, sizeof(path), "/modules/%s", line);
		fd = open(path, O_RDONLY);
		if (fd < 0 || (syscall(SYS_finit_module, fd, "", 0) && errno != EEXIST)) { printf("TESTDRIVER: module %s: %s\n", line, strerror(errno)); if (fd >= 0) close(fd); fclose(f); return -1; }
		close(fd);
	}
	if (f) fclose(f);
	return run("/nft", (char *[]){ "nft", "-f", "/rules.nft", NULL });
}

/* Same restrictions as the systemd unit: CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_RAW, NoNewPrivileges */
static void drop_caps_like_unit(void)
{
	const unsigned long long keep = (1ULL << CAP_BPF) | (1ULL << CAP_PERFMON) | (1ULL << CAP_NET_RAW);
	struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3 };
	struct __user_cap_data_struct data[2] = {
		{ .effective = (__u32)keep, .permitted = (__u32)keep, .inheritable = 0 },
		{ .effective = (__u32)(keep >> 32), .permitted = (__u32)(keep >> 32), .inheritable = 0 },
	};
	for (int cap = 0; cap <= 63; cap++)
		if (!(keep & (1ULL << cap))) prctl(PR_CAPBSET_DROP, cap);
	if (syscall(SYS_capset, &hdr, data)) perror("capset");
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) perror("no_new_privs");
}
static int cmdline_has(const char *word)
{
	char buf[1024] = { 0 }; int fd = open("/proc/cmdline", O_RDONLY);
	if (fd >= 0) { if (read(fd, buf, sizeof(buf) - 1) < 0) buf[0] = 0; close(fd); }
	return strstr(buf, word) != NULL;
}
static void join_cgroup(const char *dir)
{
	char path[512]; int fd;
	snprintf(path, sizeof(path), "%s/cgroup.procs", dir);
	fd = open(path, O_WRONLY);
	if (fd < 0 || write(fd, "0", 1) != 1) printf("TESTDRIVER: cgroup move to %s failed: %s\n", dir, strerror(errno));
	if (fd >= 0) close(fd);
}

static pid_t start_conntrace(char *const argv[])
{
	int st; pid_t ct = fork();
	if (ct == 0) {
		for (int fd = 3; fd < 20000; fd++) close(fd);	/* a real service inherits no sockets */
		if (cmdline_has("ct_capdrop")) drop_caps_like_unit();
		execv("/conntrace", argv); perror("exec conntrace"); _exit(127);
	}
	sleep(3);
	if (waitpid(ct, &st, WNOHANG) == ct) { printf("TESTDRIVER FAIL: conntrace exited early, status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st)); off(); }
	printf("TESTDRIVER: conntrace is running (loaded and attached)\n");
	return ct;
}
static void stop_conntrace(pid_t ct)
{
	int st;
	kill(ct, SIGTERM);
	waitpid(ct, &st, 0);
	printf("TESTDRIVER: conntrace exit status %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st));
}

/* Mode "many": far more open connections than fit in one read of the socket
 * walker's output, all there before conntrace starts and still there when it
 * stops. Every one must be reported exactly once, both times. */
#define MANY 1500
static void test_many(void)
{
	struct rlimit rl = { 20000, 20000 }; struct sockaddr_storage ss; socklen_t sl; int one = 1;
	static int cs[MANY], ss_[MANY]; int l = socket(AF_INET, SOCK_STREAM, 0); pid_t ct;
	if (setrlimit(RLIMIT_NOFILE, &rl)) fail("rlimit");
	setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 7100);
	if (bind(l, (void *)&ss, sl) || listen(l, 128)) fail("bind/listen");
	for (int i = 0; i < MANY; i++) {
		cs[i] = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(cs[i], (void *)&ss, sl)) fail("connect");
		ss_[i] = accept(l, NULL, NULL); if (ss_[i] < 0) fail("accept");
		xfer(cs[i], ss_[i], 1);
	}
	ct = start_conntrace((char *[]){ "conntrace", "-j", "-B", "-i", "0", "-o", "/var/log/ct.jsonl", NULL });
	sleep(1);
	stop_conntrace(ct);
	dump("/var/log/ct.jsonl", "LOG_AFTER_ROTATE");
}
/* Mode "minimal": every optional part switched off. */
static void test_minimal(void)
{
	pid_t ct = start_conntrace((char *[]){ "conntrace", "-j", "-U", "-B", "-N", "-C", "-i", "0", "-o", "/var/log/ct.jsonl", NULL });
	tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.1", 8080, 100, 2000);
	udp_exchange(AF_INET, "0.0.0.0", "127.0.0.1", 5000, 0, 50, 700);
	sleep(1);
	stop_conntrace(ct);
	dump("/var/log/ct.jsonl", "LOG_AFTER_ROTATE");
}
/* Mode "text": the human-readable table, for a person to look at. */
static void test_text(void)
{
	struct sockaddr_storage ss; socklen_t sl = mkaddr(&ss, AF_INET, "127.0.0.1", 9); pthread_t stream; int c;
	struct pair pre = tcp_open(AF_INET, "127.0.0.1", "127.0.0.1", 7100);
	pid_t ct = start_conntrace((char *[]){ "conntrace", "-i", "2", "-o", "/var/log/ct.txt", NULL });
	pthread_create(&stream, NULL, udp_stream, NULL);
	tcp_roundtrip(AF_INET6, "::", "::1", 8081, 300, 5000);
	c = socket(AF_INET, SOCK_STREAM, 0); connect(c, (void *)&ss, sl); close(c);
	fake_dns(); usleep(300000);
	tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.2", 8082, 10, 10);
	sleep(5);
	xfer(pre.c, pre.s, 77); tcp_shut(pre);
	pthread_join(stream, NULL);
	sleep(11);
	stop_conntrace(ct);
	dump("/var/log/ct.txt", "TEXT");
}

int main(int argc, char **argv)
{
	struct ifreq ifr = { 0 }; struct sockaddr_storage ss; socklen_t sl;
	pthread_t th, dock, stream; pid_t ct, child; int s, st, pre_udp, fw, c;
	struct pair pre, slow, last; uint8_t hello[600]; char buf[64] = { 0 }; double slow_t0;

	/* E1's helper: this same binary, started from another path */
	if (argc > 2 && !strcmp(argv[1], "roundtrip")) { tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.1", atoi(argv[2]), 1, 1); return 0; }

	mkdir("/proc", 0755); mkdir("/sys", 0755); mkdir("/dev", 0755); mkdir("/tmp", 0755); mkdir("/run", 0755);
	mkdir("/var", 0755); mkdir("/var/log", 0755); mkdir("/mnt", 0755); mkdir("/mnt/t", 0755);
	mount("proc", "/proc", "proc", 0, NULL); mount("sysfs", "/sys", "sysfs", 0, NULL); mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	if (mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, NULL)) printf("TESTDRIVER: cgroup2 mount: %s\n", strerror(errno));
	if (mount("tmpfs", "/mnt/t", "tmpfs", 0, NULL)) printf("TESTDRIVER: tmpfs mount: %s\n", strerror(errno));
	setvbuf(stdout, NULL, _IOLBF, 0);

	s = socket(AF_INET, SOCK_DGRAM, 0); strcpy(ifr.ifr_name, "lo");
	ioctl(s, SIOCGIFFLAGS, &ifr); ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	if (ioctl(s, SIOCSIFFLAGS, &ifr)) fail("lo up");
	close(s);
	sleep(1);

	dump("/proc/sys/kernel/osrelease", "KERNEL");
	for (const char *m = "many\0minimal\0text\0"; *m; m += strlen(m) + 1) {
		char word[32]; snprintf(word, sizeof(word), "ct_%s", m);
		if (!cmdline_has(word)) continue;
		printf("TESTDRIVER: mode %s\n", m);
		if (!strcmp(m, "many")) test_many(); else if (!strcmp(m, "minimal")) test_minimal(); else test_text();
		printf("TESTDRIVER: done\n"); off();
	}
	fw = firewall_up();
	printf("TESTDRIVER: firewall rules %s\n", fw == 0 ? "loaded" : "NOT loaded");
	pthread_create(&dock, NULL, fake_docker, NULL);

	/* P: things that exist before conntrace starts: a listener with an open
	 * connection that has already moved 40 bytes one way and 60 the other,
	 * and a UDP socket bound to a chosen port */
	pre = tcp_open(AF_INET, "127.0.0.1", "127.0.0.1", 7100);
	xfer(pre.c, pre.s, 40); xfer(pre.s, pre.c, 60);
	pre_udp = socket(AF_INET, SOCK_DGRAM, 0);
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 7200); if (bind(pre_udp, (void *)&ss, sl)) fail("bind 7200");

	ct = start_conntrace((char *[]){ "conntrace", "-j", "-i", "4", "-o", "/var/log/ct.jsonl", NULL });
	{ char path[64], line[256]; FILE *f; snprintf(path, sizeof(path), "/proc/%d/status", ct); f = fopen(path, "r");
	  while (f && fgets(line, sizeof(line), f)) if (!strncmp(line, "CapEff", 6) || !strncmp(line, "CapBnd", 6) || !strncmp(line, "NoNewPrivs", 10)) printf("TESTDRIVER: conntrace %s", line);
	  if (f) fclose(f); }

	/* A1: a connection that stays open across several --interval periods */
	slow = tcp_open(AF_INET, "0.0.0.0", "127.0.0.1", 8300); slow_t0 = now();
	xfer(slow.c, slow.s, 500);
	/* A2: a UDP flow that never goes idle for ten seconds */
	pthread_create(&stream, NULL, udp_stream, NULL);

	/* T1: plain TCP v4, 100 bytes out, 2000 back */
	tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.1", 8080, 100, 2000);
	/* T2: TCP v6 */
	tcp_roundtrip(AF_INET6, "::", "::1", 8081, 300, 5000);
	/* T3: refused connect, from a renamed thread */
	pthread_create(&th, NULL, refused_thread, NULL); pthread_join(th, NULL);
	/* B1: a "port scan" of 30 more closed ports, and datagrams to closed UDP ports:
	 * one a service port, one in the range used for client sockets */
	for (int port = 2000; port < 2030; port++) {
		sl = mkaddr(&ss, AF_INET, "127.0.0.1", port); c = socket(AF_INET, SOCK_STREAM, 0);
		if (connect(c, (void *)&ss, sl) == 0) fail("scan connect succeeded");
		close(c);
	}
	c = socket(AF_INET, SOCK_DGRAM, 0);
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 7777); if (sendto(c, buf, 5, 0, (void *)&ss, sl) < 0) fail("udp to closed port");
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 45000); if (sendto(c, buf, 5, 0, (void *)&ss, sl) < 0) fail("udp to closed high port");
	{ /* ... and one from a well-known port to a closed unprivileged one, as a late DNS answer would be */
	  int d = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_storage from; socklen_t fl = mkaddr(&from, AF_INET, "127.0.0.1", 853);
	  sl = mkaddr(&ss, AF_INET, "127.0.0.1", 7778);
	  if (bind(d, (void *)&from, fl) || sendto(d, buf, 5, 0, (void *)&ss, sl) < 0) fail("udp from low port");
	  close(d); }
	/* B2: the firewall drops tcp/7001 and udp/7002 */
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 7002); if (sendto(c, buf, 5, 0, (void *)&ss, sl) < 0) fail("udp to firewalled port");
	close(c);
	c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	sl = mkaddr(&ss, AF_INET, "127.0.0.1", 7001); connect(c, (void *)&ss, sl); usleep(300000); close(c);

	/* T4: DNS response, then connect to the address it named */
	fake_dns(); usleep(300000);
	tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.2", 8082, 10, 10);
	/* T5: UDP unconnected v4 (2x50 out, 1x700 back), connected v4, v6, and v4 over a v6 socket */
	udp_exchange(AF_INET, "0.0.0.0", "127.0.0.1", 5000, 0, 50, 700);
	udp_exchange(AF_INET, "0.0.0.0", "127.0.0.1", 5001, 1, 60, 800);
	udp_exchange(AF_INET6, "::", "::1", 5002, 0, 70, 900);
	udp_exchange(AF_INET6, "::", "::ffff:127.0.0.1", 5003, 1, 80, 1000);
	/* T6: another process, in its own cgroup, as uid 1000 */
	mkdir("/sys/fs/cgroup/testgrp", 0755);
	child = fork();
	if (child == 0) {
		join_cgroup("/sys/fs/cgroup/testgrp");
		prctl(PR_SET_NAME, "kidproc");
		if (setuid(1000)) printf("TESTDRIVER: setuid failed\n");
		tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.1", 8083, 1, 1);
		_exit(0);
	}
	waitpid(child, &st, 0);
	/* C1: a process in a cgroup named the way Docker names a container's */
	mkdir("/sys/fs/cgroup/system.slice", 0755); mkdir("/sys/fs/cgroup/system.slice/docker-" CONTAINER_ID ".scope", 0755);
	child = fork();
	if (child == 0) { join_cgroup("/sys/fs/cgroup/system.slice/docker-" CONTAINER_ID ".scope"); tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.1", 8090, 1, 1); _exit(0); }
	waitpid(child, &st, 0);
	/* E1: a program started from a path on another filesystem */
	mkdir("/mnt/t/bin", 0755); copy_file("/init", "/mnt/t/bin/helper");
	if (run("/mnt/t/bin/helper", (char *[]){ "helper", "roundtrip", "8091", NULL })) printf("TESTDRIVER: helper failed\n");
	/* S1: a TLS client hello to an address no DNS answer named, then a
	 * connection to the same address that does not speak TLS */
	last = tcp_open(AF_INET, "0.0.0.0", "127.0.0.3", 8443);
	st = client_hello(hello, "SNI.example.org");
	if (write(last.c, hello, st) != st || read(last.s, hello, sizeof(hello)) != st) fail("client hello");
	usleep(300000);
	tcp_shut(last);
	tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.3", 8444, 3, 3);

	/* T7: log rotation. Move the file away, SIGHUP, generate one more connection. */
	sleep(1);
	rename("/var/log/ct.jsonl", "/var/log/ct.jsonl.1");
	kill(ct, SIGHUP); sleep(1);
	tcp_roundtrip(AF_INET, "0.0.0.0", "127.0.0.1", 8084, 7, 7);

	/* A1 again: more than two intervals after it opened, send more and close */
	while (now() - slow_t0 < 9.5) usleep(100000);
	xfer(slow.c, slow.s, 300); tcp_shut(slow);
	pthread_join(stream, NULL);
	/* P again: the connection from before conntrace started carries on, then ends */
	xfer(pre.c, pre.s, 5); tcp_shut(pre); close(pre_udp);

	/* T8: let the UDP flows above go idle (30s) so the periodic sweep reports them */
	printf("TESTDRIVER: waiting 37s for UDP idle sweep\n");
	sleep(37);
	/* T9: a late UDP flow, reported only by the shutdown flush */
	udp_exchange(AF_INET, "0.0.0.0", "127.0.0.1", 5009, 0, 11, 22);
	/* F1: a connection still open when conntrace is stopped */
	last = tcp_open(AF_INET, "0.0.0.0", "127.0.0.1", 8400);
	xfer(last.c, last.s, 123);
	sleep(1);
	stop_conntrace(ct);

	dump("/var/log/ct.jsonl.1", "LOG_BEFORE_ROTATE");
	dump("/var/log/ct.jsonl", "LOG_AFTER_ROTATE");
	printf("TESTDRIVER: done\n");
	off();
	return 0;
}
