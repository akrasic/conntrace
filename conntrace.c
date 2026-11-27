// SPDX-License-Identifier: GPL-2.0
/* conntrace - userspace loader and logger. See conntrace.bpf.c. */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/magic.h>
#include <linux/types.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include "conntrace.h"
#include "dns.h"
#include "conntrace.skel.h"

#define NSEC_PER_SEC 1000000000ULL

struct u32_list {
	__u32 *v;
	size_t n;
};

static struct {
	bool json;
	bool no_udp;
	bool no_dns;
	bool no_loopback;
	bool verbose;
	int pid;
	const char *output;
	struct u32_list ports, xports;	/* only / exclude these ports */
	struct u32_list uids, xuids;	/* only / exclude these users */
} opts;

static FILE *out;
static volatile sig_atomic_t exiting, reopen;

static void on_signal(int sig)
{
	if (sig == SIGHUP)
		reopen = 1;
	else
		exiting = 1;
}

static __u64 now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (__u64)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static int print_libbpf(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG && !opts.verbose)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"\n"
		"Log TCP connections (connect, accept, close) and UDP flows system-wide.\n"
		"Needs root (or CAP_BPF + CAP_PERFMON, plus CAP_NET_RAW for hostnames).\n"
		"\n"
		"Output:\n"
		"  -j, --json               one JSON object per line instead of a table\n"
		"  -o, --output FILE        append to FILE instead of writing to stdout\n"
		"\n"
		"What to trace:\n"
		"  -p, --pid PID            only connections owned by this process\n"
		"  -U, --no-udp             TCP only\n"
		"  -N, --no-dns             do not watch DNS responses to add hostnames\n"
		"\n"
		"Filters (LIST is comma-separated numbers; options can be repeated):\n"
		"  -L, --exclude-loopback   skip traffic to 127.0.0.0/8 and ::1\n"
		"      --port LIST          only if the local or remote port is listed\n"
		"      --exclude-port LIST  skip if the local or remote port is listed\n"
		"      --uid LIST           only these numeric user IDs\n"
		"      --exclude-uid LIST   skip these numeric user IDs\n"
		"\n"
		"  -v, --verbose            show libbpf debug output\n"
		"  -h, --help               show this help\n"
		"\n"
		"SIGHUP reopens the output file (for log rotation).\n",
		prog);
}

/* Append the comma-separated numbers in `arg` to the list. */
static int list_parse(struct u32_list *l, const char *arg, unsigned long max)
{
	const char *p = arg;
	size_t before = l->n;

	while (*p) {
		unsigned long val;
		__u32 *v;
		char *end;

		errno = 0;
		val = strtoul(p, &end, 10);
		if (end == p || errno || val > max || *p == '-' || (*end && *end != ','))
			return -1;
		v = realloc(l->v, (l->n + 1) * sizeof(*v));
		if (!v)
			return -1;
		l->v = v;
		l->v[l->n++] = val;
		p = *end ? end + 1 : end;
	}
	return l->n > before ? 0 : -1;
}

static bool list_has(const struct u32_list *l, __u32 x)
{
	for (size_t i = 0; i < l->n; i++)
		if (l->v[i] == x)
			return true;
	return false;
}

/*
 * Addresses sit at odd offsets inside struct event, and the IN6_IS_ADDR_*
 * macros read 32-bit words, so they need an aligned copy.
 */
static struct in6_addr to_in6(const __u8 *addr)
{
	struct in6_addr a;

	memcpy(&a, addr, sizeof(a));
	return a;
}

static bool is_loopback(__u16 family, const __u8 *addr)
{
	struct in6_addr a6;

	if (family == AF_INET)
		return addr[0] == 127;
	a6 = to_in6(addr);
	if (IN6_IS_ADDR_V4MAPPED(&a6))
		return addr[12] == 127;
	return IN6_IS_ADDR_LOOPBACK(&a6);
}

/* True if the user's filters say this event should not be logged. */
static bool filtered(const struct event *e)
{
	if (opts.no_loopback && is_loopback(e->family, e->raddr))
		return true;
	if (opts.ports.n && !list_has(&opts.ports, e->lport) && !list_has(&opts.ports, e->rport))
		return true;
	if (list_has(&opts.xports, e->lport) || list_has(&opts.xports, e->rport))
		return true;
	if (opts.uids.n && !list_has(&opts.uids, e->uid))
		return true;
	if (list_has(&opts.xuids, e->uid))
		return true;
	return false;
}

/*
 * cgroup id -> path.
 *
 * The id reported by the BPF side is the inode number of the cgroup's
 * directory in cgroupfs, so one walk of the tree yields every mapping. The
 * walk is repeated when an unknown id shows up (a new container or unit),
 * rate-limited so a stream of unresolvable ids cannot keep us busy.
 */
struct cg_entry {
	__u64 id;
	char *path;
};

static struct {
	const char *root;	/* cgroup v2 mount point, NULL if there is none */
	struct cg_entry *v;
	size_t n, cap;
	__u64 next_scan_ns;
} cgs;

static void cg_init(void)
{
	static const char *const mounts[] = { "/sys/fs/cgroup", "/sys/fs/cgroup/unified" };
	struct statfs fs;

	for (size_t i = 0; i < sizeof(mounts) / sizeof(mounts[0]); i++) {
		if (statfs(mounts[i], &fs) == 0 && fs.f_type == CGROUP2_SUPER_MAGIC) {
			cgs.root = mounts[i];
			return;
		}
	}
}

static void cg_add(__u64 id, const char *path)
{
	char *copy;

	if (cgs.n == cgs.cap) {
		size_t cap = cgs.cap ? cgs.cap * 2 : 256;
		struct cg_entry *v = realloc(cgs.v, cap * sizeof(*v));

		if (!v)
			return;
		cgs.v = v;
		cgs.cap = cap;
	}
	copy = strdup(path);
	if (!copy)
		return;
	cgs.v[cgs.n].id = id;
	cgs.v[cgs.n].path = copy;
	cgs.n++;
}

/* Takes ownership of fd. `path` is a PATH_MAX buffer holding `len` bytes. */
static void cg_walk(int fd, char *path, size_t len)
{
	DIR *dir = fdopendir(fd);
	struct dirent *de;

	if (!dir) {
		close(fd);
		return;
	}
	while ((de = readdir(dir))) {
		size_t n = strlen(de->d_name);
		int child;

		if (de->d_type != DT_DIR || !strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (len + 1 + n >= PATH_MAX)
			continue;
		path[len] = '/';
		memcpy(path + len + 1, de->d_name, n + 1);
		cg_add(de->d_ino, path);

		child = openat(dirfd(dir), de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (child >= 0)
			cg_walk(child, path, len + 1 + n);
	}
	path[len] = '\0';
	closedir(dir);
}

static int cg_cmp(const void *a, const void *b)
{
	__u64 x = ((const struct cg_entry *)a)->id, y = ((const struct cg_entry *)b)->id;

	return x < y ? -1 : x > y;
}

static void cg_scan(void)
{
	char path[PATH_MAX] = "";
	__u64 start = now_ns(), took;
	struct stat st;
	int fd;

	for (size_t i = 0; i < cgs.n; i++)
		free(cgs.v[i].path);
	cgs.n = 0;

	fd = open(cgs.root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0)
			cg_add(st.st_ino, "/");
		cg_walk(fd, path, 0);
		qsort(cgs.v, cgs.n, sizeof(*cgs.v), cg_cmp);
	}

	/* Spend at most ~10% of our time scanning, and never more than 10x/s. */
	took = now_ns() - start;
	cgs.next_scan_ns = now_ns() + (took * 10 > 100000000ULL ? took * 10 : 100000000ULL);
}

static const struct cg_entry *cg_find(__u64 id)
{
	struct cg_entry key = { .id = id };

	return cgs.n ? bsearch(&key, cgs.v, cgs.n, sizeof(*cgs.v), cg_cmp) : NULL;
}

/* Path relative to the cgroup root, or NULL if it cannot be resolved. */
static const char *cg_path(__u64 id)
{
	const struct cg_entry *hit;

	if (!cgs.root || !id)
		return NULL;
	hit = cg_find(id);
	if (!hit && now_ns() >= cgs.next_scan_ns) {
		cg_scan();
		hit = cg_find(id);
	}
	return hit ? hit->path : NULL;
}

static const char *type_name(__u8 type)
{
	switch (type) {
	case EV_CONNECT:	return "connect";
	case EV_ACCEPT:		return "accept";
	case EV_CLOSE:		return "close";
	case EV_CONNECT_FAIL:	return "connect_fail";
	case EV_UDP_SEND:	return "udp_send";
	case EV_UDP_RECV:	return "udp_recv";
	case EV_UDP_END:	return "udp_end";
	default:		return "unknown";
	}
}

/* Format an address, showing v4-mapped IPv6 (::ffff:a.b.c.d) as plain IPv4. */
static bool format_addr(__u16 family, const __u8 *addr, char *buf, size_t len)
{
	struct in6_addr a6 = to_in6(addr);

	if (family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&a6)) {
		inet_ntop(AF_INET, addr + 12, buf, len);
		return false;
	}
	inet_ntop(family, addr, buf, len);
	return family == AF_INET6;
}

static void format_time(char *buf, size_t len)
{
	struct timeval tv;
	struct tm tm;
	char day[24], zone[8];

	gettimeofday(&tv, NULL);
	localtime_r(&tv.tv_sec, &tm);
	strftime(day, sizeof(day), "%Y-%m-%dT%H:%M:%S", &tm);
	strftime(zone, sizeof(zone), "%z", &tm);
	snprintf(buf, len, "%s.%03d%s", day, (int)(tv.tv_usec / 1000), zone);
}

/* comm is arbitrary bytes chosen by the process; keep the JSON valid. */
static void json_string(FILE *f, const char *s, size_t max)
{
	fputc('"', f);
	for (size_t i = 0; i < max && s[i]; i++) {
		unsigned char c = s[i];

		if (c == '"' || c == '\\')
			fprintf(f, "\\%c", c);
		else if (c < 0x20 || c >= 0x7f)
			fprintf(f, "\\u%04x", c);
		else
			fputc(c, f);
	}
	fputc('"', f);
}

static void print_json(const struct event *e, const char *ts,
		       const char *laddr, const char *raddr, const char *cgroup,
		       const char *host)
{
	fprintf(out, "{\"time\":\"%s\",\"event\":\"%s\",\"proto\":\"%s\",\"dir\":\"%s\","
		"\"pid\":%u,\"uid\":%u,\"comm\":",
		ts, type_name(e->type), e->proto == IPPROTO_TCP ? "tcp" : "udp",
		e->dir == DIR_OUT ? "out" : "in", e->pid, e->uid);
	json_string(out, e->comm, sizeof(e->comm));
	fprintf(out, ",\"cgroup_id\":%llu", (unsigned long long)e->cgroup_id);
	if (cgroup) {
		fputs(",\"cgroup\":", out);
		json_string(out, cgroup, PATH_MAX);
	}
	fprintf(out, ",\"laddr\":\"%s\",\"lport\":%u,\"raddr\":\"%s\",\"rport\":%u",
		laddr, e->lport, raddr, e->rport);
	if (host) {
		fputs(",\"host\":", out);
		json_string(out, host, 256);
	}
	if (e->type == EV_CLOSE || e->type == EV_UDP_END)
		fprintf(out, ",\"tx_bytes\":%llu,\"rx_bytes\":%llu",
			(unsigned long long)e->bytes_tx, (unsigned long long)e->bytes_rx);
	if (e->type == EV_UDP_END)
		fprintf(out, ",\"tx_packets\":%llu,\"rx_packets\":%llu",
			(unsigned long long)e->pkts_tx, (unsigned long long)e->pkts_rx);
	if (e->type == EV_CLOSE || e->type == EV_CONNECT_FAIL || e->type == EV_UDP_END)
		fprintf(out, ",\"duration_ms\":%.3f", e->duration_ns / 1e6);
	if (e->type == EV_CONNECT_FAIL) {
		fprintf(out, ",\"errno\":%d,\"error\":", e->err);
		json_string(out, e->err ? strerror(e->err) : "aborted", 64);
	}
	fputs("}\n", out);
}

static void print_header(void)
{
	fprintf(out, "%-28s %-12s %-5s %-7s %-6s %-16s %-28s    %-28s %s\n",
		"TIME", "EVENT", "PROTO", "PID", "UID", "COMM", "LOCAL", "REMOTE", "DETAILS");
}

static void print_text(const struct event *e, const char *ts,
		       const char *laddr, bool l6, const char *raddr, bool r6,
		       const char *cgroup, const char *host)
{
	char local[64], remote[64], comm[COMM_LEN + 1] = {};

	/* comm is process-controlled: keep control bytes out of the terminal/log */
	for (size_t i = 0; i < COMM_LEN && e->comm[i]; i++)
		comm[i] = (e->comm[i] >= 0x20 && e->comm[i] < 0x7f) ? e->comm[i] : '?';

	snprintf(local, sizeof(local), l6 ? "[%s]:%u" : "%s:%u", laddr, e->lport);
	snprintf(remote, sizeof(remote), r6 ? "[%s]:%u" : "%s:%u", raddr, e->rport);

	fprintf(out, "%-28s %-12s %-5s %-7u %-6u %-16s %-28s %s %-28s",
		ts, type_name(e->type), e->proto == IPPROTO_TCP ? "tcp" : "udp",
		e->pid, e->uid, comm, local, e->dir == DIR_OUT ? "->" : "<-", remote);
	if (e->type == EV_CLOSE)
		fprintf(out, " tx=%llu rx=%llu dur=%.3fs",
			(unsigned long long)e->bytes_tx, (unsigned long long)e->bytes_rx,
			e->duration_ns / 1e9);
	else if (e->type == EV_UDP_END)
		fprintf(out, " tx=%llu rx=%llu pkts=%llu/%llu dur=%.3fs",
			(unsigned long long)e->bytes_tx, (unsigned long long)e->bytes_rx,
			(unsigned long long)e->pkts_tx, (unsigned long long)e->pkts_rx,
			e->duration_ns / 1e9);
	else if (e->type == EV_CONNECT_FAIL)
		fprintf(out, " %s after %.3fs",
			e->err ? strerror(e->err) : "aborted", e->duration_ns / 1e9);
	if (host)
		fprintf(out, " host=%s", host);	/* already printable ASCII, see dns.c */
	if (cgroup) {
		fputs(" cgroup=", out);
		for (const char *c = cgroup; *c; c++)
			fputc((*c > 0x20 && *c < 0x7f) ? *c : '?', out);
	}
	fputc('\n', out);
}

/* Log one event, unless the filters exclude it. */
static void emit(const struct event *e)
{
	char ts[64], laddr[INET6_ADDRSTRLEN], raddr[INET6_ADDRSTRLEN];
	const char *cgroup, *host;
	bool l6, r6;

	if (filtered(e))
		return;

	format_time(ts, sizeof(ts));
	l6 = format_addr(e->family, e->laddr, laddr, sizeof(laddr));
	r6 = format_addr(e->family, e->raddr, raddr, sizeof(raddr));
	cgroup = cg_path(e->cgroup_id);
	host = opts.no_dns ? NULL : dns_lookup(e->family, e->raddr);

	if (opts.json)
		print_json(e, ts, laddr, raddr, cgroup, host);
	else
		print_text(e, ts, laddr, l6, raddr, r6, cgroup, host);
}

static int handle_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size >= sizeof(struct event))
		emit(data);
	return 0;
}

/*
 * DNS capture: packet sockets that receive a copy of incoming IP packets,
 * narrowed by the dns_filter BPF program to UDP source port 53. SOCK_DGRAM
 * strips the link-layer header, so packets start at the IP header on every
 * interface type. Protocol-specific packet sockets only see received packets,
 * never the ones this host sends.
 */
static int dns_fds[2] = { -1, -1 };

static void dns_close(void)
{
	for (int i = 0; i < 2; i++) {
		if (dns_fds[i] >= 0)
			close(dns_fds[i]);
		dns_fds[i] = -1;
	}
}

/* prog_fd < 0 leaves the sockets unfiltered; dns_learn() still checks. */
static int dns_open(int prog_fd)
{
	static const __u16 protos[2] = { ETH_P_IP, ETH_P_IPV6 };
	int saved;

	for (int i = 0; i < 2; i++) {
		struct sockaddr_ll sll = {
			.sll_family = AF_PACKET,
			.sll_protocol = htons(protos[i]),
		};

		/* Protocol 0 receives nothing: no packets until the filter is on. */
		dns_fds[i] = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (dns_fds[i] < 0)
			goto fail;
		if (prog_fd >= 0 && setsockopt(dns_fds[i], SOL_SOCKET, SO_ATTACH_BPF,
					       &prog_fd, sizeof(prog_fd)))
			goto fail;
		if (bind(dns_fds[i], (struct sockaddr *)&sll, sizeof(sll)))
			goto fail;
	}
	return 0;
fail:
	saved = errno;
	dns_close();
	errno = saved;
	return -1;
}

static void dns_drain(void)
{
	uint8_t buf[4096];

	for (int i = 0; i < 2; i++) {
		if (dns_fds[i] < 0)
			continue;
		/* bounded, so a DNS flood cannot starve the event loop */
		for (int n = 0; n < 64; n++) {
			ssize_t len = recv(dns_fds[i], buf, sizeof(buf), 0);

			if (len <= 0)
				break;
			dns_learn(buf, len);
		}
	}
}

#define UDP_IDLE_NS (30 * NSEC_PER_SEC)		/* flow is over after this much silence */
#define UDP_SWEEP_NS (5 * NSEC_PER_SEC)

static void emit_udp_end(const struct udp_key *key, const struct udp_flow *f)
{
	struct event e = {
		.type = EV_UDP_END,
		.proto = IPPROTO_UDP,
		.dir = f->dir,
		.family = key->family,
		.pid = f->pid,
		.uid = f->uid,
		.cgroup_id = f->cgroup_id,
		.lport = f->lport,
		.rport = key->rport,
		.bytes_tx = f->tx_bytes,
		.bytes_rx = f->rx_bytes,
		.pkts_tx = f->tx_pkts,
		.pkts_rx = f->rx_pkts,
		.duration_ns = f->last_ns > f->first_ns ? f->last_ns - f->first_ns : 0,
	};

	memcpy(e.laddr, f->laddr, sizeof(e.laddr));
	memcpy(e.raddr, key->raddr, sizeof(e.raddr));
	memcpy(e.comm, f->comm, sizeof(e.comm));
	emit(&e);
}

/*
 * Report and remove UDP flows that have gone quiet (or all of them, on
 * shutdown). The kernel side only ever adds flows and bumps their counters.
 */
static void udp_sweep(const struct conntrace_bpf *skel, bool all)
{
	static __u64 last_sweep;
	int fd = bpf_map__fd(skel->maps.udp_flows);
	__u64 now = now_ns();
	struct udp_key key, next;
	struct udp_flow f;
	bool more;

	if (!all && now - last_sweep < UDP_SWEEP_NS)
		return;
	last_sweep = now;

	/*
	 * Fetch the next key before touching the current one: asking for the
	 * successor of a deleted key restarts the walk. The bound covers the
	 * restarts that concurrent kernel-side evictions can still cause.
	 */
	more = bpf_map_get_next_key(fd, NULL, &key) == 0;
	for (int i = 0; more && i < 4 * UDP_FLOWS_MAX; i++) {
		more = bpf_map_get_next_key(fd, &key, &next) == 0;

		if (bpf_map_lookup_elem(fd, &key, &f) == 0 &&
		    (all || (now > f.last_ns && now - f.last_ns >= UDP_IDLE_NS))) {
			/* Atomic where supported (5.14+), so no datagram is lost
			 * between reading the totals and removing the flow. */
			if (bpf_map_lookup_and_delete_elem(fd, &key, &f) == 0 ||
			    bpf_map_delete_elem(fd, &key) == 0)
				emit_udp_end(&key, &f);
		}
		key = next;
	}
}

/* SIGHUP: logrotate has moved the file away, start a new one at the same path. */
static void reopen_output(void)
{
	FILE *f;

	if (!opts.output)
		return;
	f = fopen(opts.output, "a");
	if (!f) {
		fprintf(stderr, "cannot reopen %s: %s (still writing to the old file)\n",
			opts.output, strerror(errno));
		return;
	}
	fclose(out);
	out = f;
	setvbuf(out, NULL, _IOLBF, 0);
}

#define DROP_REPORT_SECS 10

/* Warn (on stderr, i.e. the journal under systemd) while events are being lost. */
static void report_drops(const struct conntrace_bpf *skel)
{
	static __u64 last_check, reported;
	__u64 now = now_ns(), total;

	if (now - last_check < DROP_REPORT_SECS * 1000000000ULL)
		return;
	last_check = now;

	total = skel->bss->dropped;
	if (total != reported) {
		fprintf(stderr, "warning: %llu events dropped in the last %ds because the "
			"ring buffer was full (%llu since start)\n",
			(unsigned long long)(total - reported), DROP_REPORT_SECS,
			(unsigned long long)total);
		reported = total;
	}
}

/* Number of parameters of a kernel function, or -1 if it is not in BTF. */
static int kfunc_nargs(const struct btf *btf, const char *name)
{
	const struct btf_type *t;
	int id;

	if (!btf)
		return -1;
	id = btf__find_by_name_kind(btf, name, BTF_KIND_FUNC);
	if (id < 0)
		return -1;
	t = btf__type_by_id(btf, btf__type_by_id(btf, id)->type);
	return t ? (int)btf_vlen(t) : -1;
}

/*
 * Several hooks exist in one variant per kernel function signature (see
 * conntrace.bpf.c). Enable the ones that fit this kernel and these options.
 */
static void select_programs(struct conntrace_bpf *skel)
{
	struct btf *btf = btf__load_vmlinux_btf();
	bool udp = !opts.no_udp;
	bool udp6 = udp && access("/proc/net/if_inet6", F_OK) == 0;
	int accept_args = kfunc_nargs(btf, "inet_csk_accept");
	int recv_args = kfunc_nargs(btf, "udp_recvmsg");
	int recv6_args = kfunc_nargs(btf, "udpv6_recvmsg");

	if (recv6_args < 0)	/* IPv6 built as a module: same protocol op signature */
		recv6_args = recv_args;

	/* (sk, flags, err, kern) before Linux 6.10, (sk, arg) since */
	bpf_program__set_autoload(skel->progs.accept_exit, accept_args != 4);
	bpf_program__set_autoload(skel->progs.accept_exit_old, accept_args == 4);

	bpf_program__set_autoload(skel->progs.udp4_send, udp);
	bpf_program__set_autoload(skel->progs.udp6_send, udp6);
	bpf_program__set_autoload(skel->progs.udp4_recv_4, udp && recv_args == 4);
	bpf_program__set_autoload(skel->progs.udp4_recv_5, udp && recv_args == 5);
	bpf_program__set_autoload(skel->progs.udp4_recv_6, udp && recv_args == 6);
	bpf_program__set_autoload(skel->progs.udp6_recv_4, udp6 && recv6_args == 4);
	bpf_program__set_autoload(skel->progs.udp6_recv_5, udp6 && recv6_args == 5);
	bpf_program__set_autoload(skel->progs.udp6_recv_6, udp6 && recv6_args == 6);
	if (udp && (recv_args < 4 || recv_args > 6))
		fprintf(stderr, "warning: received UDP is not tracked: unrecognised "
			"udp_recvmsg() signature on this kernel\n");

	bpf_program__set_autoload(skel->progs.dns_filter, !opts.no_dns);

	btf__free(btf);
}

enum { OPT_PORT = 256, OPT_XPORT, OPT_UID, OPT_XUID };

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{ "pid", required_argument, NULL, 'p' },
		{ "json", no_argument, NULL, 'j' },
		{ "output", required_argument, NULL, 'o' },
		{ "no-udp", no_argument, NULL, 'U' },
		{ "no-dns", no_argument, NULL, 'N' },
		{ "exclude-loopback", no_argument, NULL, 'L' },
		{ "port", required_argument, NULL, OPT_PORT },
		{ "exclude-port", required_argument, NULL, OPT_XPORT },
		{ "uid", required_argument, NULL, OPT_UID },
		{ "exclude-uid", required_argument, NULL, OPT_XUID },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{},
	};
	struct sigaction sa = { .sa_handler = on_signal };
	struct ring_buffer *rb = NULL;
	struct conntrace_bpf *skel;
	struct pollfd pfds[3];
	int npfds = 0;
	int c, err;

	while ((c = getopt_long(argc, argv, "p:jo:UNLvh", long_opts, NULL)) != -1) {
		struct u32_list *list = NULL;

		switch (c) {
		case 'p': {
			char *end;
			long pid = strtol(optarg, &end, 10);

			if (*end || pid <= 0) {
				fprintf(stderr, "invalid pid: %s\n", optarg);
				return 2;
			}
			opts.pid = pid;
			break;
		}
		case 'j': opts.json = true; break;
		case 'o': opts.output = optarg; break;
		case 'U': opts.no_udp = true; break;
		case 'N': opts.no_dns = true; break;
		case 'L': opts.no_loopback = true; break;
		case OPT_PORT: list = &opts.ports; break;
		case OPT_XPORT: list = &opts.xports; break;
		case OPT_UID: list = &opts.uids; break;
		case OPT_XUID: list = &opts.xuids; break;
		case 'v': opts.verbose = true; break;
		case 'h': usage(argv[0]); return 0;
		default: usage(argv[0]); return 2;
		}
		if (list) {
			bool port = c == OPT_PORT || c == OPT_XPORT;

			if (list_parse(list, optarg, port ? 65535 : 0xffffffffUL)) {
				fprintf(stderr, "invalid %s list: %s\n",
					port ? "port" : "uid", optarg);
				return 2;
			}
		}
	}
	if (optind < argc) {
		usage(argv[0]);
		return 2;
	}

	out = stdout;
	if (opts.output) {
		out = fopen(opts.output, "a");
		if (!out) {
			fprintf(stderr, "cannot open %s: %s\n", opts.output, strerror(errno));
			return 1;
		}
	}
	/* Flush per line so `tail -f` and pipes see events as they happen. */
	setvbuf(out, NULL, _IOLBF, 0);

	/* No SA_RESTART: a signal must interrupt the ring buffer poll. */
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);

	cg_init();
	libbpf_set_print(print_libbpf);

	skel = conntrace_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF object: %s\n", strerror(errno));
		return 1;
	}

	skel->rodata->target_pid = opts.pid;

	select_programs(skel);

	err = conntrace_bpf__load(skel);
	if (err) {
		fprintf(stderr, "failed to load BPF programs: %s%s\n", strerror(-err),
			geteuid() ? " (are you root?)" : "");
		goto cleanup;
	}
	err = conntrace_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "failed to attach BPF programs: %s\n", strerror(-err));
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %s\n", strerror(errno));
		goto cleanup;
	}

	/* Hostnames are a nicety: carry on without them if capture is refused. */
	if (!opts.no_dns && dns_open(bpf_program__fd(skel->progs.dns_filter))) {
		fprintf(stderr, "warning: no hostnames, cannot capture DNS responses: %s\n",
			strerror(errno));
		opts.no_dns = true;
	}

	pfds[npfds++] = (struct pollfd){ .fd = ring_buffer__epoll_fd(rb), .events = POLLIN };
	for (int i = 0; i < 2; i++)
		if (dns_fds[i] >= 0)
			pfds[npfds++] = (struct pollfd){ .fd = dns_fds[i], .events = POLLIN };

	if (!opts.json)
		print_header();

	while (!exiting) {
		if (poll(pfds, npfds, 200) < 0 && errno != EINTR) {
			err = -errno;
			fprintf(stderr, "poll failed: %s\n", strerror(errno));
			break;
		}

		/* DNS first: a response always precedes the connection it leads to. */
		dns_drain();
		err = ring_buffer__consume(rb);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "reading events failed: %s\n", strerror(-err));
			break;
		}
		err = 0;

		if (!opts.no_udp)
			udp_sweep(skel, false);
		if (reopen) {
			reopen = 0;
			reopen_output();
		}
		report_drops(skel);
	}

	/* Flows still open at shutdown would otherwise never be reported. */
	if (!opts.no_udp)
		udp_sweep(skel, true);

	if (skel->bss->dropped)
		fprintf(stderr, "warning: %llu events dropped in total (ring buffer full)\n",
			(unsigned long long)skel->bss->dropped);

cleanup:
	dns_close();
	ring_buffer__free(rb);
	conntrace_bpf__destroy(skel);
	if (out && out != stdout)
		fclose(out);
	return err ? 1 : 0;
}
