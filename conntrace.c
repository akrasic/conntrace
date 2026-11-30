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
#include "container.h"
#include "dns.h"
#include "tls.h"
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
	bool no_sni;
	bool no_blocked;
	bool no_containers;
	bool no_loopback;
	bool verbose;
	int pid;
	int interval;			/* seconds between progress records, 0 = none */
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
		"Also logs listening ports, and inbound attempts that reached no process.\n"
		"Needs root (or CAP_BPF + CAP_PERFMON, plus CAP_NET_RAW for hostnames).\n"
		"\n"
		"Output:\n"
		"  -j, --json               one JSON object per line instead of a table\n"
		"  -o, --output FILE        append to FILE instead of writing to stdout\n"
		"  -i, --interval SECS      report the totals of connections that stay open\n"
		"                           every SECS seconds (default 300, 0 = only at close)\n"
		"\n"
		"What to trace:\n"
		"  -p, --pid PID            only connections owned by this process\n"
		"  -U, --no-udp             TCP only\n"
		"  -B, --no-blocked         no records for attempts on closed ports or\n"
		"                           dropped by the firewall\n"
		"  -N, --no-names           no hostnames: do not watch DNS responses or TLS\n"
		"      --no-sni             no hostnames from TLS handshakes (DNS only);\n"
		"                           TLS needs a copy of every packet this host sends\n"
		"  -C, --no-containers      do not ask Docker/Podman for container names\n"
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
	bool listen = e->type == EV_LISTEN || e->type == EV_LISTEN_STOP;

	/* a listener has no remote end; bound to loopback it is not reachable */
	if (opts.no_loopback && is_loopback(e->family, listen ? e->laddr : e->raddr))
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
 * rate-limited so that scanning cannot take over.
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
	__u64 gone[64];		/* ids a fresh scan did not find: deleted cgroups */
	unsigned int ngone;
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

	/* Spend at most ~10% of our time scanning. */
	took = now_ns() - start;
	cgs.next_scan_ns = now_ns() + (took * 10 > 2000000ULL ? took * 10 : 2000000ULL);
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
	if (hit)
		return hit->path;

	/* A cgroup that is gone stays gone (ids are not reused): do not rescan
	 * for every event of a process that outlived its cgroup's directory. */
	for (size_t i = 0; i < sizeof(cgs.gone) / sizeof(cgs.gone[0]); i++)
		if (cgs.gone[i] == id)
			return NULL;
	if (now_ns() < cgs.next_scan_ns)
		return NULL;
	cg_scan();
	hit = cg_find(id);
	if (!hit)
		cgs.gone[cgs.ngone++ % (sizeof(cgs.gone) / sizeof(cgs.gone[0]))] = id;
	return hit ? hit->path : NULL;
}

/*
 * pid -> executable and parent, from the EV_PROC records the BPF side sends
 * ahead of a process's first event. Direct-mapped by pid; an event only uses
 * an entry whose start time matches, so a reused pid never borrows the
 * details of the process that had it before.
 */
#define PROC_SLOTS 4096

struct proc_info {
	__u32 pid, ppid;
	__u64 start_ns;
	char pcomm[COMM_LEN + 1];
	char exe[EXE_DEPTH * EXE_COMP + 8];	/* "" = unknown (e.g. a kernel thread) */
};

static struct proc_info proc_tab[PROC_SLOTS];

static void proc_learn(const struct ct_proc_event *p)
{
	struct proc_info *pi = &proc_tab[p->pid % PROC_SLOTS];
	size_t o = 0;

	pi->pid = p->pid;
	pi->ppid = p->ppid;
	pi->start_ns = p->start_ns;
	memcpy(pi->pcomm, p->pcomm, COMM_LEN);
	pi->pcomm[COMM_LEN] = '\0';

	/* slots "curl", "bin", "usr" -> "/usr/bin/curl" */
	for (int i = EXE_DEPTH - 1; i >= 0; i--) {
		const char *c = p->exe + i * EXE_COMP;
		size_t cl = strnlen(c, EXE_COMP - 1);

		if (!cl)
			continue;
		if (!o && p->exe_truncated)
			o = snprintf(pi->exe, sizeof(pi->exe), "...");
		pi->exe[o++] = '/';
		memcpy(pi->exe + o, c, cl);
		o += cl;
	}
	pi->exe[o] = '\0';
}

static const struct proc_info *proc_find(const struct event *e)
{
	const struct proc_info *pi = &proc_tab[e->pid % PROC_SLOTS];

	if (!e->proc_start || pi->pid != e->pid || pi->start_ns != e->proc_start)
		return NULL;
	return pi;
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
	case EV_UPDATE:		return "update";
	case EV_EXISTING:	return "existing";
	case EV_LISTEN:		return "listen";
	case EV_LISTEN_STOP:	return "listen_stop";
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

static bool has_totals(const struct event *e)
{
	return e->type == EV_CLOSE || e->type == EV_UDP_END || e->type == EV_UPDATE;
}

static bool is_listen(const struct event *e)
{
	return e->type == EV_LISTEN || e->type == EV_LISTEN_STOP;
}

static void print_json(const struct event *e, const char *ts,
		       const char *laddr, const char *raddr, const char *cgroup,
		       const char *container, const char *host,
		       const struct proc_info *pi)
{
	fprintf(out, "{\"time\":\"%s\",\"event\":\"%s\",\"proto\":\"%s\"",
		ts, type_name(e->type), e->proto == IPPROTO_TCP ? "tcp" : "udp");
	if (!is_listen(e))
		fprintf(out, ",\"dir\":\"%s\"", e->dir == DIR_OUT ? "out" : "in");
	fprintf(out, ",\"pid\":%u,\"uid\":%u,\"comm\":", e->pid, e->uid);
	json_string(out, e->comm, sizeof(e->comm));
	if (pi) {
		if (pi->exe[0]) {
			fputs(",\"exe\":", out);
			json_string(out, pi->exe, sizeof(pi->exe));
		}
		fprintf(out, ",\"ppid\":%u,\"pcomm\":", pi->ppid);
		json_string(out, pi->pcomm, sizeof(pi->pcomm));
	}
	fprintf(out, ",\"cgroup_id\":%llu", (unsigned long long)e->cgroup_id);
	if (cgroup) {
		fputs(",\"cgroup\":", out);
		json_string(out, cgroup, PATH_MAX);
	}
	if (container) {
		fputs(",\"container\":", out);
		json_string(out, container, 256);
	}
	fprintf(out, ",\"laddr\":\"%s\",\"lport\":%u", laddr, e->lport);
	if (!is_listen(e))
		fprintf(out, ",\"raddr\":\"%s\",\"rport\":%u", raddr, e->rport);
	if (host) {
		fputs(",\"host\":", out);
		json_string(out, host, 256);
	}
	if (has_totals(e))
		fprintf(out, ",\"tx_bytes\":%llu,\"rx_bytes\":%llu",
			(unsigned long long)e->bytes_tx, (unsigned long long)e->bytes_rx);
	if (has_totals(e) && e->proto == IPPROTO_UDP)
		fprintf(out, ",\"tx_packets\":%llu,\"rx_packets\":%llu",
			(unsigned long long)e->pkts_tx, (unsigned long long)e->pkts_rx);
	if (has_totals(e) && e->proto == IPPROTO_TCP)
		fprintf(out, ",\"retransmits\":%u,\"rtt_ms\":%.3f", e->retrans, e->rtt_us / 1e3);
	if (has_totals(e) || e->type == EV_CONNECT_FAIL)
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

/* Printable ASCII only: these strings are chosen by processes or peers. */
static void fput_clean(const char *s)
{
	for (; *s; s++)
		fputc((*s > 0x20 && *s < 0x7f) ? *s : '?', out);
}

static void print_text(const struct event *e, const char *ts,
		       const char *laddr, bool l6, const char *raddr, bool r6,
		       const char *cgroup, const char *container, const char *host,
		       const struct proc_info *pi)
{
	char local[64], remote[64] = "", comm[COMM_LEN + 1] = {};

	/* comm is process-controlled: keep control bytes out of the terminal/log */
	for (size_t i = 0; i < COMM_LEN && e->comm[i]; i++)
		comm[i] = (e->comm[i] >= 0x20 && e->comm[i] < 0x7f) ? e->comm[i] : '?';

	snprintf(local, sizeof(local), l6 ? "[%s]:%u" : "%s:%u", laddr, e->lport);
	if (!is_listen(e))
		snprintf(remote, sizeof(remote), r6 ? "[%s]:%u" : "%s:%u", raddr, e->rport);

	fprintf(out, "%-28s %-12s %-5s %-7u %-6u %-16s %-28s %s %-28s",
		ts, type_name(e->type), e->proto == IPPROTO_TCP ? "tcp" : "udp",
		e->pid, e->uid, comm, local,
		is_listen(e) ? "  " : e->dir == DIR_OUT ? "->" : "<-", remote);
	if (has_totals(e)) {
		fprintf(out, " tx=%llu rx=%llu",
			(unsigned long long)e->bytes_tx, (unsigned long long)e->bytes_rx);
		if (e->proto == IPPROTO_UDP)
			fprintf(out, " pkts=%llu/%llu",
				(unsigned long long)e->pkts_tx, (unsigned long long)e->pkts_rx);
		else
			fprintf(out, " retrans=%u rtt=%.1fms", e->retrans, e->rtt_us / 1e3);
		fprintf(out, " dur=%.3fs", e->duration_ns / 1e9);
	} else if (e->type == EV_CONNECT_FAIL) {
		fprintf(out, " %s after %.3fs",
			e->err ? strerror(e->err) : "aborted", e->duration_ns / 1e9);
	}
	if (host)
		fprintf(out, " host=%s", host);	/* already checked, see dns.c and tls.c */
	/* who it is: once, when the connection or listener first shows up */
	if (pi && !has_totals(e) && e->type != EV_LISTEN_STOP) {
		if (pi->exe[0]) {
			fputs(" exe=", out);
			fput_clean(pi->exe);
		}
		fprintf(out, " parent=%u/", pi->ppid);
		fput_clean(pi->pcomm);
	}
	if (container) {
		fputs(" container=", out);
		fput_clean(container);
	}
	if (cgroup) {
		fputs(" cgroup=", out);
		fput_clean(cgroup);
	}
	fputc('\n', out);
}

/* Log one event, unless the filters exclude it. */
static void emit(const struct event *e)
{
	char ts[64], laddr[INET6_ADDRSTRLEN], raddr[INET6_ADDRSTRLEN];
	const char *cgroup, *container, *host = NULL;
	const struct proc_info *pi;
	bool l6, r6;

	if (filtered(e))
		return;

	format_time(ts, sizeof(ts));
	l6 = format_addr(e->family, e->laddr, laddr, sizeof(laddr));
	r6 = format_addr(e->family, e->raddr, raddr, sizeof(raddr));
	cgroup = cg_path(e->cgroup_id);
	container = opts.no_containers ? NULL : container_name(cgroup);
	pi = proc_find(e);
	if (!opts.no_dns && !is_listen(e)) {
		/* what this very connection asked for beats what the address
		 * was last known as */
		if (e->proto == IPPROTO_TCP && e->dir == DIR_OUT)
			host = tls_lookup(e->family, e->raddr, e->lport, e->rport);
		if (!host)
			host = dns_lookup(e->family, e->raddr);
	}

	if (opts.json)
		print_json(e, ts, laddr, raddr, cgroup, container, host, pi);
	else
		print_text(e, ts, laddr, l6, raddr, r6, cgroup, container, host, pi);
}

/* One record from the BPF side: the first byte says which kind. */
static void handle_record(const void *data, size_t size)
{
	union {
		struct event e;
		struct ct_proc_event p;
	} rec;

	if (size < 1)
		return;
	if (*(const __u8 *)data == EV_PROC) {
		if (size < sizeof(rec.p))
			return;
		memcpy(&rec.p, data, sizeof(rec.p));	/* may not be aligned */
		proc_learn(&rec.p);
	} else if (size >= sizeof(rec.e)) {
		memcpy(&rec.e, data, sizeof(rec.e));
		emit(&rec.e);
	}
}

static int handle_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	handle_record(data, size);
	return 0;
}

/*
 * Name capture: packet sockets that receive a copy of some IP packets,
 * narrowed by BPF socket filters to DNS responses (UDP source port 53) and
 * TLS client hellos. SOCK_DGRAM strips the link-layer header, so packets
 * start at the IP header on every interface type.
 *
 * The two DNS sockets are bound to one protocol each, which only delivers
 * received packets. A client hello is something this host *sends*, and only
 * an ETH_P_ALL socket is shown outgoing packets; the kernel then makes a
 * (cheap, header-only) copy of every packet sent to offer it to the filter.
 */
enum { CAP_DNS4, CAP_DNS6, CAP_TLS, CAP_N };

static int cap_fds[CAP_N] = { -1, -1, -1 };

static void cap_close(int first, int last)
{
	for (int i = first; i <= last; i++) {
		if (cap_fds[i] >= 0)
			close(cap_fds[i]);
		cap_fds[i] = -1;
	}
}

static int cap_open_one(int i, __u16 proto, int prog_fd)
{
	struct sockaddr_ll sll = {
		.sll_family = AF_PACKET,
		.sll_protocol = htons(proto),
	};

	/* Protocol 0 receives nothing: no packets until the filter is on. */
	cap_fds[i] = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (cap_fds[i] < 0)
		return -1;
	if (setsockopt(cap_fds[i], SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)))
		return -1;
	return bind(cap_fds[i], (struct sockaddr *)&sll, sizeof(sll));
}

static int cap_open(int first, int last, const __u16 *protos, int prog_fd)
{
	for (int i = first; i <= last; i++) {
		if (cap_open_one(i, protos[i - first], prog_fd)) {
			int saved = errno;

			cap_close(first, last);
			errno = saved;
			return -1;
		}
	}
	return 0;
}

static void cap_drain(void)
{
	uint8_t buf[8192];

	for (int i = 0; i < CAP_N; i++) {
		if (cap_fds[i] < 0)
			continue;
		/* bounded, so a packet flood cannot starve the event loop */
		for (int n = 0; n < 64; n++) {
			ssize_t len = recv(cap_fds[i], buf, sizeof(buf), 0);

			if (len <= 0)
				break;
			if (i == CAP_TLS)
				tls_learn(buf, len);
			else
				dns_learn(buf, len);
		}
	}
}

#define UDP_IDLE_NS (30 * NSEC_PER_SEC)		/* flow is over after this much silence */
#define SWEEP_NS (5 * NSEC_PER_SEC)

static void emit_udp(__u8 type, const struct udp_key *key, const struct udp_flow *f)
{
	struct event e = {
		.type = type,
		.proto = IPPROTO_UDP,
		.dir = f->dir,
		.family = key->family,
		.pid = f->pid,
		.uid = f->uid,
		.cgroup_id = f->cgroup_id,
		.proc_start = f->proc_start,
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

/* True if a multiple of `interval` since `first` lies in (prev, now]. */
static bool interval_passed(__u64 first, __u64 prev, __u64 now, __u64 interval)
{
	if (!interval || now <= first)
		return false;
	return (now - first) / interval > (prev > first ? (prev - first) / interval : 0);
}

/*
 * Report and remove UDP flows that have gone quiet (or all of them, on
 * shutdown). The kernel side only ever adds flows and bumps their counters.
 * A flow that never goes quiet is reported every --interval instead.
 */
static void udp_sweep(const struct conntrace_bpf *skel, bool all)
{
	static __u64 last_sweep;
	int fd = bpf_map__fd(skel->maps.udp_flows);
	__u64 now = now_ns(), prev = last_sweep;
	__u64 interval = (__u64)opts.interval * NSEC_PER_SEC;
	struct udp_key key, next;
	struct udp_flow f;
	bool more;

	if (!all && now - last_sweep < SWEEP_NS)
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

		if (bpf_map_lookup_elem(fd, &key, &f) == 0) {
			if (all || (now > f.last_ns && now - f.last_ns >= UDP_IDLE_NS)) {
				/* Atomic where supported (5.14+), so no datagram is lost
				 * between reading the totals and removing the flow. */
				if (bpf_map_lookup_and_delete_elem(fd, &key, &f) == 0 ||
				    bpf_map_delete_elem(fd, &key) == 0)
					emit_udp(EV_UDP_END, &key, &f);
			} else if (interval_passed(f.first_ns, prev, now, interval) &&
				   now - f.last_ns < interval) {
				/* still in use, and changed since the last update */
				emit_udp(EV_UPDATE, &key, &f);
			}
		}
		key = next;
	}
}

/*
 * UDP sockets bound to a chosen port become "listen" events once they have
 * lasted this long; see struct udp_bind. Marking the socket as reported
 * comes first: if it was destroyed in the meantime the update fails and
 * nothing is logged, so a "listen" is always followed by its "listen_stop".
 */
#define UDP_BIND_SETTLE_NS (2 * NSEC_PER_SEC)

static void udp_bind_sweep(const struct conntrace_bpf *skel)
{
	static __u64 last_sweep;
	int fd = bpf_map__fd(skel->maps.udp_binds);
	__u64 key, next, now = now_ns();
	struct udp_bind b;
	bool more;

	if (now - last_sweep < SWEEP_NS)
		return;
	last_sweep = now;

	more = bpf_map_get_next_key(fd, NULL, &key) == 0;
	for (int i = 0; more && i < 4 * 16384; i++) {
		more = bpf_map_get_next_key(fd, &key, &next) == 0;

		if (bpf_map_lookup_elem(fd, &key, &b) == 0 && !b.reported &&
		    now > b.bound_ns && now - b.bound_ns >= UDP_BIND_SETTLE_NS) {
			b.reported = 1;
			if (bpf_map_update_elem(fd, &key, &b, BPF_EXIST) == 0)
				emit(&b.ev);
		}
		key = next;
	}
}

/*
 * Inbound attempts that reached no process. The BPF side counts them per
 * remote address in the `blocked` map; a record is written once the address
 * has been quiet for a while (or has kept going for a minute), so a scan of
 * a thousand ports is one line.
 */
#define BLOCK_QUIET_NS (10 * NSEC_PER_SEC)
#define BLOCK_MAX_NS (60 * NSEC_PER_SEC)

static void emit_blocked(const struct block_key *k, const struct block_val *v)
{
	char ts[64], laddr[INET6_ADDRSTRLEN], raddr[INET6_ADDRSTRLEN];
	const char *reason = k->reason == BLOCK_FIREWALL ? "firewall" : "closed_port";
	const char *proto = k->proto == IPPROTO_TCP ? "tcp" : "udp";
	unsigned int n = v->nports < BLOCK_PORTS ? v->nports : BLOCK_PORTS;
	const char *host;
	bool wanted = !opts.ports.n;

	/* there is no process behind these, so a uid filter can never match */
	if (opts.uids.n || (opts.no_loopback && is_loopback(k->family, k->raddr)))
		return;
	for (unsigned int i = 0; i < n; i++) {
		if (list_has(&opts.xports, v->ports[i]))
			return;
		if (list_has(&opts.ports, v->ports[i]))
			wanted = true;
	}
	if (!wanted)
		return;

	format_time(ts, sizeof(ts));
	format_addr(k->family, v->laddr, laddr, sizeof(laddr));
	format_addr(k->family, k->raddr, raddr, sizeof(raddr));
	host = opts.no_dns ? NULL : dns_lookup(k->family, k->raddr);

	if (opts.json) {
		fprintf(out, "{\"time\":\"%s\",\"event\":\"blocked\",\"reason\":\"%s\",\"proto\":\"%s\","
			"\"dir\":\"in\",\"laddr\":\"%s\",\"raddr\":\"%s\"",
			ts, reason, proto, laddr, raddr);
		if (host) {
			fputs(",\"host\":", out);
			json_string(out, host, 256);
		}
		fprintf(out, ",\"attempts\":%llu,\"ports\":[", (unsigned long long)v->count);
		for (unsigned int i = 0; i < n; i++)
			fprintf(out, "%s%u", i ? "," : "", v->ports[i]);
		fprintf(out, "],\"more_ports\":%s,\"duration_ms\":%.3f}\n", v->more ? "true" : "false",
			(v->last_ns > v->first_ns ? v->last_ns - v->first_ns : 0) / 1e6);
		return;
	}

	fprintf(out, "%-28s %-12s %-5s %-7s %-6s %-16s %-28s <- %-28s %s attempts=%llu ports=",
		ts, "blocked", proto, "-", "-", "-", laddr, raddr, reason,
		(unsigned long long)v->count);
	for (unsigned int i = 0; i < n; i++)
		fprintf(out, "%s%u", i ? "," : "", v->ports[i]);
	fprintf(out, "%s%s%s\n", v->more ? ",..." : "", host ? " host=" : "", host ? host : "");
}

static void blocked_sweep(const struct conntrace_bpf *skel, bool all)
{
	static __u64 last_sweep;
	int fd = bpf_map__fd(skel->maps.blocked);
	struct block_key key, next;
	__u64 now = now_ns();
	struct block_val v;
	bool more;

	if (!all && now - last_sweep < SWEEP_NS)
		return;
	last_sweep = now;

	/* same walk as udp_sweep() */
	more = bpf_map_get_next_key(fd, NULL, &key) == 0;
	for (int i = 0; more && i < 4 * BLOCKED_MAX; i++) {
		more = bpf_map_get_next_key(fd, &key, &next) == 0;

		if (bpf_map_lookup_elem(fd, &key, &v) == 0 &&
		    (all || (now > v.last_ns && now - v.last_ns >= BLOCK_QUIET_NS) ||
		     (now > v.first_ns && now - v.first_ns >= BLOCK_MAX_NS))) {
			if (bpf_map_lookup_and_delete_elem(fd, &key, &v) == 0 ||
			    bpf_map_delete_elem(fd, &key) == 0)
				emit_blocked(&key, &v);
		}
		key = next;
	}
}

/*
 * One pass of the BPF socket walker (walk_sockets in conntrace.bpf.c): set
 * what it should do, then read what it found. The read returns the same
 * records the ring buffer carries, back to back.
 *
 * WALK_LISTEN reports a listening socket once for each process that holds
 * it open, but a process can hold the same socket under several descriptors;
 * those repeats are dropped here.
 */
struct seen_listener {
	__u32 pid;
	__u16 lport, family;
	__u8 proto;
	__u8 laddr[16];
};

static void walk(struct conntrace_bpf *skel, struct ring_buffer *rb, enum walk_mode mode)
{
	static _Alignas(8) char buf[1 << 16];
	static struct seen_listener seen[4096];
	size_t have = 0, nseen = 0;
	int fd, again = 0;

	if (!skel->links.walk_sockets)
		return;

	skel->bss->walk_mode = mode;
	fd = bpf_iter_create(bpf_link__fd(skel->links.walk_sockets));
	if (fd < 0) {
		fprintf(stderr, "warning: cannot walk open sockets: %s\n", strerror(errno));
		skel->bss->walk_mode = WALK_OFF;
		return;
	}

	for (;;) {
		ssize_t n = read(fd, buf + have, sizeof(buf) - have);
		size_t off = 0;

		if (n < 0) {
			/* EAGAIN: the kernel pauses after a long stretch without
			 * output; reading again carries on from there */
			if ((errno == EAGAIN || errno == EINTR) && ++again < 10000)
				continue;
			fprintf(stderr, "warning: walking open sockets stopped: %s\n",
				strerror(errno));
			break;
		}
		if (n == 0)
			break;
		have += n;

		/* A hook may have described a process while the walker ran; take
		 * that in first so the walker's own events can use it. */
		ring_buffer__consume(rb);

		while (have - off >= 1) {
			bool proc = (__u8)buf[off] == EV_PROC;
			size_t size = proc ? sizeof(struct ct_proc_event) : sizeof(struct event);
			struct event e;

			if (have - off < size)
				break;
			if (mode == WALK_LISTEN && !proc) {
				struct seen_listener l = {};
				bool dup = false;

				memcpy(&e, buf + off, sizeof(e));
				l.pid = e.pid;
				l.lport = e.lport;
				l.family = e.family;
				l.proto = e.proto;
				memcpy(l.laddr, e.laddr, sizeof(l.laddr));
				for (size_t i = 0; i < nseen && !dup; i++)
					dup = !memcmp(&seen[i], &l, sizeof(l));
				if (!dup && nseen < sizeof(seen) / sizeof(seen[0]))
					seen[nseen++] = l;
				if (!dup)
					handle_record(buf + off, size);
			} else {
				handle_record(buf + off, size);
			}
			off += size;
		}
		memmove(buf, buf + off, have - off);
		have -= off;
	}
	close(fd);
	skel->bss->walk_mode = WALK_OFF;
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

/* Number of arguments a tracepoint passes, or -1 if it is not in BTF. */
static int tp_nargs(const struct btf *btf, const char *name)
{
	const struct btf_type *t;
	char type[128];
	int id;

	if (!btf)
		return -1;
	/* typedef void (*btf_trace_<name>)(void *ctx, <arguments>); */
	snprintf(type, sizeof(type), "btf_trace_%s", name);
	id = btf__find_by_name_kind(btf, type, BTF_KIND_TYPEDEF);
	if (id < 0)
		return -1;
	t = btf__type_by_id(btf, btf__type_by_id(btf, id)->type);	/* pointer */
	if (!t || !btf_is_ptr(t))
		return -1;
	t = btf__type_by_id(btf, t->type);				/* function */
	if (!t || !btf_is_func_proto(t))
		return -1;
	return (int)btf_vlen(t) - 1;
}

/*
 * Several hooks exist in one variant per kernel function signature (see
 * conntrace.bpf.c), and some need kernel features that older kernels lack.
 * Enable the ones that fit this kernel and these options.
 */
static void select_programs(struct conntrace_bpf *skel)
{
	struct btf *btf = btf__load_vmlinux_btf();
	bool udp = !opts.no_udp;
	bool udp6 = udp && access("/proc/net/if_inet6", F_OK) == 0;
	int accept_args = kfunc_nargs(btf, "inet_csk_accept");
	int recv_args = kfunc_nargs(btf, "udp_recvmsg");
	int recv6_args = kfunc_nargs(btf, "udpv6_recvmsg");
	bool walker = kfunc_nargs(btf, "bpf_iter_task_file") >= 0;
	bool drops = !opts.no_blocked && tp_nargs(btf, "kfree_skb") >= 3;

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

	/* UDP sockets bound to a chosen port, and their closing */
	bpf_program__set_autoload(skel->progs.bind4_exit,
				  udp && kfunc_nargs(btf, "inet_bind") == 3);
	bpf_program__set_autoload(skel->progs.bind6_exit,
				  udp6 && kfunc_nargs(btf, "inet6_bind") == 3);
	bpf_program__set_autoload(skel->progs.udp4_destroy,
				  udp && kfunc_nargs(btf, "udp_destroy_sock") == 1);
	bpf_program__set_autoload(skel->progs.udp6_destroy,
				  udp6 && kfunc_nargs(btf, "udpv6_destroy_sock") == 1);

	/* Linux 5.8 */
	bpf_program__set_autoload(skel->progs.walk_sockets, walker);
	if (!walker)
		fprintf(stderr, "warning: this kernel cannot list open sockets: connections "
			"and listeners that already exist are not logged, and open "
			"connections are only reported when they close\n");

	/* The drop reason argument arrived in Linux 5.17. A blocked attempt has
	 * no process, so it can never match --pid. */
	if (!drops && !opts.no_blocked)
		fprintf(stderr, "warning: blocked connection attempts are not logged: "
			"this kernel does not say why it drops a packet\n");
	bpf_program__set_autoload(skel->progs.on_drop, drops && !opts.pid);
	opts.no_blocked = !drops || opts.pid;

	bpf_program__set_autoload(skel->progs.dns_filter, !opts.no_dns);
	bpf_program__set_autoload(skel->progs.tls_filter, !opts.no_dns && !opts.no_sni);

	btf__free(btf);
}

/* The range of ports the kernel assigns to sockets that did not ask for one. */
static void read_port_range(__u16 *lo, __u16 *hi)
{
	FILE *f = fopen("/proc/sys/net/ipv4/ip_local_port_range", "r");
	unsigned int a, b;

	if (!f)
		return;
	if (fscanf(f, "%u %u", &a, &b) == 2 && a && a <= b && b <= 65535) {
		*lo = a;
		*hi = b;
	}
	fclose(f);
}

enum { OPT_PORT = 256, OPT_XPORT, OPT_UID, OPT_XUID, OPT_NO_SNI };

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{ "pid", required_argument, NULL, 'p' },
		{ "json", no_argument, NULL, 'j' },
		{ "output", required_argument, NULL, 'o' },
		{ "interval", required_argument, NULL, 'i' },
		{ "no-udp", no_argument, NULL, 'U' },
		{ "no-blocked", no_argument, NULL, 'B' },
		{ "no-names", no_argument, NULL, 'N' },
		{ "no-dns", no_argument, NULL, 'N' },	/* its name before TLS was added */
		{ "no-sni", no_argument, NULL, OPT_NO_SNI },
		{ "no-containers", no_argument, NULL, 'C' },
		{ "exclude-loopback", no_argument, NULL, 'L' },
		{ "port", required_argument, NULL, OPT_PORT },
		{ "exclude-port", required_argument, NULL, OPT_XPORT },
		{ "uid", required_argument, NULL, OPT_UID },
		{ "exclude-uid", required_argument, NULL, OPT_XUID },
		{ "verbose", no_argument, NULL, 'v' },
		{ "help", no_argument, NULL, 'h' },
		{},
	};
	static const __u16 dns_protos[2] = { ETH_P_IP, ETH_P_IPV6 }, tls_protos[1] = { ETH_P_ALL };
	struct sigaction sa = { .sa_handler = on_signal };
	struct ring_buffer *rb = NULL;
	struct conntrace_bpf *skel;
	struct pollfd pfds[1 + CAP_N];
	__u64 last_walk, interval_ns;
	int npfds = 0;
	int c, err;

	opts.interval = 300;

	while ((c = getopt_long(argc, argv, "p:jo:i:UBNCLvh", long_opts, NULL)) != -1) {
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
		case 'i': {
			char *end;
			long secs = strtol(optarg, &end, 10);

			if (*end || end == optarg || secs < 0 || secs > 86400 * 365) {
				fprintf(stderr, "invalid interval: %s\n", optarg);
				return 2;
			}
			opts.interval = secs;
			break;
		}
		case 'j': opts.json = true; break;
		case 'o': opts.output = optarg; break;
		case 'U': opts.no_udp = true; break;
		case 'B': opts.no_blocked = true; break;
		case 'N': opts.no_dns = true; break;
		case OPT_NO_SNI: opts.no_sni = true; break;
		case 'C': opts.no_containers = true; break;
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
	interval_ns = (__u64)opts.interval * NSEC_PER_SEC;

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
	skel->rodata->update_interval_ns = interval_ns;
	read_port_range(&skel->rodata->eph_lo, &skel->rodata->eph_hi);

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
	if (!opts.no_dns && cap_open(CAP_DNS4, CAP_DNS6, dns_protos,
				     bpf_program__fd(skel->progs.dns_filter))) {
		fprintf(stderr, "warning: no hostnames, cannot capture DNS responses: %s\n",
			strerror(errno));
		opts.no_dns = true;
	}
	if (!opts.no_dns && !opts.no_sni &&
	    cap_open(CAP_TLS, CAP_TLS, tls_protos, bpf_program__fd(skel->progs.tls_filter)))
		fprintf(stderr, "warning: no hostnames from TLS, cannot capture handshakes: %s\n",
			strerror(errno));

	pfds[npfds++] = (struct pollfd){ .fd = ring_buffer__epoll_fd(rb), .events = POLLIN };
	for (int i = 0; i < CAP_N; i++)
		if (cap_fds[i] >= 0)
			pfds[npfds++] = (struct pollfd){ .fd = cap_fds[i], .events = POLLIN };

	if (!opts.json)
		print_header();

	/*
	 * The hooks are live, so nothing new is missed from here on. Now pick
	 * up what was already there: listeners first, because knowing which
	 * ports are listened on is how an existing connection's direction is
	 * told.
	 */
	walk(skel, rb, WALK_LISTEN);
	walk(skel, rb, WALK_ADOPT);
	last_walk = now_ns();

	while (!exiting) {
		if (poll(pfds, npfds, 200) < 0 && errno != EINTR) {
			err = -errno;
			fprintf(stderr, "poll failed: %s\n", strerror(errno));
			break;
		}

		/* Names first: a DNS response always precedes the connection it
		 * leads to. */
		cap_drain();
		err = ring_buffer__consume(rb);
		if (err < 0 && err != -EINTR) {
			fprintf(stderr, "reading events failed: %s\n", strerror(-err));
			break;
		}
		err = 0;

		if (!opts.no_udp) {
			udp_sweep(skel, false);
			udp_bind_sweep(skel);
		}
		if (!opts.no_blocked)
			blocked_sweep(skel, false);
		if (interval_ns && now_ns() - last_walk >= interval_ns) {
			walk(skel, rb, WALK_UPDATE);
			last_walk = now_ns();
		}
		if (reopen) {
			reopen = 0;
			reopen_output();
		}
		report_drops(skel);
	}

	/* Whatever is still open would otherwise never have its totals logged. */
	cap_drain();
	ring_buffer__consume(rb);
	walk(skel, rb, WALK_FINAL);
	if (!opts.no_udp)
		udp_sweep(skel, true);
	if (!opts.no_blocked)
		blocked_sweep(skel, true);

	if (skel->bss->dropped)
		fprintf(stderr, "warning: %llu events dropped in total (ring buffer full)\n",
			(unsigned long long)skel->bss->dropped);

cleanup:
	cap_close(0, CAP_N - 1);
	ring_buffer__free(rb);
	conntrace_bpf__destroy(skel);
	if (out && out != stdout)
		fclose(out);
	return err ? 1 : 0;
}
