// SPDX-License-Identifier: GPL-2.0
/*
 * conntrace - log TCP connections (connect / accept / close) and UDP flows.
 *
 * TCP is followed through the sock:inet_sock_set_state tracepoint, which sees
 * every state change of every TCP socket. State changes often run in softirq
 * context where "current" is whatever task happened to be interrupted, so the
 * owning process is captured where it is reliable:
 *   - outbound: at CLOSE -> SYN_SENT, which runs inside connect()
 *   - inbound:  when accept() returns the new socket
 * and remembered in the `conns` map until the socket reaches TCP_CLOSE.
 *
 * UDP has no connections, so each (socket, remote address) pair is treated as
 * a flow and counted in the `udp_flows` map from udp_sendmsg()/udp_recvmsg().
 * Userspace reports a flow's totals once it has been idle for a while.
 *
 * walk_sockets is an iterator over every open file of every process. It is
 * how sockets that the hooks above never saw being opened are found: what is
 * already listening and connected when tracing starts, and, periodically, how
 * far long-lived connections have got.
 *
 * on_drop watches packets the kernel throws away and counts the ones that
 * tried to open something but reached no process: no listener on the port,
 * or dropped by the firewall.
 *
 * dns_filter and tls_filter are socket filters for packet sockets owned by
 * userspace. They only select which packets userspace gets a copy of (DNS
 * responses and TLS client hellos, used to put names on addresses); they
 * cannot drop or alter traffic.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "conntrace.h"

#define AF_UNSPEC 0
#define AF_INET 2
#define AF_INET6 10
#define MSG_PEEK 0x2
#define MSG_ERRQUEUE 0x2000
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define SOCKFS_MAGIC 0x534F434B
#define SOCK_BINDPORT_LOCK 8	/* sk_userlocks: bound to a port the caller chose */

char LICENSE[] SEC("license") = "GPL";

/* Set by userspace before load. */
const volatile __u32 target_pid = 0;		/* 0 = all processes */
const volatile __u64 update_interval_ns = 0;	/* age before WALK_UPDATE reports */
const volatile __u16 eph_lo = 32768;		/* local (ephemeral) port range */
const volatile __u16 eph_hi = 60999;

/* Events lost because the ring buffer was full. */
__u64 dropped = 0;

/* What the next pass of walk_sockets should do (enum walk_mode). */
__u32 walk_mode = 0;

struct conn_info {
	__u64 start_ns;
	__u64 cgroup_id;
	__u64 proc_start;
	__u64 last_total;	/* tx + rx bytes when last reported by an UPDATE */
	__u32 pid;
	__u32 uid;
	char comm[COMM_LEN];
	__u8 outbound;
	__u8 reported;		/* a CONNECT/ACCEPT/EXISTING event was emitted */
	__u8 pad[6];		/* explicit, so the verifier sees every byte initialised */
};

/* Live TCP sockets we know about, keyed by struct sock address. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, struct conn_info);
} conns SEC(".maps");

/* Live UDP flows. LRU, so a flood of flows evicts old ones instead of failing. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, UDP_FLOWS_MAX);
	__type(key, struct udp_key);
	__type(value, struct udp_flow);
} udp_flows SEC(".maps");

/* Inbound attempts that reached no process, per remote address. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BLOCKED_MAX);
	__type(key, struct block_key);
	__type(value, struct block_val);
} blocked SEC(".maps");

/* UDP sockets bound to a chosen port, keyed by struct sock address. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct udp_bind);
} udp_binds SEC(".maps");

/* Processes userspace has been told about: pid -> start time. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u64);
} procs SEC(".maps");

/* TCP ports with a listener when tracing started, to tell which way an
 * already-open connection was made. */
struct listen_key {
	__u32 netns;
	__u32 port;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct listen_key);
	__type(value, __u8);
} listen_ports SEC(".maps");

/* Too big for the BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ct_proc_event);
} proc_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

/*
 * Every kernel pointer in this file (`sk`, `msg`, `task`, `skb`, ...) is a
 * typed pointer that the verifier would let us dereference directly. Don't:
 * always go through BPF_CORE_READ()/bpf_core_read(). Several functions read
 * the same value either from a kernel struct or from a copy on the stack, and
 * clang is free to merge the two loads into one instruction with a pointer
 * picked at run time. The verifier rejects that ("same insn cannot be used
 * with different pointers"). A helper call cannot be merged with a stack load.
 */

static __always_inline struct event *reserve_event(void)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e) {
		__sync_fetch_and_add(&dropped, 1);
		return NULL;
	}
	__builtin_memset(e, 0, sizeof(*e));
	return e;
}

/* `laddr` is 16 zeroed bytes. */
static __always_inline void read_local(struct sock *sk, __u16 family,
				       __u8 *laddr, __u16 *lport)
{
	*lport = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (family == AF_INET) {
		__be32 a = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);

		__builtin_memcpy(laddr, &a, sizeof(a));
	} else {
		bpf_core_read(laddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
	}
}

static __always_inline void fill_local(struct event *e, struct sock *sk, __u16 family)
{
	read_local(sk, family, e->laddr, &e->lport);
}

static __always_inline void fill_remote(struct event *e, struct sock *sk, __u16 family)
{
	e->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	if (family == AF_INET) {
		__be32 a = BPF_CORE_READ(sk, __sk_common.skc_daddr);

		__builtin_memcpy(e->raddr, &a, sizeof(a));
	} else {
		BPF_CORE_READ_INTO(&e->raddr, sk,
				   __sk_common.skc_v6_daddr.in6_u.u6_addr8);
	}
}

/* Local port as the socket was bound; still set after skc_num is cleared. */
static __always_inline __u16 bound_port(struct sock *sk)
{
	return bpf_ntohs(BPF_CORE_READ((struct inet_sock *)sk, inet_sport));
}

/*
 * Fill a zeroed event for a TCP socket. `lport` overrides the socket's local
 * port when non-zero: by the time a socket reaches TCP_CLOSE the kernel has
 * already released its port and zeroed skc_num, so the state hook passes
 * bound_port() instead.
 */
static __always_inline void fill_tcp(struct event *e, __u8 type, struct sock *sk,
				     const struct conn_info *ci, __u64 now, __u16 lport)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	e->type = type;
	e->proto = IPPROTO_TCP;
	e->dir = ci->outbound ? DIR_OUT : DIR_IN;
	e->family = family;
	e->pid = ci->pid;
	e->uid = ci->uid;
	e->cgroup_id = ci->cgroup_id;
	e->proc_start = ci->proc_start;
	__builtin_memcpy(e->comm, ci->comm, COMM_LEN);
	fill_local(e, sk, family);
	fill_remote(e, sk, family);
	if (lport)
		e->lport = lport;

	if (type == EV_CLOSE || type == EV_UPDATE) {
		struct tcp_sock *tp = (struct tcp_sock *)sk;
		__u64 sent = BPF_CORE_READ(tp, bytes_sent);
		__u64 retrans = BPF_CORE_READ(tp, bytes_retrans);
		__u64 rx = BPF_CORE_READ(tp, bytes_received);
		unsigned long flags = BPF_CORE_READ(sk, __sk_common.skc_flags);

		/*
		 * Payload bytes only. bytes_acked would also count the SYN and
		 * FIN, so use what was transmitted minus what was a repeat.
		 * bytes_received counts the peer's FIN as one byte; SOCK_DONE
		 * is set exactly when that FIN was processed.
		 */
		e->bytes_tx = sent > retrans ? sent - retrans : 0;
		if (rx && (flags & (1UL << bpf_core_enum_value(enum sock_flags, SOCK_DONE))))
			rx--;
		e->bytes_rx = rx;
		e->duration_ns = now - ci->start_ns;
		e->retrans = BPF_CORE_READ(tp, total_retrans);
		e->rtt_us = BPF_CORE_READ(tp, srtt_us) >> 3;	/* kept as 8x the value */
	} else if (type == EV_CONNECT_FAIL) {
		e->err = BPF_CORE_READ(sk, sk_err);
		e->duration_ns = now - ci->start_ns;
	}
}

static __always_inline void emit_tcp(__u8 type, struct sock *sk,
				     const struct conn_info *ci, __u64 now, __u16 lport)
{
	struct event *e = reserve_event();

	if (!e)
		return;
	fill_tcp(e, type, sk, ci, now, lport);
	bpf_ringbuf_submit(e, 0);
}

/*
 * Describe a process: parent, and the path of its executable. `leader` is
 * its thread group leader. The path is collected by walking up the directory
 * tree from the executable, crossing mount points, so it comes out leaf first.
 * A containerised process gets the path as seen inside its container.
 */
static __always_inline void fill_proc(struct ct_proc_event *p, struct task_struct *leader,
				      __u32 tgid, __u64 start)
{
	struct file *exe;
	struct dentry *d;
	struct vfsmount *vm;
	struct mount *m;
	int i;

	__builtin_memset(p, 0, sizeof(*p));
	p->type = EV_PROC;
	p->pid = tgid;
	p->start_ns = start;
	p->ppid = BPF_CORE_READ(leader, real_parent, tgid);
	BPF_CORE_READ_STR_INTO(&p->pcomm, leader, real_parent, comm);

	exe = BPF_CORE_READ(leader, mm, exe_file);
	if (!exe)
		return;		/* kernel thread */
	d = BPF_CORE_READ(exe, f_path.dentry);
	vm = BPF_CORE_READ(exe, f_path.mnt);
	m = (void *)vm - bpf_core_field_offset(struct mount, mnt);

	/*
	 * Keep this loop free of anything that accumulates (a running offset,
	 * a count): every pass must leave the verifier in the same state, or
	 * it explores each combination of branches separately and gives up.
	 */
	p->exe_truncated = 1;
	for (i = 0; i < EXE_DEPTH; i++) {
		struct dentry *parent = BPF_CORE_READ(d, d_parent);

		if (!d || d == parent || d == BPF_CORE_READ(m, mnt.mnt_root)) {
			/* top of this filesystem: carry on where it is mounted */
			struct mount *up = BPF_CORE_READ(m, mnt_parent);

			if (!d || !up || up == m) {
				p->exe_truncated = 0;	/* reached the root */
				break;
			}
			d = BPF_CORE_READ(m, mnt_mountpoint);
			m = up;
			continue;
		}
		bpf_probe_read_kernel_str(&p->exe[i * EXE_COMP], EXE_COMP,
					  BPF_CORE_READ(d, d_name.name));
		d = parent;
	}
}

/*
 * Make sure userspace knows the current process, and return the start time
 * that identifies it. A pid alone is not enough: pids are reused.
 */
static __noinline __u64 note_proc_current(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct ct_proc_event *p;
	__u64 start, *known;

	if (!leader)
		return 0;
	start = BPF_CORE_READ(leader, start_time);
	known = bpf_map_lookup_elem(&procs, &tgid);
	if (known && *known == start)
		return start;

	p = bpf_ringbuf_reserve(&events, sizeof(*p), 0);
	if (!p) {
		__sync_fetch_and_add(&dropped, 1);
		return start;	/* not marked as known, so the next event retries */
	}
	fill_proc(p, leader, tgid, start);
	bpf_ringbuf_submit(p, 0);
	bpf_map_update_elem(&procs, &tgid, &start, BPF_ANY);
	return start;
}

/* An exec replaces the executable but keeps pid and start time: forget it. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p)
{
	__u32 tgid = BPF_CORE_READ(p, tgid);

	bpf_map_delete_elem(&procs, &tgid);
	return 0;
}

/*
 * Name of the current process. bpf_get_current_comm() would give the name of
 * the calling *thread* ("tokio-runtime-w", "DNS Resolver #1", ...), so read
 * the thread group leader's name instead. `dst` must be COMM_LEN zeroed bytes.
 */
static __always_inline void read_proc_comm(char *dst)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader = BPF_CORE_READ(task, group_leader);

	if (!leader || bpf_core_read_str(dst, COMM_LEN, &leader->comm) < 0)
		bpf_get_current_comm(dst, COMM_LEN);
}

/* Only valid in process context (connect(), accept(), sendmsg(), listen()). */
static __always_inline void set_owner(struct conn_info *ci)
{
	ci->pid = bpf_get_current_pid_tgid() >> 32;
	ci->uid = (__u32)bpf_get_current_uid_gid();
	ci->cgroup_id = bpf_get_current_cgroup_id();
	read_proc_comm(ci->comm);
	ci->proc_start = note_proc_current();
}

static __always_inline bool pid_filtered(void)
{
	return target_pid && (bpf_get_current_pid_tgid() >> 32) != target_pid;
}

/* The current process started (or stopped) accepting traffic on `sk`. */
static __always_inline void fill_listen(struct event *e, __u8 type, struct sock *sk,
					__u8 proto, const struct conn_info *owner)
{
	__u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);

	e->type = type;
	e->proto = proto;
	e->dir = DIR_IN;
	e->family = family;
	e->pid = owner->pid;
	e->uid = owner->uid;
	e->cgroup_id = owner->cgroup_id;
	e->proc_start = owner->proc_start;
	__builtin_memcpy(e->comm, owner->comm, COMM_LEN);
	fill_local(e, sk, family);
	if (!e->lport)
		e->lport = bound_port(sk);
}

static __noinline int emit_listen(struct sock *sk, __u8 type, __u8 proto)
{
	struct conn_info owner = {};
	struct event *e;

	if (pid_filtered())
		return 0;
	set_owner(&owner);
	e = reserve_event();
	if (!e)
		return 0;
	fill_listen(e, type, sk, proto, &owner);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

/*
 * Attached as a BTF raw tracepoint (tp_btf), not a classic tracepoint. A
 * classic one is attached through perf_event_open(), which Debian's kernel
 * (perf_event_paranoid=3) refuses without CAP_SYS_ADMIN; tp_btf only needs
 * the bpf() syscall, so CAP_BPF + CAP_PERFMON are enough.
 */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_set_state, struct sock *sk, int oldstate, int newstate)
{
	__u64 key = (__u64)sk, now = bpf_ktime_get_ns();
	struct conn_info *ci, fresh = {};

	if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return 0;

	/* listen() and the close() of a listening socket: process context */
	if (newstate == TCP_LISTEN)
		return emit_listen(sk, EV_LISTEN, IPPROTO_TCP);
	if (oldstate == TCP_LISTEN) {
		if (newstate == TCP_CLOSE)
			emit_listen(sk, EV_LISTEN_STOP, IPPROTO_TCP);
		return 0;
	}

	if (newstate == TCP_SYN_SENT) {
		/* Inside connect(): current is the connecting process. */
		if (pid_filtered())
			return 0;
		set_owner(&fresh);
		fresh.start_ns = now;
		fresh.outbound = 1;
		bpf_map_update_elem(&conns, &key, &fresh, BPF_ANY);
		return 0;
	}

	if (newstate == TCP_ESTABLISHED) {
		ci = bpf_map_lookup_elem(&conns, &key);
		if (ci) {
			/* Ours since SYN_SENT (also covers simultaneous open). */
			if (ci->outbound && !ci->reported) {
				ci->start_ns = now;
				ci->reported = 1;
				emit_tcp(EV_CONNECT, sk, ci, now, bound_port(sk));
			}
		} else if (oldstate != TCP_SYN_SENT) {
			/*
			 * Inbound handshake finished. The owner is unknown
			 * until accept(); just remember when it started.
			 */
			fresh.start_ns = now;
			bpf_map_update_elem(&conns, &key, &fresh, BPF_NOEXIST);
		}
		return 0;
	}

	if (newstate == TCP_CLOSE) {
		ci = bpf_map_lookup_elem(&conns, &key);
		if (!ci)
			return 0;
		if (ci->reported)
			emit_tcp(EV_CLOSE, sk, ci, now, bound_port(sk));
		else if (ci->outbound)
			emit_tcp(EV_CONNECT_FAIL, sk, ci, now, bound_port(sk));
		bpf_map_delete_elem(&conns, &key);
	}
	return 0;
}

static __always_inline int on_accept(struct sock *newsk)
{
	__u64 key = (__u64)newsk, now = bpf_ktime_get_ns();
	struct conn_info *ci, fresh = {};

	if (!newsk || BPF_CORE_READ(newsk, sk_protocol) != IPPROTO_TCP)
		return 0;

	if (pid_filtered()) {
		bpf_map_delete_elem(&conns, &key);
		return 0;
	}

	ci = bpf_map_lookup_elem(&conns, &key);
	if (!ci) {
		/* Established before we attached, or TCP Fast Open. */
		fresh.start_ns = now;
		bpf_map_update_elem(&conns, &key, &fresh, BPF_NOEXIST);
		ci = bpf_map_lookup_elem(&conns, &key);
		if (!ci)
			return 0;
	}
	if (ci->reported)
		return 0;

	set_owner(ci);
	ci->reported = 1;
	emit_tcp(EV_ACCEPT, newsk, ci, now, 0);
	return 0;
}

/*
 * inet_csk_accept() changed signature in Linux 6.10. Userspace loads
 * whichever variant matches the running kernel.
 */
SEC("fexit/inet_csk_accept")
int BPF_PROG(accept_exit, struct sock *sk, void *arg, struct sock *newsk)
{
	return on_accept(newsk);
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(accept_exit_old, struct sock *sk, int flags, int *err, bool kern,
	     struct sock *newsk)
{
	return on_accept(newsk);
}

static __always_inline bool addr6_is_zero(const __u8 *a)
{
	__u64 hi, lo;

	__builtin_memcpy(&hi, a, sizeof(hi));
	__builtin_memcpy(&lo, a + 8, sizeof(lo));
	return !hi && !lo;
}

/* ::ffff:a.b.c.d, i.e. IPv4 traffic on an IPv6 socket */
static __always_inline bool addr6_is_v4mapped(const __u8 *a)
{
	__u64 hi;
	__u32 mid;

	__builtin_memcpy(&hi, a, sizeof(hi));
	__builtin_memcpy(&mid, a + 8, sizeof(mid));
	return !hi && mid == bpf_htonl(0x0000ffff);
}

/*
 * Count one datagram against its flow, creating the flow (and announcing it
 * with a UDP_SEND/UDP_RECV event) if this is the first one. Runs in process
 * context: sendmsg() on the way out, recvmsg() on the way in.
 */
static __always_inline int udp_account(struct sock *sk, struct udp_key *key,
				       __u64 bytes, bool rx)
{
	__u64 now = bpf_ktime_get_ns();
	struct udp_flow *f, fresh = {};
	struct event *e;

	key->cookie = bpf_get_socket_cookie(sk);

	f = bpf_map_lookup_elem(&udp_flows, key);
	if (!f) {
		fresh.first_ns = now;
		fresh.last_ns = now;
		fresh.dir = rx ? DIR_IN : DIR_OUT;
		fresh.pid = bpf_get_current_pid_tgid() >> 32;
		fresh.uid = (__u32)bpf_get_current_uid_gid();
		fresh.cgroup_id = bpf_get_current_cgroup_id();
		read_proc_comm(fresh.comm);
		read_local(sk, key->family, fresh.laddr, &fresh.lport);

		/* Fails with -EEXIST if another CPU created the flow first. */
		if (!bpf_map_update_elem(&udp_flows, key, &fresh, BPF_NOEXIST)) {
			__u64 start = note_proc_current();

			f = bpf_map_lookup_elem(&udp_flows, key);
			if (f)
				f->proc_start = start;
			e = reserve_event();
			if (e) {
				e->type = rx ? EV_UDP_RECV : EV_UDP_SEND;
				e->proto = IPPROTO_UDP;
				e->dir = fresh.dir;
				e->family = key->family;
				e->pid = fresh.pid;
				e->uid = fresh.uid;
				e->cgroup_id = fresh.cgroup_id;
				e->proc_start = start;
				e->lport = fresh.lport;
				e->rport = key->rport;
				__builtin_memcpy(e->comm, fresh.comm, COMM_LEN);
				__builtin_memcpy(e->laddr, fresh.laddr, sizeof(e->laddr));
				__builtin_memcpy(e->raddr, key->raddr, sizeof(e->raddr));
				bpf_ringbuf_submit(e, 0);
			}
		}
		f = bpf_map_lookup_elem(&udp_flows, key);
		if (!f)
			return 0;
	}

	f->last_ns = now;
	if (rx) {
		__sync_fetch_and_add(&f->rx_bytes, bytes);
		__sync_fetch_and_add(&f->rx_pkts, 1);
	} else {
		__sync_fetch_and_add(&f->tx_bytes, bytes);
		__sync_fetch_and_add(&f->tx_pkts, 1);
	}
	return 0;
}

SEC("fentry/udp_sendmsg")
int BPF_PROG(udp4_send, struct sock *sk, struct msghdr *msg, size_t len)
{
	struct udp_key key = {};
	struct sockaddr_in sin = {};
	void *name = BPF_CORE_READ(msg, msg_name);
	__be32 addr;

	if (pid_filtered())
		return 0;

	if (name && BPF_CORE_READ(msg, msg_namelen) >= (int)sizeof(sin)) {
		/* sendto()/sendmsg() with an explicit destination */
		if (bpf_probe_read_kernel(&sin, sizeof(sin), name))
			return 0;
		if (sin.sin_family != AF_INET && sin.sin_family != AF_UNSPEC)
			return 0;
		addr = sin.sin_addr.s_addr;
		key.rport = bpf_ntohs(sin.sin_port);
	} else {
		/* connected socket */
		addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		key.rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	}
	if (!addr && !key.rport)
		return 0;

	key.family = AF_INET;
	__builtin_memcpy(key.raddr, &addr, sizeof(addr));
	return udp_account(sk, &key, len, false);
}

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(udp6_send, struct sock *sk, struct msghdr *msg, size_t len)
{
	struct udp_key key = {};
	struct sockaddr_in6 sin6 = {};
	void *name = BPF_CORE_READ(msg, msg_name);
	bool have_dst = false;

	if (pid_filtered())
		return 0;

	if (name && BPF_CORE_READ(msg, msg_namelen) >= (int)sizeof(struct sockaddr_in)) {
		/* msg_name sits in a kernel sockaddr_storage, so this is in bounds */
		if (bpf_probe_read_kernel(&sin6, sizeof(sin6), name))
			return 0;
		if (sin6.sin6_family == AF_INET)
			return 0;	/* kernel hands this to udp_sendmsg() */
		if (sin6.sin6_family == AF_INET6) {
			__builtin_memcpy(key.raddr, &sin6.sin6_addr, sizeof(key.raddr));
			key.rport = bpf_ntohs(sin6.sin6_port);
			have_dst = true;
		}
	}
	if (!have_dst) {
		/* connected socket */
		bpf_core_read(key.raddr, 16, &sk->__sk_common.skc_v6_daddr);
		key.rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	}

	if (addr6_is_zero(key.raddr) && !key.rport)
		return 0;
	/* v4-mapped destinations are also handed to udp_sendmsg() */
	if (addr6_is_v4mapped(key.raddr))
		return 0;

	key.family = AF_INET6;
	return udp_account(sk, &key, len, false);
}

/*
 * A datagram was handed to the application. The sender's address is in
 * msg_name when the caller asked for it (recvfrom/recvmsg); otherwise the
 * socket has to be connected for us to know who the peer is.
 */
static __always_inline int on_udp_recv(struct sock *sk, struct msghdr *msg,
				       int flags, int ret, bool v6)
{
	struct udp_key key = {};
	void *name;

	if (ret < 0 || (flags & (MSG_PEEK | MSG_ERRQUEUE)) || pid_filtered())
		return 0;
	name = BPF_CORE_READ(msg, msg_name);

	if (v6) {
		struct sockaddr_in6 sin6 = {};

		if (name && !bpf_probe_read_kernel(&sin6, sizeof(sin6), name) &&
		    sin6.sin6_family == AF_INET6) {
			__builtin_memcpy(key.raddr, &sin6.sin6_addr, sizeof(key.raddr));
			key.rport = bpf_ntohs(sin6.sin6_port);
		} else {
			bpf_core_read(key.raddr, 16, &sk->__sk_common.skc_v6_daddr);
			key.rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		}
		if (addr6_is_zero(key.raddr))
			return 0;	/* peer unknown */

		if (addr6_is_v4mapped(key.raddr)) {
			/* same key the send side uses for IPv4 on this socket */
			__u32 v4;

			__builtin_memcpy(&v4, key.raddr + 12, sizeof(v4));
			__builtin_memset(key.raddr, 0, sizeof(key.raddr));
			__builtin_memcpy(key.raddr, &v4, sizeof(v4));
			key.family = AF_INET;
		} else {
			key.family = AF_INET6;
		}
	} else {
		struct sockaddr_in sin = {};
		__be32 addr;

		if (name && !bpf_probe_read_kernel(&sin, sizeof(sin), name) &&
		    sin.sin_family == AF_INET) {
			addr = sin.sin_addr.s_addr;
			key.rport = bpf_ntohs(sin.sin_port);
		} else {
			addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
			key.rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		}
		if (!addr)
			return 0;	/* peer unknown */

		key.family = AF_INET;
		__builtin_memcpy(key.raddr, &addr, sizeof(addr));
	}
	return udp_account(sk, &key, ret, true);
}

/*
 * udp_recvmsg()/udpv6_recvmsg() have had three signatures. An fexit program
 * finds the return value after the last argument, so there is one entry point
 * per signature and userspace loads the one matching the running kernel:
 *   _4: (sk, msg, len, flags)                       current
 *   _5: (sk, msg, len, flags, addr_len)             5.19 and later
 *   _6: (sk, msg, len, noblock, flags, addr_len)    before 5.19
 */
SEC("fexit/udp_recvmsg")
int BPF_PROG(udp4_recv_4, struct sock *sk, struct msghdr *msg, size_t len,
	     int flags, int ret)
{
	return on_udp_recv(sk, msg, flags, ret, false);
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(udp4_recv_5, struct sock *sk, struct msghdr *msg, size_t len,
	     int flags, int *addr_len, int ret)
{
	return on_udp_recv(sk, msg, flags, ret, false);
}

SEC("fexit/udp_recvmsg")
int BPF_PROG(udp4_recv_6, struct sock *sk, struct msghdr *msg, size_t len,
	     int noblock, int flags, int *addr_len, int ret)
{
	return on_udp_recv(sk, msg, flags, ret, false);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udp6_recv_4, struct sock *sk, struct msghdr *msg, size_t len,
	     int flags, int ret)
{
	return on_udp_recv(sk, msg, flags, ret, true);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udp6_recv_5, struct sock *sk, struct msghdr *msg, size_t len,
	     int flags, int *addr_len, int ret)
{
	return on_udp_recv(sk, msg, flags, ret, true);
}

SEC("fexit/udpv6_recvmsg")
int BPF_PROG(udp6_recv_6, struct sock *sk, struct msghdr *msg, size_t len,
	     int noblock, int flags, int *addr_len, int ret)
{
	return on_udp_recv(sk, msg, flags, ret, true);
}

/*
 * UDP has no listen(). The nearest thing is a socket bound to a port its
 * owner chose, as servers do; the kernel marks those with SOCK_BINDPORT_LOCK.
 * Sockets that were given a port automatically (clients) are not marked.
 * Some clients do choose their port, for one query at a time; those are
 * weeded out by waiting to see whether the socket lasts (see udp_bind).
 */
static __always_inline bool udp_port_chosen(struct sock *sk)
{
	return BPF_CORE_READ(sk, sk_protocol) == IPPROTO_UDP &&
	       (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_userlocks) & SOCK_BINDPORT_LOCK);
}

/* Remember the socket; userspace announces it if it lasts (see udp_bind). */
static __noinline int note_udp_bind(struct sock *sk)
{
	struct conn_info owner = {};
	struct udp_bind b = {};
	__u64 key = (__u64)sk;

	if (pid_filtered())
		return 0;
	set_owner(&owner);
	fill_listen(&b.ev, EV_LISTEN, sk, IPPROTO_UDP, &owner);
	b.bound_ns = bpf_ktime_get_ns();
	bpf_map_update_elem(&udp_binds, &key, &b, BPF_ANY);
	return 0;
}

static __always_inline int on_bind(struct socket *sock, int ret)
{
	struct sock *sk;

	if (ret)
		return 0;
	sk = BPF_CORE_READ(sock, sk);
	if (sk && udp_port_chosen(sk))
		note_udp_bind(sk);
	return 0;
}

SEC("fexit/inet_bind")
int BPF_PROG(bind4_exit, struct socket *sock, void *uaddr, int addr_len, int ret)
{
	return on_bind(sock, ret);
}

SEC("fexit/inet6_bind")
int BPF_PROG(bind6_exit, struct socket *sock, void *uaddr, int addr_len, int ret)
{
	return on_bind(sock, ret);
}

static __always_inline int on_udp_destroy(struct sock *sk)
{
	__u64 key = (__u64)sk;
	struct udp_bind *b = bpf_map_lookup_elem(&udp_binds, &key);
	struct event *e;

	if (!b)
		return 0;
	if (b->reported) {
		e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
		if (e) {
			__builtin_memcpy(e, &b->ev, sizeof(*e));
			e->type = EV_LISTEN_STOP;
			bpf_ringbuf_submit(e, 0);
		} else {
			__sync_fetch_and_add(&dropped, 1);
		}
	}
	bpf_map_delete_elem(&udp_binds, &key);
	return 0;
}

SEC("fentry/udp_destroy_sock")
int BPF_PROG(udp4_destroy, struct sock *sk)
{
	return on_udp_destroy(sk);
}

SEC("fentry/udpv6_destroy_sock")
int BPF_PROG(udp6_destroy, struct sock *sk)
{
	return on_udp_destroy(sk);
}

/*
 * The socket walker. Userspace sets walk_mode and reads the iterator; this
 * runs once for every open file of every process, and whatever it writes with
 * bpf_seq_write() is what the read returns: a stream of the same records the
 * ring buffer carries.
 *
 * When the output buffer is full the kernel discards what this call wrote and
 * calls it again for the same file later. So state (maps) is only changed
 * after every write has succeeded, or the retry would see its own half-done
 * work and stay silent.
 */
static __always_inline void task_owner(struct conn_info *ci, struct task_struct *task,
				       struct task_struct *leader, __u32 tgid, __u64 start)
{
	ci->pid = tgid;
	ci->uid = BPF_CORE_READ(task, cred, uid.val);
	ci->cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
	ci->proc_start = start;
	bpf_core_read_str(ci->comm, COMM_LEN, &leader->comm);
}

SEC("iter/task_file")
int walk_sockets(struct bpf_iter__task_file *ctx)
{
	struct seq_file *seq = ctx->meta->seq;
	struct task_struct *task = ctx->task, *leader;
	struct file *file = ctx->file;
	__u32 mode = walk_mode, tgid, zero = 0;
	__u64 key, now, start, *known;
	struct conn_info *ci, owner = {};
	struct listen_key lk = {};
	struct ct_proc_event *p;
	struct udp_bind ub = {};	/* ub.ev doubles as the event being built */
	struct socket *sock;
	struct sock *sk;
	bool new_proc;
	__u16 family, proto;
	__u8 state, one = 1;

	if (!task || !file || !mode)
		return 0;
	if (BPF_CORE_READ(file, f_inode, i_sb, s_magic) != SOCKFS_MAGIC)
		return 0;
	sock = BPF_CORE_READ(file, private_data);
	if (!sock)
		return 0;
	sk = BPF_CORE_READ(sock, sk);
	if (!sk)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family != AF_INET && family != AF_INET6)
		return 0;
	proto = BPF_CORE_READ(sk, sk_protocol);
	state = BPF_CORE_READ(sk, __sk_common.skc_state);
	key = (__u64)sk;
	now = bpf_ktime_get_ns();

	if (mode == WALK_UPDATE || mode == WALK_FINAL) {
		if (proto != IPPROTO_TCP)
			return 0;
		ci = bpf_map_lookup_elem(&conns, &key);
		if (!ci || !ci->reported)
			return 0;
		if (mode == WALK_UPDATE && now - ci->start_ns < update_interval_ns)
			return 0;
		fill_tcp(&ub.ev, EV_UPDATE, sk, ci, now, 0);
		/* Also true the second time a socket shared by two processes
		 * comes round: nothing new, nothing written. */
		if (ub.ev.bytes_tx + ub.ev.bytes_rx == ci->last_total)
			return 0;
		if (bpf_seq_write(seq, &ub.ev, sizeof(ub.ev)))
			return 0;
		ci->last_total = ub.ev.bytes_tx + ub.ev.bytes_rx;
		return 0;
	}

	/* The two start-up passes need to know whose socket this is. */
	tgid = BPF_CORE_READ(task, tgid);
	if (target_pid && tgid != target_pid)
		return 0;

	if (mode == WALK_LISTEN) {
		if (proto == IPPROTO_TCP) {
			if (state != TCP_LISTEN)
				return 0;
		} else if (!udp_port_chosen(sk)) {
			return 0;
		}
	} else if (mode == WALK_ADOPT) {
		if (proto != IPPROTO_TCP)
			return 0;
		if (state != TCP_ESTABLISHED && state != TCP_FIN_WAIT1 &&
		    state != TCP_FIN_WAIT2 && state != TCP_CLOSE_WAIT)
			return 0;
		if (bpf_map_lookup_elem(&conns, &key))
			return 0;	/* a hook, or an earlier process, got there first */
	} else {
		return 0;
	}

	leader = BPF_CORE_READ(task, group_leader);
	if (!leader)
		return 0;
	start = BPF_CORE_READ(leader, start_time);
	known = bpf_map_lookup_elem(&procs, &tgid);
	new_proc = !known || *known != start;
	if (new_proc) {
		p = bpf_map_lookup_elem(&proc_scratch, &zero);
		if (!p)
			return 0;
		fill_proc(p, leader, tgid, start);
		if (bpf_seq_write(seq, p, sizeof(*p)))
			return 0;
	}
	task_owner(&owner, task, leader, tgid, start);

	lk.netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	lk.port = BPF_CORE_READ(sk, __sk_common.skc_num);

	if (mode == WALK_LISTEN) {
		fill_listen(&ub.ev, EV_LISTEN, sk, proto, &owner);
		if (bpf_seq_write(seq, &ub.ev, sizeof(ub.ev)))
			return 0;
		if (proto == IPPROTO_TCP) {
			bpf_map_update_elem(&listen_ports, &lk, &one, BPF_ANY);
		} else {
			/* already announced: its destruction is a LISTEN_STOP */
			ub.bound_ns = now;
			ub.reported = 1;
			bpf_map_update_elem(&udp_binds, &key, &ub, BPF_NOEXIST);
		}
	} else {
		owner.start_ns = now;
		owner.reported = 1;
		/* It came in if something here listens on its local port. */
		owner.outbound = !bpf_map_lookup_elem(&listen_ports, &lk);
		fill_tcp(&ub.ev, EV_EXISTING, sk, &owner, now, 0);
		if (bpf_seq_write(seq, &ub.ev, sizeof(ub.ev)))
			return 0;
		bpf_map_update_elem(&conns, &key, &owner, BPF_NOEXIST);
	}
	if (new_proc)
		bpf_map_update_elem(&procs, &tgid, &start, BPF_ANY);
	return 0;
}

/*
 * Packets being dropped. Two drop reasons mean "this was addressed to us and
 * nobody took it": no socket for the port, and a netfilter verdict. Of those,
 * keep what tried to start something: a TCP SYN, or a UDP datagram that does
 * not look like a late reply to a socket of ours that has since closed.
 *
 * The reason names are looked up in the running kernel, whose numbering
 * differs between versions; ___ct marks our local copies of the names.
 */
enum skb_drop_reason___ct {
	SKB_DROP_REASON_NO_SOCKET___ct = 1,
	SKB_DROP_REASON_NETFILTER_DROP___ct = 2,
};

#define TCP_FLAG_SYN_BIT 0x02
#define TCP_FLAG_RST_BIT 0x04
#define TCP_FLAG_ACK_BIT 0x10

SEC("tp_btf/kfree_skb")
int BPF_PROG(on_drop, struct sk_buff *skb, void *location, int reason)
{
	struct block_key key = {};
	struct block_val *v, fresh = {};
	__u8 ip[40] = {}, l4[14] = {}, laddr[16] = {}, l4proto;
	unsigned char *head, *nh;
	__u64 now;
	__u16 sport, dport, proto;
	__u32 l4off;
	int i;

	if (bpf_core_enum_value_exists(enum skb_drop_reason___ct, SKB_DROP_REASON_NO_SOCKET___ct) &&
	    reason == bpf_core_enum_value(enum skb_drop_reason___ct, SKB_DROP_REASON_NO_SOCKET___ct))
		key.reason = BLOCK_CLOSED_PORT;
	else if (bpf_core_enum_value_exists(enum skb_drop_reason___ct, SKB_DROP_REASON_NETFILTER_DROP___ct) &&
		 reason == bpf_core_enum_value(enum skb_drop_reason___ct, SKB_DROP_REASON_NETFILTER_DROP___ct))
		key.reason = BLOCK_FIREWALL;
	else
		return 0;

	/* received from the network, not on its way out */
	if (!BPF_CORE_READ(skb, skb_iif))
		return 0;

	head = BPF_CORE_READ(skb, head);
	nh = head + BPF_CORE_READ(skb, network_header);
	proto = bpf_ntohs(BPF_CORE_READ(skb, protocol));

	if (proto == ETH_P_IP) {
		if (bpf_probe_read_kernel(ip, 20, nh) || (ip[0] >> 4) != 4)
			return 0;
		if ((ip[6] & 0x1f) || ip[7])
			return 0;	/* not the first fragment: no port to read */
		l4proto = ip[9];
		l4off = (ip[0] & 0xf) * 4;
		key.family = AF_INET;
		__builtin_memcpy(key.raddr, ip + 12, 4);
		__builtin_memcpy(laddr, ip + 16, 4);
	} else if (proto == ETH_P_IPV6) {
		if (bpf_probe_read_kernel(ip, 40, nh) || (ip[0] >> 4) != 6)
			return 0;
		l4proto = ip[6];	/* extension headers: not handled */
		l4off = 40;
		key.family = AF_INET6;
		__builtin_memcpy(key.raddr, ip + 8, 16);
		__builtin_memcpy(laddr, ip + 24, 16);
	} else {
		return 0;
	}

	if (l4proto == IPPROTO_TCP) {
		if (bpf_probe_read_kernel(l4, 14, nh + l4off))
			return 0;
		if ((l4[13] & (TCP_FLAG_SYN_BIT | TCP_FLAG_ACK_BIT | TCP_FLAG_RST_BIT)) != TCP_FLAG_SYN_BIT)
			return 0;
	} else if (l4proto == IPPROTO_UDP) {
		if (bpf_probe_read_kernel(l4, 8, nh + l4off))
			return 0;
	} else {
		return 0;
	}
	sport = (__u16)l4[0] << 8 | l4[1];
	dport = (__u16)l4[2] << 8 | l4[3];
	if (!dport)
		return 0;
	/* UDP that looks like an answer, not a question: sent to a port from
	 * the client range, or from a well-known port to an unprivileged one */
	if (l4proto == IPPROTO_UDP &&
	    ((dport >= eph_lo && dport <= eph_hi) || (sport < 1024 && dport >= 1024)))
		return 0;
	key.proto = l4proto;

	now = bpf_ktime_get_ns();
	v = bpf_map_lookup_elem(&blocked, &key);
	if (!v) {
		fresh.first_ns = now;
		__builtin_memcpy(fresh.laddr, laddr, sizeof(fresh.laddr));
		bpf_map_update_elem(&blocked, &key, &fresh, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&blocked, &key);
		if (!v)
			return 0;
	}
	v->last_ns = now;
	__sync_fetch_and_add(&v->count, 1);

	/*
	 * Remember the port in the first free slot (0 = free; port 0 was
	 * rejected above). Not locked: two CPUs can at worst record the same
	 * port twice. The index is the loop counter and nothing else, so the
	 * verifier can see it is in bounds however the compiler arranges it.
	 */
	for (i = 0; i < BLOCK_PORTS; i++) {
		__u16 cur = v->ports[i];

		if (cur == dport)
			return 0;
		if (!cur) {
			v->ports[i] = dport;
			v->nports = i + 1;
			return 0;
		}
	}
	v->more = 1;
	return 0;
}

/*
 * Socket filters for userspace's packet sockets. The sockets are SOCK_DGRAM,
 * so the packet starts at the IP header whatever the link type. Returning 0
 * only means "do not copy this packet to the socket".
 */

/* Offset of the transport header if this is an unfragmented packet of
 * protocol `want`, else 0. */
static __always_inline __u32 l4_offset(struct __sk_buff *skb, __u8 want)
{
	__u8 vhl, proto;
	__be16 frag;

	if (bpf_skb_load_bytes(skb, 0, &vhl, sizeof(vhl)))
		return 0;

	if ((vhl >> 4) == 4) {
		if (bpf_skb_load_bytes(skb, 9, &proto, sizeof(proto)) || proto != want)
			return 0;
		/* only the first fragment carries the transport header */
		if (bpf_skb_load_bytes(skb, 6, &frag, sizeof(frag)) || (frag & bpf_htons(0x1fff)))
			return 0;
		return (vhl & 0xf) * 4;
	}
	if ((vhl >> 4) == 6) {
		if (bpf_skb_load_bytes(skb, 6, &proto, sizeof(proto)) || proto != want)
			return 0;
		return 40;
	}
	return 0;
}

/* DNS responses: UDP with source port 53. */
SEC("socket")
int dns_filter(struct __sk_buff *skb)
{
	__u32 l4 = l4_offset(skb, IPPROTO_UDP);
	__be16 sport;

	if (!l4)
		return 0;
	if (bpf_skb_load_bytes(skb, l4, &sport, sizeof(sport)) || sport != bpf_htons(53))
		return 0;
	return skb->len;
}

/* TLS client hellos: TCP payload starting with a handshake record that holds
 * a ClientHello. That is the one packet of a TLS connection that names the
 * server in the clear. */
SEC("socket")
int tls_filter(struct __sk_buff *skb)
{
	__u32 l4 = l4_offset(skb, IPPROTO_TCP);
	__u8 doff, rec[6];

	if (!l4)
		return 0;
	if (bpf_skb_load_bytes(skb, l4 + 12, &doff, sizeof(doff)))
		return 0;
	if (bpf_skb_load_bytes(skb, l4 + (doff >> 4) * 4, rec, sizeof(rec)))
		return 0;
	if (rec[0] != 0x16 || rec[1] != 0x03 || rec[5] != 0x01)
		return 0;
	return skb->len;
}
