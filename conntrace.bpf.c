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
 * dns_filter is a socket filter for a packet socket owned by userspace. It
 * only selects which packets userspace gets a copy of (DNS responses, used to
 * put names on addresses); it cannot drop or alter traffic.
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

char LICENSE[] SEC("license") = "GPL";

/* Set by userspace before load. 0 = all processes. */
const volatile __u32 target_pid = 0;

/* Events lost because the ring buffer was full. */
__u64 dropped = 0;

struct conn_info {
	__u64 start_ns;
	__u64 cgroup_id;
	__u32 pid;
	__u32 uid;
	char comm[COMM_LEN];
	__u8 outbound;
	__u8 reported;		/* a CONNECT/ACCEPT event was emitted */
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

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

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

/*
 * `lport` overrides the socket's local port when non-zero. By the time a
 * socket reaches TCP_CLOSE the kernel has already released its port and
 * zeroed skc_num, so the state hook passes bound_port() instead.
 */
static __always_inline void emit_tcp(__u8 type, struct sock *sk,
				     const struct conn_info *ci, __u64 now, __u16 lport)
{
	struct event *e = reserve_event();
	__u16 family;

	if (!e)
		return;

	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	e->type = type;
	e->proto = IPPROTO_TCP;
	e->dir = ci->outbound ? DIR_OUT : DIR_IN;
	e->family = family;
	e->pid = ci->pid;
	e->uid = ci->uid;
	e->cgroup_id = ci->cgroup_id;
	__builtin_memcpy(e->comm, ci->comm, COMM_LEN);
	fill_local(e, sk, family);
	fill_remote(e, sk, family);
	if (lport)
		e->lport = lport;

	if (type == EV_CLOSE) {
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
	} else if (type == EV_CONNECT_FAIL) {
		e->err = BPF_CORE_READ(sk, sk_err);
		e->duration_ns = now - ci->start_ns;
	}

	bpf_ringbuf_submit(e, 0);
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

/* Only valid in process context (connect(), accept(), sendmsg()). */
static __always_inline void set_owner(struct conn_info *ci)
{
	ci->pid = bpf_get_current_pid_tgid() >> 32;
	ci->uid = (__u32)bpf_get_current_uid_gid();
	ci->cgroup_id = bpf_get_current_cgroup_id();
	read_proc_comm(ci->comm);
}

/* Local port as the socket was bound; still set after skc_num is cleared. */
static __always_inline __u16 bound_port(struct sock *sk)
{
	return bpf_ntohs(BPF_CORE_READ((struct inet_sock *)sk, inet_sport));
}

/*
 * Attached as a BTF raw tracepoint (tp_btf), not a classic tracepoint. A
 * classic one is attached through perf_event_open(), which Debian's kernel
 * (perf_event_paranoid=3) refuses without CAP_SYS_ADMIN; tp_btf only needs
 * the bpf() syscall, so CAP_BPF + CAP_PERFMON are enough. As in the UDP
 * hooks, `sk` is only ever read through BPF_CORE_READ().
 */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(on_set_state, struct sock *sk, int oldstate, int newstate)
{
	__u64 key = (__u64)sk, now = bpf_ktime_get_ns();
	struct conn_info *ci, fresh = {};

	if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
		return 0;

	if (newstate == TCP_SYN_SENT) {
		/* Inside connect(): current is the connecting process. */
		set_owner(&fresh);
		if (target_pid && fresh.pid != target_pid)
			return 0;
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

	if (target_pid && (bpf_get_current_pid_tgid() >> 32) != target_pid) {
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

static __always_inline bool pid_filtered(void)
{
	return target_pid && (bpf_get_current_pid_tgid() >> 32) != target_pid;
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
 * In the UDP hooks below, `sk` and `msg` are typed kernel pointers that the
 * verifier would let us dereference directly. Don't: always go through
 * BPF_CORE_READ()/bpf_core_read(). These functions read the same value either
 * from a kernel struct or from a sockaddr copied to the stack, and clang is
 * free to merge the two loads into one instruction with a pointer picked at
 * run time. The verifier rejects that ("same insn cannot be used with
 * different pointers"). A helper call cannot be merged with a stack load.
 */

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
			e = reserve_event();
			if (e) {
				e->type = rx ? EV_UDP_RECV : EV_UDP_SEND;
				e->proto = IPPROTO_UDP;
				e->dir = fresh.dir;
				e->family = key->family;
				e->pid = fresh.pid;
				e->uid = fresh.uid;
				e->cgroup_id = fresh.cgroup_id;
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
 * Socket filter for userspace's packet sockets: keep UDP packets with source
 * port 53 (DNS responses), discard everything else. The sockets are
 * SOCK_DGRAM, so the packet starts at the IP header whatever the link type.
 * Returning 0 only means "do not copy this packet to the socket".
 */
SEC("socket")
int dns_filter(struct __sk_buff *skb)
{
	__u8 vhl, proto;
	__be16 frag, sport;
	__u32 l4;

	if (bpf_skb_load_bytes(skb, 0, &vhl, sizeof(vhl)))
		return 0;

	if ((vhl >> 4) == 4) {
		if (bpf_skb_load_bytes(skb, 9, &proto, sizeof(proto)) || proto != IPPROTO_UDP)
			return 0;
		/* only the first fragment carries the UDP header */
		if (bpf_skb_load_bytes(skb, 6, &frag, sizeof(frag)) || (frag & bpf_htons(0x1fff)))
			return 0;
		l4 = (vhl & 0xf) * 4;
	} else if ((vhl >> 4) == 6) {
		if (bpf_skb_load_bytes(skb, 6, &proto, sizeof(proto)) || proto != IPPROTO_UDP)
			return 0;
		l4 = 40;
	} else {
		return 0;
	}

	if (bpf_skb_load_bytes(skb, l4, &sport, sizeof(sport)) || sport != bpf_htons(53))
		return 0;
	return skb->len;
}
