/* SPDX-License-Identifier: GPL-2.0 */
/* Shared between the BPF program and the userspace loader. */
#ifndef CONNTRACE_H
#define CONNTRACE_H

#define COMM_LEN 16
#define UDP_FLOWS_MAX 65536
#define BLOCKED_MAX 16384
#define BLOCK_PORTS 16		/* distinct ports remembered per blocked source */
#define EXE_DEPTH 16		/* path components walked up from an executable */
#define EXE_COMP 48		/* bytes kept of each, including the NUL */

/* First byte of every record the BPF side hands to userspace. */
enum event_type {
	EV_CONNECT = 1,		/* outbound TCP connection established */
	EV_ACCEPT,		/* inbound TCP connection accepted */
	EV_CLOSE,		/* TCP connection closed (carries bytes + duration) */
	EV_CONNECT_FAIL,	/* outbound TCP connect never established */
	EV_UDP_SEND,		/* new UDP flow, we sent the first datagram */
	EV_UDP_RECV,		/* new UDP flow, the peer sent the first datagram */
	EV_UDP_END,		/* UDP flow went idle (carries bytes + packets + duration) */
	EV_UPDATE,		/* still open: totals so far (same fields as CLOSE/UDP_END) */
	EV_EXISTING,		/* TCP connection that was open before tracing started */
	EV_LISTEN,		/* TCP socket listening / UDP socket bound to a chosen port */
	EV_LISTEN_STOP,		/* ... and closed again */
	EV_PROC = 100,		/* struct ct_proc_event, not struct event */
};

enum event_dir {
	DIR_OUT = 0,
	DIR_IN = 1,
};

struct event {
	__u8 type;		/* enum event_type */
	__u8 proto;		/* IPPROTO_TCP / IPPROTO_UDP */
	__u8 dir;		/* enum event_dir */
	__u8 pad0;
	__u32 pid;
	__u64 duration_ns;	/* CLOSE/UDP_END/UPDATE: lifetime, CONNECT_FAIL: time trying */
	__u64 bytes_tx;		/* CLOSE, UDP_END, UPDATE: payload bytes sent */
	__u64 bytes_rx;		/* CLOSE, UDP_END, UPDATE: payload bytes received */
	__u64 pkts_tx;		/* UDP only */
	__u64 pkts_rx;		/* UDP only */
	__u64 cgroup_id;	/* cgroup v2 id of the owning process */
	__u64 proc_start;	/* start time of the owning process: with pid, names one
				 * process even after the pid is reused (see ct_proc_event) */
	__u32 uid;
	__s32 err;		/* CONNECT_FAIL: socket errno (0 = aborted locally) */
	__u32 retrans;		/* TCP CLOSE/UPDATE: segments retransmitted */
	__u32 rtt_us;		/* TCP CLOSE/UPDATE: smoothed round-trip time */
	__u16 family;		/* AF_INET / AF_INET6 */
	__u16 lport;		/* host byte order */
	__u16 rport;		/* host byte order */
	__u16 pad1;
	__u8 laddr[16];		/* IPv4 uses the first 4 bytes */
	__u8 raddr[16];
	char comm[COMM_LEN];	/* process (thread group leader) name */
};

/*
 * Sent once per process, before the first event that names it: what the
 * events themselves have no room for. The executable's path is stored as it
 * is discovered, walking up from the file: slot 0 holds the file name, later
 * slots its parent directories ("curl", "bin", "usr"). A slot is left empty
 * where the walk crossed a mount point. Userspace turns that back into
 * /usr/bin/curl. Fixed slots, because an offset that depends on the lengths
 * found so far makes the loop too expensive for older BPF verifiers.
 */
struct ct_proc_event {
	__u8 type;		/* EV_PROC */
	__u8 exe_truncated;	/* the walk ran out of slots before reaching the root */
	__u16 pad0;
	__u32 pid;
	__u64 start_ns;
	__u32 ppid;
	__u32 pad1;
	char pcomm[COMM_LEN];	/* parent's name */
	char exe[EXE_DEPTH * EXE_COMP];
};

/* What the socket walker (iter/task_file) does on a pass; see conntrace.bpf.c. */
enum walk_mode {
	WALK_OFF = 0,
	WALK_LISTEN,		/* report sockets that are already listening */
	WALK_ADOPT,		/* start tracking TCP connections that are already open */
	WALK_UPDATE,		/* report progress of long-lived connections */
	WALK_FINAL,		/* at shutdown: report every open connection's totals */
};

/*
 * A UDP flow is one socket talking to one remote address. Flows live in the
 * `udp_flows` BPF map; userspace reads the totals and removes idle flows.
 * Map keys and values are laid out without implicit padding (the BPF verifier
 * requires every byte of a map key/value to be initialised).
 */
struct udp_key {
	__u64 cookie;		/* socket cookie: unique per socket, never reused */
	__u8 raddr[16];		/* IPv4 uses the first 4 bytes */
	__u16 rport;		/* host byte order */
	__u16 family;
	__u32 pad;
};

struct udp_flow {
	__u64 first_ns;		/* CLOCK_MONOTONIC */
	__u64 last_ns;
	__u64 tx_bytes;
	__u64 rx_bytes;
	__u64 tx_pkts;
	__u64 rx_pkts;
	__u64 cgroup_id;
	__u64 proc_start;
	__u32 pid;
	__u32 uid;
	__u8 laddr[16];
	char comm[COMM_LEN];
	__u16 lport;
	__u8 dir;		/* who sent first */
	__u8 pad[5];
};

/*
 * A UDP socket bound to a port its owner chose, kept in the `udp_binds` map
 * from bind() until the socket is destroyed. Plenty of these live for a
 * moment (a resolver picking a source port for one query), so the LISTEN
 * event is held back: userspace emits `ev` once the socket has survived for
 * a couple of seconds and sets `reported`, and only then does its
 * destruction produce a LISTEN_STOP.
 */
struct udp_bind {
	struct event ev;	/* the EV_LISTEN to emit */
	__u64 bound_ns;
	__u8 reported;
	__u8 pad[7];
};

/*
 * Inbound packets that tried to start something and reached no process:
 * nothing was listening on the port, or the firewall dropped them. Counted
 * per remote address in the `blocked` map so that a port scan is one record.
 */
enum block_reason {
	BLOCK_CLOSED_PORT = 1,	/* no socket was listening */
	BLOCK_FIREWALL = 2,	/* dropped by netfilter (nftables/iptables) */
};

struct block_key {
	__u8 raddr[16];
	__u16 family;
	__u8 proto;
	__u8 reason;		/* enum block_reason */
	__u32 pad;
};

struct block_val {
	__u64 first_ns;
	__u64 last_ns;
	__u64 count;
	__u8 laddr[16];		/* destination of the first packet */
	__u16 ports[BLOCK_PORTS];	/* distinct destination ports, host byte order */
	__u16 nports;
	__u8 more;		/* more distinct ports than fit in `ports` */
	__u8 pad[5];
};

_Static_assert(sizeof(struct udp_key) == 32, "udp_key must have no padding");
_Static_assert(sizeof(struct udp_flow) == 112, "udp_flow must have no padding");
_Static_assert(sizeof(struct udp_bind) == 152, "udp_bind must have no padding");
_Static_assert(sizeof(struct block_key) == 24, "block_key must have no padding");
_Static_assert(sizeof(struct block_val) == 80, "block_val must have no padding");
_Static_assert(sizeof(struct event) == 136, "event layout changed");
_Static_assert(sizeof(struct ct_proc_event) == 808, "proc_event layout changed");

#endif /* CONNTRACE_H */
