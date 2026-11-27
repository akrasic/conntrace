/* SPDX-License-Identifier: GPL-2.0 */
/* Shared between the BPF program and the userspace loader. */
#ifndef CONNTRACE_H
#define CONNTRACE_H

#define COMM_LEN 16
#define UDP_FLOWS_MAX 65536

enum event_type {
	EV_CONNECT = 1,		/* outbound TCP connection established */
	EV_ACCEPT,		/* inbound TCP connection accepted */
	EV_CLOSE,		/* TCP connection closed (carries bytes + duration) */
	EV_CONNECT_FAIL,	/* outbound TCP connect never established */
	EV_UDP_SEND,		/* new UDP flow, we sent the first datagram */
	EV_UDP_RECV,		/* new UDP flow, the peer sent the first datagram */
	EV_UDP_END,		/* UDP flow went idle (carries bytes + packets + duration) */
};

enum event_dir {
	DIR_OUT = 0,
	DIR_IN = 1,
};

struct event {
	__u64 duration_ns;	/* CLOSE/UDP_END: lifetime, CONNECT_FAIL: time trying */
	__u64 bytes_tx;		/* CLOSE and UDP_END: payload bytes sent */
	__u64 bytes_rx;		/* CLOSE and UDP_END: payload bytes received */
	__u64 pkts_tx;		/* UDP_END only */
	__u64 pkts_rx;		/* UDP_END only */
	__u64 cgroup_id;	/* cgroup v2 id of the owning process */
	__u32 pid;
	__u32 uid;
	__s32 err;		/* CONNECT_FAIL: socket errno (0 = aborted locally) */
	__u16 family;		/* AF_INET / AF_INET6 */
	__u16 lport;		/* host byte order */
	__u16 rport;		/* host byte order */
	__u8 type;		/* enum event_type */
	__u8 proto;		/* IPPROTO_TCP / IPPROTO_UDP */
	__u8 dir;		/* enum event_dir */
	__u8 laddr[16];		/* IPv4 uses the first 4 bytes */
	__u8 raddr[16];
	char comm[COMM_LEN];	/* process (thread group leader) name */
};

/*
 * A UDP flow is one socket talking to one remote address. Flows live in the
 * `udp_flows` BPF map; userspace reads the totals and removes idle flows.
 * Both structs are laid out without implicit padding (the BPF verifier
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
	__u32 pid;
	__u32 uid;
	__u8 laddr[16];
	char comm[COMM_LEN];
	__u16 lport;
	__u8 dir;		/* who sent first */
	__u8 pad[5];
};

_Static_assert(sizeof(struct udp_key) == 32, "udp_key must have no padding");
_Static_assert(sizeof(struct udp_flow) == 104, "udp_flow must have no padding");

#endif /* CONNTRACE_H */
