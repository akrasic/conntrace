/* SPDX-License-Identifier: GPL-2.0 */
/* Server names taken from TLS client hellos seen on the wire. */
#ifndef CONNTRACE_TLS_H
#define CONNTRACE_TLS_H

#include <stddef.h>
#include <stdint.h>

/*
 * Feed one IP packet (starting at the IPv4/IPv6 header). If it is a TCP
 * segment that starts a TLS ClientHello carrying a server name, the name is
 * remembered for that connection, and for the destination address in the
 * DNS cache (see dns.h). Anything else, or anything malformed, is ignored.
 */
void tls_learn(const uint8_t *pkt, size_t len);

/*
 * Name the client asked for on the TCP connection from local port `lport` to
 * `raddr`:`rport`, or NULL. `family` is AF_INET (4 address bytes) or AF_INET6
 * (16); v4-mapped IPv6 is treated as IPv4.
 */
const char *tls_lookup(int family, const uint8_t *raddr, uint16_t lport, uint16_t rport);

#endif /* CONNTRACE_TLS_H */
