/* SPDX-License-Identifier: GPL-2.0 */
/* Address -> hostname cache, filled from DNS responses seen on the wire. */
#ifndef CONNTRACE_DNS_H
#define CONNTRACE_DNS_H

#include <stddef.h>
#include <stdint.h>

/*
 * Feed one IP packet (starting at the IPv4/IPv6 header). If it is a UDP DNS
 * response, every A/AAAA answer is remembered under the name that was asked
 * for. Anything else, or anything malformed, is ignored.
 */
void dns_learn(const uint8_t *pkt, size_t len);

/* Remember `name` for an address learnt some other way (see tls.c). */
void dns_remember(int family, const uint8_t *addr, const char *name);

/*
 * Name most recently resolved to this address, or NULL. `family` is AF_INET
 * (4 address bytes) or AF_INET6 (16); v4-mapped IPv6 is treated as IPv4.
 */
const char *dns_lookup(int family, const uint8_t *addr);

#endif /* CONNTRACE_DNS_H */
