// SPDX-License-Identifier: GPL-2.0
/*
 * TLS ClientHello parsing: just enough to find the server_name extension.
 *
 * Everything parsed here comes straight off the network, so every read is
 * bounds-checked against the packet length and nothing is trusted. A hello
 * that continues in a later segment is read as far as this packet goes.
 */
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "dns.h"
#include "tls.h"

#define NAME_MAX_LEN 254	/* 253 characters + NUL */
#define SLOTS 4096		/* power of two */

/* Direct-mapped, like the DNS cache: a newer connection simply replaces
 * whatever hashed to the same slot. */
struct slot {
	uint8_t family;		/* 0 = empty */
	uint8_t addr[16];
	uint16_t lport, rport;
	char name[NAME_MAX_LEN];
};

static struct slot cache[SLOTS];

static uint16_t be16(const uint8_t *p)
{
	return (uint16_t)(p[0] << 8 | p[1]);
}

/* Reduce (family, addr) to a canonical 16-byte key; returns the family used. */
static int canon(int family, const uint8_t *addr, uint8_t key[16])
{
	static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

	memset(key, 0, 16);
	if (family == AF_INET) {
		memcpy(key, addr, 4);
		return AF_INET;
	}
	if (family == AF_INET6) {
		if (!memcmp(addr, mapped, sizeof(mapped))) {
			memcpy(key, addr + 12, 4);
			return AF_INET;
		}
		memcpy(key, addr, 16);
		return AF_INET6;
	}
	return 0;
}

static struct slot *slot_for(int family, const uint8_t key[16], uint16_t lport, uint16_t rport)
{
	uint32_t h = 2166136261u ^ (uint32_t)family;	/* FNV-1a */

	for (int i = 0; i < 16; i++)
		h = (h ^ key[i]) * 16777619u;
	h = (h ^ (lport & 0xff)) * 16777619u;
	h = (h ^ (lport >> 8)) * 16777619u;
	h = (h ^ (rport & 0xff)) * 16777619u;
	h = (h ^ (rport >> 8)) * 16777619u;
	return &cache[h & (SLOTS - 1)];
}

const char *tls_lookup(int family, const uint8_t *raddr, uint16_t lport, uint16_t rport)
{
	uint8_t key[16];
	struct slot *s;

	family = canon(family, raddr, key);
	if (!family)
		return NULL;
	s = slot_for(family, key, lport, rport);
	if (s->family != family || s->lport != lport || s->rport != rport ||
	    memcmp(s->addr, key, sizeof(key)))
		return NULL;
	return s->name;
}

/*
 * A server name ends up in logs and is matched against DNS names, so accept
 * only what a hostname can contain. Writes the lower-cased name to `out`
 * (NAME_MAX_LEN bytes). Returns 0 if it is not a plausible hostname.
 */
static int copy_hostname(const uint8_t *p, size_t n, char *out)
{
	if (n == 0 || n >= NAME_MAX_LEN)
		return 0;
	for (size_t i = 0; i < n; i++) {
		uint8_t c = p[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		      c == '-' || c == '.' || c == '_'))
			return 0;
		out[i] = (char)c;
	}
	out[n] = '\0';
	return 1;
}

/* `m` is TCP payload. Returns 1 and fills `name` if it holds a server name. */
static int parse_hello(const uint8_t *m, size_t n, char *name)
{
	size_t pos, end, ext_end;

	/* record: type 22 (handshake), version 3.x, length */
	if (n < 9 || m[0] != 0x16 || m[1] != 0x03)
		return 0;
	end = 5 + (size_t)be16(m + 3);
	if (end > n)
		end = n;		/* the rest is in a later segment */
	/* handshake: type 1 (ClientHello), 24-bit length */
	if (m[5] != 0x01)
		return 0;
	pos = 9;

	if (end < pos + 2 + 32 + 1)	/* version, random, session id length */
		return 0;
	pos += 2 + 32;
	if ((size_t)m[pos] > end - pos - 1)
		return 0;
	pos += 1 + m[pos];		/* session id */

	if (end - pos < 2 || (size_t)be16(m + pos) > end - pos - 2)
		return 0;
	pos += 2 + be16(m + pos);	/* cipher suites */

	if (end - pos < 1 || (size_t)m[pos] > end - pos - 1)
		return 0;
	pos += 1 + m[pos];		/* compression methods */

	if (end - pos < 2)
		return 0;
	ext_end = pos + 2 + be16(m + pos);
	if (ext_end > end)
		ext_end = end;
	pos += 2;

	while (ext_end - pos >= 4) {
		uint16_t type = be16(m + pos);
		size_t len = be16(m + pos + 2);

		pos += 4;
		if (len > ext_end - pos)
			return 0;	/* cut off by the end of the packet */
		if (type == 0) {
			/* server_name: list length, then (type 0, length, name) */
			if (len < 5 || m[pos + 2] != 0)
				return 0;
			if ((size_t)be16(m + pos + 3) > len - 5)
				return 0;
			return copy_hostname(m + pos + 5, be16(m + pos + 3), name);
		}
		pos += len;
	}
	return 0;
}

void tls_learn(const uint8_t *pkt, size_t len)
{
	char name[NAME_MAX_LEN];
	const uint8_t *dst;
	uint8_t key[16];
	struct slot *s;
	size_t l4, doff;
	int family;

	if (len < 1)
		return;

	if ((pkt[0] >> 4) == 4) {
		l4 = (size_t)(pkt[0] & 0x0f) * 4;
		if (l4 < 20 || len < l4)
			return;
		if (pkt[9] != IPPROTO_TCP || (be16(pkt + 6) & 0x1fff))
			return;
		family = AF_INET;
		dst = pkt + 16;
	} else if ((pkt[0] >> 4) == 6) {
		l4 = 40;
		if (len < l4 || pkt[6] != IPPROTO_TCP)
			return;
		family = AF_INET6;
		dst = pkt + 24;
	} else {
		return;
	}

	if (len - l4 < 20)
		return;
	doff = (size_t)(pkt[l4 + 12] >> 4) * 4;
	if (doff < 20 || doff > len - l4)
		return;
	if (!parse_hello(pkt + l4 + doff, len - l4 - doff, name))
		return;

	dns_remember(family, dst, name);

	family = canon(family, dst, key);
	s = slot_for(family, key, be16(pkt + l4), be16(pkt + l4 + 2));
	s->family = (uint8_t)family;
	memcpy(s->addr, key, sizeof(s->addr));
	s->lport = be16(pkt + l4);
	s->rport = be16(pkt + l4 + 2);
	memcpy(s->name, name, sizeof(s->name));
}
