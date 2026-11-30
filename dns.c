// SPDX-License-Identifier: GPL-2.0
/*
 * DNS response parsing and the address -> name cache.
 *
 * Everything parsed here comes straight off the network, so every read is
 * bounds-checked against the packet length and nothing is trusted.
 */
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include "dns.h"

#define NAME_MAX_LEN 254	/* 253 characters + NUL */
#define SLOTS 8192		/* power of two */
#define MAX_JUMPS 16		/* compression pointers followed per name */

#define TYPE_A 1
#define TYPE_AAAA 28
#define CLASS_IN 1

/*
 * Direct-mapped: an address hashes to one slot and a newer entry simply
 * replaces whatever was there. Bounded memory, no eviction bookkeeping.
 */
struct slot {
	uint8_t family;		/* 0 = empty */
	uint8_t addr[16];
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

static struct slot *slot_for(int family, const uint8_t key[16])
{
	uint32_t h = 2166136261u ^ (uint32_t)family;	/* FNV-1a */

	for (int i = 0; i < 16; i++)
		h = (h ^ key[i]) * 16777619u;
	return &cache[h & (SLOTS - 1)];
}

void dns_remember(int family, const uint8_t *addr, const char *name)
{
	uint8_t key[16];
	struct slot *s;

	family = canon(family, addr, key);
	if (!family)
		return;
	s = slot_for(family, key);
	s->family = (uint8_t)family;
	memcpy(s->addr, key, sizeof(s->addr));
	strncpy(s->name, name, sizeof(s->name) - 1);
	s->name[sizeof(s->name) - 1] = '\0';
}

const char *dns_lookup(int family, const uint8_t *addr)
{
	uint8_t key[16];
	struct slot *s;

	family = canon(family, addr, key);
	if (!family)
		return NULL;
	s = slot_for(family, key);
	if (s->family != family || memcmp(s->addr, key, sizeof(key)))
		return NULL;
	return s->name;
}

/*
 * Decode the (possibly compressed) name at *pos into `out` as dotted text.
 * On success *pos is left just past the name as it appears at its original
 * position. Returns 0 on malformed input.
 */
static int read_name(const uint8_t *m, size_t n, size_t *pos, char *out, size_t outlen)
{
	size_t p = *pos, o = 0;
	int jumps = 0, jumped = 0;

	for (;;) {
		uint8_t len;

		if (p >= n)
			return 0;
		len = m[p];

		if ((len & 0xc0) == 0xc0) {		/* compression pointer */
			if (p + 1 >= n || ++jumps > MAX_JUMPS)
				return 0;
			if (!jumped)
				*pos = p + 2;
			jumped = 1;
			p = (size_t)(len & 0x3f) << 8 | m[p + 1];
			continue;
		}
		if (len & 0xc0)				/* reserved label types */
			return 0;
		p++;
		if (len == 0)
			break;
		if (len > n - p)
			return 0;
		if (o + len + 2 > outlen)		/* label + '.' + NUL */
			return 0;
		if (o)
			out[o++] = '.';
		for (uint8_t i = 0; i < len; i++) {
			uint8_t c = m[p + i];

			/* names end up in logs: printable ASCII only */
			out[o++] = (c > 0x20 && c < 0x7f) ? (char)c : '?';
		}
		p += len;
	}
	if (!jumped)
		*pos = p;
	out[o] = '\0';
	return o > 0;		/* the root name tells us nothing */
}

/* Step over a name without decoding it. Returns 0 on malformed input. */
static int skip_name(const uint8_t *m, size_t n, size_t *pos)
{
	size_t p = *pos;

	for (;;) {
		uint8_t len;

		if (p >= n)
			return 0;
		len = m[p];
		if ((len & 0xc0) == 0xc0) {
			if (p + 1 >= n)
				return 0;
			*pos = p + 2;
			return 1;
		}
		if (len & 0xc0)
			return 0;
		p++;
		if (len == 0) {
			*pos = p;
			return 1;
		}
		if (len > n - p)
			return 0;
		p += len;
	}
}

static void parse_response(const uint8_t *m, size_t n)
{
	char name[NAME_MAX_LEN];
	uint16_t flags, answers;
	size_t pos = 12;

	if (n < 12)
		return;
	flags = be16(m + 2);
	if (!(flags & 0x8000) || (flags & 0x000f))	/* a response, without error */
		return;
	if (be16(m + 4) != 1)				/* exactly one question */
		return;
	answers = be16(m + 6);

	/* Answers are filed under the name the application asked for, which
	 * is more useful than wherever a CNAME chain ends up. */
	if (!read_name(m, n, &pos, name, sizeof(name)))
		return;
	if (n - pos < 4)
		return;
	pos += 4;					/* QTYPE, QCLASS */

	for (uint16_t i = 0; i < answers; i++) {
		uint16_t type, class, rdlen;

		if (!skip_name(m, n, &pos))
			return;
		if (n - pos < 10)
			return;
		type = be16(m + pos);
		class = be16(m + pos + 2);
		rdlen = be16(m + pos + 8);
		pos += 10;
		if (rdlen > n - pos)
			return;

		if (class == CLASS_IN && type == TYPE_A && rdlen == 4)
			dns_remember(AF_INET, m + pos, name);
		else if (class == CLASS_IN && type == TYPE_AAAA && rdlen == 16)
			dns_remember(AF_INET6, m + pos, name);
		pos += rdlen;
	}
}

void dns_learn(const uint8_t *pkt, size_t len)
{
	size_t l4, payload;
	uint16_t udp_len;

	if (len < 1)
		return;

	if ((pkt[0] >> 4) == 4) {
		l4 = (size_t)(pkt[0] & 0x0f) * 4;
		if (l4 < 20 || len < l4)
			return;
		if (pkt[9] != IPPROTO_UDP || (be16(pkt + 6) & 0x1fff))
			return;
	} else if ((pkt[0] >> 4) == 6) {
		l4 = 40;
		if (len < l4 || pkt[6] != IPPROTO_UDP)
			return;
	} else {
		return;
	}

	if (len - l4 < 8 || be16(pkt + l4) != 53)
		return;
	payload = len - l4 - 8;
	udp_len = be16(pkt + l4 + 4);
	if (udp_len >= 8 && (size_t)(udp_len - 8) < payload)
		payload = udp_len - 8;		/* ignore link-layer padding */

	parse_response(pkt + l4 + 8, payload);
}
