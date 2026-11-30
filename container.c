// SPDX-License-Identifier: GPL-2.0
/*
 * Container id -> name, by asking the runtime.
 *
 * A container's cgroup is named after its 64-digit id. The name people know
 * it by lives in the runtime, so ask over the runtime's API socket: one small
 * HTTP request per new container, with short timeouts so that a stuck daemon
 * cannot hold up logging.
 */
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "container.h"

#ifndef DOCKER_SOCK
#define DOCKER_SOCK "/run/docker.sock"
#endif
#ifndef PODMAN_SOCK
#define PODMAN_SOCK "/run/podman/podman.sock"
#endif

#define ID_LEN 64
#define NAME_LEN 128
#define CACHE 256
#define RETRY_SECS 30
#define IO_TIMEOUT_MS 400

struct entry {
	char id[ID_LEN + 1];
	char name[NAME_LEN];	/* "" = not known */
	time_t asked;
	unsigned long used;
};

static struct entry cache[CACHE];
static unsigned long tick;

static time_t mono_secs(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

static bool is_hex_id(const char *s)
{
	for (int i = 0; i < ID_LEN; i++)
		if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
			return false;
	return true;
}

/* Find "<prefix><64 hex digits>" in the path. Returns the id or NULL. */
static const char *find_id(const char *path, const char *prefix)
{
	size_t plen = strlen(prefix);

	for (const char *p = strstr(path, prefix); p; p = strstr(p + 1, prefix))
		if (is_hex_id(p + plen))
			return p + plen;
	return NULL;
}

/*
 * GET the container list filtered to one id and pull the first name out of
 * the reply. The reply is JSON; "Names":["/ can only occur as that key (a
 * quote inside a JSON string is escaped), so there is no need to parse it.
 */
static bool ask(const char *sock_path, const char *id, char *name)
{
	static const char marker[] = "\"Names\":[\"";
	struct timeval tv = { .tv_usec = IO_TIMEOUT_MS * 1000 };
	struct sockaddr_un sun = { .sun_family = AF_UNIX };
	char req[256], buf[16384];
	size_t have = 0;
	bool ok = false;
	char *p, *end;
	int fd, n;

	if (strlen(sock_path) >= sizeof(sun.sun_path))
		return false;
	strcpy(sun.sun_path, sock_path);

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return false;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)))
		goto out;

	/* filters={"id":["<id>"]}, URL-encoded. HTTP/1.0: reply is not chunked. */
	n = snprintf(req, sizeof(req),
		     "GET /containers/json?all=1&filters=%%7B%%22id%%22%%3A%%5B%%22%.64s%%22%%5D%%7D HTTP/1.0\r\n"
		     "Host: localhost\r\n\r\n", id);
	if (send(fd, req, n, MSG_NOSIGNAL) != n)
		goto out;

	while (have < sizeof(buf) - 1) {
		ssize_t r = recv(fd, buf + have, sizeof(buf) - 1 - have, 0);

		if (r <= 0)
			break;
		have += r;
		buf[have] = '\0';
		if (strstr(buf, marker) && strchr(strstr(buf, marker) + sizeof(marker) - 1, '"'))
			break;		/* the name has arrived */
	}
	buf[have] = '\0';

	if (strncmp(buf, "HTTP/1.", 7) || !strstr(buf, " 200 "))
		goto out;
	p = strstr(buf, marker);
	if (!p)
		goto out;
	p += sizeof(marker) - 1;
	if (*p == '/')
		p++;
	end = strchr(p, '"');
	if (!end || end == p || (size_t)(end - p) >= NAME_LEN)
		goto out;
	/* names are [a-zA-Z0-9_.-]; refuse anything else rather than log it */
	for (const char *c = p; c < end; c++)
		if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') ||
		      (*c >= '0' && *c <= '9') || *c == '_' || *c == '.' || *c == '-'))
			goto out;
	memcpy(name, p, end - p);
	name[end - p] = '\0';
	ok = true;
out:
	close(fd);
	return ok;
}

const char *container_name(const char *cgroup)
{
	const char *sock = DOCKER_SOCK, *id;
	struct entry *e = NULL, *victim = &cache[0];
	time_t now;

	if (!cgroup)
		return NULL;
	id = find_id(cgroup, "docker-");		/* systemd cgroup driver */
	if (!id)
		id = find_id(cgroup, "docker/");	/* cgroupfs driver */
	if (!id) {
		id = find_id(cgroup, "libpod-");
		sock = PODMAN_SOCK;
	}
	if (!id)
		return NULL;

	for (int i = 0; i < CACHE; i++) {
		if (cache[i].id[0] && !memcmp(cache[i].id, id, ID_LEN)) {
			e = &cache[i];
			break;
		}
		if (cache[i].used < victim->used)
			victim = &cache[i];
	}

	now = mono_secs();
	if (!e) {
		e = victim;		/* least recently used */
		memcpy(e->id, id, ID_LEN);
		e->id[ID_LEN] = '\0';
		e->name[0] = '\0';
		e->asked = 0;
	}
	e->used = ++tick;
	if (!e->name[0] && (!e->asked || now - e->asked >= RETRY_SECS)) {
		e->asked = now ? now : 1;
		if (!ask(sock, e->id, e->name))
			e->name[0] = '\0';
	}
	return e->name[0] ? e->name : NULL;
}
