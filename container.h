/* SPDX-License-Identifier: GPL-2.0 */
/* Container names for cgroup paths, asked from the container runtime. */
#ifndef CONNTRACE_CONTAINER_H
#define CONNTRACE_CONTAINER_H

/*
 * If `cgroup` (a cgroup path) belongs to a Docker or Podman container, return
 * the container's name, else NULL. The runtime is asked once per container
 * over its local socket and the answer is cached; if it cannot be reached the
 * question is repeated no more than every 30 seconds.
 */
const char *container_name(const char *cgroup);

#endif /* CONNTRACE_CONTAINER_H */
