# conntrace

conntrace records every network connection a Linux machine makes or receives,
together with the process responsible for it. It answers the question "what
on this host talks to what?" without packet captures and without touching the
applications.

For each TCP connection and UDP flow it logs who opened it (process,
executable, user, container or systemd unit), where it went (address, port and,
where it can be learned, hostname), and how much data moved. It also logs which
ports the machine listens on and which inbound attempts reached nothing.

It is built on eBPF: small programs loaded into the running kernel observe the
socket layer directly. Nothing is installed in the network path, no traffic is
modified, and the overhead is low enough to leave it running permanently.

conntrace is not related to the kernel's `conntrack` (netfilter connection
tracking). conntrack follows packets through the firewall; conntrace follows
sockets and the processes that own them.

## What it is useful for

- Finding out what a server actually does on the network before writing
  firewall rules for it.
- Seeing which container or service is behind an unexpected connection.
- Keeping an audit trail of outbound connections.
- Spotting port scans and connection attempts to closed or filtered ports.
- Drawing a map of a host's traffic (see [The traffic map](#the-traffic-map)).

## What a record looks like

With `-j`, every event is one JSON object on one line:

```json
{"time":"2026-11-28T10:15:02.114+0000","event":"close","proto":"tcp","dir":"out","pid":4121,"uid":1000,"comm":"curl","exe":"/usr/bin/curl","ppid":3990,"pcomm":"bash","cgroup_id":5120,"cgroup":"/user.slice/user-1000.slice/session-3.scope","laddr":"192.0.2.10","lport":51844,"raddr":"203.0.113.7","rport":443,"host":"example.org","tx_bytes":517,"rx_bytes":6240,"retransmits":0,"rtt_ms":12.480,"duration_ms":231.906}
```

Without `-j` the same information is printed as a table, one line per event.

## Requirements

- Linux 5.8 or newer with BTF (`/sys/kernel/btf/vmlinux` must exist; it does
  on current Debian, Ubuntu, Fedora and Arch kernels). Logging of blocked
  attempts needs 5.17 or newer. Features the kernel cannot support are
  switched off with a warning.
- Root, or the capabilities `CAP_BPF` and `CAP_PERFMON`, plus `CAP_NET_RAW`
  for hostnames.
- To build: clang, libbpf, bpftool, pkg-config and a C compiler.
- For the traffic map: Python 3. No extra modules.

Development and testing so far cover Debian 13 (kernel 6.12, clang 19,
libbpf 1.5) and kernel 7.3 with clang 23. Older kernels are handled in the
code but have not been tried.

## Building

```sh
# Debian / Ubuntu
sudo apt install build-essential pkg-config clang libbpf-dev bpftool

# Arch
sudo pacman -S base-devel clang libbpf bpf

make
```

The result is a single binary, `conntrace`. It is built against the running
kernel's type information but is not tied to that kernel version.

## Running

```sh
sudo ./conntrace                 # table on the terminal
sudo ./conntrace -j              # JSON lines
sudo ./conntrace -j -o out.jsonl # append to a file
```

Common options:

| Option | Effect |
|---|---|
| `-j`, `--json` | one JSON object per line instead of a table |
| `-o FILE` | append to FILE instead of writing to stdout |
| `-i SECS` | how often to report connections that stay open (default 300, 0 = only at close) |
| `-p PID` | only connections owned by this process |
| `-L` | skip loopback traffic |
| `--port LIST`, `--exclude-port LIST` | keep or skip by local or remote port |
| `--uid LIST`, `--exclude-uid LIST` | keep or skip by numeric user ID |
| `-U` | TCP only |
| `-B` | no records for blocked attempts |
| `-N` | no hostnames at all |
| `--no-sni` | hostnames from DNS only, not from TLS handshakes |
| `-C` | do not ask Docker or Podman for container names |

`conntrace --help` lists everything.

### As a service

```sh
sudo make install
sudo systemctl enable --now conntrace
```

This installs the binary and `conntrace-map` to `/usr/local/bin`, a systemd
unit, and a logrotate rule (`sudo make uninstall` removes them). The service
writes JSON to
`/var/log/conntrace/conntrace.jsonl`, rotated daily and kept for 14 days. It
runs with only the three capabilities listed above and a read-only view of the
rest of the system.

### As a Debian package

```sh
make deb
```

This writes `conntrace_<version>_<arch>.deb` to `dist/`. On Debian or Ubuntu
it builds directly and needs the build dependencies (`sudo apt build-dep .`).
On any other system it builds inside a Debian 13 container and needs only
Docker. `DEB_IMAGE=debian:forky make deb` targets another release.

```sh
sudo apt install ./dist/conntrace_*.deb
```

The package installs to `/usr/bin` and enables and starts the service.
`apt remove conntrace` stops and removes it; `apt purge conntrace` also
deletes the logs. The version number is the first line of `debian/changelog`.

A machine that already has a `make install` copy should run
`sudo systemctl stop conntrace && sudo make uninstall` first: the unit file
that `make install` places in `/etc/systemd/system` would otherwise take
precedence over the packaged one.

## The log

### Events

| `event` | Meaning |
|---|---|
| `connect` | an outbound TCP connection was established |
| `accept` | an inbound TCP connection was accepted |
| `close` | a TCP connection ended; carries bytes, duration, retransmits and round-trip time |
| `connect_fail` | an outbound TCP connection never got established; carries the error |
| `existing` | a TCP connection that was already open when conntrace started |
| `update` | a connection or flow is still open; carries the totals so far |
| `udp_send`, `udp_recv` | a new UDP flow, named after who sent the first datagram |
| `udp_end` | a UDP flow went quiet for 30 seconds; carries bytes, packets and duration |
| `listen`, `listen_stop` | a process started or stopped listening on a port |
| `blocked` | inbound packets that reached no process |

A UDP flow is one socket talking to one remote address.

### Fields

| Field | Meaning |
|---|---|
| `time` | when the event happened, local time with UTC offset |
| `proto`, `dir` | `tcp` or `udp`; `out` if this host started it, `in` otherwise |
| `pid`, `uid`, `comm` | the owning process, its user ID and its name |
| `exe` | path of its executable |
| `ppid`, `pcomm` | its parent process |
| `cgroup`, `cgroup_id` | its control group, which names the systemd unit or container |
| `container` | container name, when Docker or Podman knows the process |
| `laddr`, `lport` | local address and port |
| `raddr`, `rport` | remote address and port |
| `host` | hostname of the remote address, when one was seen |
| `tx_bytes`, `rx_bytes` | payload bytes sent and received |
| `tx_packets`, `rx_packets` | datagrams, UDP only |
| `retransmits`, `rtt_ms` | retransmitted segments and smoothed round-trip time, TCP only |
| `duration_ms` | how long the connection or flow has lasted |
| `errno`, `error` | why a `connect_fail` failed |

Fields that do not apply to an event are left out.

### Blocked attempts

A `blocked` record summarises packets from one remote address that tried to
start something and were not delivered: either nothing was listening
(`"reason":"closed_port"`) or the firewall dropped them
(`"reason":"firewall"`). Attempts are counted per source, so a port scan
becomes one record rather than thousands:

```json
{"time":"2026-11-28T00:46:07.628+0000","event":"blocked","reason":"closed_port","proto":"udp","dir":"in","laddr":"192.0.2.10","raddr":"198.51.100.23","attempts":1,"ports":[7777],"more_ports":false,"duration_ms":0.000}
```

### Hostnames

conntrace does not perform lookups of its own. It watches the DNS answers the
machine receives and the server names in outgoing TLS handshakes, and uses
those to label addresses. A name is therefore the one the application actually
asked for, and an address nobody looked up has no name.

## The traffic map

`conntrace-map` turns a log into one self-contained HTML page that opens in
any browser:

```sh
conntrace-map                          # default log, writes conntrace-map.html
conntrace-map --since 24h -o today.html
conntrace-map /var/log/conntrace/conntrace.jsonl* -o all.html
```

The host sits in the middle with its containers, services and processes.
Peers that connect in are on the left; destinations it connects out to are on
the right. Remote addresses are grouped by network and port, so a thousand
HTTPS peers are one node. Line width follows the amount of data. Selecting a
node or a line shows the details behind it.

The script only reads the log, so it can run on a different machine from the
one being traced: anything with Python 3 will do, a Mac included.
`conntrace-map --help` lists the options.

## How it works

The kernel side attaches to a handful of stable points in the socket layer:
TCP state changes, `accept`, the UDP send and receive paths, `bind`, process
`exec`, and the point where the kernel discards a packet. Events are passed to
the userspace program through a ring buffer; UDP flows and blocked attempts
are aggregated in kernel maps and collected periodically. At startup a kernel
iterator walks all open sockets once, so listeners and connections that
already exist are picked up as well.

The userspace side resolves control groups to paths, asks the container
runtime for names, keeps the hostname cache, and writes the output.

## Limitations

- Only TCP and UDP over IPv4 and IPv6. ICMP, raw sockets and traffic the host
  merely forwards are not recorded.
- A hostname learned from a TLS handshake arrives after the `connect` record
  has been written. It appears on that connection's `update` and `close`
  records and on later connections to the same address.
- For `existing` connections the direction is inferred from whether a local
  listener owns the port, and the duration counts from when conntrace
  started.
- A UDP `listen` is reported only after the socket has stayed bound for a
  couple of seconds, so that short-lived sockets do not flood the log.
- Blocked attempts are not logged when tracing a single process with `-p`.
- For a process inside a container, `exe` is the path as seen inside that
  container.
- Under very heavy load the kernel buffer can fill. conntrace then prints a
  warning with the number of events lost rather than slowing the system down.

The log shows which programs contact which hosts. It should be treated with
the same care as any other audit log.

## Tests

`make check` boots a throwaway virtual machine, runs conntrace in it against
known traffic, and checks every record it produces. It needs QEMU with KVM and
no root access. `tests/run.sh debian` does the same with Debian 13's kernel
and toolchain, and needs Docker to build with them. See the comments at the
top of `tests/run.sh` for the other modes.

## Licence

Copyright (C) 2026 Antun Krasic.

conntrace is free software, released under the GNU General Public License,
version 2. The full text is in [LICENSE](LICENSE). It comes with no warranty.
