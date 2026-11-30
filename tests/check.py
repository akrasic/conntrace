#!/usr/bin/env python3
"""Check the log that tests/init.c made conntrace write. Usage: check.py VM_LOG"""
import json, re, sys

raw = open(sys.argv[1], errors='replace').read()

def section(tag):
    m = re.search(r'=====BEGIN %s=====\r?\n(.*?)=====END %s=====' % (tag, tag), raw, re.S)
    return [json.loads(l) for l in m.group(1).splitlines() if l.strip().startswith('{')] if m else []

before = section('LOG_BEFORE_ROTATE'); after = section('LOG_AFTER_ROTATE'); evs = before + after
ok = True
m = re.search(r'=====BEGIN KERNEL=====\r?\n(\S+)', raw)
print('kernel', m.group(1) if m else '?')
for line in raw.splitlines():
    if line.startswith('TESTDRIVER FAIL') or 'warning' in line or line.startswith('libbpf'):
        print('   |', line.strip())

def check(name, cond, detail=''):
    global ok
    ok &= bool(cond)
    print(('PASS ' if cond else 'FAIL ') + name + ((' -- ' + str(detail)) if detail and not cond else ''))

def find(**kw): return [e for e in evs if all(e.get(k) == v for k, v in kw.items())]
def one(**kw):
    r = find(**kw)
    return r[0] if len(r) == 1 else None
def pos(e): return evs.index(e) if e in evs else -1

def finish():
    m = re.search(r'conntrace exit status (-?\d+)', raw)
    check('conntrace exited cleanly', m and m.group(1) == '0', m and m.group(0))
    print(f"{len(evs)} events;", 'ALL PASS' if ok else 'SOME FAILED')
    sys.exit(0 if ok else 1)

mode = re.search(r'TESTDRIVER: mode (\w+)', raw)
mode = mode.group(1) if mode else 'full'

if mode == 'text':
    m = re.search(r'=====BEGIN TEXT=====\r?\n(.*?)=====END TEXT=====', raw, re.S)
    print(m.group(1) if m else raw[-3000:])
    sys.exit(0)

if not evs:
    print(raw[-3000:])

if mode == 'many':
    N = 1500
    x = find(event='existing'); u = find(event='update')
    tuples = {(e['lport'], e['rport']) for e in x}
    check('many: every open connection adopted exactly once, both ends', len(x) == 2 * N and len(tuples) == 2 * N and len(find(event='existing', dir='out')) == N, (len(x), len(tuples)))
    check('many: every one gets its totals at shutdown, exactly once', len(u) == 2 * N and {(e['lport'], e['rport']) for e in u} == tuples and all(e['tx_bytes'] + e['rx_bytes'] == 1 for e in u), len(u))
    check('many: the listener is listed once', len(find(event='listen', lport=7100)) == 1)
    check('many: process details survive output-buffer retries', all(e.get('exe') == '/init' for e in evs), [e for e in evs if e.get('exe') != '/init'][:2])
    finish()

if mode == 'minimal':
    check('minimal: TCP still logged', one(event='connect', rport=8080) and one(event='accept', lport=8080) and (one(event='close', dir='out', rport=8080) or {}).get('tx_bytes') == 100)
    check('minimal: no UDP, no blocked, no hostnames, no updates', not [e for e in evs if e['proto'] == 'udp' or e['event'] in ('blocked', 'update') or 'host' in e], [e['event'] for e in evs])
    finish()

# T1 TCP v4
c = one(event='connect', rport=8080); a = one(event='accept', lport=8080)
cc = one(event='close', dir='out', rport=8080); sc = one(event='close', dir='in', lport=8080)
check('T1 connect+accept logged, same 4-tuple', c and a and c['lport'] == a['rport'] and c['lport'] > 0)
check('T1 client close: tx=100 rx=2000, real local port', cc and (cc['tx_bytes'], cc['rx_bytes']) == (100, 2000) and c and cc['lport'] == c['lport'], cc)
check('T1 server close: tx=2000 rx=100, local port 8080', sc and (sc['tx_bytes'], sc['rx_bytes']) == (2000, 100), sc)
# T2 TCP v6
cc = one(event='close', dir='out', rport=8081); sc = one(event='close', dir='in', lport=8081)
check('T2 IPv6 close: 300/5000 both sides, addr ::1', cc and sc and (cc['tx_bytes'], cc['rx_bytes']) == (300, 5000) and (sc['tx_bytes'], sc['rx_bytes']) == (5000, 300) and cc['raddr'] == '::1', (cc, sc))
# T3 refused
f = one(event='connect_fail', rport=9)
check('T3 refused connect: error, process name not thread name, local port set', f and f['error'] == 'Connection refused' and f['comm'] == 'init' and f['lport'] > 0, f)
# T4 DNS
h = one(event='connect', rport=8082)
check('T4 hostname from captured DNS response', h and h.get('host') == 'www.example.com', h)
check('T4 no hostname on unrelated connections', all('host' not in e for e in find(event='connect', rport=8080)))
# T5 UDP
def udp(port, tx, rx):
    cs = one(event='udp_send', rport=port); sr = one(event='udp_recv', lport=port)
    ce = one(event='udp_end', dir='out', rport=port); se = one(event='udp_end', dir='in', lport=port)
    good = cs and sr and ce and se and (ce['tx_bytes'], ce['rx_bytes'], ce['tx_packets'], ce['rx_packets']) == (2 * tx, rx, 2, 1) and (se['tx_bytes'], se['rx_bytes'], se['tx_packets'], se['rx_packets']) == (rx, 2 * tx, 1, 2)
    return good, (ce, se)
for name, port, tx, rx in (('unconnected v4', 5000, 50, 700), ('connected v4', 5001, 60, 800), ('v6', 5002, 70, 900), ('v4 over a v6 socket', 5003, 80, 1000), ('late flow (shutdown flush)', 5009, 11, 22)):
    g, d = udp(port, tx, rx); check(f'T5 UDP {name}: totals on both sides', g, d)
check('T5 v4-over-v6 logged once, as IPv4', len(find(event='udp_send', rport=5003)) == 1 and one(event='udp_send', rport=5003)['raddr'] == '127.0.0.1')
e5 = one(event='udp_end', dir='out', rport=5000); l5 = one(event='udp_send', rport=5009)
check('T8 idle flows reported by the periodic sweep, before shutdown', e5 and l5 and e5 in after and pos(e5) < pos(l5))
# T6 other process
k = one(event='connect', rport=8083)
check('T6 child: uid 1000, own name, own cgroup', k and k['uid'] == 1000 and k['comm'] == 'kidproc' and k.get('cgroup') == '/testgrp', k)
check('T6 parent events are in the root cgroup', c and c.get('cgroup') == '/')
# T7 rotation
check('T7 rotation: pre-HUP events in old file, post-HUP in new', one(event='connect', rport=8083) in before and one(event='connect', rport=8084) in after and not [e for e in before if e.get('rport') == 8084])
check('every TCP close has a non-zero local port', all(e['lport'] > 0 for e in find(event='close')))

# 1: progress of connections that stay open
u = find(event='update', proto='tcp', dir='out', rport=8300); cc = one(event='close', dir='out', rport=8300)
check('1 long TCP connection: one update (500 so far), nothing while unchanged, close says 800',
      len(u) == 1 and u[0]['tx_bytes'] == 500 and cc and cc['tx_bytes'] == 800 and pos(u[0]) < pos(cc) and u[0]['duration_ms'] >= 4000, (u, cc))
u = find(event='update', proto='udp', dir='out', rport=5300); ue = one(event='udp_end', dir='out', rport=5300)
tot = [x['tx_bytes'] for x in u]
check('1 UDP flow that never idles: updates while it changes (growing totals), none after, then the end total',
      1 <= len(u) <= 3 and tot == sorted(set(tot)) and all(x['tx_packets'] * 10 == x['tx_bytes'] for x in u) and ue and ue['tx_bytes'] == 100 and tot[0] < 100, (tot, ue))
u = find(event='update', dir='out', rport=8400)
check('1 connection still open at shutdown: final update with its total, no close',
      len(u) == 1 and u[0]['tx_bytes'] == 123 and not find(event='close', rport=8400), u)
check('1 short connections get no update', not find(event='update', rport=8080) and not find(event='update', lport=8080))

# 2: connections that were open before conntrace started
xo = one(event='existing', dir='out', rport=7100); xi = one(event='existing', dir='in', lport=7100)
check('2 existing connection adopted, both ends, right directions', xo and xi and xo['lport'] == xi['rport'] and xo['comm'] == 'init', (xo, xi))
cc = one(event='close', dir='out', rport=7100); sc = one(event='close', dir='in', lport=7100)
check('2 its close carries the whole connection: 45/60', cc and sc and (cc['tx_bytes'], cc['rx_bytes']) == (45, 60) and (sc['tx_bytes'], sc['rx_bytes']) == (60, 45), (cc, sc))
u = find(event='update', dir='out', rport=7100)
check('2 and it gets progress updates like any other', len(u) >= 1 and u[0]['tx_bytes'] == 40, u)
check('2 nothing else was adopted', len(find(event='existing')) == 2, find(event='existing'))

# 3: listening ports
l = one(event='listen', proto='tcp', lport=7100)
check('3 listener from before start is inventoried, ahead of its connections', l and l['laddr'] == '127.0.0.1' and xo and pos(l) < pos(xo) and 'raddr' not in l, l)
check('3 UDP socket bound before start is inventoried', one(event='listen', proto='udp', lport=7200))
l = one(event='listen', proto='tcp', lport=8080); ls = one(event='listen_stop', proto='tcp', lport=8080)
check('3 new TCP listener and its closing', l and ls and pos(l) < pos(c) < pos(ls) and l['laddr'] == '0.0.0.0', (l, ls))
l = one(event='listen', proto='udp', lport=5300); ls = one(event='listen_stop', proto='udp', lport=5300)
check('3 UDP socket bound to a chosen port and kept: listed once it has lasted, and its closing',
      l and ls and pos(one(event='udp_recv', lport=5300)) < pos(l) < pos(ls) and l['laddr'] == '127.0.0.1', (l, ls))
l = one(event='listen', proto='tcp', lport=8081)
check('3 IPv6 listener', l and l['laddr'] == '::', l)
udp_listen = sorted({e['lport'] for e in evs if e['event'] in ('listen', 'listen_stop') and e['proto'] == 'udp'})
check('3 short-lived and client UDP sockets are not listeners', udp_listen == [5300, 7200], udp_listen)
check('3 pre-start listeners closed later are reported stopped', one(event='listen_stop', proto='tcp', lport=7100) and one(event='listen_stop', proto='udp', lport=7200))

# 4: attempts that reached no process
b = one(event='blocked', proto='tcp', reason='closed_port')
check('4 scan of closed TCP ports is one record: 31 attempts, 16 ports listed, more flagged',
      b and b['attempts'] == 31 and len(b['ports']) == 16 and b['ports'][0] == 9 and b['more_ports'] is True and b['raddr'] == '127.0.0.1', b)
b = one(event='blocked', proto='udp', reason='closed_port')
check('4 datagram to a closed UDP service port; not ones that look like late replies', b and b['ports'] == [7777] and b['attempts'] == 1, find(event='blocked', proto='udp'))
if 'TESTDRIVER: firewall rules loaded' in raw:
    b = one(event='blocked', proto='tcp', reason='firewall'); bu = one(event='blocked', proto='udp', reason='firewall')
    check('4 dropped by the firewall: tcp/7001 and udp/7002', b and bu and b['ports'] == [7001] and bu['ports'] == [7002], find(event='blocked'))
else:
    check('4 firewall rules could be loaded in the VM', False, 'nft or nf_tables missing')
check('4 blocked records are written while running, not only at shutdown', b and pos(b) < pos(one(event='udp_send', rport=5009)))

# 5: container names
k = one(event='connect', rport=8090)
check('5 container name from the runtime API', k and k.get('container') == 'shop-web-1' and '/docker-' in k.get('cgroup', ''), k)
check('5 no container name outside containers', all('container' not in e for e in evs if e.get('rport') != 8090 and e.get('lport') != 8090))
check('5 the runtime was asked once', raw.count('TESTDRIVER: docker API asked') == 1)

# 6: executable and parent
k = one(event='connect', rport=8091)
check('6 executable path across a mount point, parent pid and name', k and k.get('exe') == '/mnt/t/bin/helper' and k.get('ppid') == 1 and k.get('pcomm') == 'init', k)
check('6 the same on its close record', (one(event='close', dir='out', rport=8091) or {}).get('exe') == '/mnt/t/bin/helper')
check('6 other processes keep their own', c and c.get('exe') == '/init' and c.get('ppid') == 0, c)
k = one(event='connect', rport=8083)
check('6 forked child without exec: same executable, parent is init', k and k.get('exe') == '/init' and k.get('ppid') == 1, k)

# 7: names from TLS
cc = one(event='close', dir='out', rport=8443)
check('7 server name from the TLS client hello, lower-cased', cc and cc.get('host') == 'sni.example.org', cc)
k = one(event='connect', rport=8444)
check('7 later connection to that address inherits the name', k and k.get('host') == 'sni.example.org', k)
check('7 TLS name stays off other addresses', 'host' not in (one(event='close', dir='out', rport=8080) or {'host': 1}))

# 8: connection quality
cc = one(event='close', dir='out', rport=8080)
check('8 close carries retransmits and round-trip time', cc and cc.get('retransmits') == 0 and 0 < cc.get('rtt_ms', -1) < 1000, cc)

finish()
