# 0589 -- Listening sockets held by systemd: a SO_REUSEPORT group from one socket unit, a restart, and a closed member

**Date:** 2026-12-31
**By:** the study servinglayers, for
[decision 0458](../decisions/0458-the-serving-layers-each-stands-once.md)
(points 2 and 8); recorded by the block servinglayersrecord.
**Question:** Can systemd hand a program a whole `SO_REUSEPORT` group of
TCP or UDP listening sockets from one socket unit, which the program then
needs no right to bind? What happens to a TCP connection made while a
service restarts, when systemd holds its socket and when the service binds
its own? What happens to connections waiting on a member of a group the
program bound itself, when it closes that member? Can an unprivileged
service steer datagrams among the members systemd handed it by a classic
BPF program?
**Answer:** **Yes to the first and the last; a restart behind systemd's
socket lost nothing, a restart of a service that binds its own lost 55 of
800.** One socket unit saying its address four times with `ReusePort=yes`
handed four distinct sockets of one group, in `LISTEN_FDS` order, and 400
connections spread 102/104/102/92 over them; without `ReusePort=yes` the
socket unit failed with `Address already in use`. Under one client at
about 100 exchanges a second, a restart of a service whose socket systemd
held answered 800 of 800, the slowest after 0.561 s; the same service
binding its own socket answered 745 and was refused 55. Closing one of two
members of a self-bound group with 200 connections waiting reset 95 of
them (`net.ipv4.tcp_migrate_req` 0, the kernel's default; 1: none). A
classic BPF program the service attached through member 0 sent each of 100
datagrams to the member its first byte named.

## Input

A Python server and client written for the study (`lab.py`, the study's
throwaway, kept outside the repository and never committed; nothing of the
repository ran), driven by two shell scripts (`lab.sh`, `lab2.sh`), all on
the loopback. The server modes: `fds` lists the sockets handed (`fstat`
inode, `getsockname`, `SO_REUSEPORT`, `SO_ACCEPTCONN`) and counts the
connections each accepts for some seconds; `serve STARTUP SECONDS` takes
the handed sockets, sleeps `STARTUP` (its own start) and answers every
connection with `ok\n`; `servebind PORT STARTUP SECONDS` does the same on
a socket it binds itself after the sleep (`SO_REUSEADDR`, backlog 4096);
`udpgroup` attaches `ldb [0]; ret a` (`SO_ATTACH_REUSEPORT_CBPF`) through
member 0 and counts the first bytes each member receives. The client
modes: `clients HOST PORT N` makes N exchanges at once; `load HOST PORT
SECONDS RATE OUT` makes one exchange after the other at about `RATE` a
second, each a new connection read for `ok\n` with a 3 s timeout, and
records each outcome; `migrate PORT N` binds two members of a group itself
(backlog 4096), connects N clients without accepting, closes the first
member, accepts what the second holds and reads each client's outcome.

Every unit was a transient user unit (`systemd-run --user`), stopped by
its exact name at the end; nothing was installed and nothing kept.

## Hardware

- **Run 1:** atomos-build5, a build VM of 64 virtual processors, at a load
  of 0.04 a processor at the start and 0.03 at the end; Debian 13,
  systemd 257 (257.13-1~deb13u1), Linux 6.12.122+deb13-amd64, Python
  3.13.5; `net.ipv4.tcp_migrate_req` 0, `net.core.somaxconn` 4096,
  `net.ipv4.tcp_max_syn_backlog` 4096. vm-run's run
  `atomos-servinglayers-lab-run-20261231T184534-3346427`, 17:45:48 to
  17:46:22 UTC.
- **Run 2:** atomos-build2, a build VM of 64 virtual processors, at a load
  of 1.03 a processor at the start and 0.98 at the end (other lanes'
  work beside it); its versions were not printed by the run. vm-run's
  run
  `atomos-servinglayers-lab-run-20261231T185351-3728283`, 17:54:13 to
  17:54:16 UTC.

The runs printed neither the processor's model nor the memory; other
records give both VMs as 64 virtual processors of an AMD EPYC 9V45 with
251 GiB, and vm-run bounded each run's slice at 256,735,072,256 bytes.
Storage took no part: every socket was on the loopback, and the only files
were the results. No figure here is a speed: each is a count of outcomes,
which the load beside it does not change at these rates.

## Command lines

`~/tcc/atomos-coordination/vm-run.sh <lab directory> -- bash ./lab.sh`
(run 1) and `... -- bash ./lab2.sh` (run 2). Within them, with
`PY="/usr/bin/python3 -I $D/lab.py"` and `U=slab$$`:

```
# L1
systemd-run --user --unit=$U-l1 \
  --socket-property=ListenStream=127.0.0.1:47101 \
  --socket-property=ListenStream=127.0.0.1:47101 \
  --socket-property=ListenStream=127.0.0.1:47101 \
  --socket-property=ListenStream=127.0.0.1:47101 \
  --socket-property=ReusePort=yes \
  $PY fds "$OUT/l1.json" 6
ss -ltnH 'sport = :47101'
$PY clients 127.0.0.1 47101 400 0
# L1b
systemd-run --user --unit=$U-l1b \
  --socket-property=ListenStream=127.0.0.1:47111 \
  --socket-property=ListenStream=127.0.0.1:47111 \
  $PY fds "$OUT/l1b.json" 2
systemctl --user show -p ActiveState,Result $U-l1b.socket
# L3 (an own user and network namespace)
unshare -rn bash -c "ip link set lo up && echo 0 > /proc/sys/net/ipv4/tcp_migrate_req && $PY migrate 47103 200 && echo 1 > /proc/sys/net/ipv4/tcp_migrate_req && $PY migrate 47103 200"
# L4a
systemd-run --user --unit=$U-l4 \
  --socket-property=ListenStream=127.0.0.1:47104 --socket-property=Backlog=4096 \
  $PY serve 0.5 120
$PY load 127.0.0.1 47104 8 100 "$OUT/l4a.json" &   # then, 3 s later:
systemctl --user restart $U-l4.service
# L4b
systemd-run --user --unit=$U-l4b $PY servebind 47105 0.5 120
$PY load 127.0.0.1 47105 8 100 "$OUT/l4b.json" &   # 1.5 s after the start; then, 3 s later:
systemctl --user restart $U-l4b.service
# L2
systemd-run --user --unit=$U-l2 \
  --socket-property=ListenStream=127.0.0.1:47102 --socket-property=Backlog=4096 \
  $PY serve 0 120
$PY load 127.0.0.1 47102 8 100 "$OUT/l2.json" &   # then, 2 s later:
systemd-run --user --unit=$U-l2g -p Sockets=$U-l2.socket --setenv=LAB=green $PY serve 0.5 120
systemctl --user stop $U-l2.service              # 2 s later
# L5 (run 2)
systemd-run --user --unit=$U-l5 \
  --socket-property=ListenDatagram=127.0.0.1:47106 \
  --socket-property=ListenDatagram=127.0.0.1:47106 \
  --socket-property=ListenDatagram=127.0.0.1:47106 \
  --socket-property=ListenDatagram=127.0.0.1:47106 \
  --socket-property=ReusePort=yes \
  $PY udpgroup 47106 "$OUT/l5.json"
ss -lunH 'sport = :47106'
/usr/bin/python3 -I -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'\xfftrigger', ('127.0.0.1', 47106))"
```

Every `systemd-run`, client, restart, stop and the namespace of L3 ran
under `timeout`; `ss`, `systemctl show`, `systemctl reset-failed`, the
trigger of L5, the reading of the results and the journal did not. The
journal of the lab's units was read at the end of each run (`journalctl
--user -o short-monotonic -u ...`). The per-exchange logs of L4a, L4b and
L2 (`l4a.json`, `l4b.json`, `l2.json`: each exchange's start, outcome and
time) stayed on the build VMs and were not kept; only their summaries,
printed by the client, are recorded.

## Results

| Case | What | Result |
|---|---|---|
| L1 | one socket unit, `ListenStream=127.0.0.1:47101` four times, `ReusePort=yes` | four sockets on descriptors 3 to 6, inodes 151452 to 151455, each `SO_REUSEPORT` 1 and `SO_ACCEPTCONN` 1, `LISTEN_FDS` 4, each listed by `ss` with a backlog of 4096; 400 of 400 exchanges answered, accepted 102/104/102/92 on descriptors 3/4/5/6 |
| L1b | the same, twice, without `ReusePort=yes` | the socket unit failed (`Result=resources`); the journal: `Failed to create listening socket (127.0.0.1:47111): Address already in use` -- systemd binds each line on its own and merges nothing |
| L3 | two members of a group the program bound itself, 200 connections waiting, the first member closed | `tcp_migrate_req` 0 (the kernel's default in a namespace): 95 reset, 105 taken by the other member; 1: 200 of 200 taken |
| L4a | a service restarted under one sequential client at about 100 exchanges a second for 8 s, its socket held by systemd, a start of 0.5 s | 800 of 800 answered; the slowest 0.561 s (the connection made in the gap waited out the start); the journal: stopping to started again within 3 ms |
| L4b | the same service binding its own socket (its 0.5 s sleep before `bind`) | 745 answered, 55 refused (the gap times the rate); the slowest answered 0.001 s |
| L2 | a second service inheriting the first's socket unit (`Sockets=`) | not measurable by transient units: `Unknown assignment: Sockets=`. Stopping the first service under load (systemd warns that its socket is still active) made the socket start it again 8 ms later: 800 of 800 answered, the slowest 0.055 s |
| L5 | one socket unit, `ListenDatagram=127.0.0.1:47106` four times, `ReusePort=yes`; the unprivileged service attaches `ldb [0]; ret a` through member 0 | attached; four sockets, inodes 87934286 to 87934289, each `SO_REUSEPORT` 1; the 25 datagrams of each first byte 0, 1, 2 and 3 each reached exactly the member of that index in `LISTEN_FDS` order. The one datagram of first byte 255 on member 0 was the trigger that started the socket-activated service, sent before the program was attached |

## Conclusion

systemd hands a program a whole `SO_REUSEPORT` group, TCP and UDP, which
the program needs no right to bind and can steer by a classic BPF program
(shown for UDP); a TCP connection made while a service restarts behind a
socket systemd holds waits and is served, where one made while a self-bound
service restarts is refused -- bounded by the backlog, which a single
sequential client did not test; a member closed while connections wait
resets them unless `tcp_migrate_req` is set, and with systemd holding every
member no member is closed while the service restarts. Decision 0458 point
2 rests on L1, L4a, L4b and L5, its reasons against a group a program binds
itself on L3.

## Not measured

Steering of TCP by a classic BPF program on a given group (a SYN has no
payload, so L5's key does not carry over; the carrier of decision 0458
point 2, 05-reactorlistening, measures it with the reactor, with a key
from the headers, the index order of TCP members, and a socket bound as
root and handed to another user); two services sharing one socket unit; a
service hitting its start limit; anything off the loopback; concurrent
clients or load beyond 100 exchanges a second; a full backlog.
