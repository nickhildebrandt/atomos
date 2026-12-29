# 0532 -- A bond's taking of a card as sysfs shows it, and `After=` across a forced restart

**Date:** 2026-12-29
**Question:** The router's QEMU test on develop 921fb0daf43 failed its
boot's assessment: `atomos-ingress@private` had started while the bond
`private` took its second card, judged only the first, and took away the
entry the second card's own unit had made (decision 0086, amended
2026-12-29). A network's unit decided which of its entries were a card
unit's by reading, in sysfs, which card the bond holds (`master`,
`lower_<card>`), which card a socket is (`address`,
`bonding_slave/perm_hwaddr`) and which card a bond is taking
(`bonding_slave` made, `perm_hwaddr` not yet). In which order does Linux
6.12 make those files, and can a run that reads them one at a time meet a
state no single moment had? And, for the boot's assessment ordered after
the cards' units: does a unit ordered `After=` a oneshot whose run ends
with its forced-restart status (75, `RestartForceExitStatus=`) wait for
the oneshot's later success on systemd 257?
**Answer:** The kernel makes the card's `bonding_slave` first, then gives
the card the bond's address, then links it (`lower_<card>` on the bond,
`master` on the card), and writes `bonding_slave/perm_hwaddr` last. No
moment shows the bond's address on a card without its `bonding_slave`,
but a reader of several files sees one step's file and the next step's:
8 of the 400 takings were read in a state of mixed steps even within one
reader's five reads. So no decision may rest on reading the taking: a
network's unit now asks only what stays through it, a card's device and
index. Systemd 257 ends the start job at a forced-restart status: the
unit ordered after it started 52 ms after the first run ended 75, and
did not wait for the success 1.5 s later.

---

## Input and hardware

- **The taking:** a bond `b0` of mode 802.3ad (the router's) with one
  card `c1` already its own, and a second card `c2`, each one end of a
  pair of virtual wire (`veth`) with the addresses `52:54:00:00:01:02`
  and `52:54:00:00:01:03`, the router's; `c2` set down and taken by
  `ip link set c2 master b0` 400 times, let go after each
  (`nomaster`). Inside `unshare -rnm` -- a user, network and mount
  namespace of the run's own, sysfs mounted anew for it.
- **The order of a unit's start:** two transient units of the user's
  manager: `ir-card`, a oneshot that stays active, `Restart=no`,
  `RestartForceExitStatus=75`, `RestartSec=500ms`,
  `StartLimitIntervalSec=0`, that ends 75 until its third run; and
  `ir-assess`, a oneshot `After=ir-card.service`, started 0.1 s after it.
- **Hardware:** `atomos-build19`, AMD EPYC 9V45 96-Core Processor, 64
  processors, 251 GiB, Linux 6.12.122+deb13-cloud-amd64, systemd 257
  (257.13-1~deb13u1), through `vm-run.sh` as the lane's slot user, no
  root.

## Command lines

The taking, the script below as `enslave_states.py`, run with 400
takings:

```
S="$(cat enslave_states.py)"
vm-run.sh <worktree> -- unshare -rnm sh -c \
  'mount -t sysfs sysfs /sys && exec python3 -I -c "$0" 400' "$S"
```

```python
# Measures the states of /sys/class/net/<card> a bond's taking passes
# through, as a reader polling sysfs sees them. Run inside
# `unshare -rnm` with sysfs mounted anew for the namespace.
import os, subprocess, sys, threading, time
N = int(sys.argv[1]) if len(sys.argv) > 1 else 300
def ip(*a):
    subprocess.run(["ip", *a], check=True)
def rd(p):
    try:
        with open(p) as f: return f.read().strip()
    except OSError: return None
ip("link","add","b0","type","bond","mode","802.3ad")
for i in (1,2):
    ip("link","add",f"c{i}","address",f"52:54:00:00:01:0{i+1}","type","veth","peer","name",f"p{i}")
    ip("link","set",f"p{i}","up")
ip("link","set","c1","down"); ip("link","set","c1","master","b0"); ip("link","set","b0","up")
bond_addr = rd("/sys/class/net/b0/address")
print("bond address", bond_addr, "kernel", os.uname().release)
S="/sys/class/net/c2"
def state():
    a = rd(S+"/address")
    return (
        "own" if a=="52:54:00:00:01:03" else ("bond's" if a==bond_addr else a),
        os.path.isdir(S+"/bonding_slave"),
        os.path.exists(S+"/bonding_slave/perm_hwaddr"),
        os.path.lexists(S+"/master"),
        os.path.lexists("/sys/class/net/b0/lower_c2"),
    )
seen = {}
orders = {}
for n in range(N):
    stop = threading.Event(); trace=[]
    def watch():
        last=None
        while not stop.is_set():
            s=state()
            if s!=last: trace.append(s); last=s
    t=threading.Thread(target=watch); t.start()
    time.sleep(0.002)
    ip("link","set","c2","down"); ip("link","set","c2","master","b0")
    time.sleep(0.002); stop.set(); t.join()
    for s in trace: seen[s]=seen.get(s,0)+1
    key=" -> ".join(map(str,trace)); orders[key]=orders.get(key,0)+1
    ip("link","set","c2","nomaster")
print("fields: address, bonding_slave dir, perm_hwaddr, master link, bond's lower_ link")
for s,c in sorted(seen.items(), key=lambda x:-x[1]): print(c, s)
print("sequences:")
for k,c in sorted(orders.items(), key=lambda x:-x[1]): print(c, k)
```

The reader thread reads `c2`'s files in the order of `state()` --
`address`, `bonding_slave` (a directory), `bonding_slave/perm_hwaddr`,
`master`, the bond's `lower_c2` -- as fast as it can, and records a state
each time the tuple differs from the one before; a taking's sequence is
the states it recorded between the 2 ms before `ip link set c2 master b0`
and the 2 ms after it.

The unit's order, the script below as `restart_order.sh`:

```
S="$(cat restart_order.sh)"
vm-run.sh <worktree> -- bash -c "$S"
```

```bash
# Does a unit ordered After= a oneshot that ends with a forced-restart
# status wait for the oneshot's later success? (systemd user manager)
d=$(mktemp -d /srv/work/slots/$(id -un)/ir.XXXXXX 2>/dev/null || mktemp -d)
systemctl --user --version | head -1
systemd-run --user --no-block --unit=ir-card -p Type=oneshot -p RemainAfterExit=yes \
  -p Restart=no -p RestartForceExitStatus=75 -p RestartSec=500ms -p StartLimitIntervalSec=0 \
  /bin/sh -c "echo run \$(date +%s.%N) >> $d/card; [ \$(wc -l < $d/card) -ge 4 ] || exit 75"
sleep 0.1
systemd-run --user --no-block --unit=ir-assess -p Type=oneshot -p After=ir-card.service \
  /bin/sh -c "echo assess \$(date +%s.%N) >> $d/card"
sleep 0.3; systemctl --user list-jobs --no-pager | head
sleep 4
cat $d/card
systemctl --user show -p ActiveState -p NRestarts ir-card.service
systemctl --user stop ir-card.service ir-assess.service 2>/dev/null; systemctl --user reset-failed ir-card.service ir-assess.service 2>/dev/null
rm -f $d/card; rmdir $d
```

## Raw numbers

The states read, and in how many of the 400 takings each was read:

| State read | Takings |
|---|---|
| `own`, none of the taking's files | 400 |
| `bond's`, every file | 400 |
| `bond's`, `bonding_slave` alone | 364 |
| `bond's`, `bonding_slave`, `master`, `lower_c2` | 312 |
| `own`, `bonding_slave` alone | 133 |
| `bond's`, `bonding_slave`, `lower_c2` | 42 |
| `own`, `master`, `lower_c2` | 3 |
| `own`, `lower_c2` | 2 |
| `own`, every file | 2 |
| `own`, `perm_hwaddr`, `master`, `lower_c2` | 1 |
| `bond's`, `bonding_slave`, `master` | 1 |

The commonest sequences: 198 takings read `own` and nothing, then the
bond's address and `bonding_slave`, then linked, then everything; 99 read
`bonding_slave` with the card's own address before the address changed;
25 read `lower_c2` before `master`; 23 and 7 read the change in fewer
steps. No taking read the bond's address on a card without
`bonding_slave`. The eight reads whose files belong to no single step --
`master` or `lower_c2` or `perm_hwaddr` with `bonding_slave` absent or
the card's own address -- are reads that spanned steps: the reader read
`address` and `bonding_slave` before the kernel's steps and the rest
after them.

The unit's order: `ir-card` ran at 069.570, ended 75; `ir-assess` ran at
069.622, 52 ms later; `ir-card` ran again at 070.348 and 071.097, active
after two restarts (`NRestarts=2`). `systemctl --user list-jobs`, 0.3 s
after the starts: no jobs running.

## Conclusion

- The steps of `bond_enslave` as sysfs shows them, on Linux 6.12: the
  card's `bonding_slave`; the bond's address on the card; `lower_<card>`
  and `master` (`lower_` first in 42 of the 43 takings that told them
  apart); `bonding_slave/perm_hwaddr` last. The kernel's source says the
  same (`drivers/net/bonding/bond_main.c` of Debian's `linux-source-6.12`
  on the same host): `bond_alloc_slave` adds the `bonding_slave` object
  (`bond_kobj_init`, `kobject_init_and_add`), then `dev_set_mac_address`
  gives the card the bond's address, `bond_master_upper_dev_link` links
  it, and `bond_sysfs_slave_add` writes the files of `bonding_slave`,
  `perm_hwaddr` among them, last.
- A program that judges a card by several of these files reads a state of
  two steps whenever its reads straddle one: the network's unit of the
  red read the card as no bond's card (`lower_` not there yet) and, a few
  reads later, as a card no socket finds and no bond is taking
  (`perm_hwaddr` there, so not "taking"), and took its entry away. This
  run's reader saw such mixed states in 8 of 400 takings within five
  reads; the network's unit reads far more files over a longer run.
- Hence decision 0086 as amended 2026-12-29: a network's unit on a bond
  whose cards have units leaves its entries on every card there -- an
  interface with a device beneath it, which a taking does not change --
  and asks nothing a taking moves.
- The boot's assessment ordered `After=` the cards' units waits for each
  card's start queued with it, and for no start of the card's that is
  still to come after a run that found no card: it cannot be held by a
  card's unit that keeps restarting.
