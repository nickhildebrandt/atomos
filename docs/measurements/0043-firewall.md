# 0043 — The firewall: a ruleset that does not load, and what forwarding costs

**Date:** 2026-10-17
**Question:** Cutting the firewall to atomos (§12e). What happens on a
machine whose ruleset fails to load at boot, before and after the network is
made to wait for it? What does forwarding through an atomos router cost it,
and what would nftables' flowtable fast path change?
**Answer:** **Before, a router whose ruleset failed to load came up on every
one of its networks with no firewall at all**: NetworkManager started anyway,
the router answered SSH, handed its client an address and a way out, and
every port of every service was open to every network. After, systemd
reports `Dependency failed for NetworkManager.service`, and the router is on
no network: no answer to SSH, no address for the client. A flowtable that names the
router's interfaces is what made the ruleset fail in the first place — on one
boot it failed and on another, of the same flowtable, it loaded: what it names
has to exist when `nftables.service` runs. Forwarding itself costs the router little here: 3.2
Gbit/s across it took 10 to 12 % of its two processors, the same after the
change as before.

---

## Input

Three machines atomos built, wired in a row by QEMU stream sockets:
`fwdclient`, which joins `inside` by DHCP; `fwdrouter`, which runs `inside`
(10.1.0.1/24) and leaves through `outside` as itself (masquerade), as the
office gateway leaves through its uplink; and `fwdserver`, which runs
`outside` (10.2.0.1/24), hands the router its address there, and serves
`iperf3 --server` as a declared service. Each has SSH on a network of its own,
QEMU's user network, for the one account that reads what it holds; the
router's account reads the journal.

The router was built six ways:

| | Code | Ruleset |
| --- | --- | --- |
| `before` | as it was | as the module writes it |
| `flowtable` | as it was | with a flowtable on `inside` and `outside`, every forwarded TCP and UDP flow added to it |
| `before-nowhere` | as it was | with a flowtable on a device that never exists, so that it always fails to load |
| `after` | with the cut | as the module writes it now |
| `after-flowtable` | with the cut | the flowtable of `flowtable` |
| `after-nowhere` | with the cut | the flowtable on a device that never exists |

The flowtables were patches for the measurement only; nothing of them is in
the module. Linux 6.12.113+deb13-amd64, nftables 1.1.3, NetworkManager 1.52,
iperf3 3.18, all Debian 13's.

## Hardware

Each machine two virtual processors (`-cpu host`, KVM) and 2 GiB, on an AMD
Ryzen 7 PRO 8700G host with nothing else running.

## Method

`measure-forward.sh` boots the three machines as snapshots and, once the
client has its way out through the router, runs `iperf3 --client 10.2.0.1`
from the client for 20 seconds: three times as fast as it goes, three times at
400 Mbit/s. Around each run it reads the router's `/proc/stat` and reports
what share of its two processors was busy, and how much of that in soft
interrupts — where forwarding is done. It also asks the router whether
`nftables.service` is active, the size of its connection-tracking table, and
what systemd says NetworkManager requires and starts after.

`measure-broken.sh` boots the three, waits two minutes, and asks: does the
router answer SSH, what did the client get on `inside`, and what did the
router's console say about its firewall and its network.

## Raw numbers

```
forwarding, client -> router (masquerade) -> server, TCP, 20 s each
                    as fast as it goes                  at 400 Mbit/s
before   3204, 3207, 3195 Mbit/s; busy 11.5, 12.0, 12.1 %   400; busy 0.5, 0.3, 0.6 %
after    3237, 3237, 3206 Mbit/s; busy 11.6, 11.4, 10.4 %   400; busy 0.6, 0.5, 0.6 %
(busy: share of the router's two processors, nearly all of it soft interrupts)

the router, after: nftables.service active; conntrack table 65536 entries, 45 in use
                   NetworkManager.service Requires=dbus.socket nftables.service
                                          After=sysinit.target nftables.service

a ruleset that does not load
flowtable        [FAILED] Failed to start nftables.service
                 Started NetworkManager.service; the router on inside, outside and admin;
                 every iperf3 run: "unable to connect to server", the replies untranslated
after-flowtable  [  OK  ] Finished nftables.service  (on this boot the flowtable loaded)
before-nowhere   nft: /etc/nftables.conf:8:15-23: Error: Could not process rule:
                      No such file or directory
                         devices = { "nowhere" };
                 [FAILED] Failed to start nftables.service
                 Started NetworkManager.service
                 the router answers SSH; inside 10.1.0.1/24, outside 10.2.0.100/24
                 the client: inside 10.1.0.100/24, default via 10.1.0.1
after-nowhere    [FAILED] Failed to start nftables.service
                 [DEPEND] Dependency failed for NetworkManager.service
                 the router: SSH times out
                 the client: inside UP, no address, no route through it
```

## What the numbers say

**A firewall that is always on has to be on before anything else is.**
`nftables.service` runs before the network as Debian ships it, but nothing
ties the two together: when the ruleset failed, NetworkManager brought every
network up regardless, and the router served, routed and listened with
nothing in front of it — a fail-open. Making NetworkManager require the
firewall's unit, and start after it, turns the same failure into a machine on
no network: unreachable until somebody looks, which is what a firewall that
is always on means.

**A flowtable that names devices is a ruleset that may not load.** nftables
on Linux 6.12 refuses a flowtable on a device that does not exist — "No such
file or directory", at the device's name — and so the whole ruleset with it.
Whether `inside` and `outside` existed by the time `nftables.service` ran
depended on the boot: one failed, another loaded. A VLAN, a bond or a PPPoE session, which NetworkManager makes
later still, would never be there. That, and that a flow in the fast path
leaves the forward chain behind with every limit in it, is Q-155.

**Forwarding is not the bottleneck here.** 3.2 Gbit/s is what QEMU's socket
wire between two machines carries; the router spent a tenth of its processors
on it, and almost nothing at 400 Mbit/s, where the network stack's offloads
hand it a few large segments rather than many small packets. What a fast path
would save, it would save on hardware with small packets and a slower
processor than this, which the measurement does not have.

**The connection table holds 65,536 connections**, the kernel's default for
this memory: shared by every client of every network the router forwards
for. Q-156.

## Conclusion

- **The networks wait for the firewall, and do not come up without it**:
  `Requires=` and `After=nftables.service` on NetworkManager, in a drop-in of
  the firewall module's, wherever a machine has a network.
- **The loopback's addresses come from the loopback alone**: `ip saddr
  127.0.0.0/8 drop` after `iif lo accept` — CIS's anti-spoofing rule. Linux
  drops such a packet by itself while `route_localnet` is off; this measurement
  does not send one, and the module's `nft --check` oracle holds the rule.
- **No fast path for now** (Q-155), and **no ceiling on a client's forwarded
  connections yet** (Q-156): both asked, with what this measurement found.
