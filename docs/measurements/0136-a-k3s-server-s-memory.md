# 0136 -- A k3s server's memory

**Date:** 2026-12-20
**Question:** How much memory does a k3s server with embedded etcd take,
as a member of a cluster of three with no workload, and what does a
member's start take? What is the least a member's requirements record
([decision 0148](../decisions/0148-k3s-the-cluster-of-a-site.md), Q-505)
carries for k3s beside the system's gibibyte?
**Answer:** **At most 669 MiB, at the founder's first start; a member that
joins, under 400 MiB.** The founder founds etcd, writes every manifest and
certificate of the control plane and starts the API server, the controller
manager, the scheduler and the kubelet while it is the cluster alone: its
unit's peak was 611 MiB in one run and 669 MiB in the next. The two
members that joined peaked at 367 MiB and 397 MiB. The requirements record
carries the highest peak and a quarter of a gibibyte beside it, in quarters
of a gibibyte: **1 GiB for k3s at the least**, 2 GiB with the system's --
k3s's own figure for a server -- and twice that recommended. A cluster of
three booted with exactly that held every claim, k3s's
peak among them, before one member was stopped and while it was gone.

---

## Input

**The software.** k3s v1.37.4+k3s1 (etcd 3.7.4, Go 1.26.12), the binary
the module pins by its SHA-256; the image as `atomos build` makes it for a
member of a site's cluster: the cluster's authorities laid down by
`atomos-node`, the API server at TLS 1.3, audit to the journal, Pod
Security's restricted level, flannel over WireGuard, and none of k3s's
bundled components (Traefik, the service load balancer, local storage, the
metrics server, CoreDNS, the Helm controller and its Gateway API chart).
No image is pulled, so no pod runs: what is measured is the control plane,
etcd, containerd and the kubelet, every process of k3s's unit.

**The project.** `crates/atomos-cli/data/machines/cluster/`: one site,
`lab`, whose cluster is `node1`, `node2` and `node3` on one network, each a
QEMU machine with two processors and an encrypted ZFS pool whose early-key
dataset holds `/var/lib/rancher/k3s`. `node1` is the founder.

**The measure.** The claim `k3s:memory` (`memory-peak` of `atomos-testd`):
the cgroup v2 file `memory.peak` of `system.slice/k3s.service`, the most
memory the unit's processes held together since the unit started --
anonymous memory, the page cache it caused and kernel memory charged to it.

## Hardware

The Azure build VMs `atomos-build5` (64 virtual cores of an AMD EPYC 9V45,
251 GiB) for runs 3 and 5 and `atomos-build6` (16 virtual cores of the same
processor, 62 GiB) for run 4; Debian 13's kernel 6.12 on the hosts and in
the guests. Each guest two virtual processors and the memory its
requirements record gave it: 3,290 MiB in runs 3 and 4 (the kernel's own
count of run 4's), while the record carried 2 GiB for k3s, provisionally;
a gibibyte less in run 5, with the record's 1 GiB.

## Method

`cargo test --locked -p atomos-cli --features qemu --test qemu --
a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone`,
run [as a QEMU test is run](README.md#running-a-records-commands):
`atomos test` builds the three machines, boots `node1` with the other two
beside it on one switch, asks every claim of
`node1`'s, then stops `node2` where it is (QMP `stop`) for a minute and asks
every claim again. Each member runs `atomos-testd`, which answers its own
claims; the peaks of `node2` and `node3` come from their serial consoles,
which the test keeps where a run fails, the founder's from `node1`'s.

## Raw numbers

| Run | Member | Peak (bytes) | Peak | Asked at (guest seconds) |
| --- | --- | ---: | ---: | ---: |
| 3 | `node1`, founder | 640,462,848 | 611 MiB | about 40 |
| 4 | `node1`, founder | 701,128,704 | 669 MiB | 42.8 |
| 4 | `node2`, joined | 415,432,704 | 397 MiB | 96.2 |
| 4 | `node3`, joined | 384,540,672 | 367 MiB | 96.0 |
| 5 | `node1`, founder, both rounds | at most 1,073,741,824 | the claim held at 1 GiB | -- |

Run 4's second round is not a number of k3s's: the test's switch then sent
every port's frames from one thread each, and once the stopped member's
socket was full, the thread forwarding to it waited, and with it every
frame `node1` sent to `node3`. etcd lost its quorum, k3s restarted, and its
peak began anew (196 MiB). The switch since queues each port's frames
apart (`crates/atomos-cli/src/testing/switch.rs`); run 5, with it, held
every claim in both rounds. A passing run keeps no serial console, so run
5's peaks are known by the bound they held, not by their value.

In every run the founder's k3s reached its peak while it founded: before
the others joined, with every manifest and certificate written and every
controller's first list of the API server's objects made. The joining
members took a snapshot of etcd over the network instead, and stayed
under 400 MiB.

> **Amended 2026-12-25** (foldtrain4, the coordinator's ruling of
> 2026-12-25): the requirements count k3s as every other built part, by
> its measured memory (`atomos_config::requirements::K3S`, decision 0240's
> model): the highest peak, 669 MiB (701,128,704 bytes), and a quarter
> beside it in whole MiB, **836 MiB at the least** where this measurement
> rounded to 1 GiB -- k3s itself, before anyone's applications: the
> control plane and etcd, no pod running. The least a member's record
> carries falls by 188 MiB. `k3s:memory` holds every booted cluster to
> that share, so a figure too low shows in `atomos test`, not at a
> person's. The recommended level stays 2 GiB and four processors for k3s,
> for the workloads a cluster runs, which nothing here measures (M5.9).

## What follows

- **The least, 1 GiB for k3s:** 669 MiB and a quarter of a gibibyte is
  925 MiB, in quarters of a gibibyte 1 GiB. With the system's gibibyte a
  member needs 2 GiB, the figure k3s gives for a server with embedded
  etcd. The record's recommended level is twice that, 2 GiB for k3s and 4
  processors, for the workloads a cluster runs -- which, with no image yet
  pulled (M5.9), nothing here measures.
- **The claim holds every boot to it:** `k3s:memory` fails a machine whose
  k3s took more than the least its record says, so a release of k3s that
  needs more is seen in `atomos test` before it is shipped.
- **Open:** the peak under a workload, and over a long run (etcd's
  compaction and defragmentation, the API server's caches as objects
  grow), are measured with the cluster's first workloads (M5.9).
