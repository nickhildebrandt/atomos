# 0488 -- k3s's own tasks, and a pod held to its bound

**Date:** 2026-12-28; measured anew 2026-12-29 on the kubelet's
`cgroupfs` driver (below, "With the `cgroupfs` driver")
**Question:** On a member of a site's cluster, k3s and every pod share the
workload's one bound of tasks (decision 0152). How many tasks does k3s
itself hold, and how does that grow with the pods it runs; what does a
pod that starts processes without end take from the other pods and from
k3s with no bound of its own, and with the kubelet's `pod-max-pids` at
half of what the pods' slice holds; and where can a user of the moment,
holding neither the API's token nor containerd's socket, read a pod's
name?
**Answer:** **k3s holds 20 tasks with no pod and 10 more for each pod it
runs -- a shim of containerd's, in k3s's own group -- so its share is to
grow with the pods, as an eighth of the workload's bound does; with each
pod bounded at half of the rest, a fork bomb in one pod is held at its
bound while a second pod and the API server answer, and without the
bound the bomb takes the pods' whole slice and the second pod cannot
start a process.** On the smallest member (2 GiB, the kernel counting
1,980,120 kB), the workload's bound is 1,591 tasks. Before, the kubelet
bounded the pods' slice at all of it (1,591) and set no bound per pod
(`podPidsLimit` -1). With an eighth for k3s (198) and half of the rest
per pod (696), the bomb was refused at 696 tasks (290 refusals in 5 s),
the pods' slice held 704 of its 1,393, a second pod answered three times
of three, and the API server's `/readyz` in 73 ms. With `pod-max-pids=-1`,
the bomb held 1,385 tasks, the pods' slice was full (1,393 of 1,393, 1,980
refusals), and the second pod was refused its one child at every
request. k3s itself held 73 to 90 tasks throughout, below its 198. Since
fix round 1 a pod is bounded at a quarter of the pods' group (348), not
half, and the kubelet runs no more pods (`max-pods`) than k3s's eighth
carries beside its own -- 13 on the smallest member (below,
"Afterwards"); measured anew on the `cgroupfs` driver, the bomb was held
at 348 while the server pod and the API server answered. A
pod's name is in the name of each of its containers' logs under
`/var/log/containers`, which every user may list; `/var/log/pods`, where
the pod's directory carries its name too, is root's alone.

---

## Input and hardware

- **The member.** The image of `pods_asking`'s fixture `resolving-member`,
  a cluster of one, booted under QEMU on a build VM (build5, Linux
  6.12.122 in the guest) at 2 GiB and two processors: `MemTotal`
  1,980,120 kB, `kernel.threads-max` 15,147 then 15,135, `kernel.pid_max`
  4,194,304. `pids.events` counts a refusal in the group whose bound it
  met and in every group above it, and `pids.events.local` and
  `pids.peak` are there (both since 6.12).
- **The pods.** No image reaches a member yet (M5.35, M5.205), so the
  experiment brought its own: one statically linked Rust program
  (`~/tcc/offload-logs/podtasks-experiment/probe.rs`) in a Docker archive
  imported into k3s's containerd (`k3s ctr images import`), also taken as
  the pause image. Each pod runs as user 65534 with every capability
  dropped and no service account token. The program sleeps (`pause`), or
  starts children that sleep until it is refused and goes on asking every
  20 ms (`bomb`), or answers each TCP connection on port 8080 after
  starting one child that ends at once (`serve`).
- **The runs.** A test of `atomos test`'s whose command (the script
  `~/tcc/offload-logs/podtasks-experiment/guest.sh`) imports the image,
  starts three idle pods one after another, then a server pod and a bomb
  pod, waits for the bomb's first refusal and 5 s more, and reads the
  groups' `pids.*`, the kubelet's configuration (`configz` through the API
  server), the server's answers and `/readyz`; then the same with
  `pod-max-pids=-1` added as a drop-in of k3s's configuration and k3s
  started again. Runs: `atomos-podtasks-qemu-20261228T064035-2187521`
  (the tree before the change: k3s alone),
  `atomos-podtasks-qemu-20261228T072131-537124` (the change),
  `atomos-podtasks-qemu-20261228T073956-1814350` (the change with the
  watcher's names from the containers' logs) and
  `atomos-podtasks-qemu-20261228T075653-2905384` (with the watcher
  reaching journald's socket); evidence under `~/tcc/offload-logs/evidence/`. The
  figures of the second and the third run agree within a few tasks; the
  tables give the second's.

## Before: no bound between the pods and k3s

| Read | Value |
|---|---:|
| `workload.slice/pids.max` | 1,591 |
| `workload-kubepods.slice/pids.max` | 1,591 |
| `podPidsLimit` | -1 |
| `systemReserved.pid` | 13,556 |
| `kubeReserved.pid` | -- |
| `k3s.service` `pids.current`, `pids.peak` | 21, 27 |

The kubelet kept the base's tasks (`system-reserved`) and none of k3s's,
so the pods' slice held the whole of the workload's bound, k3s's 21
included: the pods together could take every task k3s's Go runtime would
start a thread with, and one pod all of them.

## What k3s holds

| After k3s's start | `k3s.service` tasks | of which |
|---|---:|---|
| no pod | 20 (peak 26) | `k3s-server` 12, `containerd` 8 |
| one idle pod | 34 | |
| two | 43 | |
| three | 53 | `k3s-server` 13, `containerd` 9, three `containerd-shim` 10 each |
| five, a bomb at its bound among them | 73 (peak 82) | |
| five, a bomb unbounded | 78 (peak 90) | |

Each pod's shim (`containerd-shim-runc-v2`, a Go program) runs in k3s's
group, not the pod's, and holds 10 tasks; the pod's own group held 2 when
idle (its pause and its program). What k3s holds is about 20 and 10 per
pod: it grows with the pods the member runs, and the pods a member runs
grow with its memory, as the workload's bound does. An eighth of the
bound covers 17 pods on the smallest member (198, k3s's peak of 26 and 17
times 10 below it), 39 on 4 GiB and more than the kubelet's own most pods, 110, from 16 GiB (2,621).
A count measured here would have run short with the pods, and a count
per processor -- the Go runtime starts its threads by the processors --
is a second rule beside the bound's; the share is the one rule.

## With the bound

The kubelet, from `atomos-node cluster-join`'s drop-in, read by
`configz`: `podPidsLimit` 696, `kubeReserved` `{"memory":"876609536",
"pid":"198"}` (the `pid` from the drop-in added to the `memory` k3s's
settings give: the kubelet adds the keys of a repeated reservation),
`systemReserved.pid` 13,544; the pods' slice bounded at 1,393 = 1,591 -
198.

| Read, 5 s after the bomb's first refusal | Bounded | Unbounded (`pod-max-pids=-1`) |
|---|---:|---:|
| the bomb pod's `pids.max` | 696 | max |
| its `pids.current` | 696 | 1,385 |
| its `pids.events` `max` | 290 | 0 |
| the pods' slice's `pids.current` of `pids.max` | 704 of 1,393 | 1,393 of 1,393 |
| the pods' slice's `pids.events` `max` | 290 | 1,980 |
| `k3s.service` `pids.current` (peak) | 73 (82) | 78 (90) |
| the bomb's own count | refused first after 694 children | after 1,383 |
| the server pod, three requests | `ok` three times | `refused Resource temporarily unavailable (os error 11)` three times |
| the API server's `/readyz` | 0, 73 ms | 0, 97 ms |

Bounded, the bomb is refused at its own group's bound and the other pods
keep the rest of the slice: the server starts its child at every request.
Unbounded, the bomb fills the pods' slice and the server, whose
listening socket was already open, is refused the child it starts for
each request. k3s answered in both: its 198 are kept from the pods'
slice, which the bomb filled, and it held 90 at the most. The kernel
said "cgroup: fork rejected by pids controller in" with the container's
group's path, by the pod's identifier alone, once per group.

## Where a pod's name is

The watcher, `atomos-node cluster-tasks` as a user of the moment with no
network, first read the names from the kubelet's directories of the
pods' logs, `/var/log/pods/<namespace>_<name>_<uid>`, and was refused:
"the pods' tasks are watched no more, as reading /var/log/pods:
Permission denied (os error 13)" -- the kubelet makes that directory for
root alone. The kubelet also links each container's log as
`/var/log/containers/<name>_<namespace>_<container>-<id>.log`, a
directory every user may list, and the container's identifier is the
name of its group in the pod's (`cri-containerd-<id>.scope`); the
watcher reads the names there.

In the third run, with the names read there:

| Read | Value |
|---|---|
| `/var/log`, `/var/log/pods`, `/var/log/containers` | `755`, `750`, `755`, all `root:root` |
| each pod's directory under `/var/log/pods` | `755 root:root` |
| `ls /var/log/containers` as a user of the moment (`systemd-run -p DynamicUser=yes -p ProtectSystem=strict`) | `idle1_default_idle1-efc89304…526.log` and the two others |
| the watcher's unit after three idle pods | active, started 0 times again |
| what it said of the bomb | `the pod default/bomb reached its bound of 696 tasks and was refused a further one (1 so far); the other pods and k3s run on` |

It said the bomb at its first refusal, once, and nothing of the other
pods. In that run its unit had no address family at all
(`RestrictAddressFamilies=none`, the unit builder's `Network::None`), so
the entry reached the journal as the text of its standard error, with
`[pod-tasks-bounded]` before it and none of its fields:
`journalctl MESSAGE_ID=0df982d503c34f99911f780af2af6792` found nothing.
The unit reaches local sockets now (`Network::Unix`), journald's among
them. In the fourth run, `journalctl -b MESSAGE_ID=0df982d503c34f99911f780af2af6792`
found the entry, with its fields:

```text
ATOMOS_POD_NAMESPACE=default
ATOMOS_POD_NAME=bomb
ATOMOS_POD_UID=a5e874c7-43bf-4ba7-816a-0e6001686070
ATOMOS_POD_TASKS_MAX=696
ATOMOS_POD_TASKS_REFUSED=1
```

and the same figures as the second run within a few tasks (the bomb held
at 696 with 281 refusals, the server's three answers, `/readyz` in 106
ms; unbounded, 1,385 and the slice full).

Unbounded, the watcher said nothing more: a pod with no bound of its own
is refused at the pods' slice's bound, and the kernel counts that refusal
in the slice and above it, never in the pod's group, so no pod's
`pids.events` changed. Which pod the slice refused is not in any file of
the groups (Linux counts the forking group's refusals,
`events_local[PIDCG_FORKFAIL]`, only to log its first one); with each
pod bounded at half of the slice, two pods at their bounds fill it but
for a task, and the pods refused then are said by none.

## With the `cgroupfs` driver

Develop's a02c2dc1f07 runs k3s's kubelet and runc on the `cgroupfs` driver:
k3s's unit delegates its group (`Delegate=yes`, `DelegateSubgroup=supervisor`,
`TasksMax=infinity`, still in `workload.slice`), and the kubelet's root is
`/workload.slice/k3s.service`. Everything above rests on the systemd
driver's `workload-kubepods.slice`; the coordinator ruled on 2026-12-29
(podtasks, continuation 1) that it be measured anew there. The same
experiment, its paths moved (the script
`~/tcc/offload-logs/podtasks-experiment/guest-cgroupfs.sh`), on the same
member at 2 GiB and two processors (`MemTotal` 1,980,128 kB,
`kernel.threads-max` 15,136, Linux 6.12.122), with this block's division
in force; run `atomos-podtasks-qemu-20261229T030956-2665674` on build12,
its lines in `~/tcc/offload-logs/podtasks-cont1-measure1-lines.txt` and its
evidence under `~/tcc/offload-logs/evidence/`.

The groups, as the kubelet and runc make them:

| Group under `/sys/fs/cgroup/workload.slice/k3s.service` | What it holds |
|---|---|
| `supervisor` | k3s's server and containerd, and each pod's shim |
| `kubepods` | the pods' group, its `pids.max` 1,393 |
| `kubepods/besteffort`, `kubepods/burstable` | the pods of those classes; a guaranteed pod directly in `kubepods` |
| `kubepods/besteffort/pod<uid>` | one pod, its `pids.max` 348; the identifier as the API says it, with its dashes |
| `kubepods/besteffort/pod<uid>/<id>` | one container, named by its 64 hexadecimal digits alone; the pause's and each container's |
| `.control` | systemd's own, empty |

The kubelet's configuration (`configz`): `cgroupDriver` `cgroupfs`,
`cgroupRoot` `/workload.slice/k3s.service`, `podPidsLimit` 348, `maxPods`
13, `kubeReserved.pid` 198, `systemReserved.pid` 13,545; the workload's
`pids.max` 1,591, the pods' group's 1,393 = 1,591 - 198. k3s's unit sets
no bound (`pids.max` `max` on `k3s.service` and on `supervisor`): the pods'
group's bound keeps k3s's 198 from the pods, as the slice's did.

| After k3s's start | `supervisor` tasks (peak) | of which |
|---|---:|---|
| no pod | 21 (27) | `k3s-server` 13, `containerd` 8 |
| one idle pod | 33 (40) | |
| two | 43 (51) | |
| three | 53 (61) | `k3s-server` 13, `containerd` 9, three `containerd-shim` 10 or 11 each |
| five, a bomb at its bound among them | 75 (82) | five shims |
| five, a bomb unbounded | 65 (91) | |

The shims run in k3s's `supervisor`, as they ran in k3s's group before:
what k3s holds is again about 20 and 10 to 13 a pod. Its peak with no pod
is 27 here, as it was in the first run before the change (the table
"Before": 27), and 26 in another; with five pods 91, against 90. The
division takes the higher: 27 alone (`K3S_ALONE`, 26 before) and 13 a
pod, (91 - 27) / 5 = 12.8. The most pods come out the same for every size
the tests name -- 13 on the smallest member, 14 at 2 GiB, 30 at 4 GiB, 80
at 8 GiB and 110 from 16 GiB -- and k3s's 198 carry 27 + 13 x 13 = 196.

| Read, 5 s after the bomb's first refusal | Bounded | Unbounded (`pod-max-pids=-1`) |
|---|---:|---:|
| the bomb pod's `pids.max` | 348 | max |
| its `pids.current` | 348 | 1,387 |
| its `pids.events` `max` | 295 | 0 |
| the pods' group's `pids.current` of `pids.max` | 356 of 1,393 | 1,393 of 1,393 |
| the pods' group's `pids.events` `max` | 295 | 2,035 |
| the workload's `pids.current` of `pids.max` | 431 of 1,591 | 1,458 of 1,591 |
| `supervisor` `pids.current` (peak), its `pids.events` `max` | 75 (82), 0 | 65 (91), 0 |
| the bomb's own count | refused first after 346 children | after 1,383 |
| the server pod, three requests | `ok` three times | `refused Resource temporarily unavailable (os error 11)` three times |
| the API server's `/readyz` | 0, 67 ms | 0, 108 ms |

The same as with the systemd driver, at a quarter where it was a half:
bounded, the bomb is held at its pod's bound and the server answers;
unbounded, the bomb fills the pods' group, the server is refused its
child, and k3s, never refused (`supervisor`'s `pids.events` 0), and the
API server answer. The kernel said "cgroup: fork rejected by pids
controller in /workload.slice/k3s.service/kubepods/besteffort/pod<uid>/<id>",
the pod's identifier and its container's, no name.

The watcher, `atomos-node cluster-tasks
/sys/fs/cgroup/workload.slice/k3s.service/kubepods /var/log/containers`,
active and never started again, said the bomb at its first refusal, by
name, with its fields (`journalctl -b MESSAGE_ID=0df982d503c34f99911f780af2af6792`:
`ATOMOS_POD_NAMESPACE=default`, `ATOMOS_POD_NAME=bomb`, its identifier,
`ATOMOS_POD_TASKS_MAX=348`, `ATOMOS_POD_TASKS_REFUSED=1`), and nothing
unbounded, as before. A user of the moment
(`systemd-run -p DynamicUser=yes -p ProtectSystem=strict -p PrivateNetwork=yes`)
read a pod's `pids.events` in the pods' group and listed
`/var/log/containers`, where each log's name ends in the container's
identifier, the name of its group in the pod's.

**Is the watcher still needed?** Yes. The driver changes where the groups
are and what they are named, not who names a pod refused: the kernel's
line names the group's path, the pod's identifier alone, once per group;
the kubelet says nothing of a pod at its bound of tasks (it bounds the
group and no more); and no file under the groups holds a name. The
watcher is the one place a refused pod is said by its namespace and name.

## Caveats

- One member size, two processors, one run per case and driver: the
  figures of k3s's tasks are read once each; its peak alone was 26 once
  and 27 twice. k3s's Go runtime starts more threads on
  more processors, which the bound, grown with the memory, is to cover on
  larger members; a member of many processors and little memory is the
  case the share covers least.
- *Before fix round 1 (half of the pods' slice a pod, 110 pods; closed
  since, "Afterwards": a quarter, 348, and `max-pods` 13).* Two pods at
  their bounds hold 1,392 of the pods' slice's 1,393 on the smallest member; then the next task any other pod asks for is refused
  at the slice, k3s keeps its own, and no pod is said (above).
- *Before fix round 1 (half of the pods' slice a pod, 110 pods; closed
  since, "Afterwards": the kubelet runs no more pods than k3s's eighth
  carries, 13 on the smallest member).* k3s's eighth covers its own tasks
  with 17 pods on the smallest member (its 26 and 10 a pod); the kubelet
  lets 110 run. A member running more
  pods than its share covers, with the pods' slice full, leaves k3s
  short.
- The pods were the experiment's own, not a workload's: a database or a
  web server starts threads of its own beside its processes, all counted.
- The kubelet adding the keys of a repeated `kube-reserved` is read from
  its configuration on this k3s; a k3s that read the flag once would keep
  the memory or the tasks alone, which `k3s:pods_tasks` would see.
- The brief's test -- a fork bomb in one pod while a second pod and the
  API server answer, on the smallest member, with its breaker -- was this
  experiment when it was measured; it is committed since as the QEMU test
  `pods_bombed`, with an image the test builds and imports as this one was.

## Afterwards

The coordinator ruled on 2026-12-28 (podtasks, fix round 1): a pod is
bounded at a quarter of the pods' slice, not half (348 on the smallest
member), so that two pods at their bounds leave the others half of it;
and the kubelet runs no more pods (`max-pods`) than k3s's eighth carries.
That number is read off this measurement's figures: k3s's own 26 at its
peak with no pod, and 13 for each pod -- its peak of 90 with five pods,
(90 - 26) / 5 = 12.8, the shims' 10 and k3s's threads that grow with the
pods -- so 13 pods on the smallest member, 30 on 4 GiB, 80 on 8 GiB and
the kubelet's own 110 from 16 GiB.
Measured anew on the `cgroupfs` driver (2026-12-29, above), k3s's own
peaked at 27 with no pod and 91 with five: the division takes 27 alone,
13 a pod, which gives the same most pods for each of those sizes.
