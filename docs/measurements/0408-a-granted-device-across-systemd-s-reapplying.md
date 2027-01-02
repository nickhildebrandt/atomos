# 0408 -- A granted device across systemd's re-applying

**Date:** 2026-12-25
**Question:** KubeVirt's `virt-handler` grants a virtual machine's
launcher a volume hotplugged into it by replacing the device program of
the launcher's control group (runc's `LoadAttachCgroupDeviceFilter`).
Under systemd's driver of control groups -- which decision 0148 chose for
k3s -- the container is a scope of systemd's, which holds the container's
own device list as `DeviceAllow=`; kubevirt#14825 (open) says systemd
attaches its program again whenever it applies the scope anew, and the
volume is refused from then on. Does it happen on an atomos cluster
member, on which events, and does k3s's own delegated subtree with the
control-group file system's driver (systemd's "islands",
`CGROUP_DELEGATION.md`) hold (roadmap M11.22, initstudy strand K §2.4,
§7)?
**Answer:** **It happens, and the islands hold.** Under systemd's driver
the grant was lost at once when runc updated the container's resources
(`runc update`, what containerd's shim runs for the kubelet's resize of a
pod; run 9) and when a property was set on the container's scope (run 6,
the one run of 5 and 6 that asked it), and after a restart of k3s in one
run of two; it held through a
reload of systemd, a property set on the workload's slice, and units run
in the workload's slice, the pods' slice and the system's. In k3s's own
delegated group, k3s choosing the control-group file system's driver
(`UnsetEnvironment=INVOCATION_ID`), it held through every one of them,
k3s's restart included, in both runs, and through five updates by runc
(run 9). The islands in a control-group
namespace (`ProtectControlGroups=private`) do not start: k3s finds no
`cpu` controller at the namespace's root, which is its own subgroup.
**What holds, exactly:** a real change of a container's limits at
runc's level -- `runc update` of its cpu shares, its memory, a cpu quota
and its pids, as containerd's shim runs it (run 9) -- keeps the grant in
the islands, through each of the five updates alone, and loses it under
systemd's driver: there the first update, of the cpu shares, lost it, and
the grant could not be made again over systemd's second program, so the
updates after it found it lost: one independent loss, at an update of
the cpu shares; whether an update of another kind alone loses it too was
not asked. A resize through a real
kubelet, the in-place resize of a pod or its CPU manager's update, was
not measured: it needs KubeVirt and a cluster that runs its images
(roadmap M11.1), and is **the check still owed** there.
**Consequence:** k3s runs with the control-group file system's driver in
its own delegated group (`UnsetEnvironment=INVOCATION_ID`,
`DelegateSubgroup=supervisor`, the kubelet's root
`/workload.slice/k3s.service`), claimed by `k3s:granted_devices`, and
`atomos-node cluster-join` enables k3s's group's controllers for its
subgroup before k3s starts, so that `k3s:memory` reads k3s's own peak
(run 7). Decision 0148 chose systemd's driver; the coordinator ruled the
islands on 2026-12-26 (Q-706, decided (a)) on this measurement, and 0148
is amended so.

## 1. Input and hardware

- The tree: train G's pin 901ef8a542 with this block's work staged
  (`atomos-testd grant-device`, atomos-syscall's cgroup calls).
- A cluster of one server, `node1` of the acceptance test's cluster
  project (its pool `data` of 8 GiB, encrypted, its vault opened by the
  hypervisor), booted by `atomos test` in QEMU on atomos-build15 (Azure
  D64alds_v7), [as a QEMU test is run](README.md#running-a-records-commands),
  every claim but the measurement's left out so that it fits the ten
  minutes a machine has to answer.
- systemd 257 (257.13-1~deb13u1), k3s v1.37.4+k3s1 (containerd and runc as
  it embeds them), Linux 6.12 of the image.
- The volume: a zvol of 16 MiB on the pool (`/dev/zd0`, block 230:0), as a
  virtual machine's disk is a zvol (roadmap M11.19).

## 2. Method

A claim of the measurement's own, run as root by `atomos-testd` and
written to the console (the serial log the test brought home):

1. A container is run by k3s's containerd (`k3s ctr -n atomos-claims run
   -d --rootfs`), its root the machine's `/usr` bound read only, its
   process `sleep infinity`: under systemd's driver with
   `--runc-systemd-cgroup` in `workload-kubepods.slice` (runc makes it the
   scope `atomos-claims-granted-A.scope`), in the islands in
   `/workload.slice/k3s.service/atomos-claims-granted-B`.
2. The volume's node is made in the container's `/dev`
   (`/proc/<pid>/root/dev`), as `virt-handler` makes it in the launcher's.
3. `dd` reads one block through it in the container (`ctr task exec`):
   refused before the grant in every round.
4. `atomos-testd grant-device <pid> /dev/zd0`: the program for runc's
   default devices and the volume (`b 230:0 rwm`), loaded and attached in
   the place of the one program the group had (`BPF_F_REPLACE`), as runc's
   code does for `virt-handler`. It said "found the programs [93],
   replaced the one; now [94]" under systemd's driver and "[127] ...
   [128]" in the islands (the words of the runs' tree; the verb as built
   says "replaced the program 93; now [94]", and refuses a group with
   none or several).
5. After each event the read is tried again; a refused read is granted
   again before the next event, so that each event is judged alone.

The islands were laid on the running machine by a drop-in of k3s's unit
(`UnsetEnvironment=INVOCATION_ID`, `DelegateSubgroup=supervisor`) and one
of its settings (`kubelet-arg+: cgroup-root=/workload.slice/k3s.service`),
then a reload and a restart of k3s; the namespace's form by
`ProtectControlGroups=private` beside them and `atomos-node cluster-join`
left out (`ExecStartPre=`), whose write at `workload.slice` the namespace
hides (run 5 failed on it first).

## 3. The rounds

What k3s ran each time (its environment, containerd's settings, the
kubelet's `configz`):

| | systemd's driver | islands |
|---|---|---|
| `INVOCATION_ID` in k3s's environment | yes | no |
| containerd's `SystemdCgroup` | `true` | `false` |
| the kubelet's driver, root | `systemd`, `/workload` | `cgroupfs`, `/workload.slice/k3s.service` |
| k3s's group | `/workload.slice/k3s.service` | `/workload.slice/k3s.service/supervisor` |
| the pods' group | `workload.slice/workload-kubepods.slice` | `workload.slice/k3s.service/kubepods` |
| the node | Ready | Ready |

The read through the granted volume after each event (runs 5 and 6, the
same tree):

| Event | systemd's driver, run 5 | run 6 | islands, run 5 | run 6 |
|---|---|---|---|---|
| the grant | opened | opened | opened | opened |
| `systemctl daemon-reload` | opened | opened | opened | opened |
| `systemctl set-property` on the container's scope | -- | **refused** | (no unit) | (no unit) |
| `systemctl set-property workload.slice` | opened | opened | opened | opened |
| a unit run in `workload.slice` | -- | opened | -- | opened |
| a unit run in `workload-kubepods.slice` | -- | opened | -- | opened |
| a unit run in `system.slice` | -- | opened | -- | opened |
| a restart of k3s | **refused** | opened | opened | opened |

"--": not asked in that run. Under systemd's driver the scope's device
list was systemd's own (`DevicePolicy=strict`, `DeviceAllow=` the eleven
rules of runc's defaults), so systemd attaches its program for it again
whenever it applies the scope; a reload alone did not, in systemd 257.13.
What applied it at k3s's restart in run 5 and not in run 6 was not
isolated: the kubelet sets its pods' slices' properties at its start
(systemd's driver), and systemd applies a slice's children with it where
a value changed. The islands' container is no unit of systemd's: nothing
but k3s (and the grant) wrote its group.

The namespace's form: k3s exited at every start with "failed to find cpu
cgroup (v2)". systemd 257 makes the namespace after it moves the process
into its subgroup, so the namespace's root is `supervisor`, and
`DelegateSubgroup=` enables no controller for it; the kubelet enables them
in k3s's group only once it runs, which in this form it never did.

The command: a temporary QEMU test of `atomos-cli` booted the one-server
project with `atomos test node1.atomos.yaml --yes --leave-out breaking
--leave-out disturbing` and a `--leave-out` for every other claim's prefix,
run as `cargo test --locked -p atomos-cli --features qemu --test qemu --
measure_granted_devices --exact --nocapture`; the claim was
`timeout 570 sh -c <the script below> node1`, its output read from the
serial log. Runs 1 to 4 were lost to the harness (a NUL in the script,
the machine's ten minutes spent on other claims, the claim's output cut
short by `atomos-testd`); runs 5 and 6 are the rounds above. The script of
run 6:

```sh
exec >/dev/console 2>&1
node=$0
K=/usr/bin/k3s
T=/usr/lib/atomos/atomos-testd
at=/run/atomos-granted
say() { echo "MEASURE $(cut -d" " -f1 /proc/uptime) $*"; }
ready() {
  for i in $(seq 75); do
    s=$($K kubectl --request-timeout=5s get node "$node" -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) && [ "$s" = True ] && { say ready after $i; return 0; }
    sleep 2
  done
  say NOT READY; return 1
}
state() {
  say "--- state $1"
  say "k3s env INVOCATION_ID: $(tr '\0' '\n' < /proc/$(systemctl show -P MainPID k3s.service)/environ | grep -c INVOCATION_ID)"
  say "k3s cgroup: $(cat /proc/$(systemctl show -P MainPID k3s.service)/cgroup)"
  say "containerd SystemdCgroup: $(grep -h SystemdCgroup /var/lib/rancher/k3s/agent/etc/containerd/config.toml)"
  say "configz: $($K kubectl --request-timeout=10s get --raw /api/v1/nodes/$node/proxy/configz | tr ',' '
' | grep -E 'cgroupDriver|cgroupRoot|cgroupsPerQOS|enforceNodeAllocatable')"
  for f in /sys/fs/cgroup/cgroup.subtree_control /sys/fs/cgroup/workload.slice/cgroup.subtree_control /sys/fs/cgroup/workload.slice/k3s.service/cgroup.subtree_control /sys/fs/cgroup/workload.slice/k3s.service/cgroup.controllers; do say "$f: $(cat $f 2>&1)"; done
  say "tree: $(find /sys/fs/cgroup/workload.slice -maxdepth 3 -type d | sed 's|/sys/fs/cgroup||' | tr '
' ' ')"
  say "kubepods: $(find /sys/fs/cgroup -maxdepth 5 -type d -name '*kubepods*' | sed 's|/sys/fs/cgroup||' | tr '
' ' ')"
}
probe() {
  n=$((n + 1))
  if $K ctr -n atomos-claims task exec --exec-id "probe$n" "$id" /usr/bin/dd if=/dev/granted of=/dev/null bs=512 count=1 >/dev/null 2>"$at/err"; then echo OPENED; else echo "REFUSED($(tr '
' ' ' < "$at/err"))"; fi
  n=$((n + 1))
  if $K ctr -n atomos-claims task exec --exec-id "probe$n" "$id" /usr/bin/dd if=/dev/null of=/dev/null count=1 >/dev/null 2>&1; then echo null-ok; else echo NULL-REFUSED; fi
}
round() {
  id=granted-$1; n=0
  say "--- round $1: ctr run $2 --cgroup $3"
  $K ctr -n atomos-claims run -d $2 --cgroup "$3" --rootfs "$at/root" "$id" /usr/bin/sleep infinity || { say "$1 run failed"; return 1; }
  sleep 2
  pid=$($K ctr -n atomos-claims task ls | awk -v id="$id" '$1 == id { print $2 }')
  say "$1 pid=$pid cgroup=$(cat /proc/$pid/cgroup)"
  cg=$(sed -n 's/^0:://p' /proc/$pid/cgroup)
  say "$1 its device list (systemd): $(systemctl show -P DeviceAllow -P DevicePolicy "$(basename "$cg")" 2>&1 | tr '
' ' ')"
  set -- $(stat -L -c '0x%t 0x%T' "$vol")
  mknod "/proc/$pid/root/dev/granted" b "$1" "$2" && say "node made b $1 $2"
  say "before the grant: $(probe)"
  say "grant: $($T grant-device "$pid" "$vol" 2>&1)"
  say "after the grant: $(probe)"
  after() {
    r=$(probe); say "after $1: $r"
    case $r in REFUSED*) $T grant-device "$pid" "$vol" >/dev/null 2>&1; say "  granted again: $(probe)" ;; esac
  }
  systemctl daemon-reload; after "daemon-reload"
  unit=$(basename "$cg")
  case $unit in *.scope) systemctl set-property --runtime "$unit" CPUWeight=100; after "set-property on its own scope" ;; esac
  systemctl set-property --runtime workload.slice CPUWeight=100; after "set-property on workload.slice"
  systemd-run --wait --quiet --slice=workload.slice /usr/bin/true; after "a unit run in workload.slice"
  systemd-run --wait --quiet --slice=workload-kubepods.slice /usr/bin/true; after "a unit run in workload-kubepods.slice"
  systemd-run --wait --quiet /usr/bin/true; after "a unit run in system.slice"
  systemctl restart k3s.service; ready; after "a restart of k3s"
  $K ctr -n atomos-claims task kill -s KILL "$id"; sleep 2
  $K ctr -n atomos-claims task rm -f "$id"; $K ctr -n atomos-claims container rm "$id"
}
say systemd: $(systemctl --version | head -1)
say k3s: $($K --version | head -1)
say ctr flags: $($K ctr run --help 2>&1 | grep -iE 'cgroup' | tr -s ' ' | tr '
' '|')
ready || exit 1
mkdir -p "$at/root/usr" "$at/root/dev" "$at/root/proc" "$at/root/sys" "$at/root/tmp"
for l in bin lib lib64 sbin; do [ -e "$at/root/$l" ] || ln -s "usr/$l" "$at/root/$l"; done
mount --bind /usr "$at/root/usr" && mount -o remount,bind,ro "$at/root/usr"
pool=$(zpool list -H -o name | head -1)
say pool=$pool
zfs create -V 16M "$pool/atomos-granted" && udevadm settle
vol=$(readlink -f "/dev/zvol/$pool/atomos-granted")
say volume=$vol $(ls -l "$vol")
state A
round A "--runc-systemd-cgroup" "workload-kubepods.slice:atomos-claims:granted-A"
# B: the islands.
mkdir -p /run/systemd/system/k3s.service.d /etc/rancher/k3s/config.yaml.d
printf '[Service]
UnsetEnvironment=INVOCATION_ID
DelegateSubgroup=supervisor
' > /run/systemd/system/k3s.service.d/islands.conf
printf 'kubelet-arg+:
  - cgroup-root=/workload.slice/k3s.service
' > /etc/rancher/k3s/config.yaml.d/islands.yaml
systemctl daemon-reload; systemctl restart k3s.service; ready
state B
round B "" "/workload.slice/k3s.service/atomos-claims-granted-B"
# C: the islands in a control-group namespace.
printf '[Service]
UnsetEnvironment=INVOCATION_ID
DelegateSubgroup=supervisor
ProtectControlGroups=private
ExecStartPre=
' > /run/systemd/system/k3s.service.d/islands.conf
printf 'kubelet-arg+:
  - cgroup-root=/
' > /etc/rancher/k3s/config.yaml.d/islands.yaml
systemctl daemon-reload; systemctl restart k3s.service; ready
state C
say "k3s's cgroup from outside: $(cat /proc/$(systemctl show -P MainPID k3s.service)/cgroup); its status: $(systemctl show -P ActiveState -P SubState -P Result k3s.service | tr '\n' ' ')"
say "k3s's /proc/self/cgroup in its namespace: $(nsenter -t $(systemctl show -P MainPID k3s.service) -C cat /proc/self/cgroup 2>&1)"
round C "" "/atomos-claims-granted-C"
journalctl -b -u k3s.service --no-pager | grep -iE 'cgroup|device|error|fail' | grep -v 'node1" not found' | tail -40 | sed 's/^/MEASURE journal /'
exit 1
```

## 3a. Runs 7 to 9: runc's update path, and k3s's subgroup's controllers

Asked after the review of the built block (2026-12-26). The same one-server
image and temporary claim as runs 5 and 6, written to the console, now
with the islands the image's own (`k3s.service` as built) and systemd's
driver by the claim's breaker's drop-ins (`UnsetEnvironment=`, the
kubelet's root `/workload`). systemd 257.13, k3s v1.37.4+k3s1, runc 1.6.0
(`/var/lib/rancher/k3s/data/current/bin/runc`), containerd
v2.3.8-k3s1.

**The update path.** The question: runc's own update of a container's
resources -- `runc update`, which containerd's shim runs when the kubelet
resizes a pod in place or its CPU manager changes it -- passes the
container's device rules to runc's control-group code again, which could
attach the container's own program over the grant under either driver.
k3s's `ctr` has no `task update` (it says "No help topic for 'update'":
runs 7 and 8 reached no update), so run 9 called runc itself on the
container, under the root containerd's shim gives it
(`/run/containerd/runc/<namespace>`), as the shim does:

| `runc update` after the grant | systemd's driver | islands |
|---|---|---|
| `--resources {"cpu":{"shares":512}}` (cpu.weight 59) | **refused** | opened |
| `--resources {"memory":{"limit":268435456}}` | refused | opened |
| `--memory 268435456` | refused | opened |
| `--cpu-quota 50000 --cpu-period 100000` | refused | opened |
| granted again, then `--pids-limit 1000` | refused (not granted again: two programs) | opened |

Under systemd's driver the first row is the loss; the rows after it read
a grant already lost (granting again was refused over systemd's second
program, the last row). In the islands each row is a hold of its own.

Each update took effect (`cpu.weight`, `memory.max`, `cpu.max`,
`pids.max` read after it). Under systemd's driver runc updates the scope
through systemd, which attached its own program for the scope's
`DeviceAllow=` beside the grant's (the group then held two, the grant's
and systemd's), and every program attached must allow an access. In the
islands runc's update left the one program -- the grant's -- as it was.
`atomos-testd grant-device` refuses a group of two programs rather than
take runc's other path (attach beside, detach all), which the claim never
needs: in the islands a container's group has one.

**k3s's subgroup's controllers.** With `atomos-node cluster-join`
enabling, before k3s starts, every controller k3s's group has for its
children (`atomos_node::supervised`), `supervisor` had them all from k3s's
start (run 7): k3s's group held no process itself, its subgroup's peak
was 531.9 MB of the unit's 533.7 MB, and what was charged to the unit's
group itself and not to a child was 135 KB, after the boot's start and
after two restarts of k3s alike. The kernel and systemd refused nothing:
the write runs in the unit's own control process subgroup, below which
systemd's delegation leaves the group to the unit.

## 4. Conclusion

- **Built:** the islands. k3s's unit says `UnsetEnvironment=INVOCATION_ID`
  and `DelegateSubgroup=supervisor` beside `Delegate=`; the kubelet's root
  is `/workload.slice/k3s.service`; the pods are in its `kubepods`.
  `k3s:granted_devices` asks it on every cluster member: a volume granted
  as here, opened after a reload, a property set on the container's own
  unit where it is one, an update of its resources by runc, a property of
  the workload's slice set again, a unit run there and a restart of k3s. Its breaker puts k3s back on
  systemd's driver, where the property set on the scope loses the grant.
- **What the islands cost:** the pods are inside k3s's unit. `systemctl
  kill k3s.service` and an out-of-memory kill of the unit reach them (a
  stop does not: `KillMode=process`); a restart of k3s leaves them, as
  before, and systemd says so of every one at its start. The unit's own
  bounds would bind the pods too, so they are lifted where the workload's
  slice bounds both: `TasksMax=infinity`, in place of systemd's
  `DefaultTasksMax` of 15 % of the kernel's tasks, which would otherwise
  hold every pod's tasks (a virtual machine's QEMU threads among them)
  below the workload's own bound. `k3s:below_the_base` kills k3s's
  subgroup alone (`cgroup.kill`), as `systemctl kill` killed the unit
  when the pods were outside it. The unit's memory would count the pods
  too, so `k3s:memory` reads k3s's subgroup's peak, whose controllers
  `atomos-node cluster-join` enables before k3s starts (run 7).
  Kubernetes's documentation recommends systemd's driver
  where systemd is init (two managers' views); here there is one manager
  of the group, k3s, which is what systemd's delegation document asks.
- **Decided on it:** the coordinator's ruling on Q-706 (2026-12-26),
  decision 0148 amended. **Still owed:** a resize of a pod through a real
  kubelet, and the real hotplug of a KubeVirt volume, both with KubeVirt
  itself (roadmap M11.1); the claim stands for them with the same kernel
  calls and runc's own update.
- **Also seen:** `atomos-node cluster-join` writes the root's and the
  workload slice's `cgroup.subtree_control` (decision 0148, "The
  kubelet's controllers"), a write of a group systemd owns; block
  cgroupwriter (roadmap M5.180) takes it away. Under either driver the
  kubelet's and runc's own code writes `+<controller>` into every ancestor
  of a group it makes, the root's among them.
