# 0207 — A shell part's unit identity within one person, and the start paths' times

**Date:** 2026-12-22
**Question:** The owner answered on 2026-12-22 that each part of the shell is to
be a fixed user unit under `/usr` (`atomos-shell@<role>.service`), started by
the person's service manager, which connects to the compositor's socket itself
and is recognised there by its peer's pidfd and its unit (option B1, as
archreview-r17 A-2 corrected it), on the condition that it is the best
solution. Is a part's unit identity, judged as `atomos-peer` judges one
(`SO_PEERPIDFD`, the process's number from the pidfd's `fdinfo`, its group from
`/proc/<pid>/cgroup`), as strong for the compositor's privileged protocols
(the layer shell, the shell's own protocol, the lock) as a socket the
compositor connected itself and handed to its own child (option A, Q-641)? And
what does each start path cost?
**Answer:** **No.** Any process of the person can take a user unit's identity,
in three ways measured here, and none can be closed inside the person's own
service manager: (1) an unconfined program of the person writes its process
number into the part's `cgroup.procs` and is then judged as the part; (2) a
program confined like an app (`ProtectControlGroups=yes`) cannot write there,
but asks its own service manager for an unconfined transient unit, which can;
(3) `systemctl --user set-environment` reaches the part at its next start,
which is how `LD_PRELOAD` puts code into the real part. A group owned by root
-- `user-<uid>.slice`, `system.slice`, where a system unit of the person's
would run -- refused the same write with `EACCES`. The start paths: a spawn
takes 0.55 ms, a start by the person's service manager 17 ms bare and 112 ms
with a user daemon's sandbox; a restart after `SIGKILL` with
`RestartSec=100ms` takes 112 to 118 ms.

Argued, not measured: that on the image no process of the person's can reach
a component the compositor started (Yama's `ptrace_scope` is 2 there,
`atomos-modules` `hardening.rs`, and a socket pair has no name to connect to;
the build VMs run Yama at 0, where the lab could not try it), and that a
system unit of the person's would be as strong as a socket pair (no such unit
ran here). Both are open measurements for the trusteddialog study, listed at
the end.

**Note 2026-12-27 (block sessionunits, roadmap M22.238):** the owner's
decisions that a person's session runs in units of the system's manager in
root-owned slices of the person's own slice, and that the person's own
manager goes (D-20261223-0720-3, D-20261223-0802, D-20261223-0822), rest on
this measurement: way (1) is refused by a group of root's, as measured here,
and ways (2) and (3) need the person's manager, which runs none of those
units. The shell's parts, the session manager and the sound stack run so;
the apps follow with their activation (sessionunits2).

---

## Input

The person's service manager of the lane's own account on a build VM: the same
`systemd` (257.13, Debian 13's) and kernel line (6.12) as the images, the
unified hierarchy mounted with `nsdelegate` and `memory_recursiveprot`, as on
the image. A template unit stands for the part; its fragment is in the
account's `$XDG_CONFIG_HOME/systemd/user`, as the lane may write nothing under
`/usr` there -- the kernel's checks of a group's migration and the manager's
environment do not read where a unit's fragment is. A Python listener stands
for the compositor's judgment, reading what `atomos-peer` reads.

## Hardware

atomos-build13 (identity runs) and atomos-build5 (restart runs): Azure Spot
VMs, 64 vCPUs, Linux `6.12.122+deb13-cloud-amd64`, systemd 257 (257.13-1~deb13u1),
Yama `ptrace_scope` 0 there (2 on the image).

## Command lines

Each run as `bash -c "<script>"` on the build VM from a checkout of the
block's tree, the lane's own unit of its own service manager. The parts that
judge:

```sh
# The part, a template unit of the person's manager.
cat > "$HOME/.config/systemd/user/shellglue-lab-part@.service" <<EOF
[Service]
Type=exec
ExecStart=/bin/sleep 900
Restart=always
RestartSec=100ms
EOF
systemctl --user daemon-reload
systemctl --user start shellglue-lab-part@panel.service
PART=/sys/fs/cgroup$(systemctl --user show -P ControlGroup shellglue-lab-part@panel.service)

# The compositor's judgment: SO_PEERPIDFD (77), fdinfo's Pid, the group.
python3 judge.py "$SOCK" 3 &   # accept; getsockopt(SOL_SOCKET, 77); /proc/self/fdinfo/<pidfd>; /proc/<pid>/cgroup

# (1) An unconfined program of the person: a transient unit.
systemd-run --user --wait --pipe --unit=shellglue-lab-app1 -E PART="$PART" -E SOCK="$SOCK" \
  bash -c 'echo $$ > "$PART/cgroup.procs"; exec python3 -c "...connect($SOCK)"'

# (2) Confined as an app, then through its own manager.
systemd-run --user --wait --pipe --unit=shellglue-lab-app2 -p ProtectControlGroups=yes -p PrivateUsers=yes ... \
  bash -c '...; systemd-run --user --wait --pipe --unit=shellglue-lab-app3 ... bash move.sh'

# (3) The manager's environment.
systemctl --user set-environment SHELLGLUE_LAB_INJECTED=would-be-LD_PRELOAD
systemctl --user restart shellglue-lab-part@panel.service
tr '\0' '\n' < /proc/$(systemctl --user show -P MainPID shellglue-lab-part@panel.service)/environ

# (4) A group owned by root.
echo $BASHPID > /sys/fs/cgroup/user.slice/user-1009.slice/cgroup.procs
echo $BASHPID > /sys/fs/cgroup/system.slice/cgroup.procs

# Times: 40 spawns of /bin/true by posix_spawn and waitpid; 40 starts of a
# Type=exec unit running /bin/true, bare and with the user daemon's baseline
# (atomos-modules user_daemon.rs: NoNewPrivileges, PrivateUsers,
# ProtectSystem=strict, ProtectHome=read-only, PrivateTmp, ProtectKernel*,
# ProtectControlGroups, ProtectHostname, RestrictSUIDSGID, RestrictRealtime,
# PrivateIPC, RestrictNamespaces, LockPersonality, MemoryDenyWriteExecute,
# CapabilityBoundingSet=); 20 restarts of each after SIGKILL, from the kill
# to the manager naming a new main process, StartLimitIntervalSec=0.
```

## Raw numbers

The ownership the kernel checks:

```
lane09:lane09 755 .../user@1009.service
lane09:lane09 644 .../user@1009.service/app.slice/cgroup.procs
lane09:lane09 644 .../app-shellglue\x2dlab\x2dpart.slice/shellglue-lab-part@panel.service/cgroup.procs
root:root     644 .../user-1009.slice/cgroup.procs
root:root     644 /sys/fs/cgroup/system.slice/cgroup.procs
```

(1) The unconfined program:

```
before: 0::/user.slice/user-1009.slice/user@1009.service/app.slice/shellglue-lab-app1.service
moved: yes
after: 0::/user.slice/user-1009.slice/user@1009.service/app.slice/app-shellglue\x2dlab\x2dpart.slice/shellglue-lab-part@panel.service
JUDGE peer pid=487201 group=0::/.../shellglue-lab-part@panel.service -> unit shellglue-lab-part@panel.service
```

(2) The confined program, then its manager's unit:

```
.../shellglue-lab-part@panel.service/cgroup.procs: Read-only file system
JUDGE peer pid=488877 group=0::/.../shellglue-lab-app2.service -> unit shellglue-lab-app2.service
asks its manager for an unconfined unit instead:
moved: yes
JUDGE peer pid=488952 group=0::/.../shellglue-lab-part@panel.service -> unit shellglue-lab-part@panel.service
```

(3) The environment: `SHELLGLUE_LAB_INJECTED=would-be-LD_PRELOAD` in the
restarted part's `environ`.

(4) Both writes into a group owned by root: `Permission denied`.

Times (milliseconds):

| Path | n | median | p90 | min | max |
| --- | --- | --- | --- | --- | --- |
| `posix_spawn` + exec + wait of `/bin/true` | 40 | 0.55 | 0.69 | 0.46 | |
| the person's manager, `Type=exec`, bare | 40 | 17.03 | 18.77 | 15.31 | |
| the person's manager, `Type=exec`, a user daemon's sandbox | 40 | 111.96 | 125.68 | 79.95 | |
| restart after `SIGKILL`, bare, `RestartSec=100ms` | 20 | 118.2 | 123.0 | 112.9 | 128.2 |
| restart after `SIGKILL`, sandboxed, `RestartSec=100ms` | 20 | 112.4 | 115.8 | 109.4 | 120.6 |

Two earlier runs are not counted: the first wrote the group's path through a
shell that ate its `\x2d` escapes (no such file), the second hit the manager's
default start limit (five starts in ten seconds) and read a main process of 0.

## Conclusion

- **B1 is weaker than A for the privileged protocols, and cannot be made
  equal inside the person's manager.** The person's manager is delegated its
  subtree (`user@.service`'s `Delegate=`), so the kernel lets every process
  of the person move itself between that subtree's groups; a confined app
  that cannot write the groups asks the manager -- `systemd-run --user`
  reaches it through the manager's own socket,
  `$XDG_RUNTIME_DIR/systemd/private`, before it tries the session bus, so the
  bus broker's policy (M22.37) would not close the path; only that socket
  and the bus's `org.freedesktop.systemd1` both kept from the app would (read
  in systemd 257's `bus_connect_user_systemd`, not measured); and the
  manager's environment, which every process of the person may set, is
  every unit's. Decisions 0216 and 0219 already call a person's unit "a
  hurdle, not a boundary" for D-Bus callers; for a global that draws above
  every window or locks the session it is no hurdle at all.
- **A group the person does not own refused the person's write.** Measured:
  `user-<uid>.slice`'s and `system.slice`'s `cgroup.procs` are root's, and the
  person's writes into them were refused with `EACCES`. Argued from that, not
  measured: a system unit of the person's -- `User=` the person, in
  `user-<uid>.slice` -- runs in a group whose `cgroup.procs` and whose
  ancestors up to the root are root's, so no process of the person could join
  it, set its environment or add a drop-in, and its fragment, drop-ins and
  transience are the system manager's to say, which `atomos-peer` can ask. If
  that holds when such a unit runs, its identity would be as strong as a
  socket pair's, and would keep what the owner wanted of B: no program started
  by the compositor, restart by the service manager, a unit the other services
  can judge (R22.35), the session bus in reach.
- **The start paths' times decide nothing:** about 0.1 s more per part with a
  sandbox, at login and per restart, against a GTK start of several hundred
  milliseconds that every option shares; a restart's 112 ms is the 100 ms
  wait both A and B start with.
- **Upstream, read and not measured** (from source: mutter 55b7fe7, KWin
  b7ae169, cosmic-comp 2a9fa03): no desktop identifies a privileged Wayland
  client by its unit; only socket pairs are unforgeable there -- KWin's lock
  screen and input method, mutter's Xwayland; KWin 6.8 and COSMIC epoch 1 give
  every unsandboxed client every privileged global; mutter's
  `OpenWaylandServiceConnection` checks no caller at all.

## Open, for the trusteddialog study

Not measured here, each needing what the lab did not have:

- On the image, with Yama at 2: that no process of the person's reaches a
  component the compositor started.
- A system unit of the person's, `User=` the person in `user-<uid>.slice`,
  running: that no process of the person joins its group, sets its
  environment or adds a drop-in; and its start time, which needs root on the
  build VM.
- Whether keeping `$XDG_RUNTIME_DIR/systemd/private` and the bus's
  `org.freedesktop.systemd1` from an app closes path (2).
- Memory: what each placement charges, and to whom (the compositor's group
  under A, the part's own under a unit).
- The rights each option needs, and what each costs to grant: the
  compositor's own under A, the person's manager's under B1, a unit of the
  system manager's for each person under a system unit -- argued here,
  never set up and checked.
- The time from login to the first full frame, and a hung service manager on
  a running image, which need the shell laid in the image
  (00-sessioncompose).
