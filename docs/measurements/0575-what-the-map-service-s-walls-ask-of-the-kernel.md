# 0575 -- What the map service's walls ask of the kernel

**Date:** 2026-12-31, of runs on 2026-12-31 (block idmap, fix round 1;
roadmap M3.306)
**Question:** Which of the map service's walls does the kernel make it need
-- each rule of its AppArmor profile beyond the baseline and each system
call its allow-list adds that the probe met -- what does
`ProtectProc=invisible` show a process of the instance's walls once its
effective ids are the person's, and what does one person's burst of
connections to the service's socket do to another person's map? The review
of roadmap M3.306 (findings 2 and 5): the probe cases the block met on the
QEMU machine, measured again and recorded, since the profile's
`capability sys_ptrace` and `capability sys_admin`, the disconnected
namespace file's rule and the missing Landlock layer rest on them
(decision 0325 point 7).
**Answer:** **Each profile rule the probe named is needed, but one: the
read of another's descriptor information, which is taken out of the
profile.** Without `capability sys_ptrace`, without `ptrace (read)` or
without `owner /proc/[0-9]*/ r` the instance cannot look at the caller's
process; without `capability sys_admin` the kernel refuses the map's
write; without the disconnected namespace file's rule the read of the
caller's namespace is refused. Of the system calls, `lseek` is needed (the
instance is killed without it); `clock_gettime` was not called on this
host's guest, its clock read by the vDSO, and stays allowed. A process of
the instance's walls whose effective ids are the person's sees her
processes, the one in a user namespace of her own included, and reads
their namespace links, but not PID 1; root in a Landlock domain sees the processes'
`status` but not their namespace links, so a Landlock layer would refuse
the instance its own work. Two thousand connections of one person, each
closed unasked, drain at about 75 a second: the socket stays active and
no instance is left behind, and the other person is served beside the
burst and after it, but in one run of two her map after the burst waited
past the client's patience of 10 s (roadmap M3.395).

---

## Input

The map service's own QEMU fixture: the bounded machine
(`BOUNDED_CONFIGURATION` of atomos-cli's acceptance tests) with a second
person, `bob`, and socat, built from the block's tree and booted once per
test. The instance runs as `atomos-idmap@.service` under the enforced
profile `/etc/apparmor.d/atomos-idmap` and its own seccomp allow-list
(`crates/atomos-idmap/data/system-calls`).

Each case takes one wall out and asks the map `ada` asks every day,
`unshare --user --map-auto --setuid 0 true`, through atomos's
`newuidmap` and `newgidmap`:

- **a profile rule**: the enforced profile with one line less, loaded over
  it with `apparmor_parser --replace --skip-cache`, the enforced one
  loaded back after the case;
- **a system call**: a drop-in `SystemCallFilter=~<call>` with
  `SystemCallErrorNumber=kill` on the instance's unit, so that the
  service manager's own filter kills the instance where it makes the
  call; taken away after the case.

**The view of `/proc`:** a transient unit of the instance's walls
(`User=atomos-idmap`, `ProtectProc=invisible`, `ProcSubset=pid`,
`CAP_SETUID` and `CAP_SETGID` ambient and bounding) running
`setpriv --egid=<ada's> --euid=<ada's> --keep-groups`, as the instance's
`setresgid(-1, gid, -1)` and `setresuid(-1, uid, -1)`, then `cat
/proc/<pid>/status` and `readlink /proc/<pid>/ns/user` of three processes:
one of ada's in a user namespace of her own (`inner`), one of ada's in
the machine's first (`mine`), and PID 1 (`root`); `id -u` says the
effective user the look ran as. The unit has no `NoNewPrivileges=`: under
it, `setpriv`'s exec of the look takes the real ids back (execve(2)),
where the instance, which starts no program, keeps the person's. Then
root's unit of the same walls, which may trace anything, once as it is
and once in a Landlock domain (`setpriv --landlock-access fs:make-reg`, a
domain that refuses making a regular file and nothing else of the file
system).

**The burst:** `bob` makes ten rounds of 200 connections at once to the
service's socket, each closed unasked (`socat -u OPEN:/dev/null
UNIX-CONNECT:/run/atomos-idmap.socket`), while ada asks her map; after the
rounds the socket's state, the manager's "Trigger limit hit" lines and the
failed instances left are read, and ada asks again, up to four times. A
control socket of systemd's default limits (`atomos-flood-control`) takes
the same burst.

## Hardware

- **Host:** the project's build VMs: atomos-build17 (run 20) and
  atomos-build2 (runs 22, 23 and 24), one run each, beside other lanes'
  work. Each run's log says 64 cores and its load per core at the start
  (run 20: 2.04, run 22: 4.24, run 23: 3.35, run 24: 1.60). The
  processor's model, the memory, the storage and the host's kernel were
  not recorded with these runs.
- **Guest:** the QEMU tests' bounded machine as the harness sets it (KVM),
  booting the image the run built; the guest's kernel is the image's own,
  its version not in the runs' logs.

## Command lines

`cargo test --locked -p atomos-cli --features qemu --test qemu --
idmap::what_the_map_service_s_walls_ask_of_the_kernel_is_measured
idmap::a_person_s_namespace_is_mapped_by_the_service_and_root_s_and_another_s_are_refused
--include-ignored --nocapture` (`crates/atomos-cli/tests/qemu/idmap.rs`,
its scripts `WEAKENED`, `LOOK` and `VIEWS` and its `flood`), run by
`vm-qemu.sh` on the hosts above; runs 23 and 24 the first test alone.
Run 23 made every case and look, and was failed by the test kit's judge
of the machine's console alone ("the kernel's audit records 4 are not on
the console: lost"); from run 24 the measured machine is judged by its
journal, and run 24 is green.

## Results

### The walls (runs 20, 22, 23 and 24)

| Case | Taken out | Ada's map | What the kernel or the manager said |
|---|---|---|---|
| as-built | nothing | made (0) | -- |
| no-sys_ptrace | `capability sys_ptrace,` | refused: "the process is no process the caller may see" | `apparmor="DENIED" operation="capable" capname="sys_ptrace"` |
| no-sys_admin | `capability sys_admin,` | refused: "the kernel refused the step write: Operation not permitted" | `apparmor="DENIED" operation="capable" capname="sys_admin"` |
| no-ptrace-read | `ptrace (read),` | refused: "the process is no process the caller may see" | `apparmor="DENIED" operation="ptrace" requested_mask="read" peer="unconfined"` |
| no-disconnected-read | `/atomos-disconnected/ r,` | refused: "the kernel refused the step read: Permission denied" | `apparmor="DENIED" operation="open" name="/atomos-disconnected/"` |
| no-process-directory | `owner /proc/[0-9]*/ r,` | refused: "the kernel refused the step open-process: Permission denied" | `apparmor="DENIED" operation="open" name="/proc/<pid>/"` |
| no-foreign-fdinfo (run 20 only) | `/proc/[0-9]*/fdinfo/[0-9]* r,` | made (0) | -- |
| no-lseek (runs 22 to 24) | `lseek` | refused: "the Varlink exchange failed: the peer ended the connection" | `Main process exited, code=killed, status=31/SYS` |
| no-clock_gettime (runs 22 to 24) | `clock_gettime` | made (0) | -- |
| as-built-again | nothing | made (0) | -- |

Run 20's two system-call cases refused the call with `EPERM` (the drop-in
without `SystemCallErrorNumber=kill`), which the instance's own filter
does not do; both made the map, which says nothing, and they were measured
again with the kill action in runs 22 to 24.

### The view of `/proc`

| Who looks | inner (ada's, in her own namespace) | mine (ada's, in the first) | root (PID 1) | Effective user |
|---|---|---|---|---|
| the instance's walls with ada's effective ids (runs 23, 24) | seen, `user:[4026532508]` | seen, `user:[4026531837]` | unseen, no link | 36398 (ada) |
| root's unit of the same walls (runs 22 to 24) | seen, `user:[4026532508]` | seen, `user:[4026531837]` | seen, `user:[4026531837]` | 0 |
| root's unit in a Landlock domain (runs 22 to 24) | `status` seen, no link | `status` seen, no link | `status` seen, no link | 0 |

Runs 20 and 22 looked as the person through a shell, which takes its real
ids back (run 22 said the effective user 946, the service's account) and
then saw nothing; runs 23 and 24 look with `cat` and `readlink` started by
`setpriv` itself, which keep the effective ids, and are the ones that
answer.

### The burst

| Run | Burst | Instances | Socket after | Trigger limit hit | Failed left | Ada beside the burst | Ada after the burst |
|---|---|---|---|---|---|---|---|
| 20 (build17) | 11,686 ms | 49 | active | 0 | 0 | served | not answered within 10 s |
| 22 (build2) | 29,830 ms | 107 | active | 0 | 0 | served | served at the first ask |

The control socket of systemd's default limits stayed `active` under the
same burst in run 22: the default trigger limit did not trip.

## Reading

- **The profile:** each rule the probe named is needed, and the kernel's
  refusal names it, except the read of another's descriptor information:
  the instance names the caller's process by its pidfd before its
  effective ids change, and reads only its own descriptors' information
  after; that rule is taken out of the profile
  (`crates/atomos-program-manifest/src/apparmor.rs`).
- **`capability sys_ptrace`:** under `ProtectProc=invisible` a look at a
  process in a child user namespace is a ptrace read check; the
  capability check the kernel grants the namespace's owner is asked of
  AppArmor too, which refuses it unless the profile names it.
- **`capability sys_admin`:** the map's and `setgroups`' writes need it in
  the target namespace, which the kernel grants the owner, and AppArmor
  again asks the profile.
- **The system calls:** `lseek` is needed; `clock_gettime` was not called
  where the vDSO reads the clock and stays allowed, since an earlier QEMU
  host's guest called it.
- **The view:** with the person's effective ids, `ProtectProc=invisible`
  shows the instance the person's processes and their namespace links,
  the one in her own namespace included, and hides PID 1: the kernel's
  own check lets the namespace's owner look, and what refuses the
  confined instance without `capability sys_ptrace` is AppArmor's
  question on top of it (the no-sys_ptrace case). PID 1 hidden is why the
  instance judges the parent namespace by `NS_GET_PARENT` and the first
  namespace's inode, not by `/proc/1`.
- **Landlock:** in a domain that refuses only making a regular file, root
  still reads a process's `status` but no longer its namespace link: the
  instance's read of the caller's namespace would be refused. The
  instance takes no Landlock layer (decision 0325 point 7).
- **The burst:** systemd's poll limit of an accepting socket (150 wakeups
  in 2 s) drains a burst at about 75 connections a second: 2,000 take
  about 27 s, and a person who asks during or right after it waits behind
  the backlog. The socket stays active and no instance is left failed;
  one run of two held ada past the client's patience after the burst.
  Bounding that delay per person is roadmap M3.395, a condition of 1.0;
  until then the QEMU flood case asks after the burst up to four times,
  about 40 s, beyond 27 s.

## Left open

- Whether `MaxConnectionsPerSource=` (systemd.socket(5), since systemd
  256) refuses a local socket's fifth connection of one user while
  another's are taken: not measured here (roadmap M3.395).
- The guest's kernel version and the hosts' processors: not in the runs'
  logs.
