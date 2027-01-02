# 0545 — A caller's call while its listener answers it

**Date:** 2026-12-29
**Question:** atomos-confinement's test `a_call_let_run_is_said_before_it_goes_on`
was red once in a stage 2 (lockclosure, 2026-12-29: "the caller was not in its
call when it was said: running"). It judged the caller by one look at proc(5)'s
`syscall` of its thread, taken while the seccomp filter's listener held the
caller's call. How often does that look say `running`, alone and under load;
does a wait until the caller sleeps in its call always find it there; and what
does a look at a thread that is ending say? The answers decide how
`atomos_testkit::blocked` reads a thread's call (roadmap M0.652; CONTRIBUTING
§5d rule 44).
**Answer:** **One look said `running` in 6 runs of 1,000 on an unloaded build
machine, in 29 of 1,000 under load, and in 80 of 300 with the caller under
`SCHED_IDLE` on the listener's one processor; a wait until the caller is off
its processor found it asleep in `uname(2)` in every one of the 2,300.** The
kernel hands the listener the call before the caller sleeps in it
(`seccomp_do_user_notification`, `kernel/seccomp.c:1184-1203@v7.3.10`: the
notification is queued and the listener woken, the filter's lock let go, and
only then the caller waits for its answer), and `proc_pid_syscall` says
`running` of a task whose state is still `TASK_RUNNING`
(`fs/proc/base.c:684-685@v7.3.10`, `lib/syscall.c:77-79@v7.3.10`); the same
in the 6.12.122 the machines ran, below. The test mended to wait was green in
1,000 runs alone and 1,000 under load. **On the machines' 6.12.122, a look at
a thread that is ending is refused with `EACCES`** -- in 1,218 looks over
2,000 ending threads, and 420 in a second round -- since a thread's files
become root's once it has let go of its memory (`task_dump_owner`); its
`stat` then said `PF_EXITING` or was gone, every time. Linux 7.3.10, the
kernel atomos ships, makes them root's by the process's exec state instead,
which the thread holds until it is itself freed
(`fs/proc/base.c:1892-1905@v7.3.10`, `kernel/fork.c:561@v7.3.10`): there
that refusal does not come.

---

## Input and hardware

- **The machines:** two Azure build VMs of the same size, each 64 vCPU, KVM,
  kernel `6.12.122+deb13-cloud-amd64` (`CONFIG_PREEMPT_DYNAMIC=y`,
  `CONFIG_PREEMPT_VOLUNTARY=y`: voluntary preemption):
  - atomos-build18 for the first round (load per core 1.15 at the start);
  - atomos-build3 for the mended test and the round under load;
  - the ending threads' rounds on the VM the run tool chose.
- **The tree:** develop `246ed522347` with this block's work, unstaged and
  staged, as it stood at each run; the probe a test target of its own,
  `crates/atomos-confinement/tests/scratch_race.rs` (below), never staged.
- **The build:** the workspace's `test` profile (unoptimised, debug
  information), libtest's harness, no features.
- **The kernel's source, as the machines ran it:** Linux 6.12.122 as
  Debian's `linux-source-6.12` (6.12.122-1,
  `/usr/src/linux-source-6.12.tar.xz` on the build VMs) carries it; the
  lines in this item are of it:
  - `kernel/seccomp.c:1148-1242`, `seccomp_do_user_notification`: the
    notification is put on the listener's list (1168) and the listener woken
    (1172-1175) with the filter's `notify_lock` held; the lock is let go
    (1183), and only then does the caller wait for its answer (1185, 1187).
  - `lib/syscall.c:69-88`, `task_current_syscall`: a task other than the
    reader whose state is `TASK_RUNNING` (0) is `-EAGAIN` (77-79), and so
    is one whose switch count changed while it was read (81-85).
  - `fs/proc/base.c:672-697`, `proc_pid_syscall`: `-EAGAIN` is written as
    `running` (683-684); a negative number with the two pointers (685-687);
    else the number, six arguments and both pointers (688-693).
  - `fs/proc/base.c:1864-1920`, `task_dump_owner`: a task with no memory map
    is owned by root (1912-1915). The `syscall` file's inode takes that
    owner through `pid_update_inode` (2040-2042) as it is made (2701) and
    each time it is looked up again (`pid_revalidate`, 2053-2072), and
    only its owner may read it (`S_IRUSR`, 3671): a thread of the reader's
    own process passes the trace check with no other question
    (`kernel/ptrace.c:311-312`), so the refusal is the file's mode.
  - `kernel/exit.c`, `do_exit`: `exit_signals` sets `PF_EXITING` (902)
    before `exit_mm` lets go of the memory (941); `PF_EXITING` is `0x4`
    (`include/linux/sched.h:1697`).
- **The kernel's source, as atomos ships it:** Linux 7.3.10, the release
  the base line's `recipes/linux.yaml` pins, fetched on a build VM from the
  recipe's `source.url` and held to its pin (SHA-256 `42d0e97a…961030a1`,
  162,733,828 bytes; its Makefile says 7.3.10); cited as `@v7.3.10`:
  - `kernel/seccomp.c:1164-1258@v7.3.10`: the same function, the same order
    -- queued (1184), the listener woken (1188-1191), the lock let go
    (1199), the wait (1201, 1203).
  - `lib/syscall.c:69-88@v7.3.10`: `task_current_syscall` as in 6.12, line
    for line (77-79, 81-85).
  - `fs/proc/base.c:673-698@v7.3.10`: `proc_pid_syscall` as in 6.12, `running`
    at 684-685.
  - `fs/proc/base.c:1862-1910@v7.3.10`, `task_dump_owner`: **another
    rule.** The owner is the thread's effective user (1878-1882), made root
    only where the process's exec state is not `TASK_DUMPABLE_OWNER`
    (1892-1905); whether the thread still has its memory is not asked.
  - Where a thread's exec state is set, in the whole tree: at its fork
    (`kernel/fork.c:1599-1612@v7.3.10`, `kernel/exec_state.c:80@v7.3.10`),
    by an execve (`fs/exec.c:887@v7.3.10`, the only caller of
    `task_exec_state_replace`), and to nothing in a new task's copy
    (`kernel/fork.c:942@v7.3.10`); it is let go when the thread is freed
    (`kernel/fork.c:561@v7.3.10`, `free_task`). Letting go of the memory
    does not touch it (`exit_mm`, `kernel/exit.c:558-595@v7.3.10`).
  - So on 7.3.10 an ending thread's `syscall` (`S_IRUSR`,
    `fs/proc/base.c:3664@v7.3.10`; the trace check as in 6.12,
    `kernel/ptrace.c:326-327@v7.3.10`) is not refused for its owner.
    `atomos_testkit::blocked` reads both kernels alike: it takes `EACCES`
    for an end only where the thread's `stat` says it is ending, and
    `ENOENT` or `ESRCH` -- what a gone thread gave on 6.12; 7.3.10's
    answer for one was not read -- for an end in any case.
  - `kernel/exit.c:906-1031@v7.3.10`, `do_exit`: `exit_signals` sets
    `PF_EXITING` (928) before `exit_mm` (974); `PF_EXITING` is `0x4`
    (`include/linux/sched.h:1800@v7.3.10`).
  - Not measured on 7.3.10: the rates above are the build machines', where
    the tests run.

## Method

- **The probe of one look against a wait.** A thread installs a filter whose
  listener is handed `uname(2)` (`atomos_confinement::program::filter`), hands
  the listener and its ID over, and calls `uname`. Another thread receives the
  call (`atomos_confinement::notify::answer_one`), refuses to answer it, and,
  in the callback that says a call let run -- before the call goes on --
  looks once at the caller's `/proc/<pid>/task/<tid>/syscall`, then waits
  until the caller is off its processor or has come back
  (`atomos_testkit::blocked`, a look every millisecond within 30 s). Forced:
  both threads held to the first processor the process may run on
  (`sched_setaffinity(2)`), the caller under `SCHED_IDLE`
  (`sched_setscheduler(2)`) before it installs its filter.

  ```rust
  fn once(forced: bool) -> (Call, Option<Call>) {
      let uname: SystemCall = "uname".parse().expect("a call");
      let processor = *sched_getaffinity(gettid().expect("id"))
          .expect("cpus").first().expect("one");
      let (handed, listening) = std::sync::mpsc::channel();
      let returned = &AtomicBool::new(false);
      std::thread::scope(|scope| {
          let watched = scope.spawn(move || {
              let thread = gettid().expect("its ID");
              if forced {
                  sched_setaffinity(thread, &[processor]).expect("pinned");
                  sched_setscheduler(thread, Scheduling {
                      policy: SchedulingPolicy::Idle, priority: 0, reset_on_fork: false,
                  }).expect("idle");
              }
              atomos_syscall::thread::set_no_new_privs(true).expect("set");
              let listener = seccomp_set_mode_filter_listener(
                  &atomos_confinement::program::filter(&[uname])).expect("installed");
              handed.send((listener, thread)).expect("handed over");
              let named = atomos_syscall::system::nodename();
              returned.store(true, Ordering::SeqCst);
              named
          });
          let answering = scope.spawn(move || {
              if forced {
                  sched_setaffinity(gettid().expect("id"), &[processor]).expect("pinned");
              }
              let (listener, thread) = listening
                  .recv_timeout(Timeout::Answer.duration()).expect("listener");
              let caller = blocked::Task::of_this_process(thread);
              let mut seen = None;
              answer_one(&listener, |_| Err(Unanswered::NotAnswered { call: "uname" }), |_| {
                  let first = caller.call();
                  let waited = blocked::until(Timeout::Answer.duration(), || {
                      let now = caller.call();
                      (returned.load(Ordering::SeqCst) || now != Call::Running)
                          .then_some(now)
                  });
                  seen = Some((first, waited));
              }).expect("answered");
              seen.expect("said")
          });
          let seen = answering.join().expect("joined");
          assert!(watched.join().expect("joined").is_ok());
          seen
      })
  }
  ```

  The test counted, over `SCRATCH_RUNS` calls of `once(SCRATCH_FORCED == "1")`,
  the first looks that said `running`, those that said anything but the
  caller's `uname`, and the waits that found it in `uname`. The wait is the
  kit's as it was first written, a public `until` over any look; it is
  `Task::until` since, which looks the same way.
- **The load:** as many busy shell loops as the VM has processors
  (`timeout 3000 bash -c 'while :; do :; done'`, 64), beside the runs.
- **The mended test:** its test binary, built once, run 1,000 times one
  after the other, then 1,000 times sixteen at a time beside the load.
- **The ending threads:** 2,000 threads, each started, its ID handed back,
  and ended at once; the starting thread reads the new thread's `syscall`
  again and again until the kernel lists it no more (`ENOENT`), counting what
  each read said, and after each `EACCES` reads its `stat` and its flags
  (`proc_pid_stat(5)`, the ninth field; `PF_EXITING`, `0x4`).

  ```rust
  for _ in 0..2000 {
      let (named, its_id) = std::sync::mpsc::channel();
      let thread = std::thread::spawn(move || {
          named.send(gettid().expect("id")).expect("said");
      });
      let tid = its_id.recv().expect("id");
      let dir = format!("/proc/self/task/{}", tid.as_raw_nonzero());
      loop {
          match std::fs::read_to_string(format!("{dir}/syscall")) {
              Ok(line) => { /* counted: "running", or the line's first field */ }
              Err(error) => {
                  // counted by kind and number; after EACCES, stat read and
                  // its flags counted with PF_EXITING or without, or its error
                  if error.kind() == std::io::ErrorKind::NotFound { break; }
              }
          }
      }
      thread.join().expect("joined");
  }
  ```

## Command lines

Each in `bash -c '...'` on the build machine from the block's tree, under
`nice -n 19`:

```sh
SCRATCH_FORCED=1 SCRATCH_RUNS=300 cargo test --locked -p atomos-confinement \
  --test scratch_race -- --nocapture
SCRATCH_FORCED=0 SCRATCH_RUNS=1000 cargo test --locked -p atomos-confinement \
  --test scratch_race -- --nocapture
# the mended test, alone
for i in $(seq 1000); do
  timeout 120 "$bin" --exact notify::tests::a_call_let_run_is_said_before_it_goes_on \
    --test-threads=1
done
# under load: $(nproc) busy loops, then
seq 1000 | xargs -P 16 -I{} sh -c 'timeout 300 "$0" --exact "$1" --test-threads=1' \
  "$bin" notify::tests::a_call_let_run_is_said_before_it_goes_on
SCRATCH_FORCED=0 SCRATCH_RUNS=1000 timeout 1200 cargo test --locked \
  -p atomos-confinement --test scratch_race -- --nocapture
cargo test --locked -p atomos-confinement --test scratch_race \
  scratch_ending_refusals -- --nocapture
```

## Raw numbers

| Round | Machine, load | Runs | One look said `running` | Said else | The wait found `uname` |
| --- | --- | --- | --- | --- | --- |
| forced | build18, 1.2 a core | 300 | 80 | 0 | 300 |
| alone | build18, 1.2 a core | 1,000 | 6 | 0 | 1,000 |
| under load | build3, 160 to 175 (load average) | 1,000 | 29 | 0 | 1,000 |

| The mended test | Machine, load | Runs | Failed |
| --- | --- | --- | --- |
| alone | build3 | 1,000 | 0 |
| sixteen at a time, beside the load | build3, 160 to 175 | 1,000 | 0 |

The ending threads, two rounds of 2,000 (what each read of `syscall` said,
summed):

| Round | `running` | `-1 …` | `EACCES` | `ESRCH` | `ENOENT` | `stat` after `EACCES` |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 8,861 | 1 | 1,218 | 35 | 2,000 | `PF_EXITING` 19; gone or unread 1,199 |
| 2 | 31 | 0 | 420 | 1 | 2,000 | gone, `ENOENT` 405 and `ESRCH` 15 |

The first round counted an unread `stat` with the flags it could not read;
the second told the two apart. No `EACCES` came of a thread whose `stat` said
it was not ending.

## Conclusion

- A look at a thread's `syscall` is the kernel's word at that moment, and a
  thread that has entered a call is `running` until it sleeps in it: a test
  that needs a thread asleep in a call waits for the kernel to say so, and
  never judges one look. The kernel says nothing when a task goes to sleep,
  so the wait looks again after a pause; atomos-testkit's `blocked` is that
  wait, and every test of the workspace that waits on a thread's call waits
  there but atomos-syscall's own, which lies below the test kit and looks
  again by itself (roadmap M0.652).
- On the build machines' 6.12.122, a look refused with `EACCES` is a thread
  on its way out where its `stat` says `PF_EXITING` or is gone. Any other
  refusal is no answer a test can go on from: a process that is not
  dumpable, or another user's thread. Linux 7.3.10 does not refuse a look
  at an ending thread.
- Forcing the caller under `SCHED_IDLE` raised the rate of the wrong reading
  but did not make it certain on a kernel of voluntary preemption, and a
  thread under `SCHED_IDLE` held to one busy processor can wait seconds for
  it: the test is not forced, and the wait is proven by the rounds above.
