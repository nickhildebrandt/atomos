# 0417 -- QEMU's end after `quit`, and a played QEMU's end

**Date:** 2026-12-26
**Question:** atomos-qemu's monitor test, then named
`monitor::tests::a_command_is_answered_past_the_events_between_or_refused_or_left_unanswered`,
failed now and then with "QMP, answering {"execute":"quit"}: Connection
reset by peer (os error 104)": in foldtrainb's stage 2 under coverage
(2026-12-26), in testdpolls' stage 2 (2026-12-25 10:16, monitor.rs:451, the
test's last assertion) and once in a plain `cargo test` on atomos-build14
(programpolls' report). Is the played QEMU of the test at fault, or does
QEMU itself end so after `quit`, so that a real run could lose a machine's
orderly end (roadmap M0.461)?
**Answer:** **Both end with a reset, for two different reasons.**
- **QEMU ends every `quit` with a reset, after its answer.** QEMU 10.0
  reads its monitor one byte at a time (`recvmsg` of length 1, the strace
  below) and acts on a command at its last brace; after `quit` it ends
  with the line's newline still unread, and Linux resets a connection
  whose other end closes on bytes it never read, once the bytes queued
  before the close are read. 600 quits of 600 were answered, then reset.
  `Qmp::asked` stops at the answer, so no real run lost its end; but a
  client that reads on after `quit`, or one QEMU ends before its answer is
  out, meets the end or the reset, and nothing in QMP binds QEMU to answer
  first. So `Qmp::quit` takes the end of the connection, as an end or a
  reset, for QEMU's answer to `quit` alone; to any other command either
  end stays an error.
- **The played QEMU's end raced the test's last command.** The test's
  QEMU, a thread, closed its socket, and the test joined it before it said
  its last command (`quit`), whose write was then to fail with `EPIPE`.
  But a close ends a connection only when the socket's last holder lets it
  go: whatever holds the socket a moment longer keeps the connection open
  past the join -- a process reading the test process's `/proc/<pid>/fd`
  holds each file it reads there for the read -- so the command is taken
  into the socket, and the holder's release resets it unread. That is the
  captures' error, and the former test, its socket held elsewhere on
  purpose, gives it every time (the breaker of the first form, below). The
  holder of the three red runs is not proven: nothing in atomos-qemu's test
  binary forks or reads descriptors, and on the former code none of 3,000
  runs of the test alone and about 290 of the whole binary was red. A
  played end is now said by `shutdown(2)`, which ends the connection at
  once whoever holds the socket, and the test holds the socket while it
  says its last command.

## Setup

- **Machines:** Azure build VMs, 64 vCPU each, Linux
  6.12.122+deb13-cloud-amd64 (Debian 13): atomos-build3 (QEMU), -build13,
  -build12, -build19 and -build11 (the mended tests; -build11 also
  atomos-testkit's property against real QEMU), -build20 (the former code).
- **QEMU:** 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1), `-machine none
  -nodefaults -display none -S`, its monitor a listening socket made by
  the probe and handed to it (`-chardev socket,id=m,fd=N,server=on,wait=off
  -mon chardev=m,mode=control`), as atomos hands its machines theirs.
- **The probe:** the Python program below, run on the build VM from a
  checkout of the tree (a measurement's tool, kept here and in no tree):
  greeted, negotiated, then `{"execute":"quit"}` and its newline in one
  write and in two, then read to the end, recording whether an answer
  came, how the connection ended (`recv` returning nothing, or
  `ConnectionResetError`), whether `SHUTDOWN` was said, and QEMU's exit
  status.
- **Load:** 96 or 128 busy loops (`bash -c 'while :; do :; done'` under
  `timeout`) beside the runs; the load averages are each run's own, read
  by `uptime`.

## Results

### QEMU after `quit`

| Quit said in | Rounds | Answered | Then | `SHUTDOWN` said | Exit |
| --- | --- | --- | --- | --- | --- |
| one write | 300 | 300 | reset, 300 | 300 | 0, 300 |
| two writes (`{"execute":"quit"}`, then the newline) | 300 | 300 | reset, 300 | 300 | 0, 300 |
| one write, QEMU under `strace -f` | 1 | 1 | end (QEMU, slowed, read the newline) | 1 | 0 |

The strace's tail: QEMU's main thread reads the monitor by
`recvmsg(4, {iov_len=1})`, `q`, `u`, `i`, `t`, `"`, `}`; then the dispatch
(eventfd reads); then, slowed by the trace, the newline; then it closes the
socket and exits 0.

### The monitor's tests

| Tree | Condition | Runs | Red |
| --- | --- | --- | --- |
| former code (base 4d72665bc4) | the test alone, 96 busy loops, load 53 (build20) | 3,000 | 0 |
| former code | the whole binary, 96 busy loops for its first 20 minutes (build20) | about 290 (the run's 3,000 s limit ended it, exit 124, before its count was written; ten seconds a run) | none said |
| mended, first form | `a_command_is_answered_...` alone, 128 busy loops, load 77-112 (build13) | 300 | 0 |
| mended, first form | `qemu_s_end_answers_a_quit_and_no_other_command` alone, load 112-151 (build13) | 300 | 0 |
| mended, first form | the whole binary but `a_socket_that_never_opens_is_said_by_its_path` (ten seconds of waiting each), 128 busy loops, load 129-145 (build12) | 300 | 0 |
| mended, first form | the whole binary, 128 busy loops for its first 25 minutes, load 20-151 (build13) | 300 | 0 |
| mended, second form | `a_command_is_answered_..._never_said_to_an_ended_qemu` alone, 128 busy loops warmed 90 s, load 172-174 (build11) | 300 | 0 |
| mended, second form | `qemu_s_end_answers_a_quit_and_no_other_command` alone, load 174-197 (build11) | 300 | 0 |
| mended, second form | the whole binary but the ten seconds' wait, load 164 (build11) | 300 | 0 |
| mended, final | `a_command_is_answered_..._never_said_to_an_ended_qemu` alone, 128 busy loops warmed 90 s beside another run, load 317-328 (build3) | 300 | 0 |
| mended, final | `qemu_s_end_answers_a_quit_and_no_other_command` alone, load 302-328 (build3) | 300 | 0 |
| mended, final | the whole binary but the ten seconds' wait, load 302-410 (build3) | 300 | 0 |
| mended | atomos-testkit's `every_machine_described_is_one_qemu_takes_with_each_device_in_its_slot`, real QEMU, `quit` asserted ([as a QEMU test is run](README.md#running-a-records-commands)) | 24 machines | 0 |

### The breakers

The mend taken back in the test binary alone: `quit` as `execute`, the line
written by `writeln!` in two writes, the played QEMU ended by its close.

- **The first form** (build13): the played QEMU's socket held by a second
  thread until a byte came to it, then let go. Without the `shutdown`, 3 runs
  of 3 gave the captures' error: the last command taken, then
  `Unanswered { why: ConnectionReset, "Connection reset by peer" }`
  (monitor.rs:499).
- **The second form** (build11; the final differs from it only in its
  case of a failed read, a wait of 100 ms then, an answer that is no UTF-8
  now, which waits on no clock): the socket held by the test itself while it
  says its last command. Without the `shutdown`, the command is taken and
  never answered: `Unanswered { why: WouldBlock }` after QMP's 30 s
  (monitor.rs:500).
- **`qemu_s_end_answers_a_quit_and_no_other_command`**, both forms: its
  first case, a QEMU that ends unanswered, is refused --
  "QMP closed before answering {"execute":"quit"}" (monitor.rs:587 in the
  first form, :597 in the second).
- **The one write is held by no breaker.** Each breaker took it back
  together with the rest, and against real QEMU two writes ended no
  differently (300 of 300 answered, then reset). What holds it is the
  strace's order -- QEMU acts on `quit` at its last brace, before it reads
  the newline -- and a played QEMU cannot force a client's two
  back-to-back writes apart to show the race.
- **A QEMU that fails as it reads `quit`** (added in the review's round):
  atomos-testkit's
  `quitting::a_qemu_told_to_quit_has_quit_only_once_it_ended_with_its_status_0`
  plays QEMU by `cat` and a monitor that, reading the line, kills it.
  `Machine::quit` says "QEMU, told to quit, ended with signal: 9
  (SIGKILL)"; with the status's judgement taken back -- any end taken as
  quit -- the test is red at that case.

## Commands

On the build VMs named above, each from the root of a checkout of the
tree, the probe below laid in it:

```
bash -c 'python3 -I qmpquit-probe.py 300; t=$(mktemp); PROBE_STRACE=$t python3 -I qmpquit-probe.py 1; tail -40 $t'
bash -c 'bin=<atomos-qemu lib test binary>; for i in $(seq 128); do timeout 1500 bash -c "while :; do :; done" & done; sleep 90; for i in $(seq 300); do "$bin" <test> --exact; done'
cargo test --locked -p atomos-testkit --features network,qemu --test qemu -- every_machine_described_is_one_qemu_takes_with_each_device_in_its_slot
```

The probe, `qmpquit-probe.py`:

```python
# What a real QEMU does to its QMP client after `quit` (measurement 0417).
import os, socket, subprocess, sys, tempfile, time, collections

def once(split):
    d = tempfile.mkdtemp(dir=os.environ.get("TMPDIR", "/tmp"))
    path = os.path.join(d, "qmp.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    trace = os.environ.get("PROBE_STRACE")
    prefix = ["strace", "-f", "-e", "trace=read,recvmsg,close,exit_group", "-o", trace] if trace else []
    q = subprocess.Popen(
        prefix + ["qemu-system-x86_64", "-machine", "none", "-nodefaults", "-display", "none",
         "-S", "-chardev", "socket,id=m,fd=%d,server=on,wait=off" % srv.fileno(),
         "-mon", "chardev=m,mode=control"],
        pass_fds=[srv.fileno()], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    srv_fd = srv.detach()
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    c.settimeout(30)
    c.connect(path)
    os.close(srv_fd)
    buf = b""
    while b"\n" not in buf:
        buf += c.recv(4096)
    c.sendall(b'{"execute":"qmp_capabilities"}\n')
    buf = b""
    while b"return" not in buf:
        buf += c.recv(4096)
    if split:
        c.sendall(b'{"execute":"quit"}')
        c.sendall(b"\n")
    else:
        c.sendall(b'{"execute":"quit"}\n')
    data = b""
    while True:
        try:
            b = c.recv(65536)
        except ConnectionResetError:
            end = "reset"
            break
        if not b:
            end = "end"
            break
        data += b
    answered = b'"return"' in data
    shutdown_event = b"SHUTDOWN" in data
    rc = q.wait(30)
    err = q.stderr.read().decode(errors="replace").strip()
    c.close()
    if os.path.exists(path):
        os.unlink(path)
    os.rmdir(d)
    return (("answered" if answered else "unanswered"), end,
            ("SHUTDOWN-event" if shutdown_event else "no-event"), "exit %d" % rc, err[:80])

def main():
    rounds = int(sys.argv[1])
    if os.environ.get("PROBE_STRACE"):
        print("traced:", once(False)); return
    for split in (False, True):
        seen = collections.Counter()
        for _ in range(rounds):
            seen[once(split)] += 1
        print("one write" if not split else "two writes", rounds, "rounds:")
        for k, v in sorted(seen.items()):
            print("   ", v, k)
        sys.stdout.flush()

main()
```

## Conclusion

- `Qmp::quit` is the one way atomos tells QEMU to end: its answer, its end
  and its reset are each QEMU's leave; a refusal, a command never said, and
  any other read error (an answer that is no UTF-8) stay errors. An end
  cannot tell a QEMU that took its leave from one that failed as it read
  the line: its exit status does, and atomos-testkit's `Machine::quit`,
  which both callers quit by, is done only once QEMU ended with its status
  0.
- A command's line goes in one write: QEMU acts at the last brace, so a
  newline written apart could meet a QEMU that `quit` has already ended,
  and a `quit` said would be reported unsaid. This is held by that
  reasoning and the strace, not by a breaker.
- A played QEMU says its end with `shutdown(2)`; a close is no end while
  anything else holds the socket.
