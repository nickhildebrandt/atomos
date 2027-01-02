# 0242 -- The testkit's busy-file flake

**Date:** 2026-12-23
**Question:** Why did atomos-testkit's own proof of the busy file,
`executable::tests::a_file_another_process_holds_open_for_writing_cannot_be_started_under_any_name`,
fail now and then with "Text file busy", when the module exists to rule
that failure out for every other test? Does the mended test hold under the
condition it failed under?
**Answer:** **A fork of a neighbouring test, made while the test held the
file through a descriptor of its own, held the file past the end of the
test's holder.** The test opened the file in its own process to hand it to
`cat` as its output. That is the hazard §5d rule 36 forbids, in the one
file the rule's check exempts, because it has to show the hazard. The test
now has the holder, `tee`, open the file itself, and the test process
never opens the file: that no fork carries it follows from this
construction. A breaker forces the old order every time. Under coverage
instrumentation and load, the old binary failed 1 run of 304; each version
of the mended one failed 0 of 304 (section 4).

## 1. The evidence: five gate runs, one line

The test failed in five gate runs of five lanes. Three ran under the
coverage stage's instrumentation: zfssysroot (2026-12-23, run 3, tree
58bb2920f565), togglenames and cbor. Two ran uninstrumented:
resolverfacts (2026-12-22) and supplicantcallers (the `affected` stage).
Every run failed at the same place, the test's last step:

```
panicked at crates/atomos-testkit/src/executable.rs:440:27:
startable once nobody holds it: Os { code: 26, kind: ExecutableFileBusy, message: "Text file busy" }
```

The `cat` holder had ended and been reaped by then, so no process the test
started held the file. The file lay in the test's own temporary directory,
and only the test's process had opened it: through `std::fs::write`, and
then through `OpenOptions::append` to hand it to `cat`. That descriptor
stayed open in the test process from the `open` until the `Command` that
carried it was dropped. Every program another test thread started in that
moment forked a child carrying a copy of it. The copy closes only at the
child's `exec` (`O_CLOEXEC`), and a child slowed between fork and exec
holds the file open for writing after `cat` has ended. In the failing
runs, neighbouring tests of the same binary were starting programs
throughout: `a_file_written_by_the_helper_starts_while_others_fork` (four
threads starting `/bin/true` without pause), the copy-alone tests, the bus
and eSCL tests.

## 2. The order forced

`a_fork_made_while_this_process_holds_the_file_open_keeps_it_busy_past_its_holder_s_end`
replays the old test in the order that failed:

1. The file is opened in the test process.
2. A fork is made at that moment and held still.
3. `cat` is handed the descriptor and ends.

The file is busy, deterministically, in every run (304 of 304 below).

The test cannot pause a real child between fork and exec: that would need
a `pre_exec` hook, which is `unsafe`. So the fork is modelled by what it
holds. Every descriptor of the file that the test process holds for writing
(`/proc/self/fd`, its access mode read from `/proc/self/fdinfo`) is opened
again through its magic link and given to a waiting `cat`. A real fork's
copy shares the test's open file and keeps it open after the test has
closed its own descriptor. The model adds a second open file of the same
inode instead. For ETXTBSY the two are the same: the kernel refuses the
exec while any open file of the inode may write (`deny_write_access`
counts the inode's writers), and both keep that count above zero until
they close.

## 3. The mend

The test's holder is now `/usr/bin/tee -a <file>`. tee opens its files
itself, before it reads its input. The test waits until one line typed
into tee comes back on its output, and then finds the file among tee's
descriptors (`/proc/<pid>/fd`), so the file is held when the test goes on.
The line comes back within `Timeout::Answer`, or tee is killed and the
test says that nothing came back (`run::watched`); the holders and the
held forks end within the same bound once their input is closed, or are
killed and said to have overrun (`run::ended`), and are reaped when a test
panics. The file is written by `executable::write`, so the test process
never opens it, and no fork of it can carry a descriptor of the file.
That the file then starts follows from this construction, not from
timing; the breaker of section 2 shows the other way round. A sample of
the test process's descriptors at a few steps would show nothing more:
a descriptor opened and closed between two samples, as the old test's
was, is in none of them.

## 4. Under the condition it failed under

All runs were on atomos-build5: an Azure Spot VM with 64 processors (AMD
EPYC 9V45), 251 GiB of memory, `/srv/work` on a 3.5 TB local NVMe array,
Linux 6.12.122 (Debian 13), shared with other lanes' gates. Each run was
one start of the testkit's unit-test binary with `--test-threads=16`. The
first two rows ran `executable::tests::` only. The other rows ran the whole
binary, without `qemu::tests::` in the coverage rows: those tests name
their workspace after where the binary lies, and the copies lay elsewhere.

| Build | Streams x runs | Load (1 min) | The test failed |
| --- | --- | --- | --- |
| uninstrumented, `executable::tests::` only, old | 8 x 50 | ~56 | 0 of 400 |
| the same under `strace -f`, old | 8 x 25 | ~40 | 0 of 200 |
| uninstrumented, whole binary, old | 16 x 20 | 60-94 | 0 of 320 |
| coverage, continuous mode, old | 16 x 19 | 90-136 | **1 of 304** (executable.rs:440:27, as in the gates) |
| coverage, continuous mode, mended (its first version) | the same 16 x 19, interleaved | 90-136 | **0 of 304**; the breaker busy in all 304 |
| coverage, continuous mode, mended (`executable.rs` blob `5a332972a7`, gate record 5c91a3758aeb) | 16 x 19 | 20-141 | **0 of 304**; the breaker busy in all 304 |
| coverage, continuous mode, after review round 1 (`executable.rs` blob `a792392991`, on ce1c4a576e; the final `6c868bb324` differs from it only in how two of its test helpers' errors become text) | 16 x 19 | 9-91 | **0 of 304**; the breaker busy in all 304 |

The old tree is 1651a1fb2d with `executable.rs` as it was; the mended one
the same commit with this block's change. The coverage build is the
coverage stage's own flags. Each run, on the build machine from a
checkout of the tree, built and ran as follows (one stream of the S
streams, in the block's directory):

```
RUSTFLAGS="-C instrument-coverage -C llvm-args=-runtime-counter-relocation" \
    cargo test --locked -p atomos-testkit --lib --no-run
# the binary copied aside, once per tree
LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw" \
    "$binary" --test-threads=16 --skip qemu::tests::
```

The uninstrumented rows built without `RUSTFLAGS` and ran
`"$binary" "$filter" --test-threads=16`, with the filter
`executable::tests::` or empty, and under `strace -f -qq -o /dev/null`
in the second row. A run counted as failed when the binary's status was
not 0, and each failing test was read from its `test ... FAILED` line
and its panic. In the fourth and fifth rows the old and the mended binary
ran in turn in each stream, under the same load. 304 passes in a row, and
912 over the three mended rows, meet 0259 §9's bound (one failure in a
hundred at 95 %). At the old rate, about one in 300, so many runs without
a failure would also happen by chance about one time in twenty. So the measurement
confirms the mend; the construction in section 3 and the breaker in
section 2 prove it.

Seen beside it, and not this block's:
`processes::tests::a_process_this_one_started_is_listed_as_its_descendant`
failed 1 of 320 uninstrumented and 1 of 304 instrumented (old binary),
"[...] lacks <pid>". A task's `children` file is read while other threads'
children start and end, and the kernel's list can skip an entry when it
changes under the reader (`proc_pid_task(5)`); suspected, not proven:
roadmap M0.281. On the base ce1c4a576e (the last row),
`heard::tests::a_line_is_heard_with_its_level_and_a_span_is_no_line`
failed 9 of 304: "heard: said by another thread", a line of another test,
was among the lines it read back (heard.rs:131), the reader of the
process's lines shared by every test of the binary.

## 5. The workspace swept

The sweep looked for every other place that writes a file in its own
process and then starts it, or has it started, outside
`executable::write`:

- **atomos-config `tests/memory.rs`:** the `systemctl` stand-in was
  written in-process and made executable by a `chmod` child, so the
  contract check's `set_permissions` pattern did not see it. It is now
  `executable::write`.
- **The build sandbox's tree** (`atomos-engine` `sandbox/tree.rs`):
  written in-process, on several threads, by a process whose tests run two
  sandboxes at once. Its programs are started only through the overlay
  whose lower layer the tree is: the overlay is the programs' root
  (`pivot_root` into `merged`). Measured on atomos-build4 (Linux
  6.12.122), a file started directly while another process holds it open
  for writing fails as busy (status 126). The same file in an overlay's
  lower layer, started through the overlay, starts (status 0), held or
  not. No hazard on this kernel. That holds by the kernel's behaviour, not
  by rule 36's construction, so a test holds it on every kernel the tests
  run on: `sandbox::tree::tests::a_file_of_the_tree_held_open_for_writing_starts_through_the_sandbox_s_overlay`
  lays the overlay by the sandbox's own `lay_the_overlay`, its options and
  all, in a user and mount namespace of its own, while the test process
  holds the file open for writing (and finds it busy started directly).
  Where a kernel makes the overlay's file busy, it fails saying that the
  leaves are to be written by a process of their own. The first
  measurement's commands, as one `bash` run on atomos-build4:

  ```
  d=$(mktemp -d); mkdir "$d/lower" "$d/upper" "$d/work" "$d/merged"
  cp /bin/true "$d/lower/prog"
  exec 3>>"$d/lower/prog"
  "$d/lower/prog"; echo "direct, held: $?"
  unshare -rm bash -c "mount -t overlay overlay -o lowerdir=$d/lower,upperdir=$d/upper,workdir=$d/work $d/merged && { $d/merged/prog; echo \"through overlayfs, held: \$?\"; }"
  exec 3>&-
  # the same mount and start again, unheld
  ```
- **atomos-testd's operator fixtures** (`fixtures.rs`, `linked`) and **the
  backup hub's endpoint** (`probe/hub.rs`): written by the daemon after
  `tunnels::keep` has started a thread that runs `wg` every two seconds,
  where the test layer lists devices, against §5d rule 36's clause for
  code outside the tests: roadmap M0.280.
- The rest are safe: written by a child process, read by an interpreter,
  never started, or written before the process has a thread.
