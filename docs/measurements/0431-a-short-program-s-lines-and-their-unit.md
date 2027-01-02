# 0431 -- A short program's lines and their unit

**Date:** 2026-12-26
**Question:** A program that says one line and ends is often gone before
journald reads the line, and journald learns a line's unit from its
sender's `/proc`. How often does such a line come without its unit, said
by journald's socket (the native protocol) and said by the stream systemd
opens for the program's standard error, and which fields does a line said
by the stream give up (roadmap M0.472, decision 0256 as amended
2026-12-26)?
**Answer:** **Said by the socket, 32 and 25 lines of 1000 came without
their unit; said by the stream, 2 and 12.** The stream is 2 to 16 times
surer for a unit of its own user, about 4 times over both rounds (14 of
2000 against 57), and not sure: journald takes the unit
systemd names in the stream's header from a root peer alone, and for any
other reads the sender's `/proc` at the stream's first line as it does for
a datagram. A line said by the stream keeps its priority, the program's
name and its text, and gives up `MESSAGE_ID`, `CODE_FILE`, `CODE_LINE`,
`CODE_FUNC` and every field of the program's own; the message's name
stays at the head of the text (`[clock-synchronised] ...`).

---

## Input and hardware

- The tree: block `shortprogramlines` on `d5bb440740` (2026-12-26), the
  program `atomos-time` built `--release` from it.
- atomos-build14: 64 processors, Debian 13, systemd 257.13, kernel 6.12;
  the user manager of the slot's account, its journal persistent. The
  machine's load average fell from 55 to 22 over the run (other lanes'
  builds), the one-minute figure at each round's start and end below.

## Method

The program is `atomos-time wait 0`: it finds the clock synchronised at
once, says one entry (`clock-synchronised`, with its `MESSAGE_ID` and its
code's place) and ends. Each run is a transient user unit of its own,
started and waited for one after the other:

    systemd-run --user --quiet --collect --wait -p Type=oneshot \
        --unit=<tag>-<batch>-<i> target/release/atomos-time wait 0

1000 runs make a batch. In a native batch systemd names the program's
standard error the journal's stream (`JOURNAL_STREAM`), so
`atomos_journal::System` says the entry by the socket; a stream batch adds
`-p UnsetEnvironment=JOURNAL_STREAM`, so it says it on its standard error.
Two rounds, each a native batch and then a stream batch. Each batch's
entries were read as `journalctl --user -o json --since=@<start>
--until=@<end> SYSLOG_IDENTIFIER=atomos-time` and counted with and without
`_SYSTEMD_USER_UNIT`; the fields of the first entry of each kind listed.

## Results

| Round | Load at start, at end | Batch | Entries | With their unit | Without |
|---|---|---|---|---|---|
| 1 | 54.69, 37.19 | socket | 1000 | 968 | 32 |
| 1 | | stream | 1000 | 998 | 2 |
| 2 | 37.19, 22.35 | socket | 1000 | 975 | 25 |
| 2 | | stream | 1000 | 988 | 12 |

An entry with its unit, said by the socket: `CODE_FILE CODE_LINE MESSAGE
MESSAGE_ID PRIORITY SYSLOG_IDENTIFIER` and journald's own fields
(`_SYSTEMD_UNIT`, `_SYSTEMD_USER_UNIT`, `_SYSTEMD_CGROUP`,
`_SYSTEMD_INVOCATION_ID`, `_CMDLINE`, `_EXE`, ...). Said by the stream:
`MESSAGE PRIORITY SYSLOG_FACILITY SYSLOG_IDENTIFIER _STREAM_ID` and the
same of journald's. An entry without its unit, either way, keeps only
`_PID`, `_UID`, `_GID`, `_BOOT_ID`, `_MACHINE_ID`, `_HOSTNAME`,
`_TRANSPORT` of journald's: no unit, slice, group, invocation or command
line.

An earlier batch of 200 each at a load of about 55 lost 2 lines by the
socket and none by the stream (the block's second run); 0256 recorded 19
of 200 by the socket on atomos-build5 (2026-12-23).

## Why the stream loses any

systemd's service manager connects a unit's stream as the unit's user and
writes a header naming the unit. journald 257 (`journald-stream.c`, the
same in 263) keeps that name only where the peer's user is root
(`s->ucred.uid == 0`), and acquires the stream's context at its first
line from the peer's `/proc`; the header's name is used where `/proc`
says nothing. So for a root unit the stream keeps the unit every time --
the oracle `ended_sender` of `atomos-journal` holds that with journald
stopped while its root sender says its line and ends -- and for a unit of
another user the stream only narrows the window: the header and the line
arrive at once, and journald reads `/proc` at the line, not at the
connection.

## What follows

The unit builder withholds `JOURNAL_STREAM` from every unit a process of
which ends by itself, and the build's audit holds every image's units to
it (decision 0256 as amended 2026-12-26). The fields the stream gives up
are named there. journald 257 offers no unprivileged barrier;
`Synchronize`, which waits until journald has written every entry queued
before the call, is root's alone there and takes the journal's files
offline. systemd 258 opened it to every user and bounded it (its NEWS):
on it a program may say its lines natively and wait for that answer
before it ends, keeping its unit and every field; the decision records
that as M0.206's next step, measured again then, once the images carry
systemd's own recipe, v263 (M24.78), in place of Debian's 257. Until
then the daemons that end once idle keep their native lines and fields:
for them only the last line is at risk, and the stream would not make
even that sure for a unit not run as root.

The scripts lie beside this record, the lab's as they ran with the
checkout made the repository's root:
[measure.sh](0431-a-short-program-s-lines-and-their-unit/measure.sh) and
[run3.sh](0431-a-short-program-s-lines-and-their-unit/run3.sh), run on
atomos-build14 from the root of the block's tree as `MEASURE="$(cat
docs/measurements/0431-a-short-program-s-lines-and-their-unit/measure.sh)"
bash docs/measurements/0431-a-short-program-s-lines-and-their-unit/run3.sh`.

**Not reproducible:** the run's log (9,067 bytes, SHA-256
`dec61850c365fc9e3a1ae3172b859e66ddfe7f74657e9888f68287e74be03337`) and
the earlier run's (10,370 bytes, SHA-256
`ee1bea27132355de5c7e73f6c743618f5d2a18f7f958c1f8daa7191080039a5d`) name
the home of the account that ran them and are not in the repository; the
record keeps what it read of them.
