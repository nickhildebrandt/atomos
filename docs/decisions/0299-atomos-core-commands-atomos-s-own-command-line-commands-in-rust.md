# 0299 -- atomos Core Commands: atomos's own command-line commands in Rust, compatible with GNU, in a domain of their own

**Date:** 2026-12-23 · **Status:** proposed: it records the owner's
decisions of 2026-12-23 (voice, 02:51 to 08:18, listed in the context)
and of 2026-12-27 and 2026-12-28 that changed them, and the means are the
proposal of the study corecommands (its report, section 14, with the
intake round r26's points), put to the coordinator; the decided form of
each later word is written in, with its row; nothing of it is built on
this base but the rows already marked so (roadmap M24.30 to M24.54,
M24.58, M24.61, M24.63) · **Reads:**
[0071](0071-the-command-reference-from-the-grammar.md) and
[0070](0070-the-manual-built-by-mdbook-as-a-library.md) (one grammar,
GNU's, and no manual pages, as already amended there),
[0077](0077-oracles-from-pinned-debian-packages.md) (an oracle that must
match the image from atomos's own build, as 0300 amended it),
[0285](0285-the-command-line-standard.md),
[0302](0302-what-a-machine-says-of-itself.md) (the status tools; point
11's sentence said there too),
[0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(the command line English throughout), Q-055, Q-094, Q-519 and Q-636
(overtaken there by the owner's later words, so this record amends
none of them) · **Paragraphs:** §1, §3, §6b, §8a, §11, §12

## Context

The owner decided on 2026-12-23 that atomos's command-line commands are
its own, in Rust, replacing coreutils, findutils, grep and as many small
tools as sensible: compatible with GNU, faster and safer
(D-20261223-0251); and, the same night: dash is `/bin/sh` in every image
and bash is not in the standard image (D-20261223-0254); fish, adopted
into the repository, is the standard interactive shell, with no zsh or
bash (D-20261223-0301), and becomes the atomos Shell under a name of its
own, GPL-2.0-only kept (D-20261223-0426); Microsoft Edit and jaq are
adopted for the terminal, OpenSSH stays, and standards are never
lowered (D-20261223-0305); patch and xxd are not among the commands
(D-20261223-0312); the commands serve the running image's data only --
no rsync, nc, user or partition tools, no exotic coreutils; gzip, xz,
zstd, a continuous traceroute, disk and port health are in
(D-20261223-0317); a familiar command atomos does not ship is answered
with atomos's own (D-20261223-0338); `lsnetwork` replaces ip and ss
(D-20261223-0340); atomos's own tools get their own command lines, read
only (D-20261223-0444); one way to read options in all of atomos, GNU's,
not two, and commands may start programs where they need to
(D-20261223-0659-4); the names: aosh for the Shell, texed for the
terminal editor, **atomos Core Commands** for the collection, its
structure the coordinator's (D-20261223-0659-2); the full standard
applies to everything atomos brings in, the Shell included, and the
exception for the Shell's `unsafe` was not granted (D-20261223-0659);
until the Shell is ready people get the unmodified fish
(D-20261223-0659-3); a short error message of a core command reads
exactly like GNU's, help and manual in atomos's own words
(D-20261223-0818-4).

Later words changed parts of the study's draft: none of atomos's
commands may be slower or worse than GNU's, a hard requirement
(D-20261227-0946-3); util-linux is compiled by atomos and taken as it
is, fdisk included, and whatever of it was begun or planned as atomos's
own leaves the plan (D-20261227-1045-3, D-20261227-2310); the
documentation is English and on the web alone, there are no manual
pages, and `--help` is the only help in the terminal, for foreign
programs too (D-20261227-1912-7, D-20261227-2253-5; no command explains,
D-20261227-2120-2); the command line is English throughout
(D-20261227-1936-3); there is no command `lshardware`: hardware is shown
in the dashboards and the Resource Monitor and its terminal form, from
the one library (D-20261228-0305-7, replacing D-20261223-0335).

The study corecommands (`~/tcc/offload-logs/corecommands-report.md`)
inventoried the commands and their callers, set the clean-room rule,
measured GNU, uutils and a prototype of cp and find on the build
machines, and proposed this record (its section 14).

## Decision

1. **Domain.** `crates/commands/` is a domain of its own: it depends on
   the foundation alone, nothing outside depends on it, and atomos's
   services never call these commands -- they are for people and their
   scripts. The folder comes with the move of the domains (01-movedomain).

2. **Shape.** One crate per family (shell, files, text, search, archive,
   process, system, disk, terminal, network, users, editors) and
   `atomos-commands-common`; one module per command; each command a
   library function with an explicit invocation context and no
   process-wide state (M24.30).

3. **One executable,** `atomos-commands`, installed under every command's
   name as hard links, dispatched on the name it was started by; never
   set-ID, no file capabilities. Separate programs only for a security
   domain or a licence: `ping` (with traceroute), aosh, `resmon`
   (self-confined), and the confined runner of the file-system tools
   (M24.53). `login`, `getty`, `sulogin` and the rest of util-linux are
   util-linux's, built by atomos and not rewritten (D-20261227-2310).
   atomos's own read-only command lines -- `lsnetwork`, `atomos logs` --
   are no GNU commands and follow the own tools' rule (D-20261223-0444).

4. **House rules** (the report's section 6): one descriptor file-system
   layer and walk; one create, one replace; identity guards; errors
   gathered to the worst status; one output writer; checked numbers; one
   display function for foreign names; self-confinement of the commands
   that parse foreign data ([0139](0139-the-desktop-s-helpers-confine-themselves.md));
   no `unsafe`, no NSS, no locale of the C library.

5. **Clean room** (the report's section 3): no author reads GPL or LGPL
   source; GNU's manuals, `--help`, POSIX and black-box runs are the
   specification; GNU's test suites run as an outside oracle only. A
   short error message reads exactly like GNU's; help is in atomos's own
   words (D-20261223-0818-4).

6. **Acceptance per family:** the gates G1 to G12 of the report's section
   4, with X = 1.00 against GNU and uutils -- no command slower or worse
   than GNU's (D-20261227-0946-3) -- and every GNU behaviour test passed
   on an unmodified suite.

7. **Documentation:** every command documents itself completely by
   `--help`, in English, generated from its grammar and checked against
   it; it is the only help in the terminal. There are no manual pages and
   no `man` that fetches them, for atomos's commands or for foreign ones
   (D-20261227-1912-7, D-20261227-2253-5); the documentation is on the
   web.

8. **Exceptions to CONTRIBUTING, named:**
   - §6b: the commands domain writes standard output through its own
     GNU-shaped writer in `atomos-commands-common`, not atomos-output;
     the contract stage's print rule admits that one writer.
   - §3: commands whose job is to start a program a person names (find's
     `-exec`, `-execdir` and `-ok`, xargs, env, nice, timeout, nohup)
     start it through `atomos-syscall`'s `spawn`, never through a shell;
     the file-system tools' runner likewise; exceptions and limits per
     program (D-20261223-0659-4).
   - **One grammar, GNU's, in all of atomos** (D-20261223-0659-4): the
     commands read their options through the one grammar model of
     `atomos-arguments` (0071 as amended, M3.219), as every atomos
     program does; the study's two parsers -- clap beside getopt_long --
     are overtaken. Help's completeness, the completions, the web
     reference and the familiar table's parse check read that one model.

9. **aosh**, the atomos Shell (fish adopted and renamed: every adopted
   program carries a name of its own), is a GPL-2.0-only program of its
   own. It shares atomos's crates wherever they fit or can be extended
   (D-20261223-0438-2); how a shared crate's licence meets the Shell's is
   the licence rules' (D-20261223-0532: atomos stays Apache-2.0;
   D-20261224-1329-2: copyleft may be linked, a program's licence follows
   what it links) and its block's (50-aosh), not this record's. The full
   standard applies to it: no exception for its `unsafe`; what is left
   after the safe replacements goes to the owner as a list
   (D-20261223-0659). Until it is ready, the unmodified fish is the
   interactive shell (D-20261223-0659-3).

10. **Interim** until a family passes its gates: the upstream GNU
    releases built by atomos; the cutover moves the names family by
    family (M24.51). util-linux is no interim: it stays.

11. **What changes a project, and what is a departure:** only the atomos
    command line's signed acts change what a project declares; an act by
    hand as root is a departure, detected and warned of, and gone at a
    restart outside kept datasets. The upstream programs that stay on a
    machine and can write its state are listed with their detectors, each
    a departure of the one status model: the live nftables ruleset (its
    digest against the image's), journald's retention, `zfs` and `zpool`
    (kept on the image for emergencies, D-20261223-0422), kubectl on
    cluster images, and a systemd unit changed, masked or overridden at
    run time (M24.58). The named exceptions of D-20261223-0700 (a virtual
    machine's disk repairs small damage at start and says it; who types
    `fsck -a` has agreed) stand. The same sentence stands in 0302.

## Alternatives

- **uutils' coreutils adopted:** its 14.3 MB multi-call executable
  started 2.73 times slower than GNU's `true` on atomos-build8 (the
  report's section 5), and it is not atomos's own.
- **GNU's coreutils kept:** C, and not atomos's own; it stays only as the
  interim of point 10.
- **One program per command:** one executable lets a pipeline share one
  file's pages and started faster than GNU in the prototype (find
  0.73 ms against 1.1 ms; the report's section 12).
- **Two parsers:** refused by the owner (D-20261223-0659-4).

## Consequences

- The carriers are the briefs of the intake round r26 (40-syscallcommands,
  40-processcalls, 41-commandsbase, 42-commandsoracle and the families'
  blocks, 48-texed, 49-jaqadopt, 50-aosh, 52-familiartable,
  56-fsdispatch, 60-commandscutover, among others), each with its row.
- `lshardware` of the study's draft is gone (D-20261228-0305-7); 0302's
  and 0099's mentions of it are theirs to amend.
- Manual pages in the image and a `man` that fetches pages, which the
  study proposed for Q-055, Q-519 and Q-636, are not built
  (D-20261227-1912-7, D-20261227-2253-5); BusyBox, which Q-094 kept in
  the initramfs, has left the boot image by the owner's word there.
