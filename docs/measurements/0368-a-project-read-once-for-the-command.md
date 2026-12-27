# 0368 -- A project read once for the command

**Date:** 2026-12-25; amended 2026-12-27 (the reads counted on develop,
and the port onto its `reading::Resolution`, section 5)
**Question:** `atomos validate` read, resolved and assembled its whole
project once for every machine it validated, and twice more besides
(archreview-r54 R54-7, measured there on develop 247899385a; again by
archreview-r61 R61-8 on develop c533a1e053 and on foldtrain3 e0bd81c7a4):
the reference project took 1,852 ms at 67 machines on G, about 21 ms a
machine, most of it its three `command:` variables run again for each.
What does reading the project once for the command (roadmap M3.283,
REQ-BUILD-696) take off, at one machine and at seventy, and does anything
a command says change?
**Answer:** **The time a machine costs, between 22 and 70 machines,
falls from about 29 ms to about 2.4 ms, and the reference project with 64 desk classes more (70
machines) from 2,186 ms to 320 ms, a seventh.** A project of one machine
without a `command:` variable is where it was (examples/ci 12.2 ms both
ways); one with a command variable gains that command's second run
(docs/listings/variables 32.8 to 21.1 ms). Least squares over the
reference with 6, 10, 22 and 70 machines: before 240 ms + 22.2 ms a
machine + 0.080 ms a machine squared; after, linear, 178 ms + 1.9 ms a
machine -- 150 ms + 2.4 ms a machine without the six-machine row, which
is two-peaked (section 3). What every run said is the same before and after, but for the
timings, in all ten projects; the one refusal that changes is the one
meant to: a machine's file that is not there.
**The slowing of foldtrain3 is not this:** archreview-r61 found examples
foldtrain3 does not change slower there than on develop (ci 9.1 to 11.7
ms, lobby 9.7 to 15.3 ms). Those examples have one machine and no
`command:` variable, and read once they take what they took (ci, lobby,
laptop-desktop within 0.7 ms of their base): the repetition this record
removes is no part of it. The reference project's own intercept, about
150 ms with its six machines here against 33 ms with three on G, is the
line's: its routes plan and gather 101 ms of the 156 ms (the timeline
below).

## 1. Input and hardware

- **Host:** atomos-build13, an Azure Spot VM (`build-vms.md`): AMD EPYC
  9V45, 64 vCPUs, 256 GiB, Linux 6.12.122+deb13-cloud-amd64, the work on
  XFS on `/dev/md127` (`/srv/work`), rustc 1.101.0. Run units
  `atomos-resolveonce-measure-run-20261225T053725-3851730` (run 1, load
  average 52 when it started) and
  `atomos-resolveonce-measure-run-20261225T055109-420855` (run 2, load
  average 0.5 when it started, 18 at its end).
- **Base:** `refs/lanes/foldtrain3-23bfd9a950` (foldtrain3's pin, which
  carries yamlsubstitution's `Resolution`); **change:** this block's
  staged change on it. Both release builds (`cargo build --locked
  --release -p atomos-cli --bin atomos`) of one scratch tree, the base
  checked out beside it at its `HEAD`.
- **Projects:** examples/ci, examples/laptop-desktop, examples/lobby,
  docs/listings/variables, examples/office, examples/studio,
  docs/schema/reference (6 machines on this base), and the reference with
  4, 16 and 64 desk classes more on `desk.atomos.yaml` -- archreview-r54
  C2's construction: before its `- name: desk` entry, `n` times,

  ```
  sed -i "/^  - name: desk\$/i\\  - name: desk$i\\n    file: desk.atomos.yaml\\n    site: berlin\\n    instances: many" atomos.project.yaml
  ```

## 2. Method

Each run of either binary is `prlimit --as=8589934592 unshare -rn <atomos>
validate <project>`, output thrown away, timed by `date +%s%N` around it:
an address space of 8 GiB, and a network namespace of its own, in which
the resolvers the projects name fail at once (archreview-r54 C2's
harness; the harness alone costs about 5 ms). Per project, one untimed
run of each first, its output kept; then 30 rounds, each the base then the
change, so that both meet the same load. A median is the lower of the two
middle runs, the 15th of 30; p10 the 4th and p90 the 27th. The outputs
of the untimed runs were compared with every `<n>.<n> s` timing taken off
their lines.

## 3. Results

Run 2, milliseconds; every run is in [results.tsv](0368-a-project-read-once-for-the-command/results.tsv):

| project | machines | base median | base p10-p90 | change median | change p10-p90 |
| --- | --- | --- | --- | --- | --- |
| examples/ci | 1 | 12.2 | 11.7-14.1 | 12.2 | 11.6-13.3 |
| examples/laptop-desktop | 1 | 14.0 | 13.4-15.5 | 14.1 | 12.6-15.0 |
| examples/lobby | 1 | 13.1 | 11.7-15.3 | 13.0 | 11.4-15.0 |
| docs/listings/variables | 1 | 32.8 | 31.1-34.8 | 21.1 | 19.7-23.1 |
| examples/office | 2 | 24.3 | 22.1-28.6 | 22.8 | 21.1-26.2 |
| examples/studio | 4 | 40.6 | 39.9-49.4 | 37.6 | 36.8-47.0 |
| docs/schema/reference | 6 | 403.7 | 356.6-428.2 | 223.7 | 168.1-242.5 |
| reference, 4 desks more | 10 | 430.1 | 393.2-538.0 | 174.1 | 154.7-248.2 |
| reference, 16 desks more | 22 | 779.3 | 742.2-1,011.8 | 204.4 | 195.8-308.9 |
| reference, 64 desks more | 70 | 2,186.3 | 2,175.9-2,372.0 | 319.7 | 316.6-326.8 |

Run 1, under a load average of 52 on the 64 vCPUs (medians; its single
runs were not kept): reference 315.6 / 156.4, 10 machines 434.0 / 179.3,
22 machines 888.9 / 237.0, 70 machines 2,597.7 / 370.8, docs/listings/variables
27.5 / 16.7, the one-machine examples within 0.7 ms of each other.

The reference's six-machine row is two-peaked in both runs (the change's
fastest 161 ms, its median 224 ms in run 2, 156 ms in run 1): it is the
load, not the change, which lowers every other row.

**Where the time goes**, by the command's own timeline (`ATOMOS_TIMINGS`,
roadmap M15.49), the change, the reference with 6 and with 70 machines:

| step, summed over the routes | 6 machines | 70 machines |
| --- | --- | --- |
| every route | 101.3 ms | 254.4 ms |
| Derive build plan | 28.4 ms | 64.0 ms |
| Gather the files and values the build reads | 28.0 ms | 52.4 ms |
| Check schema and coherence | 3.9 ms | 19.0 ms |
| Read configuration and resolve variables | 0.0 ms | 0.0 ms |

Before, the step "Read configuration and resolve variables" took about
21 ms **in every route** (a run of the base at 70 machines: 20.5 to 24.4
ms, 70 times, 1,536 ms in all), the whole project read again each time. After, it takes nothing
in any route: `validate` asks what the machines need of each other
(Q-464) before its first route, and that reads the project, once.

**The missing machine file**, examples/office without gw01.atomos.yaml,
`COLUMNS=100`:

```
before: error: cannot read ./gw01.atomos.yaml: No such file or directory (os error 2)
after:  error[value-refused]: ./atomos.project.yaml:47:11: machines.name: the machine "gw01" is described in no file that reads
                          expected: ./gw01.atomos.yaml, a file this user can read
                          found:    nothing at ./gw01.atomos.yaml
                          write the machine's file there -- a machine joins its project with a line here and a file of its own -- or name the file it is described in with the entry's `file`
```

## 4. Conclusion

Reading the project once for the command takes the per-machine cost of
`validate` from ~29 ms to ~2.4 ms -- what is left is each machine's own
plan and gather -- and makes the time linear in the machines. archreview-r54's
estimate for 67 machines, ~0.15-0.2 s from 1.85 s on G, holds in its
ratio; on foldtrain3, whose intercept is higher, it is 0.32 s from 2.19 s.
A `command:` variable runs once a command, whatever the number of
machines (tests: `crates/atomos-cli/tests/resolution.rs`, the reading's
unit tests). A project that has published from here keeps a velocity
brake's record, whose alerts every command says first (decision 0097):
none of these projects does. Where one does, the alerts read the
project's file for its limits, and no machine's file (section 5). The
5 ms poll each command still waits on is 05-programpolls'.

## 5. Amended 2026-12-27: the reads on develop, and the port

Develop gained a reading of its own after this record was taken,
`reading::Resolution` (Q-328): one place that resolves every file of a
project once. Whether it left anything for this block was counted on
develop b39b29f31d, not timed: each file of a project given a
`command:` variable whose command, `mktemp`, leaves a file each time it
runs, and the files counted after one run of each command through the
binary (the measuring tests were this block's tests/resolution.rs,
tests/brake.rs and tests/vault.rs with their assertions turned into a
count each), on develop (atomos-build16, run unit
`atomos-foldtrainn-ro-run-20261227T140918-1865499`) and on the port
below (atomos-build10, `atomos-foldtrainn-ro-run-20261227T143204-2800005`).
Runs of the project's command, and of each machine's:

| command | machines | develop: project's | develop: each machine's | port: project's | port: each machine's |
| --- | --- | --- | --- | --- | --- |
| `validate` | 1 | 4 | 3 | 1 | 1 |
| `validate` | 2 | 5 | 4 | 1 | 1 |
| `validate` | 5 | 8 | 7 | 1 | 1 |
| `validate <one machine's file>` | 2, 5 | 4 | 2 | 1 | 1 |
| `validate`, the brake keeping a record (named not at all, by `.`, by the file) | 2 | 5 | 4 | 2 | 1 |
| `build` of every machine, stopping at its init | 3 | 5 | 2 | 1 | 1 |
| `build` of one machine's file, stopping at its init | 3 | 4 | 1 | 1 | 1 |
| `doc show` | 3 | 2 | 1 | 1 | 1 |
| `brake show` | 3 | 3 | 0 | 1 | 0 |
| `approve`, the brake keeping a record | 1 | 4 | -- | 2 | -- |
| `brake show`, the brake keeping a record | 1 | 3 | -- | 2 | -- |
| `vault init` | 1 | 4 | -- | 1 | -- |
| `vault set` | 1 | 2 | -- | 1 | -- |
| `vault list` | 1 | 1 | -- | 0 | -- |
| `vault verify` | 1 | 2 | -- | 1 | -- |
| `vault rename` | 1 | 3 | -- | 1 | -- |
| `vault delete` | 1 | 2 | -- | 1 | -- |

Develop read the project once for the alerts every command says first
(whatever the brake held), once to find the machines, again for every
machine it validated or built -- every machine's file with it -- and once
more, every machine's file with it, for what the machines need of each
other (Q-464); and every machine's file once more for the project's
workloads: `validate` of n machines ran the project's commands 3 + n
times and every machine's 2 + n times, n(2 + n) runs of the machines'
commands in all -- at seventy machines 73 and 5,040. That is
what this record's timings removed, and develop's `Resolution` had not:
each route made one of its own.

So the block was ported onto develop's reading rather than dropped:
what is read, assembled and met once is a field of `reading::Resolution`
-- its machines' files, their assembly, the judgement of their needs,
each filled the first time it is asked for -- and every machine of the
command carries the one `Resolution` (`Place::Machine`). Two parts of
the block were left out. Its kept reading of the project made for the
alerts, held for the command in a static, is not ported: where the
brake keeps a record, the alerts read the project's file for its limits
once more (no machine's file), and a project that never published from
here is not read for them at all: the 2 of the table where the brake
keeps a record is the alerts' reading and the command's. And the
summary of the project's variables said once for a run of several machines is not ported:
develop says no variable's value (REQ-BUILD-717), and each machine's
summary says where its variables came from as before. The timings of
sections 3 and 4 are the block's on foldtrain3 and were not taken again
on develop; the repetition they measure is the one counted here.
