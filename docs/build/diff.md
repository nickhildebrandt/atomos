# What a change of the project changes

`atomos diff -p <path> --baseline <path>` shows what a change of the
project changes in each image, **before anything is built** (the owner,
2026-12-24). Each machine of the project and of its **baseline** -- the
state the change is measured against, an earlier commit's checkout -- is
read and planned as `validate` reads and plans it, by its name in both,
and the two are compared machine by machine. A machine only the project
has is new, and everything of it is added; one only the baseline has is
gone.

Each part is what atomos derives already, said where it changed:

| Section | What it says |
| --- | --- |
| **Steps changed** | Each step of the build that is new or changed -- with its place in the plan, and what it said before where its summary is another -- or gone, numbered once per machine -- the project's in its order, then those gone -- with how many steps after it run again because of what they are built on, and where it is written. A step's key chains every step before it ([the plan](plan.md)), so one change early takes every step after it with it: that is said once here, as a count, not once a step. Each change counts every such step after it, so a step after two changes is counted under both, as the count row says; that row's number is each step once |
| **Built again** | Each step that runs again only because of what it is built on, by its place in the plan, naming the first change before it by its number -- or saying that only the order of the steps before it is another |
| **Packages** | Each Debian package a step installs now, or no longer, with the line that asks for the step |
| **Decisions** | Each decision of the summary whose answer is another, from what to what, and those new or gone |
| **Openings** | Each port the firewall opens or no longer opens, on which network, and why, with the line that asks for it: the list the firewall writes its rules from (`atomos_config::openings`), not a second account of them. It is what the machine itself answers; what crosses it -- a route and its ports, an echo -- and a narrowing to countries are told under **Reaches** |
| **Claims** | Each claim the image makes added, gone, or asking otherwise -- packages, services, accounts, files, the firewall, everything its test holds it to -- with the line it comes from |
| **Reaches** | Who reaches what: each claim of who reaches the machine or crosses it -- each route and its ports, each pair of networks kept closed, each echo, each service from the networks it is reached from and those it is not, the operator's own tests of a port, a route or an echo -- that the ruleset answers otherwise, or that is new or gone, with the answer: `reached`, `depends` (on a set the machine fills at run time, such as a country's addresses, a limit or what a packet carries, said as `when ...`), `partly` or `unreached`, and the rule or policy that decides. The answers are the ruleset's own, read as the kernel will load it ([the firewall](../modules/firewall.md#who-reaches-what-before-the-build)), and the ones planning worked out: nothing is asked again; a rule is known by its text and comment, never by its line |
| **Findings** | Each finding of the catalogue raised now, or no longer, with the line that raises it |
| **Commands of variables** | Each variable whose value is a command's, its declaration -- program and arguments, where it runs, its time limit, how its output is read -- added, gone or declared otherwise: the command itself is not run here (REQ-CONFIG-724) |
| **Depending on a command's value, not run here** | Each step, package, decision, opening, claim, reach or finding that a command's value feeds, neither changed nor unchanged: what it is depends on what the command prints, which only its build knows. Found by reading each side twice, a stand-in of one form and then of another in the value's place: what differs between the two is what the value feeds |

A place is said as the configuration's refusals say theirs --
`path:line:column`, the field after it, `gw.atomos.yaml:22:11: keyboard`
-- so that the file is named: the machine's own, or the project's where
the machine takes the value from there; the column where it is known -- a
claim's origin mostly knows its line alone. A value nobody wrote is said as its
field and `(default)`, and names no file. The summary's first rows say the files, how many
changes there are and how many steps run again because of them, and the
risk where its level is another. A thing is known across the two by what it
is, never by where it is written: a line that moved and says the same is no
change. It reads both and the files they name, runs no command a variable names
(R139-7: only a command that builds an image runs one), asks nothing of the
network itself, and writes nothing. The progress is one route, `Compare
<project> with <baseline>`, a step a machine and a side. A machine a check of
which waits for its build -- a value only the command's output gives, where a
field's type needs it -- is said in a summary of its own and as a member
`{"machine", "waits": {"baseline" or "project": what}}`, not compared and not
refused; where a side's project file itself waits, nothing is compared and the
answer is `{"machines": [], "waits": what}`. The baseline is read by this
atomos: a machine either side of which `validate` refuses -- a checkout older
than a change of the configuration's form, say -- is said with what refused
it, in a summary of its own and as a member `{"machine", "refused":
{"baseline" or "project": why}}`; every other machine is compared all the
same, and the command then fails. With every machine compared, it exits with
0 whether or not anything changed; `--json` answers every change as one
document on standard output, its members those of the summary: every step that
runs anew is a member, a change with its number as `cause`, a step built on
one with that number as `on`.

A baseline is compared whatever it is a baseline of; where its name in its
`atomos.project.yaml` is another than the project's, the answer says first
that it is another project (`--json` gives both names, always, as `names`): the
name is what a project is called by everywhere, which no ordinary change
touches, where its administrators' keys change with every administrator
admitted or renewed, and a project may have none.

Both sides are projects, each named by its directory or its
`atomos.project.yaml`; `-m` names the machines to compare. A side that
names none is refused as that side -- `the baseline, ../nowhere, does not
exist`, `holds no project`, `is a machine's file` (with its project and the
`-m` to give) -- with what makes one: `atomos init <PATH>` a project, `git
worktree add <PATH> <COMMIT>` a baseline. The baseline is
a directory, never a Git revision: no part of atomos reads a Git repository
([CONTRIBUTING](../../CONTRIBUTING.md) §5). `git worktree add ../baseline
HEAD` makes the last commit's. What a build wrote beside the project --
the instance's root, its SSH host authority, a machine's certificate --
binds both sides alike: it is the instance's, not a commit's, a checkout
holds none, and it is no change of the project. What is said of the
project's administrators' keys is said of the project alone: the baseline
is never built, and a key renewed since is no reason to refuse its past.

```
$ atomos diff -p docs/listings/diff/project --baseline docs/listings/diff/baseline
Compare docs/listings/diff/project with docs/listings/diff/baseline · 2 steps
 ✓ [1/2] Plan the baseline's gw                                                               [..] s
 ✓ [2/2] Plan the project's gw                                                                [..] s
┌─ Changes to gw ──────────────────────────────────────────────────────────────────────────────────┐
│ Baseline     docs/listings/diff/baseline/gw.atomos.yaml                                          │
│ Project      docs/listings/diff/project/gw.atomos.yaml                                           │
│ Build steps  2 changes; 11 steps built on them run again, and a step can be counted under more   │
│              than one change; 14 keep their keys, and a build takes their results from the cache │
│              where it holds them                                                                 │
├─ Steps changed ──────────────────────────────────────────────────────────────────────────────────┤
│ Change  Does                         What                         From                           │
│ 1       Install packages: tcpdump    new at step 15; 11 steps                                    │
│                                      built on it run again                                       │
│ docs/listings/diff/project/gw.atomos.yaml:10:5: packages                                         │
│ 2       Configure the journal: in    changed at step 17, was                                     │
│         memory, 30 days              "Configure the journal: in                                  │
│                                      memory, 90 days"; 10 steps                                  │
│                                      built on it run again                                       │
├─ Built again ────────────────────────────────────────────────────────────────────────────────────┤
│ Step  Does                             Why                                                       │
│ 16.   Set hostname: gw                 built on change 1                                         │
│ 18.   Write atomos Setup's target,     built on change 1                                         │
│       its install program's service                                                              │
│       and what the image declares its                                                            │
│       installation lays out                                                                      │
│ 19.   Install the power service: the   built on change 1                                         │
│       power profiles and the empty                                                               │
│       battery's power-off                                                                        │
│ 20.   Serve the machine's status       built on change 1                                         │
│       (atomos-node serve-status)                                                                 │
│ 21.   Write OS identification: gw      built on change 1                                         │
│ 22.   Set system locale: C.UTF-8       built on change 1                                         │
│ 23.   Sleep: the way to sleep and      built on change 1                                         │
│       back held in memory                                                                        │
│ 24.   Set timezone: UTC                built on change 1                                         │
│ 25.   Load the enforced AppArmor       built on change 1                                         │
│       profiles at each start                                                                     │
│ 26.   Place the base and the workload  built on change 1                                         │
│       in slices, PID 1 beside the                                                                │
│       base                                                                                       │
│ 27.   Hold every program's TLS to the  built on change 1                                         │
│       cryptography standard                                                                      │
├─ Packages ───────────────────────────────────────────────────────────────────────────────────────┤
│ Change  Package  From                                                                            │
│ added   tcpdump  docs/listings/diff/project/gw.atomos.yaml:10:5: packages                        │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ Decision  Decided                             Before                              Why            │
│ journal   in memory, at most 64 MiB, 30 days  in memory, at most 64 MiB, 90 days                 │
│ no pool is declared, so it is lost at every boot; the journal is security evidence, and the      │
│ project's `retention.security_evidence` says 30 days, line 12 of its file                        │
├─ Claims ─────────────────────────────────────────────────────────────────────────────────────────┤
│ Change   Claim                       From                                                        │
│ changed  journal:keep                docs/listings/diff/project/atomos.project.yaml:12:22:       │
│                                      retention.security_evidence                                 │
│ added    packages:installed/tcpdump  docs/listings/diff/project/gw.atomos.yaml:10:5: packages    │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos diff -p docs/listings/diff/project --baseline docs/listings/diff/baseline -m gw --json
...
{
  "result": {
    "names": {
      "project": "diff",
      "baseline": "diff"
    },
    "machines": [
      {
        "machine": "gw",
        "baseline": "docs/listings/diff/baseline/gw.atomos.yaml",
        "project": "docs/listings/diff/project/gw.atomos.yaml",
        "steps": [
          {
            "change": "added",
            "cause": 1,
            "position": 15,
            "module": "packages",
            "summary": "Install packages: tcpdump",
            "declared": {
              "field": "packages",
              "file": "docs/listings/diff/project/gw.atomos.yaml",
              "line": 10,
              "column": 5
            },
            "runs_again": 11
          },
          {
            "change": "built_on",
            "on": 1,
            "position": 16,
            "module": "hostname",
            "summary": "Set hostname: gw"
          },
...
        ],
        "kept": 14,
        "packages": [
          {
            "change": "added",
            "name": "tcpdump",
            "from": {
              "field": "packages",
              "file": "docs/listings/diff/project/gw.atomos.yaml",
              "line": 10,
              "column": 5
            }
          }
        ],
        "decisions": [
          {
            "change": "changed",
            "about": "journal",
            "was": "in memory, at most 64 MiB, 90 days",
            "now": "in memory, at most 64 MiB, 30 days",
            "because": "no pool is declared, so it is lost at every boot; the journal is security evidence, and the project's `retention.security_evidence` says 30 days, line 12 of its file"
          }
        ],
        "openings": [],
        "claims": [
          {
            "change": "changed",
            "id": "journal:keep",
            "from": {
              "field": "retention.security_evidence",
              "file": "docs/listings/diff/project/atomos.project.yaml",
              "line": 12,
              "column": 22
            }
          },
          {
            "change": "added",
            "id": "packages:installed/tcpdump",
            "from": {
              "field": "packages",
              "file": "docs/listings/diff/project/gw.atomos.yaml",
              "line": 10,
              "column": 5
            }
          }
        ],
        "reaches": [],
        "findings": []
      }
    ]
  },
  "findings": []
}
```

Who reaches what is the network's part of the same command, one model and
one output: each question -- whether a client of one network reaches the
machine at a port, or a host beyond it -- is a claim the image's test asks,
and each is answered by the machine's ruleset itself, read as the kernel
will load it, with the rule that decides. The build asks the same before
anything is built, and refuses a plan whose ruleset answers a claim
otherwise ([the firewall](../modules/firewall.md#who-reaches-what-before-the-build)).
To ask a question of your own, write it as a test of the machine -- a
port, a route or an echo from a network -- and it is answered here and on
the running machine alike. The picture of the network in the project's
generated documentation, which shows the same data and marks what changed,
is drawn by the documentation's figures from these answers
([roadmap](../planning/roadmap.md), the rows of `atomos diff` and M21.55).
