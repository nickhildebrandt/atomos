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
| **Build** | Each step a build takes anew, and why: a new step, the step changed (with what it said before, where its summary is another), or built on the first step before it that is new, changed or gone -- a step's key chains every step before it ([the plan](plan.md)), so one change early takes every step after it with it; then each step gone. The steps that keep their keys are counted: a build takes their results from the cache where it holds them |
| **Packages** | Each Debian package a step installs now, or no longer, with the line that asks for the step |
| **Decisions** | Each decision of the summary whose answer is another, from what to what, and those new or gone |
| **Openings** | Each port the firewall opens or no longer opens, on which network, and why, with the line that asks for it: the list the firewall writes its rules from (`atomos_config::openings`), not a second account of them. It is what the machine itself answers; what crosses it -- a route and its ports, an echo -- and a narrowing to countries are told under **Reaches** |
| **Claims** | Each claim the image makes added, gone, or asking otherwise -- packages, services, accounts, files, the firewall, everything its test holds it to -- with the line it comes from |
| **Reaches** | Who reaches what: each claim of who reaches the machine or crosses it -- each route and its ports, each pair of networks kept closed, each echo, each service from the networks it is reached from and those it is not, the operator's own tests of a port, a route or an echo -- that the ruleset answers otherwise, or that is new or gone, with the answer: `reached`, `depends` (on a set the machine fills at run time, such as a country's addresses, a limit or what a packet carries, said as `when ...`), `partly` or `unreached`, and the rule or policy that decides. The answers are the ruleset's own, read as the kernel will load it ([the firewall](../modules/firewall.md#who-reaches-what-before-the-build)), and the ones planning worked out: nothing is asked again; a rule is known by its text and comment, never by its line |
| **Findings** | Each finding of the catalogue raised now, or no longer, with the line that raises it |
| **Commands of variables** | Each variable whose value is a command's, its declaration -- program and arguments, where it runs, its time limit, how its output is read -- added, gone or declared otherwise: the command itself is not run here (REQ-CONFIG-724) |
| **Depending on a command's value, not run here** | Each step, package, decision, opening, claim, reach or finding that a command's value feeds, neither changed nor unchanged: what it is depends on what the command prints, which only its build knows. Found by reading each side twice, a stand-in of one form and then of another in the value's place: what differs between the two is what the value feeds |

The summary's first rows say the files, how many steps run anew and how
many are gone, and the risk where its level is another. A thing is known across the two by what it
is, never by where it is written: a line that moved and says the same is no
change. It reads both and the files they name, runs no command a variable names
(R139-7: only a command that builds an image runs one), asks nothing of the
network itself, and writes nothing. A machine a check of which waits for its
build -- a value only the command's output gives, where a field's type needs
it -- is said in a summary of its own and as a member `{"machine", "waits":
{"baseline" or "project": what}}`, not compared and not refused; where a
side's project file itself waits, nothing is compared and the answer is
`{"machines": [], "waits": what}`. The baseline is read by this atomos: a
machine either side of which `validate` refuses -- a checkout older than a
change of the configuration's form, say -- is said with what refused it, in
a summary of its own and as a member `{"machine", "refused": {"baseline" or
"project": why}}`; every other machine is compared all the same, and the
command then fails. With every machine compared, it exits with 0 whether or not anything
changed; `--json` answers every change as one document on standard output,
its members those of the summary.

Both sides are projects, each named by its directory or its
`atomos.project.yaml`; `-m` names the machines to compare. The baseline is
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
Plan gw from docs/listings/diff/baseline/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
Plan gw from docs/listings/diff/project/gw.atomos.yaml · 6 steps
 ✓ [1/6] Read configuration and resolve variables                                             [..] s
 ✓ [2/6] Check schema and coherence                                                           [..] s
 ✓ [3/6] Check build inputs on this machine                                                   [..] s
 ✓ [4/6] Check secret references against the vault                                            [..] s
 ✓ [5/6] Gather the files and values the build reads                                          [..] s
 ✓ [6/6] Derive build plan                                                                    [..] s
┌─ Changes to gw ──────────────────────────────────────────────────────────────────────────────────┐
│ Baseline     docs/listings/diff/baseline/gw.atomos.yaml                                          │
│ Project      docs/listings/diff/project/gw.atomos.yaml                                           │
│ Build steps  17 run anew, 0 gone; 15 keep their keys, and a build takes their results from the   │
│              cache where it holds them                                                           │
├─ Build ──────────────────────────────────────────────────────────────────────────────────────────┤
│ Step  Does                          Why                           From                           │
│ 16.   Install packages: tcpdump     a new step                    packages:10                    │
│ 17.   Realise the 1 resource(s)     built on "Install packages:                                  │
│       account declares              tcpdump", which is new                                       │
│ 18.   Realise the 5 resource(s)     built on "Install packages:                                  │
│       authority declares            tcpdump", which is new                                       │
│ 19.   Set hostname: gw              built on "Install packages:                                  │
│                                     tcpdump", which is new                                       │
│ 20.   Configure the journal: in     the step changed; was                                        │
│       memory, 180 days              "Configure the journal: in                                   │
│                                     memory, 90 days"                                             │
│ 21.   Write atomos Setup's target,  built on "Install packages:                                  │
│       its install program's         tcpdump", which is new                                       │
│       service and what the image                                                                 │
│       declares its installation                                                                  │
│       lays out                                                                                   │
│ 22.   Install the power service:    built on "Install packages:                                  │
│       the power profiles and the    tcpdump", which is new                                       │
│       empty battery's power-off                                                                  │
│ 23.   Serve the machine's status    built on "Install packages:                                  │
│       (atomos-node serve-status)    tcpdump", which is new                                       │
│ 24.   Realise the 2 resource(s)     built on "Install packages:                                  │
│       time declares                 tcpdump", which is new                                       │
│ 25.   Lay the place the clock's     built on "Install packages:                                  │
│       last known time is kept, the  tcpdump", which is new                                       │
│       synchronising account's                                                                    │
│ 26.   Write OS identification: gw   built on "Install packages:   atomos.project.yaml:           │
│                                     tcpdump", which is new        machines.name:15               │
│ 27.   Set system locale: C.UTF-8    built on "Install packages:   locale:6                       │
│                                     tcpdump", which is new                                       │
│ 28.   Sleep: the way to sleep and   built on "Install packages:   sleep:7                        │
│       back held in memory           tcpdump", which is new                                       │
│ 29.   Set timezone: UTC             built on "Install packages:   atomos.project.yaml:           │
│                                     tcpdump", which is new        sites.timezone:8               │
│ 30.   Load the enforced AppArmor    built on "Install packages:                                  │
│       profiles at each start        tcpdump", which is new                                       │
│ 31.   Place the base and the        built on "Install packages:                                  │
│       workload in slices, PID 1     tcpdump", which is new                                       │
│       beside the base                                                                            │
│ 32.   Hold every program's TLS to   built on "Install packages:                                  │
│       the cryptography standard     tcpdump", which is new                                       │
├─ Packages ───────────────────────────────────────────────────────────────────────────────────────┤
│ Change  Package  From                                                                            │
│ added   tcpdump  packages:10                                                                     │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ Decision  Decided                              Before                              Why           │
│ journal   in memory, at most 64 MiB, 180 days  in memory, at most 64 MiB, 90 days                │
│ no pool is declared, so it is lost at every boot; the journal is security evidence, and the      │
│ project's `retention.security_evidence` says 180 days, line 12 of its file                       │
├─ Claims ─────────────────────────────────────────────────────────────────────────────────────────┤
│ Change   Claim                       From                                                        │
│ changed  journal:keep                atomos.project.yaml: retention.security_evidence:12         │
│ added    packages:installed/tcpdump  packages:10                                                 │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

```
$ atomos diff -p docs/listings/diff/project --baseline docs/listings/diff/baseline -m gw --json
...
{
  "result": {
    "machines": [
      {
        "machine": "gw",
        "baseline": "docs/listings/diff/baseline/gw.atomos.yaml",
        "project": "docs/listings/diff/project/gw.atomos.yaml",
        "steps": [
          {
            "change": "added",
            "position": 16,
            "module": "packages",
            "summary": "Install packages: tcpdump",
            "declared": {
              "field": "packages",
              "line": 10,
              "in_project": false
            }
          },
...
        ],
        "kept": 15,
        "packages": [
          {
            "change": "added",
            "name": "tcpdump",
            "from": {
              "field": "packages",
              "line": 10,
              "in_project": false
            }
          }
        ],
        "decisions": [
          {
            "change": "changed",
            "about": "journal",
            "was": "in memory, at most 64 MiB, 90 days",
            "now": "in memory, at most 64 MiB, 180 days",
            "because": "no pool is declared, so it is lost at every boot; the journal is security evidence, and the project's `retention.security_evidence` says 180 days, line 12 of its file"
          }
        ],
        "openings": [],
...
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
