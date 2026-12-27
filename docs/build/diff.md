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
| **Openings** | Each port the firewall opens or no longer opens, on which network, and why, with the line that asks for it: the list the firewall writes its rules from (`atomos_config::openings`), not a second account of them. It is what the machine itself answers; what a gateway's routes and forwards let through, its port forwards and a narrowing to countries are the network question's below, and show here only through the steps and claims they change |
| **Claims** | Each claim the image makes added, gone, or asking otherwise -- packages, services, accounts, files, the firewall, everything its test holds it to -- with the line it comes from |
| **Findings** | Each finding of the catalogue raised now, or no longer, with the line that raises it |

The summary's first rows say the files, how many steps run anew and how
many are gone, and the risk where its level is another. A thing is known across the two by what it
is, never by where it is written: a line that moved and says the same is no
change. It reads both and the files they name, runs the commands their
variables name as `validate` runs them, asks nothing of the network itself,
and writes nothing. The baseline is read by this atomos: a machine either
side of which `validate` refuses -- a checkout older than a change of the
configuration's form, say -- is said with what refused it, in a summary of
its own and as a member `{"machine", "refused": {"baseline" or "project":
why}}`; every other machine is compared all the same, and the command then
fails. With every machine compared, it exits with 0 whether or not anything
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
│ Build steps  11 run anew, 0 gone; 13 keep their keys, and a build takes their results from the   │
│              cache where it holds them                                                           │
├─ Build ──────────────────────────────────────────────────────────────────────────────────────────┤
│ 14.  Install packages:     a new step            from packages:10                                │
│      tcpdump                                                                                     │
│ 15.  Install atomos's own  built on "Install                                                     │
│      polkit                packages: tcpdump",                                                   │
│      (atomos-authority):   which is new                                                          │
│      its account, its                                                                            │
│      unit and its name on                                                                        │
│      the system bus                                                                              │
│ 16.  Set hostname: gw      built on "Install                                                     │
│                            packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 17.  Configure the         the step changed;                                                     │
│      journal: in memory,   was "Configure the                                                    │
│      30 days               journal: in memory,                                                   │
│                            90 days"                                                              │
│ 18.  Write atomos Setup's  built on "Install                                                     │
│      target, its install   packages: tcpdump",                                                   │
│      program's service     which is new                                                          │
│      and what the image                                                                          │
│      declares its                                                                                │
│      installation lays                                                                           │
│      out                                                                                         │
│ 19.  Compile the image's   built on "Install                                                     │
│      polkit actions into   packages: tcpdump",                                                   │
│      the authority's       which is new                                                          │
│      table                                                                                       │
│ 20.  Write OS              built on "Install     from atomos.project.yaml: machines.name:16      │
│      identification: gw    packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 21.  Set system locale:    built on "Install     from locale:6                                   │
│      C.UTF-8               packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 22.  Set timezone: UTC     built on "Install     from atomos.project.yaml: sites.timezone:8      │
│                            packages: tcpdump",                                                   │
│                            which is new                                                          │
│ 23.  Place the base and    built on "Install                                                     │
│      the workload in       packages: tcpdump",                                                   │
│      slices of their own   which is new                                                          │
│ 24.  Install the power     built on "Install                                                     │
│      service: the power    packages: tcpdump",                                                   │
│      profiles and the      which is new                                                          │
│      empty battery's                                                                             │
│      power-off                                                                                   │
├─ Packages ───────────────────────────────────────────────────────────────────────────────────────┤
│ added  tcpdump  from packages:10                                                                 │
├─ Decisions ──────────────────────────────────────────────────────────────────────────────────────┤
│ journal  in memory, at most    was in memory, at     because no pool is declared, so it is lost  │
│          64 MiB, 30 days       most 64 MiB, 90 days  at every boot; the journal is security      │
│                                                      evidence, and the project's                 │
│                                                      `retention.security_evidence` says 30 days, │
│                                                      line 13 of its file                         │
├─ Claims ─────────────────────────────────────────────────────────────────────────────────────────┤
│ changed  journal:keep                from atomos.project.yaml: retention.security_evidence:13    │
│ added    packages:installed/tcpdump  from packages:10                                            │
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
            "position": 14,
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
        "kept": 13,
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
            "now": "in memory, at most 64 MiB, 30 days",
            "because": "no pool is declared, so it is lost at every boot; the journal is security evidence, and the project's `retention.security_evidence` says 30 days, line 13 of its file"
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
one output: the openings above are the list the firewall's rules are
written from, and the question of whether one machine reaches another at a
port, answered with the rule that decides -- through a gateway's routes,
forwards and narrowing too -- is added to it, with the picture of the
network in the project's generated documentation, which shows the same data
and marks what changed ([roadmap](../planning/roadmap.md), the row of `atomos
diff`).
