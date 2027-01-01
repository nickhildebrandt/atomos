---
type: explanation
---

# How atomos speaks

Every command of atomos shows what it does in the same way: the same route
of steps, the same summary, the same labels for what it notices and the
same two options for detail and for a run that nobody watches. This page
explains that way of speaking, what each part of it asks of you, how a
command says which atomos it is and how your shell learns the commands.

## One program, one grammar

Everything atomos does is a command of one program, `atomos`. There is no
daemon and no configuration of the tool itself: a command reads the
project you point it at. What it keeps of its own is the build cache, which
[The build cache](the-build-cache.md) explains, and one key,
`${XDG_STATE_HOME:-~/.local/state}/atomos/journal.key`, which seals the
journal of a write to a project's files, as [Projects, machines and
settings](projects-machines-and-settings.md) explains.

The command line is held to one written standard. A command is to be
`atomos <verb>` or `atomos <noun> <verb>`, from closed lists of verbs and
nouns, and a flag that two commands share is to mean the same thing on
both. Some commands still depart from it: `--at`, for example, is a
moment on `atomos restore` and a host on `atomos publish`. The help, the
command reference and the shell completion are all made from the grammar
the program parses its arguments with, so none of them can offer an option
the program does not take. [Commands](../reference/commands.md) lists
every command and option.

## The route, its steps and the summary

A command works out its **route** before it does anything: every step it
is going to take. It shows the route's title, which says what it does to
what, with the number of steps beside it, such as `Validate
./first-image.atomos.yaml · 6 steps`.

Then it walks the route:

- **A running step is one line**, with an activity indicator, its place on
  the route, such as `[2/6]`, and how long it has taken so far.
- **A finished step is a line of its own with a check mark** and the time
  it took. The next step starts below it.
- **A failed step says so in its place on the route**, `failed after` its
  time, and the route stops there. What went wrong follows it, as an
  error.
- **A step that asked and got no answer says so in its place**, `no
  answer after` its time, in the colour of a warning rather than of a
  failure: the command goes on without what it asked for, and its answer
  says what it lacks. `atomos dns why` asks the machine's resolver this
  way, and answers from what it has when the machine cannot be reached.

A step is named by what it does, in plain words, such as *Check schema and
coherence*. A command that checks things on a running machine, such as
`atomos test`, says each outcome as it arrives, under the step that asked
it: a check mark for a claim that held, a cross for one that failed, a
question mark for one with no verdict yet -- not asked, or a measurement
that cannot be trusted -- and a dash for one there was nothing to judge
of, such as a claim about what is not built yet. Every outcome but held
and failed says its word after the claim, `not asked` or `held while
broken`, and why. Each word means one thing wherever atomos says it, and
none is a word of the verdicts of the status command atomos is to have:
the command-line standard lists them all, with what each means.

At the end, a command gives its **summary**: what it found or made, laid
out in a frame with a title, rows and sections. The summary of
`atomos validate`, for example, counts the configuration's packages, users,
expectations and build steps, lists the decisions atomos derived and gives
the machine's risk; with `--expectations`, it lists each expectation too.

## Standard error and standard output

The route, its steps and everything a command notices go to **standard
error**. What the command answers goes to **standard output**: the summary,
a listing or a script. A pipe or a redirection therefore gets the answer
alone, with nothing drawn in it.

Where standard error is a terminal, the running steps are drawn in place
and every line is as wide as the terminal: the times end at its right edge,
and so does the summary's frame where standard output is a terminal too. A
long line is broken at the terminal's width, its later lines under its
first, so that nothing is cut off. Where it is not a terminal, such as a
log file or a continuous integration service, nothing is drawn: each
finished step is still its own line, and no line is ever redrawn. Where
nothing says how wide the output is, as in a pipe or a log, a line is a
hundred columns wide. A terminal that declares itself `TERM=dumb`, as the
shell inside an editor often does, is treated as no terminal.

Colour is used only on a terminal, and never as the only carrier of
meaning: every mark and label also reads without it. With the environment
variable `NO_COLOR` set to any value that is not empty, atomos uses no
colour at all. `--help` and a mistake in the command line itself are
always plain text.

A reader that stops listening, such as `head` at the end of a pipe, ends
the command the way it ends any other program. A command has written
everything it leaves behind before it answers, so nothing is lost when the
reader goes away.

## Detail on request

Without options, a command shows its steps, what it notices and its
summary. `-v` or `--verbose` shows **everything**: every line every part of
atomos logs, such as each key it reads, each command the build sandbox
runs, each request to a registry and how long each part took. These lines
are laid out between the steps they belong to. Each line holds four
things:

- The time since the command started, in seconds.
- How loud it is: `trace`, `debug`, `info`, `warn` or `error`.
- Which part of atomos said it, such as `engine::plan`.
- What it said.

There is one level of detail and no other: `--verbose` is a switch, not a
count, and `-vv` is refused. What a command answers, its summary, a listing
or a script, is the same with and without it.

## A run with nobody there

`-y` or `--yes` tells a command that nobody is there to ask. Every
confirmation counts as given, and nothing is typed: every answer the
command would ask for comes from an argument instead, and a secret from
the file its flag names -- standard input, where the flag names `-`. Before its first
step, the command checks that it can finish without a person: what such a
run would lack is said then, naming every answer that is missing, and never
as a question halfway through.

Writing over a disk cannot be undone, so a person confirms it.
`atomos installer write` asks you to type the disk's name. Under `--yes`,
the name is the option's value, written with an equals sign: `--yes=sdb`.
If the name is that of another disk, or no name is given, nothing is
written. `atomos install` asks for a word of each disk that holds
anything instead -- the name of the machine found on it, or its serial --
asks nothing of a blank disk, and takes `--yes` alone. Every other command refuses a name, and so does
`atomos installer write` where it writes a file, since nothing would check
it. [How a machine is installed](how-a-machine-is-installed.md) explains
what each shows before it writes.

**Without a terminal**, a command behaves as under `--yes`, with one
difference: it gives no confirmation of its own accord. A question it would
have asked refuses the run before the first step, so a script that forgot
`--yes` stops at once instead of waiting for an answer.

## Notes, warnings and errors

What a command notices is said by its label, its identifier and its text,
such as `note[resolver-silent-from-here]:`. Each identifier is to name a
page of its own in [Warnings](../reference/warnings.md), a reference that
is still to be written. The label says what the finding asks of you. A
text of several lines keeps its later lines under its first, and where the
finding is about a line of your configuration, it names the field and the
line.

`atomos validate` says what it noticed after its summary.

### A note

`note[<id>]:` is information: worth knowing, with no bearing on security,
reliability or correctness. A note asks nothing of you, stops nothing and
is never acknowledged.

Some questions cannot be answered from the machine that builds. Whether a
DNS resolver answers depends on the network the machine runs on, and
the build machine may be on a different network, behind a different
firewall or in a different country. A build that refused an image over
that would refuse it for a network it was never on. So `atomos validate`
asks, says what it found as a note, `resolver-silent-from-here`, with the
field and line the resolver is written at, and carries on. The machine
carries the same question as a claim, which `atomos test` asks on the
machine itself, where the answer means something.

A warning that a library atomos uses logs on its own, outside atomos's
list of findings, is said as a plain `note:`.

### A warning

`warning[<id>]:` is a finding about something that is not wrong in itself
but carries a risk. It is one of two kinds:

- **A held warning** is about what the configuration describes, and holds
  `atomos validate` and `atomos build` until you mend the configuration or
  acknowledge the warning in the machine's file with the reason it is right
  anyway. The command stops with the error `finding-not-acknowledged`,
  which names the warning, where it was raised, what is at stake and how
  severe it is. It ends with the acknowledgement to copy if you choose to
  keep the configuration: its `warning`, its `subject`, its `digest` and a
  `because` for you to write. [Acknowledge a
  warning](../guides/projects/acknowledge-a-warning.md) shows how.
- **An operational warning** is said and holds nothing. It is about what
  the command met, such as a package index that could not be read, or about
  what the configuration cannot change, such as `clients-isolated-on-a-wire`,
  which nothing detects until the wiring is known, or
  `unbuilt-journal-sealing`, of a journal atomos does not seal yet. It is
  recorded with the run and shown, never acknowledged, and stops nothing by
  itself.

A warning that the configuration acknowledges is still said, greyed and
labelled `acknowledged`, with the reason the configuration gives, so that
what is deliberate stays visible.

A server that the internet reaches shows how a warning is judged: by what
the service speaks, never by its port. Its pages over HTTP, HTTPS and
HTTP/3 are an ordinary public service and raise nothing. Its web console,
an administration interface, raises `reached-from-the-internet`, which
holds the build until it is mended, for example by reaching the console
over WireGuard, or acknowledged.

### An error

`error[<id>]:` is a refusal. The command stops, and an error is never
acknowledged: you fix what it names. An error of the configuration says
the following, in this order, as a compiler shows its errors:

- Its identifier, and the field, by the name you wrote it under.
- The file, the line and the column.
- The line, with what is refused marked beneath it.
- What was expected, against what was found.
- What to do, after `help:`.

```text
error[value-refused]: locale: missing the codeset
 --> ./gw.atomos.yaml:4:9
  |
4 | locale: *****
  |         ^^^^^
  = expected: language_TERRITORY.UTF-8, such as de_DE.UTF-8, with an optional @modifier last, such as sr_RS.UTF-8@latin; or C.UTF-8
  = found:    "de_DE"
  = help: a codeset is required, and it must be UTF-8
error: refused: 1 refusal above
```

A misspelt key is answered with every key that would have been accepted in
its place, and the nearest of them after `help:`. Every value and comment
in the line shown is asterisks: any of them could be a secret written
where a reference to the vault belongs, and an error goes to terminals and
the logs of continuous integration services. A value under a field that a
secret is referred to in, or under a key its block does not take, is the
same number of asterisks whatever its length.

```text
error[schema-mismatch]: unknown field `keybord`, expected one of description, variables, keyboard, locale, sleep, packages, files, users, networks, bonds, hardware, dns, firewall, tests, kiosk, desktop, ssh, diagnostics, dyndns, services, vault, pools, file_cache, target, updates, acknowledge
 --> ./gw.atomos.yaml:3:1
  |
3 | keybord: ********
  | ^^^^^^^
  = help: did you mean `keyboard`?
error: refused: 1 refusal above
```

Every refusal of the files read is said, each once, and after the last,
how many there were. A failure that no entry of atomos's list names, such
as a file that cannot be read, is said as a plain `error:`, with every
cause once. Either way, the errors are the last thing the command says.

### An alert

`ALERT:` comes before anything else a command says. It is reserved for
what an administrator has to know first: the alerts of [the velocity
brake](the-velocity-brake.md), which every run in a project's directory
says before its route.

## The timeline

With the environment variable `ATOMOS_TIMINGS` set to the path of a file, a
command writes its **timeline** into that file as it goes. The timeline
holds every step of every route: when it began, how long it took and how
it ended, `ran`, `cached`, `unanswered` or `failed`. It also holds the spans that parts
of atomos time inside those steps, each named by what it does: `resolve`
for the package resolver, `recipe` for a recipe built or taken from the
cache, `sign` for a signature made.

Every step is named by the phase of the work it belongs to, which a reader
sums the timeline by:

| Command | Phases |
| --- | --- |
| A build | `check`, `fetch`, `plan`, `step` (with the `module` that does it), `assemble`, `pack`, `boot` (the initial file system and the unified kernel image), `output`, `record`, `keys` and `cache` |
| A test | `prober` (the prober started), `start` (the machine under test started), `asked-inside` and `asked-outside` (its claims asked from inside the machine and by the prober), `operator-tests`, `served` (the rounds of the machines beside it that it pulls, waited for as its pulls serve them), `floods`, `reloaded` (each lease's name asked again once the machine reloaded its resolver), `broken`, `disturbed` and, in [a coverage run](how-a-machine-is-tested.md#a-coverage-run), `measured` (its services stopped and their coverage read) |

A step that no phase names is `other`.

The file is in the [Trace Event
Format](https://docs.google.com/document/d/1CvAClvFfyA5R-PhYUmn5OOQtYMH4h6I0nSsKchNAySU),
which Perfetto, Chromium's tracing and Bazel's `--profile` read: a JSON
array of complete events, `"ph": "X"`, with their times in microseconds
since the command started. Each route is a track of its own, named after
the route's title. The file is made anew for each command, and the array is
opened by the first event, so a command that timed nothing leaves the file
empty. Its closing bracket is left off, as the format allows, so that a
command stopped halfway leaves every event that ended before it in place.

Nothing is written without `ATOMOS_TIMINGS`, and what the terminal shows is
the same with and without it. A file that cannot be made stops the command
before its first step, since whoever asked for it is measuring.

A build keeps its steps' times in its record all the same, as `durations`:
the times its lines said, so that a step grown slower is seen by name in
any two records, whether a timeline was asked for or not. [What a build
delivers](what-a-build-delivers.md) explains the record.

## Which atomos it is

`atomos --version`, or `-V`, says exactly which atomos it is, in one line:
the version, such as `0.1.0`, then in brackets the full hash of the commit
it was built from and the day that commit was made, at UTC.

- **`-dirty` right after the hash** says that the source it was built from
  was not shown to be that commit: a change staged or not, a file removed,
  a file added that the repository does not ignore or a conflict.
- **`(unknown)` in place of both** says that no revision was stated to the
  build of atomos. A build from the source states it with the environment
  variables `ATOMOS_COMMIT` and `ATOMOS_COMMIT_DATE`, set together; a plain
  `cargo build` says `(unknown)`.

A release says neither: its line always names a commit that the source
matched exactly. Every other program of atomos, the ones inside an image
included, says the same line under its own name when asked with
`--version`, such as `atomos-testd` or `atomos-keyring`, and `atomos-init`
writes it as the first line in the journal at every boot. The build record
of every image names the commit of the atomos that built it as well.

## Shell completion

`atomos completion <shell>` prints the script a shell needs to complete
every command, option and value, for bash, zsh, fish, Elvish and
PowerShell. It is made from the same grammar the program parses with, so
it never offers what the program would refuse.

The release's package installs the scripts for bash, zsh and fish where
those shells look for them. atomos has no manual pages: `--help` is its
help at a terminal, and this manual its documentation. Where atomos is
installed otherwise, put the script where your shell looks:

| Shell | Where the script goes |
| --- | --- |
| bash | `atomos completion bash > ~/.local/share/bash-completion/completions/atomos` |
| zsh | `atomos completion zsh > ~/.zfunc/_atomos`, with `fpath+=~/.zfunc` before `compinit` in your `.zshrc` |
| fish | `atomos completion fish > ~/.config/fish/completions/atomos.fish` |
| Elvish | `atomos completion elvish >> ~/.config/elvish/rc.elv` |
| PowerShell | `atomos completion powershell >> $PROFILE` |

## Related

- [Commands](../reference/commands.md) -- every command and option
- [Warnings](../reference/warnings.md) -- every finding by its identifier,
  still to be written
- [Acknowledge a warning](../guides/projects/acknowledge-a-warning.md) --
  keeping a configuration a warning holds
- [Environment variables and exit codes](../reference/environment-and-exit-codes.md)
  -- what a command reads from its environment and what its exit status
  means
- [The velocity brake](the-velocity-brake.md) -- the alerts every run says
  first
