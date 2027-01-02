---
type: explanation
area: projects
---

# The configuration language

A project is a few files a person writes and reads, and atomos builds
exactly what they say. This page explains the rules those files follow:
fields that name what is meant rather than how a program does it, one
spelling for each thing, a kind for every field that decides what leaving
it out means, what atomos knows of a machine and what it never asks, the
variables a file is filled in with before it is read, the part of YAML
atomos reads and what it makes of each value
-- and why a file that breaks one of these rules is refused at its line
rather than read as atomos guesses it was meant. The rules themselves, each
with its identifier, its reason and the check that holds it, are written
once, in
[*The configuration's rules*](https://github.com/nickhildebrandt/atomos/blob/main/docs/schema/rules.md),
with the glossary of every word a file writes and where the word comes from;
this page explains them.

## Fields that say what is meant

A field names a property of the machine or of the network, never an option
of a program or a line of a program's file. A kiosk says `display:
graphical` or `display: text`, not which compositor draws it. A network
says what the internet is to it, `internet: none`, `outbound` or
`exposed`. The share of memory the file cache may take is `file_cache`, not
`arc`, the name ZFS gives its cache. atomos derives how each is done -- the
packages, the services, the firewall's rules -- and prints what it derived
among the build's decisions, with the line each follows from. A program's
name is written only where a package is meant: `package: nginx`.

So names and values read without the documentation: a reader of a file
learns what the machine does without having to know which program does it,
and a field keeps its meaning when the program beneath it changes.

The same holds for yes and no:

- **A yes or no names the property, positively**: `tagged`, `mirrored`,
  `encrypted`. Never `enable_…`, `disable_…`, `no_…` or `use_…`.
- **Where a yes or no would hide a third answer, the field names the
  values.** `internet` is three words because a yes or no left "behind
  somebody else's router" unsaid; `tunnel: split | full` and `instances:
  one | many` are words for the same reason.

## One spelling for one thing

The same property is written the same way in every block. Who may reach a
thing is `reachable_from`, on SSH as on a service; an address is `address`,
a WireGuard peer's as much as a machine's; a TCP or UDP port is `port`, and
where a network reaches the machine is its `socket`. A block that needs a
property takes the word that exists rather than a new one.

Every kind of value has one form, read by one reader wherever it is
written, so that a size is a size in every field and one message says what
is wrong with one:

| A value that is | Is written | Not |
| --- | --- | --- |
| Yes or no | `true` or `false` | `yes`, `on`, `1`, `"true"` |
| A size | a whole number and a binary unit: `512MiB`, `8GiB` | `8G`, `8GB`, `8 GiB` |
| A duration | a whole number and one unit: `30s`, `5min`, `90d` | `5m`, `1h30min` |
| A share | 1 to 100 and `%`: `50%` | `0.5`, `50` |
| A port with its protocol | `tcp/22`, `udp/53` | `22/tcp`, `ssh` |
| A program to run | a list, the program by its absolute path first: `[/usr/bin/git, rev-parse, HEAD]` | a string, a name looked up on `PATH` |
| A secret | a reference: `vault:<entry>` | the secret itself |

A field has one type: never a text or a list, a number or a table, which
would be two syntaxes to learn. Where a thing comes from one of several
sources, each source is a field of its own and exactly one is written -- a
variable's `value`, `file` or `command`; writing two is refused, and so is
writing none. What a person names -- a machine, a network, a pool -- has
one grammar: lowercase letters, digits and hyphens, beginning with a letter,
at most 63 characters, which is one DNS label. What atomos names itself is
told apart by its spelling -- its vault entries carry an underscore, which
no name may -- so the two never meet.

There is no second spelling and no version of the format. A field that was
rebuilt is refused in its old spelling, and the refusal lists the keys its
block takes now, the new word among them.

## What leaving a field out means

**Absence means nothing, never something.** What makes a machine do
something is written in its files, follows from what is written, or is
atomos's standard. There are no defaults: what would have been one is the
*recommendation*, which `atomos init` writes, with its reason as a comment,
and which a refusal proposes -- and which nothing fills in for you. So a
reader of a file can tell a decision somebody made from one nobody made.

Every field is of one kind, and its kind decides what writing it and
leaving it out mean:

| Kind | What it holds | Left out | Written |
| --- | --- | --- | --- |
| **Identity** | The name an entry is known and referred to by: a pool's, a test's, a service's `name` | Refused: nothing else names it | Always |
| **Fact** | A property of the world atomos cannot know: a pool's `disks`, a network's `range` and `vlan`, a bond's `mode`, a machine's `site` | Derived from the project, and said, where it can be; else assumed conservatively, and every warning resting on the assumption says so; else refused | States the fact; refused where it contradicts what atomos derives |
| **Choice** | What two competent operators who know the same facts would rightly write differently: `target`, `keyboard`, the project's `backup.keep` and its `retention` periods | Refused wherever it applies, every missing one at once, each with the recommended line to copy | Required exactly where it applies, refused where it does not |
| **Standard** | The best answer whatever the purpose, fixed by a norm, an RFC or a measurement: `dnssec`, `isolation`, a pool's `encrypted` | The standard | Only to depart from it: a weakening, which holds the build until it is acknowledged with a reason. The standard itself written is refused, as it states nothing |
| **Consequence** | What follows from the files: a machine's `file` in the project's entry | Derived, and printed with the line it follows from | Refused: a line already says it |
| **Opening** | Who reaches what: `reachable_from`, a service's `speaks`, an account's `groups` | Nothing is reached | Opens what it names, and nothing else |
| **Narrowing** | A limit on what its own entry opens: a route's `ports` | No limit within what that entry opened | Narrows that entry |
| **The tool's own** | How atomos itself behaves, not the machine: a test's `timeout` and `status` | atomos's own limit, said wherever it acts | Changes atomos's verdict, never a machine |

Behind the kinds are five classes. Choice, fact, standard and consequence
are classes of their own; an opening and a narrowing are of the class
*nothing* -- the thing does not happen until it is written. A protection
whose absence would be weaker is never of that class: it is the standard,
so leaving its field out keeps the protection. The narrowing
is the one place where absence means more, and only within what its own
entry deliberately opened. An identity is required, as nothing could refer
to an entry without its name, and the tool's own behaviour shapes no
machine, so it stands outside the classes.

A field that holds others is a *list*, which left out has no entries; a
*feature*, a block that turns something on and left out is off; or a
*part*, a block for what every machine has -- the `firewall` -- which
left out holds the standard and what follows from the files. What
atomos's own commands write and sign, the administrators and the recovery
key, is a *record*, never written by hand. A key the language has removed
is refused at its line, naming the decision that took it and what follows
it.

A block or a list written empty -- `~`, `null`, `[]`, `{}` or a key with
nothing after it -- is the absent field with more letters, and is refused.
The exceptions are the fields where emptiness says something of its own: a
test's `reachable: []`, no port answers; `updates.reachable_from: []`, no
version arrives over a network -- the installer stick's update that keeps
a machine's data is to bring them, and until atomos Setup makes it, such a
machine takes a version only by being installed anew, which erases its
disks; the project's `threats: []`, no threat feed taken, a weakening that
holds the build until the project acknowledges it; and
`desktop.applications: []`, the desktop's session with no app.

Each word is of one kind wherever a file writes it: `reachable_from` is an
opening on SSH as on a service, `address` is a fact, and `users` is a list
wherever it appears.

## atomos knows no kind of machine

Whether a machine is a server or a desktop, where it stands and what it is
for cannot be known. A server is a role somebody gives a machine, not a
property of its hardware, and the same computer can stand in a rack, on a
desk, in a bag or on a wall. So atomos never asks for any of it, never
guesses it from the hardware and builds nothing on it (Q-465;
D-20261223-0828).

What atomos follows instead is what the configuration says the machine
contains, and the hardware that is really there:

- the components it names: a desktop session, a kiosk, a pool, a backup
  hub, a cluster, containers;
- the networks it serves and the networks it joins;
- the services that listen on it, and from where each is reached;
- who may log in: persons' accounts and service accounts;
- whether it may sleep, `sleep`;
- the hardware really present, for that hardware's own rules alone: a
  battery's charge limit, a lid.

Every rule, every warning and the risk analysis rest on these facts. The
name of a machine or an image is free text and is never read: a machine
called `laptop` gets nothing that one called `m7` would not. A machine
whose configuration has a desktop session and serves a network gets the
rules of both, never a choice between them: its apps are confined as on
any machine with a desktop session, and, as every machine that serves a
network, it never sleeps.

## Variables, filled before the file is read

A configuration can name values that are looked up on the build machine,
in its `variables` list: a release number written once, the commit the
project is at, the contents of a file beside it. Each variable is an entry
with its `name` and exactly one source -- a literal `value`, a `file` or a
`command`, a program by its absolute path with its arguments, never run
through a shell. A variable cannot refer to another. A variable of the
project's file is known in every machine file of the project; a machine
file's variable in that file alone.

Every variable is filled once, before anything else. atomos reads the file
as YAML first, fills each variable, and then puts each value into the file
as read wherever a value is `${name}` or holds one; a name that no variable
sets is refused. Nothing is rendered: a value goes into the parsed file as
one value, never as text, so nothing a value holds can make a key, a line
or a second entry. A value that is exactly `${name}` takes the variable's
value with its type -- text, a number, `true` or `false`, a list or a
table; inside a longer text, the value is spliced in as text, and a list or
a table, which has no one spelling as text, is refused there. There are no
loops, conditions or filters in a configuration. What comes out is a
configuration with nothing left to look up, and everything after it reads
that same configuration: the checks, the plan, the keys of the build cache
and the build record. Nothing is filled on the machine itself: no command
runs at boot to find something out. Once means once for the command: a
project is read, its files' variables filled and its machines put together
once in a run, however many machines it validates or builds, so a command
whose output moves -- a date, a counter -- gives every machine of the run
the same value, and a machine's file that is not there is refused at the
project's line that names it.

This is a phase of its own, not a convenience, because a value looked up
late can be looked up differently twice in one build. Two modules that read
the same variable would then write two different files, and nothing would
say which one the machine got. Three things follow from it:

- **Only a command that builds an image runs a `command`**: `atomos
  build`, `atomos test`, `atomos install` and `atomos publish`. Every other
  command that reads a configuration -- `atomos validate`, `atomos diff` on
  both its sides, `atomos doc`, an editor that checks as you type -- starts
  no program for a variable. In a project several administrators share, a
  `command` one of them writes would otherwise run with another's rights on
  that person's computer the next time they check the project. Such a
  reading says the variable as *a command's value, not run here*, with its
  program and its arguments, and reads the file with a stand-in that names
  the variable where the value goes. A check that refuses what stands there
  -- a number where the stand-in is text, a name that is no name -- is not
  judged on a value nobody has: it is said to wait for the build, the
  finding `waits-for-the-build`, and every other check is made as always.
  `atomos lock update` runs a command only for a value it fetches with
  itself, and atomos fetches with none a configuration gives: it takes
  each command's value from the newest finished record of the project's
  builds the cache keeps -- or the one `--from-record` names -- and says
  which and when. A record that holds no value of the variable as it is
  declared now, or no record at all, is refused, naming `atomos build`.
- **A literal and a file are read by every command**, so a configuration
  whose files cannot be read fails at the check rather than halfway through
  a build. The summary of `atomos validate` lists the project's and the
  machine's variables, as [How a configuration is
  checked](how-a-configuration-is-checked.md#variables) explains, and the
  build record keeps them.
- **A changed variable changes every step it feeds**, not only the lines
  that mention it, as it is part of what the configuration is. Where a
  command's value is not run, `atomos validate --plan` says such a step's
  key as made at the build, and `atomos diff` says what such a value feeds
  as depending on it -- neither changed nor unchanged.

## The YAML atomos reads

Every file a person writes for atomos is YAML -- the project file, each
machine file, the settings file the installer leaves on a disk -- and
atomos reads all of it with a reader of its own, which accepts a subset of
YAML 1.2 written down in full. Three things stand on that one reader: the
check that reads a file into its fields, the configuration editor that
changes a file in place, and the substitution that puts a project's
variables into the file as read, each value one value of its type and
never text spliced into the file. None of them can read a file otherwise than another, so
an edit never lands on a value other than the one `atomos validate` read.

{{#diagram the-configuration-language}}

### What it holds

- Tables of `key: value` lines and lists of `- item` lines.
- Lists and tables in brackets, `[a, b]` and `{key: value}`, over one line
  or several.
- Plain, single-quoted and double-quoted values, each on its line; double
  quotes take every escape YAML has.
- Literal blocks, `|`, which keep every line as written, with their
  chomping (`|+`, `|-`) and an explicit indentation (`|2`).
- Comments, after a `#` that stands apart from the value before it, and a
  byte order mark at the start of the file.

### What it leaves out, and what to write instead

| Written | Refused, and instead |
| --- | --- |
| An anchor `&name` or an alias `*name` | Write the value where it is used |
| A tag, `!name` or `!!str` | Nothing: the field says what its value is |
| A directive, `%YAML`, or a document marker, `---` or `...`, also inside brackets | Nothing: a file is one document |
| A folded block, `>` | A literal block, `\|` |
| Plain or quoted text continued on the next line | One line, in quotes where it holds `: ` or ` #`; or a literal block |
| An explicit key, `? key`, or text that begins with `?` inside brackets, `[?x]` | `key: value` on its line; the text in quotes, `['?x']` |
| A key in braces with a bracket or a comma right after its colon, `{key:}` | A space after the colon: `{key: }`, `{key: [1]}` |
| A list or a table as a key | A key is one word or one quoted text |
| `[key: value]` | `[{key: value}]` |
| A tab where YAML counts the indentation | Spaces |
| A carriage return, as Windows ends a line | The file saved with Unix line endings |
| A control character | Its escape, inside double quotes |
| A key written twice in one table | One of them: the refusal names both lines |

When the reader was written, a census of every YAML file of atomos's
repository and every YAML example of its documentation found no anchor,
alias, tag, directive, second document or folded block among them. Each
construct left out is one way less for two readers to disagree, and one
thing less for the reader to get right; one is added when a file needs it,
with the measurement that shows it.

### One spelling for each kind of value

A quoted value and a literal block are text, whatever they say. A plain
value is one of four kinds by its characters alone, the same in every
field:

| Kind | Written | Not -- these are text |
| --- | --- | --- |
| No value | nothing, `~` or `null` | `Null`, `NULL`, `none` |
| Yes or no | `true` or `false` | `True`, `FALSE`, `yes`, `no`, `on`, `off` |
| A whole number | decimal digits, an optional `-`, no leading nought: `0`, `8192`, `-7` | `+5`, `007`, `0x1f`, `0o17`, `1_000` |
| A number with a fraction or an exponent | JSON's grammar: `1.5`, `2026.12`, `1e3` | `.5`, `5.`, `.inf`, `.nan` |

A number is never infinite: one past what its field holds -- `1e999` -- is
refused, as a whole number past its field's bounds is.

Everything else is text. The field it is written in then decides what it
takes. A field of text takes any value as the text written: `on`,
`2026.12`, `0644`, even `true`. A field of a yes or no, or of a number,
takes only a plain value of its own kind; a quoted `"true"` or `"5"` is
text, and refused there. Where a refused word is one another reader of
YAML would take for a truth value or a number, the refusal says so.

Some places take a value of any kind, and no field says which: a
variable's value, a command's structured output, a file's mode, which is
text or a refused number. There a plain word that YAML 1.1 or 1.2 reads as
another kind than text is refused, and the refusal asks for quotes -- the
text it is, the same to every reader:

| Written plain | In a field of text | In a field of a yes or no | In a field of a number | Where any value goes | Another reader of YAML |
| --- | --- | --- | --- | --- | --- |
| `yes`, `on` | The text | Refused, as YAML 1.1's truth value | Refused, as text | Refused: write `"yes"` | YAML 1.1: true |
| `True` | The text | Refused, as YAML 1.1's truth value | Refused, as text | Refused: write `"True"` | YAML 1.1 and 1.2: true |
| `Null` | The text | Refused, as text | Refused, as text | Refused: write `"Null"` | YAML 1.1 and 1.2: no value |
| `0644` | The text `0644` | Refused, as text | Refused, as a number to other readers | Refused: write `"0644"` | YAML 1.2: 644; YAML 1.1: 420, in octal |
| `0x1f` | The text | Refused, as text | Refused, as a number to other readers | Refused: write `"0x1f"` | 31 |
| `+5` | The text | Refused, as text | Refused, as a number to other readers | Refused: write `"+5"` | 5 |
| `1_000`, `1:30` | The text | Refused, as text | Refused, as a number to other readers | Refused: write `"1:30"` | YAML 1.1: 1000, 90; YAML 1.2: text |
| `.inf`, `.nan` | The text | Refused, as text | Refused, as text | Refused: write `".inf"` | Infinity, not a number |
| `2026-12-20` | The text | Refused, as text | Refused, as text | Refused, to be quoted | YAML 1.1: a date |
| `"true"`, `"5"` | The text | Refused, as text in quotes | Refused, as text in quotes | The text | Text |

YAML 1.2 is held as its core schema is written, YAML 1.1's truth values as
its specification lists them, and its numbers and dates as `PyYAML`, the
reader most programs use for it, resolves them: `1.2.3` and `192.168.1.1`
are text to both, as they are to every reader. A word longer than eight
characters is not repeated in the refusal, since it may be a secret pasted
in the wrong place.

### Why one spelling

YAML 1.1 reads `yes`, `no`, `on`, `off`, `y` and `n` as truth values, in
lower case, capitalised and in capitals. A list of country codes then turns Norway, `NO`, into
`false` -- the Norway problem -- and `0644` into the number 420, and
neither is said anywhere. YAML 1.2 dropped most of this, but readers that
claim YAML 1.2 still carry YAML 1.1's habits: the reader atomos used before
its own took `yes`, `on` and `True` for true and `0x10`, `+5` and `1_000`
for numbers. A file then means one thing to the person who wrote it and
another to the program that reads it.

With one spelling for each kind, a value means one thing. Anything not
spelled as a truth value or a number is text, and a field that wants a
truth value or a number says so at the line, rather than taking `no` for
`false` because some reader once did.

### Bounds

A file holds at most 16 MiB, lists and tables nested at most 64 deep, at
most a million values and comments, and keys of at most 1,024 characters, the length
YAML allows a key on its line. Each bound is far past any file atomos
reads -- the deepest configuration is nested six deep -- and each is
refused at its place, before the work: what reading a file costs is
bounded by its length, whatever it holds.

## Refused, never guessed at

A guess that is right saves one edit. A guess that is wrong builds a
machine that does something nobody wrote, and it shows on the machine,
later, rather than at the line that caused it. So atomos guesses nothing:

- `no` in a field of a yes or no is not taken for `false`.
- A key no field has is not ignored: a misspelt key ignored would be a
  setting silently lost. The refusal lists the keys the block takes.
- A field that does nothing where it is written is refused, never read and
  ignored.
- A choice that applies and is not written is not filled in: every missing
  one is refused at once, each with the recommended line to copy.

Every refusal names the file, the line and the column -- of the value
itself, since every value is read with the place it was written -- counted
from one, the column in characters as an editor counts them, and the
field's path. It shows the line, as a compiler does, with what is refused
marked beneath it, and says what was expected there and what was found,
and, where the mistake is a known one, what to write instead: the key of
the block nearest one nobody knows, the network the project has nearest a
name it has not. In the line every value is asterisks -- one for each
character, and for a field a secret is referred to in, or a key its block
does not take, always the same number, so that not even a secret's length
is shown -- and the keys, the indentation and the punctuation are as
written. Where the reader refuses a value's shape, what was found is said
by its kind -- text, a number, a list -- and a key, a field's name, or one
of the short words other readers of YAML misread is named. Where a check
refuses a value, the value is quoted only if its field holds no secret --
a network's name, an address; a value under a field a secret is referred
to in, and what follows `vault:` in a reference refused, are never
repeated: a secret pasted where a reference belongs could be the text, and
a refusal goes to terminals, logs and screenshots. A contradiction between two lines shows both. Every refusal of the
files read is said at once, each once, and how many there were after the
last.

```text
error[value-refused]: networks.pppoe.password: a value where a vault reference belongs
  --> ./gw01.atomos.yaml:56:17
   |
56 |       password: ********
   |                 ^^^^^^^^
   = expected: vault:<entry>, such as vault:wifi-passphrase
   = found:    a value, not repeated here: written in this place, it is the secret itself
   = help: secrets are never written in the configuration. Put it in the vault with `atomos vault set <configuration> <entry>`, name the entry here, and take it out of the file -- and out of its history, if the file is in version control
error: refused: 1 refusal above
```

The reader's own words, after the field's path:

```text
the key `keep` is written twice in one table, first on line 6
expected true or false here; `no` is text in YAML 1.2, which atomos reads, though YAML 1.1 took it for a truth value: write true or false
expected true or false here, and found text in quotes, which is text whatever it says: write it without them
a folded block scalar (`>`): write text over several lines as a literal one (`|`), which keeps every line as written
```

## What this does not protect against

- **Another tool may read the same file differently.** Where a file relies
  on atomos's spellings, another reader of YAML -- a script, a linter, an
  editor's plugin -- can take a value for something else. `on` in a field
  of text is the text `on` to atomos and true to a reader of YAML 1.1. Where
  a value of any kind goes, and in a file's `mode`, atomos refuses such a
  word and asks for quotes -- an unquoted `0644` is refused there, as YAML
  1.2's core schema reads the number 644 -- and elsewhere the portable habit
  is the same: quote text that looks like a number or a truth value, which
  every reader takes for text, atomos too.
- **A field of text cannot tell a word meant otherwise.** `on` in a field
  of text is the text `on`; whether that text is right is the field's own
  type to say, as a field of a fixed set of words does, naming them.
- **The reader refuses what a file says, not what it means.** A value of
  the right kind and form that is wrong for the machine -- an address that
  is somebody else's -- is for the configuration's checks to find, and
  what they cannot know passes.
- **A file saved with Windows line endings is refused** at its first line's
  end, until it is saved with Unix ones.

## Related

- [Projects, machines and settings](projects-machines-and-settings.md)
- [Closed by default](closed-by-default.md)
- [Value syntax](../reference/value-syntax.md)
- [Configuration](../reference/configuration.md)
- [Warnings](../reference/warnings.md)
- [Use variables](../guides/projects/use-variables.md)
- [Read what atomos derived](../guides/projects/read-what-atomos-derived.md)
- [Acknowledge a warning](../guides/projects/acknowledge-a-warning.md)
