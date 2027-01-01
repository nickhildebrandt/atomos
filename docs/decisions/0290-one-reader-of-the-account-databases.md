# 0290 -- One reader of the account databases: `atomos-accounts`

**Date:** 2026-12-22 · **Status:** amended; accepted 2026-12-22 by the
coordinator in the review of block kitdedup (fix round 1, finding 2), the
stricter readings and the writer's refusal as stated here (the polkit
agent's review and architecture review r1, A12) · **Paragraphs:** §5,
§5a, §5d rules 17 and 28, §7 · **Amended by:** the coordinator's ruling
of 2026-12-28 in the review of block owncopies (fix round 1, finding 5):
the published rules beside the reader, [below](#amended-2026-12-28-the-published-rules-beside-the-reader);
[0317](0317-programs-ask-systemd-s-user-database.md) (2026-12-23: who has
an account on a running machine is asked of systemd's user database; this
crate reads what a line says), [below](#amended-2026-12-23-what-a-line-says-not-who-has-an-account)

## Context

A line of `/etc/passwd` or `/etc/group` was split at its colons in
seventeen functions of eight crates, each its own way: the polkit agent's model and the login
daemon's list of persons each read seven fields and a GECOS name; the login
daemon, the Network Manager, the modules, the build's integrity check and
its audit, the configuration's check against base-passwd and the test
daemon each took a name and the third field of whatever line began with
it; the System Monitor's model read the same from bytes. They disagreed at
the edges: one took `+5` for user 5 (Rust's `u32::from_str` takes a sign),
another refused it; most never looked at the group id or the number of
fields, so a half-written line or a `compat` entry was an account to some
and not to others; one compared ids as strings, so `007` was not `7`.

## Decision

`atomos-accounts`, a leaf crate depending on nothing of this project,
reads the lines, as text and without opening a file:

- `passwd::read(line)` and `group::read(line)` (§5d rule 17) read one line
  into an `Entry` that borrows its fields -- passwd(5)'s seven, group(5)'s
  four -- and refuse with what is wrong: a line break in the line, another
  number of fields (`Fields(n)`), an id that is not decimal digits fitting
  32 bits (`Uid`, `Gid`): passwd(5) and group(5) define each id as a
  number, and a sign or a blank is none. An `Entry` is written as its
  line by `Display`, the one way a line is written too, and reads back to
  itself; `group::Entry::members` the member list's names. (A
  `passwd::Entry::full_name`, the GECOS field's first comma-separated
  field, went on 2026-12-23 with its callers, the login daemon and the
  polkit agent's model, which name a person by the user database's record
  since decision 0317.)
- `passwd::entries(text)` and `group::entries(text)` are the entries of a
  database's whole text in the order of its lines, a line that is no entry
  passed over; `Database::{Passwd, Group}` reads either by its entries'
  `Identity` -- the name and the own id both formats begin with -- for a
  caller that reads both alike (`read`, `identities`), and names the file
  the C library's `files` source reads (`/etc/passwd`, `/etc/group`).
- `Database::check(text)` holds a whole file to its entries: the first
  line, an empty one aside, that is none is refused by its number and
  why (`Malformed`). A writer asks it before it adds to a file, so that no
  entry it looks for hides in a line it cannot read: the modules' account
  step refuses to add an account to an image whose `/etc/passwd` or
  `/etc/group` holds such a line (the module kit's `Error::Accounts`, the
  file, the line and the reader's refusal said whole), writes the new
  lines through `Display`, and joins a group, in `/etc/group` and in
  `/etc/gshadow` alike, by `group::joined`, the rule of `members`.
- What a caller keeps of the entries -- the persons' range of ids, the
  shells that refuse a login, the account names a helper may be given --
  stays the caller's rule (*amended 2026-12-28*: the published rules a
  caller chooses from live beside the reader, below).

Every site reads through it: the polkit agent's model, the login daemon
(its persons and the greeter's uid), the System Monitor's model, the
Network Manager's scopes, the forecasts service's persons (an eighteenth
reader, split its own way, that came while this was built), the build's
integrity check, audit and warnings
of ids an image held, its sandbox's look-up of the builder's name, the
modules' account and file steps, the configuration's base-passwd look-ups
and the test daemon's owner claims and ACL lines. The fuzz target
`read_accounts_line` reads any line as both, holds an entry written back
to the entry read, and a whole text checked to its first line that is no
entry.

## Alternatives

- **A module of an existing crate.** No crate is below all the readers:
  the desktop models may depend on no product crate, and the engine,
  modules, configuration, test daemon and login daemon on no desktop crate
  (§5); rule 28 then asks for a leaf named for what it holds.
- **The C library's `getpwnam(3)` and `getgrnam(3)`.** They read the
  machine's own databases, never an image's tree or base-passwd's master
  files, and the test daemon is static and has no name service to ask.
- **A reader as lenient as the most lenient site.** A line of another
  number of fields, or with an id that is no number, is no entry of the
  formats; taking one as an account in one place and not in another is
  the disagreement this removes.

## Consequences

One definition of an account's line, fuzzed and held by property tests.
A reader that looks an account up passes over a malformed line, as the C
library's `files` source does for a line it cannot parse; a writer, which
would otherwise add a second entry behind a line that hides the first,
refuses the file instead. A line the formats do not define never names an
account anywhere in atomos. gshadow(5) and shadow(5), whose lines the
modules' account step writes and joins groups in, are not read by it: a
gshadow line's third field is the group's administrators, no id, and no
site asks either file for an account; they get a module of their own once
one does.

The block's brief asked for the readers to be folded without a change of
behaviour; this departs from it on purpose, and the coordinator ratified
the departure. Seventeen readers that disagree have no one behaviour to
keep: keeping each would have kept the disagreement in seventeen places,
and keeping the most lenient would let a writer append a second `ada`
behind a cut-short `ada` line. What changes: `+5` is no longer an id
anywhere; a `compat` line (`+::::::`), a comment or a cut-short line names
no account to a reader, and a module refuses to add an account to a file
that holds one, naming the file, the line's number and that it is to be
corrected or removed; a member list `a,,b` is written back as `a,b` when
a group in `/etc/group` or `/etc/gshadow` is joined, both by group(5)'s
rule (`group::joined`).

## Amended 2026-12-28: the published rules beside the reader

The coordinator's ruling of 2026-12-28 in the review of block owncopies
(fix round 1, finding 5). Which names an account may have and whose
account is a person's were written again in each caller -- Debian's
`NAME_REGEX` and `SYS_NAME_REGEX`, systemd's `valid_user_group_name`,
Debian's `UID_MIN` to `UID_MAX` and systemd's count with the homes of
`systemd-homed` -- and the copies disagreed at their edges. The published
rules now live beside the reader, each written once (§5d rule 28):
`name::Rule::{Person, System, Systemd}` with `admits(name)`, and
`person::Rule::{Debian, Systemd}` with `first`, `last` and `counts(id)`.
The reader applies none of them: `passwd::read` still reads any name and
id a line holds. The choice stays the caller's -- each caller names at its
call the rule its place asks, as the configuration's account schema, the
login daemon's persons, the printing daemon's directory and the hardware
harness do; a rule of atomos's own that is none of the published ones
(the shells that refuse a login, a helper's account names) stays where it
is decided.

## Amended 2026-12-23: what a line says, not who has an account

The coordinator, 2026-12-23 20:38, ruling on the block accountlookup2
beside [decision 0317](0317-programs-ask-systemd-s-user-database.md)
(the owner's word of 2026-12-23 07:20: systemd done properly, every
makeshift gone). Both stand, each for its own fact:

- *What a line of passwd(5) or group(5) says* is `atomos-accounts`'s: the
  build's integrity check, audit and warnings of ids, its sandbox's
  look-up of the builder's subordinate ids, the modules' account and file
  steps, the configuration's base-passwd look-ups, and the tests of a tree.
- *Who has an account on the running system* is asked of systemd's user
  database through `atomos-user-database` (0317): the login daemon, the
  network manager, the polkit agent and its model, the System Monitor's
  model, the forecast service and the test daemon read no file to find an
  account, and none of them depends on this crate for a line.

The list of sites under Decision above is read with this: the six programs
it names among them moved to 0317 on 2026-12-23. What 0290 keeps for a
caller alone -- the shells that refuse a login, a helper's names -- stays
the caller's under 0317 too. The published rules beside the reader
(amended 2026-12-28, above) hold for a record as for a line: the login
daemon holds the database's persons to `person::Rule::Debian` and
`name::Rule::Person`, and `atomos-peer` the account a caller is to
`name::Rule::System`; for those rules alone the two depend on this crate.
