# 0317 -- atomos's programs find an account by asking systemd's user database

**Date:** 2026-12-23 · **Status:** accepted, built by the owner's word
(Nick, 2026-12-23 07:20, D-20261223-0720 and D-20261223-0720-2: atomos
stays with systemd, done properly, and every makeshift goes; the makeshift
inventory's B3-10) · **Paragraphs:** §5, §7, §12 · roadmap M0.221 ·
amends [0206](0206-the-weather-app-and-its-forecast-service.md) and
[0136](0136-varlink-synchronous-for-the-network-manager-s-model.md)

## Context

Six programs of atomos's found an account by reading `/etc/passwd`
themselves, each with a parser of its own: the System Monitor, naming a
process's user; the login daemon, listing who can log in and finding the
greeter's account; the polkit agent, naming who may answer and finding
polkitd's account; the network manager, finding its agents' service
accounts; the forecast service, finding whom it keeps forecasts for; and
the test daemon, naming a file's owner and group and the entries of its
access control list. A file of accounts is not where systemd keeps them:
an account systemd makes up for a service while it runs (`DynamicUser=`),
one of a container's, one of `systemd-homed`'s are in no file, and every
such program named them by a number or not at all. Q-232 gave every image
`libnss-systemd` so that the C library finds them; atomos's programs do
not ask the C library.

systemd's own answer is its user database: `io.systemd.UserDatabase`
over Varlink, every service that holds accounts answering on a socket
under `/run/systemd/userdb/`, and one multiplexer,
`io.systemd.Multiplexer`, `systemd-userdbd`, that asks all of them --
the accounts of `/etc/passwd` and `/etc/group` among them, through its
bridge to the name service switch -- and answers each account's record in
JSON (`docs/USER_GROUP_API.md`, `docs/USER_RECORD.md`,
`docs/GROUP_RECORD.md`; systemd 257). It is what `userdbctl` asks.

## Decision

1. **One way to find an account: `atomos-user-database`.** A user's
   record by its number or its name, every user's, a group's by its
   number or its name -- `GetUserRecord` and `GetGroupRecord`, asked of
   the multiplexer at `/run/systemd/userdb/io.systemd.Multiplexer`,
   `service` its own name, every record at once by asking for `more`. No
   program of atomos's reads `/etc/passwd` or `/etc/group` to find an
   account; the build's readers and writers of an image's files stay what
   they are (they make the files the database reads).
2. **A record is held to systemd's rules, field by field.** The name as
   systemd takes one (`valid_user_group_name`, relaxed: not empty, no
   number, no `:` and no `/`, no control character, no space at either
   end, at most 255 bytes); the number not one of the two invalid ones
   (65535, 4294967295); the group's number the user's where it states
   none; the home absolute and normalised, without a control character
   or `:`; the shell a file's name or a normalised path; the real name
   kept as systemd keeps it, every character below a space and every `:`
   made a space; no part of the home or the shell longer than 255 bytes,
   nor the whole longer than 4095 (`path_is_valid_full`). A record that
   breaks one is refused, naming the field and the value: asked for
   alone, it fails the lookup; in the list of every user, or among
   several asked for together, it is left out and said, and every other
   record stays -- one odd account never empties the login screen, nor
   leaves every other process unnamed. The
   disposition is the record's where it states one, and otherwise what
   systemd derives -- intrinsic for `root` and `nobody`, system to 999,
   dynamic from 61184 to 65519, container from 524288 to 1879048191,
   reserved beyond 2147483647, regular for every other.
3. **Every answer is bounded.** A reply at most 64 KiB, at most 65,536
   records to one question, five seconds for each lookup from its
   connection to its last reply -- a lookup of several accounts asks
   them all over one connection within the same five seconds: a database
   that does not answer is said, never waited for. Connecting itself is
   the kernel's, at once unless the multiplexer's queue of connections
   is full.
4. **No program falls back to a file.** Where the database does not
   answer, a program says why and goes on with what it can: the System
   Monitor shows numbers and says it once until the database answers
   again; the login daemon lists nobody for that connection; the polkit
   agent refuses the request, or polkitd's call, saying the database; the
   network manager grants no agent its scope; the forecast service
   refuses its start; a claim of an owner, a group or an access control
   list's entry fails, saying it. The library caches nothing (systemd's API asks its clients not
   to); a program keeps what it needs for as long as it needs it -- the
   System Monitor a name while the process runs.
5. **What each program takes.** The login daemon: the persons, the
   accounts from 1000 to 59999 with a shell that lets them in, asked only
   for a connection it serves -- one it refuses asks the database
   nothing. The polkit
   agent: the identities polkitd names, and polkitd's account by its
   name. The network manager: its agents' accounts by name, of a system
   disposition alone -- a service's account of the moment named like an
   agent is no agent. The forecast service: the accounts of an intrinsic,
   system or regular disposition; a dynamic one holds nothing, as 0206
   decided for "a caller no line of `/etc/passwd` names". The test
   daemon: a file's owner and group, and its access control list's
   entries, by name; and `atomos-testd account UID`, the name, the
   disposition and whether every user's list holds it, as a test asks the
   machine.
6. **Every image has the multiplexer** -- router and gateway alike, as
   built, rather than only on images whose programs ask or with an exit
   when idle: the coordinator's decision of 2026-12-23, for the owner's
   rule that atomos draws no line by role (2026-12-23 08:52), one
   build for every image, and the claims that stand on it on every image
   (`nss:multiplexer`, the test daemon's owners, groups and access control
   lists). The `nss` module installs Debian's `systemd-userdbd` with
   `libnss-systemd` and enables its socket before `sockets.target` --
   systemd's unit as shipped, which has no network and the file system
   read-only. What it takes, measured on a booted image (systemd 257.13):
   about 5 MiB of memory with its workers (its cgroup 5.2 MiB, 5.5 MiB at
   its peak, four tasks; the daemon's resident set 6.9 MiB, shared pages
   counted); two capabilities, bounding and effective,
   `CAP_DAC_READ_SEARCH` and `CAP_SYS_RESOURCE`, under `NoNewPrivileges=`;
   no network (`IPAddressDeny=any`), `ProtectSystem=strict`, homes out of
   reach; one socket, `/run/systemd/userdb/io.systemd.Multiplexer`, which
   starts it; an exposure of 2.3 by `systemd-analyze security`. Its
   confinement is claimed: `nss:multiplexer_confined` (the exposure at
   most 2.3) and `nss:multiplexer_capabilities` (those two capabilities
   and no other); it is a `systemd-*` service as shipped, which
   `hardening:every_daemon_confined_or_named` names. The package also links a
   fragment into `/etc/ssh/sshd_config.d` that has `sshd` ask the
   database for keys, as root (`AuthorizedKeysCommand userdbctl
   ssh-authorized-keys`); the `ssh` module's own fragment, read first,
   says `AuthorizedKeysCommand none`, and the account's one file of keys
   stays the one (decision 0229). Claimed by `nss:multiplexer` and
   `ssh:one_file_of_keys`.
7. **A program that cannot reach the socket is answered, not handed a
   file.** A service whose `/run` is its own (`own_run`) and that names
   accounts is shown `/run/systemd/userdb` read-only, or asks its parent;
   a copy of `/etc/passwd` is never placed for it. None of the six runs
   so today.

## Consequences

- A service's account of the moment is named everywhere atomos names an
  account: the System Monitor shows `atomos-forecasts`, not 61400.
- The forecast service, the network manager and the login daemon see the
  accounts `systemd-homed` or a container's manager holds, each by its
  rule in 5 -- which they did not before.
- What is not built: `GetMemberships` (no program asks which groups an
  account is in), and a record's `perMachine` and `binding` sections,
  which only `systemd-homed` writes and which are read as written, not
  applied to this machine.
- The build machine's accounts, which `atomos-engine` reads for its
  subordinate IDs, are the build host's, which may have no multiplexer;
  they stay read from its files.

## Tests

- Unit tests of the reader against systemd's own examples and rules; a
  property test that every record round-trips; a fuzz target,
  `read_user_record`, for any bytes.
- Each program against a multiplexer of the test's own, answering as
  `systemd-userdbd` does (the feature `multiplexer`, which no program is
  built with), itself held to the API's words by a client of its own.
- On a booted machine
  (`a_service_s_made_up_account_is_named_by_systemd_s_user_database_as_userdbctl_names_it`):
  a `DynamicUser=` service's account, in no file, named by the lookup
  every program makes exactly as `userdbctl` names it, and root too.
