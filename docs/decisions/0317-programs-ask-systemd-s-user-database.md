# 0317 -- atomos's programs find an account by asking systemd's user database

**Date:** 2026-12-23 · **Status:** accepted; built by the owner's word
(Nick, 2026-12-23 07:20, D-20261223-0720 and D-20261223-0720-2: atomos
stays with systemd, done properly, and every makeshift goes; the makeshift
inventory's B3-10) · **Paragraphs:** §5, §7, §12 · roadmap M0.221 ·
**Amends:** [0290](0290-one-reader-of-the-account-databases.md) (the
programs on a machine ask who has an account of systemd's user database;
what a line of passwd(5) or group(5) says stays 0290's -- the
coordinator's ruling, 2026-12-23 20:38),
[0206](0206-the-weather-app-and-its-forecast-service.md) (the forecast
service's accounts by their disposition) and
[0136](0136-varlink-synchronous-for-the-network-manager-s-model.md) (the
network manager's agents by their system accounts)

## Context

Six programs of atomos's found an account by reading `/etc/passwd`
themselves -- each with a parser of its own, and since decision 0290
through `atomos-accounts`, the one reader of the files' lines: the System
Monitor, naming a process's user; the login daemon, listing who can log in and finding the
greeter's account; the polkit agent, naming who may answer and finding
polkitd's account; the network manager, finding its agents' service
accounts; the forecast service, finding whom it keeps forecasts for; and
the test daemon, naming a file's owner and group and the entries of its
access control list. The print service named its callers so too
([decision 0249](0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md)),
through `atomos-peer`'s reader of `/etc/passwd` and its one rule of an
account's name, which the forecast service took too. A file of accounts is not where systemd keeps them:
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
   program of atomos's that runs on a machine reads `/etc/passwd` or
   `/etc/group` to find an account (one built while this decision waited
   to land still does, the bus's launcher, until its port: see the
   consequences).
   **Beside 0290** (the coordinator's ruling, 2026-12-23 20:38): *who has an
   account on the running system* is asked of systemd's user database
   through `atomos-user-database` -- the login daemon, the network manager,
   the polkit agent, the System Monitor, the forecast service, the print
   service, the test daemon, the time service's retention of the journal
   and atomos's own authority, naming a check's subject's user in its
   record ([decision 0297](0297-one-protected-dialog-for-every-secret-and-approval.md)
   point 4); *what a line of passwd(5) or group(5) says* is read by
   `atomos-accounts` ([decision 0290](0290-one-reader-of-the-account-databases.md))
   -- the build, the modules, the configuration's check and the tests of a
   tree, which read and write an image's files, the files the database
   reads in turn. What a caller keeps of either -- the shells that let a
   person in, a helper's names -- stays the caller's rule; the published
   rules of an account's name and of a person's ids, written once beside
   the reader (0290, amended 2026-12-28), hold for a record as for a line:
   the login daemon asks `person::Rule::Debian` and `name::Rule::Person`
   of the database's persons, and `atomos_user_database::accounts`
   `name::Rule::System` of the account a caller is (in `atomos-peer`
   until 2026-12-31, when Varlink's server came to stand on the peer's
   crate).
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
   breaks one is refused, naming the field and the rule it breaks, never
   what it held -- an account's name or home stands in no text that
   reaches the journal (decision 0122; the coordinator's ruling of
   2026-12-30 on coretech-r87 1(d)): asked for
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
   is full. Those five seconds hold up only what waits for the answer:
   the System Monitor asks for a table's names outside the lock its looks
   and signals share, so that an End or a Kill is sent meanwhile; the
   login daemon tells a connection apart by one record, its user's (the
   coordinator's rulings on the review of accountlookup3, 2026-12-30,
   findings 4 and 7). The polkit agent, overtaken and deleted by
   02-polkitagentout, asks on its main loop as it read the file before
   (leftovers-r4's note to accountlookup3, 2027-01-01).
4. **No program falls back to a file.** Where the database does not
   answer, a program says why and goes on with what it can: the System
   Monitor shows numbers and says it once until the database answers
   again; the login daemon lists nobody, says so once a minute at most,
   and authenticates nobody: `verify`, the console's and polkit's way to
   it, is answered unavailable, counting no guess, and a person's lock
   screen, told apart only by its user's record as the database answers
   it, has its connection closed unanswered. The greeter the daemon once told apart --
   by the uid the database named for the greeter's account, which the
   daemon keeps -- stays answered (the coordinator's ruling on review,
   2026-12-23, option (b)): its list is answered `Unavailable`, it says in
   plain words that the accounts cannot be read just now, asks again every
   five seconds on its one connection and stays, and once the database
   answers it lists the persons and a person signs in. Its unit's start
   limit stays as it is. A greeter the daemon never saw named -- the
   database silent since the daemon started -- has its connection closed:
   it shows "Authentication error" and ends, its unit starts it again, and
   after three ends in a minute (`StartLimitBurst=3`) the consoles are
   mapped to the screen, with no text login on any (D-20261226-1715);
   nothing starts the greeter again once the database answers then,
   until an administrator does or the machine starts again
   (`docs/desktop/login.md`, "Recovery and the kiosk"). Through it all no
   password lets anybody in until the database answers, while a key over
   SSH, which the C library's name service switch finds through its
   `files` source, still does (an administrator to mend it, Q-645's
   option (a)); the print service counts a caller with the users no
   account names, refused every printer's right, and says the database
   once until it answers again; the polkit
   agent refuses the request, or polkitd's call, saying the database each
   time; the network manager grants no agent its scope; the
   forecast service refuses its start, and the time service's retention
   of the journal its run, numbering no steerer; a claim of an owner, a group or an access control
   list's entry fails, saying it. The library caches nothing (systemd's API asks its clients not
   to); a program keeps what it needs for as long as it needs it -- the
   System Monitor a name while the process runs.
5. **What each program takes.** The login daemon: the persons, the
   accounts from 1000 to 59999 with a shell that lets them in, asked only
   for a connection it serves, and only once a rule of the kinds it
   answers admits the caller -- the login screen's unit, a desktop
   session's leader, each told apart by its user's own record, asked by
   its number; root and any other process are told apart without it --
   and anew each time the greeter asks for the list and at each
   `Begin`, root's too, so that a connection made before the database fell
   silent lets no password in while it is. The print
   service: its caller's account by number, as
   `atomos_user_database::accounts` names an account -- of an intrinsic, system or regular disposition and a name
   atomos makes. The polkit agent: the identities polkitd names, and polkitd's account by its
   name. The network manager: its agents' accounts by name, of a system
   disposition alone -- a service's account of the moment named like an
   agent is no agent. The forecast service: the accounts
   `atomos_user_database::accounts` names, by the same rule; a dynamic one holds nothing, as 0206
   decided for "a caller no line of `/etc/passwd` names". The test
   daemon: a file's owner and group, and its access control list's
   entries, by name; a unit's user by name, whose number a journal claim
   weighs a line of no unit by, the person a read-cost window starts as
   and the person a rest is traced for (all three built while this
   decision waited to land); and `atomos-testd account UID`, the name, the
   disposition and whether every user's list holds it, as a test asks the
   machine. The time service's retention of the journal: the steerer's
   account by its name, whose number must be the one the image gave it.
6. **Every image has the multiplexer** -- router and gateway alike, as
   built, rather than only on images whose programs ask or with an exit
   when idle: the coordinator's decision of 2026-12-23, for the owner's
   rule that atomos draws no line by role (2026-12-23 08:52), one
   build for every image, and the claims that stand on it on every image
   (`nss:multiplexer`, the test daemon's owners, groups and access control
   lists). The `nss` module installs Debian's `systemd-userdbd` with
   `libnss-systemd` and enables its socket before `sockets.target` --
   systemd's unit as shipped, which has no network and the file system
   read-only, and no AppArmor profile: the image's debt row
   `unprofiled("systemd-userdbd.service")`
   (`crates/atomos-config/src/expectations/hardening/mod.rs`, until
   2027-03-22, one debt of every unprofiled unit's reason, row and day),
   whose reason names the manifest every daemon run from its package's
   own unit gets and its profile is compiled from (roadmap M4.290, which
   names `systemd-userdbd`) -- no profile built ahead of it here (the
   coordinator's ruling on the review of accountlookup3, 2026-12-30,
   decision 6; granted by the owner on 2026-12-31 with uap-1,
   D-20261231-1857-3: systemd's user database runs without a profile until
   2027-03-22, the gap done properly by M4.290's manifest, its carrier,
   and not asked again). What it takes, measured on a booted image (systemd 257.13):
   about 5 MiB of memory with its workers (its cgroup 5.2 MiB, 5.5 MiB at
   its peak, four tasks; the daemon's resident set 6.9 MiB, shared pages
   counted); two capabilities, bounding and effective,
   `CAP_DAC_READ_SEARCH` and `CAP_SYS_RESOURCE`, under `NoNewPrivileges=`;
   no network (`IPAddressDeny=any`), `ProtectSystem=strict`, homes out of
   reach; one socket, `/run/systemd/userdb/io.systemd.Multiplexer`, which
   starts it; an exposure of 2.3 by `systemd-analyze security`. Its
   capabilities are claimed: `nss:multiplexer_capabilities` (those two
   and no other); it is a `systemd-*` service run as shipped, whose
   exposure is held as every such unit's is (the hardening claims'
   `AS_SHIPPED`; since 281f19696bd no unit's exposure is a ceiling kept
   by hand, so the original `nss:multiplexer_confined`, 2.3 at most, is
   not made). The package also ships a fragment of `sshd`'s
   configuration that has `sshd` ask the database for keys, as root
   (`AuthorizedKeysCommand userdbctl ssh-authorized-keys`), linked into
   `/etc/ssh/sshd_config.d` as it is installed and by `systemd-tmpfiles`
   at every boot. `sshd` reads that directory before the `ssh` module's
   policy, and the image audit refuses any file there, so the `apt`
   module's settings of `dpkg` leave the fragment, its link and the line
   of `systemd-tmpfiles` out, and the account's one file of keys stays
   the one (decision 0229) -- today's form, which the one
   `AuthorizedKeysCommand` of a person's own user record replaces, its
   check changed with it (block 47-identityunix, the coordinator's ruling
   of 2026-12-30 on simpler-r30). Claimed by `nss:multiplexer`, and by
   `ssh:policy`, which holds `sshd`'s own reading to every line of the SSH
   policy and to `authorizedkeyscommand none` -- checked, not written:
   OpenSSH keeps a written `AuthorizedKeysCommand none` as a command and
   says an error at every key it is offered (measured on a booted image,
   2026-12-30).
7. **A program that cannot reach the socket is answered, not handed a
   file.** A service whose `/run` is its own (`own_run`) and that names
   accounts is shown `/run/systemd/userdb` read-only, or asks its parent;
   a copy of `/etc/passwd` is never placed for it. One runs so: the
   time service's retention of the journal, a case of root's that opens
   a local socket and so has a `/run` of its own, is shown the
   multiplexer's socket, `/run/systemd/userdb/io.systemd.Multiplexer`,
   read-only, and nothing else of the database's directory, where the
   manager's own `io.systemd.DynamicUser` is too
   (`atomos_program_manifest::USER_DATABASE`, among what a caller may show
   by decision 0327), and its case,
   `Root::JournalRetention`, opens local sockets for this lookup alone
   (the review of accountlookup3, finding 1).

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
  they stay read from its files, through `atomos-accounts` (0290).
- One program built while this decision waited to land reads a
  machine's files still, through `atomos-accounts`: the bus's launcher
  (`atomos-bus`), which names the users and groups of its policy at each
  start and reload. Its port is a block of its own (roadmap M0.680, the
  coordinator's ruling on the review of accountlookup3, 2026-12-30,
  decision 2, option (a)): while the database is silent the launcher
  keeps the policy it last compiled at a reload, and does not start
  without one; a rule's `deny` is never set aside, as a policy's rule of
  a user the database cannot name just then would otherwise be, widening
  what the bus lets through. Until that block lands, the launcher reads
  the files as it does. The time service's retention of the journal
  (`atomos-time retain-journal`), the other built meanwhile, asks the
  database for the steerer's account since this decision landed.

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
  every program makes exactly as `userdbctl` names it, and root too;
  then, with `systemd-userdbd` stopped and masked
  (`a_stopped_database_keeps_nobody_out_by_key`), the lookup says the
  database does not answer while root and a person still log in by their
  keys, and once it is started again the lookup answers.
- The login daemon with no database answering
  (`a_user_database_that_does_not_answer_lets_no_password_in`): a greeter
  never named and a lock screen closed unanswered, `verify` and root's
  `Begin` answered unavailable with no guess counted, and once the
  database answers the greeter served again; and with the database
  silenced after it named the greeter
  (`a_greeter_once_named_stays_answered_while_the_user_database_does_not`):
  the greeter's connection and a new one of a greeter's answered
  `Unavailable` as often as they ask, a lock screen closed, and on its
  return the same connection lists and alice's session is started. The
  daemon's lookup keeps the greeter's uid and says the silence through
  its hush (`the_greeter_s_account_is_found_beside_the_persons`); a
  process no rule admits, and root, asks nothing
  (`the_greeter_s_unit_root_or_a_lock_screen_is_answered_and_nobody_else_is`).
- The greeter: its model asks again every five seconds for thirteen
  refusals and never ends
  (`a_list_the_daemon_cannot_give_just_now_is_said_and_asked_for_again`);
  in its window against the real daemon, a minute of the database failing
  every lookup -- twelve listings asked again on the one connection, the
  plain words shown throughout and the greeter never ending -- and then
  alice signs in
  (`a_minute_without_the_user_database_keeps_the_greeter_and_a_person_signs_in_after`).
- The print service and the forecast service: an account as the
  database names it, through `atomos_user_database::accounts`, the one
  rule of an account
  (`a_caller_is_named_by_the_database_or_the_silence_is_said`,
  `any_records_name_users_only_by_names_atomos_makes`); the print
  service against a database failing, answering and failing again -- its
  callers refused, the silence said once each time
  (`a_user_database_that_does_not_answer_is_said_once_and_its_callers_print_nothing`).
