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
   `/etc/group` to find an account.
   **Beside 0290** (the coordinator's ruling, 2026-12-23 20:38): *who has an
   account on the running system* is asked of systemd's user database
   through `atomos-user-database` -- the login daemon, the network manager,
   the polkit agent, the System Monitor, the forecast service, the print
   service and the test daemon; *what a line of passwd(5) or group(5) says* is read by
   `atomos-accounts` ([decision 0290](0290-one-reader-of-the-account-databases.md))
   -- the build, the modules, the configuration's check and the tests of a
   tree, which read and write an image's files, the files the database
   reads in turn. What a caller keeps of either -- the persons' range, the
   shells that let a person in, a helper's names -- stays the caller's
   rule.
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
   again; the login daemon lists nobody, says so once a minute at most,
   and authenticates nobody: `verify`, the console's and polkit's way to
   it, is answered unavailable, counting no guess, and a person's lock
   screen, told apart only by the persons the database lists, has its
   connection closed unanswered. The greeter the daemon once told apart --
   by the uid the database named for the greeter's account, which the
   daemon keeps -- stays answered (the coordinator's ruling on review,
   2026-12-23, option (b)): its list is answered `Unavailable`, it says in
   plain words that the accounts cannot be read just now, asks again every
   five seconds on its one connection and stays, and once the database
   answers it lists the persons and a person signs in. Its unit's start
   limit stays as it is. A greeter the daemon never saw named -- the
   database silent since the daemon started -- has its connection closed:
   it shows "Authentication error" and ends, its unit starts it again, and
   after three ends in a minute (`StartLimitBurst=3`) its `OnFailure=`
   starts one text console, whose `login` asks `verify` and is refused
   too; nothing starts the greeter again once the database answers then,
   until an administrator does or the machine starts again
   (`docs/desktop/login.md`, "Recovery and the kiosk"). Through it all no
   password lets anybody in until the database answers, while a key over
   SSH, which the C library's name service switch finds through its
   `files` source, still does (an administrator to mend it, Q-645's
   option (a)); the print service counts a caller with the users no
   account names, refused every printer's right, and says the database
   once until it answers again; the polkit
   agent refuses the request, or polkitd's call, saying the database; the
   network manager grants no agent its scope; the forecast service
   refuses its start; a claim of an owner, a group or an access control
   list's entry fails, saying it. The library caches nothing (systemd's API asks its clients not
   to); a program keeps what it needs for as long as it needs it -- the
   System Monitor a name while the process runs.
5. **What each program takes.** The login daemon: the persons, the
   accounts from 1000 to 59999 with a shell that lets them in, asked only
   for a connection it serves, and only once the caller is a session's
   leader of a kind it answers -- any other process asks the database
   nothing -- and anew each time the greeter asks for the list. The print
   service: its caller's account by number, as `atomos-peer` names an
   account -- of an intrinsic, system or regular disposition and a name
   atomos makes. The polkit agent: the identities polkitd names, and polkitd's account by its
   name. The network manager: its agents' accounts by name, of a system
   disposition alone -- a service's account of the moment named like an
   agent is no agent. The forecast service: the accounts `atomos-peer`
   names, by the same rule; a dynamic one holds nothing, as 0206
   decided for "a caller no line of `/etc/passwd` names". The test
   daemon: a file's owner and group, and its access control list's
   entries, by name; and `atomos-testd account UID`, the name, the
   disposition and whether every user's list holds it, as a test asks the
   machine -- a failure where the list gives the ID to another name too,
   which the kernel cannot tell apart (`time:steerer_numbered`). The time
   service's retention of the journal asks nobody: the steerer's number,
   469, by which it takes the clock's records, is part of the image -- the
   build makes the account at it or refuses the image, and gives it to no
   other account -- not a lookup of the machine's (decision 0295).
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
   (`crates/atomos-config/src/expectations/hardening.rs`), which waits
   for the profiles of every daemon (roadmap M4.9), as the other
   `systemd-*` services as shipped wait. What it takes, measured on a booted image (systemd 257.13):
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
   `hardening:every_daemon_confined_or_named` names. The package also lays
   a fragment for `sshd` that has it ask the database for keys, as root
   (`AuthorizedKeysCommand userdbctl ssh-authorized-keys`): its file, a
   link in `/etc/ssh/sshd_config.d`, and a line of `tmpfiles.d` that lays
   the link again at boot. The `nss` module takes all three out of the
   image, and the account's one file of keys stays the one (decision
   0229). Amended 2026-12-26: at first the `ssh` module's own fragment,
   read first, said `AuthorizedKeysCommand none`; OpenSSH 10.0 keeps that
   word as a command and tries to run it at every key the file does not
   hold, which said an error in the journal at each refused key. Claimed
   by `nss:multiplexer`, and by `ssh:policy`, which holds `sshd`'s own
   reading to asking no program (`authorizedkeyscommand none`,
   `authorizedkeyscommanduser none`).
7. **A program that cannot reach the socket is answered, not handed a
   file.** A service whose `/run` is its own (`own_run`) and that names
   accounts is shown `/run/systemd/userdb` read-only, or asks its parent;
   a copy of `/etc/passwd` is never placed for it. None of the seven runs
   so today.

*(Amended 2026-12-27, crashsecrets2's review, finding 1, by the
coordinator's ruling.)* **A crash is named before any service answers.**
atomos's crash handler (`atomos-crash-handler`, roadmap M4.208), which the
kernel starts for a crash at any moment -- before `systemd-userdbd.socket`
listens early in a boot, after it stopped late in a shutdown, or for a
crash of `systemd-userdbd` itself -- asks the user database for nothing.
Its own account, `atomos-crash`, which it gives root up for before it
parses anything, is the last two words of `kernel.core_pattern`: the
user and the group the build gave the account, the number its name leads
to (decision 0295's way), which the build holds the account and its own
group to or refuses the image. A test of the build holds the pattern's
two numbers equal to the image's account files; the handler's own tests
run a crash with no user database at all.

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
  process that is no session's leader asks nothing
  (`a_session_s_leader_is_the_greeter_or_a_lock_screen_and_nobody_else_is`).
- The greeter: its model asks again every five seconds for thirteen
  refusals and never ends
  (`a_list_the_daemon_cannot_give_just_now_is_said_and_asked_for_again`);
  in its window against the real daemon, a minute of the database failing
  every lookup -- twelve listings asked again on the one connection, the
  plain words shown throughout and the greeter never ending -- and then
  alice signs in
  (`a_minute_without_the_user_database_keeps_the_greeter_and_a_person_signs_in_after`).
- The print service and the forecast service: an account as the
  database names it, through `atomos-peer`'s one rule of an account
  (`a_caller_is_named_by_the_database_or_the_silence_is_said`,
  `any_records_name_users_only_by_names_atomos_makes`); the print
  service against a database failing, answering and failing again -- its
  callers refused, the silence said once each time
  (`a_user_database_that_does_not_answer_is_said_once_and_its_callers_print_nothing`).
