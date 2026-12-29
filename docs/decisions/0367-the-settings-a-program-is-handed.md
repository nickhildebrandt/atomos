# 0367 -- The settings a program is handed: one line form, one reader, one name of each file

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 (block
codecowners), for the coordinator's acceptance; the coordinator's brief
`codecowners`, item 9 (archreview-r64, R64-13 and its proposal X64-P2);
its line form superseded in part 2026-12-29 by 0410 for the settings of
atomos's programs and services (the coordinator, D-20261229-1744) ·
**Superseded in part by:** [0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
(a service's settings declared once beside its program and read through
the one settings library) ·
**Paragraphs:** §5,
§5d rules 14 and 28, §6

## Context

Six services of atomos are handed their settings in a file under
`/etc/atomos`, a line for each setting -- its name, a space, its value:
the dynamic DNS client (`/etc/atomos/dyndns`), the threat feeds' fetcher
(`/etc/atomos/feeds`), the location service (`/etc/atomos/location`),
the node agent (`/etc/atomos/telemetry`), the updater
(`/etc/atomos/update`) and the velocity brake (`/etc/atomos/brake`). The
build writes five of them; no module writes the location service's yet
(roadmap M12.65, open), so its writer serves the tests alone until the
desktop module ships the service. Each read the form by a reader of its own, written
at a different time, and they disagreed: four took a carriage return
before the line feed and a last line without one, two did not; the
location service refused an empty line and a comment, the others skipped
them; the dynamic DNS client passed over any line it did not know, the
others refused it; the brake required its lines in the catalogue's order.
The writers were spread as far: the dynamic DNS client's file was written
by the build's module by hand, the program reading it by its own reader,
the two held to each other only by a test.

Six paths were spelled twice, each once by the program that reads or
writes it and once by the build that writes or claims it, held equal by a
test: `/etc/atomos/dyndns` and `/etc/atomos/update` (atomos-config's
claims and the program), `/etc/atomos/connection-share`, the sysctl file
that sizes the connection table, and `/etc/atomos/handshakes.nft`
(atomos-modules' firewall, atomos-config's claims and
`atomos-connection-table`), `/etc/atomos/zfs-arc-share` (atomos-modules'
storage and `atomos-pools`), `/etc/atomos/time.yaml` (atomos-config's
claims and `atomos-time`) and `/etc/atomos/credentials.d` (atomos-config,
atomos-modules and the keyring).

The review proposed besides (X64-P2) handing these settings as systemd
credentials, in one typed form, as atomos already hands the vault's
secrets and the SSH host keys.

## Decision

1. **One reader and one writer of the form**, `atomos-setting-lines`, a
   leaf on nothing of atomos's: `read` (bytes to `Lines`, or the line it
   refuses), `Lines::one`, `Lines::optional`, `Lines::each` and
   `Lines::end`, and `Writer`. Each service keeps one type of its
   settings, with a writer (`written`, `text`) the build calls and a reader
   (`read`) the service calls, both through the leaf: what the build
   writes is what the service reads, by the same type.
2. **The rules, decided once** and documented in the crate's own docs:
   - UTF-8, refused at the line that is not.
   - Every line ends with a line feed; a last line without one is refused,
     never read as whatever part of it arrived. An empty file says no
     setting.
   - No control character anywhere, a comment's line included: a carriage
     return is a character of its line, never part of its end, so no value
     reads back other than it was written.
   - An empty line and a line beginning with `#` say nothing.
   - Every other line is a name (`[a-z][a-z0-9_]*`), one space, and a
     value that is not empty and neither begins nor ends with a space; a
     space within it is the value's own, which its program splits as its
     value says.
   - A setting is read as its program asks: told once (missing or said
     twice refused, at the second line), at most once, or any number of
     times in the order of the file. Settings of different names stand in
     any order.
   - A line no program asks for is refused at the first.
   - The reader refuses at the first line that is not of the form, in the
     file's order; what is missing, repeated or unknown is refused in the
     order the program asks.
   - The writer refuses what the reader would not read back as written.
   - Each service's writer refuses what its own reader would refuse or
     read as other settings. Where the service's reader has rules of its
     own, the writer writes through the leaf's writer and holds the text
     to that reader, the one place those rules are written, so that no
     rule is spelt twice -- the updater's names with white space, the
     location service's address that is no `https://` one, the node
     agent's receiver, the threat feeds' phrase that is not printable
     ASCII, the brake's count of nought -- and refuses what it would read
     as another value: the location service's methods and the feeds'
     countries out of the order they are read in. The dynamic DNS client's
     reader has no rule a written value can break; the one value it would
     read otherwise, an interval of a fraction of a second, which it reads
     as whole seconds, its writer refuses by name.
3. **What each service adds on top, kept for a reason of its own:** the
   updater refuses a project's or a machine's name holding white space
   (the names are a word each); the threat feeds' fetcher refuses a feed,
   an address or a name said twice ("said before"), a needed address's
   phrase that is not printable ASCII, and its resolved file past its most
   lines, and shortens a refused text to 80 characters; the location
   service refuses a calling unit named twice and checks its service, its
   address, its units and their methods; the brake reads its four counts a
   class; the node agent checks its receiver, its root and its journal.
   The brake's limits are also declared in an update's manifest, which is
   no file of settings: a signed statement of one fixed order, read by the
   manifest's own reader, which frames each line `brake <class> <counts>`
   and hands its value to `Limits::read_line` -- the class it expects at
   that place, in the catalogue's order, never a comment, an empty line
   or another order, so that one signed text has one reading. What the
   two share is the counts, read by the one rule of the brake's
   (`counted`); the line form's rules of a file -- comments, any order, a
   name told once -- are the leaf's and do not apply to a statement.
4. **The departures from the former readers, each now refused or taken
   alike:** a carriage return and a last line without its line feed are
   refused (the dynamic DNS client, the threat feeds, the updater and the
   brake took them); a line the dynamic DNS client does not ask for is
   refused (it passed it over); the location service skips an empty line
   and a comment (it refused them); the brake's file is read in any order
   (its manifest's lines keep theirs). No service relied on the rule it
   loses: every file is written by atomos's own writer, which never wrote
   any of these.
5. **Each path one constant, in the program's own crate**, the build
   linking the crate for the name, as it does for the threat feeds, the
   node agent, the time service, the brake and the wake-up:
   `atomos_dyndns::settings::FILE`, `atomos_update::settings::FILE`,
   `atomos_connection_table::{SHARE, SETTINGS, HANDSHAKES}`,
   `atomos_pools::arc::SHARE` and `atomos_time::configuration::FILE`.
   `/etc/atomos/time.yaml` is YAML and the credential tables a table of
   tabs, neither of this form: the time file's home is `atomos-time`,
   whose program reads it, and the tables' directory's
   `atomos_vault::CREDENTIAL_TABLES`, the lowest crate the build and the
   keyring both reach; the build's table of each part is built from it.
6. **Files under `/etc/atomos`, not systemd credentials** (X64-P2
   declined, by substance):
   - A credential of atomos is a secret the keyring gives a unit
     (decision 0033), held as a `SecretBox` by `atomos-secret`, the one
     reader of a credential systemd hands a service, and every reader of a
     credential is under §6's rules for secrets ("secret causes"); these
     settings are names and words, a secret never among them. One concept,
     one word (§5d rule 14).
   - What a credential adds -- memory that is never swapped out, a copy
     the unit alone reads, immutable while it runs -- protects a secret;
     these settings are the image's public content, read once at the
     start.
   - Several of the files are read by more than one program or unit: the
     threat feeds' by the fetcher and the loader, every one by the
     claims' file checks, the dynamic DNS client's rewritten by its breaker
     at run time, the updater's read under a machine's root by the writer
     of the next version. A credential is one unit's.
   - Every other program's settings the build writes are files under
     `/etc` (`time.yaml`, `sshd_config`, Kea's, Unbound's): one way to
     hand a program its settings, the way an administrator reads them.

## Alternatives

- **systemd credentials** (X64-P2): declined, point 6. Should a setting
  ever be a secret, it goes to the vault and comes as a credential, as
  every secret does.
- **A reader in an existing leaf** (`atomos-settings`, the project's
  settings file, or `atomos-error`): `atomos-settings` reads the
  configuration's YAML and is linked by none of the six services;
  `atomos-error` says errors and reads nothing. A crate of its own keeps
  each service's dependencies to the form alone.
- **YAML or TOML for each file**: a second reader of a richer language in
  six small programs that read a dozen words; the one line form is what
  each already wrote.
- **Keeping the duplicated paths held equal by tests**: a second spelling
  is a second place to change (CONTRIBUTING §5, "one way"), and a test
  holding two equal is the evidence of it.

## Consequences

The form has one reader, held by a fuzz target (`read_setting_lines`) and
by property tests that every list of settings written reads back as
itself, for the leaf and for every service's type, and by a property test
of each service over values of every kind, its own refusals' among them:
what its writer writes its reader reads back as the same settings, and
what its writer refuses its reader refuses or reads otherwise. A file of
settings the build would write and its service refuse is refused by the
build, as that service's writer refuses it. atomos-config now depends on `atomos-dyndns` and
`atomos-time`, atomos-modules on `atomos-dyndns`, `atomos-update`,
`atomos-connection-table` and `atomos-pools` -- each for the names of its
files -- and the six services on `atomos-setting-lines`
(`ci/dependency-direction.tsv`). The configuration's own copies of the
connection table's numbers and of the time service's record and units
stay, held equal by tests; they are not paths of a file of this form, and
moving them is the next such step.

## Superseded in part 2026-12-29 by 0410: a service's settings take the one form

The coordinator ruled on 2026-12-29 at 17:44 (D-20261229-1744, on the
owner's D-20261228-0305-9 and D-20261227-1526-26): a service's settings
take the one form the desktop's settings have, declared once beside each
program and read through the one settings library, and the line form of
this record goes for them ([decision 0410](0410-one-configuration-interface-every-option-declared-once-fixed-as-a-rule-preset-or-locked-no-service.md)
point 9). The block 04-servicesettings carries it; until it lands, the
form and `atomos-setting-lines` stay as this record describes them.
