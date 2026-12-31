# The app profile

**Status:** the format, its place and its one reader built (roadmap M22.3,
M22.37 and M22.157, each amended 2026-12-26, block appprofile); every
section empty until the block that owns it fills it. **Decisions:** Q-591
(the owner, 2026-12-20: "the sandbox and the broker read one profile per
app"), [decision 0323](../decisions/0323-one-description-per-program-on-systemd.md)
(one description per program; the build writes every wall from it, the app
profile among them), rulebook [R22.14](rules.md) (every app ships its
profile, every declared right with its reason and exercised by a test),
[decision 0082](../decisions/0082-no-compatibility-before-1-0.md) (nothing
unknown read past), Q-535 (a format names itself).

An app profile is what one app of the atomos Desktop may do: its ID, and
its rights in three sections -- on the bus, in its confinement and on the
network. The sandbox, the bus's launcher and the firewall read the same
file, by one reader, so that no two of them can read an app's rights two
ways. It is written by the build, never by a person, and the image holds
it read-only.

## Where it is

`/usr/share/atomos/app-profiles/<app ID>.yaml`, root's and `0644`: the
distribution's own data, architecture-independent (the Filesystem
Hierarchy Standard 3.0, §4.11), in the verity-protected `/usr`. The file is
found by the app's ID alone (`atomos_app_profile::place`), the ID every
service tells an app by (`atomos_app_id::AppId`, decision 0239): its
desktop file ID without `.desktop`, its well-known name on the bus, and
the name of its unit. One ID, so a profile read for an app is that app's or
refused.

The name is the app profile's, never the sandbox's: "sandbox" is the build
sandbox's word (roadmap M12.24), and the research's `sandbox.toml` beside
an app's manifest was a name, not a format -- a format of atomos's own is
YAML, read by one reader (decision 0126); TOML is read only where it is
another program's, as Cargo's files are.

## Where it is written from

From the app's one description in the build (decision 0323): today the
description of the app's unit in the `desktop` module
(`atomos_modules::systemd::person::Unit::App`), which carries the profile
and from which the app's unit and its profile are written together by the
one writer of a person's units -- the unit's name and its bus name read
from the profile's ID, so the ID is said once. When the apps' units are
written from a `ProgramManifest` (roadmap M22.238, block 12-appunits, as
amended 2026-12-26), the profile is that manifest's field, written by the
same compiler, and no other writer stays beside it. Chromium, which the
desktop image carries with its entry, has no profile yet: its table ID,
`chromium`, is no app's ID, and block 06-browserconfine brings its
profile, written the same way by the module that ships it.

## The format

The first line names the format alone, `# atomos-app-profile` (Q-535: no
number of a form). Then one YAML table, read by atomos's one YAML reader
(decision 0126), with each of these keys written once, in any order, and no
other:

| Key | What it is |
| --- | --- |
| `app` | The app's ID. |
| `bus` | The bus section, a table. |
| `confinement` | The confinement section, a table. |
| `network` | The network section, a table. |

An empty section is written `{}` by the build; written as nothing, `null`
or `~` it reads as empty too. The Clocks' profile, as the image holds it:

```text
# atomos-app-profile
app: de.ts13.atomos.Clocks
bus: {}
confinement: {}
network: {}
```

The reader refuses, at the file's place, line and column:

- a first line other than `# atomos-app-profile` (at line 1);
- a text that is not YAML as atomos reads it, a key written twice, a key
  nobody knows, a key missing, and a section that is no table;
- an `app` that is no app's ID, and another app's ID than the one it is
  read for, naming both;
- a key in a section whose keys are still to come, naming the roadmap row
  that brings them, never the key read -- `` an app profile's `bus` section
  takes no key yet: it holds none until roadmap M22.37 brings its keys,
  `own`, `call` and `see` ``.

## The one reader

`atomos_app_profile::read(text, app)` reads a profile for the app asked.
The build calls it on every profile it lays, before laying it, and refuses
the image where it refuses; on the machine the sandbox, the bus's launcher
and the firewall call it by `atomos_app_profile::load(root, app)`, which
has the profile from its place, each by the ID of the app whose unit it
serves -- so that each says a missing profile alike: no profile of that
app, which nothing runs. One code path at both moments a profile is read
(research `dbus-broker.md` §3); the build's writer, `AppProfile::text`,
writes only what it reads back to the same profile, a property its tests
and its fuzz target (`read_app_profile`) hold. The user's configuration
holds no profile, so `atomos validate` reads none.

## The sections and their owners

One owner a section, one reader for all: the block that owns a section adds
its fields to that section's type in `atomos-app-profile` and to the
writer, and nothing else.

| Section | Type | Owner | Its keys, to come |
| --- | --- | --- | --- |
| `bus` | `BusSection` | the broker's policy by unit (roadmap M22.37; block 06-buslauncher) | `own`, `call` (`interface.member@path`) and `see` (research `dbus-broker.md` §4.3) |
| `confinement` | `ConfinementSection` | the sandbox (roadmap M22.3; block 05-appconfine3) | `program`, `view`, `devices`, `audio`, `capture`, `helpers`, `kind`, `user_namespaces`, `system_calls` |
| `network` | `NetworkSection` | the apps' network by declaration (roadmap M22.157; block 47-appnetwork1) | what the app declares it reaches of the network, with its reason (rulebook R18.8) |

Until its owner fills it, a section holds nothing and grants nothing: an
app owns, calls and sees nothing on the bus by its profile, is granted
nothing in its confinement, and declares no network. The local network is
never the profile's: it is a permission of each app, which the person
grants and takes back (decision 0274 as amended 2026-12-23,
D-20261223-0640-3, block appnetgrant), amending Q-595's fixed declaration
in the profile. A profile never grants
the camera, the microphone, the location or the screen: those are asked
when the app wants them (the owner, 2026-12-22 22:31, D-20261222-2231, with decision 0274).

## A right's reason

Every right a section holds carries its reason (R22.14), in one type,
`atomos_app_profile::Reason`, so that no section reads or writes a reason
of its own form: one line of text a person reads beside the right -- not
empty, with no space at either end, no control character (a line break and
a tab among them), no line or paragraph separator, and none that atomos's
YAML holds only escaped (the byte order mark and the noncharacters U+FFFE
and U+FFFF). The profile writes it in double quotes
(`Reason::written`), its quotes and backslashes escaped, and it reads back
as the same reason whatever it says.

## Every right is exercised by a test

The convention for a right's test registry (desktop-quality SE-13), for
every section's block to use: a right is declared in the app's description
in the build with its reason and the full name of the test that exercises
it, written as `ci/coverage-machines.tsv` names a test
(`<crate>/<test target>::<test>`, the test's modules before its name where
it is in one); the block that adds a section's first right makes the build
refuse a right whose test is not among the tests the CI runs. The test's name stays the build's
to hold: the profile on the machine carries the right and its reason
alone.

## What it is not

Not the compiled rules: the Landlock rules, the seccomp program and the
view the sandbox lays are compiled from the profile at build into an
artefact of their own (roadmap M22.3, part 3). Not the enforcement: the
sandbox, the broker and the firewall each hold the app to its profile
(M22.3, M22.37, M22.157).
