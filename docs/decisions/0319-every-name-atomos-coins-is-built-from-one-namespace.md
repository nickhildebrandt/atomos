# 0319 -- Every name atomos coins is built from one namespace

**Date:** 2026-12-23 · **Status:** amended 2026-12-27 by 0406 (the Bluetooth
interface's names and `org.bluez` gone); accepted 2026-12-23, the
implementation of the owner's Q-417 (2026-12-13) for the names a program
serves, owns and asks for, decided by the developer session within Q-417,
roadmap M0.49 and the coordinator's brief `varlinknamespace`
(archreview-r1 A6, with the addenda of archreview-r3, r4 and
planreconcile2) · **Amends:**
[0032](0032-networkmanager-asks-the-keyring.md) (the keyring's agent
identifier), [0132](0132-the-world-keeps-the-machine-s-clock.md) (the
clock's port), [0136](0136-varlink-synchronous-for-the-network-manager-s-model.md),
[0201](0201-the-location-service.md),
[0202](0202-atomos-s-own-power-service.md),
[0205](0205-the-central-search-s-names-index.md),
[0206](0206-the-weather-app-and-its-forecast-service.md),
[0215](0215-the-settings-daemon-without-glib.md),
[0217](0217-atomos-system-settings-and-its-page-to-service-map.md),
[0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md) (each
interface's name),
[0226](0226-bluetooth-pairs-only-at-the-person-s-word.md) (the settings
daemon's Bluetooth interface, folded in by foldk) and
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (the
permission service's interface, folded in by foldk) · **Amended by:**
[0386](0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md) (a name
Kubernetes qualifies by the domain), [0406](0406-bluetooth-leaves-atomos-1-0.md) (the Bluetooth interface's
names and the standard name `org.bluez`) · **Paragraphs:** §5, §5d, §7a rule 17 · roadmap
M0.258, M0.49

> **Amended 2026-12-27** by [decision 0406](0406-bluetooth-leaves-atomos-1-0.md)
> (the owner, D-20261227-1045): the settings daemon's Bluetooth interface,
> `de.ts13.atomos.Bluetooth`, and BlueZ's standard name `org.bluez` are
> gone with Bluetooth.

## Context

Q-417 settled one namespace for every identifier atomos coins:
`atomos.ts13.de`, where the project's website will be, and
`de.ts13.atomos` where a format wants reverse-domain notation, D-Bus names
among them. Roadmap M0.49, which was to carry it out, had not begun, and
five decisions since coined names outside it -- `org.atomos.NetworkManager`
(0136), `org.atomos.Location` (0201), `org.atomos.Power` (0202),
`org.atomos.SearchFeed` (0205) and `org.atomos.Scanner` (0224) -- and two
more followed on `develop`, `org.atomos.Forecasts` (0206) and
`io.atomos.Login` (the login daemon, M22.16), while the D-Bus names of
the apps, the console host and the notifications kept to it. Beside them
stood the test daemon's and the clock's ports, `org.atomos.testd` and
`org.atomos.clock`, the firmware's files under `opt/org.atomos/`, and the
keyring's agent identifier, `org.atomos.vault`. Each was a string
literal: nothing in the code held a new one to the namespace, and each
landing added more.

The owner's rule of 2026-12-22 (§7a rule 17) settles how a rule like this
is kept: by a construction that leaves no other way, never by a scan for
a forbidden spelling, which M0.49's `check_identifier_namespace` would
have been.

## Decision

**The namespace is spelled once.** A leaf crate on nothing,
`atomos-namespace`, holds `DOMAIN` (`atomos.ts13.de`) and
`REVERSE_DOMAIN` (`de.ts13.atomos`), the second spelled in the one macro
`reverse_domain!` and the constant expanding it, since `concat!` and
`include_str!` take a literal or a macro, never a constant.

**A name of atomos's own is built, not written.**
`reverse_domain!("Power", "ProfileNotOffered")` is the text
`de.ts13.atomos.Power.ProfileNotOffered`, a `&'static str` made as the
program is compiled, which a constant, a `match` arm, a socket's path
and a file `include_str!` reads may all be. `name!("Power")` is the typed
`ReverseDomainName` of it. A bus name a crate asks for and others call is
one constant of that type, its text `word()`.

**What serves or owns a name takes the type.** A `ReverseDomainName` is
made by `ReverseDomainName::atomos`, within `de.ts13.atomos` (`name!`), or
by `ReverseDomainName::standard`, which names the standard and holds the
name to its namespace: the Varlink specification's `org.varlink`,
freedesktop.org's `org.freedesktop`, GTK's `org.gtk`, dconf's `ca.desrt`,
wpa_supplicant's `fi.w1` (BlueZ's `org.bluez`, added by foldk for the
Bluetooth service's tests, went with Bluetooth, decision 0406), GNOME's `org.gnome` (added by foldtrain3, the coordinator's ruling
of 2026-12-24: a foreign standard's name, taken only for an interface
foreign software calls by that name -- apps ask `org.gnome.SessionManager`
to hold off the session's end -- under which atomos never coins a name;
its names are listed, `Standard::names`, and any other is refused), and systemd's `io.systemd` (added with the providers of
`io.systemd.Metrics`, decision 0324) -- each a standard or the project that
defines an interface atomos implements or speaks to, added when atomos
first serves or asks for one of its names. Both check the name as it is
made: within its namespace, at most 255 bytes, every element a letter or
an underscore followed by letters, digits and underscores (the D-Bus
specification's interface name, which is a bus name too). Made in a
constant -- `name!` makes it in one -- a name that fails is an error of
the compiler's, not of the program's. Then:

- a Varlink service serves an `atomos_varlink::service::Interface`, the
  name and its description, and nothing else: `Interface::new` holds the
  name to Varlink's narrower grammar (no underscore) and the description
  to declaring it -- its first line that is neither empty nor a comment is
  `interface` and the name -- so that what `varlinkctl introspect` shows is
  the interface it is served as. The description's file is named by
  `reverse_domain!` as well;
- a program asks the bus for a name through
  `atomos_dbus::connection::Connection::request_name`, which takes a
  `ReverseDomainName`, not a `&str`: the compositor, the console host and
  the settings daemon their own, the notifications daemon its own beside
  the specification's and GLib's, the portal and the Secret Service the
  specification's; a test that plays logind, systemd or the supplicant
  names the standard whose name it takes.

So an interface atomos serves and a name it owns are within atomos's
namespace or a named standard's by construction: there is no third way
to make one, and no scan to keep.

**The names that were outside it move into it**, with no former spelling
kept or read (decision 0082): `de.ts13.atomos.NetworkManager`, `.Location`,
`.Power`, `.SearchFeed`, `.Scanner`, `.Forecasts` and `.Login`, each with
its errors and methods and its description's file; the ports
`de.ts13.atomos.testd` and `de.ts13.atomos.clock`; the firmware's files
under `opt/de.ts13.atomos/` (QEMU's `opt/<reverse domain>/` form, 19 bytes,
which leaves a file 36 of the 55 a name may have); the keyring's agent
identifier `de.ts13.atomos.vault`; the security context's sandbox engine
`de.ts13.atomos.sandbox` in the compositor's tests.

**Every Varlink socket is its interface's name** in its program's runtime
directory, `/run/<program>/<interface>`, as systemd's own are
(`/run/systemd/io.systemd.*`): the location service's
`/run/atomos-location/socket` and the search feed's
`/run/atomos-search/feed` -- the client's directory, not the program's --
become `/run/atomos-location/de.ts13.atomos.Location` and
`/run/atomos-search-feed/de.ts13.atomos.SearchFeed`. One macro beside
`reverse_domain!` builds every such path, `varlink_socket!("atomos-power",
"Power")`, the service's and each client's copy alike, and the login
daemon's, `/run/atomos-login/de.ts13.atomos.Login`, which its unit hands
it, is a constant too.

**What is no constant is read as a name.** A description a crate ships
that no service includes, and a socket unit's `ListenStream=`, which
systemd reads and not the compiler, are held by one test of
`atomos-namespace`, which reads every `.varlink` and `.socket` file under
a crate's `data/`: a description declares first a name within atomos's
namespace or a standard's and is named by it, and a socket unit of a
crate that serves Varlink -- one that ships a description -- that
listens at a path listens at an interface's socket a description
declares. A socket of a crate that ships no description speaks another
protocol, and its path is that protocol's: the print service's
`/run/atomos-printd/ipp` (decision 0249). It reads what is there; it
scans for no spelling.

## What this does not decide

The rest of M0.49 stays its own: the register `docs/identifiers.md`, the
problem types and CloudEvents types of the API standard, the ZFS
property, the SSHSIG namespaces, os-release, the address `info@ts13.de`,
the API standard's move to OpenAPI 3.2. The D-Bus names, GSettings
schemas and application ids already within the namespace -- the apps',
the shell's, the compositor's interfaces -- are written as literals in
their crates and in the data files beside them (`.desktop`,
`.gschema.xml`, `.metainfo.xml`); building those from the namespace too,
the data files generated or held to the constant, is M0.49's as well
(the coordinator queued it on 2026-12-23 as `02-coinednames`).

## Alternatives

- **`check_identifier_namespace`**, M0.49's contract check: a scan of the
  tree for reverse-domain literals outside the namespace. Refused by §7a
  rule 17 -- it proves an absence, misses every way of spelling a name it
  does not match, and needs an allow-list of every standard's names; the
  type closes every way instead.
- **A constructor that takes the suffix alone**, `atomos("Power")`: a
  `const fn` cannot join two strings into a `&'static str`, so the name
  would be held in two parts and every use as text -- a `match` arm, a
  socket's path, `include_str!` -- would need a formatting step at run
  time. `name!` joins the parts as the program is compiled, and
  `ReverseDomainName::atomos`, which takes the whole text, checks it
  against the namespace: a name spelled by hand is at most the namespace
  spelled again, never another.
- **The enumerating check as a repository rule** of `atomos-conformance`,
  read from the index: the CI's driver links no product crate (decisions
  0059 and 0200), and the rule would need the namespace's reading of a
  name or a second copy of it. A test of the crate that holds the reading
  reads the working tree as `atomos-conformance`'s own repository test
  does.
- **The `.varlink` descriptions generated from the code**, so that the
  interface's name could not differ from the file's: the description is
  the interface's specification, written and reviewed as such, and
  `varlinkctl` validates it; holding its first line to the served name as
  the program is compiled keeps it the source and the name checked.

## Consequences

- A program that coins a reverse-domain name depends on
  `atomos-namespace`; `atomos-dbus` and `atomos-varlink` do, so that their
  serving and owning take its type.
- A name in a test that states what the wire carries is written out --
  `"de.ts13.atomos.Power.Subscribe"` -- since the test's oracle is the
  interface's specification, not the constant under test.
- Every machine's units, the image's sockets and a client's paths change
  with the next image; nothing reads the former ones (0082).

**Amended 2026-12-25** (block kvmplugin, [decision 0386](0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md), roadmap M9.54): the forward domain, too, is spelled once, in the macro `domain!`, which `DOMAIN` expands; and a name of atomos's own that Kubernetes qualifies by a prefix -- an extended resource, a label's or an annotation's key -- is built by `qualified_name!`: the domain, a slash and a name held to Kubernetes' grammar of a qualified name as the program is compiled. The first is the kubelet resource `atomos.ts13.de/kvm`.
