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
its names are listed, `Standard::names`, and any other is refused),
systemd's `io.systemd` (added with the providers of `io.systemd.Metrics`,
decision 0324), sd-bus's `System.Error` (added by foldtrainf: the
errors sd-bus says an errno by, `System.Error.EBUSY`, which logind
refuses a call with and the test kit's logind answers as it does) and
QEMU's `org.qemu` (added by foldtrainf: the D-Bus display's
`org.qemu.Display1.Console`, which the test kit tells a machine's
monitors by, and the name the display owns on its bus; the MPRIS
specification's `org.mpris`, added by foldtrainf for the media players'
interface `bluetoothd` calls, went with Bluetooth, decision 0406) and
AT-SPI's `org.a11y` (added 2027-01-01 by accessbusclosed: the
accessibility bus's launcher's `org.a11y.Bus`, which nothing of atomos
serves (D-20261226-1638) and which a test's stand-in owns, to show that
no program of a session asks it, attack-r62-1; its names are listed as
GNOME's are, `org.a11y.Bus` alone)
-- each a standard or the project that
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


## Amended 2026-12-25: every coined name, and the data files beside them (M0.49, block coinednames)

What "What this does not decide" left to M0.49 for the names already
within the namespace is decided here, in the same two ways as above:
built as the program is compiled where the name is a program's, read as
such a name where it is a file's.

- **A D-Bus message names only a typed interface and error.**
  `atomos_dbus::message::Message::signal`, `with_interface`, `error` and
  `error_to`, and `Connection::property`'s interface, take a
  `ReverseDomainName`, as `request_name` does: a free text compiles as
  neither (REQ-NAMESPACE-11). The D-Bus specification's own names -- the
  bus's interfaces, the object manager's, the errors every service answers
  with -- and its two object paths (`/org/freedesktop/DBus` and its
  `Local`) are constants of `atomos_dbus::specified`, spelled there once,
  and every interface and error a program names through `atomos-dbus` is
  one: atomos's own made by `name!`, another standard's naming its
  standard. No crate keeps a copy beside them: the broker's dispatch
  matches against their text, the Console's host and the hardware harness
  answer and read the specification's errors by them, and the Console's
  model keeps of them only `Peer`, for the Console, which calls through
  GIO and links no `atomos-dbus`. A destination stays a bus name read as
  text, since a connection's unique name (`:1.42`) is no reverse-domain
  name. What comes off the wire is read by the grammar as before, and an
  error a program relays -- systemd's `NoSuchUnit` that a bus's launcher
  meets as it activates a name -- reaches the caller under the name that
  came: `Message::relaying_error` takes the `ErrorName` the wire's reading
  gave, which nothing outside `atomos-dbus` makes from a text of its own
  or from a coined name -- that step is the crate's own --, so a name
  atomos coins is fixed as the program is compiled, a relayed name is the
  one read, and the types say which is which. The bus's launcher tells
  its broker which a failed start's name is: one of its own, coined, or
  systemd's, relayed.
- **An app's identifier, a schema's id and a name on GIO's bus are typed
  too.** The GLib apps and the shell send through GIO, which takes text;
  what they name is still a `ReverseDomainName` -- an app's `SCHEMA` and
  `Program::identifier`, the table of programs' identifier, the shell's
  and the Clocks' bus names, interfaces and errors, the shell's provided
  interfaces, the settings daemon's and the notification daemon's names
  as the shell holds them, the keyring's
  name to NetworkManager -- read as text (`word()`) at GIO's call.
  `atomos_desktop_kit::settings::open` takes the type, GNOME's schemas
  named by `Standard::Gnome`. So a whole literal compiles only where it is
  within the namespace: one of the former namespace, `org.atomos.Clocks`,
  is the compiler's error, and a text where the type is taken is none.
- **One standard more:** GNOME's `org.gnome`, whose shell's search
  provider the apps implement (`Implements=`). A test of a protocol's own
  machinery names atomos's own `de.ts13.atomos.Test`, as the bus's tests
  did before, so that no namespace of examples stands open to a program.
- **Two macros more beside `reverse_domain!`, and `domain!` given
  labels**, each spelling nothing but what the namespace's own spelling
  gives: `reverse_domain_path!`, a D-Bus object's, a GResource's or a
  GSettings schema's path below `/de/ts13/atomos`, the reverse domain's
  labels joined by a slash where `reverse_domain!` joins them by a dot,
  both by one hidden macro that spells the labels once; `domain!`, the
  forward domain the amendment above spells, given labels builds a host
  or a zone below `atomos.ts13.de` (the threat feeds'
  `threats.atomos.ts13.de`, the resolver's `passthru.atomos.ts13.de`);
  and `website!`,
  the website's URI and a resource on it (the About dialog's website, a
  service's Varlink `url`, the forecast client's product token, the
  OpenRaster extension's namespace URI).
- **The code's names are built:** the apps' identifiers and settings
  schemas, their resources' and objects' paths, the shell's, the Clocks'
  alarm service's and the settings daemon's D-Bus names, their
  introspection constants (`concat!` around `reverse_domain!`), the
  desktop module's activation file and entry paths. The table of
  programs, which its test generates from each crate's
  `[package.metadata.atomos]`, writes an app's identifier as
  `reverse_domain!` of its parts, and refuses a manifest whose identifier
  is not within the namespace.
- **The data files are held, not generated.** A desktop entry, an
  AppStream component, a settings schema, a resource bundle's manifest,
  an activation file and an introspection are each the app's or the
  service's specification, written and translated as such (as the Varlink
  descriptions above are); generating them from Rust would move their
  text, comments and translators' notes into code for one line each that
  holds a name. So `atomos-namespace`'s one test of shipped files reads
  every such file under a crate's `data/` and holds each to the name it is
  named by (REQ-NAMESPACE-12): an entry's `Icon=` and `Implements=`, a
  component's `<id>`, launchable and developer, every schema's, enum's and
  flags' id below the file's name and each schema at the path its id
  makes, every resource prefix below the name's path, an activation
  file's `Name=`, a service unit's `BusName=` within a namespace and the
  name its crate's activation file starts, and every interface an
  introspection names within a namespace, a component's `<dbus>` names, and every icon a user
  interface's description (`.ui`) names within the namespace an icon of its
  crate's app. It reads what is there; it scans for no spelling.
- **What stays text, and why.** A path below the namespace -- a D-Bus
  object's, a GResource's, a GSettings schema's -- a host or a zone below
  the domain, and a URI of the website are no reverse-domain names: each
  has a grammar of its own (an object path's elements and its root, a
  schema path's closing slash, a host's labels written forward with their
  hyphens, RFC 3986's URI), and every interface that takes one -- GIO,
  GSettings, the resolver, an HTTP client -- takes it as text and reads it
  by that grammar. The macros build each from the one spelling as the
  program is compiled, and `concat!` makes nothing but a `&'static str`;
  a type for each would wrap that same text for one grammar each, and
  check nothing the macro has not made. So they stay text, built by the
  macros, and the shipped files' test holds every one a data file
  carries (a schema's path, a resource prefix). What a Varlink
  client writes -- the interface's name before a method's or an error's,
  and those names -- the ports and the firmware's files stay text as the
  decision's first part built them: a Varlink interface is the typed name
  its service serves, and its client writes and reads the wire's
  `<interface>.<member>` by the text `atomos-varlink` takes; a port and a
  file are names QEMU reads by its own rules.
