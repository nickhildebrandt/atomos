# desktop

## Summary

The atomos Desktop on the machine's screen, for the person the configuration
names (Q-465, roadmap M12.1): a machine with a `desktop` block starts
straight into that person's session, the compositor drawing on the screen
and every app of the kit in it -- Text Editor, Calculator, Clocks, Sound
Recorder, Archive Manager and Settings -- with **the atomos Manual**, which every
app's Help opens, and **the browser** it opens in, offline.

- **The atomos Desktop's own programs and data** -- its internal programs
  under `/usr/lib/atomos`, which a unit runs and no person starts by name
  (`atomos-compositor`, the broker that wakes the machine, `atomos-wake`,
  the Clocks' alarm service, `atomos-clocks-alarms`, the Secret
  Service, `atomos-secret-service`, and the scan service,
  `atomos-scand`), each app at
  `/usr/bin/<app>`, the apps' desktop entries with every language's
  translations, their icons in the hicolor theme, their message
  catalogues, and their settings schemas, compiled, at
  `/usr/share/atomos/desktop/schemas` -- are atomos's own, as its programs
  are: no package brings them, and no `files` entry may. The
  build lays them into the image from beside the `atomos` that runs it -- a
  release puts them there, `/usr/lib/atomos/desktop` in the Debian package
  -- or from where `--desktop` says, once the steps have run, and holds each
  program to the image's libraries first (decision 0039). The directory is
  a tree rooted where the image is, and a file in it anywhere but the
  desktop's own places refuses it: it can put nothing over a program of the
  image's (`atomos_engine::desktop`). The effect stage builds it into
  `target/release/desktop` (`ci/release-flags.sh`'s `release_desktop`, with
  `atomos-manual-build desktop build`).
- **Their libraries and what those load**, Debian's packages: GTK 4,
  libadwaita, GtkSourceView, GStreamer's core and base libraries, libinput,
  GBM, EGL and Mesa's drivers (the software rasteriser among them), the
  keymaps, Cantarell and DejaVu, the Adwaita and hicolor icon themes, the
  MIME database, the SVG loader, dconf, and the person's own bus
  (`dbus-user-session`) (`atomos_modules::desktop::PACKAGES`). No X server,
  Xwayland, Mutter, gnome-shell, GDM or Weston. GStreamer's plugins and
  PipeWire with WirePlumber and its PulseAudio server are the
  [`media`](media.md) module's, which a desktop session brings.
- **The session**, `atomos-desktop.service`: a unit of atomos's that opens a
  login session for the person on the first console through PAM
  (`/etc/pam.d/atomos-desktop`), as logind keeps every session, and runs
  `atomos-compositor` in it, as the person. logind starts the person's own
  service manager beside the session, and the session bus in it. The
  baseline hides the person's runtime directory, `/run/user/<uid>`, from
  the session; of it, the session has the bus's socket alone, bound in
  read-only at `/run/atomos-desktop/bus` by the account's id
  (`BindReadOnlyPaths=`), which the compositor's privileged interfaces are
  served on (decision 0219). The session's unit is a step of its own, which
  reads the account database: it is written once the account is made.
- **The person's account's memory**: a drop-in over the account's slice,
  `user-<uid>.slice.d/30-atomos-person.conf`, holds it to what every login
  together may -- three fifths of the memory, three twentieths more in swap,
  three tenths protected -- where every other account holds a quarter
  ([memory](memory.md), [measurement
  0193](../measurements/0193-the-memory-of-a-desktop-session.md)). A step of
  its own for the same reason as the session's unit: the slice is named by
  the account's id, which the image has once the account is made, and which
  must be the one the plan gave it. Not the memory module's: its step comes
  before this module's packages, which every account comes after.
- **The apps**, each a unit of the person's service manager,
  `app-<identifier>.service` in `app.slice` (the freedesktop naming of an
  app's unit), wanted by `atomos-desktop.target`, which binds
  `graphical-session.target`. A path unit, `atomos-desktop.path`, starts the
  target once the compositor's socket, `/run/atomos-desktop/wayland-1`, is
  there. Every service manager on the machine reads `/etc/systemd/user`
  (root's at an SSH login, `nobody`'s for a probe), so each of these units
  carries `ConditionUser=` with the person's name: no other manager starts
  the person's apps. The service manager's environment
  (`/etc/environment.d/60-atomos-desktop.conf`) names the socket
  (`WAYLAND_DISPLAY`) and the kit's schemas (`GSETTINGS_SCHEMA_DIR`).
- **The manual**, built as HTML by mdBook with its own offline search, at
  `/usr/share/doc/atomos/html`: directories 0755, files 0644, owned by root.
  It reaches the image as the desktop's programs do: from beside `atomos` --
  `/usr/lib/atomos/manual` in the Debian package -- or from where `--manual`
  says. A working copy builds it with `ci/manual-diagrams.sh` and
  `cargo xtask manual build --into <directory>`.
- **The browser**: Chromium, Debian's package, installed as the
  [kiosk](kiosk.md) installs it (`atomos_modules::browser`): without its
  recommendations, always with its other languages, `chromium-l10n` (the
  owner, 2026-12-20): a page may ask for its own.
- **The browser as the default** for web pages, the freedesktop way: a
  `mimeapps.list` in `/usr/share/applications`, the place the MIME
  applications associations specification gives a distribution's defaults,
  naming Chromium's desktop entry, `chromium.desktop`, for `text/html`,
  `application/xhtml+xml` and the `http` and `https` schemes. GIO reads it for
  every person of the machine; a person's own choice, in their
  `~/.config/mimeapps.list`, comes before it, as the specification has it,
  and so does an administrator's in `/etc/xdg/mimeapps.list`.
- **The Clocks' alarms** ([decision 0138](../decisions/0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)):
  an alarm rings, and a timer ends, while the Clocks are closed and while
  the machine is suspended.
  - *The alarm service*, `atomos-clocks-alarms`, one per person: a user
    unit, `/etc/systemd/user/atomos-clocks-alarms.service`, of the session's
    infrastructure (`Slice=session.slice`), `Type=dbus` with the bus name
    `de.ts13.atomos.Clocks.Alarms`, started with the graphical session
    (`WantedBy=graphical-session.target`) and by its name -- the session
    bus's file in `/usr/share/dbus-1/services` hands its activation to
    systemd (`SystemdService=`) -- in the desktop's person's service
    manager alone (`ConditionUser=`), as the apps' units are. A hidden
    desktop entry,
    `de.ts13.atomos.Clocks.Alarms.desktop` (`NoDisplay=true`), gives its
    notifications the Clocks' name and icon, and declares the service the
    shell's provider of the timers', the ringing alarms' and the next alarm's live items
    (`Implements=de.ts13.atomos.Shell.LiveItems1;`, decision 0262). It links GLib, GIO and
    GStreamer: the module installs `libglib2.0-0t64`, `libgstreamer1.0-0`,
    `gstreamer1.0-plugins-base` and `gstreamer1.0-plugins-good` -- the bell
    is Ogg Vorbis, played by `autoaudiosink` -- and `dbus-user-session`, the
    bus a person's service manager starts.
  - *The broker*, `atomos-wake`: the one process of the machine that holds
    `CAP_WAKE_ALARM`. Its socket, `atomos-wake.socket`, listens at
    `/run/atomos-wake/socket` (`SOCK_SEQPACKET`, mode 0666) and starts it at
    the first connection, handing it the socket as its standard input. A
    person's alarm service asks it for one instant on the boot clock, at
    most eight days ahead, and holds it as long as its connection; the
    broker keeps one `CLOCK_BOOTTIME_ALARM` timer for each person, which
    the kernel sets the real-time clock to as the machine suspends. It
    answers the alarm service of a person logged in and nobody else: the
    process that connected, named by its pidfd, is one of
    `user@<uid>.service/session.slice/atomos-clocks-alarms.service` as the
    control group's `cgroup.procs` lists them, logind says the person is
    `online` or `active`, and the process is still there once all of that
    was read.
  - Both programs are internal programs of the atomos Desktop, laid by the
    build from its bundle with the compositor and the apps: one delivery
    for every program of the desktop's own.
- **The person's secrets** ([decision 0242](../decisions/0242-atomos-s-own-secret-service.md)):
  atomos's own Secret Service, `atomos-secret-service`, in place of GNOME
  Keyring -- a user unit, `/etc/systemd/user/atomos-secret-service.service`,
  of the session's infrastructure (`session.slice`), owning
  `org.freedesktop.secrets` on the person's session bus, started with the
  graphical session and by that name (`Type=dbus`, its bus file
  `org.freedesktop.secrets.service` naming the unit). It keeps every app's
  passwords and keys in one sealed file under
  `~/.local/share/atomos-secret-service`, hands a secret out on the bus
  only encrypted to its caller's session, `plain` only on its own socket
  in the person's runtime directory, and serves the Secret portal's back
  end to the portal's front end alone. With it come OpenSSL, which it
  links, and libsecret's `secret-tool`, the person's own client of it.
- **The scanners** ([decision 0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md),
  roadmap M22.96): atomos's scan service, `atomos-scand`, the one owner of
  every scanner of the local networks, serving `org.atomos.Scanner` to the
  apps over Varlink. A system service, `atomos-scand.service`, of an
  account of its own, `atomos-scand`, started by its socket,
  `atomos-scand.socket` -- a stream at `/run/atomos-scand/org.atomos.Scanner`
  (`ListenStream=`, `Accept=no`, mode 0666: the service judges each caller
  by the kernel's word, `SO_PEERCRED`), enabled for `sockets.target` --
  and by nothing else: no target wants it, and it ends after a minute
  nobody asked. Its socket is its standard input (`StandardInput=socket`),
  what it says goes to the journal (`StandardOutput=journal`,
  `StandardError=journal`), it tells systemd it is ready (`Type=notify`),
  and the keys of the scanners a person confirmed are in its state
  directory, `/var/lib/atomos-scand/keys` (`StateDirectory=atomos-scand`).
  That directory is a place of the [state model](../decisions/0094-one-state-model.md)
  (roadmap M22.261): on a machine with a pool, a dataset of its own,
  `<pool>/atomos-scand`, mounted there, the service's account's, with
  16 MiB of room, so that a key confirmed outlives a start and a scanner
  whose key changed since is refused as changed, not shown as one nobody
  confirmed; claimed `storage:owned/var/lib/atomos-scand` and
  `state:outlived/var/lib/atomos-scand` ([storage](storage.md)). Without a
  pool it is in memory and lost at every start: a person confirms each
  scanner's key again after a start, and the build says so and is held
  until it is acknowledged ([`state-in-memory`](../warnings/state-in-memory.md)).
  With it comes OpenSSL, which it links.

### What the scan service may reach, and why

A scanner is found by a browse -- DNS-SD over multicast DNS, asked at the
groups `224.0.0.251` and `ff02::fb` -- and spoken to in eSCL over TLS at
the address the browse found, on the machine's own networks. So the
service reaches, over IP, the local networks and those two groups alone,
and the kernel holds it there (`IPAddressDeny=any`, and `IPAddressAllow=`
the networks `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10
169.254.0.0/16 fc00::/7 fe80::/10` and the two groups): private, shared
and link-local IPv4, unique local and link-local IPv6 -- never the internet,
and never this machine's loopback. The list is the service's own
(`atomos_scand::found::LOCAL_NETWORKS` and `MDNS_GROUPS`), the one the
service itself admits a scanner's address by, never a copy. Its socket
families are local sockets, IPv4 and IPv6, and netlink, which glibc asks
the kernel the interfaces' names over as a browse lists the cards it asks
out of (`if_nameindex`). It runs in the machine's own network namespace,
whose cards the networks are on, and holds no capability and no device.

The answers to a browse need one opening of the [firewall](firewall.md):
each responder answers by unicast, from its own address, to the port the
browse asked from (RFC 6762 section 6.7), and the connection tracker ties
that answer to no question, since the question went to a group. The
ruleset lets in what comes from port 5353 of the local networks to the
address and port a question of the service's account went out from, for
the browse's window, and nothing else of multicast DNS.

### What stands in for what is not built yet

- **The login** (roadmap M22.16, the login daemon; M22.17, the greeter):
  there is no login screen yet, so the session opens at boot for the
  machine's one person with nothing asked -- an automatic login. A desktop
  for more than one person is refused until the greeter exists. Whoever can
  reach the machine's keyboard is that person, and nothing warns of it yet:
  whether the risk analysis warns of an automatic login, by the machine's
  physical security, is an open question (F49.1, Q-338).
- **The shell** (the dock and the overview): there is nothing yet to start
  an app from, so the session starts every app of the kit, and starts one
  again two seconds after it is closed. Every window opens centred.
- **The notifications** (M22.12, the shell's notification daemon): no
  notification server runs in the session yet, so an alarm's or a timer's
  notification, which the alarm service sends to
  `org.freedesktop.Notifications`, reaches nobody (the QEMU test sees it
  sent, and the bus answers that no one serves the name). For a ringing
  alarm, which asks the person to Stop or Snooze it, the alarm service
  opens the Clocks instead: where no notification server owns that name,
  it calls `Activate` of the Clocks' `org.freedesktop.Application` at
  `de.ts13.atomos.Clocks`, which the session bus's file
  `/usr/share/dbus-1/services/de.ts13.atomos.Clocks.service` starts by
  their unit, `app-de.ts13.atomos.Clocks.service`, where they do not run;
  their ringing page has Stop and Snooze. A timer asks nothing of the
  person and opens nothing. The stand-in goes when M22.12 lands. Whether
  the bell is heard -- GStreamer's `autoaudiosink` reaching a sound card --
  is not yet measured in QEMU.
- **The apps' own confinement** (M22.3, the sandbox helper): an app runs as
  the person in the person's service manager, unconfined, as a GNOME app
  does today -- and so may reach a scanner of the local network itself,
  past the scan service. Its sandbox without a route to scanners, which
  leaves the service the one way to one, waits for that helper.
- **The scan service's reach held to the scanners found** (M22.130): the
  service may reach every address of the local networks, so a browse's
  answer can point it at any device of them -- for a TLS `ClientHello` at
  most, since it speaks to a scanner only once a person confirmed its key.
  A map of the addresses each browse admitted, which a program of the
  service's unit holds it to, narrows that to the scanners found.
- **Scanners over USB** (M22.95, eSCL over IPP-USB): the service reaches no
  device yet (`PrivateDevices=yes`); SC-18's `DeviceAllow=char-usb_device
  rw` comes with that row.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `desktop.users` | list of account names | — | always | The people who sit at the machine. **A requirement**: each is declared under `users`, as a person (`service: false`), each once. A service's account, a name `users` does not declare, or an empty list is refused at this field. **One person** until the login screen exists (M22.17): a second is refused, as nothing would say whose the screen is |

Absent, the machine has no desktop session: no compositor, no apps, no
browser, no manual in HTML, nothing graphical of its own. **Refused beside a
`kiosk`**: a kiosk gives the screen to one page or one program, a desktop
session to people.

What it takes from elsewhere:

| Read from | What it decides |
| --- | --- |
| `users` | That each person the block names is one, and the account the session runs as, whose id the session binds the bus of |
| `keyboard` | The compositor's keymap, read from `/etc/default/keyboard` |
| `locale` | The apps' language |

## Prerequisites

[`apt`](apt.md) installs the packages, the alarm service's libraries and
bus and the Secret Service's and the scan service's among them;
[`system-file`](system-file.md) writes `mimeapps.list`, the PAM service,
the environment, the person's units and the alarm service's and the Secret
Service's units and files; [`systemd-unit`](systemd-unit.md) writes the
session's unit under the baseline, and the broker's and the scan service's
services and sockets; the module makes the scan service's account as
[`account`](account.md) makes one, after its accounts; [`memory`](memory.md) installs what opens a login session in
logind; the [firewall](firewall.md) lets the scan service's browse's
answers in. The desktop's programs -- the alarms' two, the Secret Service
and the scan service among them -- and the manual are laid
by the build itself as it lays atomos's programs, after every module, and
need no module.

## Declared ports

None.

## Hardening

**The compositor runs under the baseline every unit of atomos's carries,
with no exception** (CONTRIBUTING §12): no new privileges, the file system
read-only, no home, `@system-service` and nothing beyond it,
`MemoryDenyWriteExecute`, no capability, a `/dev` of its own. It speaks to
logind over the system bus through `atomos-dbus` (decision 0150), whose
connection owns its socket; the demo's defect -- libdbus handing out only a
descriptor's number, duplicated by `pidfd_getfd(2)`, which systemd puts in
`@debug` -- is gone with libdbus.

**`MemoryDenyWriteExecute` stays.** Where the machine's graphics has no
driver of its own -- a virtual machine's, or a card Mesa has none for --
Mesa draws in software, and its default there, llvmpipe, compiles every
shader into machine code while it runs, which needs memory both writable
and executable: measured, the compositor dies of a segmentation fault under
the baseline with llvmpipe, and draws with softpipe, Mesa's interpreting
rasteriser. So the unit names softpipe (`GALLIUM_DRIVER=softpipe`), which
reaches only the software path; a card's own driver compiles for the card,
not for the processor, and is untouched.

**Where there is a GPU, an app's pixels reach the screen without a copy.**
The compositor serves `zwp_linux_dmabuf_v1` (version 5) and names in it the
device it draws on -- the GPU's render node, or the card where it has
none; Mesa in each app opens that device's render node, draws there, and hands the compositor each finished frame as DMA-BUFs --
buffers in the card's memory -- which the compositor samples where they lie
and gives back once nothing on the screen still shows them. Where the
card has no render node -- a virtual machine's display, `bochs-drm` among
them -- or the compositor draws on no card at all, Mesa in each app finds
nothing to draw on and draws in software into shared memory (`wl_shm`),
which the compositor reads each frame. The compositor says at its start
what it serves -- the version, and the device by its number, `226:128` for
a GPU's first render node, `226:0` for a virtual machine's first card -- or
why it serves no DMA-BUF. A
DMA-BUF is judged before it is imported, because Mesa's software
rasteriser maps it and reads it as far as its planes say: a descriptor that
is no DMA-BUF, or planes that reach past their buffer, are refused, never
read (`docs/desktop/ports/compositor.md`, F-17). The descriptors an app may
have the compositor hold are bounded (`quota::DMABUF_PLANES`), and the
session's unit lets the compositor hold the planes of 256 apps at that
bound open (`LimitNOFILE=66560`).

**Its devices come from logind alone**
(`atomos_modules::systemd::Screen::NodesFromLogind`): its `/dev` holds the
pseudo devices and the console and nothing of the seat's -- no `/dev/dri`,
no `/dev/input` -- so the one descriptor it holds of the graphics card or a
keyboard is the one logind's `TakeDevice` hands over and takes back while
another session is in front, never one it opened itself with the rights a
person in front of the seat has to the nodes. It reads each device's
numbers from `/sys` instead of from the node. It reaches no network: its
clients reach it by its socket, and udev's word that a screen or a keyboard
came or went arrives over netlink in the machine's own network namespace
(`RestrictAddressFamilies=AF_NETLINK AF_UNIX`).

**The broker** runs under the whole baseline but one directive: a user of
the moment (`DynamicUser=yes`) whose one capability is `CAP_WAKE_ALARM`,
ambient and bounding -- and so without `ProtectClock=`, which takes that
capability out of the bounding set again (the wake was refused with
`EPERM` under it, in QEMU); the clock stays closed to it all the same, its
system calls outside `@system-service` and the real-time clock's device
behind `DevicePolicy=closed`; no network (`PrivateNetwork=yes`, `AF_UNIX` alone, and only the
socket systemd hands it); `ProtectProc=invisible` and `ProcSubset=pid` kept
-- it learns which processes are the alarm service from the control
group's own list, which everyone may read, never from another user's
`/proc`; logind's records read-only; 32 MiB and two tasks. Its bounds hold
every person to one instant at a time, 60 requests and 60 connections a
minute, and the broker to 256 connections. Its answers never wait: each
connection is non-blocking with the least send buffer, and one whose
service leaves its answers unread until none fits is ended, its wake with
it. It answers `Held` only once the kernel set the timer, and `Unset`
(byte 5) where it would not, no wake held. The boundary is the user: no
person sets, moves or ends another's wake. Within one user the group is
a hurdle, not a boundary -- the person's service manager is delegated its
subtree, and a process of theirs may move itself into the service's group
and then ask; what it gains is a wake the person may ask for anyway.

**The scan service** runs under the whole baseline, as its own account,
with no capability and no device (`PrivateDevices=yes`), its reach over IP
held to the local networks and the multicast DNS groups (above), at most
64 MiB -- SC-5's 48 MiB during a scan, and room above it: a page is never
held whole, read from the scanner 64 KiB at a time and written into the
app's pipe 4 KiB at a time, and the service's peak over the desktop
machine's scans is recorded in
[measurement 0228](../measurements/0228-the-scan-service-in-a-desktop-machine.md)
-- and 194 tasks, twice the
service's own count of its threads at most
(`atomos_scand::serving::MOST_THREADS`, `1 + 2 * MOST_CONNECTIONS +
atomos_mdns::browse::INSTANCES_KEPT`): one thread that accepts; two for
each of its 16 connections at most -- the connection's, and one beside its
scan that watches for the app's going; and one that tells a scanner to
stop a job for each of the 64 scanners a browse keeps at most. Twice,
since the service counts a thread out as its work ends, a moment before
the kernel does: the threads counted and as many again with only their
exit left. A thread past them ends the service, and its socket starts it
again at the next connection. `systemd-analyze security`
scores its unit 1.4 (systemd 257, `--offline`, 2026-12-23), within SC-18's
2.0; what is left is the machine's network namespace and IP's sockets,
which reaching a scanner is, and the system calls of `@system-service`.
The claims hold it under 1.7 on the running machine
(`hardening:confined/atomos-scand.service`), and its socket active
(`hardening:listening/atomos-scand.socket`) and listening at its path as a
stream (`hardening:listening_at/atomos-scand.socket`) -- not running, since
its socket starts it.

**The Secret Service** runs as the person under the same baseline, and
makes itself undumpable at its start: no core of its memory is written,
and no other process of the person's may trace it. What it protects, and
what not yet -- the stand-in key beside the store until the login daemon
hands the session's key over -- is decision 0242's.

**The alarm service** runs as the person, as their session's other
services do, with no new privileges, no realtime scheduling, no set-user
programs and native system calls alone. It asks the broker for no more
than the person may ask: a wake, of theirs, at most eight days ahead.

The apps run as the person, unconfined, until the sandbox helper (M22.3).
The manual is static pages and scripts that run in the browser, loaded from
the disk; it makes no request to a third party (decision 0070), so a page
opens on a machine with no network as it does on one with a network. How
the browser itself is confined in a session is the desktop's milestone's
(M12.1, M12.3).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `desktop:manual/<page>` | L2 | `manual-page`: the page, every file it loads or links to on the disk, and the search index it names (`path_to_searchindex_js`) are there | One claim for each page of the manual's part The atomos Desktop -- `desktop/index.html` and every app's page, `desktop/calculator.html` among them -- read from the manual's own table of contents, never a second list (`atomos_config::schema::desktop::pages`). Help's page shows, with its style and its search, offline. The breaker moves the page aside |
| `desktop:opens/text/html` | L3 | `default-application text/html chromium.desktop`: the type resolved as GIO resolves it for a person with no choice of their own -- the `mimeapps.list` files of `XDG_CONFIG_DIRS` (`/etc/xdg`), then of `XDG_DATA_DIRS`' `applications` (`/usr/local/share`, `/usr/share`), in that order, their defaults, added and removed associations, then the entries that declare the type, each skipped where it is hidden or its program is not there to run | A page handed to the desktop opens in the browser -- with the project's own `mimeapps.list`, `default-application text/html -`: in whichever installed application it names. The breaker mounts an empty tmpfs over `/usr/share/applications`, every entry hidden, and the type opens in nothing |

| `hardening:confined/atomos-scand.service` | L3 | `systemd-analyze security --threshold=17 atomos-scand.service` | The scan service's unit is held under its ceiling, within SC-18's 2.0, though nothing started it: systemd measures a unit it loaded. The breaker lays a drop-in that lifts its confinement |
| `hardening:listening/atomos-scand.socket` | L3 | `systemctl show --property=ActiveState` of the socket says `ActiveState=active` -- listening, or running while the service it started serves | The service an app connects to is there to be started: what is claimed of a service its socket starts, in place of its running. The breaker stops the socket |
| `hardening:listening_at/atomos-scand.socket` | L3 | `systemctl show --property=Listen` of the socket says `Listen=/run/atomos-scand/org.atomos.Scanner (Stream)` | At its path, as a stream. The breaker lays a drop-in that has the socket listen elsewhere, and reloads |

All are answered by `atomos-testd` ([its protocol](../boot/testd.md)).
`atomos-cli`'s QEMU test
`a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
builds a desktop machine's image with the desktop and the manual, starts it
under Secure Boot with a screen, and holds that the compositor serves on the
screen within a bound from power-on (`SERVED_WITHIN`), that the session
started every app, and that each app, started alone in the person's service
manager, draws its window: the screen, once still, held to the app's
reference picture (`tests/golden/desktop/<app>.ppm.gz`, blessed with
`ATOMOS_BLESS=1`). It reads every claim back, holds that no unit failed and
no generator failed, and breaks each claim on a second boot. The module's
own tests (`crates/atomos-modules/tests/desktop.rs`) hold what it plans:
nothing without the block; the session's unit under the whole baseline with
no device directory bound; the person's units and environment; the packages,
and no X server among them; the browser with its languages and the defaults
with it; and the person's account's memory, laid over the slice of the id
the plan gave it and refused without the account, or where the image gave
the account another id; and the scan service -- its unit's directives, its
reach held to the service's own lists, its stream socket enabled for
`sockets.target`, its account, no link that wants it, and nothing of it
without the block -- where the configuration claims it and the program
says it is; and the oracle
`systemd_analyze_scores_the_scan_service_under_its_ceiling`, which the
`mechanism` stage runs, scores the unit as the build writes it under the
ceiling its claim holds the machine to.

The scan service is held by `atomos-cli`'s QEMU test
`a_desktop_s_scan_service_finds_ten_scanners_scans_cancels_and_outlives_a_lost_network`:
ten eSCL scanners over TLS, each at an address of its own on a network of
the test's behind the machine's own card, which `atomos-testd
serve-scanners` stands up and answers multicast DNS for, and the service
asked about them by a person logged in, as an app of hers asks it. The
ten are listed, twenty times; a scanner whose key nobody confirmed is
refused with the key it showed, and spoken to once it is confirmed; a page
is scanned byte for byte the scanner's own; an app that goes mid-page has
the job's `DELETE` told to the scanner; a network lost mid-page ends the
scan as `Unreachable` within the connection's ten seconds, and the ten are
listed again once it is back; a scanner that moved is found and scanned
from at its new address; after a listing no socket of the service's
listens or is a UDP one; and the service ends a minute after its last
connection, not before.

The alarms are held by `atomos-cli`'s QEMU test
`a_desktop_session_s_timer_wakes_the_suspended_machine_at_its_end`: a
person logged in starts a timer of 90 seconds through the alarm service's
D-Bus interface, the machine suspends to memory, QEMU says `SUSPEND` and then
`WAKEUP` with nothing of the host's asking -- the real-time clock woke it --
and the timer has ended. Its breakers: a transient unit under the service's
name is refused while the unit exists, and a process of the person's outside
the unit is refused by the broker, while the same request from the service's
own process is held (the control). The broker's own tests
(`crates/atomos-wake/tests`) hold its caller check against real processes --
another unit, another person, a person not logged in, a process that ended
before it was judged -- each beside a control that shows the request held
without the check (rulebook R22.52).

## Pitfalls

**The desktop and the manual are the build's, not the configuration's.** A
desktop session's image is built only where both are found: beside
`atomos`, or where `--desktop` and `--manual` say. A working copy that has
not built them is told how.

**The compositor's socket is `wayland-1`.** Its runtime directory is new at
every start of the session, and the compositor binds the first free name in
it; the apps connect to it by its path.

**The page list is the manual's.** A page added to the manual's part The
atomos Desktop is a page every desktop session's image is held to carry,
with nothing else to change; a page taken out of it is no longer claimed.

**Chromium owns web pages.** It is the desktop image's browser and the
default of `text/html` (Q-528). A project that installs another browser
makes that one the default only by its own configuration -- a
`mimeapps.list` of its own, laid by `files` in a directory GIO reads it
from, `/etc/xdg` above all -- and F1 then opens the manual in it. The claim
follows: where the project lays such a list, `desktop:opens/text/html` holds
that the type opens in an application installed on the machine, whichever
the list names, rather than in Chromium.

**A wake needs the real-time clock's alarm.** The broker wakes a machine
whose firmware programs the real-time clock's alarm and resumes from
suspend to memory (S3) or from `s2idle`; a machine that does neither rings
its alarm when it is woken, not before.

**A socket-started service's output is its socket's.** systemd hands the
broker its socket as standard input (`StandardInput=socket`), and left to
itself sends standard output and standard error the same way -- into the
socket, not the journal. The unit says `StandardOutput=journal` and
`StandardError=journal`; without them the broker's lines were lost (found
in QEMU).

## Example

```yaml
# workstation.atomos.yaml
users:
  - name: ben
    service: false
    shell: /bin/bash
desktop:
  users: [ben]
acknowledge:
  - warning: state-in-memory
    because: a workstation without a pool -- a scanner's key its person confirmed is asked again after a start
```

Realistic: [the reference desk](../schema/reference/desk.atomos.yaml), a
class of desks for the people of an office.

## See also

- [`kiosk`](kiosk.md) -- the browser installed the same way, and the screen
  given to one page instead of to people
- [`system-file`](system-file.md) -- which writes `mimeapps.list`
- [`users`](users.md) -- the people the session is for
- [The `desktop` block](../schema/README.md#a-desktop-session-is-for-the-people-it-names)
