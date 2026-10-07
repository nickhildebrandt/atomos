# Decided, not built yet

What the owner has decided and nobody has built yet, in full, so that the
decision outlives the question that asked for it. An entry leaves this page in
the change that builds it, for the place it then lives — a decision record, a
module's page, the schema — and the [questions' index](../QUESTIONS.md#settled)
points there instead.

Answered 2026-10-07 unless an entry says otherwise.

---

## Q-083 — A narrow OpenPGP verifier of our own, on `ring`

Debian's archive signs `InRelease` with RSA 4096 keys; `ring`, already in the
build, checks RSA with SHA-256 and SHA-512. What is ours is the OpenPGP framing
only: the armour and its checksum, version-4 key and signature packets, the
hashed subpackets, and the canonical form of a clear-signed text. **No
cryptography of our own, no new crate, no exception in `deny.toml`.** Not rPGP
(eighteen duplicate crates and an open-ended advisory exception against §4 and
§10), and not waiting.

It is security-relevant parsing of a format with a long history of holes, so it
is held to more than the usual: fuzzed in the `fuzz` stage, and checked against
`gpgv` as an oracle in the tests (§7) — allowed there, never on a build path.

## Q-084 — Each package's checksum, and an SPDX SBOM

**The checksum** is the SHA-256 of each `.deb` as Debian's signed `Packages`
index names it — the only one anybody outside can check. atomos fetches the
indexes itself once Q-079 and Q-083 stand: the verified `InRelease` names each
index by hash, so it is fetched by that hash, checked, kept like a layer, and
each installed package's checksum is looked up in it. Not apt's lists after the
build (nothing for `--fresh`, two sources of truth), and not `dpkg`'s per-file
MD5 sums (checkable against nothing).

**The SBOM** is SPDX 2.3, as JSON: the ISO standard (ISO/IEC 5962), in line with
§12's orientation on ISO 27001. No recipient asks for another.

## Q-085 — Six output formats, several per build, and `write-image`

**The formats:** `uki`, `qcow2`, `vmdk`, `vhd`, `live_installer`, `raw`. The
system is built once and wrapped in every format the `output:` list names.

- `raw` is the GPT disk the qcow2 writer already lays out, written sparse. For a
  target that is installed, a `raw` image holds only the ESP — a boot stick, not
  an installed system — and the build **says so loudly** (§6a), so that nobody
  takes one for the other. That the installer is missing from it is no special
  case: `network_boot` and the virtual formats have none either.
- `vhd` is `raw` and a 512-byte footer: fixed VHD, the one Azure takes.
- `vmdk` is built now, not later.
- `qemu-img` is the oracle for every disk format (§7).

Dropped: giving atomos a finished UKI to wrap into a live image. `live_installer`
is a target in the list like any other, and several targets build in one run.

**`atomos write-image <source> <destination>`** writes a `raw` or
`live_installer` image onto a device, with progress — what `dd` does, comfortable
and visible. It is no entry in the YAML or the `output:` list: building and
putting an image on a device are separate acts. Whether it lives in the CLI or a
crate of its own is decided by which is cleaner. Writing to a block device needs
root; that is **checked, and said clearly, before anything is written**, never
discovered halfway.

## Q-086 — A variable's command: 60 seconds unless it says otherwise

The deadline is **always set and is 60 seconds** — not the five minutes built in
the meantime. A variable may set its own with `timeout:`, and **`timeout: 0`
turns it off**: the operator's deliberate, visible opt-out, which keeps §13 —
the bound stays the norm, and leaving the field out never means unbounded. When
the time is up, the message names the variable and the command.

The commands keep running **in order**: they may read each other's side
effects, and at once that would be a race worth more than its milliseconds.

## Q-087 — Security keys for SSH

`sk-ssh-ed25519@openssh.com` and its certificate type join
`PubkeyAcceptedAlgorithms` and the accepted list, and nothing else does: the
private key never leaves the hardware, every login needs the token touched, and
it cannot be phished. ECDSA on the NIST curves and
`sk-ecdsa-sha2-nistp256@openssh.com` stay out on purpose.

## Q-088 — One keyboard layout

A list in `system.keyboard` is refused, with a message saying to write one
layout. There is no field for XKB options by decision (`XKBOPTIONS` stays
empty), so a second layout is unreachable on the console and reachable in a
graphical session only by a desktop's own switch: a list would accept what it
cannot deliver. The machines this project builds are servers, gateways, kiosks
and runners; when a desktop for a person typing arrives, a list with one fixed
toggle can be decided then.

## Q-089 — A rate nothing applies is refused

A `rate` on a group, or on a client in it, is refused when no route lists the
group in `only`; the message names the rate and says that a group's rates apply
to the routes narrowed to it. A group with no route stays allowed — a client
with a `mac` gets its DHCP reservation from it. Only the rate is pointless there.

## Q-090 — Package names before installing, and the accounts the image will have

**Package names:** the refusal stays the build's, but the apt module runs
`apt-cache show` for every requested name before it installs anything, so every
typo is refused at once, before half a system is installed. `validate` stays
offline, as Q-078 and Q-083 keep it.

**Accounts:** an embedded, curated list is the check step's source of truth, in
two parts. (a) `base-passwd` whole, with names **and** ids, which are fixed
(`www-data` 33, `backup` 34, `_apt` 42, …). (b) The accounts packages create
(`postgres`, `redis`, …) by **name only**, because their ids are taken from
100–999 at install time and differ between machines: the build resolves the id
once the package is installed, and the check step only needs to know the name
will exist. Part (b) is to be **comprehensive** — the `postinst` scripts of the
large packages, where `adduser --system` and `useradd` create them, are the
source.

## Q-091 — Hardening drop-ins for Debian's own daemons

Every daemon atomos enables gets a curated, tested hardening drop-in: what that
daemon can live with, each relaxation named and argued like §15.6's exceptions,
with an exposure ceiling per unit held by a test against
`systemd-analyze security`, and a boot test proving the daemon still starts,
**answers**, and that its features work. **`dnsmasq` first**: it answers
strangers on every served network, starts as root, has had remotely reachable
holes, and scores 9.4. `sshd` and the oneshots stay as shipped, with the reason
written down — `sshd` must be root and separates its own privileges, and a
oneshot leaves nothing running to be exposed.

§12a holds: a drop-in changes no file of Debian's. It adds configuration, and it
changes not *what* the daemon does but what it may do once compromised.

## Q-092 — `runtime:` on a service

A service may say `runtime: java`, `node` or `dotnet`, which names the case
rather than the directive and maps to §15.6's `Exception::JustInTime`. No guess
from the program's path, no waiting for `web_apps`, which can use the same
field. Its claim asks systemd that **only** `MemoryDenyWriteExecute` is off for
that unit and nothing else moved.

## Q-093 — `state: true` needs storage, and a subvolume by name

`state: true` is refused unless real storage backs it; a `network_boot` machine,
with nothing to persist on, refuses it outright. And a service may name a
subvolume — only its name — and atomos wires the rest: mounts it at
`/var/lib/<service>` and lays out what the service needs there, so the operator
never works out a mount path. The check step refuses a name that is no declared
subvolume. Not a subvolume made automatically (a mount nobody declared), and not
redefining the field.

## Q-094 — A static busybox in the initramfs

`busybox-static` is **fetched from Debian's archive at build time**, like any
package, signed and verified through the index (Q-083, Q-084), so security
updates reach it — never checked into the repository, where it would age. It
goes **into the initramfs only**, not into the system: the root stays as it is,
and the initramfs is where a rescue shell is needed, before the root is up.
`atomos.rescue` stays safe because Secure Boot is a fixed requirement and the
command line is part of the signed UKI. The test fitting gets the rescue shell
with it (§15.3).

## Q-109 — The kiosk: Weston and Chromium

A `kiosk:` block, with a **user** that is required — declared under `users` and
named here. As that user, **Weston** runs from a systemd unit at boot, hardened
as far as it goes, and in it **Chromium in kiosk mode**, hardened as far as it
goes; the kiosk is used through it. Weston rather than `cage`, because of the
principle below: no X server in what atomos ships. Weston's configuration is set
for the kiosk case — its kiosk shell, no panel, no idle lock — and the
machine's locale, keyboard and regional settings reach Weston and Chromium in
full. `drivers:` decides the graphics stack, as it does now.

The acceptance test serves a page of one colour from the host and reads the
guest's screen with QEMU's `screendump`: the page is on the screen, or the test
fails. A general `session:` block stays possible for later.

## Q-110 — The output targets in parallel

The formats Q-085 decides — `raw`, `vhd`, `vmdk`, `qcow2` and the UKI, which is
an output format like the others — are independent of each other once the tree
is built, so they are packed **in parallel**, built together with those formats.
Steps in parallel wait until a measurement shows they pay (§14). Keys that depend
only on what a step really depends on, rather than on the step before, change the
keys of every build and are a question of their own, to be asked when it is
taken up.
