# Decided, not built yet

What the owner has decided and nobody has built yet, in full, so that the
decision outlives the question that asked for it. An entry leaves this page in
the change that builds it, for the place it then lives — a decision record, a
module's page, the schema — and the [questions' index](../QUESTIONS.md#settled)
points there instead.

Answered 2026-10-07 unless an entry says otherwise.

---

## Q-085 — Six output formats, several per build, and `write-image`

**Built:** the formats `uki`, `qcow2`, `vmdk`, `vhd` and `raw`, several per build,
written in parallel (Q-110) — [decision 0027](../decisions/0027-every-disk-from-one-layout.md) —
and `atomos write-image` ([the CLI](../cli.md)). **Left:** `live_installer`,
which waits for the installer and the live image.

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

## Q-091 — Hardening drop-ins for Debian's own daemons

**Built for dnsmasq**: the drop-in, 9.4 to 2.6 under a ceiling of 3.0, held
offline by `systemd-analyze` and claimed on the running machine; the acceptance
test boots a router whose dnsmasq starts confined, answers DNS, and hands the
client on its wire an address and a way out ([dnsmasq](../modules/dnsmasq.md)).
**Left:** NetworkManager and chrony, and the written reasons for `sshd` and the
oneshots.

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
