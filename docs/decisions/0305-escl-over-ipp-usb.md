# 0305 -- eSCL over IPP-USB: `atomos-usb`, a link transport of `atomos-https`, a plug asked at its announcement

**Date:** 2026-12-23 · **Status:** accepted (roadmap M22.95; decision
0224's IPP-USB, the owner's narrowing of 2026-12-18) · **Paragraphs:** §3,
§5, §7 · **Amends:** decision 0224's three crates by a fourth

## Context

Decision 0224 built the scan service for scanners on the network and left
IPP-USB, which serves the owner's Canon LiDE 400, to roadmap M22.95. IPP
over USB (USB-IF's IPP-USB 1.0) carries HTTP/1.1 over the bulk endpoints
of a device's interfaces of class 7, subclass 1, protocol 4, each at the
alternate setting that says so; one exchange at a time on an interface,
and an interface never closes. ipp-usb (OpenPrinting) is the reference
implementation every distribution runs: a resident daemon that serves each
device as a TCP port on the loopback, with its own list of device quirks.

A USB device writes every byte the host reads of it: its descriptors and
its responses alike. ippusbxd, ipp-usb's predecessor, had a stack overflow
from a malicious device's descriptors (CVE-2024-45062).

SC-1 asks for a scanner on USB listed within a second of being plugged,
measured from udev's announcement of the device to `ListScanners`
(desktop-quality §9, scan.md).

## Decision

**A fourth crate, `atomos-usb`** (CONTRIBUTING §5), `#![forbid(unsafe_code)]`,
depending on `atomos-syscall` and `atomos-syscall-process` alone:

- `descriptor` reads a device's descriptors as sysfs hands them on: the
  device's, each configuration's to its total length, each interface's
  setting and endpoints, other descriptors passed over by their length;
  bounded in configurations (8), settings (128) and endpoints (30);
  malformed input refused by its place, never read past -- also where the
  kernel mends it (a configuration cut at a broken descriptor, a short
  interface or endpoint passed over, a setting described twice or an
  endpoint address repeated passed over): nothing is guessed of a peer's
  input. Fuzzed (`read_usb_descriptors`), which found the repeats.
- `attached` lists the devices sysfs shows, each with its descriptors,
  bus and device numbers and strings, each file bounded; a device that
  does not read is passed over, and the service says why on its journal.
- `device` opens a device's node in `/dev/bus/usb`, claims an interface
  (`USBDEVFS_DISCONNECT_CLAIM`, letting `usblp` go, then
  `USBDEVFS_SETINTERFACE`), resets it, and carries its bulk transfers.
- `ippusb` chooses the interfaces of IPP over USB of a configuration --
  each its first setting of 7/1/4 with a bulk endpoint each way, as ipp-usb
  chooses --, carries an interface's transfers as a `Channel` of whole
  packets (a short read of a partial packet overflows in usbfs, so every
  read asks for whole packets and keeps the surplus), retries a
  zero-length packet with ipp-usb's backoff (10 ms, times 1.25, up to 1 s),
  and holds ipp-usb's quirks that bear on eSCL as rows: devices not served
  (`blacklist`, `disable-scan`), the `Connection` field written
  (`http-connection`), the most interfaces used (`usb-max-interfaces`), the
  reset at the start (`init-reset`), matched by the model's name as ipp-usb
  forms it (CUPS's normalisation) and by vendor and product ID, the IDs
  winning. ipp-usb's other keys are about IPP printing, DNS-SD
  advertising or its own daemon, none of which atomos has.

The usbfs calls are `atomos-syscall`'s `usb` module (§3): open, claim,
release, disconnect-claim, set interface, reset, bulk in and out, and a
control transfer out (the class request of a soft reset, `0x23`, and
`0x21` where the device stalls it, as ipp-usb sends it). Each request
number is held by a test to the kernel's own (`linux-raw-sys`), and each
structure's size to the size the number encodes; a call's direction is set
by the call, so that the kernel only ever writes into a buffer the caller
lent mutably; a timeout is at least a millisecond and at most `i32::MAX`
of them, since usbfs reads nought, and `msecs_to_jiffies` anything past
31 bits, as no bound.

**HTTP over the interfaces is one more transport of `atomos-https`**, not
a TCP port on the loopback: `link` gives `ureq` a connector over a pool of
`Link`s, so that eSCL over USB goes through the same client, the same
`ureq` and the same `atomos-escl` as over the network, and no port is
opened that another local process could reach (ipp-usb's loopback port is
reachable by every local user). Since an interface never closes, the
transport knows where each response ends (`framing`, RFC 9112 §6.3, the
head read by `ureq`'s own reader, `ureq-proto`, which enters `atomos-https`
as a direct dependency at the version `ureq` takes; fuzzed,
`frame_link_response`): a
response read to its end leaves the link ready; one abandoned -- a
cancelled page -- is read on to its end and thrown away within 1 s, else
the interface is soft-reset within what is left of SC-8's 2 s: the drain
and the reset share one deadline, the reset's control transfers included,
and links still to be made ready when they go are made ready side by
side within it. A
response that says neither length nor chunks would end only when its
connection did, and is refused. ENODEV from a transfer is the device's
end, said as `NotConnected` within the transfer, never a timeout (SC-7);
the service says it as `Disconnected`.

**No transfer asked past what is certain to come.** A bulk transfer from a
device ends when its buffer is full or at a short packet, and usbfs throws
away what it received where its time runs out (`proc_bulk`). A device that
ends a response in a full packet sends no short one after it, so a
transfer that asked past the response's end would wait for bytes that
never come and lose the response's last. Each receive therefore asks, in
whole packets, no more than the framing knows is certain to come: the rest
of a body of a known length, the rest of a chunk and the last chunk's
bytes, else one packet.

**The service's calls share a device's links.** The interfaces are claimed
when a call needs them and released when no call holds them (SC-16);
calls at once share them, each request over a free interface, as ipp-usb
sends each request over a free one: an app's question while another's
scan holds a page goes over the other interface. Interfaces the last call
is still letting go are waited for, 4 s at most. The quirks' resets are
made at a plug's first call, as ipp-usb resets a device it starts to
serve. Each call finds the device where it is plugged now: a device
plugged again on another number is reached by the same id.

**A scanner on USB is found by its announcement, and asked at once
(SC-1).** While the service runs, it follows udev's announcements of the
machine's devices (`NETLINK_KOBJECT_UEVENT`, udev's group: udev announces a
device once its rules set who may open its node, so the service asks a
device it may open; only udev may send to the group). An announcement of a
device on USB has the service read sysfs's devices anew, and each device
with interfaces of IPP over USB it has not asked since it was plugged is
asked its capabilities at once, on a thread of its own, within 3 s --
printers carry IPP over USB too, and a device that does not answer eSCL is
no scanner. Each device is asked apart and side by side: one that does not
answer costs its own question alone. What it said is kept for the plug:
one that did not answer in time is not asked again until it is plugged
again or the service starts again; one that could not be claimed, or asked
to be asked later, is asked again at the next announcement or list. The
service started by the first connection, with devices already plugged,
reads sysfs as it is first asked and asks them as it would at their
announcement. `ListScanners` answers from what is known and never waits
for a device: a device still being asked is named in the reply's
`pending`, so that an app shows it is being looked at, and is listed once
it answered. A call that names a scanner waits for its question. Its end
is seen when a transfer fails with ENODEV. Nothing polls, no udev rule
starts a program, and while nobody asks the service ends after its minute
(SC-17), its announcements with it.

**Synchronous transfers.** usbfs's bulk call blocks until its data, its
timeout or the device's end; it cannot be interrupted. A cancelled page
therefore relies on the device ending its response after the job's
`DELETE`, as ipp-usb relies on it; the page's idle bound between bytes is
M22.96's, for both transports. A device of one interface
(`usb-max-interfaces = 1`) has no second for the `DELETE`: it is sent once
the page's reading ends -- the app's pipe refused at the device's next
bytes -- and a device that holds a page back holds its cancel back as long,
within the request's time to connect.

## Alternatives

- **ipp-usb itself, or a loopback port of atomos's own**: a resident
  daemon, a Go program of its own to watch (ipp-usb), and a TCP port every
  local user may reach -- the device answering whoever connects. The link
  transport needs no port.
- **A device found by listing, when a person lists**, each new device
  asked within `ListScanners`: a device that does not answer eSCL -- a
  printer that carries IPP over USB -- would hold the list for its
  question's bound, and several such devices one after another, against
  SC-1's second. Rejected by the coordinator's ruling of 2026-12-23.
- **A udev rule that starts the service or a probe on the plug**
  (`TAG+="systemd"`, `SYSTEMD_WANTS`): a program started by a device's
  plug, where the service follows the announcements while it runs and the
  first connection starts it. Rejected by the same ruling.
- **The kernel's own announcements** (the first group): they come before
  udev's rules set the node's group, so a device asked at once would be
  refused `EACCES`.
- **Asynchronous URBs** (`USBDEVFS_SUBMITURB`, `REAPURB`, `DISCARDURB`),
  which would let a transfer be cancelled: a buffer the kernel writes into
  after the call returns, its lifetime held across calls in `unsafe` code
  -- a larger exception of §3 for what the device's own end of a response
  already gives.

## Consequences

- The owner's LiDE 400 is served over USB by the scan service as over the
  network; its quirks of stray bytes after a response and zero-length
  packets are handled for every device. *Amended 2026-12-24* (smallcrates,
  dependency audit D9): an answer on a link framed more than one way, or
  one whose end the link's framing cannot know, is refused as
  `Error::Unframed` (decision 0074's amendment of 2026-12-24), the link
  drained by its framing or reset before it carries another; no recording
  of a device's answers holds both framing fields.
- The QEMU acceptance by a usbredir device and the LiDE 400 on the test
  laptop wait for the service in the image (M22.96) and are roadmap M22.260;
  the lines that only a device reaches -- a transfer that succeeded, an
  interface claimed -- are on `ci/coverage-gaps.tsv` as open for it.
- In the image (M22.96), the service may open a scanner's node and nothing
  more, laid by whichever of M22.95 and M22.96 lands second:
  `DeviceAllow=char-usb_device rw` in its unit in place of
  `PrivateDevices=yes`, its exposure measured again, and a udev rule that
  gives the node of a device with an interface of IPP over USB
  (`ENV{ID_USB_INTERFACES}=="*:070104:*"`) to the smallest group, the
  service's own, mode 0660 -- never every device on USB, never a wide
  group. Its unit lets it open a netlink socket of `NETLINK_KOBJECT_UEVENT`
  (`RestrictAddressFamilies=AF_NETLINK` beside its own). Without the grant,
  each USB scanner is refused `EACCES`, said on the journal, and never
  listed.
- The Document Scanner shows `pending` devices once its lane reads the
  field; until then it lists a USB scanner at the list after its
  question.
- Who may scan from a USB device -- the active session alone (SC-10) --
  waits for the caller's session through `atomos-peer` (M22.2), as every
  call of the service does.
