# 0310 -- New hardware at a locked machine gets no driver

**Date:** 2026-12-23 · **Status:** accepted -- the owner's decision
(voice, 2026-12-23 06:24, D-20261223-0624), the mechanism the builder's
(block deviceadmission) · **Amends:** Q-594's "admission of everything at
unlock" (the owner's decision wins, item 3 below); roadmap M4.98 and
M4.99 · **Research:** `externaldevices-report.md` Part B (B5, B6, B9,
the 34 review findings), `peripheral-security.md` §2, §3, §10 ·
**Specification:** [peripherals](../specification/peripherals.md),
REQ-PERIPHERAL-1 to -5, -11 and -14 to -19

## The owner's rule (2026-12-23 06:24)

1. **Unlocked:** a new device works at once, no question. A new keyboard
   gives a notice, nothing to click.
2. **Locked** (the greeter, the lock screen, no session, sleep): new
   hardware gets no driver. Exceptions: charging and displays always;
   keyboard and mouse, reaching only the password field; what was plugged
   in at the lock keeps working, also when it re-enumerates on the same
   port with the same descriptors; a Thunderbolt 3 dock released before.
3. **After unlocking:** known devices work by themselves; an unknown device
   that came while locked asks once, several devices in one question.
   Refused or unanswered, it stays held and can be released in Settings.
4. **Sleep** counts as locked and nothing more; the kernel's `persist`
   default stays.
5. **Servers**, and every machine with no local session: always locked.
   What is needed is declared by function on a port, signed, checked by
   `validate`; everything else waits and is reported; an administrator
   releases one device with a signed command. Hot-plugged PCIe is
   contained and reported.
6. **The service dies:** it restarts at once, what runs keeps running. If
   it cannot come up, devices are allowed and a loud warning says so.
7. **No kernel module, no kernel patch:** the kernel's own switch, moved by
   one small Rust service. No usbguard, no boltd.
8. **Rock solid, tested hard, no loss of speed;** built and tested complete
   but switched on in no shipped image until the test laptop proves it;
   the switch is one constant, removed afterwards, not a user setting.

## Decision

### The kernel's switches, and where the decision is made

- **`usbcore.authorized_default=0`** holds every new USB device without a
  configuration. **Each controller's `interface_authorized_default` is set
  to `0`** before any device below it is configured, so every interface of
  a configured device waits without a driver (the study's C12: a
  controller that appears later -- a dock's -- is held the same way before
  anything below it is decided).
- **A device is always configured;** the decision is made per interface.
  A configured device may draw what its configuration asks (an
  unconfigured one 100 mA), so charging works in every state, and the
  kernel makes the interfaces -- with their class and `modalias` -- that
  the decision reads.
- **The decision reads what the kernel made, never the descriptors
  again.** The kernel splits a configuration by the length it found, not
  the one the device claims (`usb_parse_configuration` rewrites
  `wTotalLength`), so a reader of our own could be made to see interfaces
  the kernel never made. One parser, the kernel's, decides; the brief's
  descriptor walker and uevent parser are therefore not built
  (REQ-PERIPHERAL-6, -7 withdrawn), and with them two fuzz targets that
  would guard code nobody needs.
- **One decision, in a library of its own** (`atomos_usb_admission`, PID 1's until 2026-12-30), which
  PID 1 makes while it looks for the system and `atomos-hotplug` makes on
  the running machine: `decide(state, origin, facts) -> verdict`.

### The decision

| State | Admitted | Held | Refused |
| --- | --- | --- | --- |
| Present (a person's local session unlocked, no sleep) | every interface | what came while locked, until the person answers | what ended the service, for the boot |
| Absent (locked, asleep, no session) | what is fixed in the machine; interfaces admitted when the lock began, their device back on the same port with the same descriptors and serial; a hub no driver but the hub driver takes; a HID interface (class 3) whose every matching driver is an input driver; a screen whose every matching driver is a display driver | everything else | for the lock: a hub or HID interface that a driver of another family also matches, and with it every interface of its device; for the boot: what ended the service |
| Finding the system (PID 1) | hubs whose every matching driver is a hub or storage driver; USB storage (class 8) whose every matching driver is a storage driver; a HID interface whose every matching driver is an input driver | everything else | -- (a hub a storage driver would also take is admitted, and withdrawn with the storage once the system is found, unless the system lies behind it: a residual, below) |

- **Families of drivers,** by where the kernel's tables (`modules.dep`,
  `modules.builtin`) put them: **input** under `drivers/hid/` or
  `drivers/input/`; **hub** under `drivers/usb/core/`; **display** under
  `drivers/gpu/` or `drivers/video/`; **storage** under
  `drivers/usb/storage/`; everything else **other**. **Input is the HID
  class alone:** many drivers under `drivers/input/` match a device by its
  IDs, whatever its class -- `xpad`, `sur40` (a camera), `ims-pcu` -- so a
  vendor-class interface is never admitted as input while locked, and a
  vendor-class gamepad waits. A HID interface is more than keyboard and
  mouse: joysticks, tablets and touchscreens too -- each reaches nothing but
  the password field. The HID drivers on the HID bus below `usbhid` are
  chosen by IDs a device gives; that is the study's hid-core residual, and
  the bridges among them are the blocklist's (E1). **Screens are admitted
  by IDs:** USB display adapters are of vendor class and their drivers
  (`udl`, `gm12u320`) match by IDs, so a device that gives a display
  adapter's IDs gets a display driver at the lock screen (in the threat
  model below).
- **A lie refuses the device, for the lock.** The kernel offers an
  interface to every driver that matches it, in turn, until one binds
  (`really_probe` lets the next try where a probe fails): a "hub" the hub
  driver turns away goes on to `usb-storage` where that matches the
  device's IDs. So a hub or HID interface that another family's driver
  would also take is refused while locked, and no interface of its device
  is admitted. Unlocked, the device is decided as anything else that came
  while locked: it asks. A refusal for the boot is only a device that ended
  the service.
- **Fixed in the machine:** the port hard-wired as the firmware describes
  it (`connect_type`) and the device not removable. An external hub's
  ports are never hard-wired, so a device cannot claim this.
- **Presence** (the study's B5.1): the seat's active session of class
  `user`, type `wayland`, not remote, `active`, `LockedHint` false, no
  latch, no sleep. **The latch** (B5.2): logind's `Lock` of a session
  makes it absent at once; only its `LockedHint` true -- then or after --
  and then false clears it. **Going to sleep latches every session** the
  same way (item 4; atomos locks before it sleeps, M22.11), so a device
  that enumerates on resume, before or after logind says the machine woke,
  meets a locked machine; so does a signal of logind's lost to a full
  connection. **The latch is kept** in the service's runtime directory,
  as the marks are (the coordinator, 2026-12-23, on the review's question
  3: (a)), and so is what was admitted when the lock began: a restart of
  the service, or its connection to logind made again, changes nothing for
  a person at an unlocked desk, and a lock it heard still holds. Only a
  signal truly lost latches, and then the journal says how many were lost.
  The memory of a lock is not tied to the lock it was taken at:
  **residual** -- were the service down while the person unlocks, unplugs
  a device and locks again, its restart would still count that device as
  there at the lock, should it come back on its port, the same. And a
  `Lock` sent while the service was down, or while its connection to
  logind was made again, is not heard: the session counts as locked once
  its hint shows the lock (the threat model's logind row). What is kept
  is matched by all a device is -- port, descriptors, serial -- never by
  the name it is kept under; what cannot be read is said, and read as
  latched and as a lock at which nothing was there.
  `Unlock` is never heard. Only logind's unique name is
  believed, and a message read while a call waited is heard before the
  service waits again: a round runs at once for it. The state is asked again before every admission
  (B5.3). Where logind cannot be heard, nobody is present.
- **Sleep waits for the round of the sleep.** The service holds logind's
  `delay` inhibitor for sleep and lets it go only after the round in which
  the machine going to sleep counts as locked, so what was admitted then
  is remembered before the machine sleeps -- a dock that re-enumerates as
  the machine wakes is what was there; it takes the inhibitor again once
  the machine woke. Where logind gives none, that is said once, and a
  device that comes back as the machine wakes may not be known for what
  was there.
- **Rounds, not events.** Every kernel announcement of a USB or
  Thunderbolt device, every signal of logind's, logind reached again, the
  end of a wait for logind, and the service's start make one round over
  the whole bus: no
  announcement lost to a full socket, no restart and no device that came
  while the service was not running escapes a decision. An announcement of
  another subsystem's -- a battery's -- makes none.

### The service dies (item 6)

- **Restart at once; what runs keeps running.** The service never takes a
  driver away; a restart is one more round, and changes nothing of what
  the service remembers: the latch, what was there at the lock and what
  came while locked are kept in its runtime directory. What cannot be kept
  is said, and the run remembers it all the same.
- **A device cannot crash it into the opening.** Before the service
  configures a device or admits an interface -- the moment a driver's
  probe runs in its process, where a driver's bug can end it -- it marks
  the device (port, descriptors, serial) in its runtime directory, which
  the unit keeps until the machine stops (`RuntimeDirectoryPreserve=yes`:
  `restart` would let systemd remove it when the unit fails for good, just
  before `open` looks for the marks). A
  start that finds a mark refuses that device for the boot and says so as
  critical. A device can change what it calls itself at every
  enumeration, so the mark is no promise it ends the service only once;
  **what holds is that a mark keeps the gates shut:** `atomos-hotplug
  open` opens nothing where one exists, and says as critical that a device
  ended the service and nothing new gets a driver until the machine starts
  again.
- **Nothing else ends it.** A mark or a memory that cannot be written
  holds its device, said; a round goes past what it cannot decide. Only a
  start whose runtime directory cannot be used, or announcements that can
  no longer be read, end the service -- neither within reach of a device
  or of a person's process. The unit keeps it out of the out-of-memory
  killer's reach (`OOMScoreAdjust=-1000`).
- **What opens the gates:** `atomos-hotplug open`, started by systemd once
  the service failed for good (`OnFailure=`), where no device's mark is
  found. It reads nothing a device says -- no descriptor, no class, no
  driver table -- and writes `usbcore`'s and every controller's defaults
  to admit, configures every device and admits every interface, and says
  as critical that every USB device is admitted until the machine starts
  again. In the initramfs, where a controller cannot be held, PID 1 opens
  the gates the same way and says so, rather than leave a machine that
  starts from USB unable to.

### PID 1 and a machine that starts from USB

The test laptop starts from a USB SSD (decision 0102). While PID 1 looks
for the system, hubs, USB storage and input are admitted -- a USB keyboard
answers a prompt before the service runs; once the slot is found, every
storage interface admitted for the search but the one that carries the
system is withdrawn and waits for the service as anything plugged in
while locked does. Where the system's partition cannot be told among them,
none is withdrawn, and that is said. The devices are listed before the
controllers are held, so none is configured below a controller that came
after and still lets interfaces bind. **Residual:** a disk plugged in at power-on has its
partition table read by the kernel while it is looked through. The way to
close it -- admitting only the disk the firmware started from, by the
device path of `BootCurrent` against the kernel's topology -- is named in
the report as a follow-up. **Residual:** storage is admitted only where
every matching driver is a storage driver, and a hub only where every
matching driver is a hub or a storage driver, as the system may lie
behind it: a "hub" that a storage driver also takes by its IDs (the
kernel's `really_probe` hands it on when the hub driver turns it away) is
read as a disk while the system is looked for, and kept where the system
lies below it. A "hub" any other driver would take waits.

### The switch (item 8)

Until the laptop proves it, no shipped image carries
`usbcore.authorized_default=0`; the decision is built and tested. Its
switch into images, the unit and the QEMU world are the next part (see the
roadmap's M4.98).

## Threat model (STRIDE, per boundary)

| Boundary | Threat | Answer |
| --- | --- | --- |
| Device → kernel (descriptors) | **Tampering**: descriptors forged to look like a keyboard | decided on the kernel's parse; input only for the HID class, a HID interface another family's driver would take refused (C6); IDs decide only through a family: an interface of another class is admitted while locked only where every driver its IDs match is a display driver -- **residual:** a device giving a display adapter's IDs gets that display driver |
| Device → driver | **Elevation**: a class driver's bug (CVE-2024-53104/53197/50302) reached at a locked machine | held: no driver binds; only hub, input and display drivers |
| Device → service | **Denial of service** to force the opening: a driver probe that oopses in the service's process, under a new name at each enumeration | the mark: refused at the next start; `open` opens nothing where a mark exists |
| Person's processes → service | **Denial of service** to force the opening: `/run` filled, memory exhausted | a mark that cannot be written holds its device and the service goes on; out of the OOM killer's reach |
| Person's processes → logind | **Spoofing**: `SetLockedHint` true then false, or `Unlock`, from any process of the person's | **open:** the latch makes a `Lock` count at once, but a process of the person's that sets the hint locked and unlocked clears it; `Unlock` is ignored. Closed only by atomos-bus admitting `SetLockedHint` from the compositor alone (M22.163, the study's S4) |
| Bus → service | **Spoofing**: a stranger's `Lock`, hint or `PrepareForSleep` | only logind's unique name is believed |
| Same port, another device | **Spoofing** of what was there at the lock | port, descriptors and serial must all match: the same trust as the kernel's `persist`; a perfect clone passes (stated in the manual) |
| Service → kernel | **Tampering** by a device swapped between decision and write | every write through the handle of the directory the facts were read from; the kernel refuses a write to a device that is gone |
| Journal | **Repudiation** | every verdict said with port, state and why, once for as long as it stands |
| Initramfs | **Information disclosure** of a stick's partition table to the kernel's parsers at power-on; a lying "hub" read as a disk | residual, named above |
| logind → service | **Spoofing** by omission: a `Lock` sent while the service was down or its connection to logind was being made again | the latch kept across both; while logind cannot be heard nobody is present; **residual:** a `Lock` sent in that gap is not heard, and the session counts as locked once its hint shows the lock |
| Person's processes → held device | **Elevation** through usbfs: a held device is configured, so its node under `/dev/bus/usb` answers control transfers on endpoint 0 (no interface can be claimed while it is held) | **open:** control transfers need the node opened for writing, which udev's default rules leave to root unless a rule's `uaccess` gives the session access; no `uaccess` before admission is the next part's (below) |
| Device → kernel (configuration) | **Elevation** through a driver bound to the whole device when it is configured (`apple-mfi-fastcharge`, `r8152`'s configuration selector, `onboard_usb_dev`) | residual: configuring is what charging needs; those drivers are the blocklist's to leave out (E1) |
| Device → udev | **Elevation** through a module's own start: udev loads the modules a held interface's `modalias` names, whose `module_init` runs | residual: a module loaded binds nothing held; the blocklist (E1) keeps the dangerous ones out of the image |
| Device → person's processes | **Information disclosure** through the `hidraw` node of an admitted input device | residual: what reads `hidraw` is the person's, as any keyboard's |

## Consequences settled by the owner's principles

- **A keyboard that came while locked** reaches the password field like
  any input. The one that typed the accepted password is released by that;
  another asks like any device and types nothing into the session until
  then. **Built now:** nothing is withdrawn at unlock, because no part of
  the system can yet say which keyboard typed the password (the
  compositor's input provenance, M22.163, and the lock client, M22.109,
  are not on develop); withdrawing all of them would leave a desktop with
  only a USB keyboard unable to answer the question. The gap is named in
  the roadmap; the escape until then is the owner's rule 1 itself:
  unplugged and plugged in again while unlocked, a device is new and works
  at once.
- **Item 6 against `authorized_default=0`:** see "The service dies".
- **Hubs another driver also matches** -- hub chips in `onboard_usb_dev`'s
  table, where that module is built -- wait while locked when they are new;
  what was at the lock, or is fixed in the machine, is admitted as ever.
  The laptop's proof says how often that is met.
- **Drivers of the whole device count as matching every interface.** The
  kernel's tables do not tell a driver of the whole device from one of an
  interface, and `apple-mfi-fastcharge` (under `drivers/usb/misc/`, built
  by Debian) matches every Apple device by its vendor alone: an Apple
  keyboard or mouse that comes while locked is refused for the lock, and
  an Apple hub -- an Apple keyboard's own -- waits while PID 1 looks for
  the system, as does anything behind it. Likewise a Realtek card reader
  that `rtsx_usb` and `ums-realtek` both match waits during the search, so
  a machine does not start from a card in one. This fails closed -- held,
  never admitted -- and the switch is on no image. **Open, for the
  owner (Q-651):** leaving `apple-mfi-fastcharge` out of the images (the
  blocklist, E1; an iPhone then charges at the standard rate), or a table
  of the drivers of whole devices that the family check passes over;
  until it is settled, before the switch goes on any image.
- **What came while locked and comes again by itself.** The memory of
  what came while locked is by port, descriptors and serial, and is let go
  once the device is gone while unlocked -- that is the person's way to
  admit it at once (item 1). A device that unplugs itself electrically
  after the unlock and comes back under another serial, or a hub that came
  while locked and brings a new child after the unlock, is new to the
  service and works at once. The owner's items 1 and 3 meet here: nothing
  tells a person's plug from a device's own; the report asks.
- **Devices present at power-on** count as come while locked (nobody was
  present), so after the login they wait for the person's answer -- which
  needs the question and the known devices (item 3, the next part). Until
  those exist, a webcam or a USB network adapter left plugged in works only
  after it is plugged in again: the switch goes on no image, not even a
  test image's, before the known devices do.
- **Sleep without a lock client.** Sleep latches the session until its lock
  is shown and taken away; atomos locks before it sleeps (M22.11). Until
  the lock client is on develop, a machine that woke counts as locked until
  the person locks and unlocks once -- another reason the switch waits.
- **The unit** (the next part) runs in the initial network namespace: the
  kernel announces devices there alone, so `PrivateNetwork=` would leave
  the service deaf.
- **"Known":** remembered as port and a digest of descriptors and serial,
  in the service's state, removed by the person in Settings; forgeable,
  and the manual says so. Not built yet (the next part).
- **Not built yet, and the next part's** (the study's B9.1 and its P1
  row; roadmap M4.98, "Left"):
  - **the bound-driver check** (B9.1 step 6): after an admission, the
    driver that bound is read back, and an interface bound by a driver of
    another family than the one decided on is taken away again and its
    device refused for the lock -- the check behind the family rule, for a
    driver the tables did not show;
  - **no `uaccess` before admission:** udev's `uaccess` tag gives the
    session's person access to a device's nodes, the usbfs node too; it
    is to be set only once the device is admitted, so a held device's
    endpoint 0 is not the person's processes' while locked (the threat
    model's usbfs row);
  - **udev's work owned by the service:** `RUN` programs of an `add` act
    before any decision, so none is shipped and the service starts such
    work after admission; `blkid` is skipped for removable USB (the
    confined reader probes); the seat is read from udev's `ID_SEAT` before
    deciding (today every device counts for `seat0`);
  - **the new-keyboard notice** (item 1): a keyboard admitted while
    unlocked gives a notice, nothing to click; it needs the shell's notice
    path.

## Decisions consulted

Q-594 (settled 2026-12-20; its "everything at unlock" superseded by the
owner's item 3), Q-C5, Q-064, Q-616, Q-624, 0099, 0102 (the image's own
line; a machine that starts from USB), 0116 (one lock path through logind),
0216 (a peer's identity by its pidfd), 0226, 0080, 0096 (signed acts, for
servers' declarations), 0082 (no compatibility before 1.0), 0200 (new
checks in Rust), 0259 (the test strategy), the roadmap's M4.84, M4.98,
M4.99, M4.100, M8.40, M22.11, M22.109, M22.163, M22.164, M21.40.
