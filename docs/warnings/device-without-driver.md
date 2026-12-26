# device-without-driver

**The image has no driver for a device the machine uses.** · Category: the
hardware · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file, one acknowledgement a device; `atomos install` writes
nothing until it is.

## What it says

A device of a function the configuration uses -- Wi-Fi, a screen, sound, a
camera or Bluetooth -- that no driver of the image's takes, where no other
device of its function works. It names the device as a person finds it --
its kind, its maker's and model's identifiers, and where it sits -- and what
does not work because of it:

```text
warning[device-without-driver]: the image has no driver for the Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0: no module of its kernel matches it, so Wi-Fi does not work on this machine -- a limit of the kernel's support for the hardware, not of this machine
```

It is raised where the machine's hardware is known and the image runs: by
`atomos install` on the image's own medium, before it writes anything --
every image contains Setup, which runs the image it installs, so whether
the image drives a device is answered by looking -- and by `atomos doctor
--image` on the machine once it runs the image. Where another system runs,
its drivers are not the image's: the devices' drivers are then said once as
not judged, naming what judges them ([the requirements](../requirements.md),
[decision 0099](../decisions/0099-hardware-requirements-per-image.md)).

## When it is raised, and when not

Only on facts read where they are authoritative (D-20261224-0220; the
study hardwarefitness, sections 3.3 and 4.2). A device is without a driver
only where no driver is bound to it, **and** no module of the running
kernel's matches its `modalias` -- neither one of `modules.alias` nor one
built in --, **and** a PCI function is not powered off (`D3cold`, or a
revision of `0xff`), **and** a USB interface is not held by [decision
0310](../decisions/0310-new-hardware-at-a-locked-machine-gets-no-driver.md)
(`authorized` 0). A module that matches and did not bind is no such device:
the probe has its reason, and a guess from the kernel's log is no fact. No
line of the log is read at all: a firmware the driver failed to load is no
broken device -- on the test laptop `iwlwifi` logs three such lines for a
file only its debugging asks for, and works.

A device is classified by the class it says it is: a PCI function by its
class code, a USB interface by its interface class. What the configuration
uses is derived from what it contains, as the firmware it carries is
(Q-466): a screen, sound and a camera where a person's session is, a
screen where a kiosk is, and each hardware category it names -- Wi-Fi by
its category, which a wireless network joined needs, and Bluetooth only by
its category. Never raised:

- for a function the configuration does not use -- a Wi-Fi card in a
  machine on a wire, a graphics card in a machine nobody sits at;
- where another device of the function works: a second display function
  behind a bound one, a hybrid laptop's second graphics processor;
- for a board management controller's VGA (ASPEED, Matrox's G200 of
  servers): it draws the controller's remote console, nobody's screen;
- for what is driven from user space and has no kernel driver: a
  fingerprint reader, a smart card's reader; nor for bridges, SMBus,
  signal processing, encryption, system peripherals or instrumentation,
  which every machine has unbound;
- for a storage or an Ethernet controller: the disks and the sockets are
  the minimum's. Where the disks the image needs are not all seen,
  [`below-image-minimum`](below-image-minimum.md) refuses the machine and
  names the controller without a driver as the likely reason; a socket the
  settings name by its PCI slot whose controller has no driver is short of
  the minimum's ports, since the network bound to it cannot come up;
- for a USB interface of the vendor's own class, as most USB Wi-Fi sticks
  say they are: nothing classifies it yet, and it is missed rather than
  misnamed.

## Why it is held

What the device does, does not work on this machine: no Wi-Fi, a screen
drawn unaccelerated by the firmware's framebuffer at the resolution the
firmware set, no sound, no camera, no Bluetooth. It is a limit of the
kernel's support for that hardware, not of this machine.

## What to do

Use a device the kernel supports -- a Wi-Fi card, a graphics card, a sound
or Bluetooth adapter with an in-tree driver -- or take the device out of
use. Where the machine is right anyway, acknowledge the device, by where it
sits -- a PCI function by its address (`0000:03:00.0`), a USB device by
its port path (`1-2`), whichever of its interfaces say its function --
with why. The acknowledgement is the machine's configuration's, one a
device:

```yaml
acknowledge:
  - warning: device-without-driver
    subject: 0000:03:00.0
    because: <why this machine is right anyway>
```

`atomos install` writes nothing until each such device is acknowledged. The
build's record carries the acknowledgements, so `atomos doctor` says them as
the installer does.
