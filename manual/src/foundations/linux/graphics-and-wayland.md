---
type: explanation
---

# Graphics and Wayland

A program that shows a window needs somewhere to draw, a way to have its
drawing put on a screen beside other programs' windows, and the keys and
pointer movements meant for it -- and only those. On Linux the kernel drives
the screens, a graphics library draws, and a *display server* combines the
windows and routes the input. This page explains the kernel's interface to
the screen, how drawing is shared, why Wayland replaced the X Window System,
how a Wayland compositor and its clients talk, and what a kiosk is made of.

This page builds on
[The kernel, processes and files](kernel-processes-and-files.md) and
[D-Bus and Varlink](d-bus-and-varlink.md).

## The kernel and the screen

The kernel's **Direct Rendering Manager**, DRM, is the driver framework for
graphics hardware. Each graphics device appears twice in `/dev/dri`:

- `card0`, the *primary node*, through which a program sets what the screens
  show. Only one program at a time may do that, the holder of *DRM master*.
- `renderD128`, the *render node*, through which any program allowed to open
  it may use the graphics processor to draw, but not change a screen.

**Kernel mode setting**, KMS, is the part of DRM that drives the screens. It
models the hardware as a pipeline: a *framebuffer*, a buffer of pixels in
memory; *planes*, which scan buffers out, possibly several layered; a *CRTC*,
which times one picture for one output; and a *connector*, the socket a
monitor is plugged into. A program builds the whole state it wants and asks
the kernel to apply it at once, at the next vertical blank, by an *atomic
commit*, so that the screen never shows half a change.

Drawing itself is done by **Mesa**, the free implementation of OpenGL,
OpenGL ES and Vulkan, which turns a program's drawing commands into work for
the graphics processor, or into work for the main processor where there is
no usable graphics processor. Buffers pass between programs and devices as
**dma-buf** file descriptors: a handle to memory that another process or
device can use without a copy. **GBM**, the generic buffer manager,
allocates buffers that both the drawing library and KMS can use.

## The display server, then and now

The **X Window System**, from 1984 and in its version 11 since 1987, puts a
server between the programs and the screen. Programs send it drawing
commands over a socket, even across a network, and it draws, decides which
window lies on top and sends each key press to a program. Over decades
drawing moved into the programs themselves, and X became a costly relay. Its
security model was also never meant for programs that distrust each other:
any X client can read every key typed into any other window, take pictures
of the whole screen and inject input.

**Wayland**, begun in 2008, removes the relay. There is no separate display
server: the **compositor** is the display server. Each client draws its
window into a buffer of its own, by Mesa or into shared memory, and hands
the compositor that buffer; the compositor combines the buffers of all
windows into the picture and gives it to KMS. Input goes the other way, from
the kernel's input devices to the compositor, which sends it only to the
window that has the focus.

{{#diagram graphics-stack}}

The consequence is isolation by construction. A Wayland client sees only its
own windows and only the input sent to them. A screenshot, a screen
recording or a global shortcut is something the compositor offers through a
deliberate interface, and may ask the person first.

## The Wayland protocol

A client connects to the compositor over a Unix socket, `wayland-0` in the
session's runtime directory, and the two exchange messages about *objects*.
The client creates objects, calls their *requests*, and receives their
*events*. Each interface is defined in an XML file: the core protocol with
`wl_display`, `wl_compositor`, `wl_surface`, `wl_seat` and `wl_shm`, and
extensions such as **xdg-shell**, which turns a surface into a window that
can be moved, resized, maximised and closed.

Drawing a frame follows a short cycle:

1. The client draws into a buffer and *attaches* it to its surface, marks
   what changed as *damaged*, and *commits* the surface. A commit makes all
   pending changes take effect together.
2. The compositor composes its next picture and asks KMS to show it.
3. When the picture is on the screen, the compositor sends the client a
   *frame callback*: the moment to draw the next frame, so that no work goes
   into frames nobody sees.

Input arrives as events of a *seat*, the set of a keyboard, a pointer and a
touchscreen one person uses. Keys arrive as key codes with a keymap the
compositor sends, which the client interprets with the same library,
xkbcommon.

### Who may open the devices

A compositor needs the screen and the input devices, which only privileged
programs may open. On a systemd system the login manager, logind, owns the
*seat* and the devices that belong to it. A compositor running as the person
whose session it is asks logind over D-Bus for each device it needs, and
receives an open file descriptor; when the person switches to another
session, logind takes the devices back and gives DRM master to the session
that comes to the front. The compositor itself needs no privilege.

## Kiosks

A **kiosk** is a machine that shows one thing, a web page or one
program, to whoever passes, with no desktop around it and no means of
leaving it. On Wayland it is a compositor with a *kiosk shell*, which shows
one window full screen and nothing else, and in it a browser in kiosk mode
or the program. Weston, the reference compositor of the Wayland project,
has such a shell; so has `cage`, a compositor made for nothing else.

## Caveats

- **The compositor sees everything.** It receives every key and every
  picture. A compositor is therefore part of every session's trusted base,
  and a flaw in it is a flaw in every window's confidentiality.
- **Graphics drivers are large kernel code.** A render node exposes the
  graphics driver's command parser to any program allowed to open it. A
  service that needs no graphics processor should not be able to.
- **X programs still exist.** Programs that speak only X run under
  XWayland, an X server that is itself a Wayland client. Among X programs in
  one XWayland, X's old lack of isolation holds again.
- **Software rendering is slow.** Without a usable graphics processor Mesa
  draws on the main processor, which serves a kiosk page but not video or
  heavy animation.
- **A kiosk is only as closed as its browser.** A browser in kiosk mode can
  still follow links, open dialogues and download files unless its policy
  forbids each of those.

## Where atomos uses it

- Nothing atomos ships brings an X server: a graphical atomos machine is
  Wayland only, with no X11 session.
- A kiosk is the atomos Desktop's compositor in its kiosk profile: no
  shell, one socket served to one client at a time, the program shown full
  screen on the output -- started by a unit of its own, and again when it
  ends -- and no key leading out but the one the project names. The
  compositor runs as a service account of its own, in a login session of
  its own on the first console -- never on a machine with a session for
  people -- and the program beside it as a declared service account, never
  as root and never as the compositor's. The program is Chromium showing a
  page, kept to the addresses the project allows, or one the project names.
  [Run a kiosk](../../guides/services/run-a-kiosk.md) is the guide to it.
- The atomos Desktop has a compositor of atomos's own, a port of GNOME's
  Mutter onto atomos's own fork of the Smithay protocol frontend, drawn
  through Mesa from one confined module and given its devices by logind.
  [The atomos Desktop](../../desktop/index.md) describes the apps that run
  on it.
- A kiosk may open the graphics card's render node only when the machine's
  hardware names a graphics category; otherwise the compositor and the
  program draw with Mesa's software renderer.
- atomos 1.0 draws on Intel's and AMD's graphics cards, with their open
  drivers, and on any other but NVIDIA's -- a hypervisor's virtual card, a
  server's management controller's; it supports no NVIDIA graphics
  (decision 0407). The kernel takes no driver for an NVIDIA card, so a
  desktop or a graphical kiosk is not installed on a machine whose
  graphics cards are all NVIDIA's: `atomos install` says so in one
  sentence, naming each card by its model where the machine's hardware
  database knows it, before it writes anything. A machine with no graphics
  card on its PCI bus at all -- a Hyper-V virtual machine, whose screen is
  a synthetic device -- draws in software on the firmware's framebuffer. A
  server or a router on a machine of NVIDIA's cards shows its text console
  on the firmware's framebuffer, which the card the firmware started on
  keeps.
- On a laptop with Intel or AMD graphics beside an NVIDIA card, the
  session draws on the Intel or AMD card, and the NVIDIA card sleeps: the
  kernel's runtime power management suspends it, having no driver to ask,
  and where the laptop's firmware can switch the card off -- as hybrid
  laptops' firmware does, by its ACPI power resources -- it cuts its
  power; elsewhere the card stays powered at what its firmware set. **A monitor plugged into a
  port wired to the NVIDIA card stays dark** -- on many laptops the HDMI
  port or a USB-C port; the laptop's manual says which. Where the
  firmware's setup offers a graphics mode, choose the hybrid one -- often
  called *Hybrid*, *Optimus* or *MSHybrid* -- and not the discrete one,
  which would leave the panel to the NVIDIA card.

## Specifications

- [The Wayland protocol](https://wayland.freedesktop.org/docs/html/), the
  core protocol and its design
- [Wayland Explorer](https://wayland.app/protocols/), the protocol's
  interfaces, xdg-shell among them, and
  [the repository of its extensions](https://gitlab.freedesktop.org/wayland/wayland-protocols)
- [Linux GPU Driver Developer's Guide](https://docs.kernel.org/gpu/index.html),
  DRM and KMS in the Linux kernel's documentation
- [Buffer Sharing and Synchronization (dma-buf)](https://docs.kernel.org/driver-api/dma-buf.html),
  the Linux kernel's documentation
- [PCI Power Management](https://docs.kernel.org/power/pci.html), the
  Linux kernel's documentation: runtime power management of a PCI function
  and D3cold
- [org.freedesktop.login1(5)](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html),
  `TakeDevice` and the seat
- [X Window System Protocol, X11R7.7](https://www.x.org/releases/X11R7.7/doc/xproto/x11protocol.html),
  for the model Wayland replaced

## Related

- [D-Bus and Varlink](d-bus-and-varlink.md), how the compositor asks for its
  devices
- [Isolating a process](isolating-a-process.md), confinement of the programs
  around the screen
- [Users, permissions and capabilities](users-and-permissions.md), why the
  kiosk's account is a service account
