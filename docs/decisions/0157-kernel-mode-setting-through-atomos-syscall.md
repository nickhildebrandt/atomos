# 0157 -- Kernel mode setting through atomos-syscall, without the `drm` crate

**Date:** 2026-12-21 · **Status:** accepted (the simplification audit of
2026-12-20, its item E4) · **Paragraphs:** §3, §5, §7, §11 · **Amends:**
[decision 0112](0112-atomos-s-own-smithay-fork.md),
[0113](0113-the-graphics-exception-crate.md) and
[0125](0125-atomos-syscall.md) (its point 4's `drm`), [decision
0125](0125-atomos-syscall.md) (SC-4, SC-7, the `drm` module) and [decision
0113](0113-the-graphics-exception-crate.md) (the scanout buffer's dmabuf and
modifier, `libdrm-dev`) · [measurement
0143](../measurements/0143-kernel-mode-setting-on-vkms.md) · amended on
2026-12-21: atomic kernel mode setting alone (below)

## Context

Decision 0125 made `atomos-syscall` the one crate of atomos's system calls:
a call atomos needs later is added there, never by a second crate of system
calls. The `drm` crate was one. Decision 0112's point 4 had chosen it for
the compositor before that rule. The simplification audit of 2026-12-20
(its items E4 and D5, in the research kept with the project's records
outside the repository) found it the compositor's only use of six crates
-- `drm`, `drm-ffi`, `drm-sys`, `linux-raw-sys` 0.9, `bytemuck` and
`bytemuck_derive` -- for seven `ioctl` requests in one file. Its
`linux-raw-sys` 0.9 was the one second version of a crate in a shipped
binary, and `drm` and `drm-ffi` two of rustix's remaining dependents.

## Decision

**`atomos_syscall::drm` makes the requests the compositor's one monitor
needs**, each a function named for its `DRM_IOCTL_MODE_*`:
`get_resources`, `get_connector`, `get_encoder`, `add_framebuffer`
(`ADDFB2`), `remove_framebuffer`, `set_crtc` and `page_flip`.
`Flip::read_from` reads the events that say a flip completed. Its `raw`
module declares the kernel's structures field for field and makes one call
each:

- **SC-4** now also names a structure declared by hand for an `ioctl` that
  glibc does not declare. The tests hold each to the kernel's header.
- **SC-7** now also says how a structure that carries arrays by their
  address and count is filled. Each address and its count come from one
  slice, borrowed for the call. A pure builder of each such request makes
  the pairing testable without a device.

The six crates leave both lock files, and `deny.toml` has no skip in a
shipped binary.

### Where it departs from what `drm` did, and why

- **A connector is probed at the start, once.** `drm` asked with room for
  one mode, so that the kernel did not probe. The kernel's documentation of
  `DRM_IOCTL_MODE_GETCONNECTOR` says a program must force a probe at its
  start and after a hot-plug event. So the first asking now has no room
  for a mode, as libdrm's `drmModeGetConnector` has. Every later asking has
  room for one at the least, as libdrm's has, so that a connector without
  modes is not probed again. The kernel probes only for DRM's master, so
  an open beside the compositor's never does.
- **A list that grew between two askings is asked again**, at most eight
  times, then `EAGAIN`. drm-ffi asked a connector again until it settled,
  without a bound. It asked the device's resources twice and then set each
  vector's length to the count the second answer said: past the elements
  the kernel wrote, and past the room reserved where a connector came in
  between. That was undefined behaviour in `unsafe` code beneath the
  compositor, which this replaces.
- **A mode set or a flip a signal interrupted is made again.** Linux 6.12
  takes the mode-setting locks of `SETCRTC` and `PAGE_FLIP` interruptibly
  (`DRM_MODESET_ACQUIRE_INTERRUPTIBLE`) and answers `EINTR` before anything
  changed. `drm` made neither again, so a signal during a mode set ended
  the session. The other five requests wait on nothing interruptible
  there: `RMFB` removes a framebuffer that is shown in a worker of its own
  precisely so that it never answers `EINTR`. So they are not made again,
  where libdrm's `drmIoctl` makes every request again. `drmIoctl` also
  makes `EAGAIN` again. None of the seven answers it, and a loop on it
  would spin, so it is handed on.
- **A framebuffer is made by `ADDFB2`** with the buffer's own fourcc
  (XRGB8888) and no modifier, as Mutter's `drmModeAddFB2` without modifiers
  is. `drm` used the legacy `ADDFB` with a depth of 24 and 32 bits a pixel,
  which the kernel turns into the same XRGB8888. The format is now said,
  not implied.
- **A mode is only one the kernel listed.** `Mode` has no constructor, so
  `set_crtc` is never handed one made up. No ID has a constructor either.
  So `set_crtc` is never handed a framebuffer ID of all ones, which
  `drm_mode_setcrtc` takes for "the one the CRTC shows".
- **An empty read of a device that does not wait is no error.** `EAGAIN`
  is no flips, rather than a failure that would end the session.
- **A handle of 0 is no longer refused by the compositor before the
  kernel** (`Error::NoHandle` is gone). The kernel refuses it with
  `EINVAL` (`framebuffer_check`), as it refuses a handle that is no buffer
  object of the open with `ENOENT`.
- **GBM's buffer is made a framebuffer by its handle alone.** The
  `ScanoutBuffer`'s dmabuf and modifier had no user left, and went.
- **The build hosts' packages say what is used.** `ci/host-setup.sh`
  installed `libdrm-dev`, which nothing linked, not even `drm` before; it
  installs it no more, and names `linux-libc-dev`, whose headers the
  layout tests read.

### What the kernel answers

Each function's documentation says these, and the tests on vkms assert
each one:

| Request | Answer | When |
|---|---|---|
| `SETCRTC`, `PAGE_FLIP` | `EACCES` | the open is not DRM's master (`drm_ioctl_permit`); the compositor takes it for its session's being away. The other five need no master. |
| `GETCONNECTOR`, `GETENCODER`, `RMFB` | `ENOENT` | no object of that ID |
| `ADDFB2` | `ENOENT` | a handle that is no buffer object of the open |
| `ADDFB2` | `EINVAL` | a handle of 0, or a fourcc the kernel does not know |
| `SETCRTC` | `ENOENT` | a CRTC, framebuffer or connector of no such ID |
| `SETCRTC` | `EINVAL` | a mode `drm_mode_validate_basic` refuses |
| `SETCRTC`, `PAGE_FLIP` | `ENOSPC` | a framebuffer smaller than the mode (`drm_crtc_check_viewport`) |
| `PAGE_FLIP` | `ENOENT` | a CRTC or framebuffer of no such ID |
| `PAGE_FLIP` | `EINVAL` | a framebuffer of another format than the one shown |
| `PAGE_FLIP` | `EBUSY` | a flip of the CRTC still waits, or the CRTC shows no framebuffer |

## The alternatives

- **Keeping `drm`.** It keeps a second crate of system calls against
  0125, the duplicate in a shipped binary, and code that probes too little.
- **A fork of `drm` (`forks/`).** It keeps all of that.
- **libdrm through FFI.** That is C the compositor would call with
  `unsafe` of its own, which §3 does not allow outside its four
  exceptions, for seven requests.

## What it costs

`atomos-syscall` gains about 2,300 lines in `drm.rs` and `raw/drm.rs`,
most of them tests. It has 25 public functions and methods more, seven
raw calls, seven `unsafe` blocks, and two more for the tests' dumb buffers
behind the `kms` feature. The structures are the kernel's, so a field the
kernel adds is one atomos adds by hand. The layout tests say which.

## What checks it

- **Layouts.** Every structure's members, offsets and size are held to
  `/usr/include/drm/drm_mode.h` and `drm.h` (Debian's `linux-libc-dev`) by
  a reader of the header in the tests. Every request number is held to its
  `DRM_IOWR` there, and `read_write` refuses at compile time a size past
  its 14 bits.
- **Arrays.** The builders' tests hold every address and count to its
  slice, and every unused address to 0.
- **Lists.** A model of the kernel's two ways of filling them covers lists
  that grow, shrink and never settle, and the connector's one probe. `drm_mode_getresources` writes what fits;
  `drm_mode_getconnector` writes all or nothing.
- **Asking again.** A mode set and a flip interrupted once are asked
  again with the same IDs; the other requests hand `EINTR` on.
- **Events.** Unit and property tests cover the reader, and so does the
  fuzz target `read_drm_events`.
- **Every request** is also made on `/dev/null`, which the kernel answers
  `ENOTTY`.
- **Against a real KMS driver**, the `kms` feature's tests run on vkms.
  No build machine has a DRM device that a test may become master of. The
  build VMs' cloud kernel has no DRM at all, and Secure Boot refuses an
  unsigned module there. So a QEMU guest of Debian's own kernel, with vkms
  built from Debian's kernel source, runs them. Measurement 0143 records
  the guest and what it showed: every flip one frame after the one
  before, and every answer of the table above.

Roadmap M22.31's harness makes those tests a gate. Until then they are run
by hand. The guest is no atomos machine, so the script that starts it is
not in `ci/`: CONTRIBUTING §5 has every QEMU command line said by
`atomos_qemu::machine` alone.

## Amendment of 2026-12-21: atomic kernel mode setting alone

Roadmap M22.9's first slice drives every monitor of the card, and does so
through the atomic interface alone, as Mutter's KMS back end does where the
driver offers it (`meta-kms-impl-device-atomic.c`). The client
capabilities for universal planes and atomic commits are set at the start;
each CRTC's, connector's and plane's properties are read by name; a mode
set of the whole state is tried with `DRM_MODE_ATOMIC_TEST_ONLY` before it
is committed; and each frame is a non-blocking commit of its head's
primary plane with a page-flip event. Each such commit carries a number of
its own in the request's `user_data`, which its event carries back
(`Flip::number`): an event is matched to the commit that asked for it, so
the late event of a head given up is never taken for the frame of the head
that took its CRTC.

So `atomos_syscall::drm` gains the requests that needs -- `SET_CLIENT_CAP`,
`GETPLANERESOURCES`, `GETPLANE`, `OBJ_GETPROPERTIES`, `GETPROPERTY`,
`GETPROPBLOB`, `CREATEPROPBLOB`, `DESTROYPROPBLOB` and `ATOMIC` -- and
loses `set_crtc` and `page_flip`, which nothing calls any more. The
decision's other requests stay, among them `PRIME_FD_TO_HANDLE` and
`GEM_CLOSE`, by which the compositor scans out what its render node drew.
*(Amended 2026-12-28, below: those two go.)*
Every structure that carries arrays has its pure builder (SC-7); where the
kernel reads several arrays of one count -- an object's properties and
their values, an atomic request's objects, counts, properties and values --
slices whose lengths do not agree are refused with `EINVAL` before the
call. A `Connector` says its kind, its kernel name (`eDP-1`) and its size
in millimetres; an `Encoder` and a `Plane` the CRTCs they can be on.

**Asking again.** The point above on `SETCRTC` and `PAGE_FLIP` now holds
for `ATOMIC`: Linux 6.12 takes its mode-setting locks interruptibly and
waits for the CRTC's earlier commit interruptibly, both before the new
state is swapped in, and answers `EINTR` before anything changed. So an
atomic commit a signal interrupted is made again, the same request with
the same number, as libdrm's `drmIoctl` makes it again under Mutter's
`drmModeAtomicCommit`. None of the other requests waits interruptibly:
the readers of properties and planes take their locks uninterruptibly.

**No address for the kernel to write.** A property's value is a number,
an object's ID or a blob's -- but for `OUT_FENCE_PTR` of a CRTC and
`WRITEBACK_OUT_FENCE_PTR` of a writeback connector, which the kernel takes
as an address in the caller's memory and writes a fence's descriptor to,
`OUT_FENCE_PTR` at once, `-1`, even for a commit only tested
(`drm_atomic_crtc_set_property`). A safe function that set one could have
the kernel write into any object of the process. So the raw call asks each
property of the request its name, on the same descriptor -- property IDs
are the device's, and an ID read from one card may name another property
on another --, and refuses one whose name ends in `_PTR`, the kernel's own
name for such a property, with `EPERM` before the commit (SC-15). The cost
is one `GETPROPERTY` for each property of a commit; a frame sets one,
`FB_ID`. The compositor asks no fence of the kernel: it waits for the
page-flip event.

**Why atomic alone.** The legacy requests set one CRTC at a time and know
no planes: a second monitor's mode could leave the first set and the
second refused, with nothing tried first; a cursor or overlay plane, the
link's state after a failed training, and variable refresh are properties
only the atomic interface sets. Every driver a supported machine has --
i915, amdgpu, nouveau's newer chips, virtio-gpu and vkms -- offers it; a
driver without it is refused at the start, and the compositor says so,
rather than kept on a second path that the tests would seldom reach (one
code path per function).

**What the kernel answers** now, in place of the table's rows on
`SETCRTC` and `PAGE_FLIP`; the tests on vkms assert each:

| Request | Answer | When |
|---|---|---|
| `ATOMIC` | `EACCES` | the open is not DRM's master; a test commit as much as a real one |
| `ATOMIC` | `ENOENT` | an object of no such ID |
| `ATOMIC` | `EINVAL` | an object property set to a value that is no object of its kind -- an `FB_ID` or a `CRTC_ID` of no such ID (`drm_property_change_valid_get`) -- or a `MODE_ID` blob that is no valid mode, one of no clock (`drm_mode_convert_umode`) |
| `ATOMIC` | `ENOSPC` | a framebuffer smaller than the plane's source rectangle (`drm_atomic_plane_check`) |
| `ATOMIC` | `EINVAL` | a commit that needs a mode set without `ALLOW_MODESET`; a flip of a plane on no CRTC, as after the framebuffer shown was removed |
| `ATOMIC` | `EBUSY` | a non-blocking commit while the CRTC's last one has not completed |
| `ATOMIC` | `EPERM` | a property named `*_PTR`, refused by atomos before the call (SC-15) |
| `GETPLANE`, `GETPROPERTY`, `GETPROPBLOB`, `DESTROYPROPBLOB` | `ENOENT` | no object of that ID |

A flip may change the framebuffer's format to another the plane scans
out, where a legacy page flip answered `EINVAL`.

**How it is tested.** The new structures are held to `drm_mode.h` and
`drm.h` as the old were, and their request numbers to `DRM_IOW` and
`DRM_IOWR` there; each builder's addresses and counts to its slices; every
request on `/dev/null` is `ENOTTY`; a simulated kernel answers the plane,
property and blob readings; a commit interrupted twice is made a third
time, the same. On vkms, in measurement 0143's guest: the capabilities
set, a mode blob made, the mode set tested and committed, eight flips each
a vertical blank after the one before, each event carrying its commit's
number back, and every answer of the table above. vkms in 6.12 has one
connector, so two monitors and a hot plug are tried on two virtio-gpu heads
in QEMU (roadmap M22.9's row).

## Amendment of 2026-12-28: no buffer imported

Block drawoncard2 (decision 0293's amendment of the same day): the
compositor draws on the card logind hands it, and makes its framebuffers
of the handles GBM holds for its buffers on that open; no buffer drawn on
another open is imported. `atomos_syscall::drm` loses `import_buffer`
(`PRIME_FD_TO_HANDLE`) and `close_buffer` (`GEM_CLOSE`), which nothing
calls any more.
