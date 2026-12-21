# 0157 -- Kernel mode setting through atomos-syscall, without the `drm` crate

**Date:** 2026-12-21 · **Status:** accepted (the simplification audit of
2026-12-20, its item E4) · **Paragraphs:** §3, §5, §7, §11 · amends
[decision 0112](0112-atomos-s-own-smithay-fork.md) (its point 4's `drm`),
[decision 0125](0125-atomos-syscall.md) (SC-4, SC-7, the `drm` module) and
[decision 0113](0113-the-graphics-exception-crate.md) (the scanout buffer's
dmabuf and modifier, `libdrm-dev`) · [measurement
0143](../measurements/0143-kernel-mode-setting-on-vkms.md)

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
