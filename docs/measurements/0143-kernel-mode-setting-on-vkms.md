# 0143 -- Kernel mode setting on vkms

**Date:** 2026-12-21
**Question:** Do `atomos_syscall::drm`'s requests (decision 0157) do what
the kernel's documentation says on a real KMS driver? Does a mode set? Is
each page flip shown at a vertical blank, and does its event say so? Does
the kernel answer each refusal as the functions' documentation says?
**Answer:** **Yes, in three runs of three of the final code.** vkms's
preferred mode, 1024x768 with a frame of 16,665.6 µs, set. Each of eight
flips a run completed one frame after the one before: 16,665 or
16,666 µs, the kernel's whole microseconds of that frame. Each event named
its CRTC and was stamped by `CLOCK_MONOTONIC`, 61 to 75 µs before the test
read the clock. Every refusal of decision 0157's table came as
documented: `EACCES`, `ENOENT`, `EINVAL`, `ENOSPC` and `EBUSY`.

---

## Input and hardware

- **Where the tests run.** A QEMU/KVM guest on an Azure build VM:
  - Debian's own kernel, `6.12.122+deb13-amd64`, booted directly with an
    initramfs. The guest has two vCPUs and 2 GiB of memory, no network,
    and its console on the serial line. QEMU is Debian's 10.0.13.
  - The initramfs holds busybox, Debian's `drm`, `drm_kms_helper` and
    `drm_shmem_helper` modules, `vkms.ko`, and atomos-syscall's unit tests
    built with the `kms` feature, with the libraries they are linked
    against.
  - `vkms.ko` is built out of tree from Debian's `linux-source-6.12`
    (6.12.122-1) against `linux-headers-6.12.122+deb13-amd64`, as Kbuild
    builds a module of the tree (`CONFIG_DRM_VKMS=m`). Debian builds no
    vkms, and an unsigned module taints the guest's kernel
    (`tainted 12288`), which changes nothing the tests read.
  - The first process loads the four modules and runs
    `tests drm::tests::vkms:: --nocapture --test-threads=1`.
- **Why a guest.** No build machine has a DRM device a test may become
  master of. The build VMs run Debian's cloud kernel, which has no DRM, and
  their Secure Boot refuses an unsigned module.
- **The host.** atomos-build7, an AMD EPYC 9V45 with 64 vCPUs, on
  2026-12-21, running other gates at the same time, so the guest's timer
  had a busy host under it.
- **The code.** The final tree of decision 0157, with its four `kms`
  tests. Five earlier runs on atomos-build2 and atomos-build7, of the code
  before its last refusal tests, showed the same flips: gaps of 16,665 or
  16,666 µs, events 69 to 85 µs before the clock read.

## The mode and the flips

vkms's connector `Virtual-1` lists 1024x768 as its preferred mode: a clock
of 65,000 kHz, `htotal` 1,344 and `vtotal` 806, a frame of
1,344 × 806 / 65,000 kHz = 16.6656 ms. The test sets it on the CRTC the
connector's encoder drives. It then flips between two framebuffers eight
times, each made by `ADDFB2` of a dumb buffer in XRGB8888, and reads one
event a flip:

| Run | Gaps between the eight flips' events (µs) | Last event to the clock read (µs) | The four tests |
|---|---|---|---|
| 1 | 16,665 · 16,666 · 16,665 · 16,666 · 16,666 · 16,665 · 16,666 | 68 | 0.33 s |
| 2 | 16,666 · 16,665 · 16,666 · 16,665 · 16,666 · 16,666 · 16,665 | 75 | 0.34 s |
| 3 | 16,666 · 16,665 · 16,666 · 16,665 · 16,666 · 16,666 · 16,665 | 61 | 0.33 s |

- **One frame apart, always.** No flip missed a vertical blank, and none
  completed early. The gaps alternate between 16,665 and 16,666 µs because
  the event carries whole microseconds of a 16,665.6 µs frame: the 21 gaps
  average 16,665.6 µs.
- **The monotonic clock.** Every event lay 61 to 75 µs before
  `clock_gettime(CLOCK_MONOTONIC)` read just after it: the event is
  stamped by that clock, as the compositor's frame clock and Wayland's
  presentation times count in it.
- **`EBUSY`.** A second flip asked while the first one waited was refused
  with it, in every run.

## What the kernel refused

Each in all three runs:

| Asked | Answered |
|---|---|
| `SETCRTC` and `PAGE_FLIP` on an open beside DRM's master | `EACCES` |
| `GETRESOURCES` beside the master | the master's own answer |
| `GETCONNECTOR`, `GETENCODER` of an unknown ID | `ENOENT` |
| `SETCRTC` of an unknown CRTC, framebuffer or connector | `ENOENT` |
| `SETCRTC` of a mode with no clock | `EINVAL` |
| `SETCRTC` of a framebuffer of 64x64 | `ENOSPC` |
| `PAGE_FLIP` of an unknown CRTC or framebuffer | `ENOENT` |
| `PAGE_FLIP` to a framebuffer of 64x64 | `ENOSPC` |
| `PAGE_FLIP` to a framebuffer in ARGB8888 while XRGB8888 is shown | `EINVAL` |
| `PAGE_FLIP` of a CRTC whose framebuffer was removed | `EBUSY` |
| `ADDFB2` of a handle that is no buffer object | `ENOENT` |
| `ADDFB2` of handle 0, or of the fourcc `ZZZZ` | `EINVAL` |
| `RMFB` of a framebuffer already removed | `ENOENT` |

- **A framebuffer ID of all ones.** A first try asked `SETCRTC` for
  framebuffer `0xffffffff` and expected `ENOENT`. The kernel set the mode:
  `drm_mode_setcrtc` takes −1 for "the framebuffer the CRTC shows". The
  test now asks for `0xfffffffe`. No caller can name −1 itself, because
  `FramebufferId` has no constructor (decision 0157).
- **Finding the card.** vkms's platform device has no driver link in
  sysfs. The tests therefore find the card whose device link is named
  `vkms`. Its connectors are `Virtual-1` and `Writeback-1`, and
  `GETRESOURCES` lists `Virtual-1` first.

## A framebuffer closed (2026-12-22)

`close_framebuffer` (`DRM_IOCTL_MODE_CLOSEFB`, decision 0294) came with
a fifth test, run in the same guest on atomos-build3 with the kernel
`6.12.122+deb13-amd64`: once on the legacy requests (all five tests
passing in 0.41 s), and again on 2026-12-23 on the atomic ones of
decision 0157's amendment (all five passing in 0.42 s). A master sets
the mode, by an atomic commit, on one of its framebuffers while a second open of
the card, the next holder's, stands beside it, and the master's open is
then closed. Left as it was, the framebuffer went with its open: the
primary plane showed none (its `FB_ID` property read 0 by the second
open).
Closed first, the framebuffer stayed on the CRTC after the master's open
was gone, and was no framebuffer of the master's any more: removing or
closing it again was refused with `ENOENT`, and closing another open's
framebuffer was refused alike. The flips of the first test came
16,665 or 16,666 µs apart, as before.

## How it was run, and why the procedure is not in `ci/`

The guest above is all there is to it: build the tests and `vkms.ko`, lay
out the initramfs, boot the kernel with it, and read the console. The
script that did so is not part of the repository. CONTRIBUTING §5 has
every QEMU command line atomos starts said by `atomos_qemu::machine`
alone, and `ci/qemu-command-lines.tsv`, the list of sources excepted from
that, only shrinks. This guest is no atomos machine: it has no firmware,
no Secure Boot and no TPM. Roadmap M22.31's harness makes these tests a
gate, with the guest described where §5 says.

What the guest needs on the host: KVM, QEMU, cargo, `make`, `gcc`,
`cpio`, busybox, and Debian's generic kernel with its headers and source
(`linux-image-amd64`, `linux-headers-amd64`, `linux-source`). The kernel
packages are not among what `ci/host-setup.sh` installs, though the build
VMs have them. Debian's busybox, which host-setup installs, is linked
dynamically, so its libraries go into the initramfs beside it.
