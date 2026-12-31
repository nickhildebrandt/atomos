# 0566 -- The shell's parts' memory on virgl, by file

**Date:** 2026-12-31
**Question:** On the desktop QEMU test's machine drawn on its GPU (virgl,
block virgltests, roadmap M0.672), the shell's parts held 182.7 to 187.9
MiB against the 90 MiB budget set on a machine drawn in software
(tests/fixtures/desktop/memory-budgets.tsv). Taken apart once, by
`/proc/<pid>/smaps` of each part: what is private and dirty, private and
clean, shared with others and by whom, file by file -- Mesa's driver,
LLVM, GTK's renderer, the card's buffers? How much would remain if Mesa's
libraries were counted once for all parts, and what would a real card's
driver load in place of virgl's (the coordinator's note of 2026-12-30
21:45, point 2)? The budget of a shell drawn on its GPU is roadmap
M0.703's, set from this record and a real card's figure.
**Answer:** **On virgl the shell's parts hold 185.9 MiB; drawn in
software, 76.7 MiB. Of the 109.3 MiB more, 47.6 MiB is Mesa (libLLVM
38.2 MiB, libgallium 9.4 MiB; its other files under 256 KiB each), 60.6
MiB is the heaps of the two parts GTK draws with GL, and 3.5 MiB their
other anonymous memory, less 2.4 MiB elsewhere.** Only
the panel and the overview draw with GSK's GL renderer; the switcher and
the close dialog, never shown at rest, map no Mesa and hold 14.1 MiB each
either way. libLLVM is mapped by three processes -- the compositor, the
panel and the overview --, so each part's proportional share of its 41
MiB resident is about a third, plus 5.4 MiB of relocated data of its own.
**Were Mesa's libraries counted once for the machine, as glibc's are, the
parts would hold 156.2 MiB**: 17.8 MiB of Mesa stays theirs whatever is
shared -- each process's relocated data of libLLVM and libgallium, and
pages of libLLVM only the overview touched. Without Mesa at all the parts
would hold 138.3 MiB, still 61.6 MiB above software's: the heaps. **A
real card on the test image's Mesa (Debian's 25.0.7) loads the same two
libraries**: iris, radeonsi, virgl and llvmpipe are all in the one
`libgallium-25.0.7-2+deb13u1.so`, which names `libLLVM.so.19.1` as needed
whatever the driver. The Mesa atomos ships (its recipe, 26.3.3, M24.17)
builds iris, radeonsi and virgl without LLVM (`-Dllvm=disabled`,
D-20261226-1715-2): there no part maps libLLVM, its 38.2 MiB in the parts, 10.9 MiB of
it relocated data, do not arise, and what the heaps hold on a real
card is to be read on one (M0.703). The whole machine holds less on virgl
than in software -- 618.4 MiB against 647.7 MiB --, because the
compositor drops from 188.2 MiB (softpipe's buffers) to 48.2 MiB.

---

## Input

The block virgltests' tree in its fix round 2, staged on 375c7b3727c
(`atomos 0.1.0 (375c7b3727c...-dirty 2026-12-30)` as the run's programs
said it). The desktop QEMU test's image and machine, both sides with the
compositor asked `--frame-records` as the every-app test's machine is
(`a_desktop_machine_asking`), measured in the person's second login as
the budgets' rows were: she opens every app of the kit, logs out with
them open and is logged in again (`desktop_logout::her_second_login`),
every app is then stopped and the session idles with no app
(`shell_memory::the_shell_s_parts_by_file_measured`). Each shell part's
main process (`atomos-shell-<part>.service`'s `MainPID`) and the
compositor's are read as root: `smaps_rollup`'s totals, and `smaps`
summed per mapped file by `mawk` (`BY_FILE`: proportional and resident
set size, shared clean and dirty, private clean and dirty), every row of
256 KiB or more proportionally said and the rest summed; then every
process of the machine that maps a library of the drawing or a node of
the graphics device (`MAPPERS`), and each such file's size.

- **On the GPU:** `virtio-vga-gl`, QEMU's `egl-headless` on the host's
  render node, the guest's Mesa drawing through virgl (the references'
  drawer: `virgl (LLVMPIPE (LLVM 19.1.7, 256 bits))`, host Mesa
  25.0.7-2+deb13u1). The shell's parts as the image starts them: GTK
  4.18.6 chooses GSK's GL renderer.
- **In software:** `virtio-vga`, a virtio GPU without 3D (the kernel's
  virtio-gpu says `-virgl`). The image starts the parts with
  `GSK_RENDERER=cairo GALLIUM_DRIVER=softpipe`: no part maps Mesa; the
  compositor draws on softpipe.

## Hardware

The desktop QEMU test's machine on both sides: q35 under KVM, two
processors, 3 GiB, on Azure build VMs (AMD EPYC, 64 logical processors,
Debian 13, QEMU 10.0.13): the GPU side on atomos-build7 (load per core
4.60 at the start, its vgem render node the coordinator's), the software
side on atomos-build21 (2.50). The guest's Mesa is Debian 13's
25.0.7-2+deb13u1, its kernel atomos's.

## Command lines

From the block's directory on this workstation, the build and the run on
the VM:

```sh
VM_HOST=atomos-build7 nice -n 19 timeout 9000 vm-qemu.sh ~/tcc/atomos-virgltests -- \
  -p atomos-cli --features qemu --test qemu -- \
  desktop_session::the_shell_s_parts_by_file_on_the_gpu_measured \
  --include-ignored --exact --test-threads=1 --nocapture
nice -n 19 timeout 9000 vm-qemu.sh ~/tcc/atomos-virgltests -- \
  -p atomos-cli --features qemu --test qemu -- \
  desktop_session::the_shell_s_parts_by_file_in_software_measured \
  --include-ignored --exact --test-threads=1 --nocapture
```

What Debian's libgallium needs, read on atomos-build7, whose host Mesa is
the guest's version:

```sh
readelf -d /usr/lib/x86_64-linux-gnu/libgallium-25.0.7-2+deb13u1.so | grep NEEDED
```

## Results

### The session's rows (the readout the budgets read)

| Row | On the GPU | In software | Budget (set in software) |
| --- | --- | --- | --- |
| The idle session's machine | 618.4 MiB | 647.7 MiB | 770 MiB |
| The compositor's login session | 48.2 MiB | 188.2 MiB | 250 MiB |
| The shell's parts | 185.9 MiB | 76.7 MiB | 90 MiB |
| The person's other processes | 32.8 MiB | 32.0 MiB | 40 MiB |

The every-app test on the GPU machine read the shell's parts at 187.9 MiB
(2026-12-30, build7) and 182.7 MiB (fix round 1); its apps there at 59.2
to 70.2 MiB each, against their rows of 155 to 180 MiB set on llvmpipe.

### Each part, by `smaps_rollup` (KiB)

| Part | Side | Pss | Rss | Shared clean | Private clean | Private dirty |
| --- | --- | --- | --- | --- | --- | --- |
| panel | GPU | 74,436 | 135,484 | 88,632 | 720 | 46,120 |
| panel | software | 20,745 | 49,796 | -- | 684 | 9,912 |
| overview | GPU | 86,727 | 145,236 | 83,644 | 6,504 | 55,076 |
| overview | software | 26,995 | 55,988 | -- | 1,136 | 15,696 |
| switcher | GPU | 14,471 | 39,804 | 31,900 | 96 | 7,800 |
| switcher | software | 15,477 | 40,560 | -- | 256 | 8,704 |
| close dialog | GPU | 14,393 | 39,696 | 31,824 | 72 | 7,792 |
| close dialog | software | 15,329 | 40,348 | -- | 128 | 8,712 |
| compositor | GPU | 47,549 | 87,812 | 58,356 | 4,856 | 24,600 |
| compositor | software | 190,918 | 200,260 | -- | 53,036 | 136,440 |

Shared dirty is 0 to 12 KiB in every process. (The software side's
shared clean was read and is in the run's output; it is left out here.)

### The panel and the overview by file (KiB: Pss, Rss, shared clean, private clean, private dirty)

| File | Part | GPU | Software |
| --- | --- | --- | --- |
| `[heap]` | panel | 30,272 / 30,272 / 0 / 0 / 30,272 | 2,840 private dirty |
| `[heap]` | overview | 37,632 / 37,632 / 0 / 0 / 37,632 | 3,036 private dirty |
| anonymous | panel | 4,548 private dirty | 2,688 private dirty |
| anonymous | overview | 6,144 private dirty | 4,436 private dirty |
| `libLLVM.so.19.1` | panel | 18,531 / 42,016 / 36,452 / 0 / 5,564 | not mapped |
| `libLLVM.so.19.1` | overview | 20,597 / 41,632 / 31,552 / 4,516 / 5,564 | not mapped |
| `libgallium-25.0.7-2+deb13u1.so` | panel | 4,638 / 11,264 / 10,164 / 8 / 1,092 | not mapped |
| `libgallium-25.0.7-2+deb13u1.so` | overview | 5,006 / 11,588 / 10,076 / 420 / 1,092 | not mapped |
| `libgtk-4.so.1.1800.6` | panel | 2,357 / 7,532 / 7,236 / 76 / 220 | 2,143 / 6,964 / 6,656 / 88 / 220 |
| `libgtk-4.so.1.1800.6` | overview | 2,695 / 7,776 / 7,096 / 460 / 220 | 2,211 / 6,912 / 6,468 / 224 / 220 |
| `librsvg-2.so.2.60.0` | panel | 2,642 / 4,436 / 3,588 / 232 / 616 | 2,686 / 4,532 / 3,692 / 224 / 616 |
| `libepoxy.so.0.0.0` | panel | 399 / 916 / 812 / 44 / 60 | under 256 Pss |
| the card's nodes (`/dev/dri/renderD128`) | each | under 256 Pss | not mapped |

Mesa's EGL, OpenGL ES dispatch, GBM and libdrm's files are each under
256 KiB proportionally in every part. The compositor on the GPU side maps
libLLVM and libgallium as well; in software it alone maps them, wholly
its own (42,344 and 10,840 KiB, 36,780 and 9,748 of it private clean).

### Who maps the drawing's libraries (the GPU side)

- `libLLVM.so.19.1` (129,673,080 bytes) and
  `libgallium-25.0.7-2+deb13u1.so` (42,565,904 bytes): the compositor,
  the panel, the overview. With `libEGL_mesa`, `libGLESv2`,
  `libdrm_amdgpu` and `libdrm_intel`, which libgallium needs.
- `/dev/dri/renderD128`: the panel and the overview; `/dev/dri/card0`:
  the compositor.
- `libgtk-4`, `libepoxy`, `libEGL` (glvnd's), `libgbm`, `libdrm` and
  `libvulkan`: every part.
- Debian's libgallium needs `libLLVM.so.19.1`, `libdrm_amdgpu.so.1`,
  `libdrm_intel.so.1`, `libelf.so.1`, `libexpat.so.1` and the X11 and XCB
  libraries, among others (`readelf -d` above): one library for every
  driver it carries.

## Reading

- **What virgl adds to the parts** (GPU less software, the four parts:
  190,437 against 78,546 KiB): Mesa 48,772 KiB (libLLVM 39,128,
  libgallium 9,644), the heaps of the panel and the overview 62,028 KiB,
  their other anonymous memory 3,568 KiB; the switcher and the close
  dialog hold 1,942 KiB less on the GPU, and the other files the rest. The heaps are GSK's GL renderer
  and Mesa's driver at work in the process -- what of them is which, the
  heap alone does not say.
- **Mesa counted once.** Of Mesa's 48,772 KiB in the parts, 18,256 KiB is
  each process's own: libLLVM's relocated data, 5,564 KiB in each, and
  4,516 KiB of its pages only the overview touched; libgallium's, 1,092
  in each and 428 KiB more. The other 30,516 KiB is the parts' share of
  pages the compositor maps too. Counted once for the machine, charged to
  no part, the parts hold 159,921 KiB, 156.2 MiB; without Mesa, 141,665
  KiB, 138.3 MiB.
- **A real card.** On the test image's Mesa a real card's driver is in
  the same libgallium, which needs libLLVM whatever the driver: iris or
  radeonsi would map both, their resident pages being what that driver
  touches. The Mesa atomos ships builds no LLVM; its parts would map a
  libgallium of three drivers alone. The heaps on a real card are for its
  figure (M0.703: the test laptop's iris, or a real card's).
- **The machine.** On virgl the machine holds 29 MiB less than in
  software: the compositor's softpipe buffers (110 MiB of its anonymous
  memory) leave, and the shell's GL renderer comes. A budget of the
  shell's parts alone on the GPU says less than the compositor's and the
  shell's together: 234.1 MiB on virgl, 264.9 MiB in software.
- What a person's machine may cost is M0.703's to set; this record sets
  nothing.
