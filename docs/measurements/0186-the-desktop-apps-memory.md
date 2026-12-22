# 0186 — The desktop apps' memory, and the session's

**Date:** 2026-12-22
**Question:** Why does each app of the atomos Desktop hold 141 to 304 MB
(PSS, measured on the test laptop on 2026-12-22) where GNOME's apps on a
GPU hold about 60 to 120 MB? What of it is the app, the toolkit, the
renderer, the allocator? How does it compare with GNOME's own app on the
same machine? And what does a desktop machine hold with the session idle
and no app open, and what of that is the kernel's?
**Answer:** **The renderer, not the apps.** Every app draws through GTK's
OpenGL renderer on Mesa's software rasteriser, llvmpipe -- on the laptop
too, though it has a GPU, because the compositor takes only `wl_shm`
buffers: Mesa's Wayland platform needs `zwp_linux_dmabuf_v1` (or
`wl_drm`) to draw on a GPU, and falls back to llvmpipe without it. On
llvmpipe an idle app holds **137 to 196 MiB** (a lab on a build VM; 154 to
186 MiB in the desktop's QEMU test); with GTK's Cairo renderer the same
app holds **43 to 48 MiB**. Of the difference, in the Calculator:

- **its heap, 56 MiB of PSS against Cairo's 8 MiB, is Mesa's compiler
  IR**: of the bytes live in it under valgrind, **48.5 %** are the two GL
  contexts GTK makes (the display's and the window's) -- llvmpipe compiles
  every shader Mesa's blitter may ever need when it makes a context
  (`util_blitter_cache_all_shaders`, **26.9 %** of the heap) and keeps
  each as IR -- and **21.9 %** are GTK's own shader programs, of which
  llvmpipe's draw module, wrapping every fragment shader for antialiased
  lines, antialiased points and polygon stipple, holds clones of the IR
  (**14.5 %**);
- **38 to 57 MiB is LLVM** (`libLLVM.so.19.1`, file-backed: one copy in
  memory however many apps run, but paged in by each), plus 2 to 10 MiB of
  code it compiled;
- **10 to 15 MiB is threads and arenas**: llvmpipe starts a rasteriser
  thread and a compute thread per processor, each with glibc's arena.

GNOME's own Calculator 48.1, measured beside atomos's on the same
compositor and machine, holds the same: 132 to 182 MiB with the default
renderer, 57 MiB with Cairo. The apps' own code is a few MiB of each.
Tuning the allocator saves 10 to 14 MiB with llvmpipe and 1 to 2 MiB
without it: no lever. A warm Mesa shader cache saves 25 to 45 MiB of the
first start.

With the session idle and no app open, the desktop's QEMU machine (3 GiB,
2 processors, no GPU) has **592 to 610 MiB in use** (`MemTotal` less
`MemAvailable`, what `free` calls used) on develop b653c876f, and **600 to
654 MiB** on 38cb1c985, whose machine has a sound card. **About 275 to
330 MiB of that is held by nothing**: 224 to 226 MiB is what the zones'
watermarks keep free, which `MemAvailable` leaves out -- transparent huge
pages (`always`, Debian's kernel's default) raise `min_free_kbytes` to
66 MiB, and the watermarks grow with it -- and 49 to 103 MiB are free
pages on the processors' own lists, which the zones no longer count as
free and whose size is the kernel's to choose. The rest: the compositor
94 to 117 MiB (drawing on softpipe), the person's other processes 15 to
17 MiB as she can read them and 26 MiB as root does, unreclaimable slab
59 MiB, vmalloc 49 MiB, shared memory and tmpfs 24 to 25 MiB, dm-verity's
hash blocks 3 to 4 MiB, and 13 to 28 MiB on no list and in no counter of
the kernel's. The gate therefore holds what the machine **holds**, in use
less the processors' free lists: 527 to 541 MiB on b653c876f, 535 to
552 MiB on 38cb1c985.

---

## Input and hardware

- **The lab:** the Azure build VM `atomos-build2`: an AMD EPYC 9V45
  (64 vCPUs), 251 GiB, Debian 13, Linux 6.12.122 (cloud kernel), no GPU;
  GTK 4.18.6, libadwaita 1.7.6, Mesa 25.0.7-2+deb13u1, LLVM 19, glibc
  2.41. The apps from develop `b653c876f`, built with
  `cargo build --release` (the release profile: fat LTO, one codegen
  unit, stripped). Every app was pinned to 12 processors (`taskset -c
  0-11`), the test laptop's count (an Intel ADL-P, 10 cores, 12 threads),
  since llvmpipe starts threads per processor.
- **GNOME's app:** `/usr/bin/gnome-calculator` from Debian's
  `gnome-calculator` 1:48.1-2+b1, on the same compositor.
- **The QEMU test:** `a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws`
  (`crates/atomos-cli/tests/qemu.rs`), on the build VMs through
  `vm-qemu.sh`: a desktop image from this tree, 3 GiB and 2 processors,
  QEMU's VGA (no render node), the session's apps under ada's service
  manager. Runs 2 to 8, below; run 1 failed before it measured (the
  compositor sought in the wrong control group).

## Method

**The lab** runs one app at a time on `atomos-compositor --headless`
(1920x1080, the same Wayland globals as the session's: `wl_shm` only), on
a private session bus, with the session's environment and no renderer
setting, and reads `/proc/<pid>/smaps` after 10 s of idling (60 s gave
the same). A script sums each mapping's `Pss` by what it is: the heap,
anonymous memory, LLVM, Mesa, GTK, the other libraries, fonts, caches.
Series:

- **cold and warm**: a fresh Mesa shader cache, then the same cache again;
- **Cairo**: `GSK_RENDERER=cairo`, which takes Mesa out;
- **the allocator**: `GLIBC_TUNABLES` with `glibc.malloc.arena_max=2`,
  with a fixed `mmap_threshold`, and with a fixed `trim_threshold`;
- **llvmpipe's threads**: `LP_NUM_THREADS=2` and `0`;
- **a document**: the Text Editor with a 3,000-line file open;
- **maximised**: the Clocks with `window-maximized=true`.

**Where the heap goes:** `valgrind --tool=massif --threshold=0.05
--depth=40` on the Calculator, warm, for 150 s. Its frames in
`libgallium` were symbolised with `addr2line` against the debug file
`debuginfod.debian.net` serves for the library's build id
`f34ab849e878d8ffbbb15533a597ca31ebd583ec`, and the live bytes of the last
detailed snapshot summed by function, each function once per stack (the
bytes of every allocation with that function on its stack).

**The QEMU test** reads each app's unit's processes' `smaps_rollup` and
largest mappings once the app has drawn alone and the screen is still,
and, with the session idle and every app stopped, the machine's
`/proc/meminfo`, `/proc/zoneinfo`, `min_free_kbytes`, zram's `mm_stat`,
dm-bufio's allocated bytes and the tmpfs mounts (the test's budgets,
below). Until run 15 it read them as ada over SSH, `/proc/vmstat` too,
and the person's processes then held that login's own (bash, 1.4 to
3 MiB). Since run 17 it reads them as root, through the desktop machine's
one memory reader, `readout` of `acceptance/desktop_memory.rs`
(architecture review R10-2; measurement 0193's), which says every
control group and every process of the logins and the person's session
besides.

## Results

### The lab, per app (PSS, MiB, idle)

| App | default renderer, cold cache | warm cache | Cairo |
|---|---|---|---|
| atomos-calculator | 195.5 | 153.0 | 47.1 |
| atomos-text-editor | 183.4 | 147.4 | 47.9 |
| atomos-clocks | 170.6 | 142.3 | 47.2 |
| atomos-system-settings | 169.9 | 140.6 | 42.5 |
| atomos-sound-recorder | 169.6 | 145.3 | 48.1 |
| atomos-archive-manager | 165.1 | 137.0 | 43.1 |
| GNOME Calculator 48.1 | 182.2 | 132.5 | 57.1 |

Repeated warm runs of the Calculator gave 139.3, 140.5, 153.0 and 153.0:
a spread of a tenth.

The commands, on `atomos-build2`, with `T` the release programs and `S`
the settings schemas of every app compiled into one directory:

```sh
# The lab's runner, kept with the block's scratch: it starts
# `atomos-compositor --headless`, a private dbus-daemon, and the app with
# HOME, XDG_* and the bus private, LANG=C.UTF-8, the extra variables given,
# pinned by `taskset -c 0-11`; after the idle seconds it copies
# /proc/<pid>/smaps, smaps_rollup and status, and the threads' names.
lab.sh $T $S out atomos-calculator-warm atomos-calculator 10
lab.sh $T $S out atomos-calculator-cairo atomos-calculator 10 GSK_RENDERER=cairo
lab.sh $T $S out atomos-calculator-arena2 atomos-calculator 10 GLIBC_TUNABLES=glibc.malloc.arena_max=2
LAB_WRAP="valgrind --tool=massif --threshold=0.05 --depth=40 \
  --extra-debuginfo-path=$PWD/dbg --massif-out-file=calc3.massif" \
  lab.sh $T $S out calc-massif3 atomos-calculator 150
# the QEMU test, from this machine:
vm-qemu.sh ~/tcc/atomos-appmemory -- -p atomos-cli --features qemu --test qemu -- \
  a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws --nocapture
```

### What a warm app holds (the Calculator, KiB of PSS)

| What | default renderer | Cairo |
|---|---|---|
| heap | 55,912 | 7,744 |
| LLVM | 37,874 | 0 |
| anonymous (thread stacks, arenas, compiled code) | 15,452 | 3,972 |
| GTK | 8,372 | 7,476 |
| libc and the other system libraries | 8,484 | 7,600 |
| Mesa | 7,386 | 0 |
| cairo, pixman, image libraries | 6,460 | 6,512 |
| the program | 1,920 | 1,852 |
| threads | 39: 12 of llvmpipe's rasteriser, 12 of its compute pool, Mesa's cache thread, GLib's | 14 |

### Where the heap goes (massif, the Calculator, 115 MB live)

| Share | Bytes held under it |
|---|---|
| 48.5 % | `gdk_gl_context_realize` -> `dri_create_context` -> `llvmpipe_create_context`: GTK's two GL contexts |
| 26.9 % of the whole | of it, `util_blitter_cache_all_shaders`: every blit shader, made at the context's start and kept as IR (`tgsi_to_nir`) |
| 21.9 % | `st_link_shader` <- `gsk_renderer_render`: GTK's shader programs, loaded from Mesa's disk cache as IR |
| 14.5 % of the whole | of it, `pstip_create_fs_state`, `aapoint_create_fs_state`, `aaline_create_fs_state`: the draw module's clones of each fragment shader |
| 3.7 % | `st_TexImage`: textures, GTK's atlases |
| 1.8 % | `st_framebuffer_validate`: the window's buffers |

75.3 % of the heap is in Mesa's IR allocator (`ralloc_size`).

### The allocator and llvmpipe's threads (PSS, MiB, warm)

| Series | Calculator | Text Editor |
|---|---|---|
| as it is | 139.3 | 145.3 |
| `mmap_threshold` fixed | 137.4 | 135.1 |
| `trim_threshold` and `mmap_threshold` fixed | 137.3 | 135.5 |
| `arena_max=2` | 125.7 | 133.2 |
| `LP_NUM_THREADS=2` | 124.2 | 132.9 |
| `LP_NUM_THREADS=0` | 140.1 | 132.7 |
| Cairo | 47.1 | 47.7 |
| Cairo, `arena_max=2` | 46.6 | 47.0 |

### Processor time from `exec` to ten seconds idle (ticks of 10 ms)

What the app's own threads spent to start, draw and settle, from
`/proc/<pid>/stat` (user and system time), two runs each, the shader cache
warm for the default renderer; a count of the program's own work, which
the VM's load does not lengthen.

| App | default renderer | Cairo |
|---|---|---|
| atomos-calculator | 61, 54 | 31, 29 |
| atomos-text-editor | 52, 48 | 26, 26 |
| atomos-clocks | 31, 32 | 19, 18 |
| atomos-system-settings | 32, 32 | 16, 14 |
| atomos-sound-recorder | 35, 39 | 19, 22 |
| atomos-archive-manager | 33, 34 | 17, 17 |

The same runs' PSS was lower than the series above (Cairo 18 to 29 MiB,
the default renderer 88 to 157 MiB): other programs on the build VM then
mapped the same libraries, and PSS divides a shared page among all who map
it. The difference between the renderers, 95 to 109 MiB, held; the
absolute lab numbers depend on what else runs, which is why the budgets
rest on the QEMU test's own machine alone.

### A document, a maximised window (PSS, MiB)

| Series | default renderer | Cairo |
|---|---|---|
| Text Editor, empty | 147.4 | 47.9 |
| Text Editor, 3,000 lines open | 173.1 | 52.4 |
| Clocks, its size | 142.4 | 47.2 |
| Clocks, maximised | 145.6 | 51.3 |

### The QEMU test: each app idle and alone (PSS, MiB)

Run 2 on `atomos-build2`, run 3 on `atomos-build12`, runs 4 to 6 on
`atomos-build2`; run 4 stopped after the Text Editor at a breaker that
was itself wrong (bash freed its ballast), run 5 at the session's breaker
(systemd expanded the ballast's `$$`). Runs 12, 14 and 15 are of the rebase onto
38cb1c985, run 12 on `atomos-build12`, run 14 on `atomos-build2`, run 15
on `atomos-build12`; runs 17 (`atomos-build12`) and 18 (`atomos-build2`)
read through the one reader, as root. The budgets rest on the runs below;
a later run of the test is its gate, not its measurement. The budget
is the largest run plus a tenth, rounded up to 5 MiB.

| App | run 2 | run 3 | run 4 | run 6 | run 12 | run 14 | run 15 | run 17 | run 18 | median | budget |
|---|---|---|---|---|---|---|---|---|---|---|---|
| atomos-text-editor | 172.7 | 164.4 | 163.1 | 164.9 | 190.4 | 166.3 | 162.2 | 190.1 | 166.7 | 166.3 | 210 |
| atomos-calculator | 186.4 | 183.6 | -- | 184.6 | 174.6 | 174.3 | 193.0 | 179.3 | 172.9 | 181.5 | 215 |
| atomos-clocks | 158.2 | 159.5 | -- | 160.6 | 161.5 | 162.0 | 159.8 | 161.7 | 162.4 | 161.1 | 180 |
| atomos-sound-recorder | 175.8 | 161.4 | -- | 162.3 | 161.5 | 160.2 | 156.5 | 159.6 | 160.0 | 160.8 | 195 |
| atomos-archive-manager | 154.9 | 154.4 | -- | 155.4 | 157.7 | 156.5 | 154.6 | 157.7 | 157.1 | 156.0 | 175 |
| atomos-system-settings | 159.0 | 159.0 | -- | 159.1 | 160.4 | 160.7 | 158.0 | 160.7 | 158.9 | 159.1 | 180 |

The Text Editor of run 12 held 190.4 MiB (run 17: 190.1), past its first
budget of 190 MiB, where run 14 held 166.3 MiB of the same tree: its heap was
70.6 MiB against 50.6 MiB, everything else the same within 3 MiB. The
heap is where llvmpipe keeps the GL programs GTK has linked by then
(the massif table above), and how many it has linked by the time the app
is idle varies; the line had changed one line of the Text Editor's own
code (its sources in the about dialog), nothing of how it draws. The
Calculator's run 15, 193.0 MiB, the largest of its runs, moved its budget
from 210 to 215 MiB by the same rule.

Each app's largest mappings in QEMU, the Calculator's in run 2: heap
67.8 MiB, LLVM 57.9 MiB, anonymous 15.5 MiB, Mesa 10.6 MiB, GTK 8.3 MiB;
two llvmpipe threads, as the machine has two processors. Every app is
measured on its second start of the boot, after the session's own start
has filled its shader cache.

### The QEMU test: the session idle, no app (MiB)

Runs 2 to 8 are of develop b653c876f; runs 11 to 18 of the rebase onto
38cb1c985, whose machine has a sound card (HDA) for the person's sound
server and whose session runs atomos's own Secret Service. Runs 17 and 18
read as root through the one reader (Method).

| What | run 2 | run 3 | run 4 | run 5 | run 6 | run 8 | run 11 | run 12 | run 14 | run 15 | run 17 | run 18 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| in use (`MemTotal` less `MemAvailable`) | 593.9 | 592.0 | 602.4 | 594.8 | 593.4 | 609.9 | 653.5 | 622.4 | 608.5 | 601.5 | 599.7 | 602.1 |
| held (in use less the processors' free lists) | -- | -- | -- | 526.9 | 528.7 | 540.6 | 550.6 | 547.0 | 544.7 | 535.2 | 550.2 | 552.2 |
| of it, kept free by the zones' watermarks and reserves | -- | 224.0 | 224.1 | 223.9 | 224.1 | 223.4 | 225.5 | 225.8 | 225.8 | 225.7 | 225.7 | 225.5 |
| free pages on the processors' own lists | -- | -- | -- | 67.9 | 64.7 | 69.3 | 102.9 | 75.3 | 63.7 | 66.2 | 49.5 | 49.8 |
| processes' anonymous pages | 147.4 | 149.3 | 147.4 | 148.0 | 148.1 | 161.6 | 161.0 | 159.1 | 157.9 | 137.1 | 163.3 | 155.0 |
| shared memory and tmpfs | 24.1 | 24.1 | 24.2 | 24.1 | 24.1 | 24.2 | 25.2 | 25.1 | 25.2 | 25.2 | 25.1 | 25.2 |
| slab, unreclaimable | 58.9 | 58.7 | 58.9 | 59.1 | 58.8 | 59.0 | 59.8 | 59.5 | 59.6 | 59.7 | 59.8 | 59.7 |
| slab, reclaimable | 63.3 | 63.8 | 63.9 | 63.8 | 63.9 | 62.9 | 66.7 | 67.4 | 67.4 | 67.5 | 67.3 | 66.7 |
| vmalloc (kernel stacks, 2.1 to 2.5, among it) | 48.5 | 48.5 | 48.5 | 48.5 | 48.5 | 48.4 | 49.1 | 49.0 | 48.9 | 49.0 | 49.0 | 49.1 |
| page tables and per-processor areas | 4.6 | 4.6 | 4.6 | 4.6 | 4.6 | 4.6 | 4.2 | 4.1 | 4.2 | 4.1 | 4.3 | 4.4 |
| dm-bufio (dm-verity's hash blocks) | -- | -- | 3.0 | 3.0 | 3.0 | 3.0 | 3.9 | 3.9 | 3.9 | 3.9 | 3.9 | 3.9 |
| on no list and in no counter | 83.6 | 79.2 | 89.0 | 12.8 | 13.8 | 15.3 | 20.8 | 19.5 | 18.9 | 27.7 | 18.9 | 28.2 |
| the person's processes, proportional | 115.2 | 117.1 | 115.9 | 115.7 | 114.6 | 130.9 | 135.2 | 133.6 | 135.4 | 114.0 | 143.5 | 133.6 |
| of them, the compositor (softpipe) | 100.5 | 102.1 | 99.8 | 100.7 | 99.9 | 116.3 | 116.2 | 114.9 | 116.2 | 94.0 | 117.4 | 106.4 |

The runs before run 5 did not yet read the processors' free lists, so
their "on no list" holds them. Run 7 ended before it measured (bochs-drm
writes no driver into a descriptor's `fdinfo`, which the test then read
wrongly). In run 8 the compositor held 16 MiB more than in the five runs
before -- its heap, as it varies with what it has drawn on softpipe -- and
the person's processes went past their first budget of 130 MiB, which
rested on runs 2 to 6 alone. The session's budgets, over runs 2 to 8:
675 MiB in use, 145 MiB for the person's processes.

Run 11, the first of 38cb1c985, broke that gate the other way: in use was
653.5 MiB, of it 102.9 MiB on the processors' free lists (64 to 69 before),
and its breaker's 53 MiB of ballast moved "in use" by 15 MiB only -- the
ballast's pages came first from those lists, which `MemAvailable` already
counted as used. A gate on "in use" thus carried 40 MiB of the kernel's
own caching, in which no code of atomos has a part (CONTRIBUTING rule 45:
a budget is counted in what the code controls). Since run 12 the gate
holds what the machine holds, in use less the processors' free lists,
and prints "in use" beside it; with 184 MiB of ballast that figure rose by
184.3 MiB. Over runs 11 to 15 of 38cb1c985 the session's budgets are
610 MiB held (largest 550.6) and 150 MiB for the person's processes
(largest 135.4, as ada read them): the compositor sat at the top of its
range, 115 to 116 MiB, in runs 11 to 14 and at 94 MiB in run 15, and the
sound server with a sound card to serve holds 16.5 MiB (PipeWire 6,
WirePlumber 7.6, pipewire-pulse 3.1). Run 13
on `atomos-build8` ended before it measured, in the line's own check of the
manual's pages (`acceptance/help.rs`): the Sound Recorder's page's line had
not reached the serial console when the check read it; run 11 and the
runs after it passed that check on the same tree.

Runs 17 and 18 read as root, through the desktop machine's one memory
reader, and the person's processes became another sum: the test's own
login (bash, 1.4 MiB) is no longer among them, and four processes of the
person's that ada could not read now are -- her service manager (4.0 MiB)
and the `(sd-pam)` helpers of it and of her session (3.7 MiB), and atomos's
Secret Service (2.4 to 2.6 MiB), which makes itself not dumpable
(`atomos-secret-service/src/program.rs`), so that its memory is closed to
its own user. It runs in the idle session; runs 11 to 15 could not see
it. The person's processes' budget therefore rests on runs 17 and 18
alone: 160 MiB (largest 143.5, the compositor at 117.4 MiB). What the
machine holds does not depend on who reads it: 550.2 and 552.2 MiB, within
610 MiB; with 91 and 89 MiB of ballast it rose by 96.5 and 103.9 MiB.

`min_free_kbytes` is 67,584 and transparent huge pages are `always`; the
zones' high watermarks add to 99 MiB and their low ones to 82 MiB.
`MemAvailable` subtracts the high watermarks from the free memory and the
low ones from the page cache and from the reclaimable slab, about 224 MiB
here, which `free` then reports as used.

## What it means

- **The apps are as small as GNOME's**, as measurements 0103 to 0105
  found for three of them: what they hold beyond Cairo's 43 to 48 MiB is
  Mesa's software rasteriser, and GNOME's Calculator holds the same.
- **The laptop's apps draw in software although it has a GPU.** The
  compositor serves no `zwp_linux_dmabuf_v1`, so Mesa's Wayland platform
  cannot hand it a GPU's buffer and falls back to llvmpipe; the inputlag
  report saw the apps hold no DRM node. That breaks rulebook R20.1 ("GSK on
  the GPU") and R22.17 on every machine with a GPU, and it is why the
  laptop's apps are where a GPU-less VM's are. GNOME's 60 to 120 MB is
  GNOME's apps on the GPU, where none of llvmpipe's blit shaders, draw
  wrappers, LLVM or rasteriser threads exist.
- **Use makes it grow.** Every new GL program GTK links adds its IR and
  the draw module's clones of it; the laptop's apps, used for hours, hold
  more than a fresh app here (the Text Editor 304 MB, against 147 to
  173 MiB here). That growth is not measured here.
- **The allocator is no lever**: 10 to 14 MiB with llvmpipe, 1 to 2 MiB
  without it -- tuning it would tune around llvmpipe.
- **Every app at login** -- the session's stand-in for the dock, which
  starts all six and starts each again two seconds after it ends -- puts
  their sum, about 950 MiB here and 1,165 MB on the laptop, into an idle
  session.
- **"In use" overstates what is held.** What the watermarks keep free is
  counted as used by `MemAvailable` and so by `free`. GNOME on the same
  kernel has the same reserve, so a comparison by `free` stays fair; it is
  no memory a desktop can cut, and lowering it would trade the kernel's
  room for huge pages and atomic allocations for a smaller number.

## Caveats

- No GPU on any build VM, so the GPU path is not measured here: what an
  app holds on iris is estimated from what llvmpipe adds, not measured.
- The laptop's own numbers are not re-measured; the test laptop is QA's.
- 48.1 is not 51.1, the release the port follows.
- The lab's PSS divides shared library pages with whatever else on the
  build VM maps them; the series were taken minutes apart, and a later
  series (processor time, above) read up to 26 MiB less for the same app.
  Differences within one series hold; the QEMU machine has no such
  neighbours.
- A heap profile under valgrind runs the program 50 times slower; the
  shaders it compiled were the same, the timing was not, and its heap
  (115 to 131 MB live) is larger than the program's own (56 MiB of heap
  PSS), since valgrind counts what was allocated, not what is resident.
