# 0389 — The idle desktop's memory against GNOME's

**Date:** 2026-12-25
**Question:** The owner, 2026-12-22: the memory of the idle desktop after
its login must be measured against GNOME on Debian 13, which holds 700 to
800 MB, and must be at most that. Measured the same way on the same
machine, what does each hold, which are the ten largest processes of ours
and what could each lose, and how much of each side's figure is
transparent huge pages (the coordinator, 2026-12-25; block shellinimage,
its row on the idle session's memory spread, which is not on develop
yet)?
**Answer:** **At rest with no app open, ours holds half of GNOME's; as
a login leaves it today, with the ten apps the session's stand-in for the
dock opens, it holds 1.4 to 1.75 times GNOME's.** On the desktop QEMU
test's machine, every process's proportional set size at rest, the
measuring's own apart -- ours five minutes after the stand-in's apps were
stopped, GNOME's five minutes after its login, which opens none: **atomos
356.1 to 357.6 MiB** in five runs, **GNOME 48 on Debian 13 738.5 to 881.5
MiB** in three logins (738.5
and 748.9 in ordinary logins, 881.5 in its first, when its search miners
and its software centre start). `free`'s "used" (`MemTotal` less
`MemAvailable`, procps 4's) -- the figure a person reads, and likely the
owner's 700 to 800 MB -- is 687 to 718 MiB for ours and 867 to 1,043 MiB
for GNOME's on this machine. Of ours, **281 to 283 MiB is the
compositor**, and 214 to 218 MiB of that is its anonymous memory in
transparent huge pages, which the kernel's `always` collapses whole;
GNOME's processes hold 192 to 278 MiB in huge pages, 112 to 116 of it
GNOME Shell's. The claim holds ours to GNOME's least, 738 MiB. **What a
login costs today** is the figure with the apps the session's stand-in for
the dock opens at every login (decision 0239): **1,232 to 1,292 MiB, 1.4
to 1.75 times GNOME's**, past the owner's bound, until the dock (roadmap
M22.13) replaces the stand-in. Judging the desktop without them is the
coordinator's choice of reading (2026-12-25), not the owner's: the owner
is asked (roadmap M22.424).

---

## Input and hardware

- **The machine, both sides:** the desktop QEMU test's -- q35 under KVM, two
  processors (`-cpu host`), 3 GiB, QEMU's standard VGA (bochs-drm, no render
  node: both draw through Mesa's software rasterisers), on Azure build VMs
  (`atomos-build13` for ours, `atomos-build15` for GNOME's; AMD EPYC, 64
  vCPUs, Debian 13). Both run Debian's kernel 6.12 (`6.12.122+deb13-amd64`
  for GNOME's, the generic flavour; atomos's image the kernel its build
  lays), transparent huge pages `always`, defrag `madvise`,
  khugepaged's `max_ptes_none` 511 -- Debian's defaults, which no decision
  of atomos chose.
- **Ours:** this tree (develop `46b25c9926` and this block), the QEMU test
  `desktop_session::a_desktop_at_rest_holds_no_more_than_gnome_does_on_the_same_machine`,
  run [as a QEMU test is run](README.md#running-a-records-commands): the
  desktop fixture's image, its person `ada` logged in automatically at
  boot.
- **GNOME's:** Debian's pinned cloud image (`ci/cloud-machine.sh`,
  `debian-13-genericcloud-amd64-20261209-2687`), then `task-gnome-desktop`
  3.81 -- what Debian's installer lays for its "GNOME" choice, recommends
  included, 1,600 packages: GNOME Shell 48.7-0+deb13u2, GDM 48.0-2,
  gnome-session 48.0-1+deb13u1, Mesa 25.0.7-2+deb13u1, systemd 257.13 --
  and Debian's generic kernel in place of the cloud one, which has no DRM
  driver. The person `ada`, a new account, logged in by GDM's automatic
  login (`AutomaticLoginEnable`), as atomos logs its person in; GNOME's
  first-run assistant marked done, as a person's second login finds it.
  Each sample a reboot of the same disk: sample 0 the first login after
  the installation, samples 1 and 2 ordinary ones.

## Method

The same lines read both machines, as root: `desktop_memory::EVERY`, in
the lab's script word for word as it read then. Since, after the review,
it writes the five fields always in one order and a line break in a
name as `\n`, and its reader takes each field at its place, so that no
name a process gives itself is read as a size or a line; read so, every
line of both machines' kept readouts reads to the same figures -- each
wrote the fields in the kernel's order, and no name held a field's word
or a line break. For every process of `/proc` its
`smaps_rollup`'s `Pss`, `Pss_Anon`, `Pss_File`, `Pss_Shmem` and
`AnonHugePages`, its owner, its control group and its name; a kernel
thread, which maps nothing, says no `Pss` and is not counted. Beside them
`/proc/meminfo`, the huge pages' setting and khugepaged's, and the
kernel's `thp_` counters.

- **The figure:** the sum of every process's proportional set size -- a
  page several processes map is shared out among them, so each page counts
  once -- less the measuring's own: on ours root's logins, which read the
  machine, and `atomos.slice/atomos-test.slice`, the test daemon's, which
  only test images carry; on GNOME's, the lab's account `t` (its SSH
  login and its own service manager, which starts a PipeWire of its own).
  The measuring's own is 26 MiB on either side. The page cache no process
  maps is in no process's figure and is said apart, as is the kernel's own
  (slab, page tables, per-processor areas, vmalloc). Both sums are the
  hardware harness's [`account`](../../crates/atomos-hardware-harness/src/claims/memory.rs)
  with its predicate `measuring` (root's account, the test slice): the
  logins' part (under `user.slice`), the system's, the huge pages', the ten
  largest. GNOME's lab account `t` (uid 1000 there) is set apart by the
  lab's own predicate, `/user.slice/user-1000.slice/`.
- **When:** five minutes after the session started -- on GNOME's from
  GNOME Shell's start, on ours from the moment the stand-in's apps were
  stopped (below) -- and on GNOME's again at fifteen minutes, for what
  khugepaged collapses by then.
- **The stand-in's apps:** at login the atomos session starts every app of
  the kit, the stand-in for the dock that is not built yet (the Desktop
  module's "what stands in"); GNOME's login opens no app. The test reads
  ours first as it comes up, every app open, and says it unjudged; then it
  stops the apps, lets the desktop rest five minutes and reads the figure
  it judges, holding that no app ran then. That the figure without the
  apps is the one judged is the coordinator's choice (2026-12-25), so that
  both sides are read as a login without an app leaves them; the owner,
  whose measure is "after login", is asked whether it stands, and the
  figure with the apps is said beside it as what a login costs today.

The commands:

```sh
# ours, five runs (the fifth after the review, with the readout's
# fields in their places and a process named as a readout's line):
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  desktop_session::a_desktop_at_rest_holds_no_more_than_gnome_does_on_the_same_machine \
  --exact --nocapture
# GNOME's: on a build VM, in a checkout of develop, as
# bash: ci/cloud-machine.sh sourced, the pinned image checked by
# debian_13_image (fetched from DEBIAN_13_IMAGE_URL where missing), then
CLOUD_CPUS=2 CLOUD_MEMORY=3G CLOUD_DISK=40G \
  cloud_machine_boot gnome "$base" "$machine" 6600 900
# and in the guest, as its account t, every command over CLOUD_SSH:
export DEBIAN_FRONTEND=noninteractive
sudo -E apt-get -q update
sudo -E apt-get -q -y install linux-image-amd64
sudo -E apt-get -q -y install task-gnome-desktop
echo "linux-base linux-base/removing-running-kernel boolean false" | sudo debconf-set-selections
sudo -E apt-get -q -y purge $(dpkg-query -W -f '${Package}\n' 'linux-image-*cloud*')
sudo useradd -m -s /bin/bash ada
echo ada:ada-lab | sudo chpasswd
sudo -u ada -H sh -c 'install -d "$HOME/.config"'
echo yes | sudo -u ada -H sh -c 'tee "$HOME/.config/gnome-initial-setup-done"'
sudo sed -i 's/^\[daemon\]$/[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=ada/' /etc/gdm3/daemon.conf
sudo systemctl set-default graphical.target
# each sample, three times: the machine rebooted, ada's shell found
# (pgrep -u ada -x gnome-shell), its age read from /proc/<pid>/stat's
# start time and /proc/uptime, the rest of 300 s waited, then as root the
# lines of /proc/meminfo, /proc/zoneinfo's free lists, loginctl and
# desktop_memory::EVERY word for word; again 600 s later.
```

## Results

### Every process's proportional set size, the measuring's own apart (MiB)

| Machine | Run | Held | The logins' | The system's | In huge pages | Used less cache and reclaimable slab | `free`'s used (`MemTotal` - `MemAvailable`) | Page cache (`Cached` - `Shmem`) | The kernel's |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| atomos, at rest | 1 | 357.0 | 315.0 | 41.9 | 222.0 | 440.2 | 694.2 | 1,110.8 | 184.2 |
| atomos, at rest | 2 | 356.6 | 314.3 | 42.3 | 220.0 | 433.1 | 687.3 | 1,113.4 | 183.8 |
| atomos, at rest | 3 | 356.1 | 313.3 | 42.8 | 216.0 | 441.6 | 695.6 | 1,113.1 | 184.0 |
| atomos, at rest | 4 | 357.2 | 315.1 | 42.1 | 218.0 | 463.8 | 717.8 | 1,113.2 | 184.2 |
| atomos, at rest | 5 | 357.6 | 315.5 | 42.1 | 218.0 | 444.9 | 699.2 | 1,111.2 | 184.2 |
| atomos, the stand-in's ten apps open | 1 to 5 | 1,232.3 to 1,292.1 | 1,191.5 to 1,254.6 | 36.2 to 48.3 | 82 to 98 | | | | |
| GNOME, 5 min, first login | 0 | 881.5 | 676.5 | 205.0 | 278.0 | 819.4 | 1,042.7 | 666.5 | 154.0 |
| GNOME, 15 min | 0 | 841.8 | 672.5 | 169.3 | 268.0 | 781.2 | 1,004.7 | 666.7 | 153.8 |
| GNOME, 5 min | 1 | 738.5 | 561.5 | 177.1 | 208.0 | 679.1 | 915.7 | 537.7 | 152.3 |
| GNOME, 15 min | 1 | 717.9 | 563.4 | 154.5 | 194.0 | 650.6 | 887.4 | 537.9 | 152.1 |
| GNOME, 5 min | 2 | 748.9 | 558.6 | 190.3 | 214.0 | 679.4 | 901.2 | 517.2 | 145.6 |
| GNOME, 15 min | 2 | 714.2 | 559.7 | 154.6 | 192.0 | 645.2 | 867.1 | 517.4 | 145.2 |

Run 1 of ours was judged before the test daemon's slice was taken out (it
said 369.2 MiB, 12.3 of it `atomos-testd`); its row is the same readout
accounted as runs 2 and 3 were. "Used less cache and reclaimable slab" is
`MemTotal` less `MemFree`, `Buffers`, `Cached` and `SReclaimable`, the
older `free`'s "used"; procps 4, Debian 13's, says `MemTotal` less
`MemAvailable`, which also counts what the zones' watermarks keep free
(measurement 0186). The page cache column holds its mapped part too,
which the processes' figures already count. Ours has twice GNOME's page
cache: its image's files read at the start, which the kernel keeps while
nothing needs the memory.

The breaker, runs 2 and 3: 555 MiB of ballast in the person's service
manager made the desktop 912 MiB, past the row it was given then (880,
GNOME's first sample), and the test refused it. Run 4, on this tree with
the row at 738, held 357.2 MiB, and 412 MiB of ballast made it 770.2 MiB,
refused; run 5, after the review, held 357.6 MiB, 412 MiB of ballast made it
770.6 MiB, refused, and said the ten app units open after the login and
none at rest.

### Our ten largest, and what each could lose (run 2, MiB)

| Process | Held | Anonymous | Files | Huge pages | What it could lose |
| --- | --- | --- | --- | --- | --- |
| `atomos-compositor` | 282.5 | 229.0 | 53.5 | 216.0 | What huge pages add: one large anonymous region of its own (197 MiB of address space), collapsed whole by khugepaged under `always` -- shellinimage found it 86 MiB resident before and 157 MiB a minute later, about 70 MiB that `madvise` or khugepaged's `max_ptes_none` at 0 would leave out; which setting is best for memory and for frame time is the huge-page measurement of block shellinimage's row on the idle session's memory spread. And the 40 MiB of libLLVM that software drawing pages in, which a GPU does not need (M22.322) |
| `NetworkManager` | 12.1 | 2.9 | 9.2 | 0 | Little: its libraries, shared with nothing else at rest |
| `wireplumber` | 8.9 | 4.4 | 4.4 | 2.0 | Its huge page, and some of its Lua scripts' state; the sound server's 19 MiB together is within a tenth of GNOME's |
| `pipewire` | 6.5 | 3.9 | 2.6 | 2.0 | Its huge page |
| `systemd` (the machine's) | 6.2 | 4.2 | 2.0 | 0 | Nothing a desktop controls |
| `atomos-time` | 5.0 | 3.0 | 2.0 | 0 | Little; the time service's own buffers |
| `systemd` (the person's) | 4.4 | 2.6 | 1.8 | 0 | Nothing a desktop controls |
| `systemd-journald` | 4.2 | 1.5 | 1.4 | 0 | Its 1.3 MiB of shared journal files mapped |
| `systemd-udevd` | 3.8 | 2.3 | 1.5 | 0 | Its rules' cache |
| `pipewire-pulse` | 3.3 | 1.7 | 1.6 | 0 | Nothing while a PulseAudio client may come |

Everything but the compositor is 74 MiB.

### GNOME's ten largest (sample 1, 5 min, MiB)

| Process | Held | Of it in huge pages | Ours has |
| --- | --- | --- | --- |
| `gnome-shell` | 244.9 | 116.0 | the compositor, 282.5 (216.0) |
| `gnome-software` | 62.9 | 40.0 | nothing running at rest |
| `fwupd` | 29.7 | 2.0 | nothing running at rest |
| `evolution-alarm-notify` | 28.3 | 2.0 | nothing running at rest |
| `packagekitd` | 23.5 | 14.0 | nothing |
| `unattended-upgrades` | 20.5 | 4.0 | nothing: atomos updates whole images |
| `evolution-source-registry` | 18.0 | 0 | nothing |
| `localsearch-3` | 17.6 | 10.0 | nothing running at rest |
| `exim4` | 16.0 | 0 | nothing |
| `xdg-desktop-portal-gnome` | 14.5 | 2.0 | nothing running at rest |

In its first login GNOME also ran `mutter-x11-frames` (64 MiB) and
Xwayland (25 MiB), which ordinary logins started only when an X client
came.

## Conclusions

- **Without the stand-in's apps the owner's bound holds, with half of
  GNOME's to spare:** 357 MiB against 738 to 882. The claim
  (`memory-budgets.tsv`, row `idle-desktop`) holds ours to GNOME's least,
  738 MiB, each time the desktop QEMU test runs, and ballast past it is
  refused. That reading is the coordinator's choice; the owner is asked.
- **Read as `free` reads it, ours is 687 to 718 MiB used against GNOME's
  867 to 1,043** on this machine: at the lower edge of the owner's 700 to
  800 MB, and 150 to 350 MiB below GNOME on the same machine. Of our
  "used", the processes are half; the rest is the kernel's own (184 MiB)
  and what the zones' watermarks keep free (measurement 0186).
- **What a login costs today is past the bound:** the stand-in for the
  dock opens its ten apps at every login, 1,232 to 1,292 MiB, 1.4 to 1.75
  times GNOME's figures. They go when the dock (M22.13) replaces the
  stand-in, as the Desktop module's "what stands in" says. Until then the
  laptop's figure is the owner's measure only where they were closed
  first, which the claim checks by saying the app units that ran.
- **Transparent huge pages are 61 % of ours and 27 to 32 % of GNOME's.**
  The compositor alone holds 214 to 218 MiB in them at rest. Which setting is
  best for memory and for frames is the next step's measurement, for
  block shellinimage's row on the idle session's memory spread.
- **The laptop:** the hardware harness's `idle-memory` claim reads the same
  figure there, recorded for the trend until GNOME's figure on the laptop
  is measured the same way. It is the owner's measure where the session
  was logged in to afresh, the apps it opened were stopped and the
  desktop then rested five minutes (M22.424's Open); the claim says the
  app units that ran and how long the compositor had run.
