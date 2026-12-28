# 0082 — How long a step takes

**Date:** 2026-12-06
**Question:** Every step of a build is to declare its own time limit
(decision 0051, Q-303), neither too tight nor too loose. How long do the
steps take, so that each limit rests on a measurement?
**Answer:** **Configuration written in the build's own process takes under
a millisecond; a step that installs packages takes 2 to 17 seconds.** The
slowest is the kernel with its microcode, 13.9 and 17.0 seconds. Sized as
five times the slowest run, rounded up, never under 30 seconds, that gives
two limits for the modules' steps -- 30 seconds and 2 minutes -- and a
per-package allowance on top for the steps that install many, still to be
calibrated.

---

## Method

Fresh builds (`--fresh`, every step done again) of two of the examples, on
the reference machine (16 cores, 60 GiB), with `-v`, whose log says how long
each step ran (`run.rs`). A merge tier ran on the same machine meanwhile, so
the times are those of a loaded host -- higher than on an idle one, which is
the side a limit should err on.

- `examples/ci`, machine `runner`: three builds.
- `examples/office`, machine `gw01`: one build.
- The minimal GNOME of [0081](0081-a-minimal-gnome.md): 761 packages,
  1,320 MiB installed, the whole build 2 min 27 s with nothing cached.

## Results

| Step | Slowest |
| --- | --- |
| Install Linux kernel and microcode | 17.0 s |
| Configure time synchronisation over NTS (chrony) | 11.9 s |
| Install NetworkManager to manage the interfaces, and pppd to dial | 7.8 s |
| Install packages: busybox, tcpdump, vim | 5.4 s |
| Set keyboard layout | 5.2 s |
| Install manual page viewer (man-db) | 4.9 s |
| Configure DNS forwarding (dnsmasq) | 4.8 s |
| Install OpenSSH server | 4.3 s |
| Set system locale: de_DE.UTF-8 | 4.0 s |
| Configure firewall (nftables) | 4.0 s |
| Every other step that installs packages | 1.3–3.8 s |
| Every step that writes configuration only | under 1 ms |

## Limits

- **Configuration written in the build's own process:** 30 seconds, the
  floor.
- **A step that installs packages:** 2 minutes besides what its packages
  add -- five times 17.0 seconds is 85, rounded up.
- **Container images baked in** (10 minutes) and **an app built by its own
  toolchain** (30 minutes, a module that goes, M1.6) were not in these
  builds; their limits are first estimates and are measured with the
  acceptance tests that build them.
- **The build's own phases** (`progress.rs`, `limits`): five times the
  slowest measured, never under 30 seconds -- and where a phase downloads,
  at least its bytes at one mebibyte a second, so that a slow line is not a
  hang. A phase that fetches is allowed one request lost on the way
  besides, 71 seconds, which the fetcher waits out and asks again before
  the phase's limit ends the build ([below](#a-request-lost-on-the-way),
  2026-12-24). The desktop's sizes (0081: 1,320 MiB installed, 449 MiB packed, a
  492 MiB disk) are what the size-bound phases are sized for; their times
  are measured with it next.

| Phase | Slowest (gw01, ci) | What bounds it | Limit |
| --- | --- | --- | --- |
| Check build sandbox | 0.0 s | one sandbox started | 30 s |
| Fetch base image | 2.3 s | about 30 MiB downloaded | 2 min |
| Ask what each container image names | -- | one manifest each | 1 min |
| Verify signed Debian archive release | 0.1 s | a few hundred KiB | 30 s + 71 s |
| Read package indexes | 2.1 s | about 10 MiB downloaded, 56 MiB read | 2 min + 71 s |
| Fetch rescue shell | 0.1 s | one package of about 1 MiB | 30 s + 71 s |
| Extract kernel for boot image | 0.0 s | | 30 s |
| Install the vault | -- | a few files | 30 s |
| Build the image's caches | 3.2 s, 3.4 s (the desktop, 2026-12-24) | the seven cache builders over the finished tree (CONTRIBUTING §15.18): the desktop's fonts, icons, schemas, types, loaders and libraries; since 2026-12-25 (cachesonce, M15.102) the stage follows *Remove package tooling* and makes the journal's catalogue and the stamps after the builders, and since 2026-12-27 the builders are six, the types written by atomos-mime in the same phase (decision 0393), neither measured again here; since 2026-12-27 (D-20261227-1526-2) the builders are nine, `systemd-hwdb` and `journalctl` among them, and the catalogue is `journalctl`'s: 4.0 s and 4.0 s for the desktop built twice (atomos-build21), as before them (4.0 s and 4.0 s on develop, atomos-build2), and 1.2 s and 1.0 s for the flagship built twice (0.9 s and 0.9 s before) | 30 s |
| Audit root filesystem | 0.0 s | every path read | 1 min |
| Record installed packages | 0.0 s | the package database | 30 s |
| Compress root filesystem | 3.4 s | the tree: 449 MiB packed for the desktop | 5 min |
| Assemble initramfs and UKI | 0.9 s | the UKI: 491 MiB for the desktop | 2 min |
| Write each output | 0.2 s | a disk of the image's size | 2 min |

- **The per-package allowance** for a step that installs many packages
  (`watchdog::allowance`): what the step fetches at a mebibyte a second,
  and what it unpacks at 600 ms a mebibyte -- five times what the desktop
  below took. The packages and their sizes are the closure the archive's
  index gives for the names the step installs (`Catalogue::weight`), each
  package counted at the first step that installs it.

  **2026-12-27:** the fetching left the allowance ([measurement
  0452](0452-the-packages-on-a-slow-line.md), M15.139). A step's limit
  counts its unpacking at 600 ms a mebibyte alone; its wait for its
  packages stands its clock, but for a silence past the longest its
  fetcher goes without a byte and still fetches. The mebibyte a second
  above held no line under 8 Mbit/s: the stage ended a build whose
  packages still came.

## The desktop

The minimal GNOME of 0081 (list A) as a project of its own, built with
`--fresh` twice: once without limits, once with them.

| | Without limits | With limits |
| --- | ---: | ---: |
| The build | 222 s | 187 s |
| Read package indexes | 2.0 s | 1.3 s (the table now with sizes and dependencies) |
| The step that installs the desktop | 2 min 32 s | 2 min 08 s |
| Its packages, by the index | 602 fetched | 596 |
| Fetched | 259 MiB, in 23 s | 260 MiB |
| Unpacked | 1,096 MiB | 1,094 MiB |
| Its limit | -- | 2 min + 918 s = 17 min 18 s |
| Compress root filesystem | 15.4 s | 10.3 s |
| Assemble initramfs and UKI | 2.2 s | 0.1 s |

Of the step's 153 seconds, 23 went to fetching; the other 130 planned,
unpacked and configured 1,096 MiB: 119 ms a mebibyte, five times which is
the allowance's 600. A warm build reads the kept index table in 0.1 s.

## A request lost on the way

**Date:** 2026-12-24. An effect run (21 QEMU tests at once on a build VM)
ended one build at "Verify signed Debian archive release" after its limit
of 30 s; the same phase took 0.1 s in the run's other builds. The phase
asks Debian's archive for three release files at once and checks each
against the module's keyring.

| Where | Runs | Slowest | Median |
| --- | ---: | ---: | ---: |
| The phase in the effect runs' builds, as each said | 259 | 0.8 s | 0.1 s |
| Its work alone on a build VM: the three files fetched, read and verified | 50 | 57 ms | about 20 ms |
| The same, 24 at once, with 128 processes on the 64 cores, eight writers with fsync and 21 others fetching from the archive | 600 | 280 ms | 77 ms |

Load slows the work threefold and leaves it a hundred times short of the
limit: what took 30 seconds was a wait, not work -- a request to the
archive the network lost (whether its name, its connection or its answer,
the run kept no trace of). The fetcher waits for such a request as long as
its client lets it -- the name looked up (20 s), the connection made and
the request sent (10 s each), the answer begun (30 s) -- and asks again
after a pause (1 s): 71 seconds
(`atomos_oci::fetch::Settings::unanswered`). A phase limited to less ends
the build at that wait, before the fetcher's second request could have
brought the file. Each phase that fetches (`progress.rs`, `Kind::Fetch`)
is therefore allowed those 71 seconds besides its own work: the release
files 30 s + 71 s, the indexes 2 min + 71 s, the rescue shell 30 s + 71 s,
the pinned downloads theirs + 71 s. A build of atomos's own programs
(`programs::STAGES`) gives the release files 5 minutes already.
