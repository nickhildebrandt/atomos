# 0300 -- The exit from Debian: atomos builds its base from upstream releases

**Date:** 2026-12-23 · **Status:** accepted 2026-12-23 -- decided by the
owner (voice, 2026-12-23: 02:06, 02:29, 02:37, 02:41, 02:43, 02:51, 02:54,
03:53, 03:55, 04:01, 04:09, 04:13, 04:17, 04:22, 04:26, 04:39, 06:52; his direction of ~04:12: the
exit starts now, second after CI in Rust); the plan's details
drafted by the planning lane debianexit (its report of 2026-12-23), the
study withoutdebian before it. A point marked **(owner)** is the owner's
word; a point marked **(plan)** is the plan's choice, open to his veto and
changed only by an amendment of this record, never by a lane. Nothing of it
is built yet (roadmap M24) · **Supersedes:**
[0044](0044-one-debian-trixie.md) (one Debian, trixie), Q-374 (Debian
stays the source, and its kernel), Q-490 (Debian's systemd); at stage B5,
for the base, [0055](0055-packages-extracted-and-installed-by-dpkg.md)
(packages installed by dpkg) and [0064](0064-the-package-free-image.md)
(the package-free image) · **Amends:**
[0026](0026-the-accounts-debian-makes.md) (2026-12-24, M24.3: an image
laid from the recipes takes its fixed accounts from the line's
sysusers.d(5) table),
[0039](0039-linked-against-debian.md),
[0054](0054-zfs-the-one-filesystem.md),
[0056](0056-the-build-sandbox-a-central-facility.md),
[0069](0069-a-debian-package-for-debian-13.md) (a scope note: the host
command line's `.deb` stays),
[0077](0077-oracles-from-pinned-debian-packages.md),
[0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md),
[0118](0118-one-consent-for-everything-proprietary.md),
[0131](0131-multiprecision-adopted-from-rug.md), 0272 (a draft, not yet a
record: point 14), Q-045, Q-064, Q-094, Q-145, Q-277, Q-367, Q-368,
Q-371, Q-372, Q-373, Q-381, Q-390, Q-466, Q-472, Q-516 (the addendum),
Q-598; CONTRIBUTING §3, §4, §12a, §12c, §13; the identity module's
documentation (Debian's names in os-release; M24.56 carries it); amended
in M24.18's block, which carries them:
[0020](0020-jemalloc.md) (Debian's jemalloc),
[0040](0040-openssl-everywhere.md) (Debian's OpenSSL, GnuTLS),
[0114](0114-the-archive-manager-reads-archives-in-rust.md) (Debian's
libbz2 rather than its Rust port) and
[0135](0135-tar-and-zip-are-atomos-s-own.md) (Debian's zlib, libbz2 and
libzstd) · **Cites:** the owner's decisions of 02:51 to 03:55
(corecommands' record of them, 0299 when it lands: atomos's
own command-line tools, the shells, the commands an image carries), which
this record relies on and does not restate; decision 0301 (the owner,
04:39: x86-64-v3 for everything atomos builds), which point 10 cites ·
**Rows:** M24.1-M24.29,
M24.55, M24.56; the commands, M24.30-M24.54, are 0299's

## Context

Until now every atomos image is made of Debian trixie's binary packages,
installed by dpkg in a build sandbox
([0055](0055-packages-extracted-and-installed-by-dpkg.md)), and atomos's
programs link Debian's libraries so that Debian's security updates reach
them ([0039](0039-linked-against-debian.md)). The study withoutdebian
(2026-12-22/23) measured what Debian gives -- 258 security updates a year
for exactly atomos's sources, 117 of them backports -- what an own base
costs -- 130 to 340 work-days once, about 330 to 375 upstream release
events a year to rebuild and test (estimates) -- and built a prototype: the
router's image 26.8 MB instead of 198 MB, bit for bit the same on a second
build. It found one hard precondition: under the owner's rule of 2026-12-22
22:37 every fix of the base would have needed his signature. At 02:29 the
owner removed that precondition (every version signed autonomously once
every test and analysis is green), and at 02:06 he decided: "Lass uns
Debian komplett hinter uns lassen." ("Let us leave Debian behind us
completely.")

The planning lane debianexit then wrote the plan: a recipe list of 308
rows, every switch read in its version's own build file; the stages B0 to
B5 as roadmap rows M24.1 to M24.29 with M24.55 and M24.56; the amendments
of every record that assumes Debian; and the questions only the owner can
answer. Its estimate for this record's rows is 181 to 265 work-days; the
commands (0299) are estimated in their own record.

## Decision

1. **Official releases, unpatched.** **(owner, 02:06)** atomos builds its
   base itself, from each upstream project's official release, with no
   patch of its own and no hack. **(plan, archreview-r23 §10)** A
   project's own published patch files, and its maintained release branch
   pinned by signed tag or by hash, count as its official release; glibc
   publishes no point releases, so its release branch at a pinned commit is
   its release (the owner's question Q1 below confirms or vetoes this
   reading). A patch atomos writes never counts. A fix that exists only on
   a project's main branch waits for the release that carries it, or the
   feature it mends is switched off.
2. **Finished binaries only where they are really well kept and
   trustworthy.** **(owner, 02:06)** **(plan)** These are: device firmware
   and processor microcode from their makers' releases; fonts and icon
   data; the LLVM and Rust release toolchains on the build hosts (or
   StageX's full-source bootstrap, chosen by measurement, M24.5); Chromium's
   own toolchain as its project fetches it; and data such as IANA's time
   zones (compiled by the tz release's own `zic`) and IANA's root trust
   anchor. GCC and binutils are needed on the build hosts too (glibc
   requires them) and are built in the facility.
3. **Old and insecure features are left out.** **(owner, 02:06, 02:29)**
   Removed: GTK 2 and 3, CUPS, libsoup, glib-networking and libproxy where
   possible, GnuTLS and nettle (OpenSSL alone), Kerberos, LDAP, NTLM,
   FireWire, JACK, SQLite for "last login", pppd, 32-bit. Kept: OpenSSL,
   curl on OpenSSL, OpenSSH built minimal, dav1d. **No software
   catalogue:** Chromium is the one foreign desktop program an image
   carries; foreign programs run in the dev environments (point 12). zlib
   and bzip2 are their Rust ports, zlib-rs and libbz2-rs, for Rust crates
   and, through their C ABI, for C programs: one implementation at one
   version each. **(plan)** Four things stay, each held by a function no
   build switch removes, and each goes when its holder goes: SQLite for
   NSS's certificate store (Chromium); libtirpc for OpenZFS, built without
   GSS-API; libpulse, which Chromium loads for sound; and NTLM inside
   Chromium, which has no build switch for it and is turned off by policy.
   **(plan; the reading of the owner's 02:06)** A feature left out by a
   project's own build switch is **not built**; it is not a removal from
   what a component installs, and no file is deleted afterwards
   (CONTRIBUTING §12a and §12c as amended). The owner's veto of this
   reading is a one-line change of those two paragraphs.
4. **Rust ports are preferred** **(owner, 02:06)**. atomos's own
   command-line tools, the shells and the commands an image carries are
   the owner's of 02:51 to 03:55 (corecommands' record, 0299), carried by rows M24.30 to
   M24.54; this record does not restate them. So is the owner's rule of
   04:26 that every adopted program gets a name of its own, never the
   original's, its licence and notices kept (fish becomes the atomos
   Shell). **(plan)** Until 0299's
   commands replace them, the base builds the upstream programs unchanged
   as an interim (M24.19): uutils coreutils, GNU findutils, grep, sed,
   procps-ng and gzip, and util-linux's programs only where atomos's own
   code or claims still call them (no `lsblk`, `lscpu` or `lsmem`, 0299);
   the rescue shell of the
   initramfs is BusyBox built from its release (Q-094 as amended).
5. **Nothing atomos brings is compiled at the person's place.** **(owner,
   02:37, 02:41, 02:43)** The release builds everything, OpenZFS's kernel
   module included, and ships it finished beside atomos's own kernel, as
   Ubuntu ships it; shipping it so is settled, and no lawyer is involved.
   How the finished artefacts reach a machine is the study artifactformat's
   and is not decided here. **(owner, 04:22)** The `zfs` and `zpool`
   commands stay on the image, as Btrfs's tools do; that decision and the
   rest of its context (disk replacement through atomos, deviations warned
   of) are recorded with the status work (statusview's record, 0302), not here.
6. **File systems of people's media.** **(owner, 03:53, 03:55, 04:17, 05:32)**
   The kernel's drivers mount, read and write; behind atomos's `mkfs` and
   `fsck` dispatcher (0299, M24.53) stand the upstream tools e2fsprogs
   (ext2, ext3, ext4), exfatprogs and btrfs-progs (Btrfs on foreign disks
   only; atomos's own storage stays ZFS). FAT is created, labelled, checked
   and repaired by atomos's own tool in Rust on one FAT implementation
   shared with the image's ESP writer (0299, M24.52); dosfstools is not
   shipped. **NTFS comes from the kernel's ntfs3 driver alone, read
   only: atomos writes to no NTFS volume, creates none and ships no NTFS
   tool; ntfsprogs-plus is out** (04:17, replacing 03:55's "NTFS tools are
   ntfsprogs-plus"; read only by the owner's word of 05:32,
   D-20261223-0532-2, replacing 04:17's "read and write"). Apple's file
   systems stay out (03:53); no support for
   ancient file systems is compiled into the kernel (~03:55). **(plan)** No
   XFS or F2FS tools are shipped; which file systems the kernel mounts
   stays Q-636's and Q-637's. Who runs these tools on untrusted media, and
   whether "never a kernel mount" (M22.164) holds, are the owner's open
   questions (Q2 below).
7. **The kernel is atomos's.** **(owner, 04:13)** It is always the newest
   longterm series that is compatible with ZFS; now 7.3 (kernel.org's
   longterm line to October 2028, the newest series OpenZFS 2.4.5's
   `Linux-Maximum` names). **(owner)** AppArmor is in the kernel (his ask
   for the plan, the night of 2026-12-23); no 32-bit (02:29). **(plan)** Landlock, and lockdown forced to integrity; the
   blocked modules (Q-064) are not built. **Each release's signer issues an
   ephemeral module key** whose certificate is built into that release's
   kernel (`CONFIG_SYSTEM_TRUSTED_KEYS`); after the two builders of
   [0115](0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
   agree on the unsigned kernel and modules, the signer attaches detached
   signatures to every module of the release, OpenZFS's included, and
   destroys the key. No key that could load code into a running atomos
   kernel outlives its release, a module of an old release does not load
   into a new kernel, and no key is at the person's. The next longterm
   series is taken once OpenZFS's `Linux-Maximum` covers it and about
   eight weeks have passed, by the plan's intake (point 9).
8. **Every version is signed autonomously.** **(owner, 02:29)** Once both
   builders agree and every test and analysis is green, every version is
   signed -- small fixes, security fixes and large versions alike; no human
   gate, and no owner statement for a new series or a new major. The
   owner guarantees the trusted build environment, and the release key
   signs there without a button press. **(owner, 06:52)** The release key
   is a file whose security the owner looks after; no hardware token, no
   security module, no purchase (on an encrypted medium, the coordinator,
   2026-12-23). **(plan)** The release signer's policy gate stands in front
   of that key and checks, by
   itself: both builders' sums equal, both statements from two trust
   domains, the test host's signed verdict over exactly these digests, the
   version built from the line's pinned inputs with every bump traced to a
   watch or feed item, a rate limit and the revocation list. Each signature
   is logged in the release transparency log before it leaves the signer
   (M24.11). The owner's question Q6 below is settled by 06:52.
9. **From an upstream release to a signed patch version, one owner per
   step.** **(owner, 04:01:** one well-defined process for what atomos
   builds in from outside, with vulnerability search, bill of materials,
   update management, QA pipelines and the supply chain automated**; the
   plan for its form)** Every foreign source atomos builds -- a base recipe,
   an adopted or ported crate, a Cargo dependency -- declares its upstream,
   its pinned source, its licence and its upstream test in one place: the
   recipe in the build facility
   ([0056](0056-the-build-sandbox-a-central-facility.md) as amended; M24.2)
   or the crate's origin record. One watch (M24.9) reads each project's
   own release source on a timer, verifies every candidate with the
   recipe's one verifier against the pinned key, and turns it into a typed
   intake item -- take, hold, or a person's -- by **one intake function**:
   a release carrying a fix that the one severity predicate holds (in
   CISA's KEV, CVSS 9 or above, exploited, or an embargo lifted) for code
   atomos builds is taken at once, whatever upstream calls it (a point, a
   new series, a major); other releases after about seven days; where a
   project's fixes come only in new minors or majors (curl, OpenSSH,
   Unbound; Chromium follows Google's Stable channel), those are its normal
   updates; a new series of a project with maintained series (the kernel's
   longterm lines, up to OpenZFS's `Linux-Maximum`) after about eight
   weeks. These numbers were told to the owner as the plan's (~04:25), not
   decided by him. The base's advisory feed (M24.10) reads the upstream
   advisory sources through one catalogue and matches them with one
   matcher against every image at build time and every live line's bill on
   a timer; its matches feed the intake and the one advisory step (M4.82),
   which levels each finding (Q-479), takes acknowledgements of one type
   and has the one VEX writer (M4.6) write the line's VEX. The patch
   pipeline (M24.12) bumps the recipe from the item; both builders run the
   recipe graph cold (M24.4) and the signer's gate compares their sums
   (0115); stage 3 runs the tiers and the test host signs a verdict over
   those digests (M0.88); the bill (M15.69's one writer), the provenance
   and the notes are written by one describer. The release signer signs
   only a typed request whose every condition it checks itself and logs the
   leaf in the release transparency log before the signature leaves it
   (M24.11); publication (M0.88) and the waves (M9.20) carry the version
   out, the emergency profile where the item was urgent. A monitor alarms
   on any leaf without its intake item and two builder statements, and on
   any watch source or feed past its freshness lifetime. The step table
   with each step's one owner is
   [upstream sources](../build/upstream-sources.md); a second
   implementation of any step is refused at review.
10. **What atomos builds in is built for atomos.** **(owner, 04:39)** The
    processor baseline is x86-64-v3, globally, for everything atomos
    builds; older hardware is not supported (decision 0301 carries it; it
    replaces 04:01's "v3 only if measured noticeably better, else v2").
    **(plan)** The
    baseline is one value of the base's recipe resource (M24.2), read by
    every recipe and by atomos's own programs; changing it is one change.
    **(owner, 04:01; the plan's form)** What atomos builds from outside is
    optimised for atomos's use, unneeded parts out: one common build
    profile (hardened, unused sections collected) for every recipe and
    atomos's Rust release profile, each departure from it (`-O3`, LTO, PGO
    where upstream supports it, `-Os`) only on a measurement (M24.55).
11. **The system names itself atomos.** **(owner, 04:09)** os-release
    carries no Debian name; the issue file, the boot menu, `hostnamectl`
    and the user agents that read them say atomos with atomos's version
    (M24.56). This replaces the earlier choice to keep the distribution's
    names in os-release.
12. **Debian remains only in the dev environments.** **(owner, 02:29,
    04:09)** A command makes, lists and enters environments of the current
    Debian stable, started from Debian's OCI image and persistent on a data
    pool (the tool warns where it would not be), with windows, network and
    hardware; foreign programs run there, the person uses apt there, and no
    automation of atomos's runs inside. No compilers or languages are in
    an image. Also outside the product: the host command line's package for
    Debian 13 ([0069](0069-a-debian-package-for-debian-13.md) stands); and
    build hosts may run any Linux, the two builders of 0115 on different
    host distributions (the plan's choice, after archreview-r23's
    reading of 02:06: the host distribution is not the product).
13. **Code the exit makes unneeded goes with it.** **(owner, 04:09)** apt,
    the unpacking of Debian packages and their automation leave in the
    block that makes each unneeded; M24.29 removes only what remains.
    **(plan)** Until stage B5 the Debian path still builds images, so a
    record amended here keeps its code until its block or B5 removes it.
    The stages (roadmap M24): **B0** this record and the system's name;
    **B1** the recipe resource and the line machinery; **B2** the kernel,
    firmware and Mesa; **B3** the server base and the build tuning; **B4**
    the desktop with Chromium; **B5** the rest of the package path.
14. **The playback chain's draft 0272**, not yet a record, reads under this
    record "as their projects publish them, built by atomos unpatched",
    where it says "as Debian or their projects publish them", and cites
    CONTRIBUTING §3 as amended for "C libraries are Debian's own"; it lands
    so worded.

## Alternatives

- **Road A, Debian done well** (the study's recommendation under the rule
  of 22:37): cheaper (20 to 45 work-days, estimated), with Debian's security
  team and its embargo access, and 106 of 107 foreign products installed
  their makers' way. Not taken: the owner's monolith argument (what atomos
  tests is what everyone runs), newer kernels and graphics for 2026's
  hardware, less code, and the signing precondition answered at 02:29.
- **The middle way** -- atomos's own kernel, Mesa and Chromium on Debian's
  userland: the costs of both roads; not taken.
- **Buildroot's recipes translated** (the study's B3): Buildroot is
  GPL-2.0-or-later, atomos Apache-2.0. Recipes are written from upstream's
  own build files instead; permissive collections (Arch's packaging 0BSD,
  Wolfi Apache-2.0, nixpkgs MIT, Void BSD-2-Clause) may be consulted and
  are credited.
- **A persistent module-signing key** (the study's d8 strand and
  archreview-r23 §2): reproducible as well, but a key that outlives its
  release could load code into every later atomos kernel; the ephemeral
  key per release costs nothing, since every release builds its kernel.
- **A vendor-only compatibility root** (the study's B5): replaced by the
  dev environments (02:29).
- **An intake that holds every new series or major for a person:**
  refused. curl, OpenSSH, Unbound and Chromium ship their fixes only in
  releases of that kind, and it would bring back the human gate 02:29
  removed.

## Consequences

- atomos becomes the security owner of about 140 upstream builds (the
  recipe list; about 170 with the second tranche of M24.20 and M24.25,
  estimated), with about 330 to 375 upstream release events a year to
  rebuild and test (the study's estimate); the watch, the feed and the
  patch pipeline carry them, and the owner's signature is no longer the
  gate. Upkeep is estimated at 50 to 90 work-days a year, series
  transitions included.
- Every user runs exactly what atomos built and tested; every desktop app
  and atomos program moves to the new libraries (GTK 4.24, libadwaita
  1.10, GLib 2.90 end three stand-ins), and CI judges each later library
  upgrade by itself.
- Chromium carries BoringSSL inside it, a second TLS implementation beside
  OpenSSL; CONTRIBUTING §4 names it as the one exception, "the browser's
  own TLS, as its project releases it".
- The calendar: built while the build fleet exists (to 2027-02-28); the
  release key is a file (06:52), so nothing is bought for signing; a hardware
  tier needs a replacement machine after the test laptop leaves
  (2026-12-31). Series transitions are planned work: kernel 7.3 to its
  successor before October 2028, OpenSSL's next LTS, GNOME every six
  months, Mesa every quarter.
- No migration of anything ([0082](0082-no-compatibility-before-1-0.md)).

## The owner's open questions

Each with the answer the plan builds on, so another answer is a small
change (the debianexit report, part 9):

- **Q1** -- Does glibc's maintained release branch, pinned by commit, count
  as an official release? The plan: yes (point 1).
- **Q2** -- Who runs foreign C tools (mkfs, fsck, label) on untrusted
  media: udisks as root, or a confined runner per device as a named
  exception to CONTRIBUTING §15? The plan: the confined runner. M24.27 is
  held for it, with M22.164 ("never a kernel mount").
- **Q3** -- A hardware tier after the test laptop leaves: buy one 2026
  laptop for the harness of [0263](0263-the-hardware-test-harness.md)?
  The plan: yes.
- **Q5** -- The connectivity check's default endpoint, today Debian's
  `network-test.debian.org` (M21.14): the plan: the operator's, none by
  default.
- **Q7** -- WPA-Enterprise with MSCHAPv2 (eduroam): MD4 and DES kept in
  OpenSSL for wpa_supplicant alone? The plan: keep.
- **Q8** -- Old graphics hardware (Haswell and older) and pre-2015 Intel
  video decoding: left out? The plan: left out.
- **Q10** -- Chromium with H.264 and AAC: built with `proprietary_codecs`
  for the machines that consent, or never? The plan: tied to
  [0118](0118-one-consent-for-everything-proprietary.md)'s consent, one
  variant per consent value, as the media plug-ins are.
- **Q11** -- NVK, Mesa's Vulkan driver for NVIDIA: kept for NVIDIA
  machines? The plan: kept.
- **Q12** -- An exploited hole in a project atomos builds, and the project
  has released no fix yet (a patch of atomos's is excluded, point 1): the
  plan: switch the affected feature off by its build switch and ship at
  once where a switch exists, otherwise wait for the release and warn the
  machines; a fix the project publishes as a patch file is its release.
- **Q13** -- May atomos state "not affected" automatically in two more
  ways -- the kernel code is not compiled, or the recipe switched the
  feature off? The plan: yes, each with a test that proves the mapping.

Q9 of the report (Apple's file systems) was settled by the owner at
~03:58 (they stay out). Q4, whether a feature left out by a build switch reads as
"not built", is settled by the owner's 02:06 and written in point 3, with
its veto line. Q6, the signing device (a hardware security module or a
split), is settled by the owner at 06:52: the release key is a file, with
no hardware token, no security module and no purchase (point 8).

## Amendment (2026-12-24, block baseindex): a base goes forward only, and how it goes back in an emergency

A base built from the base line is dated by its signed release index: the
index's date is the newest moment a recipe of it was released, each
recipe's moment the one its project signed the release at (Q-277 as
amended; roadmap M24.7). The release signer refuses an index whose date
would fall behind the line's last index (`atomos_release_index::sign`,
`Declined::Earlier`): a base's `SOURCE_DATE_EPOCH` never goes back. The
coordinator ruled so on 2026-12-24 (baseindex's question Q1, option (a)):
a revert is a new release with the older content, never a switch that
lets the date fall.

**How a recipe goes back to an older upstream release in an emergency,**
step by step -- the way the refusal's own sentence names:

1. Pin the older release in the recipe as it was pinned before: its
   source, its signature and its `released` moment, which the one
   verifier holds to its project's signature as it did then.
2. Commit that change to atomos. atomos's own programs are a recipe of the
   line dated by their commit (the coordinator, 2026-12-24 06:00, O3), so
   this commit's moment is newer than every moment the line held.
3. Build the line from that commit: the changed recipe and atomos's own
   programs anew, the rest kept by their keys.
4. Ask the signer for the line's index (`SignIndex`) with every recipe's
   entry: its date is now the new commit's moment, ahead of the last, and
   the signer signs it; then the timestamp (`SignTimestamp`), which names
   it.
5. Publish both as any release, the emergency wave profile where the item
   was urgent (M9.20).

Nothing else is needed and no switch exists: a revert where the reverted
recipe did not hold the line's newest moment is an ordinary index already,
and one where it did is dated forward by step 2. Until atomos's own
programs are a recipe of the line (M24.4), an index whose newest moment
was the reverted recipe's is refused, and the revert waits for that recipe
or a newer release of any recipe of the line.

## Amendment (2026-12-25, the coordinator): which of linux-firmware's files a machine takes

Ruled by the coordinator on the independent review of the block
kernelfirmware (roadmap M24.15), which had built both points without
asking; recorded here as the plan's, open to the owner's veto like every
**(plan)** point of this record. Point 2's "device firmware from its
makers' releases" is read so:

1. **A family's files are the firmware names its drivers' `.modinfo`
   gives, united with what linux-firmware's `WHENCE` keeps for those
   drivers by its `Driver:` stanzas** -- not the `.modinfo` names alone,
   which the block's brief asked for ("exactly the closure of its modules'
   `firmware` fields"). The names alone leave out files that drivers ask
   for at run time by names they work out themselves. Measured on Debian's
   7.3.8 kernel and linux-firmware 20261124
   ([measurement 0365](../measurements/0365-the-firmware-a-kernel-s-drivers-ask-for.md)):
   Wi-Fi takes **297 files (158.5 MiB) by the names, 618 (521.2 MiB) with
   the stanzas**. What the smaller set would cost: of Intel's Bluetooth
   controllers (`btusb` with `btintel`), `.modinfo` names the patch files
   of the two oldest alone (`intel/ibt-11-5`, `intel/ibt-12-16`); every
   other one's (`intel/ibt-<hardware>-<firmware>.sfi`, 83 more files and
   38 links in `btusb`'s stanza) the driver works out from what the
   controller reports, so every newer controller would run without its
   patch; and `iwlwifi`, which
   names one API version of each card's firmware and loads the newest one
   the release has from its range, would find nothing on a card whose
   named version this release does not ship (133 of Wi-Fi's names are
   listed nowhere in it) and stay dark.
2. **No exclusion list.** The plan of the exit (the debianexit report,
   k §4) took over Debian's list of about twenty families it leaves out of
   its firmware packages. The selection is positive -- a file is laid only
   where a carried driver names it or its stanza keeps it, and never one
   `WHENCE` does not list -- so a family no carried driver asks for is
   absent by construction, and there is nothing left to exclude.
