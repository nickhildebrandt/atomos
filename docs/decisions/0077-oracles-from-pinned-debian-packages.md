# 0077 -- Oracles from pinned Debian packages, laid over the machine's own

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
builder, as
the answer to the review of roadmap M5.4 · **Paragraphs:** §3, §7, §12a,
§13 · **Amended by:** [0300](0300-the-exit-from-debian.md) (2026-12-23: an
oracle that must match the image comes from atomos's own build of the
component)

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06): an oracle whose version has to be the
> image's -- this record's own reason -- is taken from atomos's own build
> of that component at the version the image ships, once the component is
> a recipe (stages B2 to B4 of roadmap M24); an oracle that need not match
> the image is any pinned tool of the build host, Debian 13's packages
> among them. `ci/oracles/packages.lock` keeps only those host tools once
> the image's components come from recipes.

> **Amended 2026-12-27** (block routerplainwall, roadmap M4.215; the
> coordinator's ruling on its review's first finding): the environment
> carries the accounts and groups its packages make, as an image that
> installs them has them -- Unbound's, which the router's ruleset names by
> `meta skuid`, and nft refuses to load a rule naming an account no
> `/etc/passwd` line has. The lay step writes them from decision 0026's
> table of the packages' accounts, for the packages the list pins, into
> the environment's `accounts` directory, ids given as `adduser --system`
> gives them; the directory is named by the digest of the list and of
> decision 0026's tables. They are added after the machine's own
> accounts in the namespace, not laid over them: an overlay lays a file
> whole, and an `/etc/passwd` of the environment's would take the person
> who runs the test out of it.

## Context

An oracle test asks a real program about what atomos writes for it:
`unbound-checkconf` about Unbound's configuration, `kea-dhcp4 -t` about
Kea's, a running Unbound about its answers. The first build of M5.4 had
`ci/host-setup.sh` install `unbound`, `kea-dhcp4-server` and
`bind9-dnsutils` on the machine that runs the tests, and the stage skipped
where they were missing.

That is wrong three ways. Debian's packages start their daemons at once, so
the developer's machine would run a resolver and a DHCP server it never
asked for. The program asked is whatever version that machine has, not the
one an image installs, so an oracle can pass against a program no image
runs. And a stage that skips where a tool is missing proves nothing on that
machine.

## Decision

**The programs an oracle asks are Debian's packages, pinned in a lock list
of their own, fetched and held to their SHA-256, unpacked into the target
directory, and laid over `/usr` and `/etc` in a user and mount namespace of
the test's own. Nothing is installed on the machine, and the stage fails
where they cannot be had.**

- **Pinned** (`cargo xtask oracles pin`): the packages
  `ci/oracles/packages` names are resolved as the build facility resolves
  an environment (`atomos_engine::resolve::environment`): Debian's
  essential and required packages with the named ones and what they need,
  from indexes the archive's signature holds. The result is
  `ci/oracles/packages.lock`, in the lock-list format of every project:
  the archive's state, and each package by version, SHA-256, size and
  address.
- **Laid out** (`cargo xtask oracles lay`): each package fetched from the
  archive, or from snapshot.debian.org at the list's state once the archive
  has moved on, held to its size and SHA-256, and unpacked by the engine's
  own extractor into `target/oracles/<digest of the list and of decision
  0026's tables>`. No maintainer script runs -- the one alternative a
  claim runs by name, `awk`, is made as mawk's script makes it (the last
  bullet), and the accounts and groups the packages make are written
  from decision 0026's table into the environment's `accounts` -- nothing
  is set-user-ID, and an unchanged list is laid out once. Everything is the engine's -- the upstream signature check, the
  resolver, the snapshot lookup, the extractor -- so no program is run for
  it (§3).
- **Laid over** (`atomos_testkit::oracle::laid_over`): a test runs its
  script in `unshare --user --map-root-user --mount`, with the pinned `usr`
  and `etc` as overlay lower layers above the machine's, and the
  environment's accounts and groups added after the machine's own
  `/etc/passwd` and `/etc/group`. The program a test starts is the image's
  version; the kernel, the test's own files and the machine's other
  programs are as they were.
- **Stage 2** (`ci/run-all.sh`): an oracle group marked `pinned` lays the
  list out first, fails where that fails, checks each tool in the pinned
  root, and hands the root to the tests as `ATOMOS_ORACLES`. A test whose
  variable is missing fails, naming the task that lays it out.
- **Reusable**: another oracle names its packages in `ci/oracles/packages`,
  pins again, and marks its group `pinned`.

## Alternatives

- **Installed on the host** (the first build): see Context.
- **A container image of Debian** with the packages installed: a second
  source of truth for versions, podman on every machine that tests, and the
  image's own maintainer scripts and daemons.
- **The build facility's sandbox**: builds a whole root with dpkg for each
  run, slower by minutes, for programs that need no configuration of
  Debian's.
- **Downloading with apt**: apt on the host, its own state and keyring, and
  a second resolver whose choices could differ from the engine's.

## Consequences

- About 200 MB in the target directory per lock list, laid out in seconds
  from a warm cache of the archive's files (1.3 GB since 2026-12-24, as
  the last bullet says).
- The lock list moves with Debian's point releases only when `pin` is run;
  a moved archive falls back to snapshot.debian.org, so an old list stays
  reproducible.
- Unprivileged user namespaces are required, as stage 2 already needs them
  for the sandbox.
- NetworkManager and nmcli joined on 2026-12-18, for the first reason
  above in a new form: on Azure, Debian's `waagent` package conflicts with
  `network-manager`, so installing the oracle on a build machine removed
  its VM agent and the security extensions the agent manages. A program a
  package installs is the machine's business, never the tests'.
- GNU tar, gzip, xz and Info-ZIP's unzip joined on 2026-12-18, the
  Archive Manager's oracles (decision 0114), for the second and third
  reasons above: the first build asked the machine's by bare name and had
  `ci/host-setup.sh` install `unzip`, so the version asked was the
  machine's, and a build machine that had it hid a pin that was missing.
  `tar` and `gzip` are essential and in the environment anyway; they are
  named because the oracle asks them.
- Every other program of an image the oracles asked of the build machine
  joined on 2026-12-24 (roadmap M0.246), for the second reason above: each
  was asked at whatever version that machine had. The list was derived
  from the oracle groups' own tools, each mapped to its Debian package,
  and every package an image installs moved: systemd (journald and
  journalctl, systemd-analyze, the manager's test mode, systemd-tmpfiles,
  systemd-escape, varlinkctl, busctl, systemd-creds, systemd-measure),
  udev's link files and systemd-boot-efi's stub, tpm2-tools, OpenSSH's
  client and server, kmod, WireGuard's tools and ping,
  ca-certificates, the console's keymap tools, Chromium, GLib's gdbus and
  gsettings over dconf, cryptsetup's veritysetup, Python with the GLib and
  Pango the Text Editor's reference calls, and what the essential set
  holds -- the shells and the tools an image's claims run, OpenSSL, the C
  library's locales and host ID, tzdata, base-files' release and
  base-passwd's lists. What reads and writes another system's disks moved
  with them, by the owner's word of 2026-12-23: dosfstools, which no image
  ships, mtools, fdisk's sfdisk and partx, and btrfs-progs. The claims an
  image's updates make -- the rollback floor's, the boot entry started and
  a firmware variable read whole -- and every claim's shell and tools are
  the image's too. Each package an oracle asks is named in
  `ci/oracles/packages`, though another named one pulls it in today, so
  that a pin that loses the dependency fails where the list says why. A
  test asks one through `atomos_testkit::run::pinned` (`pinned_orphanless`
  for a daemon it keeps, `oracle::words` for a command line it hands on):
  the program run in a user and mount namespace with the environment laid
  over the machine's, as the person who runs the test -- mapped back in a
  user namespace of its own beneath the one that mounts, since systemd's
  test mode refuses to run as root -- and refused where the environment
  does not hold it, so that the machine's can never be asked in its place;
  `oracle::path` names a file or a directory of it a test reads rather
  than runs. Each package a program or a file of which says its version is
  held to the version the lock list pins, and each file that says none to
  be the environment's by its bytes
  (`the_pinned_programs_report_the_versions_the_lock_list_pins`). The
  machine keeps what no image runs: the tools a test builds its world with
  (`unshare`, `nsenter`, `timeout`, `mount`, and the Python scripts that
  drive a test), stand-ins for hardware and firmware (swtpm, efibootdump,
  sbverify, qemu-img), other systems' tools (a device's wg-quick, BIND's
  tools and socat for a provider, a prober's curl and nmap, sqv and gpgv
  for apt), references for programs atomos replaced (GNOME Calculator,
  Jinja2, protoc, squashfs-tools, mandoc), and build tools (msgfmt, GLib's
  compilers, clang, readelf). The environment is laid out without
  maintainer scripts but for the one alternative a claim runs by its name:
  `awk`, linked through `/etc/alternatives` to the environment's mawk, as
  mawk's own script links it. One of an image's files stays the machine's,
  as the environment has no package database: fontconfig's maintainer
  script, which a claim reads from dpkg's own directory. The environment
  grew from 267 packages and 158 MiB of packages to 418 and 330 MiB, laid
  out in 24 s into 1.3 GB on a build VM; Chromium is 118 MiB of it.
