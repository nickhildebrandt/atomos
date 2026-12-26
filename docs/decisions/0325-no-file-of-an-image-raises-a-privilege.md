# 0325 -- No file of an image raises a privilege: no set-user-ID or set-group-ID bit and no file capability

**Date:** 2026-12-23 · **Status:** accepted 2026-12-23, amended 2026-12-26
([below](#amendment-2026-12-26-the-integrity-check-removed-m2469)): the owner asked
that the set-user-ID programs leave the images and that nobody be stuck
afterwards (22:41, 2026-12-22, through the dialogbriefs review); the
mechanism decided by the developer session within decisions 0055, 0270,
0279 and Q-364, block setidclear · **Amends:**
[0050](0050-owners-as-data.md) (its measured claims of set-user-ID bits),
[0055](0055-packages-extracted-and-installed-by-dpkg.md) (dpkg's modes and
statoverrides, believed less the bits), the resolution of contradiction C-4
of 2026-09-22 (an explicit setuid mode permitted), Q-311 (the report of new
set-ID bits) · **Relates:**
[0270](0270-one-password-policy-enforced-through-the-login-daemon.md)
(§4: the login daemon the one judge of a password),
[0279](0279-the-rules-and-checks-of-the-test-strategy.md) (class S),
Q-364 (elevation is `run0`), D-20261223-0818 (no right to elevate but the
project's administrators'), D-20261223-0206 (the exit's recipes) ·
**Paragraphs:** §3, §12, §15 · roadmap M4.127, M6.29 · REQ-SEC-3

## Context

A set-user-ID or set-group-ID program runs as its file's owner or group,
whoever starts it; a program with file capabilities (`security.capability`)
with those capabilities. Each is a way from an account to more than the
account, and a set-user-ID root program that verifies a password is the
way a password a fake dialog collected turns into rights
(trusteddialog §4.5, attacker review F5). The images carried Debian's,
faithfully: decision 0050's measurements compared images "set-user-ID
bits included", the sandbox applied each mode again after its `chown`
so that none was lost, and a networked test insisted every one of the
root's survived.

The inventory (dialogbriefs, strand-setuid, 2026-12-23; 582 packages of
trixie, every image's closure): on every image `su`, `mount`, `umount`,
`passwd`, `chfn`, `chsh`, `gpasswd`, `newgrp`/`sg` set-user-ID, `chage`,
`expiry`, `unix_chkpwd` set-group-ID, D-Bus's
`dbus-daemon-launch-helper` `4754 root:messagebus`; with SSH or a backup
`ssh-keysign` and `ssh-agent`; on a gateway that dials PPPoE `pppd`
`4754 root:dip`; on a desktop or a kiosk `gst-ptp-helper` with file
capabilities. Their callers on a booted image are root's -- systemd's
mounts, NetworkManager's `pppd`, the host key agent's unit, the test
daemon, the backup check's `mount` -- or `pam_unix`, which starts
`unix_chkpwd` for every account it is asked of; the login daemon reaches
the shadow file through its own group `shadow`. Nothing calls `chfn`,
`chsh`, `newgrp`, `chage`, `expiry`, `ssh-keysign` (host-based
authentication is off) or `gst-ptp-helper`; the test daemon alone called
`passwd -S`, `su -s` and `gpasswd -d`. Every service of the system bus an
image installs names its systemd unit (`SystemdService=`) but systemd's
own, which D-Bus never starts (`bus/activation.c`: it waits for systemd
to connect). No person is stuck by any of it: no account has a password
(`!`, decision 0270 §4), root is locked, no image has `sudo` or `pkexec`;
an administrator becomes root through `run0` over SSH (Q-364, block
07-authority), and a person's new password is the login daemon's
(10-loginforms).

## Decision

1. **No file of an image raises a privilege.** No file that is not a
   directory carries a set-user-ID or set-group-ID bit, and no file
   carries `security.capability`. A directory's set-group-ID bit hands
   the directory's group to what is made in it and raises nothing; it is
   kept. The list of exceptions is empty: an exception would be the
   owner's decision, recorded with its reason.
2. **One rule where a component's files are laid, not a list of files.**
   What a step's programs leave is read back off the sandbox's upper
   layer without the bits and without capabilities, and folded into the
   kept tree so, the build saying each path; layer zero, the essential
   packages laid as data, is laid by the same rule. So a Debian package
   or one of the exit's recipes (D-20261223-0206) that ships a set-ID
   file, or a maintainer script that runs `chmod u+s` or `setcap`, ships
   it without -- nobody keeps a list of Debian's set-ID files up to
   date. The integrity check holds every package's file to its `.deb`'s
   mode, a statoverride's included, less the bits: one rule for every
   package, under which a file that kept a bit is as unlike its package
   as one that lost its owner.
   *(Amended 2026-12-26: that check is removed, see below.)*
3. **A program no caller has is not unpacked.** `su`, `passwd`, `chfn`,
   `chsh`, `gpasswd`, `chage`, `expiry`, `newgrp` and `sg`,
   `ssh-keysign`, `dbus-daemon-launch-helper` and `gst-ptp-helper` are
   left out of their packages by dpkg's `path-exclude`, with their manual
   pages, shell completions and PAM services (dpkg installs a package
   without a configuration file its filter leaves out: measured with dpkg
   1.22, 2026-12-23). `unix_chkpwd` (every PAM account check runs it:
   removed, every login would fail), `mount`, `umount`,
   `ssh-agent` and `pppd` stay, without the bits.
4. **The callers moved first.** The claims that asked `passwd -S` read
   the shadow file's entry in the test daemon (`password-locked`); the
   claims that opened a login through `su -s` open it through
   `runuser -l`, whose PAM stack the memory module writes as a login's:
   Debian's opens the session through `pam_systemd` alone, without
   Debian's sessions and so without what every login has (Q-229); the
   breaker that ran `gpasswd -d` writes `/etc/group`
   itself, as the account breakers write `/etc/passwd`.
5. **Two checks of the finished image** (the engine's audit, refused, not
   warned): a file that raises a privilege, whoever put it there -- a
   security invariant of class S (decision 0279) -- and a service file of
   the system bus that names no systemd unit, but systemd's own: without
   the activation helper the bus could not start it.
6. **The configuration cannot ask for one.** The files module's `mode`,
   and a test's file's, refuse a set-user-ID or set-group-ID bit at its
   line (decision 0082: refused, never translated).

## Consequences

- Q-311's "the build report lists new setuid/setgid bits, even where
  wanted" has nothing left to list: no bit is wanted. Each one a step's
  programs set is said, path by path, as it is not carried.
- Decision 0050's measurement ("every mode the same, set-user-ID bits
  included") and 0055's "statoverrides believed" are read with this
  amendment: modes are held less the bits.
- M6.29's list of Debian programs the password stack refuses to set a
  password through is now: every set-ID program, gone; `chpasswd`, which
  is not set-ID and only root can run, is the one left for its PAM stack
  to refuse.
- A project that needs a program with more than its caller's privilege
  runs it as a service with the capabilities its unit grants
  (`AmbientCapabilities=`), never as a set-ID file.
- A layer of an OCI image read into a tree (`atomos_engine::images`) is
  held as a sandbox step hands a file back, by the same rule. A foreign
  container image a runtime takes by digest, and never lays into an
  atomos image's tree, holds what its publisher put in it.

## Alternatives not taken

- **`dpkg-statoverride` per file, written before dpkg runs.** dpkg and
  the maintainer scripts of dbus and openssh-client honour an existing
  override, so the known files would be laid without the bits. It keeps
  a list of Debian's set-ID files by name, misses a capability a
  script's `setcap` sets (fping, GStreamer), and has nothing to say for a
  recipe's files. The read-back rule covers all three with one line.
- **Keeping `gst-ptp-helper` without its capabilities**, as the brief
  of the block asked. The read-back rule takes them off anyway; the file
  left would be a program nothing on an image starts (GStreamer's PTP
  clock, which no atomos program uses), and without its capabilities it
  cannot bind the PTP ports it exists for, 319 and 320, below 1024. Left
  out whole, as the other programs no caller has: a departure from the
  brief's wording, the developer session's choice, reported to the
  coordinator.
- **Keeping the activation helper without its bit.** It would be a file
  that can do nothing: D-Bus runs it as `messagebus`, and without the bit
  it cannot become the service's user. The audit's check of the bus's
  services says at build time what the helper's absence would say at the
  first activation.

## Amendment 2026-12-26: the integrity check removed (M24.69)

The integrity check point 2 names -- each file a package installed held to
its `.deb`'s header, less the bits -- is removed with its module
(`atomos_engine::integrity`). No build had run it since 2026-12-07, and it
goes ahead of the package path, which leaves at stage B5 (M24.29); the
owner, 2026-12-24: D-20261224-0207, what the bootstrapped environment makes
needless is removed; D-20261224-0210, no work on what is on its way out.
The rule itself is unchanged: every file is laid without the bits
where it is laid, layer zero included, and the finished image's audit
refuses a file that carries one, whoever put it there.
