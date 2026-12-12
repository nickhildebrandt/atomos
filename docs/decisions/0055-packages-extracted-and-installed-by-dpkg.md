# 0055 -- Packages fetched by atomos, installed by dpkg under subordinate ids

**Date:** 2026-12-12 · **Status:** accepted 2026-12-12, by voice (Q-372,
Q-374, Q-375); not built (M15.20-M15.23) · **Supersedes:**
[0050](0050-owners-as-data.md) · **Paragraphs:** §3, §12a, §13, §14 ("The
build sandbox"), §15's fourth and fifth exceptions

## Context

Debian's packages give files to `man`, `postgres`, `_apt` and a hundred
other accounts, and their maintainer scripts run as root: they `chown`,
switch users and call `dpkg-statoverride`. A build sandbox that maps one id
has nobody to give those files to. Decision
[0050](0050-owners-as-data.md) answered that by keeping every other owner as
data and answering the scripts' system calls for root itself, through
seccomp user notification: about 4,900 lines that follow the kernel's own
semantics for `chown`, the `stat` family, the `setuid` family, capabilities
and `execve`, with libseccomp, a list of kernel versions reviewed, and
residuals named. It made builds possible where `no_new_privs` is set.

That layer is the fragile part of the package path, not Debian: a newer
kernel's system call, a new flag, a thread that is not its process's first,
each had to be found and answered (0050 lists them). It costs 8 to 20
microseconds per `stat` on one answering thread, and it exists only so that
foreign scripts can believe they are root. The owner wants it gone, and a
mechanism in Rust that holds: a build must never break because Debian
changed, and an operator must be able to install any Debian package.

Two ways to be rid of it were weighed and rejected. Translating the
maintainer scripts into declarations, with dpkg only as an oracle, would
make atomos responsible for what every script means, and Debian's future
scripts cannot be known. A build VM with real root (debos's way) needs
`/dev/kvm` and a second boot path on every build.

## Decision

**atomos fetches and lays out the packages; dpkg installs them, for real,
in a user namespace of subordinate ids.**

- **The extractor is atomos's own.** It fetches every package the lock list
  names, verifies it against the signed index (SHA-256), keeps it in the
  content-addressed cache (Q-307) and works in parallel. It lays down what
  dpkg needs to start from and gives the order; it installs only what the
  image needs, and the image carries no apt.
- **dpkg installs**, `preinst`, unpacking, `postinst` and triggers in
  Debian's order, its database, diversions, statoverrides and conffiles
  kept by dpkg itself, because a script that runs before the files are
  unpacked needs dpkg's state as it is. Maintainer scripts run as written,
  not translated.
- **The namespace maps a range of subordinate ids** from `/etc/subuid` and
  `/etc/subgid` through `newuidmap` and `newgidmap`, as mmdebstrap, sbuild
  and Podman do. §15's exception 4 returns: the code before 0050
  (`834321b9^`) comes back, improved by what the emulation taught, and a
  build checks at its start for what it needs and names what is missing.
- **The owners emulation goes**, with every other root hack:
  `sandbox/owners/`, libseccomp, `nix`, the reviewed-kernel line, the
  residuals R1 and R3, `APT::Sandbox::User=root`. The answers of Q-304,
  Q-306 and Q-311 go with it; the kernel answers with real ids. The
  package audit against the verified .debs (Q-310) stays.
- **A lock list replaces resolution at build time** (Q-372): package,
  version, SHA-256 and the archive's state. Dependencies are resolved only
  when the list is raised; a nightly run raises it as soon as
  trixie-security has something new, and a build from a list behind the
  security archive says so loudly. `SOURCE_DATE_EPOCH` stays the date of
  trixie's `InRelease`, now at the list's archive state.
- **Debian stays the source** (Q-374).
- **Building inside a container is not required**; a build runs on the
  build machine, where subordinate ids are set up as Debian, Ubuntu (with
  atomos's AppArmor profile) and Fedora set them up.

## Alternatives

| | Why not |
| --- | --- |
| Keep the emulation (0050) | The fragile layer the owner wants gone; it follows the kernel's semantics by hand and pays for every `stat` |
| Translate maintainer scripts into declarations, dpkg as an oracle | atomos would answer for what every script means; Debian's next scripts are unknown, and a build must not break because Debian changed |
| A throwaway build VM with real root | `/dev/kvm` on every build machine, a VM booted per build, an external program on the build path (§3) |
| A build service on a side channel, to leave `no_new_privs` | Escapes a safety control by another door; not built, as 0050 already held |
| Ubuntu, or another distribution | The same scripts in the same format; no gain for this question (Q-374) |

## Consequences

- A package step needs `newuidmap`. Where a process carries
  `no_new_privs` -- an agent's session whose process tree inherits it, a
  container run with `no-new-privileges`, Kubernetes with
  `allowPrivilegeEscalation: false` -- or where `/etc/subuid` has no range,
  no package step runs: a build there succeeds only from cache hits, and
  says what is missing. This is the problem 0050 solved, accepted
  knowingly; builds run on build machines, in CI and on the Management
  Server.
- The commit tier's tests that ran under `no_new_privs` because nothing
  set-user-ID was needed need a machine with subordinate ids again.
- Images stay what Debian's install makes them: every owner, mode and
  capability from dpkg itself. The proof is the same image as the `ci`
  example's today, path for path.
- About 5,000 lines leave the engine; the extractor and the lock list come
  in. Builds lose the emulation's cost per call.
- Reversing it means writing the emulation again.
