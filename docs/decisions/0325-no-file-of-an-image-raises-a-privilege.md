# 0325 -- No file of an image raises a privilege: no set-user-ID or set-group-ID bit and no file capability

**Date:** 2026-12-23 · **Status:** accepted 2026-12-23, amended 2026-12-26
([below](#amendment-2026-12-26-the-integrity-check-removed-m2469)) and
2026-12-30
([below](#amendment-2026-12-30-a-persons-user-namespace-is-mapped-by-a-service-m3306)): the owner asked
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
**Paragraphs:** §3, §12, §15 · roadmap M4.127, M6.29, M3.306 · REQ-SEC-3, REQ-ENV-30, REQ-ENV-40 to REQ-ENV-42, REQ-ENV-44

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

## Amendment 2026-12-30: a person's user namespace is mapped by a service (M3.306)

Shadow's `newuidmap` and `newgidmap`, which point 3 did not name because
no image carried them, were laid by Debian's `uidmap` as a developer's
package (the workflow suite, M4.79). Read back without their bit by point
2, they failed with `EPERM`: the kernel writes a map of more than the
writer's own id only for a writer that holds `CAP_SETUID` (`CAP_SETGID`
for a groups map) in the namespace's parent and whose effective id owns
the namespace (user_namespaces(7); `new_idmap_permitted` and `map_write`
in `kernel/user_namespace.c`; measured 2026-12-27, study subordinateids
§2). As the Consequences already say, such a program is a service
(written by the block idmap within the coordinator's brief M3.306, from
the study's draft):

7. **A user namespace of more than one id is mapped by the privileged
   service of [decision 0298](0298-development-environments.md) §6**,
   `atomos-idmap`, never by a set-ID or file-capability program.
   - **How it runs:** a system socket with `Accept=yes`, one instance per
     connection, which answers one Varlink call,
     `de.ts13.atomos.IdMap.Map`, and ends. The instance runs under an
     account of its own with `CAP_SETUID` and `CAP_SETGID` alone, ambient
     and bounding (no root, no `CAP_DAC_OVERRIDE`, no `CAP_SYS_ADMIN`),
     `NoNewPrivileges=yes`, no network and no address family, and its
     unit's AppArmor profile enforced. Before it reads the request it
     confines itself to its caller: a seccomp allow-list with argument
     conditions -- `setresuid(-1, <caller's uid>, -1)` and
     `setresgid(-1, <caller's gid>, -1)` and no other change of an id;
     `setuid`, `setreuid`, `setfsuid`, `setfsgid`, `setgroups`, `capset`,
     `execve`, `socket` and `connect` refused. No Landlock domain: one
     lets its process trace -- and see under `ProtectProc=invisible` --
     only processes of its own domain, and the caller's is in none; what
     it opens is its unit's walls' and its `AppArmor` profile's to bound.
     The profile grants `capability sys_ptrace` and `capability
     sys_admin`; the unit's bounding set holds neither, so the kernel
     gives them only in the caller's own namespaces, where it grants
     their owner (user_namespaces(7)).
     So once confined it can take no id but its caller's, and executes
     nothing.
   - **What it maps:** the caller is the peer's credentials, never uid 0,
     and a person with a range. The process is named by a pidfd the
     caller passes, checked to be one and alive after its `/proc/<pid>`
     is opened. Every one of its uids (gids) is the caller's; its user
     namespace is owned by the caller and is a direct child of the
     machine's first one -- told by its namespace file's inode,
     `PROC_USER_INIT_INO`, on the namespace file system, since
     `ProtectProc=invisible` hides `/proc/1` from the instance -- and has
     no map of that kind yet. Each extent is non-empty and overlaps no
     other, and maps outside either the caller's own id alone or ids of
     the range `/etc/subuid` (`/etc/subgid`) records for them, never host
     id 0. A groups map that maps no id of the range is written after
     `setgroups` is set to `deny` (CVE-2018-7169: a namespace that may
     call `setgroups` could drop a group that denies its owner access).
     The map is written in one `write(2)` as the caller's effective ids.
   - **What an error of it costs:** the judgement is equivalent to root.
     A process whose namespace maps ids it was not given may own, read
     and write every file those ids own, so a fault in it -- an extent
     admitted outside the range, a namespace of another user, a nested
     one -- is a way to another account's files. It is therefore pure,
     tested over every partition and boundary and by a property (an
     accepted map is injective, its own id plus the range, never 0), its
     request reader fuzzed, and attacked as a security invariant of class
     S on a booted image.
   - **The range's record:** the files' lines, read by
     `atomos_accounts::subid` as `newuidmap` reads them, the owner's name
     taken from `/etc/passwd` without NSS. A `subid:` source of
     `/etc/nsswitch.conf` that names a library (SSSD's `libsubid_sss.so`)
     is refused: the instance reaches no socket and loads no library. The
     build derives each person's block from their name and refuses two
     persons on one block, naming both, as it refuses two accounts with
     one id ([Q-125](../QUESTIONS.md#settled), amended 2026-12-24): a
     block given to the next person would move whenever a person was
     declared or removed.
   - **The client:** `/usr/bin/newuidmap` and `/usr/bin/newgidmap` are
     atomos's client of it, `atomos-newuidmap` and `atomos-newgidmap`,
     with no bit and no capability. They read newuidmap(1)'s arguments --
     the process's number and triples of extents; shadow's `fd:N` form is
     refused --, open the process's pidfd themselves and pass it, and say
     a refusal as `newuidmap: <why>` on standard error, an entry of the
     journal's catalogue (`map-not-written`) as every atomos program says
     its last word, with status 1.
     Every tool that executes them -- util-linux's `unshare --map-auto`,
     the engine's sandbox laying a Debian environment, a person's
     container tool in their terminal -- is served unchanged, also under
     `no_new_privs`, where a set-ID program never was. Inside a
     development environment the person is already root over their range
     and needs no client; an application's confinement does not reach the
     socket.
   - **What leaves:** shadow's `newuidmap` and `newgidmap` and Debian's
     `uidmap` are not laid; a configuration that declares the package
     `uidmap` is refused at its line, naming this amendment. The list of
     exceptions stays empty.

**Not taken:**

- an exception for the set-ID `newuidmap`: a root program parsing its
  caller's input, the class this decision exists against;
- file capabilities on it: point 1, and ignored under `no_new_privs`;
- systemd-nsresourced: transient ranges of its own choosing, and a BPF
  policy that refuses the lasting files a container keeps;
- one id only: dpkg and every multi-owner image fail;
- environments alone: Q-575's terminal, and the environment's own map
  needs the same writer.

**A burst of connections:** one person can delay another person's map:
connections they make and close unasked wait in the socket's backlog,
which systemd's poll limit of an accepting socket drains at about 75 a
second -- 2,000 of them held another person's map past the client's
patience of 10 s ([measurement
0575](../measurements/0575-what-the-map-service-s-walls-ask-of-the-kernel.md)).
The socket stays active, no instance is left behind, and the person is
served once the burst is drained; bounding the delay is roadmap M3.395, a
condition of 1.0.

**A directory's person:** a person whose range a directory gives through
SSSD (`subid: sss`) is refused, naming the source: SSSD's socket and
library would widen the instance past its walls. A directory person's
range comes with atomos Identity
([0280](0280-atomos-identity-written-new-from-the-standards.md)), which
carries it. What the service would ask for it is missing:
`atomos-user-database`, one source of a person's name and range read
without NSS; until it is there, the instance reads `/etc/subuid` and
`/etc/subgid` alone and the caller's name from `/etc/passwd`.
