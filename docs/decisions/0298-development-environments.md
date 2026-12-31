# 0298 -- Development environments: a bare Debian stable userland per person, root by the id map, run by the system manager

**Date:** 2026-12-24 · **Status:** accepted (the owner's decisions of
2026-12-23, 02:29 to 08:28, and of 2026-12-24, 02:05, each named where it
is used; written by the block envrecord, roadmap M3.200), amended
2026-12-30
([below](#amendment-2026-12-30-the-map-for-every-process-of-the-person-the-range-from-the-account-record-step-0-answered-m3306))
· **Paragraphs:**
§3, §5, §12, §15 · **Amends:**
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md) (a
subject kind), [0227](0227-the-portal-front-end-is-atomos-s-own.md) (a
caller kind), [0238](0238-apps-are-launched-by-d-bus-activation.md) (an
environment's exports) · **Builds on:**
[0216](0216-a-peer-s-identity-by-its-pidfd.md),
[0055](0055-packages-extracted-and-installed-by-dpkg.md),
[0311](0311-no-plugins-and-no-webassembly.md) ·
[Q-649](../QUESTIONS.md#settled), [Q-301](../QUESTIONS.md#settled),
[Q-595](../QUESTIONS.md#settled), [Q-267](../QUESTIONS.md#settled) ·
roadmap M3.200 to M3.205, M3.306, M22.245 to M22.249, M22.252 · the requirements
`REQ-ENV-1` to `REQ-ENV-35` and `REQ-ENV-40` to `REQ-ENV-44` ([the
specification](../specification/environments.md)) · research `devenvs`,
`devenvsrevise` and `envbriefsfinal` (2026-12-23)

## Context

An atomos image carries no compiler and no language runtime, and atomos
does not support programs a person installs into the system itself: the
image is signed and verified, and nobody changes it in place. The owner
decided where a person's development and their foreign programs go
instead:

- **A command makes, lists and enters environments of the current Debian
  stable**, with apt, windows, network and hardware; no compilers or
  languages in the image; foreign desktop programs run there (Nick,
  2026-12-23 02:29, D-20261223-0229-2).
- **An environment persists on a data pool**, and the tool warns where it
  does not; none of atomos's apt automation runs inside -- the person uses
  apt (Nick, 2026-12-23 04:09, D-20261223-0409). Its start from Debian's
  OCI image, decided then, is replaced (below).
- **An environment's listeners are reachable from other devices by
  default, in every network**; loopback stays loopback, and only the
  environment's own listeners are opened (Nick, 2026-12-23 06:40,
  D-20261223-0640-4).
- **Inside one is root automatically, through the id mapping, without
  administrative rights on the machine**; environments are a command-line
  tool of their own that a project can put into any image, embedded ones
  too; a running service only if tools alone do not do (Nick, 2026-12-23
  06:52, D-20261223-0652).
- **Things that do not depend on each other are put together freely**, as
  long as it makes no extra work or trouble for atomos (Nick, 2026-12-23
  06:52, D-20261223-0652-5).
- **The environments' command gets the narrow exception** of CONTRIBUTING
  §3 and §15.16 to start the person's programs; there is no setting by
  which a project forbids environments -- a project includes the
  component or not (Nick, 2026-12-23 06:52, D-20261223-0652-6).
- **atomos does not officially support foreign programs in the system
  itself**: development environments are the recommended way, on servers
  containers and virtual machines, and the documentation says so (Nick,
  2026-12-23 06:53, D-20261223-0653-3; Q-649, decision 0311).
- **systemd, properly**, the newest stable version; a person's session
  lives in the person's user slice (Nick, 2026-12-23 07:20, D-20261223-0720
  and D-20261223-0720-3); **no per-person service manager** and no
  per-person background services of the person's own making
  (Nick, 2026-12-23 08:02 and 08:22, D-20261223-0802 and D-20261223-0822).
- **No emergency environment with further tools on servers and routers**
  (Nick, 2026-12-23 07:51, D-20261223-0751-2); **no sudo in the product**,
  becoming root is run0 for project administrators, people work in
  development environments (Nick, 2026-12-23 08:18, D-20261223-0818);
  **nothing is built on a server/desktop distinction** (Nick, 2026-12-23
  08:28, D-20261223-0828).
- **Environments ship as bare as possible**, nothing customised; the code
  that alters a Debian OCI image goes (Nick, 2026-12-23 08:22,
  D-20261223-0822-2).
- **Their start is atomos's own bootstrapper of Debian stable**, in place
  of the OCI image -- one bootstrapper in Rust, on the existing code and
  the central store -- and bare as before (Nick, 2026-12-24 02:05,
  D-20261224-0205; 02:07, D-20261224-0207).

**What the kernel allows** decides the shape. An unprivileged process may
write only a one-line map of its own id into a user namespace it created
(user_namespaces(7)). A Debian userland needs more than one id: in a
one-id namespace dpkg fails with `error setting ownership of
'/var/cache/man.dpkg-new': Invalid argument` (measured, study
`devenvsrevise`, run 3) -- the reason [decision
0055](0055-packages-extracted-and-installed-by-dpkg.md) maps subordinate
ids for atomos's own builds. With the map this record chooses, `0 <uid>
1` and `1 <range> 65535`, apt installed `man-db` and `hello` into Debian's
unchanged tree, and a file root created in the bound home belonged to the
person on the host (study `envbriefsfinal`, runs 4 and 5, with the set-ID
`newuidmap` of the measuring host standing in for the privileged service
below).

**What systemd allows** decides the unit. The person's programs are units
of the system manager with `User=` in `user-<uid>-app.slice` (the form the
block appunits builds). A template cannot take `User=` from an instance
that also carries a name the person chooses (systemd.unit(5) at v263: `%i`
is the whole instance, `%j` only the last dash-part of the prefix, and a
template is found by its exact prefix), and polkit -- which atomos does
not ship -- could not vet the properties of a transient unit the person
asked for, since it sees a unit's name and the verb, never its `User=` or
`ExecStart=`. The system manager lets a person attach their own processes
to a delegated unit whose user they are, without a further check
(`bus_unit_method_attach_processes`, `src/core/dbus-unit.c` at v263: a
delegated, active unit, the sender's processes owned by the sender and by
the unit's user, "directly or indirectly via a userns that is owned by the
right UID").

**Prior art**, read in the study `devenvs`: Toolbx and Distrobox share the
person's uid and home through rootless Podman, which atomos does not ship
(an external command, §3), and neither separates an environment's state
from the host's; ChromeOS's Crostini exports apt-installed programs to the
launcher and hands links to the host's browser, in a virtual machine that
costs graphics acceleration; systemd-nspawn gives unprivileged directory
containers since v258 and verifies nothing of what `importctl pull-oci`
fetches. Rootless Podman's default map -- the caller's uid as root, a
subordinate range beside it -- is the shape taken here.

## Decision

### 1. An environment is Debian stable's tree, laid by atomos and run as it is

- **The tree** is the root atomos's bootstrapper lays: Debian stable's
  packages of the `Required` variant -- the content of Debian's own OCI
  image -- at the state of the archive the release pins, verified by
  atomos's own OpenPGP and hash checks, and kept in the one central store
  under the key of exactly those packages (D-20261224-0205,
  D-20261224-0138-5; the block debianenvironment builds the function
  `atomos_engine::environment::laid`). An environment takes that root as
  its own and **atomos writes nothing into it once it is laid** -- no
  account, no file in `/etc`, no program, no configuration snippet -- and
  adds no convenience that would need it (D-20261223-0822-2;
  [`REQ-ENV-1`](../specification/environments.md)). What changes the tree
  afterwards is the person, with Debian's own tools: no upgrade, revert or
  record verbs of atomos's, and no apt automation (D-20261223-0409).
- **What comes from outside at run time** is mounts and process state,
  never files written into the tree, each with its reason:

  | What | Why | Form |
  | --- | --- | --- |
  | The id map `0 <uid> 1`, `1 <range> 65535` | root automatically (section 3); dpkg needs other owners | kernel state, written by the privileged service (section 6) |
  | A memory file system at `/home` holding the person's home at its own path, and `HOME` | the person's files are what they develop; one path is one file inside and outside; the tree's `/home` is empty, so the mount point lives in memory, never in the tree | mounts, a variable |
  | `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`, the environment's own, under `~/.local/share/atomos/environments/<name>/`, with `Trash`, `fonts` and `recently-used.xbel` there linking to the person's | the home is shared: Debian's Chromium inside would otherwise write over the host Chromium's profile in `~/.config/chromium`, and Debian's dconf database and MIME defaults over the host apps'. A protection of the person's desktop, not a convenience | variables, and directories and links in the home; nothing in the tree |
  | `/proc` of the environment's own PID namespace; the machine's `/sys`, bound read-only (a fresh sysfs needs the network namespace's owner, and the environment shares the machine's); a minimal `/dev` (`null`, `zero`, `full`, `random`, `urandom`, `tty`, a new `pts` instance, a private `shm`, `fuse`, `net/tun`); a cgroup namespace with a writable cgroup2 at `/sys/fs/cgroup` | what any Linux process expects; AppImages (FUSE); a container's network and control groups inside | mounts |
  | A memory file system at `/run` | Debian expects `/run` empty at each start; the desktop's sockets are bound beneath it | a mount |
  | The machine's resolver file, bound read-only over the tree's `/etc/resolv.conf` | Debian's OCI image named `1.1.1.1` and `1.0.0.1` there, bypassing the machine's resolver, and holds no `/etc/hosts`, so `localhost` did not resolve (study `envbriefsfinal`, run 6); with the bind, the machine's resolver answers `localhost` | a bind over an existing file; the tree unchanged |
  | The project's trust anchors, read-only at `/run/atomos/trust-anchors/` | a project's own certificates in its signed image (Nick, 2026-12-23 06:52, D-20261223-0652-4; the block projectroots names their form); the person takes them into Debian's store | a bind under `/run` |
  | The UTS name, the environment's name | a root prompt says where it is | kernel state |
  | `PATH` (Debian's default for root), `HOME`, `TERM`, the `XDG_*_HOME` above, and the variables the desktop part contributes | finding a command; the terminal | variables, the one list a command gets |
  | On a desktop: the session's Wayland socket, `pipewire-0`, `pulse/native`, the session bus, the accessibility bus, the document store, `/run/media`, the print socket at libcups' default `/run/cups/cups.sock`, the render nodes; `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`, `DESKTOP_SESSION=gnome`, `GIO_USE_PORTALS=1`, `XCURSOR_SIZE`, `XDG_ACTIVATION_TOKEN` | windows, sound, the portals and the Secret Service, screen readers, chosen files, removable media, printing and the graphics processor -- "windows, network, hardware" (D-20261223-0229-2); `DESKTOP_SESSION=gnome` because xdg-utils 1.2.1's detection does not match `atomos:GNOME`, and `GIO_USE_PORTALS=1` so that GIO hands a link it has no handler for to the portal | binds under `/run/user/<uid>/`, device nodes, variables |
  | A device the person grants the environment | the person's hardware, per grant (M22.249) | the one node moved into the environment's mount namespace while granted |

  The resolver's facts were measured on Debian's OCI image; the
  bootstrapper's `Required` root is measured again before the bind is
  built (envrunner, M3.202). Where that root holds no `/etc/resolv.conf`
  to bind over, nothing is written into the tree: the block stops and the
  owner hears the choice first.
- **What Debian's image held that no package owns.** Debian's OCI image
  carried files beside its packages that debootstrap and Docker's build
  wrote; [measurement 0091](../measurements/0091-a-root-from-debians-packages.md)
  compared it once, path by path, with a root laid from the same packages
  and lists them all:

  | File | What it does in the image |
  | --- | --- |
  | `/etc/apt/sources.list.d/debian.sources` | names Debian's archive: the stable suite, its updates, its security archive |
  | `/var/lib/apt/extended_states` | apt's marks of the packages installed automatically |
  | `/etc/resolv.conf` | names `1.1.1.1` and `1.0.0.1`, written by Docker's build |
  | `/etc/hostname`, `/etc/fstab` | debootstrap's |
  | `/usr/sbin/policy-rc.d` | `exit 101`: `invoke-rc.d` and `deb-systemd-invoke` start and restart no service |
  | `/etc/dpkg/dpkg.cfg.d/docker`, `docker-apt-speedup` | dpkg keeps no documentation, manual or info page and no locale but `C`; dpkg writes unsafely |
  | four `/etc/apt/apt.conf.d/docker-*` files | apt deletes its archive cache, keeps its lists gzipped, fetches no translations, counts suggested packages as removable |
  | `/var/lib/dpkg/available`, `cmethopt` | dselect's, written by debootstrap; dpkg itself does not need them |

  No Debian package owns any of them (`dpkg -S` on Debian 13), so a root
  laid from the packages alone holds none, and two consequences follow.
  apt in it knows no archive until sources are written. And **a package's
  installation starts its daemon**: with no `policy-rc.d`, `invoke-rc.d`
  is asked to start what a package ships, finds no
  `/run/systemd/system` in the environment's fresh `/run`, and runs the
  package's init script -- `apt install postgresql` leaves PostgreSQL
  running inside the environment, in its unit, until the environment
  stops, and a daemon listening beyond loopback is open to every network
  the machine is on (section 8). Debian's image named the archive and
  held every daemon back, and no decision weighed the second. Which of these files the bootstrapper lays
  as part of laying the root is the owner's (question 2 below). Until it
  is answered, no block writes any of them into a laid root -- a block
  that needs one stops and reports -- and the manual says that an
  installation starts its daemon.
- **How a machine comes by the root is open.** The bootstrapper lays a
  root on the machine that builds; whether `create` lays it on the person's
  machine itself -- fetching and checking Debian's packages there, so that
  every image naming the component carries the laying code -- or takes a
  root the release carries, and how a root laid under the build's ids
  reaches the environment's id map, is settled by the block envrunner
  (M3.202) with the bootstrapper's block, debianenvironment, and amends
  this record.
- **Root's home is the person's.** `HOME` is the person's home for every
  command, root inside included; Debian's own `/root` stays in the tree as
  Debian lays it, and nothing points at it. So `~` means one place inside
  and outside -- the guide's `apt install ~/Downloads/example.deb` as root
  installs the file the person downloaded on the host -- and the shell of
  root inside reads the person's own `~/.profile` and `~/.bashrc` and
  writes the person's own `~/.bash_history`, the files a Bash on the host
  would use; what root's shell configuration sets there, the person's
  shell on the host sees too. A person who wants root's shell kept apart
  sets `HOME=/root` for it inside, in Debian's way.
- **What the person gets from Debian itself, and sets up in Debian's way
  where they want more:** UTC until they set a time zone with `tzdata`;
  the POSIX locale until they generate one with `locales` and set `LANG`
  for their shell (a program the dock starts keeps the POSIX locale:
  question 3 below); no `xdg-open` until they install `xdg-utils` (with
  `libglib2.0-bin`, links and files then open on the host through the
  portal); the project's anchors taken into `ca-certificates` by the
  person.

### 2. Two components: the base on any image, the desktop part beside it

- **The base**, on any image whose configuration names the component -- a
  router, a server, an embedded machine without a display, a desktop
  (D-20261223-0652, D-20261223-0652-5): the command `atomos-environment`,
  the environment's init, the environments' privileged service
  (socket-activated per request, no process left running), the storage
  and the network default. It names no desktop path, socket or program.
- **The desktop part** depends on the base and on the desktop, never the
  reverse: the subject in the permission model's mediators, the session's
  sockets and variables, the exports to the dock and the search, the
  Console's tabs, granted devices. It contributes to the base's one table
  of binds and variables; the base never calls it.
- **No setting forbids environments** (D-20261223-0652-6): a project
  includes the component or does not, spelt as every component is placed.
  An image carries the base's programs exactly when its configuration names
  the component, and the desktop part exactly when it also carries the
  desktop (`REQ-ENV-21`, `REQ-ENV-22`).

### 3. Root automatically, by the id map

- **The person's own uid is the environment's root** (uid 0 inside), and
  ids 1 to 65535 inside are 65 535 ids of the person's range: rootless
  Podman's default shape. Entering is joining the environment's namespaces,
  after which the caller *is* root inside -- no password, no `setuid`, no
  administrative right on the machine (D-20261223-0652, `REQ-ENV-3`). Files
  root creates in the person's home belong to the person (`REQ-ENV-5`,
  measured in runs 4 and 5). A process inside can create a further user
  namespace (`REQ-ENV-32`), which Chromium's sandbox and a container
  inside need.
- **`--unprivileged`.** Chromium and every Electron program -- VS Code
  among them -- refuse to run as uid 0. Such a program is started through a
  nested user namespace in which the same person appears under their own
  uid number, without capabilities: a one-line map of the caller's own id,
  which needs no privilege (measured, run 5). The dock's entries of an
  environment's programs use it (`REQ-ENV-4`).
- **Why a privileged party at all.** The kernel refuses a multi-id map to
  an unprivileged writer (user_namespaces(7)), and dpkg fails in a one-id
  namespace (above). The party is the environments' privileged service
  (section 6), not a set-ID program.

### 4. The environment's unit, and entering it

- **The unit** is one of the system manager's,
  `atomos-environment-<uid>-<name>.service`, with `User=<uid>`,
  `Slice=user-<uid>-app.slice`, `BindsTo=` and `After=`
  `user-runtime-dir@<uid>.service`, `Delegate=yes` and
  `DelegateSubgroup=init`; its one command is the environment's init. The
  privileged service asks for it, with properties built from the verified
  caller alone, because a template cannot carry the name and polkit cannot
  vet a transient unit (Context) (`REQ-ENV-8`). `MemoryMax=` on
  `user-<uid>.slice` holds it, as it holds the person's other programs.
  Its hardening comes from the init's one program description, from which
  the build makes unit and walls (D-20261223-0720; the block
  programmanifest), and leaves out each directive whose overmounts make the
  kernel refuse the init's own `/proc` and cgroup2 mounts
  (`mount_too_revealing`), each named with that refusal as its reason.
- **The init** creates the user, mount, PID, IPC and UTS namespaces, has
  its map written, lays what comes from outside, and enters the tree by
  `pivot_root`, never `chroot` -- a chrooted process may not create a user
  namespace (user_namespaces(7); measured, run 4: `EPERM`), which
  Chromium's sandbox and a container inside need (run 5: created after the
  pivot). In the unit's delegated subtree it moves itself to
  `environment/`, creates the cgroup namespace there, then moves on into
  `environment/init` and creates `environment/sessions` beside it (a group
  with children holds no process); containers inside make their groups
  below, written only by the environment's processes (systemd's
  single-writer rule for delegation). After the pivot it holds no
  descriptor of a host file system (`REQ-ENV-31`): root inside could take
  one from it with `pidfd_getfd`. It executes nothing for anybody and
  takes no requests.
- **Entering** (`enter`, `run`): `atomos-environment` opens its
  connection to the system manager first, since the environment's `/run`
  holds no system bus; then, while still single-threaded, it joins the
  init's namespaces by its pidfd -- user, mount, IPC, UTS, PID and cgroup
  -- forks, and the parent asks the system
  manager `AttachProcessesToUnit` for the child into the unit's
  `environment/sessions`, which systemd allows the person for a delegated
  unit whose user they are (Context); then the child executes the
  person's command, or Debian's `/bin/bash` as a login shell, once it is
  placed (`REQ-ENV-34`). The child is the caller's own fork, so it keeps
  the caller's no_new_privs, seccomp filter and Landlock domain
  (`REQ-ENV-7`); the parent forwards signals and returns the child's
  status. A caller already inside a user namespace of its own gets the
  kernel's `EPERM`, said as such.
- **Who may be placed in the unit** (`REQ-ENV-20`): systemd checks only
  the process placed, never the unit it comes from
  (`unit_pid_attachable`, `src/core/unit.c` at v263). So the boundary is
  the unit a caller runs in: the person's sessions and the environment
  entry form the dock uses reach the manager's `AttachProcesses*` methods;
  an application's confinement refuses them the call. A process of the
  person outside any application's confinement can still join (the limits
  below).

### 5. No host root's environment

A caller of uid 0 is refused on every image, by the command and by the
privileged service (`REQ-ENV-6`). **This is derived, not decided in these
words:** the owner refused an emergency environment with further tools on
servers and routers (D-20261223-0751-2), made root run0 for project
administrators alone (D-20261223-0818), and ruled that nothing is built on
a server/desktop distinction (D-20261223-0828) -- so a root's environment
cannot be kept to desktops, and on servers and routers it is refused.

### 6. The privileged service

One service of atomos's, socket-activated with one instance per
connection, answering one request and ending (`REQ-ENV-9`; the block
envmapper, M3.201). It judges the caller from `SO_PEERCRED` and its pidfd:
a person's uid, never 0. It asks the system manager for the one unit form
of section 4 (`Start`, `Stop`), and writes the map of a process in the
caller's own environment unit whose user namespace is the caller's and
has none yet, refusing every other (`REQ-ENV-30`); its capabilities are
those its requests need, measured and listed, and its
right to ask for a unit of another user is an entry of atomos's authority
catalogue naming its account, the verbs and the unit prefix.

- **Ranges.** A person's range is 65 536 ids from systemd's container
  range (524 288 to 1 879 048 191, systemd's `UIDS-GIDS.md`), allocated at
  first use and kept for the machine's life; it overlaps no other range
  the machine allocates -- another person's, the build sandbox's, a
  cluster's pod user namespaces, systemd's own where step 0 turns it on --
  and a person gets the same range again (`REQ-ENV-10`). It is not
  computed from the uid: persons' uids run from 1 000 to 60 513.
- **Step 0 is pending.** Whether systemd's own parts give the map --
  `systemd-nsresourced`, or a unit's `PrivateUsers=` -- so that this
  service only asks for the unit, is measured first by envmapper, which
  amends this record with the result.

### 7. Storage

On a machine with a data pool an environment's tree persists across
`stop`, logout and restart, as it was left (D-20261223-0409; `REQ-ENV-13`,
`REQ-ENV-33`; the block envstore, M3.203, held until the person's datasets
open at login, M6.27, have a carrier). Elsewhere, and on every machine until envstore lands, the
tree is a memory file system with a stated size bound, charged to the
unit, which ends with the environment: at `stop`, at the person's last
logout (`BindsTo=`), at shutdown. `create`, `enter` and `list` say so
before anything else (`REQ-ENV-12`). `remove` deletes the tree and its
record; the environment's base directories in the home stay unless
`--with-data`, and the command says what remains (`REQ-ENV-19`). With
`--with-data` the directories go too, each link there removed and never
the person's trash, fonts or recent list it names (`REQ-ENV-29`).

### 8. Network

The environment shares the machine's network namespace. A socket an
environment's process listens on beyond loopback is reachable from other
devices in every network the machine is on, and only such sockets are
opened by this default (D-20261223-0640-4; `REQ-ENV-17`; the block
envnetwork, M3.204, which learns the listeners from the kernel's events on
the unit's control group, never by polling). On a router "every network"
includes its uplink, and envnetwork builds it so. That a router, unlike a
laptop on a public network, knows from its configuration which network is
the internet is new evidence the owner has not weighed; the coordinator
brings it to him, and an exception he makes is one place in envnetwork.

### 9. Identity: the subject `environment:<name>`

A process anywhere beneath `user-<uid>-app.slice/atomos-environment-<uid>-<name>.service`
is the subject `environment:<name>` of that person, read by `atomos-peer`
from the unit -- the subtree, because Chromium's and WebKit's sandboxed
children and containers live beneath it -- and asked before
`program:<path>`, which cannot tell an environment's `/usr/bin/x` from the
host's (*amended 2026-12-28*, decision 0274's amendment of that day: before
`terminal:<tab>`, which took `program:<path>`'s place; a command in a tab
inside an environment is the environment's) (`REQ-ENV-23`; the kind comes with `atomos-peer`'s reading of the
unit in the block envrunner, M3.202, on any image). Every mediator of the
permission model takes it through the permission service unchanged
(`REQ-ENV-24`; the block envidentity, M22.248, the desktop part's). The
portal hands such a caller a file's own path only where the environment
sees the same file -- the same device and inode -- at that path, and the
document store's path otherwise (`REQ-ENV-35`; the coordinator's ruling of
2026-12-24 08:35). It is granted by the person's consent alone, and
`remove` forgets its answers and takes its exports away (`REQ-ENV-28`).
This amends three records, each where it stands:
[0274](0274-one-permission-model-one-store-two-ways-to-grant.md)
§3 gains the kind, [0227](0227-the-portal-front-end-is-atomos-s-own.md) a
caller kind, and [0238](0238-apps-are-launched-by-d-bus-activation.md)
says an environment's exports are entries like any other.

### 10. What is not supported

- **X11**: atomos ships and tests nothing of X11 ([Q-301](../QUESTIONS.md#settled)
  as amended, DQ-10). A person may install Debian's `xwayland` inside on
  their own; it is theirs to tend.
- **32-bit programs**: every image's kernel runs with
  `ia32_emulation=0` ([Q-267](../QUESTIONS.md#settled)), and there is no
  32-bit (D-20261223-0229-3).
- **A Debian release upgrade** is the person's own apt work, done as
  Debian documents it; atomos raises only the state new environments are
  laid at (the block envpin, M3.205).

### 11. The decision's second half: no code alters a Debian OCI image

D-20261223-0822-2 says the code that alters a Debian OCI image goes. No
such code is on `develop`: atomos's images and build environments are laid
from Debian's packages since [Q-375](../QUESTIONS.md#settled) and
[Q-400](../QUESTIONS.md#settled) (`atomos-modules`' `apt.rs`: "No OCI
image is any part of an image"), and `atomos-oci` fetches and reads
images, writing none. The only alteration was planned in the study
revision's runner -- an account, `/etc/subuid`, a hosts and a resolver file
written into the tree -- and was struck before it was built. Since
D-20261224-0205 no OCI image is used for environments at all.

### 12. The exception of CONTRIBUTING §3, and the half of the grant not used

[CONTRIBUTING §3](../../CONTRIBUTING.md#3-unsafe-and-the-no-c-policy)
gains a clause as narrow as the Console host's, and §15 lists it as its
nineteenth exception: one file of `atomos-environment` executes the
person's own command after joining the environment -- resolved along the
environment's `PATH` inside the tree and executed by its absolute path
through `atomos-syscall`'s exec, its variables written whole -- directly
or through the nested one-id user namespace, and asks the system manager
to place it in the environment's unit (`AttachProcessesToUnit`, never
`StartTransientUnit`); the init executes nothing; the privileged service
executes nothing and asks the system manager, with `StartTransientUnit`,
for one unit form only, whose one command is the init. The call that
executes with variables written whole is added to `atomos-syscall` by the
block that needs it (envrunner).

D-20261223-0652-6 names §15.16 too. **That half is not used:** §15.16 lets
the compositor hand a process a socket it connected itself, and an
environment's programs need none -- they use the session's ordinary
Wayland socket, which offers the public globals alone (`REQ-ENV-26`), as
every other client of the person's. §15.16 is not changed.

## Threat model

The boundaries are six: an environment and the machine (the system,
another person); the person and the environments' privileged service; an
application and an environment's unit; an environment's client and the
compositor; an environment and the network; an environment and the
devices. STRIDE per boundary, and Shostack's four questions -- what is
built (sections 1 to 9), what can go wrong (below),
what is done about it (the requirements named), and whether that was
enough (the honest limits, stated as such).

| Boundary | Threat | Answer |
| --- | --- | --- |
| Environment -> machine | **Elevation**: root inside becomes root of the machine | root inside is the person's uid outside; every other id inside is the person's range (`REQ-ENV-2`); the tree is no part of the verified image; a caller of uid 0 is refused (`REQ-ENV-6`) |
| Environment -> machine | **Tampering** with the system or another person's files | the host credentials are the person's (`REQ-ENV-2`): what the person cannot write, root inside cannot |
| Environment -> machine | **Spoofing** another person's range, or a map onto host root | the service maps only the caller's own uid and range, never host id 0, never into another's namespace (`REQ-ENV-2`, `REQ-ENV-10`, `REQ-ENV-30`) |
| Environment -> machine | **Tampering** through a descriptor of the host's file system | the init holds none after the pivot (`REQ-ENV-31`) |
| Environment -> privileged service | **Tampering** through a name made into a unit's name or a path | a name is a word, refused otherwise by both the command and the service (`REQ-ENV-11`) |
| Environment -> machine | **Denial of service** | the unit lies in `user-<uid>.slice`, under its `MemoryMax=`; a memory tree has its size bound |
| Application -> environment's unit | **Spoofing** the environment subject to borrow its grants | an application's process is never placed into the unit (`REQ-ENV-20`) |
| Environment -> compositor | **Information disclosure** through privileged Wayland globals | the ordinary socket offers the public globals alone (`REQ-ENV-26`) |
| Environment -> network | **Information disclosure** of a listener | open to other devices by the owner's decision (`REQ-ENV-17`), never wider than the environment's own listeners |
| Environment -> devices | **Information disclosure** through a device | a node is present only while granted (`REQ-ENV-27`) |

**The honest limits**, accepted and said in the manual:

- An environment can do what the person can at their desk, never more,
  and is **no boundary against the person**. Root inside is the person on
  the host: the person's host processes can change the tree, and the
  environment's programs can change the person's files -- plant code in the
  home that the host's shell later runs.
- A file made in the home under another id inside -- a package's own
  user, a container -- belongs to an id of the person's range.
- An `--unprivileged` program can still change the whole tree, and its
  uid has no account in Debian's tree until the person adds one with
  `useradd` as root inside: OpenSSH's client refuses an unknown uid.
- A root program inside that uses libdbus or GDBus is refused by the
  session bus: its D-Bus `EXTERNAL` authentication claims uid 0 where the
  bus sees the person; sd-bus clients claim nothing and pass. So desktop
  programs run `--unprivileged`.
- Root inside has no capability in the machine's network namespace,
  which the environment shares (section 8): it cannot bind a port below
  1024 (no image lowers `net.ipv4.ip_unprivileged_port_start`), open a
  raw socket -- `ping` works only through the kernel's ICMP datagram
  sockets, where the machine's `net.ipv4.ping_group_range` admits the
  person's group -- or change an interface, an address or a route, and it
  mounts only what a user namespace may mount. A server whose
  default listens on port 80, as nginx's does, fails with `EACCES` until
  the person moves it to port 1024 or higher.
- The kernel is shared: a kernel exploit inside is a host compromise.
- A process of the person outside an application's confinement can join
  an environment's unit and is then judged as it, as for 0274's other
  subjects the person may name; consent there is a hurdle, not a
  boundary.
- Third-party repositories a person adds are trusted by the person alone,
  and atomos's vulnerability scan does not cover an environment's
  packages.

## Alternatives

| Alternative | Why not |
| --- | --- |
| A set-ID or file-capability helper, as `newuidmap` | against the proposed invariant of no set-ID bit and no file capability on an image (the block setidclear, not yet built); refused under no_new_privs anyway, as [decision 0050](0050-owners-as-data.md) found |
| A one-id namespace | dpkg cannot give files to other owners in it (measured) |
| The person as themselves inside, root a subordinate id (the revision's map) | root then creates no file in the home, and the tree would need the person's account written into it, against D-20261223-0822-2 |
| The login daemon preparing every person's namespace at login | ties a free component to every login path, against D-20261223-0652-5 |
| systemd's own parts for the map: `systemd-nsresourced`, a unit's `PrivateUsers=` | not ruled out: envmapper's step 0 measures them first and amends this record (section 6) |
| systemd-nspawn, Podman, crun | external commands (§3); a container manager on the host besides |
| A unit of the person's own service manager | that manager goes completely (D-20261223-0802) |
| A template unit `atomos-environment@<uid>.service` started under polkit | a template cannot carry the environment's name with `User=`; atomos ships no polkitd |
| Debian's OCI image, unpacked by atomos | replaced by atomos's bootstrapper (D-20261224-0205): one way to lay a Debian root |
| A virtual machine | costs the graphics processor, and the owner asked for development, not maximal isolation |

## Consequences

- **The specification** of the environments is
  [environments.md](../specification/environments.md), `REQ-ENV-1` to
  `REQ-ENV-35`, each marked base or desktop; every test of the blocks below
  traces to one of them.
- **The blocks**, base first: envmapper (M3.201), envrunner (M3.202),
  envnetwork (M3.204), envstore (M3.203, held on M6.27), envpin (M3.205);
  the desktop part: envidentity (M22.248), envdesktop (M22.245),
  envexports (M22.246), envconsole (M22.247), envdevices (M22.249) and the
  acceptance with VS Code, Claude Desktop, a Tauri program and an AppImage
  (M22.252).
- **The manual** explains environments in
  [Development environments](../../manual/src/concepts/development-environments.md)
  and shows the steps in the guide *Run a program in a development
  environment*, which left the manual on 2026-12-29 (taskpages; its text
  is in git at 246ed522347) and comes back with envrunner, its command
  lines executed transcripts then.
- **IPE and nested user namespaces.** [Q-578](../QUESTIONS.md#settled)
  keeps IPE on routers and appliances, and
  [Q-579](../QUESTIONS.md#settled) lets Chromium's profile alone create
  user namespaces. Both contradict environments on any image: an
  environment runs foreign programs from a tree that is not the verified
  image, and its unit and every process beneath it create user
  namespaces. Their amendments are the coordinator's (the questions are
  the coordinator's decisions of 2026-12-20); until they are written, a
  block that would build against either stops and reports.

## Questions for the owner

1. **Environments in the backup.** Recommended: yes, as part of the
   person's data, where the project backs up the person's data -- atomos
   keeps no record of what the person installed, so after a lost disk it
   cannot make an environment again. envstore measures the size first.
2. **The files Debian's image held beside its packages.** The bootstrapper
   lays Debian's packages; Debian's image also held the fourteen files of
   section 1's table, which no package owns (measurement 0091).
   Recommended: the bootstrapper lays three of them as part of laying the
   root, and atomos writes nothing into the root once it is laid:
   - the apt sources Debian's image names (the stable suite, its updates
     and its security archive), so that apt works as in Debian's image;
   - a resolver file, so that the machine's resolver file has a file to
     be bound over;
   - `policy-rc.d` with `exit 101`, so that an installation starts no
     daemon, as in Debian's image: a person who wants PostgreSQL running
     starts it with `service postgresql start`, which `policy-rc.d` does
     not govern, and knows it is listening.

   Not the rest: `hostname` (the environment's UTS name serves),
   `fstab` (nothing mounts by it inside), dselect's two files,
   `extended_states` (without it apt holds every package of the root as
   installed by hand, so `autoremove` takes none of them) and Docker's
   dpkg and apt settings,
   which are Docker's choices for small images -- its `path-exclude`
   would strip the manual pages atomos keeps (Q-055). The other way, the
   person writes Debian's sources before the first `apt install`, the
   resolver cannot be bound at all without a file in the tree, and every
   package's daemon starts at its installation.
3. **The person's language in an environment.** The one list of
   variables a command gets holds no `LANG`, so a program started from
   the dock runs in the POSIX locale whatever locale the person generates
   inside; only a shell that sets `LANG` in a file of the person's home
   runs in theirs. Recommended: the command passes the caller's `LANG`,
   `LANGUAGE` and `LC_*` as process state -- the person's language is a
   need the desktop's settings serve -- and the person generates that
   locale inside with Debian's `locales`; until they do, glibc says it
   cannot set it and runs in the POSIX locale.

## Amendment 2026-12-30: the map for every process of the person, the range from the account record, step 0 answered (M3.306)

Written by the block idmap within the coordinator's brief M3.306, from the
draft of the study subordinateids (2026-12-27), which measured what the
kernel asks of a map's writer and weighed systemd's own parts.

- **§6, the map.** The service writes the map of any process of the
  caller's whose user namespace is the caller's, a direct child of the
  machine's first one, and has no map of that kind yet: the environment's
  init, and equally a program of the person's session or terminal (Q-575:
  the terminal may do all the person may). It refuses every other: a
  caller of uid 0 (section 5), a process that runs as another, a
  namespace of another user, a nested one, one already mapped, a process
  ended, a descriptor that is no pidfd, an extent outside the person's own
  id and range, and host id 0 (`REQ-ENV-30`). An application's
  confinement does not reach its socket. Tools reach it through atomos's
  `newuidmap` and `newgidmap` ([decision
  0325](0325-no-file-of-an-image-raises-a-privilege.md) point 7, as
  amended 2026-12-30), and the process is named by the pidfd the client
  opens, never by its number alone. It is built first with this request
  alone, as `atomos-idmap` (M3.306): a system socket with `Accept=yes`,
  one instance a connection answering one Varlink call and ending
  (`REQ-ENV-9`), with `CAP_SETUID` and `CAP_SETGID` alone and confined to
  the caller's ids before it reads the request. `Start` and `Stop` of
  section 4's unit follow with M3.201, on the same service.
- **§6, ranges.** A person's range is the line `/etc/subuid` and
  `/etc/subgid` give them (`REQ-ENV-10`).
  - **Where it comes from:** derived where the person is declared, from
    their name (`atomos_config::accounts::subordinate`), as Q-125 derives
    an id: a block of 65 536 ids between systemd's container range and its
    foreign range, below 2^31 (0x70000000 to 0x7FFDFFFF). That is clear of
    where systemd's nspawn and nsresourced pick ranges, should either ever
    be laid.
  - **The same everywhere:** at every build and on every machine of the
    project, so that a home, a backup or a restore keeps its container
    files' owners.
  - **No overlap:** the build refuses two persons whose names lead to one
    block, naming both; no person is given the next block instead.
  - **No state:** the service keeps none. It reads the two files and the
    account names of `/etc/passwd` at each request, without NSS; a
    `subid:` source of `/etc/nsswitch.conf` that names a library (SSSD) is
    refused, as its instance reaches no socket -- an open question to the
    owner in decision 0325's amendment.
  - **What this replaces:** "allocated at first use, kept for the
    machine's life, from systemd's container range". Allocation per
    machine would give the same person different ranges on different
    devices, and a state file would be a second record of the same fact.
- **§6, step 0, answered.**
  - systemd-nsresourced's ranges are transient and its own: `managed`
    does not map the caller, and `self` maps only the caller, alone.
  - Its BPF policy refuses lasting files with those ids.
  - `PrivateUsers=managed` is transient and fails with `Delegate=yes`
    (systemd#44916).
  - Neither gives section 3's map, so the map is this service's, and the
    systemd recipe keeps both daemons out.
- **§3, "Why a privileged party at all":** the party's capabilities are
  measured: `CAP_SETUID` and `CAP_SETGID`, with the namespace owner's
  effective ids for the write (study subordinateids §2). If its judgement
  errs, it errs as root would: what it wrongly maps owns another account's
  files.
