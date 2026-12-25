# The build sandbox: what it protects, and from what

A security analysis of the sandbox that runs Debian's maintainer scripts
during a build ([the sandbox](sandbox.md), [decision
0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md)). It names what is protected and
what the sandbox is up against. For each boundary it says how it holds, and
how it is tested. It assesses every residual, and gives the handling decided
for each. It is kept in step with the code: a change to the sandbox that
moves a boundary changes this page in the same commit.

## What is protected

| Asset | Why it matters |
| --- | --- |
| The build machine: the operator's account, files and network | A build runs code atomos did not write; it must not reach past the tree it builds |
| The image's integrity: every file, owner, mode and capability | An image is signed and booted on other machines; a wrong owner is a security fault there |
| The build's honesty: a run that went wrong says so | A silent difference is worse than a failed build |

## What runs in it, and what it is up against

| Source | Trust | What it can do |
| --- | --- | --- |
| Debian's packages, their maintainer scripts | Signed by Debian, checked against the archive's signed index ([0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)) | Run any program as root of the namespace, or as any id of its range, for as long as the step runs |
| The operator's configuration | The operator's own | Chooses the packages; runs nothing in the sandbox itself |
| A compromised package (the supply chain) | Not trusted: the case the boundaries are for | Everything the row above can, with intent |
| A local user of the build machine | Not trusted | Run `atomos` as themselves, which makes a user namespace |
| `newuidmap` and `newgidmap` | The build machine's, set-user-ID root: §15's exception 4 | Map the range `/etc/subuid` and `/etc/subgid` give the person building, and no other |

The sandbox does not defend against the operator, and it does not judge what
a package installs. Judging that is the job of the checks that run after it
([integrity](#integrity-after-the-run)) and of the scan.

## The boundaries

### The namespace: a range of ids, the caller's own

The programs run in a user namespace that maps 0 to the caller and 1 to
65535 to the first 65,535 of the caller's subordinate ids (0055). Whatever
they do on the build machine, they do as the operator's account or as an id
the machine set aside for that account, and nothing more:
- the range is the one `/etc/subuid` and `/etc/subgid` give the caller;
  `newuidmap` and `newgidmap` map no other, and nobody else's;
- the helpers are run at `/usr/bin`, never found through `PATH`, with an
  empty environment;
- the supplementary groups the caller had are dropped before anything runs.

The namespace has the namespaces that go with it:
- **Mount:** the tree is made the root with `pivot_root`, and the build
  machine's root is detached, not merely out of sight.
- **PID:** a `/proc` of its own; the build's own processes are not in it.
- **UTS and IPC:** its own name, and no shared memory with the machine.
- **Network:** a namespace with nothing in it. The packages are fetched
  before the programs run, so the programs reach nothing: not the mirror,
  not the build machine.

**Where the range cannot be mapped**, no program runs: under
`no_new_privs` the helpers lose `CAP_SETUID`, and a machine may lack them or
the range. A build there succeeds from the cache alone; a step that would run
a program is refused before the tree is written out, with
`Error::Unready` naming the cause and the fix. Nothing falls back to running
the programs another way.

**Tested:**
- `a_root_of_its_own`: the tree is the root, and the old root is gone.
- `somebody_else`, `credentials_read_back`, `before_and_after`: what a
  program is, as the kernel says.
- `an_account_a_script_made`: a `postinst` adds an account, gives it a
  directory and writes there as it; every owner is in the image, and on the
  build machine under the range.
- `past_the_range`, `under_no_new_privs`: the two refusals.
- The networked package test: the owners Debian gives, and `SO_PEERCRED`,
  `CLONE_PARENT` and `O_TMPFILE` as Debian's Perl asks them.

**The kernel attack surface:** inside, the programs hold capabilities over
their own namespaces. `CAP_NET_ADMIN` over an empty network and
`CAP_SYS_ADMIN` over their own mounts reach kernel code that unprivileged
code otherwise cannot. This is why Ubuntu restricts user namespaces. It is
narrowed in two ways:
- **On every machine, by withholding:** before the programs start, the
  capabilities that reach the kernel's own code leave their bounding set, the
  namespace's `user.max_user_namespaces` becomes 0, and `no_new_privs` is
  set ([residual R6](#residuals)). The kernel keeps all three; nothing a
  program does undoes them.
- **On Ubuntu, by AppArmor:** the programs change to a profile of their own
  that has no `userns`, no `mount`, and only the capabilities owners need
  ([residual R5](#residuals)).

### Integrity after the run

The sandbox is not what an image's correctness rests on. After every
sandbox run, each of these is checked, and a difference makes the build fail
(roadmap M15.6):
- every file a package installed has the owner and mode its `.deb`'s tar
  header gives, or the one `dpkg-statoverride` records (the comparison is
  built and measured, not yet run by a build:
  `integrity::held_to_their_packages` holds each
  path dpkg lists for a package to that package's `.deb`, a diverted path
  where it was moved, each `.deb` first held to the SHA-256 the indexes
  the build verified give it; the package test holds all 46 of the
  packages it installs to it, none unlike. A build does not run it yet,
  because a maintainer script may set a file's group and mode itself,
  without `dpkg-statoverride` -- openssh-client's `postinst` gives
  `/usr/bin/ssh-agent` the group `_ssh` and the mode 2755 -- and nothing
  records which `chown` and `chmod` a script made. Whether a file may also
  be as a program explicitly asked is put to the owner);
- every owner an image's file carries is an account or group the image
  defines (built: the finished image's audit, `Carries::Unowned`);
- the layer below is unchanged (built: a fingerprint of the kept tree --
  the tree itself and each name in it, by inode, size and change time --
  before the programs run and after, a difference failing the run as
  `Error::LowerLayerChanged` and nothing of it kept);
- two builds of the same input give the same bytes (built: the effect
  stage's `the_same_configuration_built_twice_is_the_same_image`, the
  office gateway with its packages built twice, each in a cache
  of its own so that every step runs again, one image byte for byte).

## Residuals

Each is something the sandbox does not do as the machine the image boots on
would, or a way past it that is narrowed rather than closed. Each has a test
that holds the behaviour, or a reason it cannot arise, and a decided
handling. Any one accepted is discussed with the owner first. R1 to R4, R8
and R9 were the owners emulation's, and went with it (0055); R7 changed
with it.

| | What | Effect | Handling |
| --- | --- | --- | --- |
| R5 | On Ubuntu, the shipped AppArmor profile allows `userns` to the installed `atomos`. Any local user can make a namespace through it | Ubuntu's restriction is lifted for one program, which runs code it did not write | The programs change to the child profile `atomos-sandboxed`, with no `userns`, no `mount` and narrowed capabilities, before they start. The profile is installed with `atomos`, and the trade-off is documented there (docs/cli.md). Tested on Ubuntu 24.04 (Linux 6.8): both profiles load, the sandbox's tests pass, and AppArmor denies nothing |
| R6 | Capabilities over the sandbox's own namespaces reach kernel code that unprivileged code cannot | Kernel attack surface, as with any rootless container | Reduced, by the kernel: `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`, `CAP_SYS_TIME`, `CAP_SYS_BOOT`, `CAP_BPF`, `CAP_PERFMON`, `CAP_MAC_ADMIN`, `CAP_MAC_OVERRIDE` and `CAP_SYS_RESOURCE` leave the programs' bounding set and the sets of the process that starts them -- so a program that attaches to that process, as the namespace's root may, finds none of them there -- so mounting, `pivot_root`, every namespace but the user one, `bpf`, `perf_event_open` and modules are `EPERM`; a user namespace, which takes no capability, is `ENOSPC`, the namespace's limit being 0; `no_new_privs` keeps a set-user-ID file from giving any back. What is still reachable is what owners and accounts need. Tested: `no_further_reach`, which reads the starting process's sets too |
| R7 | POSIX ACLs: the kernel keeps one a program sets; squashfs, the image's filesystem, has no place for one | An ACL a package's script sets is not in the image -- `systemd-tmpfiles` sets the journal's again at boot | Handled (Q-305): reading back says, for each file one is on, which kind and where, as a notice; the image carries none, and the kept tree, brought up to date from the image, has none, so the next run's programs see the image. Tested: an access ACL and a directory's default ACL, set by Debian's Perl in the apt test, and the staging of what the programs changed in `sandbox_tree` |
| R10 | The check of the packages' tar headers takes which package a path is, and what was overridden or diverted, from dpkg's records in the image (`status`, `info/*.list`, `statoverride`, `diversions`), which the programs can write | A hostile script can exempt its own file from the check: its path taken out of its list, its status made `config-files`, or a `dpkg-statoverride`, which is legitimate by design. Each stays visible in the image's own dpkg records, unlike a `.deb` taken from the cache, which the check refuses | Not accepted; put to the owner. The check holds owners and modes against a careless script; a hostile one is met by the sandbox's boundary. Closed by taking the packages and their paths from the verified `.deb`s of what the step's plan installs instead of from `status` and the lists; `statoverride` and `diversions` stay believed, as dpkg believes them |
| R11 | A program in the sandbox writes over a package in apt's archives, to change what another build installs | Another build, or another project, installs a package that is not the one its index names | Handled: apt's archives hold a copy of its own per build, never a second name of the pool's file -- a clone sharing blocks where the filesystem can, written out where it cannot -- so nothing written there reaches the pool; and every hand-over holds the pool's file to its hash first, fetching it again where it does not hold. A link would have left the time between apt checking a package and dpkg unpacking it open to a concurrent build. Tested: a handed-over file written over leaves the pool's as it was; a kept file gone bad is fetched again |
| R12 | An owner past the range: a program's `chown` to 65536 or above, or a module's file given one | The kernel has no id to keep it under | Refused: inside, `chown` is `EINVAL` and the step fails with it; a module's owner past the range stops the run before any program starts, naming the path. Owners within the range are held afterwards to the accounts the image defines (`Carries::Unowned`). Tested: `past_the_range` |
| R13 | A file of an id the namespace does not map would read as 65534, `nobody`, and be taken for `nobody`'s | A wrong owner, silently | Cannot arise: everything in a build's directory is written by the person building, who is 0 inside, or made inside the namespace under a mapped id; the mounts the sandbox makes (`/sys`, `/dev`) are no part of what is read back. A build's tree lives as long as the build, so a range changed in `/etc/subuid` meets no tree of the old one but a killed build's, which is cleared, not read |
| R14 | The kept tree holds files of the subordinate ids on the build machine's disk, set-user-ID ones among them | Another account of the machine that reached one could run it as that subordinate id, and with it reach what else that id owns | Handled: each build's directory is 0700, and so is the package cache the programs write in, shared between builds; both are the person building's alone, and nothing of the range is reachable through them. And the tree lasts no longer than the build, however it ends: a killed build's is taken away by its warden, in a namespace of the range, through descriptors that follow no link a program left -- and the programs end with the build, a moment after it, which the removal meets by removing again what was made meanwhile; only a kill that takes the warden too, or a program writing on past that, leaves one, which the next build, or a test's harness, takes away ([the sandbox](sandbox.md#it-takes-its-tree-away-again-killed-or-not)). Tested: `an_account_a_script_made`, `one_at_a_time`, `killed_leaves_nothing`, `its_warden_killed` |
| R15 | The range is the person building's, and their rootless containers use the same one | A program in the sandbox and a container of the same person share ids on the machine | Accepted, the builder's decision: neither reaches the other's files, each confined to a root of its own and the build's behind a 0700 directory, and both belong to one person, who can reach both anyway; a range of atomos's own would separate nothing that person cannot already reach |
| R16 | A package reads the build machine's devices through `/sys` -- its maker, model and firmware's version, its disks, its processors, its network's interfaces -- and writes them into an image | The image depends on the machine it was built on (§13), and a little of the builder's hardware is published with it | Closed: the sandbox's `/sys` is an empty read-only tmpfs, which holds nothing of any machine's; the images of four representative configurations are the same bytes with it as with a sysfs and with the machine's `/sys` ([measurement 0099](../measurements/0099-an-empty-sys-in-the-build-sandbox.md)). Tested: `devices_of_its_own`, and the oracle `a_sys_of_its_own_mounts_where_the_machine_s_cannot_be_bound_or_shown` |
| R17 | A program writes on and on -- a package's script in a loop, a compiler's objects without end | The build machine's disk, or its memory, fills, and with them whatever else the machine does | Closed for the run, by the kernel: what the programs write goes into a tmpfs bounded in bytes and in files to the room their step declares (Q-308), and a write past it is `ENOSPC`, which fails the step with its name and what they held. A step that runs programs and declares no room is refused when the build is planned, and a grant without one when it would run; a room larger than the machine's memory and swap together is refused before the build fetches anything, and one larger than what is free as a run starts -- memory available and swap free, under the control group's `memory.max` -- before that run writes anything, so that the kernel's out-of-memory killer is not what ends a step that fills its room. What the bound does not reach is the memory the programs' processes take, which is the machine's to limit. Tested: `held_to_its_bytes`, `held_to_its_files`, `nothing_runs_without_a_room`, `past_its_room`, `more_than_is_free`, and in a guest under a control group of 96 MiB `room::a_run_s_room_is_held_to_what_its_control_group_lets_it_take` |

## Related

- [The sandbox](sandbox.md): how it works
- [Decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md): dpkg under subordinate ids
- [Decision 0050](../decisions/0050-owners-as-data.md): owners as data, superseded
- CONTRIBUTING §14 "The build sandbox", §15
