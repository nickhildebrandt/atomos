# The build sandbox: what it protects, and from what

A security analysis of the sandbox that runs Debian's maintainer scripts
during a build ([the sandbox](sandbox.md), [decision
0050](../decisions/0050-owners-as-data.md)). It names what is protected and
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
| Debian's packages, their maintainer scripts | Signed by Debian, checked against the archive's signed index ([0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)) | Run any program as root of the namespace, for as long as the step runs |
| The operator's configuration | The operator's own | Chooses the packages; runs nothing in the sandbox itself |
| A compromised package (the supply chain) | Not trusted: the case the boundaries are for | Everything the row above can, with intent |
| A local user of the build machine | Not trusted | Run `atomos` as themselves, which makes a user namespace |
| A kernel newer than the one reviewed | Unknown | System calls the filter has never seen |

The sandbox does not defend against the operator, and it does not judge what
a package installs. Judging that is the job of the checks that run after it
([integrity](#integrity-after-the-run)) and of the scan.

## The boundaries

### The namespace: one id, the caller's

The programs run in a user namespace that maps exactly one id: the
caller's, seen inside as root (0050). Whatever they do on the build machine,
they do as the operator's account and nothing more:
- no `newuidmap`;
- no range of subordinate ids;
- no set-user-ID helper.

The namespace has the namespaces that go with it:
- **Mount:** the tree is made the root with `pivot_root`, and the build
  machine's root is detached, not merely out of sight.
- **PID:** a `/proc` of its own; the build's own processes are not in it.
- **UTS and IPC:** its own name, and no shared memory with the machine.
- **Network:** a namespace with nothing in it. The packages are fetched
  before the programs run, so the programs reach nothing: not the mirror,
  not the build machine.

**Tested:**
- `a_root_of_its_own`: the tree is the root, and the old root is gone.
- `somebody_else`: what a program believes it is.
- The networked package test: 34 packages, the owners Debian gives.
- **Under `no_new_privs`:** the commit tier runs there.

**The kernel attack surface:** inside, the programs hold capabilities over
their own namespaces. `CAP_NET_ADMIN` over an empty network and
`CAP_SYS_ADMIN` over their own mounts reach kernel code that unprivileged
code otherwise cannot. This is why Ubuntu restricts user namespaces. It is
narrowed in two ways:
- **On every machine, by the filter:** the calls a maintainer script never
  needs are refused, as Docker's default profile refuses them. These are
  further namespaces, mounting, `bpf`, keyrings, and loading modules or
  kernels ([residual R6](#residuals)).
- **On Ubuntu, by AppArmor:** the programs change to a profile of their own
  that has no `userns`, no `mount`, and only the capabilities owners need
  ([residual R5](#residuals)).

### The filter: what the kernel hands over

A seccomp filter, installed before the first program starts, hands over:
- the calls about owners: `chown` and its kin, `stat` and its kin, and the
  attributes;
- the calls about who a process is: the set-ID calls, `capset`, `capget`,
  `prctl`'s capability options, and `execve`;
- what creates, moves and removes files;
- forks and signals.

Everything else runs untouched, so most system calls cost nothing.

- **A newer kernel cannot let owners past it unseen.** Every call above
  Linux 6.12's last (462) is refused with `ENOSYS`, as Docker's default
  profile does. A watched call with a flag newer than 6.12 is refused with
  `EINVAL`, as 6.12 would refuse it.
- **No back door around it.** `io_uring` is refused: it would make the same
  calls without a system call the filter sees.
- **The record cannot be forged.** The owners are kept in the attribute
  `user.atomos.owner`. A program cannot read it: `getxattr` answers
  `ENODATA` and the listings leave it out. A program cannot write or remove
  it either; the kernel refuses with `EPERM`. An archive that carries the
  attribute cannot plant it: `tar` and `cp -a` restore attributes through
  the same calls.

### The answering thread: a parser of hostile input

The thread that answers reads what a program passes: paths, buffers,
`open_how` structures and capability data. Every byte comes from a process
that may be hostile, and it is read as such:
- **Bounds:** a path is read up to `PATH_MAX` and refused longer, with
  `ENAMETOOLONG`. A structure must have exactly its size, or it is refused
  with `EINVAL`, as the kernel refuses it. A count is checked before memory
  is reserved for it: `setgroups` reads at most 65,536 ids.
- **Memory:** another process's memory is read with `process_vm_readv`
  and written with `process_vm_writev`, which keep to its pages'
  protection as the kernel's own copies do: a buffer the program cannot
  read or write is `EFAULT`. A path is read in page-sized pieces, so one
  that ends just before a page it cannot read still reads. After every
  read the request is checked to still be the asking process's
  (`SECCOMP_IOCTL_NOTIF_ID_VALID`), so a recycled pid cannot answer for
  another program; before every write it is checked first, since a write
  cannot be taken back, and the asker, waiting in its call, can vanish
  only by `SIGKILL`, its id going to no other process until the
  namespace's allocator has gone round all of them. The same check follows
  every open under `/proc/<tid>`.
- **Paths:** a path is followed as the asking process would follow it: from
  its working directory or descriptor, inside its root, never through a
  magic link. The fast path is `openat2` with `RESOLVE_NO_MAGICLINKS`.
- **Failure:** an answer that panics is refused with `ENOSYS`, and the run
  is marked untrustworthy and fails. A failure that lasts is the same: a
  thousand failed reads, or two seconds of them.
- **No unsafe code:** the thread is safe Rust. The listener is taken with
  `pidfd_getfd`, and memory is reached through `nix`'s safe
  `process_vm_readv` and `process_vm_writev`.

**The race that remains:** between the thread reading a path and the kernel
acting on it, a program can change its own memory. This is the known limit
of seccomp's user notification. It is why the answers are records, not
permissions. A program that races its own `chown` can only make the
record differ from what it did. That is a fault in the image, never a way
out to the build machine. The [integrity checks](#integrity-after-the-run)
are what catch it.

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
  `/usr/bin/ssh-agent` the group `_ssh` and the mode 2755 -- and the
  sandbox does not yet record what a program asked for: `chmod` is not
  answered, only the owners are. Whether a file may also be as a program
  explicitly asked is put to the owner);
- every owner an image's file carries is an account or group the image
  defines (built: the finished image's audit, `Carries::Unowned`);
- no file in the image carries `user.atomos.owner` (built:
  `Carries::OwnerRecord`);
- the layer below is unchanged (built: a fingerprint of the kept tree --
  the tree itself and each name in it, by inode, size and change time --
  before the programs run and after, a difference failing the run as
  `Error::LowerLayerChanged` and nothing of it kept);
- two builds of the same input give the same bytes (built: the effect
  stage's `the_same_configuration_built_twice_is_the_same_image`, the
  office gateway with its packages built twice, each in a cache
  of its own so that every step runs again, one image byte for byte).

## Residuals

Each is something the sandbox does not do exactly as a kernel would. Each
has a test that holds the behaviour and a decided handling. Exactly two are
accepted for good (R1, R2). Any further one is discussed with the owner
before it is accepted; R8 and R9 were, and are not (Q-303, Q-304): R9 is resolved, R8 in work. R10 is put to the owner.

| | What | Effect | Handling |
| --- | --- | --- | --- |
| R1 | `/proc/<pid>/status` shows the kernel's ids (`Uid: 0`), and `NoNewPrivs: 1` | A program that reads its ids from there, not by asking, sees root | Accepted: nothing in Debian's packaging reads it. Tested |
| R2 | File access is root's: a process that switched to an account can still read and write what that account could not | Permissive, like fakeroot; a script never relies on being refused | Accepted. The image is checked afterwards, not by the sandbox |
| R3 | A child killed by a signal from the kernel itself (`SIGSEGV`) in the moment between starting and being written down stays root, if it never asked anything | A wrong owner on what it made, if it made anything | Detected: the caller's ids are read as it asks to start a child, and a caller that ended (gone, or a zombie) by no `exit_group` and no signal the filter saw refuses the run, naming provenance R3. It refuses only while the child is not yet found; with starts of one process side by side, a child counts as found once there are as many new children as starts. A child started beside the caller (`CLONE_PARENT`) is written down before the call is through only if it bears the caller's name and the parent's is another; once through, or a second later, the one new child is -- unless the parent has a start of its own under way and is not the caller's ids, since the caller's `clone` may have failed or its child be gone already -- or of several the one with the caller's name, and otherwise the run is refused: a parent that started another at the same moment is never taken for the caller. Tested by a Perl program that crashes as it starts a child |
| R4 | `SO_PEERCRED`, `CLONE_PARENT`, `O_TMPFILE` in a set-group-ID directory, and the securebits newer than capabilities(7)'s eight | The kernel's answer, not the emulated one | Emulated: each answered from the kept ids, and each asked by Debian's Perl in the apt test. A securebit newer than the eight is refused with `EPERM`, as Linux 6.12 refuses it |
| R5 | On Ubuntu, the shipped AppArmor profile allows `userns` to the installed `atomos`. Any local user can make a namespace through it | Ubuntu's restriction is lifted for one program, which runs code it did not write | The programs change to the child profile `atomos-sandboxed`, with no `userns`, no `mount` and narrowed capabilities, before they start. The profile is installed with `atomos`, and the trade-off is documented there (docs/cli.md). Tested on Ubuntu 24.04 (Linux 6.8): both profiles load, the sandbox's tests pass, and AppArmor denies nothing |
| R6 | Capabilities over the sandbox's own namespaces reach kernel code that unprivileged code cannot | Kernel attack surface, as with any rootless container | Reduced: the filter refuses with `EPERM` what a maintainer script never needs (mounting, new namespaces, `bpf`, keyrings, modules, `kexec`, ...), as Docker's default profile does, and `clone3` with `ENOSYS`. Tested |
| R7 | POSIX ACLs: the kernel would refuse one that names an account (`EINVAL`, the id is not in the namespace) | None now: no ACL can reach the image, since squashfs has no place for one | Resolved: setting and reading an ACL are answered `EOPNOTSUPP`, as a filesystem without ACLs answers them. `setfacl` falls back to `chmod` where the mode says the same; `systemd-tmpfiles` leaves the journal's ACL to the boot that applies it. Tested. Decided as Q-305; logging each refused attempt with package and path is in work |
| R8 | A flood of questions, or of links and FIFOs kept by path, slows the build | The build slows; space and inodes are used up | Not accepted (Q-303). In work: the emulation kept efficient under that load, a timeout for every step that the step declares, and a bounded build directory for every build |
| R9 | Answers went through `/proc/<pid>/mem`, which reaches past a page's protection | None now | Resolved (Q-304): reads and writes go through `process_vm_readv` and `process_vm_writev`, which answer `EFAULT` themselves. Tested: a `stat` into Perl's own code, a path ending just before a page it cannot read, and one in that page. Measured on the ci image, three builds each way: the answers took 5.5 s instead of 13.3 s, the build 62.8 s instead of 68.6 s |
| R10 | The check of the packages' tar headers takes which package a path is, and what was overridden or diverted, from dpkg's records in the image (`status`, `info/*.list`, `statoverride`, `diversions`), which the programs can write | A hostile script can exempt its own file from the check: its path taken out of its list, its status made `config-files`, or a `dpkg-statoverride`, which is legitimate by design. Each stays visible in the image's own dpkg records, unlike a `.deb` taken from the cache, which the check refuses | Not accepted; put to the owner. The check holds owners and modes against a wrong answer of the sandbox's and a careless script; a hostile one is met by the sandbox's boundary. Closed by taking the packages and their paths from the verified `.deb`s of what the step's plan installs instead of from `status` and the lists; `statoverride` and `diversions` stay believed, as dpkg believes them |
| R11 | A program in the sandbox writes over a package in apt's archives, to change what another build installs | Another build, or another project, installs a package that is not the one its index names | Handled: apt's archives hold a copy of its own per build, never a second name of the pool's file -- a clone sharing blocks where the filesystem can, written out where it cannot -- so nothing written there reaches the pool; and every hand-over holds the pool's file to its hash first, fetching it again where it does not hold. A link would have left the time between apt checking a package and dpkg unpacking it open to a concurrent build. Tested: a handed-over file written over leaves the pool's as it was; a kept file gone bad is fetched again |

## Related

- [The sandbox](sandbox.md): how it works
- [Decision 0050](../decisions/0050-owners-as-data.md): owners as data
- CONTRIBUTING §14 "The build sandbox", §15
