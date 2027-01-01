# The base of atomos's SELinux policy

Every image's SELinux policy begins with a base that no program's
description says: what the kernel defines and the policy must name, how
each file system is labelled, and the one user, roles and levels every
context is written with ([decision 0451](../decisions/0451-selinux-is-atomos-s-mandatory-access-control.md)
items 2 and 3; roadmap M4.327). It is written by hand, after Bottlerocket's
base in size, with no reference policy and none of its macros, as values
of atomos's typed policy model (`atomos-selinux-policy`), in the compiler
crate `atomos-selinux-compiler` (`base::policy`). Each statement is
printed under the item of the base it is there for, as a comment line, so
that the print says why each line is there. The print of the whole base is
its golden,
`crates/atomos-selinux-compiler/tests/golden/oracle/base/policy.cil`, which a
person reviews.

This is the base's first part (04-selinuxbase1). The domains of systemd and
its services (05-selinuxbase2) and the policy compiled into every image
and loaded by PID 1 (06-selinuxbase3) follow; until then no image ships
it, and it is compiled by `secilc` in [the oracle's guest](selinux-oracle.md)
alone.

## What the kernel defines

- **Classes and permissions.** Every class the line kernel, Linux 7.3.11,
  defines in `security/selinux/include/classmap.h`, in its order, each
  with its permissions in the order the kernel numbers them: the kernel's
  `COMMON_*` lists are CIL's commons (`file`, `socket`, `ipc`, `cap`,
  `cap2`). A test holds the base equal to that header, kept as its fixture
  from the release the line's recipe pins. That equality is what makes the
  policy's `(handleunknown reject)` safe: the kernel refuses a policy that
  lacks a class or permission it defines, and with the two equal that can
  only be a build whose kernel and base disagree, never a person's boot.
  There is one table, the line kernel's; Debian's kernel 6.12, which test
  images boot until they move to the line kernel (roadmap M24.13), still
  defines `dccp_socket`, which 7.3 removed, and refuses the base under
  `reject`.
- **Initial security identifiers.** All 27 slots of the kernel's table, in
  its order, so that each is numbered as the kernel numbers it; a slot the
  kernel no longer uses keeps the name it had and has no context. `kernel`
  is `kernel_t`, the kernel's threads; `init` is `init_t`, PID 1 from the
  policy's load on; `file` is `file_t`, a file of a file system that stores
  labels and carries none; `unlabeled` is `unlabeled_t`.

## What user space asks

Object managers in user space ask the policy about classes and permissions
the kernel never judges (`base::object_managers`): systemd asks the class
`service` of a unit by its unit file's label, and permissions of the
kernel's class `system` of its own manager (`halt`, `reboot`, `status`,
`start`, `stop`, `enable`, `disable`, `reload`, `undefined`); the message
bus asks `dbus` (`acquire_svc`, `send_msg`). libselinux answers a class or
permission the policy does not name by the policy's word on unknown ones,
which `handleunknown reject` makes a refusal -- for a permissive domain
too -- so the base names them: each permission after the kernel's own in
its class, which keeps the kernel's numbering, and each class of user
space alone after the kernel's. The kernel's test takes them off before it
compares the base with `classmap.h`.

## Policy capabilities

Each capability libsepol knows is either turned on, with the reason it is
printed under, or left off, with why (`base::capabilities`):

| Turned on | Why |
| --- | --- |
| `network_peer_controls` | packets judged by their peer's label, not by the per-port checks before |
| `open_perms` | opening a file is a permission of its own |
| `extended_socket_class` | every protocol family's sockets have their own class |
| `cgroup_seclabel` | the files of cgroup2 take the labels systemd gives them |
| `nnp_nosuid_transition` | a unit with `NoNewPrivileges=yes` enters its domain by `nnp_transition` instead of silently staying the caller's |
| `genfs_seclabel_symlinks` | a link of `/proc` takes its path's label |
| `ioctl_skip_cloexec` | `FIOCLEX` and `FIONCLEX` are no ioctl to grant |
| `userspace_initial_context` | PID 1 is in `init_t` from the load, by the `init` identifier, not by a transition out of `kernel_t` (systemd still asks `setcon` for its own label after the load, which the kernel judges as `setcurrent` and `dyntransition` even to the same context: a grant for 05-selinuxbase2) |
| `netlink_xperm` | each netlink message type judged by itself, reads apart from writes |
| `memfd_class` | a memory file is a class of its own, so that running code from one is a grant of its own |
| `bpf_token_perms` | what a BPF token delegates is judged by its own permissions |

Left off: `always_check_network` (without SECMARK labels every packet would
be `unlabeled_t`, noise without protection while ports are typed),
`netif_wildcard` (the base names no interface), `genfs_seclabel_wildcard`
(each file system is labelled whole, by its root, which a prefix matches
exactly; it is turned on with the first path below a root) and
`functionfs_seclabel` (no image mounts functionfs).

## File systems

One table (`base::file_systems`) says how the files of each file system
atomos mounts are labelled: by each file's own attribute where it stores
one (`squashfs`, the system image, which carries no label yet;
`overlay`, the root atomos-init stacks of the image and a tmpfs; `zfs`,
a pool's datasets; `ext4`, the measurement share of a coverage run and a
person's disk; `btrfs`, a subvolume of a disk the machine was found with
and a person's disk; a person's `ext2`, `ext3` and `xfs`), from the
process that makes the file where the file system is the kernel's memory
(`tmpfs`, `devtmpfs`, `devpts`, `mqueue`, `hugetlbfs`; pipes and
sockets), and by path, whole, where it stores none (`proc`, `sysfs`,
`selinuxfs`, `securityfs`, `cgroup2`, `bpf`, `tracefs`, `debugfs`,
`efivarfs`, `configfs`, `pstore`, `fusectl`, `binfmt_misc`, `autofs`,
`nsfs`, `pidfs`, `anon_inodefs`, the initramfs's `rootfs`, `vfat` of the
EFI system partition and a person's stick, the document portal's `fuse`,
a disc's `udf` and `iso9660`, a person's `exfat`, and a person's NTFS
`ntfs3`, read-only). A person's media are each file system atomos's
udisks configuration lets a person mount that the owner's decisions keep
and the line's kernel builds -- NTFS read-only, by the kernel's ntfs3
alone (decision 0300 item 6). Not among them, though udisks's lists
still name them: `fuseblk`, NTFS by ntfs-3g, which no image carries
(REQ-IMAGE-260); `f2fs`, which leaves the kernel (D-20261227-1338-2);
`hfsplus`, which the line's kernel leaves out; and `reiserfs`, gone from
Linux since 6.13. atomos's own media mounter, which is to take udisks's
place (D-20261223-1107, no udisks2, confirmed by the owner's
D-20261230-0028-6; 01-mediamounts, not yet built), is to mount the same
file systems, as its brief's list names them, and these rows are to
label them. Each file system's superblock is a type of its own. Where
processes make files, a file of the file system's own type may lie on it
(`filesystem associate`). A file of `file_t` may lie only where one can
be made: on a file system that stores labels, where it is the type a
file made in an unlabelled directory takes, and on tmpfs, onto which
overlayfs copies a file of the image it changes with that label; and on
the root a file of its upper tmpfs's type, which what atomos-init lays
there before the load carries; the types later parts give their files
are let lie where those parts make them.

A file system the table does not name is mounted with every file
`unlabeled_t`. The boot of a test image with the base holds that every
file system it mounts is in the table and labelled
(`crates/atomos-cli/tests/qemu/selinux_first.rs`).

## Users, roles and categories

One SELinux user, `system_u`; the processes' role, `system_r`, which holds
each domain; the objects' role, `object_r`, which the kernel lets every
user hold on an object and which CIL, unlike the kernel's policy
language, has the policy declare and give the user.
atomos separates by type and by category, never by SELinux user. The
categories' skeleton is one sensitivity, `s0`, and 2048 categories,
`c0` to `c2047`, the form of the split decision 0451 item 8 describes;
the user's range spans them all, and every context of the base is at `s0`
alone. The split's table (05-selinuxbase2) and the constraints that make
categories separate anything (06-cilmls) are later parts'.
