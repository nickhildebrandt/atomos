// SPDX-License-Identifier: Apache-2.0

//! How the files of each file system atomos mounts are labelled, the one
//! table: by each file's own attribute where the file system stores one
//! (`fsuse xattr`), from the process that makes the file where the file
//! system is the kernel's own memory (`fsuse task`, `fsuse trans`), and by
//! path where it stores none (`genfscon`). Among them are a person's media,
//! each file system atomos's udisks configuration lets a person mount that
//! the owner's decisions keep and the line's kernel builds -- NTFS
//! read-only, by the kernel's ntfs3 alone (decision 0300 item 6). Not among
//! them, though udisks's lists still name them: `fuseblk`, NTFS by ntfs-3g,
//! which no image carries (REQ-IMAGE-260); `f2fs`, which leaves the kernel
//! (D-20261227-1338-2); `hfsplus`, which the line's kernel leaves out; and
//! `reiserfs`, gone from Linux since 6.13. atomos's own media mounter,
//! which is to take udisks's place (D-20261223-1107, no udisks2, confirmed
//! by the owner's D-20261230-0028-6; 01-mediamounts, not yet built), is to
//! mount the same file systems, as its brief's list names them, and these
//! rows are to label them. A file system the table does not name is mounted
//! with every file `unlabeled_t`, which no domain is granted; the boot of a
//! test image with the base holds that every file system it mounts is named
//! here.
//!
//! Each file system's superblock is of a type of its own, named after it,
//! so that mounting, reading its state and placing a file on it are
//! granted per file system. A file made on a file system must be allowed
//! to lie there (`filesystem associate`, judged with the new file's type as
//! the source): one made on a file system labelled by its maker or by path
//! takes the file system's own type unless a transition names another, and
//! one made on a file system that stores labels takes its directory's --
//! `file_t` where the directory carries none. So the base lets a file of
//! each file system's own type lie on it wherever processes make files, and
//! a file of `file_t` only where one can be made: on a file system that
//! stores labels, and on tmpfs, onto which overlayfs, the root, copies a
//! file of the system image it changes with the copied file's label,
//! `file_t` while the image carries none -- and on the root a file of its
//! upper tmpfs's type as well, which what atomos-init lays there before
//! the load carries. Nowhere else does a file take `file_t`, and nowhere
//! else may one lie (the stricter side). The types later parts
//! give their files are let lie where they are made by those parts
//! (05-selinuxbase2, 06-selinuxlabels).

use atomos_selinux_policy::{
    Access, FileKind, FileSystemName, Invalid, Labelling, Name, Policy, Statement, Target,
};

use super::{Vocabulary, declared, item, name};

/// How a file system is labelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Labelled {
    /// By `fsuse`, the way, from the superblock's context.
    Use(Labelling),
    /// By `genfscon`, every file of it under its one type.
    Path,
}

/// A file system atomos mounts, as the kernel names its type; how its
/// files are labelled; its superblock's type; whether processes make files
/// on it; and why the base names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSystem {
    /// The kernel's name of its type.
    pub name: &'static str,
    /// How its files are labelled.
    pub labelled: Labelled,
    /// The type of its superblock, and of every file where it is labelled
    /// by path or by the maker.
    pub kind: &'static str,
    /// Whether processes make files on it: what lets a file lie there.
    pub made: bool,
    /// Where atomos mounts it, or what makes it.
    pub why: &'static str,
}

impl FileSystem {
    /// Whether it stores each file's label (`fsuse xattr`): a file of it
    /// that carries none, the directory it is mounted at among them, is
    /// `file_t`, the initial identifier `file`'s.
    #[must_use]
    pub fn stores_labels(&self) -> bool {
        self.labelled == Labelled::Use(Labelling::Attribute)
    }
}

/// Every file system the base labels.
pub const FILE_SYSTEMS: [FileSystem; 39] = [
    FileSystem {
        name: "squashfs",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "squashfs_t",
        made: false,
        why: "the system image, whose files carry the labels it is written with, none yet: every \
              file of it is file_t until 06-selinuxlabels writes them",
    },
    FileSystem {
        name: "overlay",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "overlay_t",
        made: true,
        why: "the root, which atomos-init stacks of the system image and a tmpfs, each file \
              labelled as the layer it is read from carries it",
    },
    FileSystem {
        name: "zfs",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "zfs_t",
        made: true,
        why: "a pool's datasets, which keep their files' labels (xattr=sa)",
    },
    FileSystem {
        name: "ext4",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "ext4_t",
        made: true,
        why: "the measurement share atomos-init mounts in a coverage run's test image, and a \
              person's disk, which udisks mounts read and written as the person asks",
    },
    FileSystem {
        name: "btrfs",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "btrfs_t",
        made: true,
        why: "a subvolume of a disk the machine was found with, which atomos-modules mounts, \
              and a person's disk, which udisks mounts read and written as the person asks",
    },
    FileSystem {
        name: "ext2",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "ext2_t",
        made: true,
        why: "a person's disk of ext2, which udisks mounts read and written as the person asks, \
              by the kernel's ext4 driver",
    },
    FileSystem {
        name: "ext3",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "ext3_t",
        made: true,
        why: "a person's disk of ext3, which udisks mounts read and written as the person asks, \
              by the kernel's ext4 driver",
    },
    FileSystem {
        name: "xfs",
        labelled: Labelled::Use(Labelling::Attribute),
        kind: "xfs_t",
        made: true,
        why: "a person's disk of XFS, which udisks mounts read and written as the person asks",
    },
    FileSystem {
        name: "tmpfs",
        labelled: Labelled::Use(Labelling::Transition),
        kind: "tmpfs_t",
        made: true,
        why: "every tmpfs, /run, /tmp and each service's own among them",
    },
    FileSystem {
        name: "devtmpfs",
        labelled: Labelled::Use(Labelling::Transition),
        kind: "device_t",
        made: true,
        why: "/dev, whose nodes the kernel makes",
    },
    FileSystem {
        name: "devpts",
        labelled: Labelled::Use(Labelling::Transition),
        kind: "devpts_t",
        made: true,
        why: "the pseudo-terminals, under /dev/pts",
    },
    FileSystem {
        name: "mqueue",
        labelled: Labelled::Use(Labelling::Transition),
        kind: "mqueue_t",
        made: true,
        why: "POSIX message queues, under /dev/mqueue",
    },
    FileSystem {
        name: "hugetlbfs",
        labelled: Labelled::Use(Labelling::Transition),
        kind: "hugetlbfs_t",
        made: true,
        why: "huge pages, under /dev/hugepages, which systemd mounts",
    },
    FileSystem {
        name: "pipefs",
        labelled: Labelled::Use(Labelling::Task),
        kind: "pipefs_t",
        made: false,
        why: "pipes, each its maker's",
    },
    FileSystem {
        name: "sockfs",
        labelled: Labelled::Use(Labelling::Task),
        kind: "sockfs_t",
        made: false,
        why: "sockets, each its maker's",
    },
    FileSystem {
        name: "rootfs",
        labelled: Labelled::Path,
        kind: "rootfs_t",
        made: false,
        why: "the initramfs, atomos-init's root before the system image",
    },
    FileSystem {
        name: "proc",
        labelled: Labelled::Path,
        kind: "proc_t",
        made: false,
        why: "/proc, the kernel's view of processes",
    },
    FileSystem {
        name: "sysfs",
        labelled: Labelled::Path,
        kind: "sysfs_t",
        made: true,
        why: "/sys, the kernel's view of devices, whose attributes the kernel makes as a \
              process asks (a zram device's, as zram-generator sets it up)",
    },
    FileSystem {
        name: "selinuxfs",
        labelled: Labelled::Path,
        kind: "selinuxfs_t",
        made: false,
        why: "/sys/fs/selinux, the policy's interface",
    },
    FileSystem {
        name: "securityfs",
        labelled: Labelled::Path,
        kind: "securityfs_t",
        made: false,
        why: "/sys/kernel/security, the security modules' and the TPM's event logs",
    },
    FileSystem {
        name: "cgroup2",
        labelled: Labelled::Path,
        kind: "cgroup_t",
        made: true,
        why: "/sys/fs/cgroup, the control groups systemd makes and keeps",
    },
    FileSystem {
        name: "bpf",
        labelled: Labelled::Path,
        kind: "bpffs_t",
        made: true,
        why: "/sys/fs/bpf, BPF programs and maps pinned by name",
    },
    FileSystem {
        name: "tracefs",
        labelled: Labelled::Path,
        kind: "tracefs_t",
        made: false,
        why: "/sys/kernel/tracing, the kernel's tracing",
    },
    FileSystem {
        name: "debugfs",
        labelled: Labelled::Path,
        kind: "debugfs_t",
        made: false,
        why: "/sys/kernel/debug, the kernel's debugging files",
    },
    FileSystem {
        name: "efivarfs",
        labelled: Labelled::Path,
        kind: "efivarfs_t",
        made: true,
        why: "/sys/firmware/efi/efivars, the firmware's variables, which atomos writes",
    },
    FileSystem {
        name: "configfs",
        labelled: Labelled::Path,
        kind: "configfs_t",
        made: true,
        why: "/sys/kernel/config, objects of the kernel made by a directory",
    },
    FileSystem {
        name: "pstore",
        labelled: Labelled::Path,
        kind: "pstore_t",
        made: false,
        why: "/sys/fs/pstore, what the last kernel left after its crash",
    },
    FileSystem {
        name: "fusectl",
        labelled: Labelled::Path,
        kind: "fusectl_t",
        made: false,
        why: "/sys/fs/fuse/connections, which systemd mounts where FUSE is",
    },
    FileSystem {
        name: "fuse",
        labelled: Labelled::Path,
        kind: "fuse_t",
        made: true,
        why: "the document portal, which atomos-document-store mounts at /run/user/<uid>/doc for \
              each person and in which an app makes the files a person grants it",
    },
    FileSystem {
        name: "binfmt_misc",
        labelled: Labelled::Path,
        kind: "binfmt_misc_t",
        made: false,
        why: "/proc/sys/fs/binfmt_misc, which systemd mounts on its first use",
    },
    FileSystem {
        name: "autofs",
        labelled: Labelled::Path,
        kind: "autofs_t",
        made: false,
        why: "the mount points systemd mounts on their first use",
    },
    FileSystem {
        name: "nsfs",
        labelled: Labelled::Path,
        kind: "nsfs_t",
        made: false,
        why: "the namespaces' files, /proc/<pid>/ns",
    },
    FileSystem {
        name: "pidfs",
        labelled: Labelled::Path,
        kind: "pidfs_t",
        made: false,
        why: "the processes' descriptors (pidfd), which systemd holds of every process it starts",
    },
    FileSystem {
        name: "anon_inodefs",
        labelled: Labelled::Path,
        kind: "anon_inodefs_t",
        made: false,
        why: "the descriptors of no file, epoll, eventfd, timerfd and signalfd among them, which share its one inode",
    },
    FileSystem {
        name: "vfat",
        labelled: Labelled::Path,
        kind: "vfat_t",
        made: true,
        why: "the EFI system partition, which atomos writes, and a person's FAT stick, which \
              udisks mounts read and written as the person asks: each stores no label",
    },
    FileSystem {
        name: "udf",
        labelled: Labelled::Path,
        kind: "udf_t",
        made: false,
        why: "a disc, which udisks mounts read-only, as its UDF defaults end in ro, and which \
              stores no label the kernel reads",
    },
    FileSystem {
        name: "exfat",
        labelled: Labelled::Path,
        kind: "exfat_t",
        made: true,
        why: "a person's exFAT stick or card, which udisks mounts read and written as the person \
              asks and which stores no label",
    },
    FileSystem {
        name: "ntfs3",
        labelled: Labelled::Path,
        kind: "ntfs3_t",
        made: false,
        why: "a person's NTFS disk, read-only, by the kernel's ntfs3 alone (decision 0300 \
              item 6), each file under the one type of the disk",
    },
    FileSystem {
        name: "iso9660",
        labelled: Labelled::Path,
        kind: "iso9660_t",
        made: false,
        why: "a disc or a disc's image of ISO 9660, which udisks mounts read-only and which \
              stores no label",
    },
];

/// The type of a file on a file system that stores labels and carries none,
/// and of one made in a directory that carries none: the initial identifier
/// `file`'s.
pub const UNLABELLED_FILE: &str = "file_t";

/// The root's overlay and the type of its upper layer, a tmpfs: what
/// atomos-init lays there before the policy's load -- the policy among it
/// -- is labelled the tmpfs's after the load, and a file made in such a
/// directory takes that type, the root directory itself among them.
pub const ROOT_S_UPPER: (&str, &str) = ("overlay_t", "tmpfs_t");

/// The class and the permission that let a file lie on a file system.
pub const LYING: (&str, &str) = ("filesystem", "associate");

/// The path at which a file system labelled by path is labelled whole: its
/// root.
pub const ROOT: &str = "/";

/// Each file system of `file_systems`: its labelling, the type of its
/// superblocks, and the grants that let a file made on it lie there, under
/// its reason.
pub(super) fn added(
    policy: &mut Policy,
    words: &Vocabulary,
    file_systems: &[FileSystem],
) -> Result<(), Invalid> {
    for file_system in file_systems {
        let reason = item(&format!(
            "the file system {}: {}",
            file_system.name, file_system.why
        ))?;
        let kind = name(file_system.kind)?;
        let context = declared(policy, &reason, (&words.objects, &kind), words);
        if file_system.made {
            policy.insert(reason.clone(), lying(&kind, &kind, words));
            if file_system.stores_labels() || kind == words.upper {
                policy.insert(reason.clone(), lying(&words.unlabelled, &kind, words));
            }
        }
        if kind == words.root_type {
            policy.insert(reason.clone(), lying(&words.upper, &kind, words));
        }
        let statement = match file_system.labelled {
            Labelled::Use(labelling) => Statement::FileSystemUse {
                labelling,
                file_system: FileSystemName::new(file_system.name)?,
                context,
            },
            Labelled::Path => Statement::GenericFileSystemContext {
                file_system: FileSystemName::new(file_system.name)?,
                path: words.root.clone(),
                kind: FileKind::Any,
                context,
            },
        };
        policy.insert(reason, statement);
    }
    Ok(())
}

/// The grant that lets a file of the type `file` lie on a file system whose
/// superblock is of the type `file_system`.
fn lying(file: &Name, file_system: &Name, words: &Vocabulary) -> Statement {
    Statement::Access {
        access: Access::Allow,
        source: file.clone(),
        target: if file == file_system {
            Target::Itself
        } else {
            Target::Named(file_system.clone())
        },
        class: words.file_system_class.clone(),
        permissions: words.associate.clone(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_selinux_policy::{Invalid, Labelling, Policy};

    use super::{FILE_SYSTEMS, FileSystem, Labelled, UNLABELLED_FILE};
    use crate::base::identifiers::{IDENTIFIERS, Labelled as Context};
    use crate::base::{Vocabulary, WORDS};

    /// Verifies: M4.327. Technique: partition over the table. Oracle:
    /// specification -- the kernel's name of each file system once, each
    /// superblock's type its own, and the type of a file without a label
    /// the initial identifier `file`'s.
    #[test]
    fn each_file_system_is_named_once_and_a_file_without_a_label_is_the_file_identifier_s() {
        let mut names: Vec<&str> = FILE_SYSTEMS.iter().map(|system| system.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), FILE_SYSTEMS.len());
        let mut kinds: Vec<&str> = FILE_SYSTEMS.iter().map(|system| system.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        assert_eq!(kinds.len(), FILE_SYSTEMS.len());
        let file = IDENTIFIERS
            .iter()
            .find(|identifier| identifier.name == "file")
            .expect("the identifier file");
        assert_eq!(file.context, Some(Context::Object(UNLABELLED_FILE)));
        let storing: Vec<&str> = FILE_SYSTEMS
            .iter()
            .filter(|system| system.stores_labels())
            .map(|system| system.name)
            .collect();
        assert_eq!(
            storing,
            [
                "squashfs", "overlay", "zfs", "ext4", "btrfs", "ext2", "ext3", "xfs"
            ]
        );
        // A file system labelled by its makers is made on by them.
        for system in FILE_SYSTEMS {
            if system.labelled == Labelled::Use(Labelling::Transition) {
                assert!(system.made, "{}", system.name);
            }
        }
        // File systems that store no label, each labelled by path: the
        // document portal, on which apps make files; the EFI system
        // partition and a person's media, which udisks mounts read and
        // written; NTFS read-only, by ntfs3 alone (decision 0300 item 6);
        // a disc's read-only.
        for (name, made) in [
            ("fuse", true),
            ("vfat", true),
            ("exfat", true),
            ("ntfs3", false),
            ("udf", false),
            ("iso9660", false),
        ] {
            let labelled: Vec<(Labelled, bool)> = FILE_SYSTEMS
                .iter()
                .filter(|system| system.name == name)
                .map(|system| (system.labelled, system.made))
                .collect();
            assert_eq!(labelled, [(Labelled::Path, made)], "{name}");
        }
    }

    /// Verifies: M4.327 (a file system the model refuses a name or reason
    /// of is refused). Technique: error guessing -- one refused reason,
    /// type or file system's name in each place the step makes one, a
    /// file system's name both labelled by use and by path. Oracle:
    /// specification -- `atomos-selinux-policy`'s refusal of it.
    #[test]
    fn each_name_or_reason_the_model_refuses_is_refused_by_the_file_systems() {
        let words = Vocabulary::new(&WORDS).expect("the base's words");
        let refusal = |file_system: FileSystem| {
            super::added(&mut Policy::new(), &words, &[file_system]).err()
        };
        let proc = FileSystem {
            name: "proc",
            labelled: Labelled::Path,
            kind: "proc_t",
            made: false,
            why: "the processes",
        };
        assert_eq!(
            refusal(FileSystem {
                why: "\"the processes\"",
                ..proc
            }),
            Some(Invalid::TextCharacter {
                what: "a phrase",
                character: '"',
            })
        );
        assert_eq!(
            refusal(FileSystem {
                kind: "proc-t ",
                ..proc
            }),
            Some(Invalid::NameCharacter {
                name: "proc-t ".to_owned(),
                character: ' ',
            })
        );
        assert_eq!(
            refusal(FileSystem {
                name: "-proc",
                ..proc
            }),
            Some(Invalid::FileSystemName("-proc".to_owned()))
        );
        assert_eq!(
            refusal(FileSystem {
                name: "ext 4",
                labelled: Labelled::Use(Labelling::Attribute),
                ..proc
            }),
            Some(Invalid::FileSystemName("ext 4".to_owned()))
        );
    }
}
