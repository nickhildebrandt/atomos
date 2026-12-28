// SPDX-License-Identifier: Apache-2.0

//! The directories whose files set the kernel at boot (roadmap M3.138): the
//! places a kernel parameter or a kernel module's setting is decided in, as
//! each one's reader searches them -- the realisers' (`atomos-composition`),
//! which write an instance's file there, and the configuration's
//! (`atomos-config`), which refuses a person's copy into them (Q-099), read
//! one list.

/// A directory whose files set the kernel at boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KernelDirectory {
    /// `/etc/sysctl.d`: the kernel's parameters, set by `systemd-sysctl`.
    Sysctl,
    /// `/etc/modules-load.d`: the modules `systemd-modules-load` loads.
    ModulesLoad,
    /// `/etc/modprobe.d`: the options `modprobe` gives a module as it
    /// loads it.
    Modprobe,
}

impl KernelDirectory {
    /// Every directory, once.
    pub const EVERY: [Self; 3] = [Self::Sysctl, Self::ModulesLoad, Self::Modprobe];

    /// Where it is in a tree.
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Sysctl => "/etc/sysctl.d",
            Self::ModulesLoad => "/etc/modules-load.d",
            Self::Modprobe => "/etc/modprobe.d",
        }
    }

    /// Every directory of an image its reader reads files of its kind from,
    /// `/etc`'s first: the reader's search path (sysctl.d(5),
    /// modules-load.d(5), modprobe.d(5)), `/run` aside, which no image
    /// carries, and `/lib` beside `/usr/lib` for a tree whose `/lib` is no
    /// link. A file in any of them is one of the directory's.
    #[must_use]
    pub const fn searched(self) -> &'static [&'static str] {
        match self {
            Self::Sysctl => &[
                "/etc/sysctl.d",
                "/usr/local/lib/sysctl.d",
                "/usr/lib/sysctl.d",
                "/lib/sysctl.d",
            ],
            Self::ModulesLoad => &[
                "/etc/modules-load.d",
                "/usr/local/lib/modules-load.d",
                "/usr/lib/modules-load.d",
                "/lib/modules-load.d",
            ],
            Self::Modprobe => &[
                "/etc/modprobe.d",
                "/usr/local/lib/modprobe.d",
                "/usr/lib/modprobe.d",
                "/lib/modprobe.d",
            ],
        }
    }

    /// The files outside the directory its reader reads through a link a
    /// package puts there: Debian's `procps` links `99-sysctl.conf` to
    /// `/etc/sysctl.conf`, and `kmod` links `modules.conf` to
    /// `/etc/modules` -- a file of the directory under another name.
    #[must_use]
    pub const fn linked_in(self) -> &'static [&'static str] {
        match self {
            Self::Sysctl => &["/etc/sysctl.conf"],
            Self::ModulesLoad => &["/etc/modules"],
            Self::Modprobe => &[],
        }
    }

    /// The path of its file `name`: `<directory>/<name>.conf`, the one
    /// spelling of where an instance's file is, which a realisation writes
    /// and a step declares it writes.
    #[must_use]
    pub fn file(self, name: &str) -> String {
        format!("{}/{name}.conf", self.path())
    }

    /// The directory whose reader reads `path` -- absolute, or as an image
    /// keys it -- as one of its files: the path is one of the directories
    /// it searches ([`Self::searched`]) or in one, or a file a package links
    /// into one ([`Self::linked_in`]).
    #[must_use]
    pub fn holding(path: &str) -> Option<Self> {
        let path = path.trim_start_matches('/');
        Self::EVERY.into_iter().find(|directory| {
            directory.searched().iter().any(|searched| {
                path.strip_prefix(searched.trim_start_matches('/'))
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            }) || directory
                .linked_in()
                .iter()
                .any(|linked| path == linked.trim_start_matches('/'))
        })
    }

    /// Whether a file or a link at `path` -- absolute, or as an image keys
    /// it -- is one a directory's reader reads, or decides where it reads:
    /// one a directory holds ([`Self::holding`]), or a directory above one
    /// (`/usr/lib`, `/etc`), a link at which would move it. The tree holds
    /// such a path to the kernel's realisers alone, and a configuration's
    /// check refuses a copy there by the same answer.
    #[must_use]
    pub fn decides(path: &str) -> bool {
        Self::holding(path).is_some() || {
            let path = path.trim_start_matches('/');
            !path.is_empty()
                && Self::EVERY.into_iter().any(|directory| {
                    directory.searched().iter().any(|searched| {
                        searched
                            .trim_start_matches('/')
                            .strip_prefix(path)
                            .is_some_and(|rest| rest.starts_with('/'))
                    })
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::KernelDirectory;

    /// Verifies: REQ-RESOURCE-52. Technique: partition -- a file in each
    /// searched directory, the directory itself, a file linked into one
    /// (each held by its directory), a directory above one (held by none), with and without the leading slash, and the
    /// paths beside them. Oracle: sysctl.d(5), modules-load.d(5) and
    /// modprobe.d(5)'s search paths, and the files Debian's procps and kmod
    /// link into them.
    #[test]
    fn a_path_decides_what_the_kernel_is_set_by_in_above_or_linked_into_a_directory() {
        for directory in KernelDirectory::EVERY {
            for searched in directory.searched() {
                for path in [
                    (*searched).to_owned(),
                    format!("{searched}/99-mine.conf"),
                    format!("{}/99-mine.conf", searched.trim_start_matches('/')),
                ] {
                    assert!(KernelDirectory::decides(&path), "{path}");
                    assert_eq!(KernelDirectory::holding(&path), Some(directory), "{path}");
                }
            }
            for linked in directory.linked_in() {
                assert!(KernelDirectory::decides(linked), "{linked}");
                assert_eq!(
                    KernelDirectory::holding(linked),
                    Some(directory),
                    "{linked}"
                );
            }
        }
        // Above one, a link would move it, but it is none of its files.
        for above in ["/etc", "/usr/lib", "usr/local/lib", "/lib", "/usr"] {
            assert!(KernelDirectory::decides(above), "{above}");
            assert_eq!(KernelDirectory::holding(above), None, "{above}");
        }
        for beside in [
            "",
            "/etc/sysctl.dx/thing.conf",
            "/etc/sysctl.conf.d/thing.conf",
            "/etc/modulesx",
            "/etc/modules.d/thing.conf",
            "/usr/lib/modprobe",
            "/var/lib/sysctl.d",
        ] {
            assert!(!KernelDirectory::decides(beside), "{beside}");
            assert_eq!(KernelDirectory::holding(beside), None, "{beside}");
        }
    }
}
