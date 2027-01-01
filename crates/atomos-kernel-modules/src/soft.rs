// SPDX-License-Identifier: Apache-2.0

//! A module's soft and weak dependencies: `modules.softdep` and
//! `modules.weakdep`, which `depmod` writes from what each module declares
//! (`MODULE_SOFTDEP`, `MODULE_WEAKDEP`), in the language of
//! `modprobe.d(5)`, and a module's own `softdep=` and `weakdep=` entries of
//! its `.modinfo` ([`crate::modinfo`]) -- one grammar, read here once.
//!
//! - **`softdep <module> pre: <name>... post: <name>...`**: what `modprobe`
//!   loads before and after the module, each with what it needs. Words
//!   before the first `pre:` or `post:` say nothing, and a `pre:` or a
//!   `post:` may come again; of several lines for one module the first
//!   alone counts -- kmod 34's `kmod_module_get_softdeps` takes "only the
//!   first command, as modprobe from module-init-tools", measured with
//!   `modprobe --show-depends` (`softdep vfat ccm` before `softdep vfat
//!   pre: crc32c_generic` loads nothing before `vfat`).
//! - **`weakdep <module> <name>...`**: what the module may ask the kernel
//!   for while it binds a device, which `modprobe` does not load and an
//!   initramfs carries. Every line for a module counts.
//!
//! The module a line is for is a pattern, as `fnmatch(3)` reads one, which
//! is compared with a module's [`Name`]; the names a line gives are module
//! names or aliases, which [`crate::tree::Tree::resolve`] resolves.

use std::collections::BTreeSet;

use crate::Name;
use crate::aliases::{matches, normalised};

/// The name in the kernel's module directory of the file of soft
/// dependencies.
pub const SOFTDEP_FILE: &str = "modules.softdep";

/// The name in the kernel's module directory of the file of weak
/// dependencies.
pub const WEAKDEP_FILE: &str = "modules.weakdep";

/// The modules a soft dependency loads before its module and after it, as
/// written: names or aliases.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Placement {
    /// Loaded before the module, in this order.
    pub pre: Vec<String>,
    /// Loaded after the module, in this order.
    pub post: Vec<String>,
}

impl Placement {
    /// The placement the words of a soft dependency give, after its
    /// module's name: a `softdep` line's rest, or a `.modinfo`'s
    /// `softdep=` value. Every input has one: words before the first
    /// `pre:` or `post:` say nothing, as kmod reads them.
    #[must_use]
    pub fn of(words: &str) -> Self {
        let mut placement = Self::default();
        let mut into: Option<&mut Vec<String>> = None;
        for word in words.split_whitespace() {
            match word {
                "pre:" => into = Some(&mut placement.pre),
                "post:" => into = Some(&mut placement.post),
                name => {
                    if let Some(list) = into.as_mut() {
                        list.push(name.to_owned());
                    }
                }
            }
        }
        placement
    }

    /// Whether it places nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pre.is_empty() && self.post.is_empty()
    }
}

/// A `softdep` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Softdep {
    /// The pattern of the modules it is for, as written.
    pub module: String,
    /// What it loads around them.
    pub placement: Placement,
}

impl Softdep {
    /// Its line, as `depmod` writes it and [`read`] reads it back: the
    /// words before the first mark, which say nothing, left out, and a
    /// line that places nothing -- which is still the module's first --
    /// written with an empty `pre:`.
    #[must_use]
    pub fn written(&self) -> String {
        let mut line = format!("softdep {}", self.module);
        if self.placement.is_empty() {
            line.push_str(" pre:");
        }
        for (mark, names) in [
            ("pre:", &self.placement.pre),
            ("post:", &self.placement.post),
        ] {
            if !names.is_empty() {
                line.push(' ');
                line.push_str(mark);
                for name in names {
                    line.push(' ');
                    line.push_str(name);
                }
            }
        }
        line.push('\n');
        line
    }
}

/// A `weakdep` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakdep {
    /// The pattern of the modules it is for, as written.
    pub module: String,
    /// What they may ask for: names or aliases.
    pub wanted: Vec<String>,
}

/// The soft and weak dependencies of a kernel's modules, each kind in the
/// order of its lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Soft {
    softdeps: Vec<(Softdep, String)>,
    weakdeps: Vec<(Weakdep, String)>,
}

atomos_error::error! {
    /// Why a text is no `modules.softdep` or `modules.weakdep`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line gives a command other than `softdep` and `weakdep`, which
        /// `depmod` never writes into these files.
        #[error("line {line} gives {command:?}, where depmod writes only softdep and weakdep")]
        Command {
            /// The line, from 1.
            line: usize,
            /// The command.
            command: String,
        },
        /// A line names no module, or one whose pattern kmod cannot compare.
        #[error("line {line} names no module kmod can compare a name with")]
        NoModule {
            /// The line, from 1.
            line: usize,
        },
        /// A word ends in a backslash: at a line's end kmod reads it as the
        /// line going on on the next, and `depmod` writes neither.
        #[error("line {line} has a word ending in a backslash, which depmod never writes")]
        Backslash {
            /// The line, from 1.
            line: usize,
        },
        /// A line names a module and nothing for it, which kmod passes over
        /// as wrong and `depmod` never writes.
        #[error("line {line} names a module and nothing for it, which kmod passes over")]
        Nothing {
            /// The line, from 1.
            line: usize,
        },
    }
}

/// Read a `modules.softdep` or a `modules.weakdep`, or both one after the
/// other. A line beginning with `#` and an empty line say nothing.
///
/// # Errors
///
/// [`Error`] for a command other than `softdep` and `weakdep`, a line that
/// names no module or nothing for it, and a word ending in a backslash.
pub fn read(input: &str) -> Result<Soft, Error> {
    let mut soft = Soft::default();
    for (at, line) in input.lines().enumerate() {
        let line_number = at + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.split_whitespace().any(|word| word.ends_with('\\')) {
            return Err(Error::Backslash { line: line_number });
        }
        let (command, rest) = trimmed
            .split_once(char::is_whitespace)
            .unwrap_or((trimmed, ""));
        let rest = rest.trim_start();
        let (module, words) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        if !matches!(command, "softdep" | "weakdep") {
            return Err(Error::Command {
                line: line_number,
                command: command.to_owned(),
            });
        }
        let compared = normalised(module)
            .filter(|compared| !compared.is_empty())
            .ok_or(Error::NoModule { line: line_number })?;
        if words.trim().is_empty() {
            return Err(Error::Nothing { line: line_number });
        }
        if command == "softdep" {
            soft.softdeps.push((
                Softdep {
                    module: module.to_owned(),
                    placement: Placement::of(words),
                },
                compared,
            ));
        } else {
            soft.weakdeps.push((
                Weakdep {
                    module: module.to_owned(),
                    wanted: words.split_whitespace().map(str::to_owned).collect(),
                },
                compared,
            ));
        }
    }
    Ok(soft)
}

impl Soft {
    /// The soft dependency of the module `name`: the first line whose
    /// pattern matches it, as kmod takes it.
    #[must_use]
    pub fn softdep(&self, name: &Name) -> Option<&Softdep> {
        self.softdeps
            .iter()
            .find(|(_, pattern)| matches(pattern, name.as_str()))
            .map(|(softdep, _)| softdep)
    }

    /// What the module `name` may ask for, of every line whose pattern
    /// matches it, in their order.
    pub fn weakdeps<'a>(&'a self, name: &'a Name) -> impl Iterator<Item = &'a str> {
        self.weakdeps
            .iter()
            .filter(|(_, pattern)| matches(pattern, name.as_str()))
            .flat_map(|(weakdep, _)| weakdep.wanted.iter().map(String::as_str))
    }

    /// These lines and another file's after them, as modprobe reads its
    /// files one after another: `modules.softdep` and `modules.weakdep`,
    /// each read alone so that a refusal names its file and line.
    #[must_use]
    pub fn joined(mut self, after: Self) -> Self {
        self.softdeps.extend(after.softdeps);
        self.weakdeps.extend(after.weakdeps);
        self
    }

    /// Every `softdep` line, in order.
    pub fn softdep_lines(&self) -> impl Iterator<Item = &Softdep> {
        self.softdeps.iter().map(|(softdep, _)| softdep)
    }

    /// Every `weakdep` line, in order.
    pub fn weakdep_lines(&self) -> impl Iterator<Item = &Weakdep> {
        self.weakdeps.iter().map(|(weakdep, _)| weakdep)
    }

    /// Of these, the lines whose pattern matches a module `names` names, in
    /// their order: which line is the first for each of those stays so.
    #[must_use]
    pub fn restricted(&self, names: &BTreeSet<Name>) -> Self {
        let any = |pattern: &str| names.iter().any(|name| matches(pattern, name.as_str()));
        Self {
            softdeps: self
                .softdeps
                .iter()
                .filter(|(_, pattern)| any(pattern))
                .cloned()
                .collect(),
            weakdeps: self
                .weakdeps
                .iter()
                .filter(|(_, pattern)| any(pattern))
                .cloned()
                .collect(),
        }
    }

    /// The file `depmod` writes for the soft dependencies, as [`read`]
    /// reads it back: `modules.softdep`.
    #[must_use]
    pub fn softdeps_written(&self) -> String {
        let mut text = String::from("# Soft dependencies extracted from modules themselves.\n");
        for (softdep, _) in &self.softdeps {
            text.push_str(&softdep.written());
        }
        text
    }

    /// The file `depmod` writes for the weak dependencies, as [`read`]
    /// reads it back: `modules.weakdep`.
    #[must_use]
    pub fn weakdeps_written(&self) -> String {
        let mut text = String::from("# Weak dependencies extracted from modules themselves.\n");
        for (weakdep, _) in &self.weakdeps {
            text.push_str("weakdep ");
            text.push_str(&weakdep.module);
            for name in &weakdep.wanted {
                text.push(' ');
                text.push_str(name);
            }
            text.push('\n');
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Error, Placement, read};
    use crate::Name;

    /// Lines of Debian 13's `modules.softdep`, as `depmod` wrote them: a
    /// module that declares several soft dependencies gets several lines,
    /// the first of them without a `pre:`.
    const SOFTDEP: &str = "# Soft dependencies extracted from modules themselves.\n\
        softdep ext4 pre: crypto-crc32c\n\
        softdep jbd2 pre: crypto-crc32c\n\
        softdep cifs gcm\n\
        softdep cifs ccm\n\
        softdep uhci_hcd pre: ehci_pci\n\
        softdep vfio post: vfio_iommu_type1 vfio_iommu_spapr_tce\n";

    fn placement(pre: &[&str], post: &[&str]) -> Placement {
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        Placement {
            pre: owned(pre),
            post: owned(post),
        }
    }

    #[test]
    fn a_placement_reads_what_comes_after_each_mark_and_nothing_before_the_first() {
        // Partition of the words: before any mark, after `pre:`, after
        // `post:`, a mark again, and no word at all.
        for (words, pre, post) in [
            ("pre: a b", &["a", "b"][..], &[][..]),
            ("post: c", &[], &["c"]),
            ("pre: a post: c d", &["a"], &["c", "d"]),
            ("x pre: a post: c pre: b", &["a", "b"], &["c"]),
            ("gcm", &[], &[]),
            ("", &[], &[]),
            ("pre: post:", &[], &[]),
        ] {
            assert_eq!(Placement::of(words), placement(pre, post), "{words:?}");
        }
        assert!(Placement::of("gcm").is_empty());
        assert!(!Placement::of("post: c").is_empty());
    }

    #[test]
    fn a_module_s_soft_dependency_is_its_first_line_s() {
        let soft = read(SOFTDEP).expect("read");
        let of = |name: &str| {
            soft.softdep(&Name::new(name))
                .map(|softdep| &softdep.placement)
        };
        assert_eq!(of("ext4"), Some(&placement(&["crypto-crc32c"], &[])));
        assert_eq!(of("uhci-hcd"), Some(&placement(&["ehci_pci"], &[])));
        assert_eq!(
            of("vfio"),
            Some(&placement(
                &[],
                &["vfio_iommu_type1", "vfio_iommu_spapr_tce"]
            ))
        );
        // cifs's first line places nothing, and its second is not read.
        assert_eq!(of("cifs"), Some(&placement(&[], &[])));
        assert_eq!(of("vfat"), None);
    }

    #[test]
    fn a_line_s_module_is_a_pattern_compared_with_a_name() {
        let soft = read("softdep crc32c-intel pre: crc16\nsoftdep vf* post: fat\n").expect("read");
        assert!(soft.softdep(&Name::new("crc32c_intel")).is_some());
        assert_eq!(
            soft.softdep(&Name::new("vfat"))
                .map(|softdep| softdep.module.as_str()),
            Some("vf*")
        );
        assert!(soft.softdep(&Name::new("fat")).is_none());
    }

    #[test]
    fn every_weak_line_of_a_module_counts() {
        let soft = read(
            "# Weak dependencies extracted from modules themselves.\n\
             weakdep sdhci_pci leds\n\
             weakdep sdhci-pci mmc_core\n\
             weakdep nvme leds\n",
        )
        .expect("read");
        let sdhci = Name::new("sdhci_pci");
        assert_eq!(
            soft.weakdeps(&sdhci).collect::<Vec<_>>(),
            ["leds", "mmc_core"]
        );
        assert_eq!(
            soft.weakdeps(&Name::new("nvme")).collect::<Vec<_>>(),
            ["leds"]
        );
        assert_eq!(soft.weakdeps(&Name::new("ahci")).count(), 0);
        assert_eq!(soft.weakdep_lines().count(), 3);
    }

    #[test]
    fn what_is_written_is_read_back_as_the_same() {
        let soft = read(&format!("{SOFTDEP}weakdep a b c\n")).expect("read");
        let both = format!("{}{}", soft.softdeps_written(), soft.weakdeps_written());
        let again = read(&both).expect("read back");
        assert_eq!(again.softdep_lines().count(), soft.softdep_lines().count());
        for name in ["ext4", "cifs", "vfio", "uhci_hcd", "a"] {
            let name = Name::new(name);
            assert_eq!(again.softdep(&name), soft.softdep(&name), "{name}");
            assert_eq!(
                again.weakdeps(&name).collect::<Vec<_>>(),
                soft.weakdeps(&name).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn two_files_joined_are_read_as_one_in_their_order() {
        let first = read("softdep vfat pre: fat\nweakdep a b\n").expect("read");
        let second = read("softdep vf* post: nls\nweakdep a c\n").expect("read");
        let joined = first.joined(second);
        assert_eq!(
            joined
                .softdep(&Name::new("vfat"))
                .map(|softdep| softdep.module.as_str()),
            Some("vfat")
        );
        assert_eq!(joined.softdep_lines().count(), 2);
        assert_eq!(
            joined.weakdeps(&Name::new("a")).collect::<Vec<_>>(),
            ["b", "c"]
        );
    }

    #[test]
    fn of_these_the_lines_of_the_modules_kept_are_kept_first_first() {
        let soft = read(SOFTDEP).expect("read");
        let kept = soft.restricted(&BTreeSet::from([Name::new("cifs"), Name::new("ext4")]));
        let modules: Vec<&str> = kept
            .softdep_lines()
            .map(|softdep| softdep.module.as_str())
            .collect();
        assert_eq!(modules, ["ext4", "cifs", "cifs"]);
        assert_eq!(
            kept.softdep(&Name::new("cifs")),
            soft.softdep(&Name::new("cifs"))
        );
    }

    #[test]
    fn a_line_depmod_does_not_write_is_refused_by_its_number() {
        assert_eq!(
            read("softdep a pre: b\noptions a x=1\n"),
            Err(Error::Command {
                line: 2,
                command: "options".to_owned()
            })
        );
        assert_eq!(read("softdep\n"), Err(Error::NoModule { line: 1 }));
        assert_eq!(read("weakdep a[ b\n"), Err(Error::NoModule { line: 1 }));
        assert_eq!(
            read("softdep a pre: \\\n b\n"),
            Err(Error::Backslash { line: 1 })
        );
        // Within a line too: written back without the words before the
        // first mark, it would end in one.
        assert_eq!(read("softdep a\\ x\n"), Err(Error::Backslash { line: 1 }));
        assert_eq!(read("softdep a\n"), Err(Error::Nothing { line: 1 }));
        assert_eq!(read("weakdep a \n"), Err(Error::Nothing { line: 1 }));
        assert_eq!(
            read("\n# nothing\n").expect("empty"),
            read("").expect("empty")
        );
    }
}
