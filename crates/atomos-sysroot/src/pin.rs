// SPDX-License-Identifier: Apache-2.0

//! A component's pin: every file and link it lays into the sysroot, each
//! file by its mode and SHA-256, and the release it is of.
//!
//! The file is plain text, a fact a line, in one order -- the component's
//! line, then its entries by path -- so that a change of what is pinned is a
//! change of its lines and nothing else:
//!
//! ```text
//! component openzfs 2.4.5
//! file usr/include/libzfs/libzfs.h 0644 <64 hexadecimal digits>
//! link usr/lib/x86_64-linux-gnu/libzfs.so libzfs.so.7.0.0
//! ```
//!
//! [`read`] takes only that form, and what it reads [`Pin::text`] writes
//! back byte for byte. A path is the sysroot's own: relative, of printable
//! ASCII without a space, never `.` or `..` among its parts. A link's target
//! is a name in the link's own directory, as libtool's and `ldconfig`'s are,
//! so that no link of the sysroot leads out of it. Lines that begin with `#`
//! are said for whoever opens the file, and read as nothing.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// What the file says first, for whoever opens it.
const HEADER: &str = "\
# A component of atomos's sysroot: every file it lays, by its mode and
# SHA-256, and every link. Written by `cargo xtask sysroot pin` from the
# build facility's result; not edited by hand.
";

/// The largest pin read: a component of a few thousand files.
pub const LARGEST: usize = 1 << 20;

/// What one path of a component is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Entry {
    /// A file, by its mode and its SHA-256.
    File {
        /// Its permission bits, of `0o777` at most.
        mode: u32,
        /// Its SHA-256.
        sha256: [u8; 32],
    },
    /// A symbolic link, to a name in its own directory.
    Link {
        /// What it points to.
        target: String,
    },
}

/// A component of the sysroot, as pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// Its name: the recipe it is built by.
    pub component: String,
    /// The release of that recipe it is.
    pub version: String,
    /// Every path it lays, with what is there.
    pub entries: BTreeMap<String, Entry>,
}

/// Why a pin does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// Larger than [`LARGEST`].
    #[error("{0} bytes, more than a pin holds ({LARGEST})")]
    Large(usize),
    /// Not ended by a newline, as every line of it is.
    #[error("a pin ends with a newline, as each of its lines does")]
    Unended,
    /// Its first line that is not said for a reader is not the component's.
    #[error("line {0}: a pin begins with `component <name> <version>`")]
    Unnamed(usize),
    /// A line of no form this file has.
    #[error("line {line}: {said:?} is no line of a pin")]
    Line {
        /// Where.
        line: usize,
        /// What it says.
        said: String,
    },
    /// A name, a version, a path or a target of a form not taken.
    #[error("line {line}: {said:?} is not {what}")]
    Word {
        /// Where.
        line: usize,
        /// What it says.
        said: String,
        /// What was expected.
        what: &'static str,
    },
    /// A path after one that sorts after it, or the same path again.
    #[error("line {line}: {path} follows {before}: a pin names its paths once, in order")]
    Unordered {
        /// Where.
        line: usize,
        /// The path out of order.
        path: String,
        /// The one before it.
        before: String,
    },
    /// No entry at all.
    #[error("the component {0} pins nothing")]
    Empty(String),
}

impl Pin {
    /// The pin of `component` at `version` laying `entries`.
    #[must_use]
    pub fn new(component: &str, version: &str, entries: BTreeMap<String, Entry>) -> Self {
        Self {
            component: component.to_owned(),
            version: version.to_owned(),
            entries,
        }
    }

    /// The pin as its file is written: [`read`] gives it back.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::from(HEADER);
        let _ = writeln!(text, "component {} {}", self.component, self.version);
        for (path, entry) in &self.entries {
            let _ = match entry {
                Entry::File { mode, sha256 } => {
                    writeln!(text, "file {path} {mode:04o} {}", hex::encode(sha256))
                }
                Entry::Link { target } => writeln!(text, "link {path} {target}"),
            };
        }
        text
    }

    /// The file of the library `name` -- `zfs` for `libzfs.so` -- this
    /// component lays, with its SHA-256: the development link a linker looks
    /// for, followed through the links of its own directory to the file it
    /// names. None where the component lays no such library, or where its
    /// links lead to no file of the pin.
    #[must_use]
    pub fn library(&self, name: &str) -> Option<(&str, &[u8; 32])> {
        if !is_name(name) {
            return None;
        }
        let mut path = format!("{}/lib{name}.so", crate::LIBRARIES);
        // Each step takes another entry: as many steps as there are entries
        // reach every file a chain of links can, and a chain longer than
        // that is a loop.
        for _ in 0..self.entries.len() {
            match self.entries.get_key_value(&path)? {
                (file, Entry::File { sha256, .. }) => return Some((file.as_str(), sha256)),
                (_, Entry::Link { target }) => path = format!("{}/{target}", crate::LIBRARIES),
            }
        }
        None
    }
}

/// `text` as a pin.
///
/// # Errors
///
/// [`Malformed`], naming the first line that is not as written above.
pub fn read(text: &str) -> Result<Pin, Malformed> {
    if text.len() > LARGEST {
        return Err(Malformed::Large(text.len()));
    }
    let body = text.strip_suffix('\n').ok_or(Malformed::Unended)?;
    let mut lines = body
        .split('\n')
        .enumerate()
        .map(|(at, line)| (at + 1, line))
        .filter(|(_, line)| !line.starts_with('#'));
    let (first, named) = lines.next().unwrap_or((1, ""));
    let mut words = named.split(' ');
    let (Some("component"), Some(component), Some(version), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(Malformed::Unnamed(first));
    };
    word(first, component, "a component's name", is_name)?;
    word(first, version, "a version", is_version)?;
    let mut entries = BTreeMap::new();
    let mut before: Option<String> = None;
    for (line, said) in lines {
        let (path, entry) = entry(line, said)?;
        if let Some(before) = before.as_ref().filter(|before| path <= **before) {
            return Err(Malformed::Unordered {
                line,
                path,
                before: before.clone(),
            });
        }
        before = Some(path.clone());
        entries.insert(path, entry);
    }
    if entries.is_empty() {
        return Err(Malformed::Empty(component.to_owned()));
    }
    Ok(Pin::new(component, version, entries))
}

/// One entry's line, read.
fn entry(line: usize, said: &str) -> Result<(String, Entry), Malformed> {
    let words: Vec<&str> = said.split(' ').collect();
    match words.as_slice() {
        ["file", path, mode, sha256] => {
            word(line, path, "a path in the sysroot", is_path)?;
            let mode = Some(*mode)
                .filter(|mode| mode.len() == 4 && mode.starts_with('0'))
                .and_then(|mode| u32::from_str_radix(mode, 8).ok())
                .ok_or_else(|| mistaken(line, mode, "a mode of four octal digits"))?;
            let sha256 = Some(*sha256)
                .filter(|digits| {
                    digits
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
                .and_then(|digits| hex::decode(digits).ok())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| {
                    mistaken(
                        line,
                        sha256,
                        "a SHA-256 in 64 lower-case hexadecimal digits",
                    )
                })?;
            Ok(((*path).to_owned(), Entry::File { mode, sha256 }))
        }
        ["link", path, target] => {
            word(line, path, "a path in the sysroot", is_path)?;
            word(line, target, "a name in the link's own directory", is_name)?;
            let target = (*target).to_owned();
            Ok(((*path).to_owned(), Entry::Link { target }))
        }
        _ => Err(unread(line, said)),
    }
}

/// `said`, held to `holds`: or the error that names it as not `what`.
fn word(
    line: usize,
    said: &str,
    what: &'static str,
    holds: fn(&str) -> bool,
) -> Result<(), Malformed> {
    if holds(said) {
        Ok(())
    } else {
        Err(mistaken(line, said, what))
    }
}

/// The error of `said` at `line`, not being `what`.
fn mistaken(line: usize, said: &str, what: &'static str) -> Malformed {
    Malformed::Word {
        line,
        said: said.to_owned(),
        what,
    }
}

/// The error of a line of no form a pin has.
fn unread(line: usize, said: &str) -> Malformed {
    Malformed::Line {
        line,
        said: said.to_owned(),
    }
}

/// A name of one part: printable ASCII but a space and a slash, and neither
/// `.` nor `..`.
fn is_name(said: &str) -> bool {
    !said.is_empty()
        && said != "."
        && said != ".."
        && said
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
}

/// A version: a name that begins with a digit.
fn is_version(said: &str) -> bool {
    is_name(said) && said.starts_with(|first: char| first.is_ascii_digit())
}

/// A path in the sysroot: names joined by one slash each.
pub(crate) fn is_path(said: &str) -> bool {
    said.split('/').all(is_name)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{Entry, LARGEST, Malformed, Pin, read};

    /// A pin of the form OpenZFS's takes.
    fn openzfs() -> Pin {
        let mut entries = BTreeMap::new();
        entries.insert(
            "usr/include/libzfs/libzfs.h".to_owned(),
            Entry::File {
                mode: 0o644,
                sha256: [0xab; 32],
            },
        );
        entries.insert(
            "usr/lib/x86_64-linux-gnu/libzfs.so".to_owned(),
            Entry::Link {
                target: "libzfs.so.7.0.0".to_owned(),
            },
        );
        entries.insert(
            "usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0".to_owned(),
            Entry::File {
                mode: 0o755,
                sha256: [0x01; 32],
            },
        );
        Pin::new("openzfs", "2.4.5", entries)
    }

    #[test]
    fn a_pin_is_written_a_fact_a_line_and_read_back_as_it_was() {
        // Requirement: the pin's format (module documentation). Technique:
        // a known answer. Oracle: the format as the documentation writes it.
        let pin = openzfs();
        let text = pin.text();
        let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
        assert_eq!(
            lines,
            [
                "component openzfs 2.4.5".to_owned(),
                format!("file usr/include/libzfs/libzfs.h 0644 {}", "ab".repeat(32)),
                "link usr/lib/x86_64-linux-gnu/libzfs.so libzfs.so.7.0.0".to_owned(),
                format!(
                    "file usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0 0755 {}",
                    "01".repeat(32)
                ),
            ]
        );
        assert_eq!(read(&text), Ok(pin));
    }

    #[test]
    fn a_library_is_the_file_its_development_link_leads_to() {
        // Requirement: `link` takes libraries by the linker's names, and
        // links the pinned file (zfssysroot, item 3). Technique: a known
        // answer, a chain of links, and each way a chain ends in no file.
        // Oracle: `-lzfs` finds `libzfs.so`, which names the file.
        let mut pin = openzfs();
        assert_eq!(
            pin.library("zfs"),
            Some(("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0", &[0x01; 32]))
        );
        let link = |target: &str| Entry::Link {
            target: target.to_owned(),
        };
        let libraries = "usr/lib/x86_64-linux-gnu";
        pin.entries
            .insert(format!("{libraries}/libnvpair.so"), link("libnvpair.so.3"));
        pin.entries.insert(
            format!("{libraries}/libnvpair.so.3"),
            link("libzfs.so.7.0.0"),
        );
        assert_eq!(
            pin.library("nvpair").map(|(file, _)| file),
            Some("usr/lib/x86_64-linux-gnu/libzfs.so.7.0.0"),
            "through two links"
        );
        pin.entries
            .insert(format!("{libraries}/libloop.so"), link("libloop.so"));
        pin.entries
            .insert(format!("{libraries}/libgone.so"), link("libgone.so.1"));
        for name in ["loop", "gone", "uutil", "zfs/../zfs", ""] {
            assert_eq!(pin.library(name), None, "{name:?}");
        }
    }

    #[test]
    fn every_line_of_no_form_a_pin_has_is_refused_by_its_number() {
        // Requirement: a pin reads strictly. Technique: one case per
        // refusal. Oracle: the format, and the line each case breaks.
        let pin = openzfs().text();
        let replaced = |from: &str, to: &str| pin.replacen(from, to, 1);
        let digest = "ab".repeat(32);
        let cases: Vec<(String, Malformed)> = vec![
            (String::new(), Malformed::Unended),
            ("component openzfs\n".to_owned(), Malformed::Unnamed(1)),
            (
                replaced("component openzfs 2.4.5", "component open/zfs 2.4.5"),
                Malformed::Word {
                    line: 4,
                    said: "open/zfs".to_owned(),
                    what: "a component's name",
                },
            ),
            (
                replaced("openzfs 2.4.5", "openzfs v2"),
                Malformed::Word {
                    line: 4,
                    said: "v2".to_owned(),
                    what: "a version",
                },
            ),
            (
                replaced("libzfs.h 0644", "libzfs.h 644"),
                Malformed::Word {
                    line: 5,
                    said: "644".to_owned(),
                    what: "a mode of four octal digits",
                },
            ),
            (
                replaced("libzfs.h 0644", "libzfs.h 0648"),
                Malformed::Word {
                    line: 5,
                    said: "0648".to_owned(),
                    what: "a mode of four octal digits",
                },
            ),
            (
                replaced(&digest, &digest.to_uppercase()),
                Malformed::Word {
                    line: 5,
                    said: digest.to_uppercase(),
                    what: "a SHA-256 in 64 lower-case hexadecimal digits",
                },
            ),
            (
                replaced(&digest, &digest[2..]),
                Malformed::Word {
                    line: 5,
                    said: digest[2..].to_owned(),
                    what: "a SHA-256 in 64 lower-case hexadecimal digits",
                },
            ),
            (
                replaced("usr/include/libzfs/", "usr/include/../"),
                Malformed::Word {
                    line: 5,
                    said: "usr/include/../libzfs.h".to_owned(),
                    what: "a path in the sysroot",
                },
            ),
            (
                replaced("libzfs.so libzfs.so.7.0.0", "libzfs.so ../libzfs.so.7.0.0"),
                Malformed::Word {
                    line: 6,
                    said: "../libzfs.so.7.0.0".to_owned(),
                    what: "a name in the link's own directory",
                },
            ),
            (
                replaced("link usr", "hardlink usr"),
                Malformed::Line {
                    line: 6,
                    said: "hardlink usr/lib/x86_64-linux-gnu/libzfs.so libzfs.so.7.0.0".to_owned(),
                },
            ),
            (pin.trim_end().to_owned(), Malformed::Unended),
            (
                format!("{pin}\n"),
                Malformed::Line {
                    line: 8,
                    said: String::new(),
                },
            ),
            (
                "component openzfs 2.4.5\n".to_owned(),
                Malformed::Empty("openzfs".to_owned()),
            ),
            ("x".repeat(LARGEST + 1), Malformed::Large(LARGEST + 1)),
        ];
        for (text, refused) in cases {
            assert_eq!(read(&text), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn a_path_named_twice_or_out_of_order_is_refused() {
        // Requirement: one order, each path once. Technique: both breaks.
        // Oracle: the order of paths as strings.
        let text = "component openzfs 2.4.5\nlink b/c d\nlink a/b c\n";
        assert_eq!(
            read(text),
            Err(Malformed::Unordered {
                line: 3,
                path: "a/b".to_owned(),
                before: "b/c".to_owned(),
            })
        );
        let twice = "component openzfs 2.4.5\nlink a/b c\nlink a/b c\n";
        assert!(matches!(
            read(twice),
            Err(Malformed::Unordered { line: 3, .. })
        ));
    }

    /// A name a pin takes.
    fn name() -> impl Strategy<Value = String> {
        "[a-z0-9_+.-]{1,12}".prop_filter("neither . nor ..", |name| name != "." && name != "..")
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_pin_written_reads_back_as_it_was(
            files in prop::collection::btree_map(
                prop::collection::vec(name(), 1..4).prop_map(|parts| parts.join("/")),
                (0u32..0o1000, prop::array::uniform32(any::<u8>()), prop::option::of(name())),
                1..8,
            ),
        ) {
            // Requirement: what is written is read back (module
            // documentation). Technique: a property over generated pins.
            // Oracle: the identity.
            let entries = files
                .into_iter()
                .map(|(path, (mode, sha256, link))| {
                    let entry = link.map_or(Entry::File { mode, sha256 }, |target| Entry::Link { target });
                    (path, entry)
                })
                .collect();
            let pin = Pin::new("openzfs", "2.4.5", entries);
            prop_assert_eq!(read(&pin.text()), Ok(pin));
        }

        #[test]
        fn whatever_text_is_read_or_refused_and_a_path_read_stays_inside(text in "\\PC{0,200}") {
            // Requirement: no path of a pin leads out of the sysroot.
            // Technique: a property over arbitrary text. Oracle: the
            // path's parts.
            if let Ok(pin) = read(&text) {
                for path in pin.entries.keys() {
                    prop_assert!(!path.starts_with('/'));
                    prop_assert!(path.split('/').all(|part| part != ".." && part != "."));
                }
            }
        }
    }
}
