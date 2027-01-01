// SPDX-License-Identifier: Apache-2.0

//! A component's pin: every file and link it lays into the sysroot, each
//! file by its mode and SHA-256, the release it is of, and the step key the
//! build facility built it under.
//!
//! The file is plain text, a fact a line, in one order -- the component's
//! line, the key's, then its entries by path -- so that a change of what is
//! pinned is a change of its lines and nothing else:
//!
//! ```text
//! component openzfs 2.4.5
//! key <64 hexadecimal digits>
//! file usr/include/libzfs/libzfs.h 0644 <64 hexadecimal digits>
//! link usr/lib/x86_64-linux-gnu/libzfs.so libzfs.so.7.0.0
//! ```
//!
//! The key is the content address the facility keeps the recipe's result
//! under, a digest of everything the result is built from -- the recipe's
//! module and the code it reaches (its epoch), the release, its source and
//! switches, the packages of its environment: other bytes than the pin's,
//! made under the pin's key, are a build that is not reproducible, and
//! under another key, a pin of an older recipe ([`crate::laid::lay`] tells
//! the two apart).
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
# SHA-256, and every link. Written by `cargo xtask sysroot update` from the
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
    /// The step's address the build facility built it under: the content address
    /// its result is kept under in the store.
    pub step_address: [u8; 32],
    /// Every path it lays, with what is there.
    pub entries: BTreeMap<String, Entry>,
}

atomos_error::error! {
    /// Why a pin does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// The line after the component's is not the step key's.
        #[error(
            "line {0}: a pin's component is followed by `key <step key>`, the key it was built under"
        )]
        Unkeyed(usize),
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
}

impl Pin {
    /// The pin of `component` at `version`, built under the step key `key`,
    /// laying `entries`.
    #[must_use]
    pub fn new(
        component: &str,
        version: &str,
        key: [u8; 32],
        entries: BTreeMap<String, Entry>,
    ) -> Self {
        Self {
            component: component.to_owned(),
            version: version.to_owned(),
            step_address: key,
            entries,
        }
    }

    /// The pin as its file is written: [`read`] gives it back.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::from(HEADER);
        let _ = writeln!(text, "component {} {}", self.component, self.version);
        let _ = writeln!(
            text,
            "key {}",
            atomos_hexadecimal::encode(self.step_address)
        );
        for (path, entry) in &self.entries {
            let _ = match entry {
                Entry::File { mode, sha256 } => {
                    writeln!(
                        text,
                        "file {path} {mode:04o} {}",
                        atomos_hexadecimal::encode(sha256)
                    )
                }
                Entry::Link { target } => writeln!(text, "link {path} {target}"),
            };
        }
        text
    }

    /// The file of the library `name` -- `zfs` for `libzfs.so` -- this
    /// component lays, with its SHA-256: the development link a linker looks
    /// for in the first directory of [`crate::LIBRARIES`] that holds it,
    /// followed through the links of that directory to the file it names.
    /// None where the component lays no such library, or where its links
    /// lead to no file of the pin.
    #[must_use]
    pub fn library(&self, name: &str) -> Option<(&str, &[u8; 32])> {
        if !is_name(name) {
            return None;
        }
        let directory = crate::LIBRARIES.into_iter().find(|directory| {
            self.entries
                .contains_key(&format!("{directory}/lib{name}.so"))
        })?;
        let mut path = format!("{directory}/lib{name}.so");
        // Each step takes another entry: as many steps as there are entries
        // reach every file a chain of links can, and a chain longer than
        // that is a loop.
        for _ in 0..self.entries.len() {
            match self.entries.get_key_value(&path)? {
                (file, Entry::File { sha256, .. }) => return Some((file.as_str(), sha256)),
                (_, Entry::Link { target }) => path = format!("{directory}/{target}"),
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
    let key = match lines.next() {
        Some((line, said)) => match said.split_once(' ') {
            Some(("key", key)) => {
                digest(line, key, "a step key in 64 lower-case hexadecimal digits")?
            }
            _ => return Err(Malformed::Unkeyed(line)),
        },
        None => return Err(Malformed::Unkeyed(first + 1)),
    };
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
    Ok(Pin::new(component, version, key, entries))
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
            let sha256 = digest(
                line,
                sha256,
                "a SHA-256 in 64 lower-case hexadecimal digits",
            )?;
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

/// `said`, 32 bytes in 64 lower-case hexadecimal digits: or the error that
/// names it as not `what`.
fn digest(line: usize, said: &str, what: &'static str) -> Result<[u8; 32], Malformed> {
    atomos_hexadecimal::decode(said).map_err(|_| mistaken(line, said, what))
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

    /// The step key the test's pins are built under.
    const KEY: [u8; 32] = [0xcd; 32];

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
        Pin::new("openzfs", "2.4.5", KEY, entries)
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
                format!("key {}", "cd".repeat(32)),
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
    fn a_library_of_the_line_s_layout_is_found_in_usr_lib_and_multiarch_comes_first() {
        // Requirement: a component the line's recipes build lays its
        // libraries in the line's `/usr/lib` (atomos_base_line::BASE), and
        // `link` takes them there (mediacodec, the FFmpeg component).
        // Technique: a chain of links in `usr/lib`; the same name in both
        // directories. Oracle: `crate::LIBRARIES`' order, multiarch first.
        let file = |byte: u8| Entry::File {
            mode: 0o644,
            sha256: [byte; 32],
        };
        let link = |target: &str| Entry::Link {
            target: target.to_owned(),
        };
        let entries = BTreeMap::from([
            (
                "usr/lib/libavcodec.so".to_owned(),
                link("libavcodec.so.63.24.100"),
            ),
            (
                "usr/lib/libavcodec.so.63".to_owned(),
                link("libavcodec.so.63.24.100"),
            ),
            ("usr/lib/libavcodec.so.63.24.100".to_owned(), file(0x02)),
            ("usr/lib/libz.so".to_owned(), link("libz.so.1")),
            ("usr/lib/libz.so.1".to_owned(), file(0x03)),
            (
                "usr/lib/x86_64-linux-gnu/libz.so".to_owned(),
                link("libz.so.1.3"),
            ),
            (
                "usr/lib/x86_64-linux-gnu/libz.so.1.3".to_owned(),
                file(0x04),
            ),
        ]);
        let pin = Pin::new("ffmpeg", "9.1", KEY, entries);
        assert_eq!(
            pin.library("avcodec"),
            Some(("usr/lib/libavcodec.so.63.24.100", &[0x02; 32]))
        );
        assert_eq!(
            pin.library("z"),
            Some(("usr/lib/x86_64-linux-gnu/libz.so.1.3", &[0x04; 32])),
            "multiarch is looked in first"
        );
        assert_eq!(pin.library("avformat"), None);
    }

    #[test]
    fn every_line_of_no_form_a_pin_has_is_refused_by_its_number() {
        // Requirement: a pin reads strictly. Technique: one case per
        // refusal. Oracle: the format, and the line each case breaks.
        let pin = openzfs().text();
        let replaced = |from: &str, to: &str| pin.replacen(from, to, 1);
        let digest = "ab".repeat(32);
        let key = format!("key {}\n", "cd".repeat(32));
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
                    line: 6,
                    said: "644".to_owned(),
                    what: "a mode of four octal digits",
                },
            ),
            (
                replaced("libzfs.h 0644", "libzfs.h 0648"),
                Malformed::Word {
                    line: 6,
                    said: "0648".to_owned(),
                    what: "a mode of four octal digits",
                },
            ),
            (
                replaced(&digest, &digest.to_uppercase()),
                Malformed::Word {
                    line: 6,
                    said: digest.to_uppercase(),
                    what: "a SHA-256 in 64 lower-case hexadecimal digits",
                },
            ),
            (
                replaced(&digest, &digest[2..]),
                Malformed::Word {
                    line: 6,
                    said: digest[2..].to_owned(),
                    what: "a SHA-256 in 64 lower-case hexadecimal digits",
                },
            ),
            (
                replaced("usr/include/libzfs/", "usr/include/../"),
                Malformed::Word {
                    line: 6,
                    said: "usr/include/../libzfs.h".to_owned(),
                    what: "a path in the sysroot",
                },
            ),
            (
                replaced("libzfs.so libzfs.so.7.0.0", "libzfs.so ../libzfs.so.7.0.0"),
                Malformed::Word {
                    line: 7,
                    said: "../libzfs.so.7.0.0".to_owned(),
                    what: "a name in the link's own directory",
                },
            ),
            (
                replaced("link usr", "hardlink usr"),
                Malformed::Line {
                    line: 7,
                    said: "hardlink usr/lib/x86_64-linux-gnu/libzfs.so libzfs.so.7.0.0".to_owned(),
                },
            ),
            (pin.trim_end().to_owned(), Malformed::Unended),
            (
                format!("{pin}\n"),
                Malformed::Line {
                    line: 9,
                    said: String::new(),
                },
            ),
            (
                format!("component openzfs 2.4.5\n{key}"),
                Malformed::Empty("openzfs".to_owned()),
            ),
            ("x".repeat(LARGEST + 1), Malformed::Large(LARGEST + 1)),
        ];
        for (text, refused) in cases {
            assert_eq!(read(&text), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn a_pin_without_the_step_address_after_its_component_is_refused_by_its_line() {
        // Requirement: a pin names the step key its component was built
        // under, after the component's line (module documentation).
        // Technique: one case per refusal -- the key's line missing, the
        // pin ending after the component, a key not of the digest's form.
        // Oracle: the format, and the line each case breaks.
        let pin = openzfs().text();
        let key = format!("key {}\n", "cd".repeat(32));
        let cases: Vec<(String, Malformed)> = vec![
            (pin.replacen(&key, "", 1), Malformed::Unkeyed(5)),
            (
                "component openzfs 2.4.5\n".to_owned(),
                Malformed::Unkeyed(2),
            ),
            (
                pin.replacen(&key, &format!("key {}\n", "CD".repeat(32)), 1),
                Malformed::Word {
                    line: 5,
                    said: "CD".repeat(32),
                    what: "a step key in 64 lower-case hexadecimal digits",
                },
            ),
        ];
        for (text, refused) in cases {
            assert_eq!(read(&text), Err(refused), "{text:?}");
        }
    }

    #[test]
    fn a_path_named_twice_or_out_of_order_is_refused() {
        // Requirement: one order, each path once. Technique: both breaks.
        // Oracle: the order of paths as strings.
        let key = "cd".repeat(32);
        let text = format!("component openzfs 2.4.5\nkey {key}\nlink b/c d\nlink a/b c\n");
        assert_eq!(
            read(&text),
            Err(Malformed::Unordered {
                line: 4,
                path: "a/b".to_owned(),
                before: "b/c".to_owned(),
            })
        );
        let twice = format!("component openzfs 2.4.5\nkey {key}\nlink a/b c\nlink a/b c\n");
        assert!(matches!(
            read(&twice),
            Err(Malformed::Unordered { line: 4, .. })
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
            key in prop::array::uniform32(any::<u8>()),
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
            let pin = Pin::new("openzfs", "2.4.5", key, entries);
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
