// SPDX-License-Identifier: Apache-2.0

//! What each file a machine copies was copied from (roadmap M3.227): the
//! record `atomos test` lays in the test's layer at [`crate::SOURCES`], for
//! the daemon on the machine to hold the copies' claims to -- that a file
//! holds what its source holds (`file-matches-source`), has the mode its
//! source gives it (`mode-from-source`), and that a tree holds what its
//! source tree holds, and nothing it leaves out (`tree-matches-source`).
//!
//! ```text
//! file<TAB>/etc/motd<TAB><TAB>4f1c...e2<TAB>644
//! directory<TAB>/srv/www<TAB><TAB>-<TAB>-
//! file<TAB>/srv/www<TAB>index.html<TAB>9a0b...41<TAB>644
//! link<TAB>/srv/www<TAB>latest<TAB>index.html<TAB>-
//! absent<TAB>/srv/www<TAB>.git<TAB>-<TAB>-
//! ```
//!
//! (each `<TAB>` a tab)
//! A line for each place a copy laid: its kind -- `file`, `link` or
//! `directory` -- the copy's own place, the files block's `to`, the place
//! below it relative to it (empty for the copy itself), what it holds -- a
//! file's SHA-256 in hexadecimal, a link's target as it is stored, `-` for a
//! directory -- and the mode the source gives a file, in octal: Git's,
//! which its executable bit decides, `-` for the others. And a line
//! `absent` for each name a tree copied without its dot files leaves out,
//! the top-most only: nothing is to be there. Each field is escaped as the
//! world's are ([`crate::escape`]).
//!
//! **Never a source's bytes.** `atomos test` reads each source from the
//! project, by the reader the build copied it with, and writes its digest
//! alone: the operator's file may be a secret, and what crosses into the
//! test's layer is what anybody holding the image could compute from the
//! copy it already carries. The daemon says whether the copy holds, never
//! the digest, nor a byte of the file.
//!
//! The record is the test's, not the image's: the build reads no source
//! for its claims (§13), and nothing of it ships (Q-146). An image tested
//! without its project has none, and its copies' claims are said not
//! asked. The writer, `atomos test`, and the reader, the daemon, hold it by
//! this one definition (§5d rule 28).

/// What a copy laid at one place, as its source says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A regular file: the SHA-256 of what its source holds, and the mode
    /// its source gives it where the copy declares none (Git's).
    File {
        /// The SHA-256 of the source's bytes.
        sha256: [u8; SHA256],
        /// The mode its source gives it: `0644`, or `0755` for a source its
        /// owner may execute.
        mode: u32,
    },
    /// A symbolic link, copied as a link: its target as it is stored.
    Link {
        /// What it points at, unresolved.
        target: String,
    },
    /// A directory.
    Directory,
    /// Nothing: a dot name a tree copied without its dot files leaves out.
    Absent,
}

/// The length of a SHA-256, in bytes.
pub const SHA256: usize = 32;

/// One place a copy laid, and what its source says is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laid {
    /// The copy's own place: the files block's `to`, absolute.
    pub copy: String,
    /// The place below it, relative to it, a tree's entry: empty for the
    /// copy itself.
    pub relative: String,
    /// What its source says is there.
    pub content: Content,
}

atomos_error::error! {
    /// A record that is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line of no kind there is.
        #[error(
            "sources, line {line}: {word:?} is no kind of line -- a line is `file`, `link`, `directory` or `absent`, and its fields"
        )]
        Unknown {
            /// The line, counted from one.
            line: usize,
            /// The word it starts with.
            word: String,
        },
        /// A line with another number of fields than four after its word.
        #[error("sources, line {line}: a line has {FIELDS} fields after its word, not {given}")]
        Fields {
            /// The line, counted from one.
            line: usize,
            /// How many fields it has after its word.
            given: usize,
        },
        /// A file's digest that is no SHA-256 in lower-case hexadecimal: not
        /// repeated, since a digest is the one field whose text tells about a
        /// source.
        #[error("sources, line {line}: a file's digest is a SHA-256 in lower-case hexadecimal")]
        Digest {
            /// The line, counted from one.
            line: usize,
        },
        /// A field that does not say what its kind of line says there.
        #[error("sources, line {line}: {what}, not {found:?}")]
        Field {
            /// The line, counted from one.
            line: usize,
            /// What the field says, for its kind.
            what: &'static str,
            /// What it holds.
            found: String,
        },
    }
}

/// How many fields follow a line's word.
const FIELDS: usize = 4;

/// What a field says where its kind of line has nothing to say.
const NONE: &str = "-";

/// The most a mode holds: the permission bits and the setuid, setgid and
/// sticky bits.
const MOST_MODE: u32 = 0o7777;

/// The line of `laid`, each field escaped, ended by a newline.
#[must_use]
pub fn written(laid: &Laid) -> String {
    let (word, value, mode) = match &laid.content {
        Content::File { sha256, mode } => (
            "file",
            atomos_hexadecimal::encode(sha256),
            format!("{mode:o}"),
        ),
        Content::Link { target } => ("link", target.clone(), NONE.to_owned()),
        Content::Directory => ("directory", NONE.to_owned(), NONE.to_owned()),
        Content::Absent => ("absent", NONE.to_owned(), NONE.to_owned()),
    };
    let mut out = String::from(word);
    for field in [laid.copy.as_str(), &laid.relative, &value, &mode] {
        out.push('\t');
        out.push_str(&crate::escape(field));
    }
    out.push('\n');
    out
}

/// Every place of `record`, in its order.
///
/// # Errors
///
/// [`Error`] for the first line of no kind there is, with another number
/// of fields than four, or with a digest that is no SHA-256 in lower-case
/// hexadecimal, a mode that is no octal permission, or a value or a mode
/// where its kind has none.
pub fn read(record: &str) -> Result<Vec<Laid>, Error> {
    // Split at each newline alone, as the world is: a field ending in a
    // carriage return is read back whole.
    record
        .split_terminator('\n')
        .enumerate()
        .filter(|(_, text)| !text.is_empty())
        .map(|(index, text)| line(index + 1, text))
        .collect()
}

/// The place one line of a record says, `line` its number.
fn line(line: usize, text: &str) -> Result<Laid, Error> {
    let mut fields = text.split('\t').map(crate::unescape);
    let word = fields.next().unwrap_or_default();
    let fields: Vec<String> = fields.collect();
    let [copy, relative, value, mode] =
        <[String; FIELDS]>::try_from(fields).map_err(|fields| Error::Fields {
            line,
            given: fields.len(),
        })?;
    let refused = |what, found: &str| Error::Field {
        line,
        what,
        found: found.to_owned(),
    };
    let none = |what, found: &str| {
        if found == NONE {
            Ok(())
        } else {
            Err(refused(what, found))
        }
    };
    let content = match word.as_str() {
        "file" => Content::File {
            sha256: digest(&value).ok_or(Error::Digest { line })?,
            mode: u32::from_str_radix(&mode, 8)
                .ok()
                .filter(|bits| *bits <= MOST_MODE && !mode.starts_with(['+', '-']))
                .ok_or_else(|| refused("a file's mode is an octal permission", &mode))?,
        },
        "link" => {
            none("a link has no mode, `-`", &mode)?;
            Content::Link { target: value }
        }
        "directory" => {
            none("a directory holds no value, `-`", &value)?;
            none("a directory's mode is not its source's, `-`", &mode)?;
            Content::Directory
        }
        "absent" => {
            none("nothing absent holds a value, `-`", &value)?;
            none("nothing absent has a mode, `-`", &mode)?;
            Content::Absent
        }
        _ => return Err(Error::Unknown { line, word }),
    };
    Ok(Laid {
        copy,
        relative,
        content,
    })
}

/// The SHA-256 `text` writes in lower-case hexadecimal, as the workspace's
/// one codec writes one (decision 0053), or none.
fn digest(text: &str) -> Option<[u8; SHA256]> {
    atomos_hexadecimal::decode(text).ok()
}

#[cfg(test)]
mod tests {
    //! The record of the copies' sources (roadmap M3.227), written by
    //! `atomos test` and read by the daemon. Technique: equivalence
    //! partitions of the three kinds of line and of each field's refusals,
    //! and a property: every record written reads back as itself. Oracle:
    //! the format as the module's documentation states it.

    use proptest::prelude::*;

    use super::{Content, Error, Laid, SHA256, read, written};

    fn file(copy: &str, relative: &str, byte: u8, mode: u32) -> Laid {
        Laid {
            copy: copy.to_owned(),
            relative: relative.to_owned(),
            content: Content::File {
                sha256: [byte; SHA256],
                mode,
            },
        }
    }

    /// Verifies: REQ-TEST-861. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_of_line_is_written_as_the_format_says_and_read_back() {
        let motd = file("/etc/motd", "", 0xab, 0o644);
        let root = Laid {
            copy: "/srv/www".to_owned(),
            relative: String::new(),
            content: Content::Directory,
        };
        let link = Laid {
            copy: "/srv/www".to_owned(),
            relative: "latest".to_owned(),
            content: Content::Link {
                target: "pages/index.html".to_owned(),
            },
        };
        let tool = file("/srv/www", "bin/run", 0x01, 0o755);
        let git = Laid {
            copy: "/srv/www".to_owned(),
            relative: ".git".to_owned(),
            content: Content::Absent,
        };
        let record: String = [&motd, &root, &link, &tool, &git]
            .into_iter()
            .map(written)
            .collect();
        assert_eq!(
            record,
            format!(
                "file\t/etc/motd\t\t{}\t644\n\
                 directory\t/srv/www\t\t-\t-\n\
                 link\t/srv/www\tlatest\tpages/index.html\t-\n\
                 file\t/srv/www\tbin/run\t{}\t755\n\
                 absent\t/srv/www\t.git\t-\t-\n",
                "ab".repeat(SHA256),
                "01".repeat(SHA256)
            )
        );
        assert_eq!(read(&record), Ok(vec![motd, root, link, tool, git]));
    }

    /// Verifies: REQ-TEST-861. Technique: boundary. Oracle: specification.
    #[test]
    fn a_line_with_a_tab_or_a_newline_in_a_name_reads_back_whole() {
        let laid = Laid {
            copy: "/srv/a\tb".to_owned(),
            relative: "c\nd\r".to_owned(),
            content: Content::Link {
                target: "e\\f".to_owned(),
            },
        };
        assert_eq!(read(&written(&laid)), Ok(vec![laid]));
    }

    /// Verifies: REQ-TEST-861. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_line_holds_nothing() {
        assert_eq!(read("\n\n"), Ok(Vec::new()));
    }

    /// Verifies: REQ-TEST-861. Technique: fault-injection. Oracle: specification.
    #[test]
    fn every_line_that_is_not_one_is_refused_where_it_is() {
        let digest = "ab".repeat(SHA256);
        let refused = |text: &str| read(text).expect_err(text);
        assert_eq!(
            refused("\nfifo\t/a\t\t-\t-\n"),
            Error::Unknown {
                line: 2,
                word: "fifo".to_owned()
            }
        );
        assert_eq!(
            refused("file\t/a\t\tab\n"),
            Error::Fields { line: 1, given: 3 }
        );
        assert_eq!(
            refused("directory\t/a\t\t-\t-\t-\n"),
            Error::Fields { line: 1, given: 5 }
        );
        for (text, what, found) in [
            (
                format!("file\t/a\t\t{digest}\t10000"),
                "a file's mode is an octal permission",
                "10000",
            ),
            (
                format!("file\t/a\t\t{digest}\t+644"),
                "a file's mode is an octal permission",
                "+644",
            ),
            (
                format!("file\t/a\t\t{digest}\t-"),
                "a file's mode is an octal permission",
                "-",
            ),
            (
                format!("file\t/a\t\t{digest}\t9"),
                "a file's mode is an octal permission",
                "9",
            ),
            (
                "link\t/a\t\tb\t777".to_owned(),
                "a link has no mode, `-`",
                "777",
            ),
            (
                "directory\t/a\t\tb\t-".to_owned(),
                "a directory holds no value, `-`",
                "b",
            ),
            (
                "directory\t/a\t\t-\t755".to_owned(),
                "a directory's mode is not its source's, `-`",
                "755",
            ),
            (
                "absent\t/a\t.b\tc\t-".to_owned(),
                "nothing absent holds a value, `-`",
                "c",
            ),
            (
                "absent\t/a\t.b\t-\t644".to_owned(),
                "nothing absent has a mode, `-`",
                "644",
            ),
        ] {
            let error = refused(&text);
            assert_eq!(
                error,
                Error::Field {
                    line: 1,
                    what,
                    found: found.to_owned()
                },
                "{text}"
            );
            assert_eq!(
                error.to_string(),
                format!("sources, line 1: {what}, not {found:?}")
            );
        }
        assert_eq!(
            Error::Unknown {
                line: 3,
                word: "x".to_owned()
            }
            .to_string(),
            "sources, line 3: \"x\" is no kind of line -- a line is `file`, `link`, \
             `directory` or `absent`, and its fields"
        );
        assert_eq!(
            Error::Fields { line: 4, given: 2 }.to_string(),
            "sources, line 4: a line has 4 fields after its word, not 2"
        );
    }

    /// Verifies: REQ-TEST-861. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_digest_that_is_not_one_is_refused_without_its_text() {
        // Of all the fields, a digest's alone tells about a source.
        let digest = "ab".repeat(SHA256);
        for text in [
            format!("file\t/a\t\t{}\t644", &digest[1..]),
            format!("file\t/a\t\t{}\t644", digest.to_uppercase()),
            format!("file\t/a\t\tg{}\t644", &digest[1..]),
        ] {
            let error = read(&text).expect_err(&text);
            assert_eq!(error, Error::Digest { line: 1 }, "{text}");
            assert_eq!(
                error.to_string(),
                "sources, line 1: a file's digest is a SHA-256 in lower-case hexadecimal"
            );
        }
    }

    fn content() -> impl Strategy<Value = Content> {
        prop_oneof![
            (any::<[u8; SHA256]>(), 0u32..=0o7777)
                .prop_map(|(sha256, mode)| Content::File { sha256, mode }),
            any::<String>().prop_map(|target| Content::Link { target }),
            Just(Content::Directory),
            Just(Content::Absent),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-861. Technique: property. Oracle: relation.
        #[test]
        fn every_record_written_reads_back_as_itself(
            places in proptest::collection::vec((any::<String>(), any::<String>(), content()), 0..8)
        ) {
            let places: Vec<Laid> = places
                .into_iter()
                .map(|(copy, relative, content)| Laid { copy, relative, content })
                .collect();
            let record: String = places.iter().map(written).collect();
            prop_assert_eq!(read(&record), Ok(places));
        }
    }
}
