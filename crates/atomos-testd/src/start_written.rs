// SPDX-License-Identifier: Apache-2.0

//! The test daemon's record of what this start wrote beside the image, at
//! `/run/atomos-start-written` (docs/boot/testd.md, `writes-declared`;
//! STD-STRUCT-27): written once as the daemon starts, from the root's
//! writable layer, and read by every claim that asks what the start wrote.
//!
//! An entry is a line: the root's path, escaped as the test world's fields
//! are ([`atomos_tsv::escape`]: a backslash, a tab, a line feed and a
//! carriage return), so that each is one line and no two paths are
//! written alike; after a tab, where it is known, how far into the start it
//! came into the layer, in whole seconds; and a line feed. Written by
//! [`written`], and read by [`read`], a pure function, as it is written
//! alone: a line counts where its line feed ends it, so that a record cut
//! short is refused rather than judged as fewer paths, and what reads is
//! written back as the very text. Fuzzed as `read_start_written`.

/// One entry of the record: a path the start wrote, as the layer holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The root's path: `/` first.
    pub path: String,
    /// How far into the start it came into the layer, in whole seconds,
    /// where that is known.
    pub seconds: Option<u64>,
}

/// Why a record is not one [`written`] writes, by the line, counted from
/// one, where it is not.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line not ended by its line feed: a record cut short.
    #[error("line {line} is not ended by a line feed")]
    Unended {
        /// The line.
        line: usize,
    },
    /// A line of more than two fields.
    #[error("line {line} has more than two fields")]
    Fields {
        /// The line.
        line: usize,
    },
    /// A path that is not the root's -- `/` first -- or not escaped as
    /// the test world's fields are.
    #[error("line {line} is no path as the record writes one")]
    Path {
        /// The line.
        line: usize,
    },
    /// Seconds that are no whole number written as the record writes one:
    /// decimal digits without a leading zero.
    #[error("line {line} says how far into the start in no number the record writes")]
    Seconds {
        /// The line.
        line: usize,
    },
}

/// The entries the record `text` holds, in its order: a pure function, the
/// one reader of the record, which reads only what [`written`] writes.
///
/// # Errors
///
/// [`Malformed`] at the first line that is not as [`written`] writes it:
/// one not ended by its line feed, then of more than two fields, then its
/// path and its seconds, in that order.
pub fn read(text: &str) -> Result<Vec<Entry>, Malformed> {
    text.split_inclusive('\n')
        .enumerate()
        .map(|(index, line)| {
            let number = index + 1;
            line.strip_suffix('\n')
                .ok_or(Malformed::Unended { line: number })
                .and_then(|line| entry(line, number))
        })
        .collect()
}

/// The entry `line`, line `number` of the record and without its line
/// feed, says.
fn entry(line: &str, number: usize) -> Result<Entry, Malformed> {
    let mut fields = line.split('\t');
    let path = fields.next().unwrap_or_default();
    let seconds = fields.next();
    if fields.next().is_some() {
        return Err(Malformed::Fields { line: number });
    }
    let path = unescaped(path)
        .filter(|path| path.starts_with('/'))
        .ok_or(Malformed::Path { line: number })?;
    let seconds = seconds
        .map(|seconds| {
            seconds
                .parse::<u64>()
                .ok()
                .filter(|read| read.to_string() == seconds)
                .ok_or(Malformed::Seconds { line: number })
        })
        .transpose()?;
    Ok(Entry { path, seconds })
}

/// `field` unescaped ([`atomos_tsv::unescape`]), where it is escaped as
/// [`atomos_tsv::escape`] writes a field -- so that it is written back as
/// itself --; none where it is not: a backslash before anything but a
/// backslash, `t`, `n` or `r`, or at its end, or a carriage return as it is.
fn unescaped(field: &str) -> Option<String> {
    let read = atomos_tsv::unescape(field).ok()?;
    (atomos_tsv::escape(&read) == field).then(|| read.into_owned())
}

/// The record of `entries`, in their order, as [`read`] reads it: each
/// entry's path escaped; a tab and its seconds where they are known; and a
/// line feed. A path that is not the root's, `/` first, is written all the
/// same, and reads back as [`Malformed::Path`]: no layer holds one.
#[must_use]
pub fn written(entries: &[Entry]) -> String {
    let mut text = String::new();
    for entry in entries {
        text.push_str(&atomos_tsv::escape(&entry.path));
        if let Some(seconds) = entry.seconds {
            text.push('\t');
            text.push_str(&seconds.to_string());
        }
        text.push('\n');
    }
    text
}

#[cfg(test)]
mod tests {
    //! The start's record, read and written.

    use std::path::Path;

    use atomos_testkit::golden;

    use super::{Entry, Malformed, read, written};

    /// An entry of `path` and `seconds`.
    fn entry(path: &str, seconds: Option<u64>) -> Entry {
        Entry {
            path: path.to_owned(),
            seconds,
        }
    }

    /// One entry of each form the record writes: with and without seconds,
    /// and paths that hold a tab, a backslash before `t` and a line feed.
    fn every_form() -> Vec<Entry> {
        vec![
            entry("/etc/machine-id", None),
            entry("/etc/ld.so.cache", Some(32)),
            entry("/etc/a\\tb", Some(7)),
            entry("/etc/machine-id\tx", Some(0)),
            entry("/etc/hostid\n1", None),
        ]
    }

    /// Technique: equivalence partitioning -- each form of a line the
    /// record writes, and the empty record. Oracle: specification
    /// (docs/boot/testd.md, `writes-declared`) -- a path escaped as the
    /// test world's fields are, its seconds after a tab; and the writer,
    /// which writes back the very text.
    #[test]
    fn every_form_the_record_writes_reads_back_as_itself() {
        let text = "/etc/machine-id\n/etc/ld.so.cache\t32\n/etc/a\\\\tb\t7\n\
                    /etc/machine-id\\tx\t0\n/etc/hostid\\n1\n";
        assert_eq!(read(text), Ok(every_form()));
        assert_eq!(written(&every_form()), text);
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(written(&[]), "");
    }

    /// Technique: equivalence partitioning and boundary value -- a line
    /// cut short, a third field, a path not the root's or not escaped as
    /// written, seconds empty, with a leading zero or sign, past the
    /// largest number or not digits; and a refusal on the second line.
    /// Oracle: specification -- what [`written`] never writes is refused,
    /// at its line.
    #[test]
    fn a_record_not_as_its_writer_writes_it_is_refused_at_its_line() {
        for (text, refused) in [
            ("/a\n/b", Malformed::Unended { line: 2 }),
            ("/a", Malformed::Unended { line: 1 }),
            ("/a\t1\tcopied\n", Malformed::Fields { line: 1 }),
            ("/a\tx\t\n", Malformed::Fields { line: 1 }),
            ("a\n", Malformed::Path { line: 1 }),
            ("\n", Malformed::Path { line: 1 }),
            ("/a\\x\n", Malformed::Path { line: 1 }),
            ("/a\\\n", Malformed::Path { line: 1 }),
            ("/a\r\n", Malformed::Path { line: 1 }),
            ("/a\t\n", Malformed::Seconds { line: 1 }),
            ("/a\t07\n", Malformed::Seconds { line: 1 }),
            ("/a\t+7\n", Malformed::Seconds { line: 1 }),
            ("/a\t18446744073709551616\n", Malformed::Seconds { line: 1 }),
            ("/a\tx\n", Malformed::Seconds { line: 1 }),
            ("/a\n/b\t\n", Malformed::Seconds { line: 2 }),
        ] {
            assert_eq!(read(text), Err(refused), "{text:?}");
        }
        assert_eq!(
            Malformed::Unended { line: 2 }.to_string(),
            "line 2 is not ended by a line feed"
        );
    }

    /// Any entries of any path the root can hold and any seconds.
    fn entries() -> impl proptest::strategy::Strategy<Value = Vec<Entry>> {
        use proptest::strategy::Strategy as _;
        let one = (
            "/[a-z\u{e9}\t\n\r\\\\/]{0,12}",
            proptest::option::of(proptest::num::u64::ANY),
        )
            .prop_map(|(path, seconds)| Entry { path, seconds });
        proptest::collection::vec(one, 0..4)
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property -- any entries, written, and every proper
        /// prefix of what is written. Oracle: the reader and the writer
        /// held to each other: a record written reads back as itself; a
        /// prefix that ends a line reads as the entries before it, whose
        /// writing it is, and every other is refused as cut short.
        #[test]
        fn a_record_written_reads_back_and_each_cut_of_it_is_whole_lines_or_refused(
            listed in entries(),
        ) {
            let whole = written(&listed);
            proptest::prop_assert_eq!(read(&whole), Ok(listed.clone()));
            for end in (0..whole.len()).filter(|&end| whole.is_char_boundary(end)) {
                let cut = &whole[..end];
                match read(cut) {
                    Ok(before) => {
                        proptest::prop_assert_eq!(written(&before), cut);
                        proptest::prop_assert!(listed.starts_with(&before));
                    }
                    Err(refused) => {
                        proptest::prop_assert!(
                            matches!(refused, Malformed::Unended { .. }),
                            "{refused:?}"
                        );
                    }
                }
            }
        }

        /// Technique: property -- any text. Oracle: the writer: whatever
        /// reads is written back as the very text it was read from.
        #[test]
        fn any_text_is_refused_or_read_as_what_writes_it_back(
            text in "[/a\t\n\r\\\\tn 0-9]{0,40}",
        ) {
            if let Ok(entries) = read(&text) {
                proptest::prop_assert_eq!(written(&entries), text);
            }
        }
    }

    /// The seeds of the fuzz target `read_start_written`, each held to its
    /// file of the corpus; `ATOMOS_BLESS=1` writes them again. Technique:
    /// golden -- the corpus's files. Oracle: the writer -- a record of
    /// every form, names that need every escape, and a record cut short
    /// within a line.
    #[test]
    fn the_start_written_s_seeds_are_what_its_writer_writes() {
        let every = written(&every_form());
        let seeds = [
            ("every-form", every.clone()),
            (
                "escaped-names",
                written(&[entry("/etc/\\\t\n\r\\t", None)]),
            ),
            ("cut-short", every[..40].to_owned()),
        ];
        let corpus =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_start_written");
        for (file, seed) in &seeds {
            golden::held(corpus.join(file), seed);
        }
    }
}
