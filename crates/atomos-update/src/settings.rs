// SPDX-License-Identifier: Apache-2.0

//! What the build tells the updater, in the file it writes beside it: a line
//! for each setting, its name, a space, its value -- the project and the
//! machine an update must be signed for, and on a server of a site's
//! cluster the cluster, whose quorum its restarts are admitted by (roadmap
//! M5.244). Lines beginning with `#` are the header every file atomos
//! writes carries. The build writes them with [`Settings::written`] and
//! the program reads them with [`read`]: a name holds no white space, the
//! updater's own rule, which the writer holds what it writes to as well, so
//! that it writes nothing the updater refuses.

use std::fmt::Write as _;

/// Where the build writes it.
pub const FILE: &str = "etc/atomos/update";

/// What the settings say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The project the machine is of.
    pub project: String,
    /// The machine, as the project names it: the class's name for each of a
    /// class's devices, which run one image.
    pub machine: String,
    /// The site's cluster this machine is a server of, by its name: each
    /// of its members holds a voter of its etcd (decision 0148), and a
    /// restart is admitted only while the others keep the quorum without
    /// it. None on a machine of no cluster.
    pub cluster: Option<String>,
}

/// Why the settings do not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no setting this file has, or one twice.
    #[error("line {line} of the update's settings, {text:?}, is {why}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What it says.
        text: String,
        /// What about it.
        why: &'static str,
    },
    /// A setting the file does not say.
    #[error("the update's settings do not say its {setting}")]
    Missing {
        /// Which one.
        setting: &'static str,
    },
}

/// The settings `text` says.
///
/// # Errors
///
/// [`Error`] for a line that is none of the three, one said twice, or a
/// project or machine left out.
pub fn read(text: &str) -> Result<Settings, Error> {
    let (mut project, mut machine, mut cluster) = (None, None, None);
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why| Error::Line {
            line: index + 1,
            text: line.to_owned(),
            why,
        };
        let (name, value) = line
            .split_once(' ')
            .filter(|(_, value)| !value.is_empty() && !value.contains(char::is_whitespace))
            .ok_or_else(|| refused("not a name, a space and a value"))?;
        let slot = match name {
            "project" => &mut project,
            "machine" => &mut machine,
            "cluster" => &mut cluster,
            _ => return Err(refused("no setting of an update")),
        };
        if slot.replace(value.to_owned()).is_some() {
            return Err(refused("a setting said before"));
        }
    }
    Ok(Settings {
        project: project.ok_or(Error::Missing { setting: "project" })?,
        machine: machine.ok_or(Error::Missing { setting: "machine" })?,
        cluster,
    })
}

/// What the writer refuses: settings [`read`] would not read back as
/// themselves.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// A value no line holds: one with a line's end in it.
    #[error("the update's {setting} is {value:?}, which no line holds")]
    Unlined {
        /// Which setting.
        setting: &'static str,
        /// What it was to be.
        value: String,
    },
    /// Settings the updater would refuse as it reads them.
    #[error("the updater would refuse these settings")]
    Refused(#[source] Error),
}

impl Settings {
    /// The file [`read`] reads back as these settings: a line for each,
    /// the project, the machine, and on a server of a site's cluster the
    /// cluster -- written by the one writer of the file and held to the
    /// updater's own reader, so that nothing it refuses is written.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Unlined`] for a value with a line's end in it,
    /// [`Unwritable::Refused`] for one the updater refuses -- an empty
    /// one, or one with white space in it.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut text = String::new();
        let said = [
            ("project", Some(&self.project)),
            ("machine", Some(&self.machine)),
            ("cluster", self.cluster.as_ref()),
        ];
        for (setting, value) in said {
            let Some(value) = value else {
                continue;
            };
            if value.contains(['\n', '\r']) {
                return Err(Unwritable::Unlined {
                    setting,
                    value: value.clone(),
                });
            }
            let _ = writeln!(text, "{setting} {value}");
        }
        read(&text).map_err(Unwritable::Refused)?;
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Settings, Unwritable, read};

    const WRITTEN: &str = "# Written by atomos: updates.\n\
project office\n\
machine gw\n";

    #[test]
    fn the_settings_the_build_writes_read_back() {
        let settings = read(WRITTEN).expect("read");
        assert_eq!(
            settings,
            Settings {
                project: "office".to_owned(),
                machine: "gw".to_owned(),
                cluster: None,
            }
        );
        // A blank line is nothing.
        assert_eq!(read(&format!("\n{WRITTEN}")).expect("read"), settings);
        // A server of a site's cluster: its cluster said.
        assert_eq!(
            read(&format!("{WRITTEN}cluster lab\n"))
                .expect("read")
                .cluster
                .as_deref(),
            Some("lab")
        );
    }

    #[test]
    fn a_line_that_is_no_setting_is_refused_where_it_is() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("project office\nmachine\n"),
            "line 2 of the update's settings, \"machine\", is not a name, a space and a value"
        );
        assert!(refused("project of fice\n").contains("not a name, a space and a value"));
        assert!(refused("colour blue\n").contains("no setting of an update"));
        assert!(refused("project a\nproject b\n").contains("a setting said before"));
        assert!(refused("cluster a\ncluster b\n").contains("a setting said before"));
        assert_eq!(
            read("machine gw\n"),
            Err(Error::Missing { setting: "project" })
        );
        assert_eq!(
            read("project p\n").expect_err("no machine").to_string(),
            "the update's settings do not say its machine"
        );
    }

    /// The settings of a machine of no cluster and of a server of one.
    fn settings(cluster: Option<&str>) -> Settings {
        Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            cluster: cluster.map(str::to_owned),
        }
    }

    /// Verifies: REQ-UPDATE-186. Technique: partition -- a machine of no
    /// cluster and a server of one. Oracle: the file as the build wrote it
    /// before the writer stood beside the reader, `project <p>`, `machine
    /// <m>` and `cluster <c>` a line each (a metamorphic relation: the move
    /// changes no byte), read back as the same settings.
    #[test]
    fn the_writer_writes_the_lines_the_build_wrote_and_they_read_back() {
        for (settings, by_hand) in [
            (settings(None), "project office\nmachine gw\n"),
            (
                settings(Some("lab")),
                "project office\nmachine gw\ncluster lab\n",
            ),
        ] {
            let written = settings.written().expect("written");
            assert_eq!(written, by_hand);
            assert_eq!(read(&written), Ok(settings));
        }
    }

    /// Verifies: REQ-UPDATE-186. Technique: partition -- a line's end, a
    /// space, an empty name, in each of the three settings. Oracle:
    /// specification -- a value no line holds is refused as such, and one
    /// the updater refuses is refused with the updater's own refusal.
    #[test]
    fn the_writer_refuses_what_no_line_holds_and_what_the_updater_refuses() {
        let mut broken = settings(Some("lab"));
        broken.cluster = Some("l\nab".to_owned());
        assert_eq!(
            broken.written(),
            Err(Unwritable::Unlined {
                setting: "cluster",
                value: "l\nab".to_owned()
            })
        );
        broken.project = "of\rfice".to_owned();
        let refused = broken.written().expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the update's project is \"of\\rfice\", which no line holds"
        );
        let mut spaced = settings(None);
        spaced.machine = "g w".to_owned();
        let refused = spaced.written().expect_err("refused");
        assert_eq!(
            refused,
            Unwritable::Refused(Error::Line {
                line: 2,
                text: "machine g w".to_owned(),
                why: "not a name, a space and a value",
            })
        );
        assert_eq!(
            atomos_error::said(&refused),
            "the updater would refuse these settings: line 2 of the update's settings, \
             \"machine g w\", is not a name, a space and a value"
        );
        let mut empty = settings(None);
        empty.project = String::new();
        assert!(matches!(
            empty.written(),
            Err(Unwritable::Refused(Error::Line { line: 1, .. }))
        ));
    }

    /// Verifies: REQ-UPDATE-186. Technique: boundary -- an empty file, one
    /// byte, a header alone, a setting with no value. Oracle:
    /// specification -- a file that says no project is refused for it, and
    /// a line that is no name, a space and a value where it is.
    #[test]
    fn an_empty_file_or_one_byte_is_no_settings() {
        assert_eq!(read(""), Err(Error::Missing { setting: "project" }));
        assert_eq!(
            read("# Written by atomos.\n"),
            Err(Error::Missing { setting: "project" })
        );
        assert_eq!(
            read("p"),
            Err(Error::Line {
                line: 1,
                text: "p".to_owned(),
                why: "not a name, a space and a value",
            })
        );
        assert!(matches!(
            read("project \nmachine gw\n"),
            Err(Error::Line { line: 1, .. })
        ));
    }

    /// Verifies: REQ-UPDATE-186 and C-FORMATS-1. Technique: boundary -- a
    /// project's, a machine's and a cluster's name of 64 KiB each. Oracle:
    /// round trip -- the format has no bound on a line's length (a value is
    /// any text without white space), so the longest line is none: one of
    /// any length is written and read back whole and equal, never cut.
    #[test]
    fn a_setting_of_any_length_is_read_back_whole() {
        let long = Settings {
            project: "p".repeat(64 * 1024),
            machine: "m".repeat(64 * 1024),
            cluster: Some("c".repeat(64 * 1024)),
        };
        let written = long.written().expect("written");
        assert_eq!(
            written.len(),
            3 * 64 * 1024 + "project \nmachine \ncluster \n".len()
        );
        assert_eq!(read(&written), Ok(long));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-UPDATE-186. Technique: property (round trip).
        /// Oracle: relation -- any project's, machine's and cluster's
        /// names without white space, written by the build's writer, read
        /// back as themselves.
        #[test]
        fn any_settings_written_read_back_as_themselves(
            project in "[^\\p{Cc}\\s]{1,30}",
            machine in "[^\\p{Cc}\\s]{1,30}",
            cluster in proptest::option::of("[^\\p{Cc}\\s]{1,30}"),
        ) {
            let settings = Settings { project, machine, cluster };
            let written = settings.written().expect("written");
            proptest::prop_assert_eq!(read(&written), Ok(settings));
        }

        /// Verifies: REQ-UPDATE-186. Technique: property. Oracle: relation
        /// -- for any names, white space, line ends, control characters and
        /// nothing at all among them, what the writer writes the updater
        /// reads back as the same settings, and what it refuses is a file
        /// the updater refuses, or reads as other settings, where the
        /// names are laid out by hand as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_updater_reads_back(
            project in "[a-z \\t\\n\\r\\x00\\u{85}\\u{a0}\\u{e9}#]{0,6}",
            machine in "[a-z \\t\\n\\r\\x00\\u{85}\\u{a0}\\u{e9}#]{0,6}",
            cluster in proptest::option::of("[a-z \\t\\n\\r\\u{a0}#]{0,4}"),
        ) {
            let settings = Settings { project, machine, cluster };
            let by_hand = format!(
                "project {}\nmachine {}\n{}",
                settings.project,
                settings.machine,
                settings
                    .cluster
                    .as_ref()
                    .map_or_else(String::new, |cluster| format!("cluster {cluster}\n"))
            );
            if let Ok(written) = settings.written() {
                proptest::prop_assert_eq!(&written, &by_hand);
                proptest::prop_assert_eq!(read(&written), Ok(settings));
            } else {
                proptest::prop_assert_ne!(read(&by_hand), Ok(settings));
            }
        }
    }
}
