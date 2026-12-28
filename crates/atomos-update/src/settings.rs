// SPDX-License-Identifier: Apache-2.0

//! What the build tells the updater, in the file it writes beside it: a line
//! for each setting, its name, a space, its value, as
//! [`atomos_setting_lines`] reads and writes every such file (decision
//! 0367) -- the project and the machine an update must be signed for, and
//! on a server of a site's cluster the cluster, whose quorum its restarts
//! are admitted by (roadmap M5.244); and, where versions are pushed, how
//! it restarts into one it wrote (M9.63): `restart session` on a machine
//! with a desktop, `restart unattended` on one without -- written by the
//! build with [`Settings::written`] and read by the program with [`read`].
//! A project's, a machine's and a cluster's name hold no white space: a
//! value with any is refused, the updater's own rule -- by the writer too,
//! which holds what it writes to [`read`] and writes nothing it refuses.

/// Where the build writes it; the updater reads it under the machine's
/// root.
pub const FILE: &str = "/etc/atomos/update";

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
    /// How it restarts into a version it wrote: none where nothing is
    /// pushed to it.
    pub restart: Option<crate::restart::Policy>,
}

/// Why the settings do not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A file that is no file of settings, or says a setting twice, leaves
    /// one out, or says one an update has not.
    #[error(transparent)]
    Lines(#[from] atomos_setting_lines::Error),
    /// A restart that is neither `session` nor `unattended`.
    #[error("line {line} of the update's settings says no restart: `session` or `unattended`")]
    Restart {
        /// Its number, from one.
        line: usize,
    },
    /// A name with white space in it.
    #[error("line {line} of the update's settings names its {setting} with white space in it")]
    Spaced {
        /// Its number, from one.
        line: usize,
        /// Which setting.
        setting: &'static str,
    },
}

/// The settings `input` says.
///
/// # Errors
///
/// [`Error`] for a file that is no file of these settings, or a name with
/// white space in it.
pub fn read(input: &[u8]) -> Result<Settings, Error> {
    let mut lines = atomos_setting_lines::read(input)?;
    let project = unspaced(lines.one("project")?, "project")?;
    let machine = unspaced(lines.one("machine")?, "machine")?;
    let cluster = lines
        .optional("cluster")?
        .map(|said| unspaced(said, "cluster"))
        .transpose()?;
    let restart = lines
        .optional("restart")?
        .map(|said| {
            crate::restart::Policy::read(said.value).ok_or(Error::Restart { line: said.line })
        })
        .transpose()?;
    lines.end()?;
    Ok(Settings {
        project,
        machine,
        cluster,
        restart,
    })
}

/// The name `said` gives `setting`, which holds no white space.
fn unspaced(
    said: atomos_setting_lines::Setting<'_>,
    setting: &'static str,
) -> Result<String, Error> {
    if said.value.contains(char::is_whitespace) {
        return Err(Error::Spaced {
            line: said.line,
            setting,
        });
    }
    Ok(said.value.to_owned())
}

/// What the writer refuses: settings [`read`] would refuse.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unwritable {
    /// A value no line holds.
    #[error(transparent)]
    Line(#[from] atomos_setting_lines::Unwritable),
    /// Settings the updater would refuse as it reads them.
    #[error("the updater would refuse these settings")]
    Refused(#[source] Error),
}

impl Settings {
    /// The file [`read`] reads back as these settings: written by the one
    /// writer of the form and held to the updater's own reader, so that
    /// nothing it refuses is written.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Line`] for a value no line holds,
    /// [`Unwritable::Refused`] for one the updater refuses -- a name with
    /// white space in it.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = atomos_setting_lines::Writer::default();
        writer
            .setting("project", &self.project)?
            .setting("machine", &self.machine)?;
        if let Some(cluster) = &self.cluster {
            writer.setting("cluster", cluster)?;
        }
        if let Some(restart) = self.restart {
            writer.setting("restart", &restart.to_string())?;
        }
        let text = writer.finish();
        read(text.as_bytes()).map_err(Unwritable::Refused)?;
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use atomos_setting_lines::Error as Lines;

    use super::{Error, Settings, Unwritable, read};

    const WRITTEN: &str = "# Written by atomos: updates.\n\
project office\n\
machine gw\n";

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- the settings the build writes are the file the
    /// updater reads back as the same settings, a header and a blank line
    /// saying nothing.
    #[test]
    fn the_settings_the_build_writes_read_back() {
        let settings = Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            cluster: None,
            restart: None,
        };
        let written = settings.written().expect("written");
        assert_eq!(written, "project office\nmachine gw\n");
        assert_eq!(read(written.as_bytes()), Ok(settings.clone()));
        assert_eq!(read(WRITTEN.as_bytes()), Ok(settings.clone()));
        // A blank line is nothing.
        assert_eq!(read(format!("\n{WRITTEN}").as_bytes()), Ok(settings));
        assert!(matches!(
            Settings {
                project: "office\n".to_owned(),
                machine: "gw".to_owned(),
                cluster: None,
                restart: None,
            }
            .written(),
            Err(Unwritable::Line(_))
        ));
        // A server of a site's cluster: its cluster said, written and read
        // back.
        assert_eq!(
            read(format!("{WRITTEN}cluster lab\n").as_bytes())
                .expect("read")
                .cluster
                .as_deref(),
            Some("lab")
        );
        let server = Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            cluster: Some("lab".to_owned()),
            restart: None,
        };
        let written = server.written().expect("written");
        assert_eq!(written, "project office\nmachine gw\ncluster lab\n");
        assert_eq!(read(written.as_bytes()), Ok(server));
        // Where versions are pushed: how it restarts.
        let unattended = Settings {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            cluster: None,
            restart: Some(crate::restart::Policy::Unattended),
        };
        let written = unattended.written().expect("written");
        assert_eq!(written, "project office\nmachine gw\nrestart unattended\n");
        assert_eq!(read(written.as_bytes()), Ok(unattended));
        assert_eq!(
            read(format!("{WRITTEN}restart session\n").as_bytes())
                .expect("read")
                .restart,
            Some(crate::restart::Policy::Session)
        );
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- a name with white space in it, which the updater
    /// refuses, is refused by the writer with the updater's own refusal.
    #[test]
    fn the_writer_refuses_a_name_the_updater_refuses() {
        let refused = Settings {
            project: "office".to_owned(),
            machine: "g w".to_owned(),
            cluster: None,
            restart: None,
        }
        .written()
        .expect_err("refused");
        assert_eq!(
            refused,
            Unwritable::Refused(Error::Spaced {
                line: 2,
                setting: "machine"
            })
        );
        assert_eq!(
            atomos_error::said(&refused),
            "the updater would refuse these settings: line 2 of the update's settings names its \
             machine with white space in it"
        );
    }

    /// Verifies: REQ-SETTINGLINES-3, REQ-SETTINGLINES-5. Technique:
    /// partition. Oracle: specification -- a name with a space in it, a
    /// setting an update has not, one said twice and one left out are each
    /// refused by what they are.
    #[test]
    fn a_line_that_is_no_setting_is_refused_where_it_is() {
        let refused = |text: &str| read(text.as_bytes()).expect_err("refused");
        assert_eq!(
            refused("project of fice\nmachine gw\n"),
            Error::Spaced {
                line: 1,
                setting: "project"
            }
        );
        assert_eq!(
            refused("project office\nmachine g w\n").to_string(),
            "line 2 of the update's settings names its machine with white space in it"
        );
        assert_eq!(
            refused("project office\nmachine gw\ncolour blue\n"),
            Error::Lines(Lines::Unknown {
                line: 3,
                name: "colour".to_owned()
            })
        );
        assert_eq!(
            refused("project a\nproject b\n"),
            Error::Lines(Lines::Repeated {
                line: 2,
                name: "project"
            })
        );
        assert_eq!(
            refused("machine gw\n"),
            Error::Lines(Lines::Missing { name: "project" })
        );
        assert_eq!(refused("project p\n").to_string(), "machine is not said");
        assert_eq!(
            refused("project p\nmachine m\ncluster a\ncluster b\n"),
            Error::Lines(Lines::Repeated {
                line: 4,
                name: "cluster"
            })
        );
        assert_eq!(
            refused("project p\nmachine m\ncluster l ab\n"),
            Error::Spaced {
                line: 3,
                setting: "cluster"
            }
        );
        // A restart of no form -- the windows' it once was among them --
        // one said twice, and a zone, which no settings say.
        assert_eq!(
            refused("project p\nmachine m\nrestart whenever\n"),
            Error::Restart { line: 3 }
        );
        assert_eq!(
            refused("project p\nmachine m\nrestart whenever\n").to_string(),
            "line 3 of the update's settings says no restart: `session` or `unattended`"
        );
        assert_eq!(
            refused("project p\nmachine m\nrestart daily 02:00-04:00\n"),
            Error::Restart { line: 3 }
        );
        assert_eq!(
            refused("project p\nmachine m\nrestart unattended\nrestart session\n"),
            Error::Lines(Lines::Repeated {
                line: 4,
                name: "restart"
            })
        );
        assert!(matches!(
            refused("project p\nmachine m\ntimezone Europe/Berlin\n"),
            Error::Lines(_)
        ));
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: boundary -- an empty file,
    /// one byte, a header alone, a setting with no value. Oracle:
    /// specification -- a file that says no project is refused for it, and
    /// a line that is no name, a space and a value where it is.
    #[test]
    fn an_empty_file_or_one_byte_is_no_settings() {
        assert_eq!(
            read(b""),
            Err(Error::Lines(Lines::Missing { name: "project" }))
        );
        assert_eq!(
            read(b"# Written by atomos.\n"),
            Err(Error::Lines(Lines::Missing { name: "project" }))
        );
        assert!(matches!(read(b"p"), Err(Error::Lines(_))));
        assert!(matches!(
            read(b"project \nmachine gw\n"),
            Err(Error::Lines(_))
        ));
    }

    /// Verifies: REQ-SETTINGLINES-7 and C-TECHNOLOGIES-1. Technique: boundary --
    /// a project's, a machine's and a cluster's name of 64 KiB each.
    /// Oracle: round trip -- the format has no bound on a line's length (a
    /// value is any text without white space), so the longest line is none:
    /// one of any length is written and read back whole and equal, never
    /// cut.
    #[test]
    fn a_setting_of_any_length_is_read_back_whole() {
        let long = Settings {
            project: "p".repeat(64 * 1024),
            machine: "m".repeat(64 * 1024),
            cluster: Some("c".repeat(64 * 1024)),
            restart: None,
        };
        let written = long.written().expect("written");
        assert_eq!(
            written.len(),
            3 * 64 * 1024 + "project \nmachine \ncluster \n".len()
        );
        assert_eq!(read(written.as_bytes()), Ok(long));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle:
        /// relation -- any project's, machine's and cluster's names
        /// without white space, the cluster said or not, written by the
        /// build's writer, read back as themselves.
        #[test]
        fn any_settings_written_read_back_as_themselves(
            project in "[^\\p{Cc}\\s]{1,30}",
            machine in "[^\\p{Cc}\\s]{1,30}",
            cluster in proptest::option::of("[^\\p{Cc}\\s]{1,30}"),
        ) {
            let settings = Settings { project, machine, cluster, restart: None };
            let written = settings.written().expect("written");
            proptest::prop_assert_eq!(read(written.as_bytes()), Ok(settings));
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique:
        /// property. Oracle: relation -- for any names, white space, control
        /// characters and nothing at all among them, what the writer writes
        /// the updater reads back as the same settings, and what it refuses
        /// is a file the updater refuses, or reads as other settings, where
        /// the names are laid out by hand as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_updater_reads_back(
            project in "[a-z \\t\\n\\r\\x00\\u{85}\\u{a0}\\u{e9}#]{0,6}",
            machine in "[a-z \\t\\n\\r\\x00\\u{85}\\u{a0}\\u{e9}#]{0,6}",
        ) {
            let settings = Settings {
                project,
                machine,
                cluster: None,
                restart: None,
            };
            let by_hand = format!("project {}\nmachine {}\n", settings.project, settings.machine);
            if let Ok(written) = settings.written() {
                proptest::prop_assert_eq!(read(written.as_bytes()), Ok(settings));
            } else {
                proptest::prop_assert_ne!(read(by_hand.as_bytes()), Ok(settings));
            }
        }
    }
}
