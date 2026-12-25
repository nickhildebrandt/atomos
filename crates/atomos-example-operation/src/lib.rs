// SPDX-License-Identifier: Apache-2.0

//! How each example project of `examples/` that builds only with an
//! administrator is operated to its first build, as one data: the studio,
//! whose router names a key and two passwords of the project's vault, and
//! the office, whose gateway carries a vault of its own made from the
//! project's -- each a project an administrator pushes versions to, whose
//! networked machines say where their updates come from.
//!
//! An example is operated as a person operates it the first time: an
//! administrator admitted (`atomos admin init`), then each refusal of
//! `atomos` answered by the write or the vault entry it asks for, and by
//! nothing else. Each write here is keyed by what its refusal says. Two read
//! this one data (roadmap M15.116):
//!
//! - the bench's operator (`atomos-ci`, roadmap M15.49), which answers each
//!   refusal as it comes, and stops where the candidate's `atomos` never
//!   asks for a write of it, so that the data cannot outlive its refusal;
//! - the effect stage's test of each example built from a checkout
//!   (`atomos-cli`'s `warmed`), which founds the example by every write and
//!   entry before its first build -- what the bench holds to be asked, all
//!   of it.
//!
//! This is the stand-in for what the assistant's commands will do (roadmap
//! M3.61): `--set` for a choice, `--acknowledge` for a finding and
//! `--secret <entry>=-` for a vault entry, each validated whole before it is
//! written. Once they land, the writes become those commands.
//!
//! A leaf of nothing of the project, so that the CI's driver, which links no
//! crate of the product, may link it.
//!
//! An example's operation, found by its directory, answers a refusal of
//! `atomos validate` with the write it asks for:
//!
//! ```
//! use atomos_example_operation::{Probe, of};
//!
//! let studio = of("studio").ok_or("the studio builds only with an administrator")?;
//! let refusal = "error[choice-not-written]: ./router.atomos.yaml: \
//!                `updates.reachable_from` is not written";
//! let write = studio
//!     .writes
//!     .iter()
//!     .find(|write| write.answers(refusal))
//!     .ok_or("a write answers the refusal")?;
//! assert_eq!((write.probe, write.file), (Probe::Validated, "router.atomos.yaml"));
//! let written = write
//!     .change
//!     .applied("name: router\n")
//!     .ok_or("the change applies")?;
//! assert!(written.starts_with("name: router\n\nupdates: { reachable_from: "));
//! // An example that builds without an administrator is operated by none.
//! assert!(of("laptop-desktop").is_none());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

/// What a project's operator may write, and the vault entries it may
/// generate.
#[derive(Debug, PartialEq, Eq)]
pub struct Operation {
    /// What `atomos validate` is asked about: a machine's file, or the
    /// project where none.
    pub validated: Option<&'static str>,
    /// The writes, each keyed by its refusal.
    pub writes: &'static [Write],
    /// The vault entries, each generated where `atomos validate` says the
    /// vault holds no entry of its name.
    pub entries: &'static [&'static str],
}

/// One write the operator may make.
#[derive(Debug, PartialEq, Eq)]
pub struct Write {
    /// What a refusal says, every one of these, for this write to answer
    /// it.
    pub asked: &'static [&'static str],
    /// Which `atomos` says the refusal.
    pub probe: Probe,
    /// The project's file written, by its name.
    pub file: &'static str,
    /// What is written.
    pub change: Change,
}

impl Write {
    /// Whether it answers `refusal`: the refusal says all it is asked by.
    #[must_use]
    pub fn answers(&self, refusal: &str) -> bool {
        self.asked.iter().all(|asked| refusal.contains(asked))
    }
}

/// Which `atomos` says a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// `atomos validate`.
    Validated,
    /// A build of the machine's file named, which refuses before it reads
    /// or fetches anything, and which `atomos validate` does not refuse.
    Built(&'static str),
}

/// What a write writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// This text, after the file's last line.
    Appended(&'static str),
    /// The one place the file says `from`, said as `to`.
    Replaced {
        /// What the file says, once.
        from: &'static str,
        /// What it says instead.
        to: &'static str,
    },
}

impl Change {
    /// The file's text `text` as the change writes it; none where it
    /// replaces what `text` does not say exactly once.
    #[must_use]
    pub fn applied(self, text: &str) -> Option<String> {
        match self {
            Self::Appended(appended) => Some(format!("{text}{appended}")),
            Self::Replaced { from, to } => {
                (text.matches(from).count() == 1).then(|| text.replacen(from, to, 1))
            }
        }
    }
}

/// The studio: its administrator's choices and acknowledgements, its
/// router's two vault entries, and a socket for the desks' class, each
/// written only where `atomos` refuses for its want.
///
/// The desks' slot, `pci-0000:00:03.0` -- QEMU's first network card -- is a
/// stand-in, not advice: a class is bound by a slot only where every machine
/// of it has the same hardware, and a class of real desks binds its network
/// by the settings each desk is installed with (roadmap M15.91).
pub const STUDIO: Operation = Operation {
    validated: None,
    writes: &[
        Write {
            asked: &["error[choice-not-written]: ./router.atomos.yaml:"],
            probe: Probe::Validated,
            file: "router.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [staff, servers, remote] }\n"),
        },
        Write {
            asked: &["error[choice-not-written]: ./files.atomos.yaml:"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [servers] }\n"),
        },
        Write {
            asked: &["error[choice-not-written]: ./intranet.atomos.yaml:"],
            probe: Probe::Validated,
            file: "intranet.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [servers] }\n"),
        },
        Write {
            asked: &["warning[unbuilt-receiver]", "./desk.atomos.yaml:"],
            probe: Probe::Validated,
            file: "desk.atomos.yaml",
            change: Change::Appended(
                "\nacknowledge:\n  - warning: unbuilt-receiver\n    digest: \
                 09dd58eb91c34c8b5e52a45ee170d294ecfa0fae7229a865075a34551a67576b\n    because: the \
                 operator pushes the class no version\n",
            ),
        },
        Write {
            asked: &["./desk.atomos.yaml:", "is bound to no socket"],
            probe: Probe::Built("desk.atomos.yaml"),
            file: "desk.atomos.yaml",
            change: Change::Replaced {
                from: "  - network: staff\n",
                to: "  - network: staff\n    socket: pci-0000:00:03.0\n    tagged: false\n",
            },
        },
    ],
    entries: &["uplink-login", "dyndns-password"],
};

/// The office: the vault its gateway's image is made from, with the
/// password the gateway dials its provider with.
pub const OFFICE: Operation = Operation {
    validated: None,
    writes: &[
        Write {
            asked: &["error[choice-not-written]: ./gw01.atomos.yaml:"],
            probe: Probe::Validated,
            file: "gw01.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [admin] }\n"),
        },
        Write {
            asked: &["error[choice-not-written]: ./files.atomos.yaml:"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [private] }\n"),
        },
        Write {
            asked: &["warning[unbuilt-receiver]", "./files.atomos.yaml"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Replaced {
                from: "\nacknowledge:\n",
                to: "\nacknowledge:\n  - warning: unbuilt-receiver\n    digest: \
                     0f889928ee61906d388d8e4dd7b074e5b256199a89329e9352409d8bba06c179\n    because: the \
                     operator pushes the machine no version\n",
            },
        },
    ],
    entries: &["pppoe-isp"],
};

/// Every example operated, by its directory under `examples/`.
pub const EXAMPLES: [(&str, &Operation); 2] = [("office", &OFFICE), ("studio", &STUDIO)];

/// The operation of the example `name`, where it builds only with one.
#[must_use]
pub fn of(name: &str) -> Option<&'static Operation> {
    EXAMPLES
        .iter()
        .find_map(|(example, operation)| (*example == name).then_some(*operation))
}

#[cfg(test)]
mod tests {
    //! The data held to the examples as checked out, and a write to its
    //! rule.

    use std::path::Path;

    use super::{Change, EXAMPLES, Probe, STUDIO, of};

    #[test]
    fn each_operation_writes_into_its_example_as_checked_out() {
        // Technique: example against the repository, each operated
        // project. Oracle: a replacement's rule -- the one place the file
        // says it -- each file written and built being the project's, an
        // addition's keys new to the file, and each vault entry one a
        // machine of it names.
        for (project, operation) in EXAMPLES {
            let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples")
                .join(project);
            let read = |name: &str| {
                std::fs::read_to_string(directory.join(name))
                    .unwrap_or_else(|_| panic!("{project}: {name}"))
            };
            for write in operation.writes {
                let text = read(write.file);
                if let Change::Replaced { from, .. } = write.change {
                    assert_eq!(text.matches(from).count(), 1, "{}: {from:?}", write.file);
                }
                // An addition's keys are new to the file: a second key of
                // the same name is no YAML the file's reader takes.
                if let Change::Appended(appended) = write.change {
                    for key in appended
                        .lines()
                        .filter(|line| !line.starts_with([' ', '-', '#']))
                        .filter_map(|line| line.split_once(':').map(|(key, _)| key))
                    {
                        assert!(
                            !text
                                .lines()
                                .any(|line| line.starts_with(&format!("{key}:"))),
                            "{}: {key} is there already",
                            write.file
                        );
                    }
                }
                if let Probe::Built(machine) = write.probe {
                    assert!(read(machine).contains("\nnetworks:\n"), "{machine}");
                }
                assert!(!write.asked.is_empty(), "{}", write.file);
            }
            let named: String = std::fs::read_dir(&directory)
                .unwrap_or_else(|_| panic!("{project}"))
                .map(|entry| {
                    entry
                        .unwrap_or_else(|_| panic!("{project}: an entry"))
                        .path()
                })
                .filter(|path| path.to_string_lossy().ends_with(".atomos.yaml"))
                .map(|path| std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{project}")))
                .collect();
            for entry in operation.entries {
                assert!(
                    named.contains(&format!("vault:{entry}")),
                    "{project}: {entry}"
                );
            }
            assert_eq!(of(project), Some(operation));
        }
        assert_eq!(of("lobby"), None);
    }

    #[test]
    fn a_write_answers_what_it_is_asked_by_and_replaces_one_place() {
        // Technique: example, each partition of a write's two rules.
        // Oracle: `Write::answers` -- every text it is asked by -- and
        // `Change::applied` -- an addition after the last line, a
        // replacement of the one place, none of a place said twice or never.
        let socket = &STUDIO.writes[4];
        assert!(socket.answers(
            "./desk.atomos.yaml:9:14: the network staff is bound to no socket, and this image is \
             stateless"
        ));
        assert!(!socket.answers("./desk.atomos.yaml:9:14: the network staff is unknown"));
        assert_eq!(
            Change::Appended("b\n").applied("a\n").as_deref(),
            Some("a\nb\n")
        );
        let replaced = Change::Replaced { from: "x", to: "y" };
        assert_eq!(replaced.applied("axb").as_deref(), Some("ayb"));
        assert_eq!(replaced.applied("axbx"), None);
        assert_eq!(replaced.applied("ab"), None);
    }
}
