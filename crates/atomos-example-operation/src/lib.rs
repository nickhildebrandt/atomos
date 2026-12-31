// SPDX-License-Identifier: Apache-2.0

//! How each example project of `examples/` that builds only with an
//! administrator is operated to its first build, as one data: the studio,
//! whose router names a key and two passwords of the project's vault; the
//! office, whose gateway carries a vault of its own made from the
//! project's; the company, whose gateways carry the keys of the links
//! between its sites in vaults of their own; and the laptop, whose vault
//! gives the pool its person's home lies on its key -- each a project an
//! administrator pushes versions to, whose networked machines say where
//! their updates come from.
//!
//! An example is operated as a person operates it the first time: an
//! administrator admitted (`atomos admin init`), then each refusal of
//! `atomos` answered by the write or the vault entry it asks for, and by
//! nothing else. Each write here is keyed by what its refusal says, and one
//! loop answers them ([`operator`]), which stops where `atomos` refuses what
//! the data does not answer, and -- operated strictly -- where the data
//! holds a write `atomos` never asks for, so that the data cannot outlive
//! its refusal. Two operate by it (roadmap M15.116):
//!
//! - the bench's operator (`atomos-ci`, roadmap M15.49), strictly for the
//!   candidate's `atomos`, as far as the data reaches for the version
//!   before;
//! - the effect stage's test of each example built from a checkout
//!   (`atomos-cli`'s `warmed`), strictly, which founds the example so
//!   before its first build -- at every landing, so that a write no longer
//!   asked for fails there, and not first at the release's bench.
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
//! assert!(of("lobby").is_none());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod operator;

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

    /// What a person is shown to write: the text an addition adds, or what
    /// a replacement says in the place of what it replaces, without the
    /// blank lines around it.
    #[must_use]
    pub fn written(self) -> &'static str {
        match self {
            Self::Appended(appended) => appended.trim(),
            Self::Replaced { to, .. } => to.trim_start_matches('\n').trim_end(),
        }
    }

    /// Where a person is told to write it, before the file's name: at the
    /// end of the file, or in the place of the one line it replaces.
    #[must_use]
    pub fn placed(self) -> String {
        match self {
            Self::Appended(_) => "At the end of ".to_owned(),
            Self::Replaced { from, .. } => format!("In place of the `{}` line of ", from.trim()),
        }
    }
}

/// The studio: its administrator's choices and acknowledgements and its
/// router's two vault entries, each written only where `atomos` refuses for
/// its want. The desks' class binds its network itself, as checked out.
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
            change: Change::Replaced {
                from: "\nacknowledge:\n",
                to: "\nacknowledge:\n  - warning: unbuilt-receiver\n    digest: \
                     09dd58eb91c34c8b5e52a45ee170d294ecfa0fae7229a865075a34551a67576b\n    because: the \
                     operator pushes the class no version\n",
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

/// The company: where versions reach each of its single machines from --
/// the office network of the site it stands at, as no network of its runs
/// without a pool that hands any device an address -- and its file server,
/// which has no vault of its own, and its laptops' class each acknowledged
/// as running no receiver; and the laptops' `berlin-office` bound to the
/// slot of QEMU's first network card, a stand-in as the studio's desks' is
/// ([`STUDIO`]). Each end's key of its
/// sites' links is made by the build, which keeps it in the project's
/// vault: no entry is put in by hand.
pub const COMPANY: Operation = Operation {
    validated: None,
    writes: &[
        Write {
            asked: &["error[choice-not-written]: ./gw-berlin.atomos.yaml:"],
            probe: Probe::Validated,
            file: "gw-berlin.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [berlin-office] }\n"),
        },
        Write {
            asked: &["error[choice-not-written]: ./gw-vienna.atomos.yaml:"],
            probe: Probe::Validated,
            file: "gw-vienna.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [vienna-office] }\n"),
        },
        Write {
            asked: &["error[choice-not-written]: ./gw-zurich.atomos.yaml:"],
            probe: Probe::Validated,
            file: "gw-zurich.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [zurich-office] }\n"),
        },
        Write {
            asked: &["error[choice-not-written]: ./files.atomos.yaml:"],
            probe: Probe::Validated,
            file: "files.atomos.yaml",
            change: Change::Appended("\nupdates: { reachable_from: [berlin-office] }\n"),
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
        Write {
            asked: &["warning[unbuilt-receiver]", "./laptop.atomos.yaml:"],
            probe: Probe::Validated,
            file: "laptop.atomos.yaml",
            change: Change::Replaced {
                from: "\nacknowledge:\n",
                to: "\nacknowledge:\n  - warning: unbuilt-receiver\n    digest: \
                     09dd58eb91c34c8b5e52a45ee170d294ecfa0fae7229a865075a34551a67576b\n    because: the \
                     operator pushes the class no version\n",
            },
        },
    ],
    entries: &[],
};

/// A settings file an example's operator writes for one machine of it, to
/// build or test the machine bound to its cards (docs/settings.md, "The
/// name"): its name, beside the project's file, and what it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Its name, beside the project's file.
    pub file: &'static str,
    /// What it says.
    pub text: &'static str,
}

/// The office's settings files, as its operator writes them to test it
/// (examples/office/atomos.project.yaml): a file for each machine, its name
/// and each network it is on bound untagged to a card of its own, by the
/// PCI slot of QEMU's first bus that `atomos test` puts the card in (Q-052,
/// Q-119) -- the gateway's `private`, `external` and `admin`, the file
/// server's `private`. The office's machines are installed and name no
/// socket, so that only these bind them: without them `atomos test` refuses
/// the gateway before it is built, as it would not boot it (roadmap
/// M3.198). The one table of them: atomos-cli's test of the office bound by
/// `atomos test` and the bench's `office-test` both write these.
pub const OFFICE_SETTINGS: [Settings; 2] = [
    Settings {
        file: "gw01.settings.yaml",
        text: "hostname: gw01\n\
               networks:\n  \
               - network: private\n    socket: pci-0000:00:10.0\n    tagged: false\n  \
               - network: external\n    socket: pci-0000:00:11.0\n    tagged: false\n  \
               - network: admin\n    socket: pci-0000:00:13.0\n    tagged: false\n",
    },
    Settings {
        file: "files.settings.yaml",
        text: "hostname: files\n\
               networks:\n  \
               - network: private\n    socket: pci-0000:00:12.0\n    tagged: false\n",
    },
];

/// The laptop: where versions reach it from. Its vault is made from the
/// project's, and gives the pool its home and its work lie on its key at
/// boot (D-20261229-1348): no entry is put in by hand.
pub const LAPTOP_DESKTOP: Operation = Operation {
    validated: None,
    writes: &[Write {
        asked: &["error[choice-not-written]: ./kq7zvx.atomos.yaml:"],
        probe: Probe::Validated,
        file: "kq7zvx.atomos.yaml",
        change: Change::Appended("\nupdates: { reachable_from: [home] }\n"),
    }],
    entries: &[],
};

/// Every example operated, by its directory under `examples/`.
pub const EXAMPLES: [(&str, &Operation); 4] = [
    ("company", &COMPANY),
    ("laptop-desktop", &LAPTOP_DESKTOP),
    ("office", &OFFICE),
    ("studio", &STUDIO),
];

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

    use super::{Change, EXAMPLES, OFFICE_SETTINGS, STUDIO, of};

    /// A socket bound in the place of the line that names its network, as
    /// a stateless machine's build asks for one.
    const SOCKET: Change = Change::Replaced {
        from: "  - network: staff\n",
        to: "  - network: staff\n    socket: pci-0000:00:03.0\n    tagged: false\n",
    };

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
                // A replacement says what the file does not say already:
                // one that does writes its keys a second time.
                if let Change::Replaced { from, to } = write.change {
                    assert_eq!(text.matches(from).count(), 1, "{}: {from:?}", write.file);
                    assert!(
                        !text.contains(to),
                        "{}: {to:?} is there already",
                        write.file
                    );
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
    fn each_operation_is_shown_in_its_example_s_readme() {
        // Technique: example against the repository, each operated
        // project's guide. Oracle: what a person reads -- the README beside
        // the project -- shows every write as the operation makes it, and
        // no other: each under the name of the file it is made in, said
        // where in it -- at its end, or in the place of the one line it
        // replaces -- what a replacement writes in its place and what an
        // addition adds, in the operation's order; and it draws each vault
        // entry by its command. The order of the writes and the entries
        // together is the effect stage's to hold, which operates each
        // example (`atomos-cli`'s `warmed`).
        for (project, operation) in EXAMPLES {
            let readme = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../examples")
                .join(project)
                .join("README.md");
            let text = std::fs::read_to_string(&readme)
                .unwrap_or_else(|_| panic!("{project}: its README"));
            let mut from = 0;
            for write in operation.writes {
                if let Change::Replaced { from: replaced, .. } = write.change {
                    assert_eq!(
                        replaced.trim().lines().count(),
                        1,
                        "{project}: {replaced:?} is one line"
                    );
                }
                let block = format!(
                    "{}`{}`:\n\n```yaml\n{}\n```\n",
                    write.change.placed(),
                    write.file,
                    write.change.written()
                );
                let at = text[from..]
                    .find(&block)
                    .unwrap_or_else(|| panic!("{project}: {} shows {block:?}", readme.display()));
                assert!(
                    at == 0 || text[from..][..at].ends_with('\n'),
                    "{project}: {block:?} begins its line"
                );
                from += at + block.len();
            }
            let blocks = text.matches(".atomos.yaml`:\n\n```yaml\n").count();
            assert_eq!(blocks, operation.writes.len(), "{project}: a block a write");
            for entry in operation.entries {
                let line = format!("$ atomos vault set {entry} --generate\n");
                assert!(text.contains(&line), "{project}: {line}");
            }
        }
    }

    #[test]
    fn a_write_answers_what_it_is_asked_by_and_replaces_one_place() {
        // Technique: example, each partition of a write's two rules.
        // Oracle: `Write::answers` -- every text it is asked by -- and
        // `Change::applied` -- an addition after the last line, a
        // replacement of the one place, none of a place said twice or never.
        let acknowledged = &STUDIO.writes[3];
        assert!(
            acknowledged.answers("./desk.atomos.yaml: warning[unbuilt-receiver] holds the build")
        );
        assert!(
            !acknowledged.answers("./files.atomos.yaml: warning[unbuilt-receiver] holds the build")
        );
        assert_eq!(
            Change::Appended("b\n").applied("a\n").as_deref(),
            Some("a\nb\n")
        );
        let replaced = Change::Replaced { from: "x", to: "y" };
        assert_eq!(replaced.applied("axb").as_deref(), Some("ayb"));
        assert_eq!(replaced.applied("axbx"), None);
        assert_eq!(replaced.applied("ab"), None);
    }

    #[test]
    fn a_change_is_shown_as_written_and_placed_where_it_goes() {
        // Technique: example, each kind of change. Oracle: what a README
        // tells a person to write, and where -- an addition at the end of
        // its file, a replacement in the place of the one line it replaces.
        let appended = Change::Appended("\nupdates: { reachable_from: [lan] }\n");
        assert_eq!(appended.written(), "updates: { reachable_from: [lan] }");
        assert_eq!(appended.placed(), "At the end of ");
        assert_eq!(
            SOCKET.written(),
            "  - network: staff\n    socket: pci-0000:00:03.0\n    tagged: false"
        );
        assert_eq!(
            SOCKET.placed(),
            "In place of the `- network: staff` line of "
        );
    }

    /// Verifies: REQ-CI-6207. Technique: partition. Oracle: specification.
    #[test]
    fn the_office_s_settings_bind_every_network_of_each_of_its_machines() {
        // Technique: partition, each machine of the office against the
        // repository. Oracle: the office's files as they ship -- a settings
        // file for every machine of the project and for nothing else, each
        // `hostname` the machine's name and its file named after it, and
        // the networks it binds those the machine's file says it is on,
        // each once, so that `atomos test` refuses none as on no socket
        // (roadmap M3.198) -- and the slots `atomos test` puts a card in, of
        // the first bus from 02 to 1e (atomos-qemu's `FIRST_SLOT` and
        // `LAST_SLOT`; the 1f after it is the ICH9 chipset's), no two
        // networks of a machine on one.
        let office = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/office");
        let listed = |text: &str, prefix: &str| -> Vec<String> {
            text.lines()
                .filter_map(|line| line.trim_start().strip_prefix(prefix))
                .map(str::to_owned)
                .collect()
        };
        let mut machines: Vec<String> = std::fs::read_dir(&office)
            .expect("the office's directory")
            .filter_map(|entry| {
                let name = entry.expect("an entry").file_name();
                name.to_str()?
                    .strip_suffix(".atomos.yaml")
                    .map(str::to_owned)
            })
            .collect();
        machines.sort();
        let mut hosts: Vec<String> = Vec::new();
        for settings in OFFICE_SETTINGS {
            let host = settings
                .text
                .strip_prefix("hostname: ")
                .and_then(|text| text.split_once('\n'))
                .map(|(host, _)| host)
                .expect("a name first");
            hosts.push(host.to_owned());
            assert_eq!(settings.file, format!("{host}.settings.yaml"));
            let machine = std::fs::read_to_string(office.join(format!("{host}.atomos.yaml")))
                .expect("the machine's file");
            let mut on = listed(&machine, "- network: ");
            let mut bound = listed(settings.text, "- network: ");
            assert_eq!(bound.len(), on.len(), "{host}: each network once");
            on.sort();
            bound.sort();
            assert_eq!(bound, on, "{host}");
            let mut slots = listed(settings.text, "socket: pci-0000:00:");
            assert!(
                slots.iter().all(|slot| slot
                    .strip_suffix(".0")
                    .and_then(|device| u8::from_str_radix(device, 16).ok())
                    .is_some_and(|device| (0x02..=0x1e).contains(&device))),
                "{host}: {slots:?}"
            );
            let count = slots.len();
            slots.sort();
            slots.dedup();
            assert_eq!((slots.len(), count), (bound.len(), bound.len()), "{host}");
        }
        hosts.sort();
        assert_eq!(
            hosts, machines,
            "a file for every machine of the office, and no other"
        );
    }
}
