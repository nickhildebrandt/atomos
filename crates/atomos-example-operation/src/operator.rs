// SPDX-License-Identifier: Apache-2.0

//! The one way an example is operated to its first build, from its first
//! administrator admitted: `atomos validate` asked again and again, each
//! refusal it says answered by the write or the vault entry of the data it
//! asks for -- and by nothing else -- then each machine's build asked for
//! what only a build refuses. The bench's operator (`atomos-ci`) and the
//! effect stage's test of each example (`atomos-cli`'s `warmed`) operate by
//! it alike, each asking `atomos` its own way ([`Atomos`]): the one starts
//! programs only by the CI's driver's one place of them, the other by the
//! tests' own.
//!
//! A refusal no write answers stops the operator, and so does one said
//! again after its answer. Operated strictly -- the candidate's data, and
//! every example the effect stage builds -- it stops too where the data
//! holds a write or an entry that `atomos` never asks for, so that the data
//! cannot outlive what it answers.
//!
//! Each round's answers are made in the data's order, whatever order
//! `atomos` says its refusals in: the answers made ([`Answer`]) are those
//! an example's README shows, in its order.

use std::path::{Path, PathBuf};

use crate::{Change, Operation, Probe, Write};

/// What `atomos` said, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// Both its streams, its standard output first.
    pub text: String,
    /// Whether it exited 0.
    pub succeeded: bool,
}

/// How the operator asks the `atomos` of the project it operates, in the
/// project's directory, as its administrator -- who confirms every question
/// (`--yes`) and gives the passphrase of their key to every command that
/// opens it ([`opens_the_key`]): named, as a script names a secret, by
/// `--passphrase-file` (CLI-026).
pub trait Atomos {
    /// Why `atomos` could not be asked: not started, or not waited for.
    type Fault: std::error::Error + 'static;

    /// `atomos` with `words`: what it said.
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for.
    fn asked(&mut self, words: &[&str]) -> Result<Said, Self::Fault>;

    /// `atomos` with `words`, a build, given nothing to fetch from: a build
    /// that is not refused fetches nothing and ends.
    ///
    /// # Errors
    ///
    /// Where it could not be started or waited for.
    fn probed(&mut self, words: &[&str]) -> Result<Said, Self::Fault>;
}

/// One answer the operator made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// A write, made in its file.
    Written(&'static Write),
    /// A vault entry drawn ([`generating`]).
    Generated(&'static str),
}

/// The words of `atomos` that draw the vault entry `entry`: `vault set
/// <entry> --generate`.
#[must_use]
pub const fn generating(entry: &str) -> [&str; 4] {
    ["vault", "set", entry, "--generate"]
}

/// The cache a build asked only for its refusals is given, in the
/// project's directory, removed when it ends.
pub const PROBE: &str = ".operator-probe";

/// Whether the command of the loop with `words` opens the administrator's
/// key, so that its passphrase is given to it: every one but `atomos
/// validate`, which reads the project alone -- a vault entry drawn
/// ([`generating`]) and a machine's build both open it.
#[must_use]
pub fn opens_the_key(words: &[&str]) -> bool {
    words.first() != Some(&"validate")
}

atomos_error::error! {
    /// Why a project could not be operated.
    #[derive(Debug)]
    pub enum Unoperated<F: std::error::Error + 'static> {
        /// `atomos` could not be asked.
        #[error(transparent)]
        Atomos(F),
        /// A file of the project could not be read, written or removed.
        File {
            /// It.
            path: PathBuf,
            /// What was done to it.
            what: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// `atomos` failed, and said no refusal.
        Failed {
            /// The command.
            said: String,
            /// What it said.
            why: String,
        },
        /// `atomos` refused what no write of the data answers.
        Unlisted {
            /// The command.
            said: String,
            /// The refusal.
            refusal: String,
        },
        /// `atomos` refused again what a write answered already.
        Again {
            /// The command.
            said: String,
            /// The refusal.
            refusal: String,
        },
        /// A write of the data that `atomos` never asked for.
        Unasked {
            /// The write or the entry.
            what: String,
        },
        /// The file a write replaces in does not say what it replaces, once.
        Moved {
            /// The file.
            path: PathBuf,
            /// The change, whose `from` the file was to say.
            change: Change,
        },
    }
}

impl<F: std::error::Error + 'static> std::fmt::Display for Unoperated<F> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Atomos(inner) => std::fmt::Display::fmt(inner, formatter),
            Self::File { path, what, .. } => {
                write!(formatter, "{} could not be {what}", path.display())
            }
            Self::Failed { said, why } => write!(formatter, "{said} failed: {why}"),
            Self::Unlisted { said, refusal } => write!(
                formatter,
                "{said} refuses what the operator does not answer: {refusal}"
            ),
            Self::Again { said, refusal } => write!(
                formatter,
                "{said} refuses again what the operator answered: {refusal}"
            ),
            Self::Unasked { what } => write!(
                formatter,
                "the operator would write {what}, which atomos never asks for: the data has outlived its \
         refusal"
            ),
            Self::Moved { path, change } => write!(
                formatter,
                "{} does not say, once, what the operator replaces: {change:?}",
                path.display()
            ),
        }
    }
}

/// The project at `project`, its first administrator admitted, operated as
/// `operation` allows -- `strict`ly where every write and entry of it must
/// be asked for: the answers made, in their order.
///
/// # Errors
///
/// Where `atomos` could not be asked, or failed without a refusal; refused
/// what the data does not answer, or answered already; a file does not say
/// what is replaced in it, or could not be read or written; or -- `strict`
/// -- the data holds what `atomos` never asked for.
pub fn operated<A: Atomos>(
    atomos: &mut A,
    project: &Path,
    operation: &'static Operation,
    strict: bool,
) -> Result<Vec<Answer>, Unoperated<A::Fault>> {
    let mut operating = Operating {
        atomos,
        project,
        operation,
        written: vec![false; operation.writes.len()],
        generated: vec![false; operation.entries.len()],
        made: Vec::new(),
    };
    operating.validated()?;
    operating.built()?;
    if strict && let Some(what) = operating.unasked() {
        return Err(Unoperated::Unasked { what });
    }
    Ok(operating.made)
}

/// The refusals in what `atomos` said: each line that begins with `error`,
/// as a refusal's header or one of several said together, without its
/// `error:`, and the lines of its place below it as a compiler draws them
/// (`-->`, `:::`, the line, `=`); the count of the refusals after the last
/// is none.
#[must_use]
pub fn refusals(said: &str) -> Vec<&str> {
    let mut found: Vec<(usize, usize)> = Vec::new();
    // Whether the lines read since the last header are all its place's.
    let mut drawing = false;
    let mut at = 0;
    for line in said.split_inclusive('\n') {
        let text = line.trim_start();
        let from = at + (line.len() - text.len());
        let end = at + line.trim_end().len();
        let header = match text.strip_prefix("error:") {
            Some(rest) => Some(from + (text.len() - rest.trim_start().len())),
            None => text.starts_with("error[").then_some(from),
        };
        if let Some(header) = header {
            found.push((header, end));
            drawing = true;
        } else if let Some(last) = found.last_mut().filter(|_| drawing && is_drawn(text)) {
            last.1 = end;
        } else {
            drawing = false;
        }
        at += line.len();
    }
    found
        .into_iter()
        .map(|(from, to)| &said[from..to])
        .filter(|refusal| !refusal.starts_with("refused: "))
        .collect()
}

/// Whether `line`, its indentation taken off, is one of the lines a
/// refusal's place is drawn in: `-->`, `:::`, `|`, `=`, or a line's number
/// and `|`.
fn is_drawn(line: &str) -> bool {
    let numbered = line.trim_start_matches(|character: char| character.is_ascii_digit());
    ["-->", ":::", "|", "="]
        .iter()
        .any(|mark| line.starts_with(mark))
        || (numbered.len() < line.len() && numbered.starts_with(" |"))
}

/// The vault entry a refusal says the vault does not hold.
fn entry_asked(refusal: &str) -> Option<&str> {
    let (_, rest) = refusal.split_once("the vault holds no entry called \"")?;
    rest.split_once('"').map(|(entry, _)| entry)
}

/// A command of `atomos`, as it is said.
fn line(words: &[&str]) -> String {
    format!("atomos {}", words.join(" "))
}

/// What of the data a refusal asks for, by its index.
#[derive(Debug, Clone, Copy)]
enum Asked {
    /// A write of the data.
    Write(usize),
    /// A vault entry of the data.
    Entry(usize),
}

/// An operation under way.
struct Operating<'a, A> {
    /// How `atomos` is asked.
    atomos: &'a mut A,
    /// The project's directory.
    project: &'a Path,
    /// What may be answered.
    operation: &'static Operation,
    /// Each write, made.
    written: Vec<bool>,
    /// Each vault entry, drawn.
    generated: Vec<bool>,
    /// The answers, in the order made.
    made: Vec<Answer>,
}

impl<A: Atomos> Operating<'_, A> {
    /// `atomos validate` asked until it is content, each round's refusals
    /// answered. Every round that is refused answers something not answered
    /// before, or stops: it ends within as many rounds as the data has
    /// answers.
    fn validated(&mut self) -> Result<(), Unoperated<A::Fault>> {
        let validate: Vec<&str> = std::iter::once("validate")
            .chain(self.operation.validated)
            .collect();
        loop {
            let said = self.atomos.asked(&validate).map_err(Unoperated::Atomos)?;
            if said.succeeded {
                return Ok(());
            }
            let refused = refusals(&said.text);
            if refused.is_empty() {
                return Err(Unoperated::Failed {
                    said: line(&validate),
                    why: said.text.trim().to_owned(),
                });
            }
            let mut writes = vec![false; self.written.len()];
            let mut entries = vec![false; self.generated.len()];
            for refusal in refused {
                let (answered, round, index) = match self.answering(&validate, refusal)? {
                    Asked::Write(index) => (self.written[index], &mut writes, index),
                    Asked::Entry(index) => (self.generated[index], &mut entries, index),
                };
                if answered {
                    return Err(Unoperated::Again {
                        said: line(&validate),
                        refusal: refusal.to_owned(),
                    });
                }
                round[index] = true;
            }
            for (index, _) in writes.iter().enumerate().filter(|(_, asked)| **asked) {
                self.written(index)?;
            }
            for (index, _) in entries.iter().enumerate().filter(|(_, asked)| **asked) {
                let entry = self.operation.entries[index];
                let words = generating(entry);
                let said = self.atomos.asked(&words).map_err(Unoperated::Atomos)?;
                if !said.succeeded {
                    return Err(Unoperated::Failed {
                        said: line(&words),
                        why: said.text.trim().to_owned(),
                    });
                }
                self.generated[index] = true;
                self.made.push(Answer::Generated(entry));
            }
        }
    }

    /// What of the data answers `refusal`, which `validate` said: an
    /// error where nothing answers it.
    fn answering(&self, validate: &[&str], refusal: &str) -> Result<Asked, Unoperated<A::Fault>> {
        let unlisted = || Unoperated::Unlisted {
            said: line(validate),
            refusal: refusal.to_owned(),
        };
        if let Some(entry) = entry_asked(refusal) {
            let index = self
                .operation
                .entries
                .iter()
                .position(|listed| *listed == entry)
                .ok_or_else(unlisted)?;
            return Ok(Asked::Entry(index));
        }
        let index = self
            .operation
            .writes
            .iter()
            .position(|write| write.probe == Probe::Validated && write.answers(refusal))
            .ok_or_else(unlisted)?;
        Ok(Asked::Write(index))
    }

    /// Each write a build says its refusal for, asked of that build -- in a
    /// cache of its own ([`PROBE`]), removed when it ends -- and made where
    /// the build refuses for it.
    fn built(&mut self) -> Result<(), Unoperated<A::Fault>> {
        for (index, write) in self.operation.writes.iter().enumerate() {
            let Probe::Built(machine) = write.probe else {
                continue;
            };
            let said = self
                .atomos
                .probed(&["build", machine, "--cache", PROBE])
                .map_err(Unoperated::Atomos)?;
            let probe = self.project.join(PROBE);
            if probe.exists() {
                std::fs::remove_dir_all(&probe).map_err(file::<A::Fault>(&probe, "removed"))?;
            }
            if refusals(&said.text)
                .iter()
                .any(|refusal| write.answers(refusal))
            {
                self.written(index)?;
            }
        }
        Ok(())
    }

    /// The write of the data at `index` made in the project's file.
    fn written(&mut self, index: usize) -> Result<(), Unoperated<A::Fault>> {
        let operation = self.operation;
        let write = &operation.writes[index];
        let path = self.project.join(write.file);
        let text = std::fs::read_to_string(&path).map_err(file::<A::Fault>(&path, "read"))?;
        let Some(text) = write.change.applied(&text) else {
            return Err(Unoperated::Moved {
                path,
                change: write.change,
            });
        };
        std::fs::write(&path, text).map_err(file::<A::Fault>(&path, "written"))?;
        self.written[index] = true;
        self.made.push(Answer::Written(write));
        Ok(())
    }

    /// The first write or entry of the data not made, as it is said.
    fn unasked(&self) -> Option<String> {
        let operation = self.operation;
        operation
            .writes
            .iter()
            .zip(&self.written)
            .find(|(_, written)| !**written)
            .map(|(write, _)| format!("{}, which answers {:?}", write.file, write.asked))
            .or_else(|| {
                operation
                    .entries
                    .iter()
                    .zip(&self.generated)
                    .find(|(_, generated)| !**generated)
                    .map(|(entry, _)| format!("the vault entry {entry}"))
            })
    }
}

/// A file error, named.
fn file<F: std::error::Error + 'static>(
    path: &Path,
    what: &'static str,
) -> impl FnOnce(std::io::Error) -> Unoperated<F> {
    let path = path.to_owned();
    move |source| Unoperated::File { path, what, source }
}

#[cfg(test)]
mod tests {
    //! The operator held to its rules on a stand-in `atomos`, which refuses,
    //! round by round, what the test gives it to.

    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};

    use super::{
        Answer, Atomos, PROBE, Said, Unoperated, entry_asked, generating, opens_the_key, operated,
        refusals,
    };
    use crate::{Change, Operation, Probe, Write};

    /// Verifies: REQ-VAULT-240 (a script names where each secret comes
    /// from). Technique: equivalence partition over the loop's three
    /// commands. Oracle: the commands' own -- `atomos validate` opens no
    /// key; a vault entry drawn and a build open the administrator's.
    #[test]
    fn every_command_of_the_loop_but_validate_opens_the_key() {
        assert!(!opens_the_key(&["validate", "gw.atomos.yaml"]));
        assert!(opens_the_key(&generating("uplink")));
        assert!(opens_the_key(&[
            "build",
            "desk.atomos.yaml",
            "--cache",
            PROBE
        ]));
    }

    /// A stand-in `atomos`: `validate` says each round's refusals in turn,
    /// and is content once they are said; `vault` fails where it is told
    /// to; a build says its refusal, and makes the cache it is given where
    /// it is told to -- one that refuses before it reads makes none.
    struct Planted {
        /// The project's directory.
        project: PathBuf,
        /// What each round of `validate` says.
        rounds: VecDeque<String>,
        /// What a build says.
        built: String,
        /// Whether `vault` fails.
        vault_fails: bool,
        /// Whether a build makes the cache it is given before it refuses.
        caches: bool,
        /// Every command asked, its words joined.
        asked: Vec<String>,
    }

    atomos_error::error! {
        /// The stand-in's own fault: never made, as it starts nothing.
        #[error("unstarted")]
        #[derive(Debug)]
        struct Unstarted;
    }

    impl Atomos for Planted {
        type Fault = Unstarted;

        fn asked(&mut self, words: &[&str]) -> Result<Said, Unstarted> {
            self.asked.push(words.join(" "));
            Ok(match words.first() {
                Some(&"validate") => match self.rounds.pop_front() {
                    Some(said) => Said {
                        text: said,
                        succeeded: false,
                    },
                    None => Said {
                        text: String::new(),
                        succeeded: true,
                    },
                },
                _ => Said {
                    text: if self.vault_fails {
                        "it would not".to_owned()
                    } else {
                        String::new()
                    },
                    succeeded: !self.vault_fails,
                },
            })
        }

        fn probed(&mut self, words: &[&str]) -> Result<Said, Unstarted> {
            self.asked.push(words.join(" "));
            if self.caches {
                std::fs::create_dir_all(self.project.join(PROBE)).expect("the cache");
            }
            Ok(Said {
                text: self.built.clone(),
                succeeded: false,
            })
        }
    }

    /// The test's data: two choices, an acknowledgement replaced, two
    /// entries, and a socket asked by the build.
    const OPERATION: Operation = Operation {
        validated: Some("gw.atomos.yaml"),
        writes: &[
            Write {
                asked: &["error[choice-not-written]: ./gw.atomos.yaml:"],
                probe: Probe::Validated,
                file: "gw.atomos.yaml",
                change: Change::Appended("updates: { reachable_from: [lan] }\n"),
            },
            Write {
                asked: &["warning[sole-owner-at-organisation-scale]"],
                probe: Probe::Validated,
                file: "atomos.project.yaml",
                change: Change::Replaced {
                    from: "acknowledge:\n",
                    to: "acknowledge:\n  - warning: sole-owner-at-organisation-scale\n",
                },
            },
            Write {
                asked: &["./desk.atomos.yaml:", "is bound to no socket"],
                probe: Probe::Built("desk.atomos.yaml"),
                file: "desk.atomos.yaml",
                change: Change::Appended("socket: pci-0000:00:03.0\n"),
            },
        ],
        entries: &["uplink", "dyndns"],
    };

    /// [`OPERATION`] without its writes.
    const ENTRIES: Operation = Operation {
        writes: &[],
        ..OPERATION
    };

    /// Nothing to answer.
    const BARE: Operation = Operation {
        validated: None,
        writes: &[],
        entries: &[],
    };

    const CHOICE: &str = "error[choice-not-written]: ./gw.atomos.yaml: `updates.reachable_from` is \
                          not written\n";
    const OWNER: &str = "error[finding-not-acknowledged]: ./gw.atomos.yaml: \
                         warning[sole-owner-at-organisation-scale] holds the build until it is \
                         acknowledged\nerror[finding-not-acknowledged]: ./desk.atomos.yaml: \
                         warning[sole-owner-at-organisation-scale] holds the build until it is \
                         acknowledged\n";
    const UPLINK: &str = "error: ./gw.atomos.yaml:33:17: networks.pppoe.password: the vault \
                          holds no entry called \"uplink\"\n   remedy: atomos vault set --generate\n";
    const DYNDNS: &str = "error: ./gw.atomos.yaml:40:17: dyndns.password: the vault holds no \
                          entry called \"dyndns\"\n";
    const SOCKET: &str = "error: ./desk.atomos.yaml:9:14: the network staff is bound to no \
                          socket, and this image is stateless\n";
    const DRAWN: &str = "error[contradiction]: the network staff is bound to no socket\n \
                         --> ./desk.atomos.yaml:9:14\n  |\n9 |   - network: *****\n  |              \
                         ^^^^^ networks.name: declared, and nowhere bound\n  = help: give it a \
                         `socket:`\nerror: refused: 1 refusal above\n";

    /// A project of the stand-in in `root`, its refusals by round, and
    /// what its build says.
    fn planted(root: &Path, rounds: &[&str], built: &str) -> Planted {
        std::fs::create_dir_all(root).expect("made");
        std::fs::write(root.join("gw.atomos.yaml"), "networks: []\n").expect("written");
        std::fs::write(root.join("desk.atomos.yaml"), "networks: []\n").expect("written");
        std::fs::write(
            root.join("atomos.project.yaml"),
            "name: p\nacknowledge:\n  - warning: other\n",
        )
        .expect("written");
        Planted {
            project: root.to_owned(),
            rounds: rounds.iter().map(|round| (*round).to_owned()).collect(),
            built: built.to_owned(),
            vault_fails: false,
            caches: true,
            asked: Vec::new(),
        }
    }

    /// The stand-in's project operated.
    fn run(
        planted: &mut Planted,
        operation: &'static Operation,
        strict: bool,
    ) -> Result<Vec<Answer>, Unoperated<Unstarted>> {
        let project = planted.project.clone();
        operated(planted, &project, operation, strict)
    }

    #[test]
    fn every_refusal_is_answered_by_its_write_and_nothing_unasked_is_written() {
        // Technique: state transition over the rounds of `atomos validate`,
        // two refusals of one finding, and of one entry, in a round, and the
        // build's own refusal. Oracle: the operator's rule -- each refusal
        // answered by the write keyed to it, once, an entry drawn where the
        // vault lacks it -- the files as written, and the answers as made.
        let root = tempfile::tempdir().expect("a directory");
        let mut planted = planted(
            root.path(),
            &[
                &format!("{CHOICE}{OWNER}"),
                &format!("{UPLINK}{UPLINK}{DYNDNS}"),
            ],
            SOCKET,
        );
        let made = run(&mut planted, &OPERATION, true).expect("operated");
        let read = |name: &str| std::fs::read_to_string(root.path().join(name)).expect("read");
        assert_eq!(
            read("gw.atomos.yaml"),
            "networks: []\nupdates: { reachable_from: [lan] }\n"
        );
        assert_eq!(
            read("atomos.project.yaml"),
            "name: p\nacknowledge:\n  - warning: sole-owner-at-organisation-scale\n  - warning: other\n"
        );
        assert_eq!(
            read("desk.atomos.yaml"),
            "networks: []\nsocket: pci-0000:00:03.0\n"
        );
        assert_eq!(
            made,
            [
                Answer::Written(&OPERATION.writes[0]),
                Answer::Written(&OPERATION.writes[1]),
                Answer::Generated("uplink"),
                Answer::Generated("dyndns"),
                Answer::Written(&OPERATION.writes[2]),
            ]
        );
        assert_eq!(
            planted.asked,
            [
                "validate gw.atomos.yaml",
                "validate gw.atomos.yaml",
                "vault set uplink --generate",
                "vault set dyndns --generate",
                "validate gw.atomos.yaml",
                "build desk.atomos.yaml --cache .operator-probe",
            ],
            "an entry asked twice in a round is drawn once"
        );
        assert!(
            !root.path().join(PROBE).exists(),
            "the probe's cache removed"
        );
    }

    #[test]
    fn a_build_refused_before_its_cache_is_answered_and_leaves_no_probe() {
        // Technique: example, the build's refusal said before it makes the
        // cache it is given, as a build refuses a machine's file it does
        // not take. Oracle: the operator's rule -- the write keyed to the
        // refusal made, and no probe left behind, whether the build made
        // one or not.
        let root = tempfile::tempdir().expect("a directory");
        let mut planted = planted(root.path(), &[], SOCKET);
        planted.caches = false;
        let made = run(&mut planted, &OPERATION, false).expect("operated");
        assert_eq!(made, [Answer::Written(&OPERATION.writes[2])]);
        assert_eq!(
            std::fs::read_to_string(root.path().join("desk.atomos.yaml")).expect("read"),
            "networks: []\nsocket: pci-0000:00:03.0\n"
        );
        assert!(!root.path().join(PROBE).exists(), "no probe left");
    }

    #[test]
    fn a_round_s_answers_are_made_in_the_data_s_order() {
        // Technique: equivalence partitioning of the order `atomos` says a
        // round's refusals in -- the data's, and its reverse. Oracle: the
        // operator's rule -- a round's writes in the data's order, then its
        // entries in the data's -- which is the order a README shows them.
        let root = tempfile::tempdir().expect("a directory");
        let mut made = Vec::new();
        for (name, round) in [
            ("a", format!("{CHOICE}{OWNER}{UPLINK}{DYNDNS}")),
            ("b", format!("{DYNDNS}{UPLINK}{OWNER}{CHOICE}")),
        ] {
            let mut planted = planted(&root.path().join(name), &[&round], "");
            made.push(run(&mut planted, &OPERATION, false).expect(name));
        }
        assert_eq!(made[0], made[1]);
        assert_eq!(
            made[0],
            [
                Answer::Written(&OPERATION.writes[0]),
                Answer::Written(&OPERATION.writes[1]),
                Answer::Generated("uplink"),
                Answer::Generated("dyndns"),
            ]
        );
    }

    #[test]
    fn a_refusal_unlisted_or_answered_twice_stops_the_operator() {
        // Technique: fault injection -- a refusal no write answers, one
        // asked again after its write, an entry asked again, an entry the
        // data does not name, validation refused with nothing said, and an
        // entry that cannot be drawn. Oracle: the operator's rule: nothing
        // beyond the data, nothing twice; nothing silent.
        let root = tempfile::tempdir().expect("a directory");
        let unlisted = "error[choice-not-written]: ./router.atomos.yaml: it is not written\n";
        let other = "error: ./gw.atomos.yaml: the vault holds no entry called \"other\"\n";
        for (name, rounds, expected) in [
            ("a", vec![unlisted], "does not answer"),
            ("b", vec![CHOICE, CHOICE], "refuses again"),
            ("c", vec![UPLINK, UPLINK], "refuses again"),
            (
                "d",
                vec!["it would not validate\n"],
                "it would not validate",
            ),
            ("e", vec![other], "does not answer"),
        ] {
            let mut planted = planted(&root.path().join(name), &rounds, "");
            let error = run(&mut planted, &OPERATION, false).expect_err(name);
            assert!(
                atomos_error::said(&error).contains(expected),
                "{name}: {}",
                atomos_error::said(&error)
            );
        }
        let mut planted = planted(&root.path().join("f"), &[UPLINK], "");
        planted.vault_fails = true;
        let error = run(&mut planted, &OPERATION, false).expect_err("undrawn");
        assert!(
            matches!(&error, Unoperated::Failed { said, why }
                if said == "atomos vault set uplink --generate" && why == "it would not"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn data_never_asked_for_stops_the_strict_operator_alone() {
        // Technique: decision table over strictness and what is asked.
        // Oracle: the operator's rule -- operated strictly, the data holds
        // no write or entry its `atomos` does not ask for; else it is
        // operated as far as the data reaches.
        let root = tempfile::tempdir().expect("a directory");
        let mut planted_a = planted(&root.path().join("a"), &[], "it would fetch\n");
        assert_eq!(
            run(&mut planted_a, &OPERATION, false).expect("lenient"),
            Vec::<Answer>::new()
        );
        let mut planted_b = planted(&root.path().join("b"), &[], "");
        let error = run(&mut planted_b, &OPERATION, true).expect_err("strict");
        assert!(
            atomos_error::said(&error).contains("gw.atomos.yaml, which answers"),
            "{}",
            atomos_error::said(&error)
        );
        let mut planted_c = planted(&root.path().join("c"), &[], "");
        let error = run(&mut planted_c, &ENTRIES, true).expect_err("strict");
        assert!(
            atomos_error::said(&error).contains("the vault entry uplink"),
            "{}",
            atomos_error::said(&error)
        );
        let mut planted_d = planted(&root.path().join("d"), &[], "");
        assert_eq!(
            run(&mut planted_d, &BARE, true).expect("nothing to answer"),
            Vec::<Answer>::new()
        );
        assert_eq!(planted_d.asked, ["validate"], "the project validated");
    }

    #[test]
    fn a_file_that_moved_or_cannot_be_read_stops_the_operator() {
        // Technique: fault injection, a replaced text the file says twice, a
        // file that is not there, and one that cannot be written. Oracle:
        // `Change::Replaced`'s rule -- the one place the file says it -- and
        // nothing silent.
        let root = tempfile::tempdir().expect("a directory");
        let mut planted_a = planted(&root.path().join("a"), &[OWNER], "");
        std::fs::write(
            root.path().join("a/atomos.project.yaml"),
            "acknowledge:\nacknowledge:\n",
        )
        .expect("written");
        assert!(matches!(
            run(&mut planted_a, &OPERATION, false),
            Err(Unoperated::Moved { .. })
        ));
        let mut planted_b = planted(&root.path().join("b"), &[CHOICE], "");
        std::fs::remove_file(root.path().join("b/gw.atomos.yaml")).expect("removed");
        let error = run(&mut planted_b, &OPERATION, false).expect_err("unread");
        assert!(
            atomos_error::said(&error).contains("could not be read"),
            "{}",
            atomos_error::said(&error)
        );
        let mut planted_c = planted(&root.path().join("c"), &[CHOICE], "");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the project it just planted to provoke a refusal"
        )]
        std::fs::set_permissions(
            root.path().join("c/gw.atomos.yaml"),
            std::os::unix::fs::PermissionsExt::from_mode(0o444),
        )
        .expect("read-only");
        let error = run(&mut planted_c, &OPERATION, false).expect_err("unwritten");
        assert!(
            atomos_error::said(&error).contains("could not be written"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn refusals_are_read_as_atomos_says_them() {
        // Technique: example, atomos's two ways of saying refusals -- one
        // header, several together -- and its remedies and context lines.
        // Oracle: the refusal's form (the manual's "How atomos speaks",
        // "An error").
        assert_eq!(
            refusals(&format!("{OWNER}{UPLINK}note: nothing\n")),
            [
                "error[finding-not-acknowledged]: ./gw.atomos.yaml: \
                 warning[sole-owner-at-organisation-scale] holds the build until it is \
                 acknowledged",
                "error[finding-not-acknowledged]: ./desk.atomos.yaml: \
                 warning[sole-owner-at-organisation-scale] holds the build until it is \
                 acknowledged",
                "./gw.atomos.yaml:33:17: networks.pppoe.password: the vault holds no entry \
                 called \"uplink\"",
            ]
        );
        assert_eq!(entry_asked(refusals(UPLINK)[0]), Some("uplink"));
        // A refusal drawn as a compiler draws it: its place with it, the
        // count after the last none.
        assert_eq!(
            refusals(DRAWN),
            [
                "error[contradiction]: the network staff is bound to no socket\n --> \
                 ./desk.atomos.yaml:9:14\n  |\n9 |   - network: *****\n  |              ^^^^^ \
                 networks.name: declared, and nowhere bound\n  = help: give it a `socket:`",
            ]
        );
        let socket = &OPERATION.writes[2];
        assert!(socket.answers(refusals(DRAWN)[0]));
        assert_eq!(entry_asked("the vault holds no entry called \"cut"), None);
        assert_eq!(entry_asked(CHOICE), None);
    }
}
