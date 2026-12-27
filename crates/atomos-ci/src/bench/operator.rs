// SPDX-License-Identifier: Apache-2.0

//! The bench as the operator of a project that builds only with one: the
//! studio, whose router names keys and passwords from the project's vault,
//! and whose machines' choices an administrator who pushes versions has to
//! write (roadmap M15.49).
//!
//! Each version's copy of such a project is operated as a person would
//! operate it the first time: an administrator made with a key of the
//! bench's own (`atomos admin init`), and then `atomos validate` asked
//! again and again, each refusal it says answered by the write or the vault
//! entry it asks for -- and by nothing else. What the bench may write is
//! data ([`Operation`]), each write keyed by what its refusal says: a
//! refusal no write answers stops the bench, and so does a write of the
//! data that the candidate's `atomos` never asks for, so that the data
//! cannot outlive what it answers. The version before is operated as far
//! as the data reaches; where it asks for more, its scenarios of the
//! project are not measured.
//!
//! The administrator's key and its passphrase are the bench run's alone: a
//! key made by `atomos admin init` in the run's own directory, removed when
//! the run is done, under a passphrase drawn for the run, which every
//! `atomos` of the project that opens the key reads from its standard
//! input, named by `--passphrase-file -`.
//!
//! This is the bench's stand-in for what the assistant's commands will do
//! (roadmap M3.61): `--set` for a choice, `--acknowledge` for a finding and
//! `--secret <entry>=-` for a vault entry, each validated whole before it is
//! written. Once they land, the writes below become those commands.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::process::{self, Program};

/// The longest one of the operator's programs may take: an `atomos admin
/// init`, a vault entry generated, a validation or a build refused before
/// it starts.
const WITHIN: Duration = Duration::from_secs(600);

/// The proxy a build asked only for its refusals is given: a port nothing
/// serves, so that a build that is not refused fetches nothing and ends.
const NO_ARCHIVE: &str = "http://127.0.0.1:1";

/// The mail the bench's administrator is made with: a domain reserved for
/// examples (RFC 2606), no person's.
const MAIL: &str = "bench@example.org";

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

/// Why a project could not be operated.
#[derive(Debug, thiserror::Error)]
pub enum Unoperated {
    /// One of its programs could not be started or waited for.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// A file of it could not be read or written.
    #[error("{} could not be {what}", path.display())]
    File {
        /// It.
        path: PathBuf,
        /// What was done to it.
        what: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A program that prepares it failed.
    #[error("{said} failed: {why}")]
    Failed {
        /// The program and its arguments.
        said: String,
        /// What it said.
        why: String,
    },
    /// `atomos` refused what no write of the data answers.
    #[error("{said} refuses what the bench's operator does not answer: {refusal}")]
    Unlisted {
        /// The program and its arguments.
        said: String,
        /// The refusal.
        refusal: String,
    },
    /// `atomos` refused again what a write answered already.
    #[error("{said} refuses again what the bench's operator answered: {refusal}")]
    Again {
        /// The program and its arguments.
        said: String,
        /// The refusal.
        refusal: String,
    },
    /// A write of the data that `atomos` never asked for.
    #[error(
        "the bench's operator would write {what}, which atomos never asks for: the data has \
         outlived its refusal"
    )]
    Unasked {
        /// The write or the entry.
        what: String,
    },
    /// The file a write replaces in does not say what it replaces, once.
    #[error("{} does not say, once, what the bench's operator replaces: {from:?}", path.display())]
    Moved {
        /// The file.
        path: PathBuf,
        /// What it was to say.
        from: &'static str,
    },
}

/// The `atomos` a project is operated with, and how.
#[derive(Clone, Copy)]
pub struct Operator<'a> {
    /// The version's `atomos`.
    pub atomos: &'a Path,
    /// The version's copy of the project.
    pub project: &'a Path,
    /// The administrator's key, which `atomos admin init` makes.
    pub key: &'a Path,
    /// The key's passphrase.
    pub passphrase: &'a str,
    /// Whether every write and entry of the data must be asked for: the
    /// candidate's, whose data it is.
    pub strict: bool,
}

/// Everything but the passphrase, which is withheld (§5d.48).
impl std::fmt::Debug for Operator<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Operator")
            .field("atomos", &self.atomos)
            .field("project", &self.project)
            .field("key", &self.key)
            .field("passphrase", &"<withheld>")
            .field("strict", &self.strict)
            .finish()
    }
}

/// A file error, named.
fn file(path: &Path, what: &'static str) -> impl FnOnce(std::io::Error) -> Unoperated {
    let path = path.to_owned();
    move |source| Unoperated::File { path, what, source }
}

/// The refusals in what `atomos` said: each line that begins with `error`,
/// as a refusal's header or one of several said together, without its
/// `error:`, and the lines of its place below it as a compiler draws them
/// (`-->`, `:::`, the line, `=`); the count of the refusals after the last
/// is none.
fn refusals(said: &str) -> Vec<&str> {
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

impl Operator<'_> {
    /// `atomos` with `arguments`, in the project, as its administrator:
    /// where it `unlocks` the key, told by `--passphrase-file -` to read
    /// the passphrase from its standard input, which holds it once -- a
    /// secret is never typed on a script's standard input unasked
    /// (CLI-026).
    fn atomos(&self, arguments: &[&str], unlocks: bool) -> Program {
        let program = Program::new(self.atomos)
            .args(arguments)
            .current_dir(self.project)
            .env("ATOMOS_ADMIN_KEY", self.key);
        if unlocks {
            program
                .args(["--passphrase-file", "-"])
                .input(format!("{}\n", self.passphrase))
        } else {
            program
        }
    }

    /// `program` run to its end: what it said, both streams, and whether
    /// it exited 0.
    fn said(program: &Program) -> Result<(String, bool), Unoperated> {
        let said = program.output(WITHIN)?;
        let mut text = String::from_utf8_lossy(&said.output).into_owned();
        text.push_str(&String::from_utf8_lossy(&said.errors));
        Ok((text, said.exit.success()))
    }

    /// `program` run to its end, an error where it failed.
    fn prepared(program: &Program) -> Result<(), Unoperated> {
        match Self::said(program)? {
            (_, true) => Ok(()),
            (why, false) => Err(Unoperated::Failed {
                said: program.said(),
                why: why.trim().to_owned(),
            }),
        }
    }

    /// `write` made in the project's file.
    fn written(&self, write: &Write) -> Result<(), Unoperated> {
        let path = self.project.join(write.file);
        let text = std::fs::read_to_string(&path).map_err(file(&path, "read"))?;
        let text = match write.change {
            Change::Appended(appended) => text + appended,
            Change::Replaced { from, to } if text.matches(from).count() == 1 => {
                text.replacen(from, to, 1)
            }
            Change::Replaced { from, .. } => return Err(Unoperated::Moved { path, from }),
        };
        std::fs::write(&path, text).map_err(file(&path, "written"))
    }

    /// The project operated as `operation` allows.
    ///
    /// # Errors
    ///
    /// Where a program failed, `atomos` refused what the data does not
    /// answer or answered already, a file does not say what is replaced in
    /// it, or -- for the candidate -- the data holds what `atomos` never
    /// asked for.
    pub fn operated(&self, operation: &Operation) -> Result<(), Unoperated> {
        Self::prepared(&self.atomos(
            &["admin", "init", ".", "bench", "--mail", MAIL, "--yes"],
            true,
        ))?;
        let mut answered = Answered {
            written: vec![false; operation.writes.len()],
            generated: vec![false; operation.entries.len()],
        };
        self.validated(operation, &mut answered)?;
        self.built(operation, &mut answered)?;
        if !self.strict {
            return Ok(());
        }
        let unasked = operation
            .writes
            .iter()
            .zip(&answered.written)
            .find(|(_, written)| !**written)
            .map(|(write, _)| format!("{}, which answers {:?}", write.file, write.asked))
            .or_else(|| {
                operation
                    .entries
                    .iter()
                    .zip(&answered.generated)
                    .find(|(_, generated)| !**generated)
                    .map(|(entry, _)| format!("the vault entry {entry}"))
            });
        unasked.map_or(Ok(()), |what| Err(Unoperated::Unasked { what }))
    }

    /// `atomos validate` asked until it is content, each round's refusals
    /// answered. Every round that is refused answers something not
    /// answered before, or stops: it ends within as many rounds as the data
    /// has answers.
    fn validated(&self, operation: &Operation, answered: &mut Answered) -> Result<(), Unoperated> {
        let validate: Vec<&str> = std::iter::once("validate")
            .chain(operation.validated)
            .chain(["--yes"])
            .collect();
        loop {
            let program = self.atomos(&validate, false);
            let (said, valid) = Self::said(&program)?;
            if valid {
                return Ok(());
            }
            let before = answered.clone();
            let refused = refusals(&said);
            if refused.is_empty() {
                return Err(Unoperated::Failed {
                    said: program.said(),
                    why: said.trim().to_owned(),
                });
            }
            for refusal in refused {
                self.answer(operation, (&program, refusal), &before, answered)?;
            }
        }
    }

    /// `refusal`, which `program` said, answered by its vault entry or its
    /// write, once: an error where nothing answers it, or it was answered
    /// in an earlier round, `before`.
    fn answer(
        &self,
        operation: &Operation,
        (program, refusal): (&Program, &str),
        before: &Answered,
        answered: &mut Answered,
    ) -> Result<(), Unoperated> {
        let unlisted = || Unoperated::Unlisted {
            said: program.said(),
            refusal: refusal.to_owned(),
        };
        let again = || Unoperated::Again {
            said: program.said(),
            refusal: refusal.to_owned(),
        };
        if let Some(entry) = entry_asked(refusal) {
            let index = operation
                .entries
                .iter()
                .position(|listed| *listed == entry)
                .ok_or_else(unlisted)?;
            if before.generated[index] {
                return Err(again());
            }
            if !answered.generated[index] {
                let generating = ["vault", "set", ".", entry, "--generate", "--yes"];
                Self::prepared(&self.atomos(&generating, true))?;
                answered.generated[index] = true;
            }
            return Ok(());
        }
        let index = operation
            .writes
            .iter()
            .position(|write| write.probe == Probe::Validated && write.answers(refusal))
            .ok_or_else(unlisted)?;
        if before.written[index] {
            return Err(again());
        }
        if !answered.written[index] {
            self.written(&operation.writes[index])?;
            answered.written[index] = true;
        }
        Ok(())
    }

    /// Each write a build says its refusal for, asked of that build -- which
    /// refuses before it reads or fetches anything, and is given no archive
    /// to fetch from -- and made where the build refuses for it.
    fn built(&self, operation: &Operation, answered: &mut Answered) -> Result<(), Unoperated> {
        for (index, write) in operation.writes.iter().enumerate() {
            let Probe::Built(machine) = write.probe else {
                continue;
            };
            let probe = self.project.join(".bench-probe");
            let program = self
                .atomos(&["build", machine, "--yes"], true)
                .arg("--cache")
                .arg(&probe)
                .env("http_proxy", NO_ARCHIVE);
            let (said, _) = Self::said(&program)?;
            if probe.exists() {
                std::fs::remove_dir_all(&probe).map_err(file(&probe, "removed"))?;
            }
            if refusals(&said).iter().any(|refusal| write.answers(refusal)) {
                self.written(write)?;
                answered.written[index] = true;
            }
        }
        Ok(())
    }
}

impl Write {
    /// Whether it answers `refusal`: the refusal says all it is asked by.
    fn answers(&self, refusal: &str) -> bool {
        self.asked.iter().all(|asked| refusal.contains(asked))
    }
}

/// What of an operation's data has been answered.
#[derive(Debug, Clone)]
struct Answered {
    /// Each write, made.
    written: Vec<bool>,
    /// Each vault entry, generated.
    generated: Vec<bool>,
}

#[cfg(test)]
mod tests {
    //! The operator held to its rules on a planted `atomos`: a shell script
    //! that refuses, round by round, what the test plants for it.

    use std::path::{Path, PathBuf};

    use super::{Change, Operation, Operator, Probe, Unoperated, Write, entry_asked, refusals};

    /// A planted `atomos`: `admin` and `vault` keep what they are told,
    /// `validate` says the refusals of the round's file, `refused.<n>`, and
    /// fails where there are any, and a build of `desk.atomos.yaml` says
    /// `built` where there is one, and fails.
    const PLANTED: &str = r#"#!/bin/sh
printf '%s %s\n' "$*" "$ATOMOS_ADMIN_KEY" >> asked.log
case " $* " in *" --passphrase-file - "*) read -r passphrase; printf '%s\n' "$passphrase" >> passphrases.log ;; esac
case "$1" in
  admin|vault) [ "$(cat fails 2>/dev/null)" = "$1" ] && { echo 'it would not'; exit 1; }; exit 0 ;;
  validate)
    n=$(cat rounds 2>/dev/null || echo 0); echo $((n + 1)) > rounds
    [ -s "refused.$n" ] || exit 0
    cat "refused.$n" >&2; exit 1 ;;
  build)
    for word in "$@"; do [ -n "$cache" ] && { mkdir -p "$word"; break; }; [ "$word" = --cache ] && cache=1; done
    [ -f built ] && cat built >&2; exit 1 ;;
esac
"#;

    /// The test's data: two choices, an acknowledgement replaced, one
    /// entry, and a socket asked by the build.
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
        entries: &["uplink"],
    };

    /// A project of the planted `atomos` in `root`, its refusals by round.
    fn project(root: &Path, rounds: &[&str], built: Option<&str>) -> (PathBuf, PathBuf) {
        std::fs::create_dir_all(root).expect("made");
        let atomos = root.join("atomos");
        atomos_testkit::executable::write(&atomos, PLANTED, 0o755);
        let project = root.join("project");
        std::fs::create_dir_all(&project).expect("made");
        std::fs::write(project.join("gw.atomos.yaml"), "networks: []\n").expect("written");
        std::fs::write(project.join("desk.atomos.yaml"), "networks: []\n").expect("written");
        std::fs::write(
            project.join("atomos.project.yaml"),
            "name: p\nacknowledge:\n  - warning: other\n",
        )
        .expect("written");
        for (round, refused) in rounds.iter().enumerate() {
            std::fs::write(project.join(format!("refused.{round}")), refused).expect("written");
        }
        if let Some(built) = built {
            std::fs::write(project.join("built"), built).expect("written");
        }
        (atomos, project)
    }

    /// The project operated by the planted `atomos`, strictly or not.
    fn operated(
        (atomos, project): &(PathBuf, PathBuf),
        operation: &Operation,
        strict: bool,
    ) -> Result<(), Unoperated> {
        Operator {
            atomos,
            project,
            key: &project.join("../key/id_atomos"),
            passphrase: "drawn for the run",
            strict,
        }
        .operated(operation)
    }

    const CHOICE: &str = "error[choice-not-written]: ./gw.atomos.yaml: `updates.reachable_from` is \
                          not written\n";
    const OWNER: &str = "error[finding-not-acknowledged]: ./gw.atomos.yaml: \
                         warning[sole-owner-at-organisation-scale] holds the build until it is \
                         acknowledged\nerror[finding-not-acknowledged]: ./desk.atomos.yaml: \
                         warning[sole-owner-at-organisation-scale] holds the build until it is \
                         acknowledged\n";
    const ENTRY: &str = "error: ./gw.atomos.yaml:33:17: networks.pppoe.password: the vault holds \
                         no entry called \"uplink\"\n   remedy: atomos vault set --generate\n";
    const SOCKET: &str = "error: ./desk.atomos.yaml:9:14: the network staff is bound to no \
                          socket, and this image is stateless\n";
    const DRAWN: &str = "error[contradiction]: the network staff is bound to no socket\n \
                         --> ./desk.atomos.yaml:9:14\n  |\n9 |   - network: *****\n  |              \
                         ^^^^^ networks.name: declared, and nowhere bound\n  = help: give it a \
                         `socket:`\nerror: refused: 1 refusal above\n";

    #[test]
    fn every_refusal_is_answered_by_its_write_and_nothing_unasked_is_written() {
        // Technique: state transition over the rounds of `atomos validate`,
        // two refusals of one finding, and of one entry, in a round, and the
        // build's own refusal. Oracle: the operator's rule -- each refusal answered by
        // the write keyed to it, once, an entry generated where the vault
        // lacks it -- and the files as written.
        let root = tempfile::tempdir().expect("a directory");
        let planted = project(
            root.path(),
            &[&format!("{CHOICE}{OWNER}"), &format!("{ENTRY}{ENTRY}")],
            Some(SOCKET),
        );
        operated(&planted, &OPERATION, true).expect("operated");
        let read = |name: &str| std::fs::read_to_string(planted.1.join(name)).expect("read");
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
        let asked = read("asked.log");
        let commands: Vec<&str> = asked.lines().collect();
        let key = planted.1.join("../key/id_atomos");
        assert_eq!(
            commands[0],
            format!(
                "admin init . bench --mail bench@example.org --yes --passphrase-file - {}",
                key.display()
            )
        );
        assert!(commands[1].starts_with("validate gw.atomos.yaml --yes "));
        assert_eq!(
            commands
                .iter()
                .filter(|line| line.starts_with("vault set"))
                .count(),
            1,
            "an entry asked twice in a round is generated once: {asked}"
        );
        let generated = format!(
            "vault set . uplink --generate --yes --passphrase-file - {}",
            key.display()
        );
        assert!(commands.contains(&generated.as_str()));
        assert!(
            commands.iter().any(|line| line
                .starts_with("build desk.atomos.yaml --yes --passphrase-file - --cache ")),
            "{asked}"
        );
        assert!(
            !planted.1.join(".bench-probe").exists(),
            "the probe's cache removed"
        );
        // The key's passphrase named as standard input to each program that
        // opens the key, and read there once; `validate`, which opens none,
        // is given neither.
        let opening = commands
            .iter()
            .filter(|line| !line.starts_with("validate "))
            .count();
        assert!(
            commands
                .iter()
                .filter(|line| line.starts_with("validate "))
                .all(|line| !line.contains("--passphrase-file")),
            "{asked}"
        );
        let passphrases = read("passphrases.log");
        assert_eq!(passphrases.lines().count(), opening, "{asked}");
        assert!(
            passphrases.lines().all(|line| line == "drawn for the run"),
            "every program that opens the key is given the passphrase"
        );
    }

    #[test]
    fn a_refusal_unlisted_or_answered_twice_stops_the_operator() {
        // Technique: fault injection -- a refusal no write answers, one
        // asked again after its write, an entry asked again, a failing
        // `atomos`, and validation refused with nothing said. Oracle: the
        // operator's rule: nothing beyond the data, nothing twice.
        let root = tempfile::tempdir().expect("a directory");
        let unlisted = "error[choice-not-written]: ./router.atomos.yaml: it is not written\n";
        for (name, rounds, expected) in [
            ("a", vec![unlisted], "does not answer"),
            ("b", vec![CHOICE, CHOICE], "refuses again"),
            ("c", vec![ENTRY, ENTRY], "refuses again"),
            (
                "d",
                vec!["it would not validate\n"],
                "it would not validate",
            ),
            (
                "e",
                vec!["error: ./gw.atomos.yaml: the vault holds no entry called \"other\"\n"],
                "does not answer",
            ),
        ] {
            let planted = project(&root.path().join(name), &rounds, None);
            let error = operated(&planted, &OPERATION, false).expect_err(name);
            let said = atomos_error::said(&error);
            assert!(said.contains(expected), "{name}: {said}");
        }
        let planted = project(&root.path().join("f"), &[], None);
        std::fs::write(planted.1.join("fails"), "admin").expect("written");
        assert!(matches!(
            operated(&planted, &OPERATION, false),
            Err(Unoperated::Failed { .. })
        ));
        let planted = project(&root.path().join("g"), &[ENTRY], None);
        std::fs::write(planted.1.join("fails"), "vault").expect("written");
        assert!(matches!(
            operated(&planted, &OPERATION, false),
            Err(Unoperated::Failed { .. })
        ));
    }

    #[test]
    fn data_never_asked_for_stops_the_candidate_and_not_the_version_before() {
        // Technique: decision table over strictness and what is asked.
        // Oracle: the operator's rule -- the candidate's data holds no
        // write its `atomos` does not ask for; the version before is
        // operated as far as the data reaches.
        let root = tempfile::tempdir().expect("a directory");
        let planted = project(&root.path().join("a"), &[], Some("it would fetch\n"));
        operated(&planted, &OPERATION, false).expect("the version before");
        let planted = project(&root.path().join("b"), &[], None);
        let error = operated(&planted, &OPERATION, true).expect_err("the candidate");
        let said = atomos_error::said(&error);
        assert!(said.contains("gw.atomos.yaml, which answers"), "{said}");
        let entryless = Operation {
            writes: &[],
            ..OPERATION
        };
        let planted = project(&root.path().join("c"), &[], None);
        let error = operated(&planted, &entryless, true).expect_err("the candidate");
        let said = atomos_error::said(&error);
        assert!(said.contains("the vault entry uplink"), "{said}");
        let bare = Operation {
            validated: None,
            writes: &[],
            entries: &[],
        };
        let planted = project(&root.path().join("d"), &[], None);
        operated(&planted, &bare, true).expect("nothing to answer");
        let asked = std::fs::read_to_string(planted.1.join("asked.log")).expect("read");
        assert!(
            asked.contains("\nvalidate --yes "),
            "the project validated: {asked}"
        );
    }

    #[test]
    fn a_file_that_moved_or_cannot_be_read_stops_the_operator() {
        // Technique: fault injection, a replaced text the file says twice
        // and a file that is not there. Oracle: `Change::Replaced`'s rule --
        // the one place the file says it -- and §6a, nothing silent.
        let root = tempfile::tempdir().expect("a directory");
        let planted = project(&root.path().join("a"), &[OWNER], None);
        std::fs::write(
            planted.1.join("atomos.project.yaml"),
            "acknowledge:\nacknowledge:\n",
        )
        .expect("written");
        assert!(matches!(
            operated(&planted, &OPERATION, false),
            Err(Unoperated::Moved { .. })
        ));
        let planted = project(&root.path().join("b"), &[CHOICE], None);
        std::fs::remove_file(planted.1.join("gw.atomos.yaml")).expect("removed");
        let error = operated(&planted, &OPERATION, false).expect_err("unread");
        let said = atomos_error::said(&error);
        assert!(said.contains("could not be read"), "{said}");
        let planted = project(&root.path().join("c"), &[CHOICE], None);
        std::fs::set_permissions(
            planted.1.join("gw.atomos.yaml"),
            std::os::unix::fs::PermissionsExt::from_mode(0o444),
        )
        .expect("read-only");
        let error = operated(&planted, &OPERATION, false).expect_err("unwritten");
        let said = atomos_error::said(&error);
        assert!(said.contains("could not be written"), "{said}");
        let missing = (root.path().join("nothing"), planted.1.clone());
        assert!(matches!(
            operated(&missing, &OPERATION, false),
            Err(Unoperated::Program(_))
        ));
    }

    #[test]
    fn an_operator_said_withholds_its_passphrase() {
        // Technique: example. Oracle: §5d.48 -- no secret printed by a
        // `Debug`.
        let said = format!(
            "{:?}",
            Operator {
                atomos: Path::new("/a"),
                project: Path::new("/p"),
                key: Path::new("/k"),
                passphrase: "drawn for the run",
                strict: true,
            }
        );
        assert!(
            said.contains("<withheld>") && !said.contains("drawn"),
            "{said}"
        );
    }

    #[test]
    fn refusals_are_read_as_atomos_says_them() {
        // Technique: example, atomos's two ways of saying refusals -- one
        // header, several together -- and its remedies and context lines.
        // Oracle: the refusal's form (docs/cli.md "Errors").
        assert_eq!(
            refusals(&format!("{OWNER}{ENTRY}note: nothing\n")),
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
        assert_eq!(entry_asked(refusals(ENTRY)[0]), Some("uplink"));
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
