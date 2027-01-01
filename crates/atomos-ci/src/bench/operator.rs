// SPDX-License-Identifier: Apache-2.0

//! The bench as the operator of a project that builds only with one: the
//! studio, whose router names keys and passwords from the project's vault,
//! and whose machines' choices an administrator who pushes versions has to
//! write (roadmap M15.49).
//!
//! Each version's copy of such a project is operated as a person would
//! operate it the first time: an administrator made with a key of the
//! bench's own (`atomos admin init`), and then the one loop of
//! `atomos-example-operation` -- by which the effect stage's test of each
//! example founds it too -- which asks `atomos validate` again and again,
//! each refusal it says answered by the write or the vault entry of the data
//! ([`Operation`]) it asks for, and by nothing else. A refusal no write
//! answers stops the bench, and so does -- for the candidate, whose data it
//! is -- a write of the data that its `atomos` never asks for, so that the
//! data cannot outlive what it answers. The version before is operated as
//! far as the data reaches; where it asks for more, its scenarios of the
//! project are not measured.
//!
//! The bench asks `atomos` by the CI's driver's one place of its programs
//! ([`crate::process`]), within ten minutes each.
//!
//! The administrator's key and its passphrase are the bench run's alone: a
//! key made by `atomos admin init` in the run's own directory, removed when
//! the run is done, under a passphrase drawn for the run, which every
//! `atomos` of the project that opens the key reads from its standard
//! input, named by `--passphrase-file -`.

use std::path::Path;
use std::time::Duration;

use atomos_example_operation::Operation;
use atomos_example_operation::operator::{self, Atomos, Said, opens_the_key};
use atomos_syscall_process::supervision;

use crate::process::Program;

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

/// Why a project could not be operated: the one loop's reasons, its
/// programs started by the driver's one place of them.
pub type Unoperated = operator::Unoperated<supervision::Error>;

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

impl Operator<'_> {
    /// `atomos` with `words`, in the project, as its administrator, who
    /// confirms every question: where it `unlocks` the key, told by
    /// `--passphrase-file -` to read the passphrase from its standard input,
    /// which holds it once -- a secret is never typed on a script's
    /// standard input unasked (CLI-026).
    fn atomos(&self, words: &[&str], unlocks: bool) -> Program {
        let program = Program::new(self.atomos)
            .args(words)
            .arg("--yes")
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
    fn said(program: &Program) -> Result<Said, supervision::Error> {
        let said = program.output(WITHIN)?;
        let mut text = String::from_utf8_lossy(&said.output).into_owned();
        text.push_str(&String::from_utf8_lossy(&said.errors));
        Ok(Said {
            text,
            succeeded: said.exit.success(),
        })
    }

    /// The project's administrator admitted, then the project operated as
    /// `operation` allows ([`operator::operated`]).
    ///
    /// # Errors
    ///
    /// Where a program failed, `atomos` refused what the data does not
    /// answer or answered already, a file does not say what is replaced in
    /// it, or -- for the candidate -- the data holds what `atomos` never
    /// asked for.
    pub fn operated(&self, operation: &'static Operation) -> Result<(), Unoperated> {
        let admitting = self.atomos(&["admin", "init", ".", "bench", "--mail", MAIL], true);
        let said = Self::said(&admitting).map_err(Unoperated::Atomos)?;
        if !said.succeeded {
            return Err(Unoperated::Failed {
                said: admitting.said(),
                why: said.text.trim().to_owned(),
            });
        }
        let mut asking = *self;
        operator::operated(&mut asking, self.project, operation, self.strict).map(drop)
    }
}

impl Atomos for Operator<'_> {
    type Fault = supervision::Error;

    fn asked(&mut self, words: &[&str]) -> Result<Said, supervision::Error> {
        Self::said(&self.atomos(words, opens_the_key(words)))
    }

    fn probed(&mut self, words: &[&str]) -> Result<Said, supervision::Error> {
        Self::said(&self.atomos(words, true).env("http_proxy", NO_ARCHIVE))
    }
}

#[cfg(test)]
mod tests {
    //! The bench's asking of `atomos` held to its rules on a planted
    //! `atomos`: a shell script that refuses, round by round, what the test
    //! plants for it. The loop's own rules are `atomos-example-operation`'s
    //! tests'.

    use std::path::{Path, PathBuf};

    use atomos_example_operation::{Change, Operation, Probe, Write};

    use super::{Operator, Unoperated};

    /// A planted `atomos`: `admin` and `vault` keep what they are told,
    /// `validate` says the refusals of the round's file, `refused.<n>`, and
    /// fails where there are any, and a build says `built` where there is
    /// one, and fails -- each command written with the key and the proxy it
    /// was given.
    const PLANTED: &str = r#"#!/bin/sh
printf '%s %s %s\n' "$*" "$ATOMOS_ADMIN_KEY" "$http_proxy" >> asked.log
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

    /// The test's data: a choice, one entry, and a socket asked by the
    /// build.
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
                asked: &["./desk.atomos.yaml:", "is bound to no socket"],
                probe: Probe::Built("desk.atomos.yaml"),
                file: "desk.atomos.yaml",
                change: Change::Appended("socket: pci-0000:00:03.0\n"),
            },
        ],
        entries: &["uplink"],
    };

    const CHOICE: &str = "error[choice-not-written]: ./gw.atomos.yaml: `updates.reachable_from` is \
                          not written\n";
    const ENTRY: &str = "error: ./gw.atomos.yaml:33:17: networks.pppoe.password: the vault holds \
                         no entry called \"uplink\"\n";
    const SOCKET: &str = "error: ./desk.atomos.yaml:9:14: the network staff is bound to no \
                          socket, and this image is stateless\n";

    /// A project of the planted `atomos` in `root`, its refusals by round.
    fn project(root: &Path, rounds: &[&str]) -> (PathBuf, PathBuf) {
        std::fs::create_dir_all(root).expect("made");
        let atomos = root.join("atomos");
        atomos_testkit::executable::write(&atomos, PLANTED, 0o755);
        let project = root.join("project");
        std::fs::create_dir_all(&project).expect("made");
        std::fs::write(project.join("gw.atomos.yaml"), "networks: []\n").expect("written");
        std::fs::write(project.join("desk.atomos.yaml"), "networks: []\n").expect("written");
        for (round, refused) in rounds.iter().enumerate() {
            std::fs::write(project.join(format!("refused.{round}")), refused).expect("written");
        }
        std::fs::write(project.join("built"), SOCKET).expect("written");
        (atomos, project)
    }

    /// The project operated by the planted `atomos`, strictly.
    fn operated((atomos, project): &(PathBuf, PathBuf)) -> Result<(), Unoperated> {
        Operator {
            atomos,
            project,
            key: &project.join("../key/id_atomos"),
            passphrase: "drawn for the run",
            strict: true,
        }
        .operated(&OPERATION)
    }

    #[test]
    fn the_bench_asks_atomos_as_the_project_s_administrator() {
        // Technique: scenario, a project operated through the bench's
        // programs. Oracle: the bench's asking -- its administrator admitted
        // with the run's key and the bench's mail, every command confirmed
        // with `--yes`, each that opens the key told `--passphrase-file -`
        // and given the passphrase, the build given no archive
        // -- and the loop's answers in the project's files.
        let root = tempfile::tempdir().expect("a directory");
        let planted = project(root.path(), &[CHOICE, ENTRY]);
        operated(&planted).expect("operated");
        let read = |name: &str| std::fs::read_to_string(planted.1.join(name)).expect("read");
        assert_eq!(
            read("gw.atomos.yaml"),
            "networks: []\nupdates: { reachable_from: [lan] }\n"
        );
        assert_eq!(
            read("desk.atomos.yaml"),
            "networks: []\nsocket: pci-0000:00:03.0\n"
        );
        let key = planted.1.join("../key/id_atomos");
        let key = key.display();
        // A proxy of whoever runs the tests reaches every program but the
        // build, which is given none that serves.
        let proxy = std::env::var("http_proxy").unwrap_or_default();
        assert_eq!(
            read("asked.log").lines().collect::<Vec<_>>(),
            [
                format!(
                    "admin init . bench --mail bench@example.org --yes --passphrase-file - \
                     {key} {proxy}"
                ),
                format!("validate gw.atomos.yaml --yes {key} {proxy}"),
                format!("validate gw.atomos.yaml --yes {key} {proxy}"),
                format!("vault set uplink --generate --yes --passphrase-file - {key} {proxy}"),
                format!("validate gw.atomos.yaml --yes {key} {proxy}"),
                format!(
                    "build desk.atomos.yaml --cache .operator-probe --yes --passphrase-file - \
                     {key} http://127.0.0.1:1"
                ),
            ]
        );
        // The key's passphrase read once by each program that opens the
        // key, and by none other: `validate` is given neither.
        let passphrases = read("passphrases.log");
        assert_eq!(passphrases.lines().count(), 3, "{passphrases}");
        assert!(
            passphrases.lines().all(|line| line == "drawn for the run"),
            "every program that opens the key is given the passphrase"
        );
        assert!(
            !planted.1.join(".operator-probe").exists(),
            "the probe's cache removed"
        );
    }

    #[test]
    fn a_program_that_fails_or_does_not_start_stops_the_bench() {
        // Technique: fault injection -- an administrator not admitted, a
        // vault entry not drawn, and an `atomos` that is not there. Oracle:
        // nothing silent: each said with what failed.
        let root = tempfile::tempdir().expect("a directory");
        for (name, fails, said) in [
            (
                "a",
                "admin",
                "admin init . bench --mail bench@example.org --yes",
            ),
            ("b", "vault", "atomos vault set uplink --generate"),
        ] {
            let planted = project(&root.path().join(name), &[ENTRY]);
            std::fs::write(planted.1.join("fails"), fails).expect("written");
            let error = operated(&planted).expect_err(name);
            assert!(
                matches!(&error, Unoperated::Failed { said: told, why }
                    if told.contains(said) && why == "it would not"),
                "{name}: {}",
                atomos_error::said(&error)
            );
        }
        let planted = project(&root.path().join("c"), &[]);
        let missing = (root.path().join("nothing"), planted.1);
        assert!(matches!(operated(&missing), Err(Unoperated::Atomos(_))));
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
}
