// SPDX-License-Identifier: Apache-2.0

//! A coverage run, `atomos test --coverage` (decision 0277 §9, roadmap
//! M3.155): the code of a machine's own services measured as the run asks
//! its tests, on request -- and by the run before a publication, which
//! passes it (M10.23, M9.50) -- gating nothing (F1 (b)).
//!
//! The image a coverage run boots is made for measuring: its test layer
//! tells each service of the machine's own where its runtime writes what of
//! its code ran ([`atomos_test_image::layer::measured_drop_in`]). Once every
//! claim was asked, the run asks the machine's daemon for each service's
//! coverage on its line (`coverage <unit>`), which stops the service --
//! the runtimes write as their process exits -- converts what it wrote in
//! the machine, where the sources are, and answers it as an LCOV tracefile
//! or why none was recorded ([`atomos_test_world::coverage`]). atomos runs
//! no coverage tool on the host.
//!
//! Here each answer is read with atomos's own LCOV reader
//! ([`atomos_code_coverage::lcov`]); each file's path on the machine is
//! mapped to the project's by the machine's `files:` entries, which copied
//! it there ([`Measured::source`]), and a file no entry copies from the
//! project -- a package's, the runtime's own -- is none of the project's
//! code and is left out. What remains is the service's coverage: its
//! shares taken into the coverage record, its lines joined over every
//! machine into the LCOV and Cobertura reports. A service of which nothing
//! was recorded says why, and is never shown as 0 %.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::Error;
use atomos_code_coverage::{Coverage, lcov};
use atomos_config::coverage::record::{Measured as Recorded, Outcome, Share};
use atomos_output::{Output, Route, Summary};
use atomos_test_world::coverage::Answered;

use super::disturbing::Disturbance;

/// How long the daemon has to answer one service's coverage: the service's
/// stop -- systemd's own default gives one 90 seconds before it kills it --
/// its runtime's files converted, and the tracefile said on the console.
pub(crate) const ANSWERING: Duration = Duration::from_mins(5);

/// What a coverage run measures of one machine: each service of its own,
/// and where each file it copies from the project lies on it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Measured {
    /// The machine's own services, by name, as its configuration writes
    /// them.
    pub(crate) services: Vec<String>,
    /// Each file or tree the machine's `files:` entries copy from the
    /// project.
    copies: Vec<Copied>,
}

/// A file or a tree the machine copies from the project.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Copied {
    /// Where it lies on the machine, absolute and normalised, as level one
    /// holds a `files:` entry's `to`.
    to: String,
    /// Its path in the project, relative to the project's directory: empty
    /// for the directory itself.
    from: String,
    /// Whether it is a tree, `recursive: true`.
    tree: bool,
}

impl Measured {
    /// What a coverage run measures of the machine `config` describes, in
    /// the file `file` of the project whose file is `project`, where it is a
    /// machine of one: its services, and each of its `files:` entries whose
    /// source lies in the project's directory -- the directory of the
    /// project's file, or of the machine's own where it has none. A source
    /// outside it is none of the project's files.
    pub(crate) fn of(
        config: &atomos_config::schema::Config,
        (file, project): (&Path, Option<&Path>),
    ) -> Self {
        let whole =
            |path: &Path| normal(&std::path::absolute(path).unwrap_or_else(|_| path.to_owned()));
        let root = whole(project.unwrap_or(file));
        let root = root.parent().unwrap_or(&root);
        let copies = config
            .files
            .iter()
            .filter_map(|copy| {
                let from = whole(&atomos_config::inputs::source(file, &copy.from.value));
                let within = from.strip_prefix(root).ok()?;
                Some(Copied {
                    to: copy.to.value.clone(),
                    from: within.to_str()?.to_owned(),
                    tree: copy.is_recursive(),
                })
            })
            .collect();
        Self {
            services: config
                .services
                .iter()
                .map(|service| service.name.value.clone())
                .collect(),
            copies,
        }
    }

    /// The places on the machine the project's files lie at: each file or
    /// tree an entry copies from the project, where its runtime's coverage
    /// is read and no other.
    pub(crate) fn places(&self) -> Vec<String> {
        self.copies.iter().map(|copy| copy.to.clone()).collect()
    }

    /// The project's path of the file at `path` on the machine, relative
    /// to the project's directory: by the entry that copies it -- a file's
    /// own, or the deepest tree that holds it -- or none, where no entry
    /// copies it from the project.
    pub(crate) fn source(&self, path: &str) -> Option<String> {
        self.copies
            .iter()
            .filter_map(|copy| {
                let rest = if copy.tree {
                    path.strip_prefix(&copy.to)?.strip_prefix('/')?
                } else if path == copy.to {
                    ""
                } else {
                    return None;
                };
                Some((copy.to.len(), copy, rest))
            })
            .max_by_key(|(depth, _, _)| *depth)
            .map(|(_, copy, rest)| match (copy.from.as_str(), rest) {
                (from, "") => from.to_owned(),
                ("", rest) => rest.to_owned(),
                (from, rest) => format!("{from}/{rest}"),
            })
    }
}

/// The absolute `path` with every `..` taking the component before it, as
/// the kernel would where no link is among them -- the project's own
/// directories, which the build has just read. Its components hold no `.`:
/// they are taken out of every path but a relative one's beginning.
fn normal(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// The services `measured` names: none where the run measures nothing.
pub(crate) fn services(measured: Option<&Measured>) -> &[String] {
    measured.map_or(&[], |measured| measured.services.as_slice())
}

/// The step of `route` that measures the services `measured` names, added
/// to it: none where the run measures none.
pub(crate) fn step(route: &Route, measured: Option<&Measured>) -> Option<usize> {
    let services = services(measured);
    (!services.is_empty()).then(|| {
        route.add_timed(
            format!(
                "Stop its services and read what of their code ran ({})",
                services.len()
            ),
            super::MEASURED,
        )
    })
}

/// Each service `measured` names asked by `told` ([`asked`]) as `route`'s
/// `step`: no answer where the run measures nothing. Gating nothing -- a
/// service the daemon did not answer for is said so -- the step never
/// fails.
pub(crate) fn answered(
    route: &Route,
    step: Option<usize>,
    told: Told<'_>,
    measured: Option<&Measured>,
) -> Vec<Answer> {
    step.zip(measured)
        .map_or_else(Vec::new, |(step, measured)| {
            let Ok(answers) = route.run(step, || {
                Ok::<_, std::convert::Infallible>(asked(told, measured))
            });
            answers
        })
}

/// What the machine's daemon answered for one service, or why it gave no
/// answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    /// The service, by name.
    pub(crate) service: String,
    /// Its answer.
    pub(crate) answered: Result<Answered, String>,
}

/// What tells the machine's daemon a line and waits, as long as it is
/// patient, until what it said since holds the whole answer the third
/// recognises -- what it said since, or why it said nothing in time.
pub(crate) type Told<'a> =
    &'a mut dyn FnMut(&str, Duration, &dyn Fn(&str) -> bool) -> Result<String, Error>;

/// Each service `measured` names asked of the machine's daemon by `told`, in
/// turn, of its scripts at the places of the project's files: its answer,
/// or why none came. Once one got none, no other is asked --
/// a daemon that does not answer one would cost each the whole patience --
/// and each is said with the same why. A why is the first line of what
/// went wrong: the console's last lines after it stay in the run's
/// directory, never in the record.
pub(crate) fn asked(told: Told<'_>, measured: &Measured) -> Vec<Answer> {
    let mut gone: Option<String> = None;
    let places = measured.places();
    measured
        .services
        .iter()
        .map(|service| {
            let unit = format!("{service}.service");
            let answered = gone.clone().map_or_else(
                || {
                    told(
                        &atomos_test_world::coverage::asked(&unit, &places),
                        ANSWERING,
                        &|since| atomos_test_world::coverage::read(since, &unit).is_some(),
                    )
                    .map_err(|error| {
                        let why = atomos_error::said(error.as_ref());
                        let why = format!(
                            "the machine gave no answer: {}",
                            why.lines().next().unwrap_or_default()
                        );
                        gone = Some(why.clone());
                        why
                    })
                },
                Err,
            );
            Answer {
                service: service.clone(),
                answered: answered.and_then(|since| {
                    atomos_test_world::coverage::read(&since, &unit).ok_or_else(|| {
                        "the machine gave no answer: it was answered and then not".to_owned()
                    })
                }),
            }
        })
        .collect()
}

/// `why`, a reason of several lines -- what a program the daemon ran
/// complained -- on the one line the coverage record holds a reason on.
fn one_line(why: &str) -> String {
    why.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("; ")
}

/// What one service's answer recorded of the project's own files: its
/// coverage of them, or why none was recorded.
pub(crate) fn of_the_project(
    measured: &Measured,
    answered: &Result<Answered, String>,
) -> Result<Coverage, String> {
    let tracefile = match answered {
        Err(why) | Ok(Answered::Unrecorded(why)) => return Err(one_line(why)),
        Ok(Answered::Garbled { said, heard }) => {
            return Err(match said {
                Some(said) => format!(
                    "its answer came as {} lines of {} bytes where it said {} of {}, a line of \
                     it lost or cut on the console",
                    heard.lines, heard.bytes, said.lines, said.bytes
                ),
                None => format!(
                    "its answer came with {} lines and a count another writer of the console \
                     cut",
                    heard.lines
                ),
            });
        }
        Ok(Answered::Recorded(tracefile)) => tracefile,
    };
    let coverage = lcov::read(tracefile)
        .map_err(|error| format!("its answer is no tracefile: {}", atomos_error::said(&error)))?;
    let own = coverage.renamed(|path| measured.source(path));
    if own.files.is_empty() {
        return Err(
            "none of the files it ran is one the machine's files: entries copy from the project"
                .to_owned(),
        );
    }
    Ok(own)
}

/// How many of `coverage`'s functions were called, and how many there are.
fn functions(coverage: &Coverage) -> Share {
    let (covered, of) = coverage
        .files
        .values()
        .map(atomos_code_coverage::File::functions_hit)
        .fold((0, 0), |(hit, of), (more, more_of)| {
            (hit + more, of + more_of)
        });
    Share {
        covered: count(covered),
        of: count(of),
    }
}

/// A count of things, as the record holds it.
fn count(things: usize) -> u64 {
    u64::try_from(things).unwrap_or(u64::MAX)
}

/// `answers` of the machine `machine` -- its host name -- read as each
/// service's outcome for the coverage record, and every service's code
/// that ran of the project's files, joined.
pub(crate) fn taken(
    measured: &Measured,
    machine: &str,
    answers: &[Answer],
) -> (Vec<Recorded>, Coverage) {
    let mut code = Coverage::default();
    let services = answers
        .iter()
        .map(|answer| {
            let outcome = match of_the_project(measured, &answer.answered) {
                Ok(own) => {
                    let (covered, of) = own.lines_hit();
                    let outcome = Outcome::Recorded {
                        lines: Share {
                            covered: count(covered),
                            of: count(of),
                        },
                        functions: functions(&own),
                    };
                    code = code.join(&own);
                    outcome
                }
                Err(why) => Outcome::Unrecorded(why),
            };
            Recorded {
                machine: machine.to_owned(),
                service: answer.service.clone(),
                outcome,
            }
        })
        .collect();
    (services, code)
}

/// What a person reads of one service's outcome.
pub(crate) fn said(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Recorded { lines, functions } => format!(
            "{} of {} lines and {} of {} functions of the project's files ran",
            lines.covered, lines.of, functions.covered, functions.of
        ),
        Outcome::Unrecorded(why) => format!("no coverage recorded: {why}"),
    }
}

/// What a coverage run says of `display`'s services, `services`, the
/// disturbances it left out, `left_out`, named by their words: none where
/// the machine runs no service of its own, which is said instead
/// ([`serviceless`]).
pub(crate) fn summary(
    display: &str,
    services: &[Recorded],
    left_out: &[Disturbance],
) -> Option<Summary> {
    if services.is_empty() {
        return None;
    }
    let mut summary = Summary::new(format!("The code of {display}'s services"));
    for service in services {
        summary.row([service.service.clone(), said(&service.outcome)]);
    }
    if !left_out.is_empty() {
        let words: Vec<&str> = left_out
            .iter()
            .map(|disturbance| disturbance.word())
            .collect();
        summary.row([
            "left out".to_owned(),
            format!(
                "{}: each starts the machine again, which ends its services without the exit \
                 their runtimes write at and takes what they wrote with its memory -- a run \
                 without --coverage asks the claims after them",
                words.join(", ")
            ),
        ]);
    }
    Some(summary)
}

/// What a coverage run says of `display`, a machine that runs no service
/// of its own: nothing of it is measured.
pub(crate) fn serviceless(display: &str) -> String {
    format!(
        "{display} runs no service of its own, as its configuration declares none: a coverage \
         run measures nothing of it"
    )
}

/// Where a coverage run of the image at `display` cannot be: an image
/// tested as it is, whose project's files the run does not know.
pub(crate) fn unmeasurable(display: &str) -> String {
    format!(
        "--coverage measures a machine the test builds from its configuration: {display} is an \
         image, whose services and project files the run does not know"
    )
}

/// What is said of `display`, which makes its name at boot where it has no
/// `machine` name before, where a coverage record is written -- `surveys`
/// -- which holds none of its services.
fn unnamed(display: &str, machine: Option<&str>, surveys: bool) -> Option<String> {
    (machine.is_none() && surveys).then(|| {
        format!(
            "{display} is a class's device, which makes its name at boot: the coverage record \
             holds none of its services, as `atomos coverage show` finds a machine there by its \
             name"
        )
    })
}

/// Each answer of `answers` to what `measured` measures -- none where the
/// run measures nothing -- with the disturbances the run left out,
/// `left_out`, taken in by `recorder`: the services into
/// the coverage record under `machine`, the machine's host name, and the
/// code that ran into the LCOV and Cobertura reports -- and said in a
/// summary of `display`'s. A class's device makes its name at boot: its
/// services are said and their code reported, and the coverage record,
/// which names a machine by its host name, holds none of them, which is
/// said.
///
/// # Errors
///
/// A report that cannot be written.
pub(crate) fn recorded(
    (measured, answers, left_out): (Option<&Measured>, &[Answer], &[Disturbance]),
    (display, machine): (&str, Option<&str>),
    recorder: &super::record::Recorder<'_>,
    output: &Output,
) -> Result<(), Error> {
    let Some(measured) = measured else {
        return Ok(());
    };
    let (services, code) = taken(measured, machine.unwrap_or_default(), answers);
    match summary(display, &services, left_out) {
        Some(summary) => output.summary(&summary),
        None => output.note(&serviceless(display)),
    }
    if let Some(note) = unnamed(display, machine, recorder.surveys()) {
        output.note(&note);
    }
    recorder.measured(
        if machine.is_some() {
            services
        } else {
            Vec::new()
        },
        &code,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_config::coverage::record::{Outcome, Share};
    use atomos_test_world::coverage::{Answered, Length};

    use super::{
        ANSWERING, Answer, Copied, Disturbance, Measured, answered, asked, of_the_project,
        recorded, said, serviceless, services, step, summary, taken, unnamed,
    };
    use crate::command_line::arguments::{Report, ReportFormat};
    use crate::testing::record::{Recorder, Recording, Subject};

    /// A machine of the project in `office`, its file in
    /// `office/machines`, with a service and the files `files` says.
    fn measured(files: &str) -> Measured {
        measured_at(
            (
                "office/machines/greeter.atomos.yaml",
                Some("office/atomos.project.yaml"),
            ),
            files,
        )
    }

    /// A machine whose file is `file`, of the project whose file is
    /// `project`, with a service and the files `files` says.
    fn measured_at((file, project): (&str, Option<&str>), files: &str) -> Measured {
        let config = atomos_config::recommended::alone(
            "greeter.atomos.yaml",
            "greeter",
            &format!(
                "target: vm\nservices:\n  - name: greeter\n    package: nodejs\n    command: \
                 [/usr/bin/node, /srv/greeter/server.js]\nfiles:\n{files}"
            ),
        )
        .expect("a configuration");
        Measured::of(&config, (Path::new(file), project.map(Path::new)))
    }

    #[test]
    fn a_path_on_the_machine_is_the_project_s_where_an_entry_copies_it_from_the_project() {
        // Technique: equivalence partitions of `files:` -- a file below
        // the machine's file's directory, a tree, a deeper tree inside it,
        // the directory itself, an absolute source outside the project --
        // of a path on the machine: the file, below each tree, beside,
        // none -- and of where the machine's file lies: below the
        // project's, beside it, in no project. Oracle: the entries' own
        // words, `from` relative to the machine's file (`..` is refused
        // before), and the project's directory the root (decision 0277
        // §9).
        let measured = measured(
            "  - from: greeter/server.js\n    to: /srv/greeter/server.js\n\
             \x20 - from: ./lib\n    to: /srv/lib\n    recursive: true\n    dot_files: false\n\
             \x20 - from: lib/vendored\n    to: /srv/lib/vendored\n    recursive: true\n    \
             dot_files: false\n\
             \x20 - from: /etc/hostname\n    to: /srv/host\n    mode: \"0644\"\n\
             \x20 - from: .\n    to: /srv/machines\n    recursive: true\n    dot_files: false\n",
        );
        assert_eq!(measured.services, ["greeter"]);
        for (path, source) in [
            ("/srv/greeter/server.js", Some("machines/greeter/server.js")),
            ("/srv/lib/a/b.js", Some("machines/lib/a/b.js")),
            ("/srv/lib/vendored/c.js", Some("machines/lib/vendored/c.js")),
            ("/srv/machines/x.js", Some("machines/x.js")),
            ("/srv/lib", None),
            ("/srv/library.js", None),
            ("/srv/host", None),
            ("/usr/share/nodejs/x.js", None),
        ] {
            assert_eq!(measured.source(path).as_deref(), source, "{path}");
        }
        let whole = "  - from: .\n    to: /srv/all\n    recursive: true\n    dot_files: false\n";
        for (place, path) in [
            (
                ("office/web.atomos.yaml", Some("office/atomos.project.yaml")),
                "x.js",
            ),
            (("office/./web.atomos.yaml", None), "x.js"),
            (
                (
                    "office/machines/../web.atomos.yaml",
                    Some("office/atomos.project.yaml"),
                ),
                "x.js",
            ),
        ] {
            assert_eq!(
                measured_at(place, whole).source("/srv/all/x.js").as_deref(),
                Some(path),
                "{place:?}"
            );
        }
    }

    #[test]
    fn each_service_is_asked_in_turn_and_a_machine_that_does_not_answer_is_said() {
        // Technique: a daemon scripted by what it said since each ask: a
        // whole answer, lines that hold none, then a failure to answer with
        // the console's last lines after it. Oracle: the documented ask,
        // `coverage <unit>` and each place of the project's files, the
        // answer read from what was said, and the failure's first line --
        // for the service asked and each after it, which is not asked.
        let mut told = Vec::new();
        let mut script = vec![
            Ok(atomos_test_world::coverage::recorded(
                "a.service",
                "SF:/x\nDA:1,1\nend_of_record\n",
            )
            .join("\n")),
            Ok("TESTD round 2".to_owned()),
            Err(anyhow::anyhow!(
                "image did not get as far as an answer in 5 min\nit said last:\n  [ 3.1] x"
            )),
        ]
        .into_iter();
        let answers = asked(
            &mut |line, patience, answered| {
                assert_eq!(patience, ANSWERING);
                told.push(line.to_owned());
                let said = script.next().expect("scripted")?;
                assert_eq!(
                    answered(&said),
                    line.starts_with("coverage a.service\t"),
                    "{said}"
                );
                Ok(said)
            },
            &Measured {
                services: ["a", "b", "c", "d"].map(str::to_owned).to_vec(),
                copies: vec![
                    Copied {
                        to: "/srv/app".to_owned(),
                        from: "app".to_owned(),
                        tree: true,
                    },
                    Copied {
                        to: "/srv/one.js".to_owned(),
                        from: "one.js".to_owned(),
                        tree: false,
                    },
                ],
            },
        );
        assert_eq!(
            told,
            [
                "coverage a.service\t/srv/app\t/srv/one.js",
                "coverage b.service\t/srv/app\t/srv/one.js",
                "coverage c.service\t/srv/app\t/srv/one.js"
            ]
        );
        let gone = || {
            Err(
                "the machine gave no answer: image did not get as far as an answer in 5 min"
                    .to_owned(),
            )
        };
        assert_eq!(
            answers,
            [
                Answer {
                    service: "a".to_owned(),
                    answered: Ok(Answered::Recorded(
                        "SF:/x\nDA:1,1\nend_of_record\n".to_owned()
                    )),
                },
                Answer {
                    service: "b".to_owned(),
                    answered: Err(
                        "the machine gave no answer: it was answered and then not".to_owned()
                    ),
                },
                Answer {
                    service: "c".to_owned(),
                    answered: gone(),
                },
                Answer {
                    service: "d".to_owned(),
                    answered: gone(),
                },
            ]
        );
    }

    #[test]
    fn a_service_s_coverage_is_of_the_project_s_files_or_why_none_was_recorded() {
        // Technique: equivalence partitions of an answer: a tracefile of a
        // project's file beside a package's, one of a package's alone, one
        // that is no tracefile, one short of a line or with its count cut,
        // and why none was recorded. Oracle: decision 0277 §9 -- the
        // project's code alone, and every case without it said, never 0 %.
        let measured = measured("  - from: greeter/server.js\n    to: /srv/greeter/server.js\n");
        let own = of_the_project(
            &measured,
            &Ok(Answered::Recorded(
                "SF:/srv/greeter/server.js\nDA:1,1\nDA:2,0\nend_of_record\n\
                 SF:/usr/share/nodejs/x.js\nDA:1,1\nend_of_record\n"
                    .to_owned(),
            )),
        )
        .expect("recorded");
        assert_eq!(
            own.files.keys().collect::<Vec<_>>(),
            ["machines/greeter/server.js"]
        );
        assert_eq!(own.lines_hit(), (1, 2));
        for (answered, why) in [
            (
                Ok(Answered::Recorded(
                    "SF:/usr/share/nodejs/x.js\nDA:1,1\nend_of_record\n".to_owned(),
                )),
                "none of the files it ran is one the machine's files: entries copy from the \
                 project"
                    .to_owned(),
            ),
            (
                Ok(Answered::Garbled {
                    said: Some(Length {
                        lines: 3,
                        bytes: 27,
                    }),
                    heard: Length {
                        lines: 2,
                        bytes: 20,
                    },
                }),
                "its answer came as 2 lines of 20 bytes where it said 3 of 27, a line of it lost \
                 or cut on the console"
                    .to_owned(),
            ),
            (
                Ok(Answered::Garbled {
                    said: None,
                    heard: Length {
                        lines: 2,
                        bytes: 20,
                    },
                }),
                "its answer came with 2 lines and a count another writer of the console cut"
                    .to_owned(),
            ),
            (
                Ok(Answered::Unrecorded(
                    "Python is not measured yet".to_owned(),
                )),
                "Python is not measured yet".to_owned(),
            ),
            (
                Err("the machine gave no answer: gone".to_owned()),
                "the machine gave no answer: gone".to_owned(),
            ),
            (
                Ok(Answered::Unrecorded(
                    "the service could not be stopped: exit status: 1: Job failed.\n  See \
                     journalctl.\n\n"
                        .to_owned(),
                )),
                "the service could not be stopped: exit status: 1: Job failed.; See journalctl."
                    .to_owned(),
            ),
        ] {
            assert_eq!(of_the_project(&measured, &answered), Err(why));
        }
        let why = of_the_project(&measured, &Ok(Answered::Recorded("DA:1,1\n".to_owned())))
            .expect_err("no tracefile");
        assert!(why.starts_with("its answer is no tracefile: "), "{why}");
    }

    #[test]
    fn the_record_holds_each_service_s_shares_or_why_and_the_code_joins_every_service() {
        // Technique: two services of one machine, one recorded, one not;
        // the second running the first's file too. Oracle: the shares
        // counted by hand from the tracefiles, and the join's law -- a
        // line ran where it ran in either.
        let measured = measured("  - from: greeter/server.js\n    to: /srv/greeter/server.js\n");
        let answer = |service: &str, answered| Answer {
            service: service.to_owned(),
            answered,
        };
        let (services, code) = taken(
            &measured,
            "web",
            &[
                answer(
                    "greeter",
                    Ok(Answered::Recorded(
                        "SF:/srv/greeter/server.js\nFNL:0,1,2\nFNA:0,1,greet\nDA:1,1\nDA:2,0\n\
                         end_of_record\n"
                            .to_owned(),
                    )),
                ),
                answer(
                    "again",
                    Ok(Answered::Recorded(
                        "SF:/srv/greeter/server.js\nDA:2,4\nend_of_record\n".to_owned(),
                    )),
                ),
                answer(
                    "stubborn",
                    Ok(Answered::Unrecorded(
                        "the service does not exit on SIGTERM".to_owned(),
                    )),
                ),
            ],
        );
        assert_eq!(
            services[0].outcome,
            Outcome::Recorded {
                lines: Share { covered: 1, of: 2 },
                functions: Share { covered: 1, of: 1 },
            }
        );
        assert_eq!(services[0].machine, "web");
        assert_eq!(
            services[1].outcome,
            Outcome::Recorded {
                lines: Share { covered: 1, of: 1 },
                functions: Share { covered: 0, of: 0 },
            }
        );
        assert_eq!(
            said(&services[2].outcome),
            "no coverage recorded: the service does not exit on SIGTERM"
        );
        assert_eq!(code.lines_hit(), (2, 2));
        let mut expected = atomos_output::Summary::new("The code of web.atomos.yaml's services");
        expected.row([
            "greeter",
            "1 of 2 lines and 1 of 1 functions of the project's files ran",
        ]);
        expected.row([
            "again",
            "1 of 1 lines and 0 of 0 functions of the project's files ran",
        ]);
        expected.row([
            "stubborn",
            "no coverage recorded: the service does not exit on SIGTERM",
        ]);
        assert_eq!(
            summary("web.atomos.yaml", &services, &[]),
            Some(expected.clone())
        );
        // A run that left out what starts the machine again says so.
        expected.row([
            "left out",
            "reset, reboot: each starts the machine again, which ends its services without the \
             exit their runtimes write at and takes what they wrote with its memory -- a run \
             without --coverage asks the claims after them",
        ]);
        assert_eq!(
            summary(
                "web.atomos.yaml",
                &services,
                &[Disturbance::Reset, Disturbance::Reboot]
            ),
            Some(expected)
        );
        // A machine that runs no service of its own has no summary: it is
        // said instead.
        assert_eq!(summary("web.atomos.yaml", &[], &[Disturbance::Reset]), None);
        assert_eq!(
            serviceless("web.atomos.yaml"),
            "web.atomos.yaml runs no service of its own, as its configuration declares none: a \
             coverage run measures nothing of it"
        );
    }

    /// The greeter service's one answer: the tracefile `recorded`.
    fn greeter(recorded: &str) -> [Answer; 1] {
        [Answer {
            service: "greeter".to_owned(),
            answered: Ok(Answered::Recorded(recorded.to_owned())),
        }]
    }

    #[test]
    fn the_record_and_the_reports_take_each_machine_s_services_in_and_a_class_s_device_is_said() {
        // Technique: a run's recording asked for the coverage record, LCOV
        // and Cobertura, taking in a machine with a host name and a class's
        // device without one. Oracle: the documented reports -- the
        // record's services by the machine's host name, none of a device
        // that makes its name at boot, and the code of both in LCOV and
        // Cobertura, each file by its path in the project.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = |format: ReportFormat| directory.path().join(format.word());
        let reports: Vec<Report> = [
            ReportFormat::Coverage,
            ReportFormat::Lcov,
            ReportFormat::Cobertura,
        ]
        .into_iter()
        .map(|format| Report {
            format,
            file: file(format),
        })
        .collect();
        let recording =
            Recording::new(&reports, std::time::SystemTime::now()).expect("a recording");
        let subject = |name: &str| {
            Subject::new(
                name,
                (Path::new("web.atomos.yaml"), None, None),
                directory.path(),
            )
        };
        let (output, kept) = atomos_output::Output::kept(false);
        let measured = measured("  - from: greeter/server.js\n    to: /srv/greeter/server.js\n");
        let answers = greeter("SF:/srv/greeter/server.js\nDA:1,1\nDA:2,0\nend_of_record\n");
        let web = Recorder::new(Some(&recording), subject("web"), "");
        recorded(
            (Some(&measured), &answers, &[]),
            ("web.atomos.yaml", Some("web")),
            &web,
            &output,
        )
        .expect("taken in");
        let device = Recorder::new(Some(&recording), subject("sensor"), "");
        let later = greeter("SF:/srv/greeter/server.js\nDA:2,3\nend_of_record\n");
        recorded(
            (Some(&measured), &later, &[]),
            ("sensor.atomos.yaml", None),
            &device,
            &output,
        )
        .expect("taken in");
        let record = atomos_config::coverage::record::read(
            &std::fs::read(file(ReportFormat::Coverage)).expect("written"),
        )
        .expect("a record");
        assert_eq!(
            record
                .services
                .iter()
                .map(|service| (service.machine.as_str(), service.service.as_str()))
                .collect::<Vec<_>>(),
            [("web", "greeter")],
            "a class's device is no machine the record names"
        );
        let code = atomos_code_coverage::lcov::read(
            &std::fs::read_to_string(file(ReportFormat::Lcov)).expect("written"),
        )
        .expect("a tracefile");
        assert_eq!(
            code.files
                .iter()
                .map(|(path, file)| (path.as_str(), file.lines.values().copied().collect()))
                .collect::<Vec<(&str, Vec<u64>)>>(),
            [("machines/greeter/server.js", vec![1, 3])],
            "both machines' code joined, by the file's path in the project"
        );
        let cobertura = std::fs::read_to_string(file(ReportFormat::Cobertura)).expect("written");
        assert!(
            cobertura.contains("filename=\"machines/greeter/server.js\""),
            "{cobertura}"
        );
        // Without a recording -- no report asked for -- nothing is written,
        // and the summary is said all the same.
        let unrecorded = Recorder::new(None, subject("web"), "");
        recorded(
            (Some(&measured), &answers, &[]),
            ("web.atomos.yaml", Some("web")),
            &unrecorded,
            &output,
        )
        .expect("said");
        let device = unnamed("sensor.atomos.yaml", None, true).expect("a device");
        assert_eq!(
            kept.status(),
            format!("note: {device}\n"),
            "said where recorded"
        );
        let answered = kept.answered();
        let counted = ["web", "sensor"].map(|machine| {
            answered
                .matches(&format!("The code of {machine}.atomos.yaml"))
                .count()
        });
        assert_eq!(
            counted,
            [2, 1],
            "each run's summary, recorded or not: {answered}"
        );
    }

    #[test]
    fn a_report_that_cannot_hold_a_path_of_the_code_is_refused_naming_its_file() {
        // Technique: error guessing, a path of the code with a control
        // character and a line's end, which neither LCOV nor Cobertura's
        // XML holds. Oracle: each writer's refusal, said with the report's
        // file.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let mut code = atomos_code_coverage::Coverage::default();
        code.files.insert(
            "a\u{1}\nb.js".to_owned(),
            atomos_code_coverage::File::default(),
        );
        for format in [ReportFormat::Lcov, ReportFormat::Cobertura] {
            let file = directory.path().join(format.word());
            let recording = Recording::new(
                &[Report {
                    format,
                    file: file.clone(),
                }],
                std::time::SystemTime::now(),
            )
            .expect("a recording");
            let subject = Subject::new(
                "web",
                (Path::new("web.atomos.yaml"), None, None),
                directory.path(),
            );
            let refused = Recorder::new(Some(&recording), subject, "")
                .measured(Vec::new(), &code)
                .expect_err("refused");
            let why = atomos_error::said(refused.as_ref());
            assert!(
                why.starts_with(&format!(
                    "writing the {} report to {}",
                    format.word(),
                    file.display()
                )),
                "{why}"
            );
        }
    }

    #[test]
    fn a_run_that_measures_services_asks_them_as_a_step_of_its_own_and_any_other_asks_nothing() {
        // Technique: equivalence partitions of the run: one that measures
        // nothing, one that measures a service. Oracle: the services the
        // machine's configuration declares, a step only where there are
        // any, and the daemon asked only in it.
        let measured = measured("  - from: greeter/server.js\n    to: /srv/greeter/server.js\n");
        assert_eq!(services(None), Vec::<String>::new());
        assert_eq!(services(Some(&measured)), ["greeter"]);
        let (output, _kept) = atomos_output::Output::kept(false);
        let route = output.route("Test web.atomos.yaml");
        assert_eq!(step(&route, None), None);
        let mut times = 0;
        let mut told = |_: &str, _, _: &dyn Fn(&str) -> bool| -> Result<String, anyhow::Error> {
            times += 1;
            Ok(atomos_test_world::coverage::unrecorded(
                "greeter.service",
                "Python is not measured yet",
            ))
        };
        assert_eq!(answered(&route, None, &mut told, None), Vec::new());
        assert_eq!(
            answered(&route, None, &mut told, Some(&measured)),
            Vec::new(),
            "no step, nothing asked"
        );
        let measuring = step(&route, Some(&measured));
        assert!(measuring.is_some());
        route.plan();
        assert_eq!(
            answered(&route, measuring, &mut told, Some(&measured)),
            [Answer {
                service: "greeter".to_owned(),
                answered: Ok(Answered::Unrecorded(
                    "Python is not measured yet".to_owned()
                )),
            }]
        );
        assert_eq!(times, 1, "asked only in the step");
    }

    #[test]
    fn a_class_s_device_is_said_where_a_record_is_written_and_a_run_that_measures_nothing_is_silent()
     {
        // Technique: equivalence partitions of the machine -- named before
        // boot or not -- and of the run -- writing a coverage record or
        // not, measuring or not. Oracle: the note only where a record is
        // written that cannot hold the device's services; nothing taken in
        // where nothing is measured.
        assert_eq!(
            unnamed("sensor.atomos.yaml", None, true).as_deref(),
            Some(
                "sensor.atomos.yaml is a class's device, which makes its name at boot: the \
                 coverage record holds none of its services, as `atomos coverage show` finds a \
                 machine there by its name"
            )
        );
        assert_eq!(unnamed("web.atomos.yaml", Some("web"), true), None);
        assert_eq!(unnamed("sensor.atomos.yaml", None, false), None);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("coverage.json");
        let recording = Recording::new(
            &[Report {
                format: ReportFormat::Coverage,
                file: file.clone(),
            }],
            std::time::SystemTime::now(),
        )
        .expect("a recording");
        let subject = Subject::new(
            "web",
            (Path::new("web.atomos.yaml"), None, None),
            directory.path(),
        );
        let recorder = Recorder::new(Some(&recording), subject, "");
        let (output, kept) = atomos_output::Output::kept(false);
        recorded(
            (None, &[], &[]),
            ("web.atomos.yaml", Some("web")),
            &recorder,
            &output,
        )
        .expect("nothing");
        assert!(!file.exists(), "nothing taken in, nothing written");
        assert_eq!(kept.status(), "", "{}", kept.status());
        assert_eq!(kept.answered(), "", "{}", kept.answered());
        // A machine that runs no service of its own is said so, and its
        // record holds none.
        let (output, kept) = atomos_output::Output::kept(false);
        recorded(
            (Some(&Measured::default()), &[], &[]),
            ("web.atomos.yaml", Some("web")),
            &recorder,
            &output,
        )
        .expect("said");
        assert_eq!(
            kept.status(),
            "note: web.atomos.yaml runs no service of its own, as its configuration declares \
             none: a coverage run measures nothing of it\n",
            "{}",
            kept.status()
        );
        let record = atomos_config::coverage::record::read(&std::fs::read(&file).expect("written"))
            .expect("a record");
        assert_eq!(record.services, Vec::new());
    }
}
