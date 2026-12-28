// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask hardware capture`: what the machine's hardware is, recorded
//! by the harness's `capture <topic>` and pulled into the developer's
//! private archive (decision 0263, its capture of 2026-12-22; roadmap
//! M22.186).
//!
//! The harness writes an archive only after its privacy check found no
//! identifier of the machine in any byte of it, to
//! `/run/atomos-hardware-harness/capture-<topic>.tar`, and says its length
//! in its record. The driver asks it as it asks a claim, reads the archive
//! over a fresh connection, holds it to that length, takes it away on the
//! machine, and keeps it in the private archive: under
//! `$XDG_STATE_HOME/atomos-ci/hardware/<host>/captures/`, the CI's own
//! state ([`crate::history`]), or the directory
//! `--archive` names, a directory of the user's alone (0700) outside every
//! Git repository -- the repository is mirrored publicly within minutes --
//! each capture a file of mode 0600 named for its time and topic. Only
//! small files derived from it are committed, each beside its generator
//! (§5d rule 32).

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_output::Output;

use super::record::{Row, Verdict};
use super::remote::{CONNECT, Remote};
use super::{
    COPY, DIRECTORY, Error, Fault, LEAST_SLEEP, MOST_CYCLES, MOST_SAMPLES, MOST_SECONDS,
    MOST_WITHIN, Moment, Numbers, Options, PROGRAM, STEP, asked_of, kept, machine, started_with,
    step, text,
};

/// The topics the harness captures, by the words it takes them by.
pub const TOPICS: [&str; 16] = [
    "firmware",
    "display",
    FRAMES,
    "input",
    "power",
    "kms",
    SUSPEND,
    GESTURES,
    "tpm",
    "variables",
    "sound",
    "camera",
    "wifi",
    "bluetooth",
    "devices",
    "kdf",
];

/// The topic that runs the latency and animation claims, and so takes
/// their numbers, `--samples` and `--cycles`.
pub const FRAMES: &str = "frames";

/// The topic that runs the suspend claim, and so takes its numbers,
/// `--cycles` and `--seconds`.
pub const SUSPEND: &str = "suspend";

/// The topic a person at the machine follows a script for, and that takes
/// the `--seconds` it records.
pub const GESTURES: &str = "gestures";

/// Whether the capture of `topic` takes `option`.
fn takes(topic: &str, option: &str) -> bool {
    matches!(
        (topic, option),
        (FRAMES, "--cycles" | "--samples")
            | (SUSPEND, "--cycles" | "--seconds")
            | (GESTURES, "--seconds")
    )
}

/// `capture`: one topic captured on the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// The machine.
    pub remote: Remote,
    /// The harness's program, built on a build machine.
    pub program: PathBuf,
    /// The trend file, where not the machine's default.
    pub trend: Option<PathBuf>,
    /// The private archive's directory, where not the machine's default.
    pub archive: Option<PathBuf>,
    /// The topic, as the harness takes it.
    pub topic: &'static str,
    /// Its numbers: `--samples` the latency claims' motions, `--cycles`
    /// the animations' runs.
    pub numbers: Numbers,
    /// How long it is given to end, where not what its numbers size.
    pub within: Option<Duration>,
}

/// `capture`'s words read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(rest: &[String]) -> Result<Capture, Error> {
    let mut options = Options {
        command: "capture",
        words: rest.iter(),
    };
    let (mut destination, mut known_hosts, mut program, mut trend, mut archive) =
        (None, None, None, None, None);
    let mut topic: Option<&'static str> = None;
    let mut numbers = Numbers::default();
    let mut within: Option<u32> = None;
    while let Some(word) = options.words.next() {
        match word.as_str() {
            "--machine" => {
                let value = machine(options.value(word)?)?;
                options.once(word, &mut destination, value)?;
            }
            "--known-hosts" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut known_hosts, value)?;
            }
            "--program" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut program, value)?;
            }
            "--trend" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut trend, value)?;
            }
            "--archive" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut archive, value)?;
            }
            "--cycles" => options.number(word, MOST_CYCLES, &mut numbers.cycles)?,
            "--seconds" => options.number(word, MOST_SECONDS, &mut numbers.seconds)?,
            "--samples" => options.number(word, MOST_SAMPLES, &mut numbers.samples)?,
            "--within" => options.number(word, MOST_WITHIN, &mut within)?,
            other if other.starts_with('-') || topic.is_some() => {
                return Err(Error::Word {
                    command: "capture",
                    word: other.to_owned(),
                });
            }
            other => {
                topic = Some(
                    TOPICS
                        .into_iter()
                        .find(|known| *known == other)
                        .ok_or_else(|| Error::Topic(other.to_owned()))?,
                );
            }
        }
    }
    let topic = topic.ok_or(Error::Missing {
        command: "capture",
        what: "a topic",
    })?;
    for (option, given) in [
        ("--cycles", numbers.cycles),
        ("--seconds", numbers.seconds),
        ("--samples", numbers.samples),
    ] {
        if given.is_some() && !takes(topic, option) {
            return Err(Error::Untaken { topic, option });
        }
    }
    if let (SUSPEND, Some(given)) = (topic, numbers.seconds)
        && given < LEAST_SLEEP
    {
        return Err(Error::Short(given));
    }
    Ok(Capture {
        remote: Remote {
            destination: destination.ok_or(Error::Missing {
                command: "capture",
                what: "--machine",
            })?,
            known_hosts,
        },
        program: program.ok_or(Error::Missing {
            command: "capture",
            what: "--program, the harness's program built on a build machine",
        })?,
        trend,
        archive,
        topic,
        numbers,
        within: within.map(|seconds| Duration::from_secs(seconds.into())),
    })
}

/// Why a capture's archive was not kept.
#[derive(Debug, thiserror::Error)]
pub enum Unkept {
    /// The archive is not as long as the record says.
    #[error("the archive read is {read} bytes and its record says {said}")]
    Length {
        /// What was read.
        read: usize,
        /// What the record says.
        said: i64,
    },
    /// The directory is inside a Git repository.
    #[error("{} is inside the Git repository at {}: a capture is never kept where it could be committed", directory.display(), repository.display())]
    Repository {
        /// The directory.
        directory: PathBuf,
        /// The repository's top.
        repository: PathBuf,
    },
    /// The directory may be read by others.
    #[error("{} may be read by others (mode {mode:o}): a capture is kept in a directory of its owner's alone", directory.display())]
    Open {
        /// The directory.
        directory: PathBuf,
        /// Its mode.
        mode: u32,
    },
    /// No directory is known for it.
    #[error("no place for the captures: name one with --archive")]
    Homeless(#[source] atomos_directories::Error),
    /// The archive could not be written.
    #[error("the capture could not be kept in {}", path.display())]
    Written {
        /// The file or the directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The repository `directory` is inside, where it is: the nearest of it
/// and its parents that holds `.git`.
#[must_use]
pub fn repository(directory: &Path) -> Option<PathBuf> {
    directory
        .ancestors()
        .find(|ancestor| ancestor.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Where `directory` is, made or not: its nearest part that is there with
/// every link of it followed, and the rest after it -- so that a relative
/// path, or one through a link, is judged where it leads.
///
/// # Errors
///
/// Where the working directory, or the part that is there, cannot be read.
fn resolved(directory: &Path) -> Result<PathBuf, std::io::Error> {
    let absolute = std::path::absolute(directory)?;
    let there = absolute
        .ancestors()
        .find(|ancestor| ancestor.exists())
        .unwrap_or(Path::new("/"));
    let rest = absolute.strip_prefix(there).unwrap_or(Path::new(""));
    Ok(std::fs::canonicalize(there)?.join(rest))
}

/// `bytes` kept as `name` in `directory`: the directory made the user's
/// alone where it is not there, and refused where it is inside a
/// repository or open to others; the file made new, mode 0600. The file's
/// path.
///
/// # Errors
///
/// [`Unkept`], named.
pub fn kept_in(directory: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, Unkept> {
    let written = |path: &Path| {
        let path = path.to_path_buf();
        move |source| Unkept::Written { path, source }
    };
    if let Some(repository) = repository(&resolved(directory).map_err(written(directory))?) {
        return Err(Unkept::Repository {
            directory: directory.to_path_buf(),
            repository,
        });
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(written(directory))?;
    let mode = std::fs::metadata(directory)
        .map_err(written(directory))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(Unkept::Open {
            directory: directory.to_path_buf(),
            mode: mode & 0o7777,
        });
    }
    let path = directory.join(name);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(written(&path))?;
    Ok(path)
}

/// The file name a capture of `topic` ended at `time` (RFC 3339) is kept
/// under: `20261222T231609Z-firmware.tar`.
#[must_use]
pub fn file_name(time: &str, topic: &str) -> String {
    let compact: String = time
        .chars()
        .filter(|character| *character != '-' && *character != ':')
        .collect();
    format!("{compact}-{topic}.tar")
}

/// What a person at the machine is told of a capture of `gestures` as it
/// comes, said to `output`: before it starts, the script they follow, as
/// the harness on the machine writes it for the capture's numbers; when
/// the recording starts; and when it ends.
///
/// # Errors
///
/// [`Fault`], where the script could not be asked of the machine.
fn told(capture: &Capture, output: &Output, moment: Moment) -> Result<(), Fault> {
    if capture.topic != GESTURES {
        return Ok(());
    }
    match moment {
        Moment::Installed => {
            let scripted = started_with(&["script"], &capture.numbers);
            let mut words = vec![PROGRAM];
            words.extend(scripted.iter().map(String::as_str));
            let script = step(&capture.remote, CONNECT, &words, None, STEP)?;
            output.note(
                "the script the person at the machine follows, from when the recording starts:",
            );
            output.relayed(text(&script));
        }
        Moment::Started => output.note("the recording started: follow the script now"),
        Moment::Ended => output.note("the recording ended"),
    }
    Ok(())
}

/// `capture` asked of the machine, its archive pulled and kept, a person
/// at it told what to do as it comes (`told`): the trend's row, the
/// evidence saying where the archive is.
fn captured(capture: &Capture, output: &Output) -> Result<Row, Fault> {
    let label = format!("capture-{}", capture.topic);
    let mut row = asked_of(
        &capture.remote,
        &capture.program,
        &["capture", capture.topic],
        &label,
        &capture.numbers,
        capture.within,
        &mut |moment| told(capture, output, moment),
    )?;
    if row.record.verdict != Verdict::Recorded {
        return Ok(row);
    }
    let remote_archive = format!("{DIRECTORY}/{label}.tar");
    let bytes = step(
        &capture.remote,
        CONNECT,
        &["cat", "--", &remote_archive],
        None,
        COPY,
    )?;
    let said = row
        .record
        .measures
        .iter()
        .find(|measure| measure.name == "archive-bytes")
        .map_or(-1, |measure| measure.value);
    let kept = if i64::try_from(bytes.len()).is_ok_and(|read| read == said) {
        directory(capture)
            .and_then(|directory| kept_in(&directory, &file_name(&row.time, capture.topic), &bytes))
    } else {
        Err(Unkept::Length {
            read: bytes.len(),
            said,
        })
    };
    // Taken away on the machine whatever became of it here, as far as the
    // machine still answers: a second run writes its own, and the archive
    // is in `/run`, which the next start empties. Where it is not, the row
    // is kept all the same and says so -- the archive is in the private
    // archive by now, and a lost connection must not lose its row.
    if let Err(fault) = step(
        &capture.remote,
        CONNECT,
        &["rm", "-f", "--", &remote_archive],
        None,
        super::STEP,
    ) {
        row.record.evidence.push(format!(
            "{remote_archive} was not taken away on the machine: {}",
            atomos_error::said(&fault)
        ));
    }
    match kept {
        Ok(path) => row
            .record
            .evidence
            .push(format!("kept in {}", path.display())),
        Err(unkept) => {
            row.record.verdict = Verdict::Failed;
            row.record.evidence.push(atomos_error::said(&unkept));
        }
    }
    Ok(row)
}

/// The directory `capture` keeps its archive in.
fn directory(capture: &Capture) -> Result<PathBuf, Unkept> {
    if let Some(named) = &capture.archive {
        return Ok(named.clone());
    }
    let directories = atomos_directories::Directories::of_this_process();
    let state_home = directories
        .base(atomos_directories::Base::State)
        .map_err(Unkept::Homeless)?;
    Ok(super::record::machine_state(state_home, capture.remote.host()).join("captures"))
}

/// `capture` made: its status.
pub(super) fn made(capture: &Capture, output: &Output) -> u8 {
    match captured(capture, output) {
        Ok(row) => kept(row, capture.trend.as_deref(), capture.remote.host(), output),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::time::Duration;

    use super::{Capture, TOPICS, Unkept, file_name, kept_in, read, repository};
    use crate::hardware::remote::Remote;
    use crate::hardware::{Error, Numbers};

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn a_capture_names_its_machine_program_and_one_topic_with_its_numbers() {
        assert_eq!(
            read(&words(
                "frames --machine root@192.0.2.7 --program /p --known-hosts /k --trend /t \
                 --archive /a --samples 300 --cycles 10 --within 3600"
            )),
            Ok(Capture {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("/k")),
                },
                program: PathBuf::from("/p"),
                trend: Some(PathBuf::from("/t")),
                archive: Some(PathBuf::from("/a")),
                topic: "frames",
                numbers: Numbers {
                    cycles: Some(10),
                    seconds: None,
                    samples: Some(300),
                    app: None,
                },
                within: Some(Duration::from_secs(3_600)),
            })
        );
        for topic in TOPICS {
            assert!(
                read(&words(&format!("--machine m --program /p {topic}")))
                    .is_ok_and(|capture| capture.topic == topic),
                "{topic}"
            );
        }
    }

    #[test]
    fn a_capture_that_does_not_read_is_said_why() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("power"),
            Error::Missing {
                command: "capture",
                what: "--machine"
            }
        );
        assert_eq!(
            refused("--machine m power"),
            Error::Missing {
                command: "capture",
                what: "--program, the harness's program built on a build machine"
            }
        );
        assert_eq!(
            refused("--machine m --program /p"),
            Error::Missing {
                command: "capture",
                what: "a topic"
            }
        );
        assert_eq!(
            refused("--machine m --program /p weather"),
            Error::Topic("weather".to_owned())
        );
        assert_eq!(
            refused("--machine m --program /p power input"),
            Error::Word {
                command: "capture",
                word: "input".to_owned()
            }
        );
        assert_eq!(
            refused("--machine m --program /p suspend --seconds 3"),
            Error::Short(3)
        );
        for (line, cycles, seconds) in [
            ("suspend --cycles 2 --seconds 60", Some(2), Some(60)),
            ("gestures --seconds 240", None, Some(240)),
        ] {
            assert_eq!(
                read(&words(&format!("--machine m --program /p {line}")))
                    .map(|capture| (capture.numbers.cycles, capture.numbers.seconds)),
                Ok((cycles, seconds)),
                "{line}"
            );
        }
        for (topic, option) in [
            ("power", "--samples"),
            ("firmware", "--cycles"),
            ("display", "--samples"),
            ("input", "--cycles"),
            ("power", "--seconds"),
            ("frames", "--seconds"),
            ("kms", "--seconds"),
            ("suspend", "--samples"),
            ("gestures", "--cycles"),
        ] {
            assert_eq!(
                refused(&format!("--machine m --program /p {option} 3 {topic}")),
                Error::Untaken { topic, option }
            );
        }
        assert_eq!(
            refused("--machine m --program /p power --samples 3").to_string(),
            "capture power takes no --samples (frames takes --samples and --cycles, suspend \
             --cycles and --seconds, gestures --seconds, the other captures none)"
        );
        assert_eq!(
            refused("--machine m --machine n power"),
            Error::Word {
                command: "capture",
                word: "--machine".to_owned()
            }
        );
        for option in ["--known-hosts", "--program", "--trend", "--archive"] {
            assert_eq!(
                refused(&format!("--machine m power {option} /x {option} /y")),
                Error::Word {
                    command: "capture",
                    word: option.to_owned()
                }
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every topic with
    /// every number it takes, as `captured` starts the harness. Oracle:
    /// specification (the harness's tree reads each start line as a
    /// capture of its topic).
    #[test]
    fn every_capture_s_start_line_is_read_by_the_harness_s_tree() {
        let tree = &atomos_hardware_harness::command_line::COMMAND_LINE;
        for topic in TOPICS {
            let numbers = Numbers {
                cycles: super::takes(topic, "--cycles").then_some(2),
                seconds: super::takes(topic, "--seconds").then_some(30),
                samples: super::takes(topic, "--samples").then_some(300),
                ..Numbers::default()
            };
            let words = crate::hardware::started_with(&["capture", topic], &numbers);
            let invocation = atomos_testkit::command_line::started(tree, &words)
                .unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(
                invocation.path[1],
                &raw const atomos_hardware_harness::command_line::CAPTURE
            ));
            assert_eq!(invocation.command().name, topic, "{words:?}");
            assert_eq!(invocation.given.len() * 2, numbers.options().len());
        }
    }

    #[test]
    fn a_capture_is_named_for_its_time_and_topic() {
        assert_eq!(
            file_name("2026-12-22T23:16:09Z", "firmware"),
            "20261222T231609Z-firmware.tar"
        );
    }

    #[test]
    fn a_capture_is_kept_for_its_owner_alone_and_never_where_it_could_be_committed() {
        let directory = tempfile::tempdir().expect("a directory");
        let captures = directory.path().join("state/captures");
        let path = kept_in(&captures, "one.tar", b"archive").expect("kept");
        assert_eq!(std::fs::read(&path).expect("read"), b"archive");
        let mode = |path: &std::path::Path| {
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&captures), 0o700);
        // Never over a capture before it.
        assert!(matches!(
            kept_in(&captures, "one.tar", b"again"),
            Err(Unkept::Written { .. })
        ));
        // A directory others may read is refused.
        std::fs::set_permissions(&captures, std::fs::Permissions::from_mode(0o755)).expect("set");
        let open = kept_in(&captures, "two.tar", b"archive").expect_err("open");
        assert_eq!(
            open.to_string(),
            format!(
                "{} may be read by others (mode 755): a capture is kept in a directory of its owner's alone",
                captures.display()
            )
        );
        // A directory inside a repository is refused, made or not.
        std::fs::create_dir_all(directory.path().join("checkout/.git")).expect("made");
        let inside = directory.path().join("checkout/crates/fixtures");
        assert_eq!(repository(&inside), Some(directory.path().join("checkout")));
        assert!(matches!(
            kept_in(&inside, "three.tar", b"archive"),
            Err(Unkept::Repository { .. })
        ));
        assert!(!inside.exists());
        // And so is one reached through a link that leads into it.
        let link = directory.path().join("elsewhere");
        std::fs::create_dir_all(directory.path().join("checkout/crates")).expect("made");
        std::os::unix::fs::symlink(directory.path().join("checkout/crates"), &link)
            .expect("linked");
        assert!(matches!(
            kept_in(&link.join("captures"), "three.tar", b"archive"),
            Err(Unkept::Repository { .. })
        ));
        assert!(!directory.path().join("checkout/crates/captures").exists());
        assert_eq!(
            Unkept::Length { read: 3, said: 4 }.to_string(),
            "the archive read is 3 bytes and its record says 4"
        );
        assert_eq!(
            atomos_error::said(&Unkept::Homeless(atomos_directories::Error::Homeless(
                atomos_directories::Base::State
            ))),
            "no place for the captures: name one with --archive: neither XDG_STATE_HOME nor HOME \
             names an absolute path"
        );
        // A directory that cannot be made.
        let file = directory.path().join("a-file");
        std::fs::write(&file, b"").expect("written");
        assert!(matches!(
            kept_in(&file.join("below"), "four.tar", b"archive"),
            Err(Unkept::Written { .. })
        ));
    }
}
