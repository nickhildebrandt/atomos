// SPDX-License-Identifier: Apache-2.0

//! A workload's image taken from the container tool of the computer that
//! builds (Q-709, D-20261226-2106; [decision 0371] point 3; CONTRIBUTING
//! §15.20).
//!
//! A person's own software reaches atomos only as a finished image. One built
//! on their own computer is the container tool's work, not atomos's: atomos
//! starts no build, talks to no socket and runs no daemon of its own. It asks
//! the tool that holds the image for it by its name, and reads what the tool
//! saves with atomos's own reader ([`atomos_oci::local`]):
//!
//! - **Which tool.** Podman, else Docker, each at the path Debian installs it
//!   at and never along `PATH` ([`Tools::installed`]). The first installed one
//!   that holds the image gives it -- Podman asked first -- and the build says
//!   which did. One that fails, cannot be started or stays silent when asked
//!   leaves the image to the next, and is said where none gives it. Neither installed is said, naming both paths; neither holding
//!   it names the command that makes it. A project that names no local image
//!   never looks for either.
//! - **What it is asked.** Whether it holds the image (`podman image exists`,
//!   `docker image inspect`), then for the image itself (`podman save --format
//!   oci-archive`, `docker save`), its archive read from the standard output
//!   as it comes, the name always after `--`. Nothing else.
//! - **In whose environment.** The person's own, as it is: where the tool
//!   keeps its images, which daemon it talks to and as whom are the tool's
//!   configuration (its `XDG_RUNTIME_DIR`, `CONTAINER_HOST`, `DOCKER_HOST`,
//!   `DOCKER_CONTEXT`), and what is taken is held by the digest the build
//!   says whatever answered. Its input is closed; it runs in a process group
//!   of its own, ended whole on every way out.
//! - **For how long.** A tool that says nothing for as long as a host may
//!   before its answer begins ([`atomos_oci::fetch::STILL`]) when asked
//!   whether it holds the image, or for [`SAVING`] while it saves it, is
//!   ended, and the build says so.
//!
//! What is taken is then an image like a fetched one: every blob held to its
//! digest and kept in the build's cache under it ([`crate::store::Cache`]).

use std::fmt::Write as _;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::time::Duration;

use atomos_oci::digest::Digest;
use atomos_oci::local::{self, Name, Saved};
use atomos_syscall_process::process::Signal;

use crate::store::{Cache, Unstored};

/// Where Debian installs Podman (its package `podman`).
pub const PODMAN: &str = "/usr/bin/podman";

/// Where Debian installs Docker's command (its package `docker.io`; Docker's
/// own `docker-ce-cli` installs it there too).
pub const DOCKER: &str = "/usr/bin/docker";

/// How long a tool may write nothing while it saves an image: the most an
/// image may be ([`atomos_oci::layer::UNPACKED`]) written whole at 4 MiB a
/// second, slower than any computer's disk that builds. Both tools may write
/// the archive into a file of their own before a byte of it reaches the
/// pipe, so the silence before the first byte is the image's whole copy.
pub const SAVING: Duration =
    Duration::from_secs(atomos_oci::layer::UNPACKED / SLOWEST_DISK_BYTES_PER_SECOND);

/// The slowest disk [`SAVING`] allows for: 4 MiB a second.
const SLOWEST_DISK_BYTES_PER_SECOND: u64 = 4 << 20;

/// How much of what a tool says on its standard error is kept for a
/// message: what follows is read and let go.
const SAID: usize = 4096;

/// How much a tool may write after its archive's end -- the zeros a tar
/// writer pads its last record with -- before the rest is let go.
const TRAILING: u64 = 1 << 20;

/// A container tool of the computer that builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// Podman, asked first.
    Podman,
    /// Docker.
    Docker,
}

impl Tool {
    /// The tool's name, as it calls itself.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Podman => "Podman",
            Self::Docker => "Docker",
        }
    }

    /// Its command, as a person types it.
    #[must_use]
    pub const fn command(self) -> &'static str {
        match self {
            Self::Podman => "podman",
            Self::Docker => "docker",
        }
    }

    /// The file its `build` makes an image from, in the directory it is
    /// given.
    #[must_use]
    pub const fn recipe(self) -> &'static str {
        match self {
            Self::Podman => "Containerfile",
            Self::Docker => "Dockerfile",
        }
    }

    /// What asks it whether it holds the image `name`: its exit status says.
    fn holding(self, name: &Name) -> [&str; 4] {
        match self {
            Self::Podman => ["image", "exists", "--", name.as_str()],
            Self::Docker => ["image", "inspect", "--", name.as_str()],
        }
    }

    /// What asks it for the image `name` as an OCI image layout in one tar,
    /// on its standard output.
    fn saving(self, name: &Name) -> Vec<&str> {
        match self {
            Self::Podman => vec!["save", "--format", "oci-archive", "--", name.as_str()],
            Self::Docker => vec!["save", "--", name.as_str()],
        }
    }
}

impl std::fmt::Display for Tool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// Where the tools are, and how long each may stay silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    /// Podman's program.
    pub podman: PathBuf,
    /// Docker's program.
    pub docker: PathBuf,
    /// How long one may say nothing when asked whether it holds an image.
    pub asking: Duration,
    /// How long one may write nothing while it saves an image.
    pub saving: Duration,
}

impl Tools {
    /// The tools where Debian installs them, with the bounds above: what a
    /// build asks.
    #[must_use]
    pub fn installed() -> Self {
        Self {
            podman: PathBuf::from(PODMAN),
            docker: PathBuf::from(DOCKER),
            asking: atomos_oci::fetch::STILL,
            saving: SAVING,
        }
    }

    /// Each tool and its program, in the order they are asked.
    fn each(&self) -> [(Tool, &Path); 2] {
        [
            (Tool::Podman, self.podman.as_path()),
            (Tool::Docker, self.docker.as_path()),
        ]
    }
}

/// An image taken: from which tool, by which name, and what it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The tool that gave it.
    pub tool: Tool,
    /// The name it was asked for by.
    pub name: Name,
    /// What it is: its digest, its ID, when it was made.
    pub saved: Saved,
    /// Every blob of it, by its digest, as the archive handed them over:
    /// what a build that takes the same image again marks used in its
    /// cache, rather than ask the tool a second time.
    pub blobs: Vec<Digest>,
}

/// Why an image of this computer could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Neither tool is installed.
    #[error(
        "the image {name} is a local image, and this computer has neither Podman ({podman}) nor \
         Docker ({docker}) to take it from: a project whose workloads name a local image is built \
         where the tool that built the image is"
    )]
    NoTool {
        /// The image asked for.
        name: Name,
        /// Where Podman was looked for.
        podman: String,
        /// Where Docker was looked for.
        docker: String,
    },
    /// No installed tool holds it.
    #[error(
        "{} the image {name}{}: `{} build --tag {name} <directory>` makes it from the {} in \
         <directory>, and a build of the project after that takes it",
        held_by_none(.asked),
        said(.answers),
        .asked.first().map_or("podman", |tool| tool.command()),
        .asked.first().map_or("Containerfile", |tool| tool.recipe())
    )]
    Absent {
        /// The image asked for.
        name: Name,
        /// The tools asked, in order.
        asked: Vec<Tool>,
        /// What each that answered more than its status said.
        answers: Vec<(Tool, String)>,
    },
    /// A tool could not be started.
    #[error("{tool} ({path}) could not be started to give the image {name}")]
    Unstartable {
        /// Which.
        tool: Tool,
        /// Its program.
        path: String,
        /// The image asked for.
        name: Name,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// A tool ended other than it says it does.
    #[error("{tool} was asked `{asked}` and ended with {status}{}", said_one(.said))]
    Failed {
        /// Which.
        tool: Tool,
        /// What it was asked, as a person would type it.
        asked: String,
        /// How it ended.
        status: String,
        /// What it said on its standard error.
        said: String,
    },
    /// A tool stayed silent past its bound.
    #[error(
        "{tool} was asked `{asked}` and wrote nothing for {} s, so it was ended: a daemon that \
         does not answer, or a store another program holds, keeps it so",
        .silent.as_secs()
    )]
    Silent {
        /// Which.
        tool: Tool,
        /// What it was asked.
        asked: String,
        /// How long it was silent.
        silent: Duration,
    },
    /// What the tool gave is no image to take.
    #[error("{tool} gave the image {name} as an archive atomos does not take")]
    Archive {
        /// Which.
        tool: Tool,
        /// The image asked for.
        name: Name,
        /// Why.
        #[source]
        source: local::Error,
    },
}

/// "Neither Podman nor Docker holds", "Podman does not hold".
fn held_by_none(asked: &[Tool]) -> String {
    match asked {
        [one] => format!("{one} does not hold"),
        _ => format!(
            "neither {} holds",
            asked
                .iter()
                .map(|tool| tool.word())
                .collect::<Vec<_>>()
                .join(" nor ")
        ),
    }
}

/// What the tools said beside their status, after a colon.
fn said(answers: &[(Tool, String)]) -> String {
    answers.iter().fold(String::new(), |mut out, (tool, said)| {
        let _ = write!(out, " ({tool} said: {said})");
        out
    })
}

/// What a tool said, after a colon, where it said anything. Shown as the
/// command line shows another's text: escaped where it enters the display
/// (`atomos-output`).
fn said_one(said: &str) -> String {
    if said.is_empty() {
        String::new()
    } else {
        format!(": {said}")
    }
}

/// Take the image `name` from the first of `tools` installed that holds it,
/// keeping every blob in `cache` under its digest: one not kept is said in
/// `unkept`, as a fetched one is.
///
/// # Errors
///
/// [`Error`]: no tool, none holding it, a tool that fails or stays silent,
/// or an archive that is no image to take.
pub fn take(
    name: &Name,
    tools: &Tools,
    cache: &Cache,
    unkept: &mut Vec<Unstored>,
) -> Result<Taken, Error> {
    let installed: Vec<(Tool, &Path)> = tools
        .each()
        .into_iter()
        .filter(|(_, path)| path.is_file())
        .collect();
    if installed.is_empty() {
        return Err(Error::NoTool {
            name: name.clone(),
            podman: tools.podman.display().to_string(),
            docker: tools.docker.display().to_string(),
        });
    }
    let mut answers = Vec::new();
    // A tool that fails to answer is said where no other gives the image:
    // a Podman that fails keeps no one from Docker's image.
    let mut failed = None;
    for (tool, path) in &installed {
        let asked = tool.holding(name);
        // A tool that cannot be started, or stays silent when asked, has
        // failed to answer as one that ends badly has: the next is asked.
        let (status, said, ()) = match run(*tool, path, name, &asked, tools.asking, |out| {
            drain(out, TRAILING);
        }) {
            Ok(answered) => answered,
            Err(unanswered) => {
                failed.get_or_insert(unanswered);
                continue;
            }
        };
        match (tool, status.code()) {
            (_, Some(0)) => {
                tracing::debug!("{tool} holds the image {name}");
                return saved(*tool, path, name, tools.saving, cache, unkept);
            }
            // Podman's `image exists` says no by 1, and nothing else by it.
            (Tool::Podman, Some(1)) => {}
            // Docker's `image inspect` says no and every other failure by 1;
            // what it said tells them apart, for the person.
            (Tool::Docker, Some(1)) => answers.push((*tool, said)),
            _ => {
                failed.get_or_insert(Error::Failed {
                    tool: *tool,
                    asked: typed(*tool, &asked),
                    status: status.to_string(),
                    said,
                });
            }
        }
    }
    Err(failed.unwrap_or_else(|| Error::Absent {
        name: name.clone(),
        asked: installed.iter().map(|(tool, _)| *tool).collect(),
        answers,
    }))
}

/// The image `name` saved by `tool`, read as it comes, its blobs kept.
fn saved(
    tool: Tool,
    path: &Path,
    name: &Name,
    silence: Duration,
    cache: &Cache,
    unkept: &mut Vec<Unstored>,
) -> Result<Taken, Error> {
    let asked = tool.saving(name);
    let mut blobs = Vec::new();
    let (status, said, (read, ended)) = run(tool, path, name, &asked, silence, |out| {
        let read = local::read(&mut *out, &mut |digest: &Digest, bytes: &[u8]| {
            blobs.push(digest.clone());
            if let Err(error) = cache.keep_blob(digest, bytes) {
                unkept.push(Unstored {
                    summary: format!("a part of the local image {name}, {digest}"),
                    why: error.to_string(),
                });
            }
        });
        let ended = match &read {
            // What follows the archive's end is read, so that a tool
            // padding its last record never waits on a pipe nobody reads.
            Ok(_) => {
                drain(out, TRAILING);
                true
            }
            // Whether the reader stopped where the tool's output ended, or
            // before: one byte more says.
            Err(_) => out.read(&mut [0; 1]).map_or(true, |more| more == 0),
        };
        (read, ended)
    })?;
    // A tool that failed is said first where its output ended: an archive
    // cut short is what its failure leaves, not the cause. Where the reader
    // refused the archive before its end, the refusal is the cause, and the
    // tool's end -- on a pipe nobody reads -- what it left.
    if !status.success() && ended {
        return Err(Error::Failed {
            tool,
            asked: typed(tool, &asked),
            status: status.to_string(),
            said,
        });
    }
    let saved = read.map_err(|source| Error::Archive {
        tool,
        name: name.clone(),
        source,
    })?;
    // Said as it is taken, where the build's step shows its newest line:
    // which image the build takes -- its digest, its ID as the tool shows
    // it, when it was made (Q-709).
    let id = saved.configuration.encoded();
    let made = saved
        .created
        .as_deref()
        .map_or_else(|| "with no date of its making".to_owned(), made_at);
    tracing::info!(
        "{tool} gave the image {name}: {}, its ID {}, {made} ({} bytes, {} layers)",
        saved.manifest,
        &id[..id.len().min(12)],
        saved.size,
        saved.layers
    );
    Ok(Taken {
        tool,
        name: name.clone(),
        saved,
        blobs,
    })
}

/// When an image was made, as the build says it: `created`, as its
/// configuration says it.
fn made_at(created: &str) -> String {
    format!("made {created}")
}

/// What a person would type to ask `tool` as `arguments` do.
fn typed(tool: Tool, arguments: &[&str]) -> String {
    std::iter::once(tool.command())
        .chain(arguments.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Read and let go of at most `most` bytes more of `out`.
fn drain(out: &mut dyn Read, most: u64) {
    let _ = io::copy(&mut out.take(most), &mut io::sink());
}

/// Run `tool` at `path` with `arguments`, its standard output handed to
/// `read` as it comes, and stop its whole group where it writes nothing for
/// `silence`, and once it has ended. Its status, what it said on its
/// standard error (the first [`SAID`] bytes), and what `read` made of it.
fn run<T>(
    tool: Tool,
    path: &Path,
    name: &Name,
    arguments: &[&str],
    silence: Duration,
    read: impl FnOnce(&mut dyn Read) -> T,
) -> Result<(ExitStatus, String, T), Error> {
    let unstartable = |source: io::Error| Error::Unstartable {
        tool,
        path: path.display().to_string(),
        name: name.clone(),
        source,
    };
    let (out, written) = io::pipe().map_err(unstartable)?;
    let (mut errors, said) = io::pipe().map_err(unstartable)?;
    // The writing ends go with the command once it has started the tool:
    // the tool alone holds them, and its end is their end.
    let mut child = command(path, arguments, (written, said))
        .spawn()
        .map_err(unstartable)?;
    let leader = child.id();
    let stop = move || crate::process_groups::signal(leader, Signal::KILL);
    let errors = std::thread::spawn(move || {
        let mut kept = Vec::new();
        let _ = (&mut errors).take(SAID as u64).read_to_end(&mut kept);
        let _ = io::copy(&mut errors, &mut io::sink());
        kept
    });
    let (heard, hearing) = mpsc::sync_channel::<()>(1);
    let watch = std::thread::spawn(move || {
        loop {
            match hearing.recv_timeout(silence) {
                Ok(()) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
                Err(RecvTimeoutError::Timeout) => {
                    stop();
                    return true;
                }
            }
        }
    });
    let mut out = Heard { inner: out, heard };
    let made = read(&mut out);
    // The pipe closed, so that a tool still writing ends on it; the watch
    // still on, so that one that does not end is ended.
    let Heard { inner, heard } = out;
    drop(inner);
    // Its end learnt without reaping it: until it is reaped, its process ID
    // -- its group's -- is no other process's, so that what the watch and
    // the stop below send reaches its group and nothing else (as
    // `atomos-testkit`'s runs do). An interrupted wait leaves the stop
    // below to end it.
    let _ = crate::process_groups::ended(leader);
    // With `heard` goes what the watch hears from: it ends.
    drop(heard);
    let silent = watch.join().unwrap_or(true);
    // Nothing it started outlives what it was asked.
    stop();
    let status = child.wait().map_err(unstartable)?;
    let said = errors
        .join()
        .map_or_default(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned());
    if silent {
        return Err(Error::Silent {
            tool,
            asked: typed(tool, arguments),
            silent: silence,
        });
    }
    Ok((status, said, made))
}

/// A tool's standard output, each read said to the watch.
struct Heard<R> {
    inner: R,
    heard: SyncSender<()>,
}

impl<R: Read> Read for Heard<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        // A full channel already says something was heard.
        let _ = self.heard.try_send(());
        Ok(read)
    }
}

/// `path` with `arguments`, as the tool is run: the person's environment,
/// the input closed, the output and the errors written into `pipes`, in a
/// process group of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "CONTRIBUTING §15.20: Podman or Docker, at the path Debian installs it at, asked whether it holds a local image and for that image, and nothing else"
)]
fn command(
    path: &Path,
    arguments: &[&str],
    (out, errors): (io::PipeWriter, io::PipeWriter),
) -> Command {
    let mut command = Command::new(path);
    command.args(arguments);
    command.stdin(Stdio::null());
    command.stdout(out);
    command.stderr(errors);
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    command
}
