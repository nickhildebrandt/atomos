// SPDX-License-Identifier: Apache-2.0

//! `files` — what the operator shipped alongside the configuration.
//!
//! The escape hatch for everything no module covers yet, and deliberately a
//! narrow one: a path in, a path out, and the metadata the destination needs.
//!
//! **This does not go through [`crate::systemfile`]**, and that is the point of
//! the distinction between them. A system file is one atomos decided the
//! contents of, so it carries a header saying where it came from and a mode
//! nobody chooses. These are the operator's bytes, copied exactly: a header
//! would corrupt a certificate, and a mode of our choosing would be us
//! deciding something they already decided.
//!
//! ## What the copy carries
//!
//! | | |
//! | --- | --- |
//! | Contents | Byte for byte, including for a file nothing can read as text |
//! | Mode | The declared one, or the source's — a filesystem keeps a mode, and so does this |
//! | Owner | The declared one, resolved against the image's own accounts, or `root` |
//! | Links | As links. Following one would let a tree pull in whatever it points at |
//!
//! ## A tree is copied only when it was asked for
//!
//! `recursive: true` is what copies a directory, and `dot_files` says whether
//! names beginning with a dot come along. Neither is inferred: a `from` that
//! has quietly become a directory would otherwise turn one file into a
//! thousand, and both dot-file answers are wrong often enough that neither can
//! be the quiet one. The schema refuses one without the other.

use atomos_config::Config;
use atomos_config::schema::at;
use atomos_modulekit::rootfs::{Entry, Owner};
use atomos_modulekit::sources::{Kind, Source};
use atomos_modulekit::{Build, Error, Generated, Module, Need, Rootfs, Step, Written};

use crate::{
    account, apt, dnsmasq, drivers, firewall, hardening, hostname, identity, kernel, keyboard,
    locale, manuals, networkmanager, networks, packages, services, ssh, systemd, systemfile, time,
    timezone, users,
};

/// The name the configuration and the build log use.
pub const ID: &str = "files";

/// The module.
#[derive(Debug)]
pub struct Files;

impl Module for Files {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // Last of all. Accounts first, because a copy may be owned by one the
        // configuration declared, and an owner that does not exist yet is a
        // copy owned by nobody. Every module that installs a package first
        // too: a copy may be inside a path a package owns, a package's files
        // are no module's to guard, and one installed afterwards would replace
        // the copy without a word -- dpkg keeps a changed configuration file,
        // and nothing else. And a copy is what an operator edits most: every
        // step after a changed one runs again, so here that is none of them.
        // A module this list does not name may be placed after the copies,
        // which a test of the order refuses.
        &[
            account::ID,
            apt::ID,
            dnsmasq::ID,
            drivers::ID,
            firewall::ID,
            hardening::ID,
            hostname::ID,
            identity::ID,
            kernel::ID,
            keyboard::ID,
            locale::ID,
            manuals::ID,
            networkmanager::ID,
            networks::ID,
            packages::ID,
            services::ID,
            ssh::ID,
            systemd::ID,
            systemfile::ID,
            time::ID,
            timezone::ID,
            users::ID,
        ]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        Ok(config
            .files
            .iter()
            .map(|file| {
                let from = file.from.value.as_str();
                let to = file.to.value.as_str();
                let dot_files = file.dot_files.as_ref().is_some_and(|answer| answer.value);

                let step = Step::new(ID, format!("copy {from} to {to}"))
                    .declared("files", at(&file.from))
                    .with("from", from)
                    .with("to", to)
                    .with("owner", file.owner_or_default())
                    .with("group", file.group_or_default())
                    // The declared mode, or the word that says there is none:
                    // a copy that keeps its source's mode and one that sets
                    // 0644 are different work, and an empty value would make
                    // them look alike.
                    .with(
                        "mode",
                        file.declared_mode().map_or_else(
                            || "from the source".to_owned(),
                            |bits| format!("{bits:o}"),
                        ),
                    )
                    .with("recursive", file.is_recursive().to_string());
                // Only when it says so, so that every other copy keeps its key.
                let step = if file.replaces_atomos() {
                    step.with("replaces atomos", "true").taking_over(to)
                } else {
                    step
                };

                // What it reads, so that the contents reach the cache key.
                // Without this the step would cache on the file's *name* and
                // editing the file would leave the build serving what the last
                // one produced.
                if file.is_recursive() {
                    step.with("dot files", dot_files.to_string())
                        .reading(Need::tree(from, dot_files))
                } else {
                    step.reading(Need::file(from))
                }
            })
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;
        let sources = build.sources;
        let written = build.written;

        let missing = |what: &str| Error::Unsupported {
            module: ID,
            problem: format!("a step with no {what} in it, which the planner does not produce"),
        };
        let from = step.inputs.get("from").ok_or_else(|| missing("source"))?;
        let to = step
            .inputs
            .get("to")
            .ok_or_else(|| missing("destination"))?;

        // The need is what says whether this is a file or a tree, because it
        // is what the key was derived over: reading it differently here than
        // the plan said would be caching one thing and doing another.
        let need = step
            .needs
            .first()
            .ok_or_else(|| missing("source to read"))?;
        let owner = owner_of(image, step)?;
        let declared = step
            .inputs
            .get("mode")
            .and_then(|mode| u32::from_str_radix(mode, 8).ok());

        match need.kind {
            Kind::File => {
                one_writer(written, to, !step.takes_over.is_empty())?;
                let source = sources
                    .read(from)
                    .map_err(|error| Error::source(ID, format!("reading {from}"), error))?;
                place(image, to, &source, declared, owner)
            }
            Kind::Tree { dot_files } => {
                let tree = sources
                    .walk(from, dot_files)
                    .map_err(|error| Error::source(ID, format!("reading {from}"), error))?;

                // The directory itself first, with the mode its source has:
                // a tree copied into a destination that does not exist is a
                // tree with nowhere to go.
                let root = sources
                    .tree_root(from)
                    .map_err(|error| Error::source(ID, format!("reading {from}"), error))?;
                place(image, to, &root, declared, owner)?;

                for (relative, source) in tree {
                    let landing = format!("{to}/{relative}");
                    one_writer(written, &landing, false)?;
                    place(image, &landing, &source, declared, owner)?;
                }
                Ok(())
            }
        }
    }
}

/// Whether a copy may go where it goes: over a file atomos writes only when
/// the configuration says so where it names the file (Q-099), and with that
/// said only over one.
///
/// The build's own rule would refuse the first case after the step too; this
/// says it the way the configuration's author can act on.
fn one_writer(written: &Written, to: &str, replaces: bool) -> Result<(), Error> {
    match (written.guards(to.trim_start_matches('/')), replaces) {
        (Some(module), false) => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{to} is a file the {module} module writes, and one file has one writer. A \
                 copy that means to replace it says so where it names the file, with \
                 `replaces_atomos: true`; a tree never replaces one"
            ),
        }),
        (None, true) => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "`replaces_atomos` says this copy replaces a file atomos writes, and nothing \
                 atomos writes is at {to}. A field that claims what is not so is refused: \
                 leave it out"
            ),
        }),
        _ => Ok(()),
    }
}

/// One thing, put where it goes.
fn place(
    image: &mut Rootfs,
    to: &str,
    source: &Source,
    declared: Option<u32>,
    owner: Owner,
) -> Result<(), Error> {
    let refuse = |source| Error::tree(ID, format!("writing {to}"), source);

    match source {
        Source::File { contents, mode } => image
            .put(
                to,
                Entry::file(contents.clone(), declared.unwrap_or(*mode)).owned_by(owner),
            )
            .map_err(refuse),
        Source::Directory { mode } => {
            // A declared mode is about the files: a directory that is not
            // executable is a directory nothing can enter, so it keeps what
            // the source gave it.
            image.directory(to, *mode, owner).map_err(refuse)
        }
        Source::Symlink { target } => image.link(to, target).map_err(refuse),
    }
}

/// Who the copy belongs to, resolved against the image's own accounts.
///
/// A name rather than a number is the usual case and the readable one, and it
/// is resolved **in the image** rather than on the build machine: `www-data`
/// is 33 in a Debian image and something else entirely on the machine
/// somebody happens to be building from.
fn owner_of(image: &Rootfs, step: &Step) -> Result<Owner, Error> {
    let named = |what: &str| step.inputs.get(what).map_or("root", String::as_str);
    let uid = resolve(image, "/etc/passwd", named("owner"), "account")?;
    let gid = resolve(image, "/etc/group", named("group"), "group")?;
    Ok(Owner::user(uid, gid))
}

/// One name or number, as an id.
fn resolve(image: &Rootfs, file: &str, name: &str, what: &str) -> Result<u32, Error> {
    if let Ok(id) = name.parse::<u32>() {
        return Ok(id);
    }

    let contents = image.read(file).unwrap_or_default();
    let found = String::from_utf8_lossy(contents)
        .lines()
        .find(|line| line.split(':').next() == Some(name))
        .and_then(|line| line.split(':').nth(2).and_then(|id| id.parse().ok()));

    found.ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "the image has no {what} called {name:?}, so the copy would belong to nobody. An \
             account is created by the package that owns it or declared under `users`; a numeric \
             id is taken as it is"
        ),
    })
}
