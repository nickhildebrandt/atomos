// SPDX-License-Identifier: Apache-2.0

//! `files` — what the operator shipped alongside the configuration.
//!
//! The escape hatch for everything no module covers yet, and deliberately a
//! narrow one: a path in, a path out, and the metadata the destination needs.
//!
//! **This does not go through [`crate::systemfile`]**, and that is the point of
//! the distinction between them. A system file is one atomos decided the
//! contents of, so it carries a header saying where it came from. These are
//! the operator's bytes, copied exactly: a header would corrupt a certificate.
//!
//! ## What the copy carries
//!
//! | | |
//! | --- | --- |
//! | Contents | Byte for byte, including for a file nothing can read as text |
//! | Mode | The declared one, or Git's: `0755` where the source's owner may execute it, `0644` otherwise -- never the umask of whoever checked the project out |
//! | Directories | The declared mode with a search bit wherever it has a read bit, as `chmod X` gives one (`0600` makes `0700`), or `0755` |
//! | Owner | The declared one, resolved against the image's own accounts, or `root` |
//! | Directories on the way | Made where missing: below the owner's home the owner's, `0700` -- a copy into `~/.ssh` leaves `~/.ssh` the person's and closed -- elsewhere root's, `0755` |
//! | Links | As links. Following one would let a tree pull in whatever it points at |
//!
//! ## A tree is copied only when it was asked for
//!
//! `recursive: true` is what copies a directory, and `dot_files` says whether
//! names beginning with a dot come along. Neither is inferred: a `from` that
//! has quietly become a directory would otherwise turn one file into a
//! thousand, and both dot-file answers are wrong often enough that neither can
//! be the quiet one. The schema refuses one without the other.

use atomos_accounts::tables::Tables;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};
use atomos_modulekit::sources::{self, Kind, Need, Source};
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_objects::Name;

use crate::account;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("files");

/// The module.
#[derive(Debug)]
pub struct Files;

impl Module for Files {
    fn id(&self) -> ModuleId {
        ID
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Files {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        config
            .files
            .iter()
            .map(|file| -> Result<Step, Error> {
                let from = file.from.value.as_str();
                let to = file.to.value.as_str();
                let dot_files = file.dot_files.as_ref().is_some_and(|answer| answer.value);
                let owner = Name::read(file.owner_or_default())
                    .map_err(Error::vocabulary(ID, "the copy's owner"))?;
                let group = Name::read(file.group_or_default())
                    .map_err(Error::vocabulary(ID, "the copy's group"))?;

                // The identifiers of the account and the group the copy
                // belongs to, and the place it goes -- with everything below
                // it, for a tree.
                let step = Step::new(
                    ID,
                    format!("Copy file: {from} to {to}"),
                    crate::limits::WRITES,
                )
                .reading_account(&owner)
                .reading_group(&group)
                .writes(if file.is_recursive() {
                    Place::under(to)
                } else {
                    Place::path(to)
                });
                // The directories it makes in its owner's home on the way,
                // which are the owner's: a home is only a person's.
                let home = config
                    .users
                    .iter()
                    .find(|user| user.name.value == file.owner_or_default())
                    .and_then(atomos_config::schema::User::home);
                // The home goes into the step's inputs only where the copy
                // makes something in it: a copy elsewhere keeps its key.
                let ways = on_the_way(to, home.as_deref());
                let step = match home {
                    Some(home) if !ways.is_empty() => step.with("home", home),
                    _ => step,
                };
                let step = ways
                    .into_iter()
                    .fold(step, |step, directory| step.writes(Place::path(directory)));
                let step = step
                    .declared("files", at(&file.from))
                    .with("from", from)
                    .with("to", to)
                    .with("owner", file.owner_or_default())
                    .with("group", file.group_or_default())
                    // The declared mode, or the words that say there is none:
                    // a copy whose mode the source's executable bit decides and
                    // one that sets 0644 are different work, and an empty value
                    // would make them look alike.
                    .with(
                        "mode",
                        file.declared_mode().map_or_else(
                            || "the source's executable bit".to_owned(),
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
                Ok(if file.is_recursive() {
                    step.with("dot files", dot_files.to_string())
                        .reading(Need::tree(from, dot_files))
                } else {
                    step.reading(Need::file(from))
                })
            })
            .collect()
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
        let accounts = image.accounts().map_err(|unread| Error::Accounts {
            module: ID,
            source: Box::new(unread),
        })?;
        let owner = owner_of(&accounts, step)?;
        let home = step.inputs.get("home").map(String::as_str);
        if home.is_some() {
            let person = own_of(&accounts, step)?;
            for directory in on_the_way(to, home) {
                image
                    .directory(&directory, 0o700, person)
                    .map_err(|source| Error::tree(ID, format!("making {directory}"), source))?;
            }
        }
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
                // The root first, which says a source that is no directory
                // in those words; the walk below it then says what in the
                // tree cannot be copied.
                let root = sources
                    .tree_root(from)
                    .map_err(|error| Error::source(ID, format!("reading {from}"), error))?;
                let tree = sources
                    .walk(from, dot_files)
                    .map_err(|error| Error::source(ID, format!("reading {from}"), error))?;

                // The directory itself first: a tree copied into a
                // destination that does not exist is a tree with nowhere to
                // go.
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
        Source::File {
            contents,
            executable,
        } => image
            .put(
                to,
                Entry::file(
                    contents.clone(),
                    declared.unwrap_or(sources::file_mode(*executable)),
                )
                .owned_by(owner),
            )
            .map_err(refuse),
        // A declared mode reaches a directory as `chmod X` would take it:
        // a directory without its search bit is one nothing can enter.
        Source::Directory => image
            .directory(to, sources::directory_mode(declared), owner)
            .map_err(refuse),
        Source::Symlink { target } => image.link(to, target).map_err(refuse),
    }
}

/// The directories between `home`, the home of the copy's owner, and `to`,
/// outermost first: made the owner's and closed, `0700`, as the home itself
/// is, where they are missing -- a copy into `~/.ssh` leaves `~/.ssh` the
/// person's. Made by the tree, as everywhere else, they would be root's and
/// open, and the person could not write in a directory of their own home.
/// None for a copy outside its owner's home, or whose owner has none.
fn on_the_way(to: &str, home: Option<&str>) -> Vec<String> {
    let Some((home, below)) = home.and_then(|home| {
        to.strip_prefix(home)
            .and_then(|rest| rest.strip_prefix('/'))
            .map(|below| (home, below))
    }) else {
        return Vec::new();
    };
    let parts: Vec<&str> = below.split('/').collect();
    let mut path = home.to_owned();
    parts
        .iter()
        .take(parts.len().saturating_sub(1))
        .map(|part| {
            path.push('/');
            path.push_str(part);
            path.clone()
        })
        .collect()
}

/// Who the copy belongs to, resolved against `accounts`, the image's own.
///
/// A name rather than a number is the usual case and the readable one, and it
/// is resolved **in the image** rather than on the build machine: `www-data`
/// is 33 in a Debian image and something else entirely on the machine
/// somebody happens to be building from.
fn owner_of(accounts: &Tables, step: &Step) -> Result<Owner, Error> {
    let named = |what: &str| step.inputs.get(what).map_or("root", String::as_str);
    let uid = resolve(accounts, Id::User, named("owner"), "account")?;
    let gid = resolve(accounts, Id::Group, named("group"), "group")?;
    Ok(Owner::user(uid, gid))
}

/// The copy's owner with their own group, as `accounts`, the image's, give
/// it: what the directories made in the owner's home belong to, as the home
/// itself does, whatever group the copy is given.
fn own_of(accounts: &Tables, step: &Step) -> Result<Owner, Error> {
    let name = step.inputs.get("owner").map_or("root", String::as_str);
    let uid = resolve(accounts, Id::User, name, "account")?;
    let gid = resolve(accounts, Id::OwnGroup, name, "account")?;
    Ok(Owner::user(uid, gid))
}

/// Which id of a name the image's account databases give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Id {
    /// An account's user id, from passwd(5).
    User,
    /// A group's id, from group(5).
    Group,
    /// The id of an account's own group, from passwd(5).
    OwnGroup,
}

/// One name, as the image's id `id` for it, read from its entry in
/// `accounts`, the image's databases as their one reader reads them
/// (decision 0290): the configuration names every account (C-4, Q-337).
fn resolve(accounts: &Tables, id: Id, name: &str, what: &str) -> Result<u32, Error> {
    let found = match id {
        Id::User => accounts.user(name).map(|entry| entry.uid),
        Id::OwnGroup => accounts.user(name).map(|entry| entry.gid),
        Id::Group => accounts.group(name).map(|entry| entry.gid),
    };

    found.ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "the image has no {what} called {name:?}, so the copy would belong to nobody. {}",
            account::made_by(
                if what == "group" {
                    atomos_config::accounts::Kind::Group
                } else {
                    atomos_config::accounts::Kind::User
                },
                name
            )
        ),
    })
}
