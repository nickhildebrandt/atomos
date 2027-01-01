// SPDX-License-Identifier: Apache-2.0

//! Layer zero laid as data: an image's base from what the line's recipes
//! built, with no package, no script and no package database (decision
//! 0300; roadmap M24.3).
//!
//! A recipe declares every file, link and directory it installs, with the
//! mode and the owner each is shipped with ([`atomos_recipe::outputs`]).
//! Its build installs into its destination ([`atomos_recipe::plan::DESTINATION`]),
//! which the facility reads back as a tree. [`lay`] holds that tree to the
//! declaration -- every declared output there as declared, and nothing
//! there that is not declared -- and lays the runtime part into the image:
//! a file with the mode its recipe gives it, whatever the release's install
//! left; a link to the target the build made, which is the target declared;
//! a directory installed whole with what the build put in it. The part
//! other recipes build against (`development`) is held and never laid; so
//! is what a recipe leaves out (`left_out`), with all below it, below a
//! directory installed whole too -- systemd's factory `pam.d` and
//! `nsswitch.conf`, which `systemd-tmpfiles` would copy into an empty
//! `/etc` (`C!`, and a copy whose source is absent is skipped, v263
//! `src/tmpfiles/tmpfiles.c:4728-4733`), and mountfsd and nsresourced,
//! which no base lays before atomos's authority answers their actions
//! (`UNANSWERED`).
//!
//! **A file that opens no libraries is held to it.** Where a recipe
//! declares a file to load no library itself at run time, with its reason
//! ([`atomos_recipe::outputs::Kind::File`]), the file its build installed
//! is read as an object ([`atomos_elf::symbols`]) and refused where it
//! takes `dlopen` or `dlmopen` from another object, or is no object to be
//! read: so a switch that keeps such loading out of a build -- giac's
//! `--disable-dl` (decision 0204) -- is held by what the build made, and a
//! build whose switch went is refused before the store keeps it.
//!
//! **Every base has root and nobody** at their fixed ids, 0 and 65534:
//! a base whose declarations lack either is refused, so that a base
//! composed without systemd's recipe never boots without them.
//!
//! **Owners are data too.** An output names its owner by the account's
//! name; the ids come from the accounts the laid base declares: every
//! sysusers.d(5) file a recipe installs -- systemd's `basic.conf` with the
//! ids its build switches fix (decision 0026 as amended) among them -- read
//! in the order of their names as `systemd-sysusers` reads
//! `/usr/lib/sysusers.d/`. An id a declaration leaves to be allocated is
//! refused ([`sysusers`]), so that the base's accounts are fixed. From the same
//! declarations the base's `/etc/passwd`, `/etc/group`, `/etc/shadow` and
//! `/etc/gshadow` are written as `systemd-sysusers --root` writes them
//! ([`atomos_accounts::sysusers::Accounts::databases`]), so that a boot with
//! an empty `/etc` makes the same accounts again.
//!
//! **The same inputs lay the same tree.** Recipes are laid in the order of
//! their names, whatever order they are given in, and no path is laid by
//! two of them: a path is one recipe's, or the line's own -- the four
//! account databases -- and a second claim on it is refused naming both. Nothing of the machine that builds
//! enters -- no time, no owner the build ran as, no mode its umask made.
//!
//! An image is laid either this way or from Debian's packages
//! ([`crate::bootstrap`]); the two are never mixed in one image (decision
//! 0300 point 13, until M24.29 removes the second).
//!
//! **The build's record of its base.** A lay notes the base it laid in
//! the image ([`Rootfs::note_base`]), as the `apt` module's root step notes
//! one laid from Debian's packages: [`Laid::Recipes`], with the recipes
//! laid and every account and group their declarations fix, the recipe
//! and file that declare each -- read off the one resolution of the
//! declarations that makes the databases ([`Accounts::users`],
//! [`Accounts::groups`]). The build takes it from the step that noted it
//! (`run::Report::base`), and what the base fixes is read from it, never
//! from the image's content: the finished image's accounts are held to it
//! ([`crate::derived::accounts`], decision 0264's rule C-COMPOSITION-11,
//! decision 0300 amending 0026).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use atomos_accounts::sysusers::{self, Accounts};
use atomos_gettext::Message;
use atomos_modulekit::base::{Fixed, Laid, RecipeBase};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_recipe::Recipe;
use atomos_recipe::outputs::{Kind, Output};
use atomos_recipe::reason::Reason;

/// Where a recipe's sysusers.d(5) files are installed, and read from.
const SYSUSERS: &str = "usr/lib/sysusers.d/";

/// The other places systemd-sysusers reads, each overriding a file of the
/// same name in `/usr/lib/sysusers.d/`.
const ELSEWHERE: [&str; 3] = [
    "etc/sysusers.d/",
    "run/sysusers.d/",
    "usr/local/lib/sysusers.d/",
];

/// The modes a file below a directory installed whole is shipped with: a
/// directory's files are data or programs, as the release's install gives
/// them; one it gives another mode is declared as a file of its own.
const WHOLE_MODES: [u32; 2] = [0o644, 0o755];

/// What one recipe's build installed: its destination, read back.
#[derive(Debug, Clone, Copy)]
pub struct Built<'a> {
    /// The recipe.
    pub recipe: &'a Recipe,
    /// What its build installed into its destination, as a tree whose
    /// root is the destination.
    pub destination: &'a Rootfs,
}

/// The paths an image holds where a base is to be laid into an empty one.
const OCCUPIED: Message = Message::counted(
    "the image holds %s path already",
    "the image holds %s paths already",
);

atomos_error::error! {
    /// What a lay refuses.
    #[derive(Debug)]
    pub enum Error {
        /// The build installed something its recipe does not declare.
        #[error("{recipe}: its build installed /{path}, which the recipe does not declare")]
        Undeclared {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
        },
        /// The recipe declares something its build did not install.
        #[error("{recipe}: the recipe declares {path}, which its build did not install")]
        Missing {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
        },
        /// The build installed another kind than declared.
        #[error("{recipe}: the recipe declares {path} a {declared}, and its build installed a {built}")]
        Kind {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// What the recipe declares.
            declared: &'static str,
            /// What the build installed.
            built: &'static str,
        },
        /// A link the build made points elsewhere than declared.
        #[error(
            "{recipe}: the recipe declares the link {path} to {declared}, and its build made it to \
             {built}"
        )]
        Target {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// The declared target.
            declared: String,
            /// The target the build made.
            built: String,
        },
        /// A file below a directory installed whole with a mode no such file
        /// has.
        #[error(
            "{recipe}: /{path} is installed with mode {mode:04o} below a directory installed whole, \
             whose files are 0644 or 0755: it is declared as a file of its own"
        )]
        Mode {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// The mode it was installed with.
            mode: u32,
        },
        /// A hard link the build made: no output declares one.
        #[error(
            "{recipe}: its build installed /{path} as a second name of a file, and a recipe \
             declares no hard link"
        )]
        HardLink {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
        },
        /// A recipe that declares one path twice, or one below a directory it
        /// installs whole.
        #[error(
            "{recipe}: /{path} is declared twice{}",
            within
                .as_ref()
                .map_or_else(String::new, |whole| format!(", once below /{whole}, installed whole"))
        )]
        Overlap {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// The directory installed whole it is below, where it is.
            within: Option<String>,
        },
        /// A path a recipe both declares and leaves out, or declares below a
        /// path it leaves out.
        #[error(
            "{recipe}: /{path} is declared and left out (/{left}): a path is laid or left out, never \
             both"
        )]
        LeftOutDeclared {
            /// The recipe's name.
            recipe: String,
            /// The declared path.
            path: String,
            /// The path left out it is, or is below.
            left: String,
        },
        /// A daemon laid whose actions atomos's authority does not answer yet.
        #[error(
            "{recipe}: /{path} is laid, a daemon whose actions every local user is allowed while no \
             authority answers them: no image carries it before atomos's authority answers them for \
             the session in front alone and a claim shows the refusal"
        )]
        Unanswered {
            /// The recipe that lays it.
            recipe: String,
            /// Its path.
            path: String,
        },
        /// A base whose accounts lack root or nobody at their fixed ids.
        #[error(
            "the base declares no {account} with the user and group id {id}: every base has root 0 \
             and nobody 65534, which systemd's basic.conf declares"
        )]
        Unfounded {
            /// The account's name.
            account: &'static str,
            /// Its fixed id.
            id: u32,
        },
        /// An extended attribute the build set, which no output declares.
        #[error(
            "{recipe}: its build gave /{path} an extended attribute, which no output declares: what \
             a file of the image carries besides its bytes, mode and owner is atomos's to give"
        )]
        Attributes {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
        },
        /// A file declared to open no libraries that takes `dlopen` or
        /// `dlmopen`.
        #[error(
            "{recipe}: /{path} is declared to open no libraries ({reason}), and its build made it \
             take dlopen or dlmopen from another object"
        )]
        Opens {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// The declaration's reason, as a reviewer reads it.
            reason: String,
        },
        /// A file declared to open no libraries that is no object to be read.
        #[error(
            "{recipe}: /{path} is declared to open no libraries, and what its build installed there \
             is no object whose symbols can be read"
        )]
        Unread {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// Why it was not read.
            #[source]
            why: atomos_elf::Error,
        },
        /// An owner declared for a link, which is root's.
        #[error("{recipe}: the link {path} is declared with an owner: a link is root's")]
        LinkOwner {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
        },
        /// A lay into an image that holds something already.
        #[error(
            "{}: layer zero is laid into an empty image, never over another base", OCCUPIED.english_counted(*.0 as u64)
        )]
        Occupied(usize),
        /// A sysusers.d(5) file outside `/usr/lib/sysusers.d/`.
        #[error(
            "/{path} is a sysusers.d(5) file outside /usr/lib/sysusers.d: the base declares its \
             accounts there alone, where nothing overrides them"
        )]
        Elsewhere {
            /// Its path.
            path: String,
        },
        /// Two recipes, or a recipe and the line, lay one path.
        #[error("/{path} is laid by {first} and by {second}: a path is laid by one")]
        Twice {
            /// The path.
            path: String,
            /// Who laid it first, in the order of names.
            first: String,
            /// Who laid it again.
            second: String,
        },
        /// An owner that no declaration of the base makes.
        #[error(
            "{recipe}: {path} belongs to {account}, which no sysusers.d(5) file of the base declares"
        )]
        Owner {
            /// The recipe's name.
            recipe: String,
            /// The path.
            path: String,
            /// The account's name.
            account: String,
        },
        /// A sysusers.d(5) file of the base that is no such file.
        #[error("/{path}")]
        Declarations {
            /// Its path.
            path: String,
            /// Why.
            #[source]
            why: sysusers::Refused,
        },
        /// A sysusers.d(5) name laid as something other than a file.
        #[error(
            "/{path} is a sysusers.d(5) name laid as a link or a directory: the base lays each \
             declaration as a file, never a mask or a second name"
        )]
        Unfiled {
            /// Its path.
            path: String,
        },
        /// A sysusers.d(5) file of the base that is no text.
        #[error("/{path} is a sysusers.d(5) file that is no UTF-8 text")]
        Text {
            /// Its path.
            path: String,
        },
        /// The base's declarations that make no one set of accounts.
        #[error("the base's accounts")]
        Accounts(#[source] sysusers::Unresolved),
        /// What could not be laid into the image.
        #[error("/{path}")]
        Unlaid {
            /// The path.
            path: String,
            /// Why.
            #[source]
            why: atomos_modulekit::rootfs::Error,
        },
    }
}

/// `bytes`, the file `recipe`'s build installed at `path`, held to its
/// declaration that it opens no libraries, for `reason`: an object that
/// takes neither `dlopen` nor `dlmopen` from another.
fn opens_none(recipe: &Recipe, path: &str, reason: &Reason, bytes: &[u8]) -> Result<(), Error> {
    let symbols = atomos_elf::symbols(bytes).map_err(|why| Error::Unread {
        recipe: recipe.name.to_string(),
        path: path.to_owned(),
        why,
    })?;
    if symbols.opens_libraries() {
        return Err(Error::Opens {
            recipe: recipe.name.to_string(),
            path: path.to_owned(),
            reason: reason.at(recipe.tag.as_str()),
        });
    }
    Ok(())
}

/// The kind of a tree's entry, as a refusal names it.
fn kind(content: &Content) -> &'static str {
    match content {
        Content::Directory => "directory",
        Content::File(_) => "file",
        Content::Symlink(_) => "link",
        Content::HardLink(_) => "hard link",
    }
}

/// A symbolic link, as [`Rootfs::link`] lays it: mode 0777, root's.
fn symlink(target: &str) -> Entry {
    Entry {
        content: Content::Symlink(target.to_owned()),
        mode: 0o777,
        owner: Owner::ROOT,
        xattrs: BTreeMap::new(),
    }
}

/// An output's path as the tree keys it: no leading slash.
fn key(output: &Output) -> String {
    output.path.to_string().trim_start_matches('/').to_owned()
}

/// Whether `path` is `place` or below it.
fn within(path: &str, place: &str) -> bool {
    path.strip_prefix(place)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The daemons whose actions polkit allows every local user where no
/// authority answers them (`POLKIT_DEFAULT_ALLOW`: mountfsd's mounts into
/// a private user namespace, nsresourced's user namespaces and
/// delegations; v263 `src/mountfsd/mountwork.c`,
/// `src/nsresourced/nsresourcework.c`): no base lays them before atomos's
/// authority answers those actions for the session in front alone and a
/// claim shows the refusal (the coordinator's ruling of 2026-12-25 on
/// systemdrecipe's review, decision 3). The systemd recipe leaves them
/// out; [`lay`] refuses a base that lays them all the same.
const UNANSWERED: [&str; 2] = [
    "usr/lib/systemd/systemd-mountfsd",
    "usr/lib/systemd/systemd-nsresourced",
];

/// The accounts every base declares at fixed ids: root and nobody, by
/// systemd's `basic.conf`.
const FOUNDING: [(&str, u32); 2] = [("root", 0), ("nobody", 65_534)];

/// What a lay puts at one path before owners are resolved: the entry, and
/// the account names it belongs to where they are not root's.
pub(crate) struct Placed {
    /// The entry.
    pub(crate) entry: Entry,
    /// The user and the group it belongs to, by their names, where they
    /// are not root's.
    pub(crate) owner: Option<(String, String)>,
}

/// What the build installed below the directory `path`, installed whole:
/// its directories `0755`, its files with the mode installed, one of
/// [`WHOLE_MODES`], its links as made.
fn whole(
    recipe: &str,
    entries: &BTreeMap<String, Entry>,
    path: &str,
) -> Result<Vec<(String, Entry)>, Error> {
    let below = format!("{path}/");
    let mut laid = Vec::new();
    for (inner, there) in entries.range(below.clone()..) {
        if !inner.starts_with(&below) {
            break;
        }
        let entry = match &there.content {
            Content::Directory => Entry::directory(0o755),
            Content::File(bytes) if WHOLE_MODES.contains(&there.mode) => {
                Entry::file(bytes.clone(), there.mode)
            }
            Content::File(_) => {
                return Err(Error::Mode {
                    recipe: recipe.to_owned(),
                    path: inner.clone(),
                    mode: there.mode,
                });
            }
            Content::Symlink(target) => symlink(target),
            Content::HardLink(_) => {
                return Err(Error::HardLink {
                    recipe: recipe.to_owned(),
                    path: inner.clone(),
                });
            }
        };
        laid.push((inner.clone(), entry));
    }
    Ok(laid)
}

/// Whether `built`'s recipe declares one path twice -- in one part or in
/// both -- or a path below a directory it installs whole: either would
/// leave which declaration a path is laid by to the order of the lines.
fn overlapping(built: &Built<'_>) -> Result<(), Error> {
    let outputs: Vec<(String, &Output)> = built
        .recipe
        .outputs
        .all()
        .map(|output| (key(output), output))
        .collect();
    let overlap = |path: &str, within: Option<&str>| Error::Overlap {
        recipe: built.recipe.name.to_string(),
        path: path.to_owned(),
        within: within.map(str::to_owned),
    };
    let mut seen = BTreeSet::new();
    for (path, _) in &outputs {
        if !seen.insert(path.as_str()) {
            return Err(overlap(path, None));
        }
    }
    for (whole, output) in &outputs {
        if !matches!(output.kind, Kind::Directory) {
            continue;
        }
        let below = |path: &&(String, &Output)| {
            path.0
                .strip_prefix(whole.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        };
        if let Some((path, _)) = outputs.iter().find(below) {
            return Err(overlap(path, Some(whole)));
        }
    }
    for left in left_out(built) {
        if let Some((path, _)) = outputs.iter().find(|(path, _)| within(path, &left)) {
            return Err(Error::LeftOutDeclared {
                recipe: built.recipe.name.to_string(),
                path: path.clone(),
                left,
            });
        }
    }
    Ok(())
}

/// The paths `built`'s recipe leaves out, as the tree keys them.
fn left_out(built: &Built<'_>) -> Vec<String> {
    built
        .recipe
        .outputs
        .left_out
        .iter()
        .map(|left| left.path.to_string().trim_start_matches('/').to_owned())
        .collect()
}

/// `built`'s destination held to its recipe's outputs, as [`lay`] holds it:
/// every declared output there as declared, nothing there that is not
/// declared. Asked by the line's build before the store keeps a result
/// ([`crate::line`]), so that the store holds nothing a lay refuses.
///
/// # Errors
///
/// [`Error`], naming the recipe and the path.
pub fn hold(built: &Built<'_>) -> Result<(), Error> {
    held(built).map(drop)
}

/// `built`'s destination held to its recipe's outputs: every runtime
/// output's entries, by path, as they are laid -- into layer zero by
/// [`lay`], and above a base by [`crate::taken`], one holding for both.
pub(crate) fn held(built: &Built<'_>) -> Result<BTreeMap<String, Placed>, Error> {
    let recipe = built.recipe.name.to_string();
    let entries = built.destination.entries();
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut wholes: Vec<String> = Vec::new();
    let mut placed = BTreeMap::new();
    let runtime: BTreeSet<String> = built.recipe.outputs.runtime.iter().map(key).collect();
    overlapping(built)?;
    if let Some((path, _)) = entries.iter().find(|(_, entry)| !entry.xattrs.is_empty()) {
        return Err(Error::Attributes {
            recipe,
            path: path.clone(),
        });
    }
    for output in built.recipe.outputs.all() {
        let path = key(output);
        if matches!(output.kind, Kind::Link { .. }) && output.owner.is_some() {
            return Err(Error::LinkOwner {
                recipe,
                path: output.path.to_string(),
            });
        }
        let there = entries.get(&path).ok_or_else(|| Error::Missing {
            recipe: recipe.clone(),
            path: output.path.to_string(),
        })?;
        let wrong = |declared: &'static str| Error::Kind {
            recipe: recipe.clone(),
            path: output.path.to_string(),
            declared,
            built: kind(&there.content),
        };
        let owner = output
            .owner
            .as_ref()
            .map(|(user, group)| (user.to_string(), group.to_string()));
        let entry = match (&output.kind, &there.content) {
            (
                Kind::File {
                    mode,
                    opens_no_libraries,
                    ..
                },
                Content::File(bytes),
            ) => {
                if let Some(reason) = opens_no_libraries {
                    opens_none(built.recipe, &path, reason, bytes)?;
                }
                Entry::file(bytes.clone(), mode.bits())
            }
            (Kind::File { .. }, _) => return Err(wrong("file")),
            (Kind::Link { target }, Content::Symlink(made)) => {
                if made != target.as_str() {
                    return Err(Error::Target {
                        recipe: recipe.clone(),
                        path: output.path.to_string(),
                        declared: target.as_str().to_owned(),
                        built: made.clone(),
                    });
                }
                symlink(made)
            }
            (Kind::Link { .. }, _) => return Err(wrong("link")),
            (Kind::Directory, Content::Directory) => {
                wholes.push(path.clone());
                Entry::directory(0o755)
            }
            (Kind::Directory, _) => return Err(wrong("directory")),
        };
        declared.insert(path.clone());
        if runtime.contains(&path) {
            placed.insert(
                path.clone(),
                Placed {
                    entry,
                    owner: owner.clone(),
                },
            );
        }
        // What is below a directory installed whole is laid with it.
        if matches!(output.kind, Kind::Directory) {
            for (inner, entry) in whole(&recipe, entries, &path)? {
                if runtime.contains(&path) {
                    placed.insert(
                        inner,
                        Placed {
                            entry,
                            owner: owner.clone(),
                        },
                    );
                }
            }
        }
    }
    // What the recipe leaves out is installed, and is not laid, nor what is
    // below it -- below a directory installed whole too.
    let left = left_installed(built, entries)?;
    placed.retain(|path, _| !left.iter().any(|place| within(path, place)));
    undeclared(&recipe, entries, &declared, &wholes, &left)?;
    Ok(placed)
}

/// The paths `built`'s recipe leaves out ([`left_out`]), each held to be
/// among the `entries` its build installed.
fn left_installed(
    built: &Built<'_>,
    entries: &BTreeMap<String, Entry>,
) -> Result<Vec<String>, Error> {
    let left = left_out(built);
    if let Some(place) = left.iter().find(|place| !entries.contains_key(*place)) {
        return Err(Error::Missing {
            recipe: built.recipe.name.to_string(),
            path: format!("/{place}"),
        });
    }
    Ok(left)
}

/// Whether the build installed anything its recipe does not declare: a
/// path is declared, below a directory installed whole (`wholes`), left out
/// or below what is (`left`), or a directory above a declared one or one
/// left out.
fn undeclared(
    recipe: &str,
    entries: &BTreeMap<String, Entry>,
    declared: &BTreeSet<String>,
    wholes: &[String],
    left: &[String],
) -> Result<(), Error> {
    let above: BTreeSet<&str> = declared
        .iter()
        .chain(left)
        .flat_map(|path| path.match_indices('/').map(move |(at, _)| &path[..at]))
        .collect();
    for (path, entry) in entries {
        let covered = declared.contains(path)
            || wholes.iter().any(|whole| {
                path.starts_with(whole.as_str()) && path[whole.len()..].starts_with('/')
            })
            || left.iter().any(|place| within(path, place))
            || (above.contains(path.as_str()) && entry.content == Content::Directory);
        if !covered {
            return Err(Error::Undeclared {
                recipe: recipe.to_owned(),
                path: path.clone(),
            });
        }
    }
    Ok(())
}

/// Who lays a path: a recipe, or the line itself -- the account
/// databases its recipes' declarations make.
#[derive(Debug, Clone, Copy)]
enum By<'r> {
    Recipe(&'r Recipe),
    Line,
}

impl fmt::Display for By<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recipe(recipe) => formatter.write_str(recipe.name.as_str()),
            Self::Line => formatter.write_str("the line"),
        }
    }
}

/// The laid tree: each path, who lays it and what.
type Tree<'r> = BTreeMap<String, (By<'r>, Placed)>;

/// `path` laid by `by`, which no one else lays.
fn claim<'r>(tree: &mut Tree<'r>, path: String, by: By<'r>, placed: Placed) -> Result<(), Error> {
    if let Some((first, _)) = tree.get(&path) {
        return Err(Error::Twice {
            path,
            first: first.to_string(),
            second: by.to_string(),
        });
    }
    tree.insert(path, (by, placed));
    Ok(())
}

/// The accounts every sysusers.d(5) file a recipe of `tree` lays
/// declares, the files read in the order of their names, as systemd reads
/// one directory: the tree's order, all of them in one; and what they fix,
/// each name with the recipe and file whose declaration makes it, as their
/// one resolution says ([`Accounts::users`], [`Accounts::groups`]).
fn accounts(tree: &Tree<'_>) -> Result<(Accounts, RecipeBase), Error> {
    let mut declarations = Vec::new();
    // Each declaration's recipe and file, in the declarations' order.
    let mut origins: Vec<(&Recipe, &str)> = Vec::new();
    for (path, (by, placed)) in tree {
        if ELSEWHERE.iter().any(|place| path.starts_with(place)) {
            return Err(Error::Elsewhere { path: path.clone() });
        }
        let (Some(name), By::Recipe(recipe)) = (path.strip_prefix(SYSUSERS), by) else {
            continue;
        };
        let conf = std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "conf");
        if name.contains('/') || !conf {
            continue;
        }
        let Content::File(bytes) = &placed.entry.content else {
            return Err(Error::Unfiled { path: path.clone() });
        };
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Text { path: path.clone() })?;
        let read = sysusers::read(text).map_err(|why| Error::Declarations {
            path: path.clone(),
            why,
        })?;
        origins.extend(std::iter::repeat_n((*recipe, path.as_str()), read.len()));
        declarations.extend(read);
    }
    let accounts = Accounts::resolve(&declarations).map_err(Error::Accounts)?;
    // `by` is a declaration's place among those resolved, which `origins`
    // holds in step.
    let fixed = |made: sysusers::Made<'_>| {
        let (recipe, file) = origins[made.by];
        let fixed = Fixed {
            id: made.id,
            recipe: recipe.name.recipe_name().clone(),
            version: recipe.version.recipe_version().clone(),
            file: format!("/{file}"),
        };
        (made.name.to_owned(), fixed)
    };
    let base = RecipeBase {
        recipes: BTreeMap::new(),
        accounts: accounts.users().map(fixed).collect(),
        groups: accounts.groups().map(fixed).collect(),
    };
    Ok((accounts, base))
}

/// `entry`, a recipe's output held to its declaration, laid at `path` (as
/// the tree keys it) into `image`. What a recipe installs where systemd
/// reads -- a unit, a link that enables one, a link above those
/// directories -- is a package's, laid as the root's unpacking lays one:
/// the tree's writers keep systemd's directories to the unit builder
/// ([`Rootfs::admits`]). The one way an output is laid: into layer zero
/// ([`lay`]) and above a base ([`crate::taken`]) alike.
///
/// # Errors
///
/// What the image refuses.
#[expect(
    clippy::disallowed_methods,
    reason = "what the base's recipes install is packages' trees, laid as the root's unpacking lays a package's, systemd's directories open to it (ci/owners.tsv)"
)]
pub(crate) fn put(
    image: &mut Rootfs,
    path: &str,
    entry: Entry,
) -> Result<(), atomos_modulekit::rootfs::Error> {
    let at = format!("/{path}");
    if image.admits(&at, &entry.content).is_err() {
        image.undergo(&[], vec![(path.to_owned(), entry)])
    } else if let Content::Symlink(target) = &entry.content {
        image.link(&at, target)
    } else {
        image.put(&at, entry)
    }
}

/// Lay the base of an image from `built` -- each recipe with what its build
/// installed -- into `image`, with the account databases its declarations
/// make dated by `epoch`, the image's `SOURCE_DATE_EPOCH`; note in it the
/// build's record of the base ([`Rootfs::note_base`]): [`Laid::Recipes`],
/// the recipes laid and every account and group their declarations fix.
/// Answers every path laid, in order.
///
/// # Errors
///
/// [`Error`]: a destination that is not what its recipe declares, a path
/// two recipes lay, mountfsd or nsresourced laid, an owner no account of
/// the base is, declarations that make no one set of accounts or lack root
/// or nobody at their fixed ids, or what the image refuses.
pub fn lay(image: &mut Rootfs, built: &[Built<'_>], epoch: u64) -> Result<Vec<String>, Error> {
    if !image.is_empty() {
        return Err(Error::Occupied(image.len()));
    }
    let mut built: Vec<&Built<'_>> = built.iter().collect();
    built.sort_by(|one, other| one.recipe.name.as_str().cmp(other.recipe.name.as_str()));
    let mut tree = Tree::new();
    for each in &built {
        for (path, placed) in held(each)? {
            claim(&mut tree, path, By::Recipe(each.recipe), placed)?;
        }
    }
    if let Some((path, (by, _))) = tree
        .iter()
        .find(|(path, _)| UNANSWERED.contains(&path.as_str()))
    {
        return Err(Error::Unanswered {
            recipe: by.to_string(),
            path: path.clone(),
        });
    }
    let (accounts, mut base) = accounts(&tree)?;
    base.recipes = built
        .iter()
        .map(|each| {
            (
                each.recipe.name.recipe_name().clone(),
                each.recipe.version.recipe_version().clone(),
            )
        })
        .collect();
    for (account, id) in FOUNDING {
        if accounts.uid(account) != Some(id) || accounts.gid(account) != Some(id) {
            return Err(Error::Unfounded { account, id });
        }
    }
    for (path, mode, text) in accounts.databases(epoch).files() {
        claim(
            &mut tree,
            path.trim_start_matches('/').to_owned(),
            By::Line,
            Placed {
                entry: Entry::file(text, mode),
                owner: None,
            },
        )?;
    }
    let mut paths = Vec::with_capacity(tree.len());
    for (path, (by, placed)) in tree {
        let mut entry = placed.entry;
        if let Some((user, group)) = placed.owner {
            let unknown = |account: &str| Error::Owner {
                recipe: by.to_string(),
                path: format!("/{path}"),
                account: account.to_owned(),
            };
            let uid = accounts.uid(&user).ok_or_else(|| unknown(&user))?;
            let gid = accounts.gid(&group).ok_or_else(|| unknown(&group))?;
            entry = entry.owned_by(Owner::user(uid, gid));
        }
        put(image, &path, entry).map_err(|why| Error::Unlaid {
            path: path.clone(),
            why,
        })?;
        paths.push(path);
    }
    image.note_base(Laid::Recipes(base));
    Ok(paths)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_base_line::recipes;
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
    use atomos_recipe::Recipe;
    use atomos_recipe::outputs::{Kind, Output};
    use atomos_testkit::elf::{Taken, interface};
    use proptest::prelude::*;

    use super::{Built, By, Error, Fixed, Laid, Placed, Tree, lay};

    /// The image's date the tests lay with: 2025-12-17, day 20439.
    pub(crate) const EPOCH: u64 = 1_766_000_000;

    /// The sysusers.d(5) files systemd's build installs, as the line's
    /// recipe built them (`tests/fixtures/systemd/README.md`).
    const SYSTEMD_SYSUSERS: [(&str, &str); 3] = [
        (
            "/usr/lib/sysusers.d/basic.conf",
            include_str!("../tests/fixtures/systemd/sysusers.d/basic.conf"),
        ),
        (
            "/usr/lib/sysusers.d/systemd-journal.conf",
            include_str!("../tests/fixtures/systemd/sysusers.d/systemd-journal.conf"),
        ),
        (
            "/usr/lib/sysusers.d/systemd-resolve.conf",
            include_str!("../tests/fixtures/systemd/sysusers.d/systemd-resolve.conf"),
        ),
    ];

    /// What a build installs at `path`: systemd's sysusers.d(5) files as
    /// they are, any other file its own path.
    fn content(path: &str) -> Vec<u8> {
        SYSTEMD_SYSUSERS
            .iter()
            .find(|(file, _)| *file == path)
            .map_or_else(
                || path.as_bytes().to_vec(),
                |(_, text)| text.as_bytes().to_vec(),
            )
    }

    /// What a build installs as `output`, a file: one declared to open no
    /// libraries a library that takes nothing from another object, as the
    /// build makes it, any other its [`content`].
    pub(crate) fn made(output: &Output) -> Vec<u8> {
        let path = output.path.to_string();
        match &output.kind {
            Kind::File {
                opens_no_libraries: Some(_),
                ..
            } => library(&path, &[]),
            _ => content(&path),
        }
    }

    /// A library named by `path`'s file name that takes `symbols` from the
    /// C library at the version glibc 2.34 gives `dlopen`.
    fn library(path: &str, symbols: &[&str]) -> Vec<u8> {
        let taken: Vec<Taken<'_>> = symbols
            .iter()
            .map(|&symbol| Taken {
                symbol,
                library: "libc.so.6",
                version: Some("GLIBC_2.34"),
                weak: false,
                copied: false,
            })
            .collect();
        interface(path.rsplit('/').next(), None, &["libc.so.6"], &[], &taken).bytes()
    }

    /// The line's recipe `name`.
    fn recipe(name: &str) -> Recipe {
        recipes()
            .expect("the line's recipes")
            .into_iter()
            .find(|recipe| recipe.name.as_str() == name)
            .expect("the recipe")
    }

    /// An output, as a recipe writes it.
    fn output(text: &str) -> Output {
        atomos_yaml::read(text).expect("an output")
    }

    /// What `recipe`'s build would install: each declared output as
    /// declared, a file holding its path and installed with `mode` (what
    /// the release's install left, which the declaration overrides), a
    /// directory installed whole holding one header, and each path left
    /// out a file holding its path.
    #[expect(
        clippy::disallowed_methods,
        reason = "a recipe's destination is a package's own tree, holding its units as a package does (ci/owners.tsv)"
    )]
    pub(crate) fn destination(recipe: &Recipe, mode: u32) -> Rootfs {
        let mut tree = Rootfs::payload();
        for output in recipe.outputs.all() {
            let path = output.path.to_string();
            match &output.kind {
                Kind::File { .. } => tree
                    .put(&path, Entry::file(made(output), mode))
                    .expect("a file"),
                Kind::Link { target } => tree.link(&path, target.as_str()).expect("a link"),
                Kind::Directory => {
                    tree.put(&path, Entry::directory(0o700))
                        .expect("a directory");
                    tree.put(&format!("{path}/one.h"), Entry::file(b"h".to_vec(), 0o644))
                        .expect("a header");
                }
            }
        }
        for left in &recipe.outputs.left_out {
            let path = left.path.to_string();
            tree.put(&path, Entry::file(path.as_bytes().to_vec(), 0o644))
                .expect("a file left out");
        }
        tree
    }

    /// The line's recipes laid ([`every_kind`], each as [`destination`]
    /// installs it): the image, and the lay's record of it, taken out of
    /// it. What the account check holds such an image to
    /// (`crate::derived`'s tests).
    pub(crate) fn line_laid() -> (Rootfs, Laid) {
        let recipes = every_kind();
        let trees: Vec<Rootfs> = recipes
            .iter()
            .map(|recipe| destination(recipe, 0o644))
            .collect();
        let built: Vec<Built<'_>> = recipes
            .iter()
            .zip(&trees)
            .map(|(recipe, destination)| Built {
                recipe,
                destination,
            })
            .collect();
        let mut image = Rootfs::new();
        let record = image.recorded();
        lay(&mut image, &built, EPOCH).expect("laid");
        let laid = record
            .take_base(&mut image)
            .expect("in the record's custody")
            .expect("the lay notes its base");
        (image, laid)
    }

    /// `built` laid into an empty image.
    fn laid(built: &[Built<'_>]) -> Result<Rootfs, Error> {
        let mut image = Rootfs::new();
        lay(&mut image, built, EPOCH)?;
        Ok(image)
    }

    /// The line's own files, which no recipe lays.
    const LINE: [&str; 4] = ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"];

    /// What the laid tree holds of the recipes': every entry `declared`
    /// names. Everything else must be the line's own files or a directory
    /// above them, `0755` and root's, which the tree makes for a path: the
    /// first entry that is neither is the answer's error.
    fn recipes_part(
        image: &Rootfs,
        declared: &BTreeMap<String, Entry>,
    ) -> Result<BTreeMap<String, Entry>, String> {
        let mut part = BTreeMap::new();
        for (path, entry) in image.entries() {
            if declared.contains_key(path) {
                part.insert(path.clone(), entry.clone());
            } else if !LINE.contains(&format!("/{path}").as_str())
                && *entry != Entry::directory(0o755)
            {
                return Err(format!("/{path} is laid and declared by nobody"));
            }
        }
        Ok(part)
    }

    /// What the recipes declare for the image, as [`destination`] builds
    /// it: every runtime output, a file with its declared mode, a link with
    /// its target, a directory installed whole `0755` with its header.
    fn declared(recipes: &[Recipe]) -> BTreeMap<String, Entry> {
        let mut declared = BTreeMap::new();
        for output in recipes.iter().flat_map(|recipe| &recipe.outputs.runtime) {
            let path = output.path.to_string();
            let key = path.trim_start_matches('/').to_owned();
            let entry = match &output.kind {
                Kind::File { mode, .. } => Entry::file(made(output), mode.bits()),
                Kind::Link { target } => Entry {
                    content: Content::Symlink(target.as_str().to_owned()),
                    mode: 0o777,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
                Kind::Directory => {
                    declared.insert(format!("{key}/one.h"), Entry::file(b"h".to_vec(), 0o644));
                    Entry::directory(0o755)
                }
            };
            declared.insert(key, entry);
        }
        declared
    }

    /// The line's recipes, OpenSSL's with a runtime directory installed
    /// whole besides, so that every kind of output is laid.
    pub(crate) fn every_kind() -> Vec<Recipe> {
        let mut recipes = recipes().expect("the line's recipes");
        for recipe in &mut recipes {
            if recipe.name.as_str() == "openssl" {
                recipe
                    .outputs
                    .runtime
                    .push(output("directory: /usr/share/openssl\n"));
            }
        }
        recipes
    }

    /// Requirement: the line's accounts are one set of fixed accounts --
    /// what systemd's build declares, every group's id fixed by the
    /// recipe's `<group>-gid` switch (decision 0026 as amended), the
    /// journal's group and the resolver's account by Q-125's derivation --
    /// and every owner and group a recipe's output names is one of them
    /// (brief baselayer: "the fixed accounts are one table"; brief
    /// systemdrecipe). Technique: the line's own data, every output, every
    /// id switch. Oracle: sysusers.d(5) as `atomos_accounts::sysusers` reads
    /// the files systemd's build installed, and Q-125's digest.
    #[test]
    fn the_line_s_accounts_are_fixed_and_hold_every_owner_a_recipe_names() {
        let mut declarations = Vec::new();
        for (path, text) in SYSTEMD_SYSUSERS {
            declarations.extend(atomos_accounts::sysusers::read(text).expect(path));
        }
        let accounts =
            atomos_accounts::sysusers::Accounts::resolve(&declarations).expect("one set");
        assert_eq!(accounts.uid("root"), Some(0));
        assert_eq!(accounts.gid("root"), Some(0));
        assert_eq!(accounts.uid("nobody"), Some(65_534));
        assert_eq!(accounts.gid("nobody"), Some(65_534));
        // Each id the systemd recipe fixes is the id its build declared.
        let systemd = recipe("systemd");
        let mut fixed = 0;
        for switch in systemd.build.switches() {
            let atomos_recipe::system::Toggle::Set(name, value) = switch.toggle() else {
                continue;
            };
            let id: u32 = value.as_str().parse().unwrap_or(u32::MAX);
            if let Some(group) = name.as_str().strip_suffix("-gid") {
                assert_eq!(accounts.gid(group), Some(id), "{group}");
                fixed += 1;
            } else if let Some(user) = name.as_str().strip_suffix("-uid") {
                assert_eq!(accounts.uid(user), Some(id), "{user}");
                fixed += 1;
            }
        }
        assert_eq!(
            fixed, 21,
            "basic.conf's groups but root and nobody, the journal's and the resolver's"
        );
        // The two ids the line adds to systemd's own are the ones Q-125
        // derives from their names.
        for (user, id) in [
            ("systemd-journal", accounts.gid("systemd-journal")),
            ("systemd-resolve", accounts.uid("systemd-resolve")),
        ] {
            assert_eq!(
                id,
                Some(atomos_config::accounts::derived(
                    user,
                    atomos_config::accounts::SERVICES
                )),
                "{user}"
            );
        }
        for recipe in recipes().expect("the recipes") {
            for output in recipe.outputs.all() {
                if let Some((owner, group)) = &output.owner {
                    assert!(accounts.uid(owner.as_str()).is_some(), "{owner}");
                    assert!(accounts.gid(group.as_str()).is_some(), "{group}");
                }
            }
        }
    }

    /// Requirement: the base is laid from the recipes' declared outputs as
    /// data, the account databases from the sysusers.d(5) declarations
    /// (brief baselayer). Technique: a worked example over the line's own
    /// recipes. Oracle: the recipes' declarations, and the databases
    /// systemd-sysusers writes from systemd's sysusers.d(5) files.
    #[test]
    fn the_line_s_recipes_lay_their_runtime_outputs_and_the_accounts_they_declare() {
        let recipes = every_kind();
        let trees: Vec<Rootfs> = recipes
            .iter()
            .map(|recipe| destination(recipe, 0o755))
            .collect();
        let built: Vec<Built<'_>> = recipes
            .iter()
            .zip(&trees)
            .map(|(recipe, destination)| Built {
                recipe,
                destination,
            })
            .collect();
        let mut image = Rootfs::new();
        let paths = lay(&mut image, &built, EPOCH).expect("laid");
        let want = declared(&recipes);
        assert_eq!(recipes_part(&image, &want), Ok(want.clone()));
        assert!(want.contains_key("usr/share/openssl/one.h"));
        // An entry laid that nobody declares is found.
        let mut more = Rootfs::new();
        lay(&mut more, &built, EPOCH).expect("laid");
        more.write("/usr/share/stray", b"x", 0o644)
            .expect("written");
        assert_eq!(
            recipes_part(&more, &want),
            Err("/usr/share/stray is laid and declared by nobody".to_owned())
        );
        // The library is data, not a program, whatever the install left.
        assert_eq!(
            image.entry("/usr/lib/libz.so.1").map(|entry| entry.mode),
            Some(0o644)
        );
        assert_eq!(
            image.entry("/usr/bin/openssl").map(|entry| entry.mode),
            Some(0o755)
        );
        // What other recipes build against is not laid.
        for development in [
            "/usr/include/zlib.h",
            "/usr/lib/libz.so",
            "/usr/include/openssl",
        ] {
            assert!(!image.exists(development), "{development}");
        }
        // The accounts are systemd's: its basic.conf is laid as its build
        // installed it, and the databases are written from its files.
        assert_eq!(
            image.read("/usr/lib/sysusers.d/basic.conf"),
            Some(SYSTEMD_SYSUSERS[0].1.as_bytes())
        );
        let passwd =
            String::from_utf8(image.read("/etc/passwd").expect("passwd").to_vec()).expect("text");
        assert_eq!(
            passwd,
            "root:x:0:0:Super User:/root:/bin/sh\n\
             nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n\
             systemd-resolve:x:127:127:systemd Resolver:/:/usr/sbin/nologin\n"
        );
        let group =
            String::from_utf8(image.read("/etc/group").expect("group").to_vec()).expect("text");
        assert!(
            group.starts_with("root:x:0:\nnobody:x:65534:\nadm:x:4:\n"),
            "{group}"
        );
        assert!(group.contains("\nsystemd-journal:x:921:\n"), "{group}");
        assert_eq!(
            image.read("/etc/shadow"),
            Some(
                &b"root:!unprovisioned:20439::::::\nnobody:!*:20439:::::1:\n\
                   systemd-resolve:!*:20439:::::1:\n"[..]
            )
        );
        assert_eq!(image.entry("/etc/shadow").map(|entry| entry.mode), Some(0));
        assert_eq!(image.entry("/etc/gshadow").map(|entry| entry.mode), Some(0));
        assert_eq!(
            image.entry("/etc/group").map(|entry| entry.mode),
            Some(0o644)
        );
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
        assert!(paths.contains(&"usr/lib/libz.so.1".to_owned()));
    }

    /// Requirement: the lay notes the build's record of the base it laid
    /// in the image, as a step that lays a base notes it -- laid from the
    /// recipes, which recipes, and every account and group their
    /// sysusers.d(5) files fix, with its id and the recipe and file that
    /// declare it -- so that what the base fixes is read from the record,
    /// never from the image (the brief recipeaccounts, step 1; the
    /// coordinator's ruling of 2026-12-25; the review's finding 3).
    /// Technique: a worked example over the line's own recipes, systemd's
    /// three files among them. Oracle: those files as sysusers.d(5) reads
    /// them -- a `g` line's group, a `u` line's account and, where no `g`
    /// line names it, its own group at its uid -- and each recipe's own
    /// version.
    #[test]
    fn the_lay_records_the_recipes_and_each_fixed_account_with_its_declaration() {
        let (_, laid) = line_laid();
        let Laid::Recipes(base) = laid else {
            panic!("{laid:?}");
        };
        let recipes = recipes().expect("the line's recipes");
        let versions: BTreeMap<String, String> = recipes
            .iter()
            .map(|recipe| (recipe.name.to_string(), recipe.version.to_string()))
            .collect();
        let laid: BTreeMap<String, String> = (base.recipes.iter())
            .map(|(name, version)| (name.to_string(), version.to_string()))
            .collect();
        assert_eq!(laid, versions);
        let systemd = (recipes.iter())
            .find(|recipe| recipe.name.as_str() == "systemd")
            .expect("the line's systemd");
        let fixed = |id, file: &str| Fixed {
            id,
            recipe: systemd.name.recipe_name().clone(),
            version: systemd.version.recipe_version().clone(),
            file: format!("/usr/lib/sysusers.d/{file}"),
        };
        assert_eq!(
            base.accounts,
            BTreeMap::from([
                ("root".to_owned(), fixed(0, "basic.conf")),
                ("nobody".to_owned(), fixed(65_534, "basic.conf")),
                (
                    "systemd-resolve".to_owned(),
                    fixed(127, "systemd-resolve.conf")
                ),
            ])
        );
        // basic.conf's 21 groups, the journal's, and the resolver's own
        // group, which its `u` line makes at its uid.
        assert_eq!(base.groups.len(), 23, "{:?}", base.groups.keys());
        for (group, id, file) in [
            ("root", 0, "basic.conf"),
            ("nobody", 65_534, "basic.conf"),
            ("kvm", 18, "basic.conf"),
            ("users", 100, "basic.conf"),
            ("systemd-journal", 921, "systemd-journal.conf"),
            ("systemd-resolve", 127, "systemd-resolve.conf"),
        ] {
            assert_eq!(base.groups.get(group), Some(&fixed(id, file)), "{group}");
        }
    }

    /// Requirement: a path two lay is refused naming both -- a recipe and
    /// the line, whose account databases no recipe lays (§11c's one
    /// writer). Technique: error guessing -- a recipe's `/etc/passwd`, then
    /// the line's. Oracle: the refusal said.
    #[test]
    fn a_path_a_recipe_and_the_line_lay_is_refused_naming_both() {
        let recipes = every_kind();
        let placed = || Placed {
            entry: Entry::file("root:x:0:0::/root:/bin/sh\n", 0o644),
            owner: None,
        };
        let mut tree = Tree::new();
        let path = || "etc/passwd".to_owned();
        super::claim(&mut tree, path(), By::Recipe(&recipes[0]), placed()).expect("the first");
        let twice = super::claim(&mut tree, path(), By::Line, placed()).expect_err("a second");
        assert_eq!(
            twice.to_string(),
            format!(
                "/etc/passwd is laid by {} and by the line: a path is laid by one",
                recipes[0].name
            )
        );
    }

    /// Requirement: each name is fixed by the declaration
    /// `systemd-sysusers` makes it by, as the one resolution of the
    /// declarations names it (the review of recipeaccounts, finding 2): a
    /// `g` line's group over a user's own group of that name wherever it
    /// stands, of two files that declare one name alike the first in the
    /// order of names, no group of its own for a user whose id names its
    /// group, and nothing of a file the line itself lays, which lays only
    /// the databases. Technique: error guessing over the order of
    /// declarations, the three forms of a `u` line's id and who lays a
    /// file. Oracle: sysusers.d(5), whose `g` lines are made before its `u`
    /// lines, and the recipe that lays each file.
    #[test]
    fn a_name_is_fixed_by_the_declaration_that_makes_it() {
        let recipes = every_kind();
        let (one, two) = (&recipes[0], &recipes[1]);
        let placed = |text: &str| Placed {
            entry: Entry::file(text, 0o644),
            owner: None,
        };
        let file = |name: &str| format!("usr/lib/sysusers.d/{name}");
        let tree: Tree<'_> = [
            (
                file("a.conf"),
                (
                    By::Recipe(one),
                    placed("u ada 1000\nu bob 1001\nu carl 1002:1000\nu dora 1003:ada\n"),
                ),
            ),
            (
                file("b.conf"),
                (By::Recipe(two), placed("g ada 1000\nu bob 1001\n")),
            ),
            (file("c.conf"), (By::Line, placed("u eve 1004\n"))),
        ]
        .into();
        let (_, base) = super::accounts(&tree).expect("one set");
        let at = |id, recipe: &Recipe, name: &str| Fixed {
            id,
            recipe: recipe.name.recipe_name().clone(),
            version: recipe.version.recipe_version().clone(),
            file: format!("/{}", file(name)),
        };
        assert_eq!(base.accounts["ada"], at(1000, one, "a.conf"));
        assert_eq!(base.accounts["bob"], at(1001, one, "a.conf"));
        assert_eq!(base.groups["ada"], at(1000, two, "b.conf"));
        assert_eq!(base.groups["bob"], at(1001, one, "a.conf"));
        // A user whose id names its group, by number or by name, makes
        // none of its own.
        assert_eq!(base.accounts["carl"], at(1002, one, "a.conf"));
        assert_eq!(base.accounts["dora"], at(1003, one, "a.conf"));
        assert_eq!(
            base.groups.keys().collect::<Vec<_>>(),
            ["ada", "bob"],
            "{:?}",
            base.groups
        );
        assert_eq!(
            base.accounts.keys().collect::<Vec<_>>(),
            ["ada", "bob", "carl", "dora"],
            "the line's own file declares nothing"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: the laid tree equals the recipes' declared outputs,
        /// and two lays of the same inputs are bit for bit the same, in
        /// whatever order the recipes come (brief baselayer, "two builds
        /// bit-identical", the lay's part: the whole image's is M24.19's;
        /// §13). Technique: property over the modes the
        /// release's install leaves and the recipes' order; metamorphic
        /// (order). Oracle: the declarations, and the first lay's packed
        /// filesystem tree.
        #[test]
        fn the_laid_tree_is_the_declared_outputs_whatever_the_install_left_and_the_order(
            mode in prop::sample::select(vec![0o600_u32, 0o644, 0o664, 0o700, 0o755, 0o777]),
            order in prop::collection::vec(any::<u64>(), 1..64),
        ) {
            let recipes = every_kind();
            let trees: Vec<Rootfs> =
                recipes.iter().map(|recipe| destination(recipe, mode)).collect();
            let built: Vec<Built<'_>> = recipes
                .iter()
                .zip(&trees)
                .map(|(recipe, destination)| Built { recipe, destination })
                .collect();
            let first = laid(&built).expect("laid");
            let want = declared(&recipes);
            prop_assert_eq!(recipes_part(&first, &want), Ok(want.clone()));
            // Every recipe given a random key, the order its keys sort in.
            let mut keyed: Vec<(u64, Built<'_>)> = built
                .iter()
                .enumerate()
                .map(|(at, each)| (order[at % order.len()], *each))
                .collect();
            keyed.sort_by_key(|(key, _)| *key);
            let shuffled: Vec<Built<'_>> = keyed.into_iter().map(|(_, each)| each).collect();
            let second = laid(&shuffled).expect("laid again");
            prop_assert_eq!(first.entries(), second.entries());
            let packed = |image: &Rootfs| {
                let tree = crate::bootstrap::tree(image, 0).expect("a tree");
                let mut bytes = std::io::Cursor::new(Vec::new());
                atomos_image::squashfs::write(&tree, &mut bytes, &atomos_image::squashfs::Zstd::default())
                    .expect("packed");
                bytes.into_inner()
            };
            prop_assert_eq!(packed(&first), packed(&second));
        }
    }

    /// Requirement: what a build installed is held to its recipe before
    /// anything is laid (the plan's outputs: "what an action's result is
    /// held to"). Technique: one case per refusal. Oracle: the recipe's
    /// declaration.
    #[test]
    fn a_destination_that_is_not_what_its_recipe_declares_is_refused() {
        let zlib = recipe("zlib-rs");
        let refused = |destination: &Rootfs| {
            laid(&[Built {
                recipe: &zlib,
                destination,
            }])
            .expect_err("refused")
            .to_string()
        };
        let mut more = destination(&zlib, 0o644);
        more.write("/usr/share/doc/zlib/README", b"x", 0o644)
            .expect("written");
        assert_eq!(
            refused(&more),
            "zlib-rs: its build installed /usr/share, which the recipe does not declare"
        );
        let mut less = destination(&zlib, 0o644);
        less.remove("/usr/include/zconf.h").expect("removed");
        assert_eq!(
            refused(&less),
            "zlib-rs: the recipe declares /usr/include/zconf.h, which its build did not install"
        );
        let mut linked = destination(&zlib, 0o644);
        linked.remove("/usr/lib/libz.so.1").expect("removed");
        linked
            .link("/usr/lib/libz.so.1", "libz.so.1.3")
            .expect("linked");
        assert_eq!(
            refused(&linked),
            "zlib-rs: the recipe declares /usr/lib/libz.so.1 a file, and its build installed a link"
        );
        let mut elsewhere = destination(&zlib, 0o644);
        elsewhere
            .link("/usr/lib/libz.so", "libz.so.1.3")
            .expect("linked");
        assert_eq!(
            refused(&elsewhere),
            "zlib-rs: the recipe declares the link /usr/lib/libz.so to libz.so.1, and its build \
             made it to libz.so.1.3"
        );
        let mut filed = destination(&zlib, 0o644);
        filed.remove("/usr/lib/libz.so").expect("removed");
        filed
            .write("/usr/lib/libz.so", b"x", 0o644)
            .expect("written");
        assert!(refused(&filed).contains("declares /usr/lib/libz.so a link"));
        let mut directory = destination(&zlib, 0o644);
        directory.remove("/usr/include/zlib.h").expect("removed");
        directory
            .put("/usr/include/zlib.h", Entry::directory(0o755))
            .expect("made");
        assert!(refused(&directory).ends_with("a file, and its build installed a directory"));
        let mut hard = destination(&zlib, 0o644);
        hard.remove("/usr/include/zconf.h").expect("removed");
        hard.put(
            "/usr/include/zconf.h",
            Entry {
                content: Content::HardLink("usr/include/zlib.h".to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        )
        .expect("linked");
        assert!(refused(&hard).ends_with("a file, and its build installed a hard link"));
        let openssl = recipe("openssl");
        let mut whole = destination(&openssl, 0o644);
        whole
            .write("/usr/include/openssl/secret.h", b"x", 0o600)
            .expect("written");
        assert_eq!(
            laid(&[Built {
                recipe: &openssl,
                destination: &whole,
            }])
            .expect_err("refused")
            .to_string(),
            "openssl: /usr/include/openssl/secret.h is installed with mode 0600 below a directory \
             installed whole, whose files are 0644 or 0755: it is declared as a file of its own"
        );
        let mut made = destination(&openssl, 0o644);
        made.remove("/usr/include/openssl").expect("removed");
        made.write("/usr/include/openssl", b"x", 0o644)
            .expect("written");
        assert!(
            laid(&[Built {
                recipe: &openssl,
                destination: &made,
            }])
            .expect_err("refused")
            .to_string()
            .contains("declares /usr/include/openssl a directory, and its build installed a file")
        );
    }

    /// Requirement: a file declared to open no libraries is held to what
    /// the build made of it, so that giac's library, whose loading of
    /// shared objects is off by its build's switch alone, is refused where
    /// the switch went; and a program the recipe does not declare,
    /// `KhiCAS`'s (off by `--disable-khicas`), is refused (the
    /// coordinator's ruling of 2026-12-31 on giac's -1 to -7: "red if a
    /// flag goes"). Technique: fault injection -- giac's destination as
    /// declared, its library taking `dlopen`, taking `dlmopen`, no object,
    /// and `/usr/bin/khicas` installed. Oracle: `dlopen(3)`, `dlmopen` the
    /// other entry that loads a library; the recipe's declaration.
    #[test]
    fn a_file_declared_to_open_no_libraries_is_refused_where_it_does() {
        let giac = recipe("giac");
        let held = |destination: &Rootfs| {
            super::hold(&Built {
                recipe: &giac,
                destination,
            })
            .map_err(|refused| atomos_error::said(&refused))
        };
        assert_eq!(held(&destination(&giac, 0o644)), Ok(()));
        let path = "/usr/lib/libgiac.so.0.0.0";
        let with = |bytes: &[u8]| {
            let mut made = destination(&giac, 0o644);
            made.remove(path).expect("removed");
            made.write(path, bytes, 0o755).expect("written");
            held(&made)
        };
        assert_eq!(with(&library(path, &["memcpy"])), Ok(()));
        for opening in ["dlopen", "dlmopen"] {
            assert_eq!(
                with(&library(path, &["memcpy", opening])),
                Err(
                    "giac: /usr/lib/libgiac.so.0.0.0 is declared to open no libraries (decision \
                     0204), and its build made it take dlopen or dlmopen from another object"
                        .to_owned()
                ),
                "{opening}"
            );
        }
        assert!(matches!(
            with(b"no object"),
            Err(said) if said.starts_with(
                "giac: /usr/lib/libgiac.so.0.0.0 is declared to open no libraries, and what its \
                 build installed there is no object whose symbols can be read"
            )
        ));
        let mut khicas = destination(&giac, 0o644);
        khicas
            .write("/usr/bin/khicas", b"khicas", 0o755)
            .expect("written");
        assert_eq!(
            held(&khicas),
            Err(
                "giac: its build installed /usr/bin/khicas, which the recipe does not declare"
                    .to_owned()
            )
        );
    }

    /// Requirement: a directory installed whole is laid with what the build
    /// put in it, its files' modes kept, its directories 0755. Technique: a
    /// worked example. Oracle: outputs.rs's `Kind::Directory`.
    #[test]
    fn a_directory_installed_whole_is_laid_with_its_contents() {
        let mut openssl = recipe("openssl");
        openssl
            .outputs
            .runtime
            .push(output("directory: /usr/share/openssl\n"));
        let mut tree = destination(&openssl, 0o644);
        tree.put("/usr/share/openssl/misc", Entry::directory(0o700))
            .expect("made");
        tree.write("/usr/share/openssl/misc/tsget", b"x", 0o755)
            .expect("written");
        tree.link("/usr/share/openssl/misc/latest", "tsget")
            .expect("linked");
        let systemd = recipe("systemd");
        let systemd_tree = destination(&systemd, 0o644);
        let image = laid(&[
            Built {
                recipe: &openssl,
                destination: &tree,
            },
            Built {
                recipe: &systemd,
                destination: &systemd_tree,
            },
        ])
        .expect("laid");
        let mode = |path: &str| image.entry(path).map(|entry| entry.mode);
        assert_eq!(mode("/usr/share/openssl"), Some(0o755));
        assert_eq!(mode("/usr/share/openssl/misc"), Some(0o755));
        assert_eq!(mode("/usr/share/openssl/misc/tsget"), Some(0o755));
        assert_eq!(mode("/usr/share/openssl/one.h"), Some(0o644));
        assert_eq!(
            image
                .entry("/usr/share/openssl/misc/latest")
                .map(|entry| &entry.content),
            Some(&Content::Symlink("tsget".to_owned()))
        );
        let mut hard = destination(&openssl, 0o644);
        hard.put(
            "/usr/share/openssl/two.h",
            Entry {
                content: Content::HardLink("usr/share/openssl/one.h".to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        )
        .expect("linked");
        assert_eq!(
            laid(&[Built {
                recipe: &openssl,
                destination: &hard,
            }])
            .expect_err("refused")
            .to_string(),
            "openssl: its build installed /usr/share/openssl/two.h as a second name of a file, \
             and a recipe declares no hard link"
        );
    }

    /// Requirement: which declaration a path is laid by never depends on
    /// the order of a recipe's lines, and nothing the build gives a file
    /// beyond what is declared reaches the image (review of baselayer, 1
    /// and 10). Technique: one case per overlap and per undeclarable
    /// property. Oracle: the refusal names the path.
    #[test]
    fn a_recipe_that_declares_a_path_twice_or_more_than_it_can_is_refused() {
        let refused = |recipe: &Recipe, tree: &Rootfs| {
            laid(&[Built {
                recipe,
                destination: tree,
            }])
            .expect_err("refused")
            .to_string()
        };
        let mut twice = recipe("zlib-rs");
        twice.outputs.runtime.push(output(
            "file: /usr/lib/libz.so.1\nmode: \"0755\"\nfrom: again\n",
        ));
        let tree = destination(&recipe("zlib-rs"), 0o644);
        assert_eq!(
            refused(&twice, &tree),
            "zlib-rs: /usr/lib/libz.so.1 is declared twice"
        );
        let mut both = recipe("zlib-rs");
        both.outputs.runtime.push(output(
            "file: /usr/include/zlib.h\nmode: \"0644\"\nfrom: include/zlib.h\n",
        ));
        assert_eq!(
            refused(&both, &tree),
            "zlib-rs: /usr/include/zlib.h is declared twice"
        );
        let mut within = recipe("openssl");
        within
            .outputs
            .development
            .push(output("file: /usr/include/openssl/one.h\nmode: \"0600\"\n"));
        let tree = destination(&recipe("openssl"), 0o644);
        assert_eq!(
            refused(&within, &tree),
            "openssl: /usr/include/openssl/one.h is declared twice, once below \
             /usr/include/openssl, installed whole"
        );
        let zlib = recipe("zlib-rs");
        let mut attributed = destination(&zlib, 0o644);
        attributed
            .put(
                "/usr/lib/libz.so.1",
                Entry::file(b"x".to_vec(), 0o644).with_xattr("security.capability", vec![1]),
            )
            .expect("written");
        assert!(
            refused(&zlib, &attributed)
                .starts_with("zlib-rs: its build gave /usr/lib/libz.so.1 an extended attribute")
        );
        let mut owned = zlib.clone();
        if let Some(link) = owned.outputs.development.first_mut() {
            *link = output("link: /usr/lib/libz.so\ntarget: libz.so.1\nowner: root\ngroup: tty\n");
        }
        assert_eq!(
            refused(&owned, &destination(&zlib, 0o644)),
            "zlib-rs: the link /usr/lib/libz.so is declared with an owner: a link is root's"
        );
    }

    /// Requirement: what a recipe leaves out is installed by its build and
    /// never laid, with all below it, below a directory installed whole
    /// too; systemd's factory `pam.d` and `nsswitch.conf` are never laid,
    /// so that `systemd-tmpfiles` has nothing to copy into an empty `/etc`
    /// (the coordinator's ruling of 2026-12-25 on systemdrecipe's review,
    /// decision 2). Technique: a worked example over the line's systemd
    /// recipe; one case per refusal -- a path left out the build did not
    /// install, one declared as well. Oracle: the recipe's declaration, and
    /// v263's install (the factory files, the daemons below
    /// `/usr/lib/systemd`).
    #[test]
    fn what_a_recipe_leaves_out_is_held_and_never_laid() {
        let systemd = recipe("systemd");
        let left: Vec<String> = systemd
            .outputs
            .left_out
            .iter()
            .map(|left| left.path.to_string())
            .collect();
        for path in [
            "/usr/share/factory/etc/pam.d",
            "/usr/share/factory/etc/nsswitch.conf",
            "/usr/lib/systemd/systemd-mountfsd",
            "/usr/lib/systemd/systemd-nsresourced",
        ] {
            assert!(left.contains(&path.to_owned()), "{path}");
        }
        let mut tree = destination(&systemd, 0o644);
        tree.remove("/usr/share/factory/etc/pam.d")
            .expect("removed");
        tree.put("/usr/share/factory/etc/pam.d", Entry::directory(0o755))
            .expect("made");
        tree.write(
            "/usr/share/factory/etc/pam.d/other",
            b"auth include system-auth\n",
            0o644,
        )
        .expect("written");
        let built = [Built {
            recipe: &systemd,
            destination: &tree,
        }];
        let image = laid(&built).expect("laid");
        for path in left
            .iter()
            .map(String::as_str)
            .chain(["/usr/share/factory/etc/pam.d/other"])
        {
            assert!(!image.exists(path), "{path}");
        }
        assert!(image.exists("/usr/lib/systemd/one.h"));
        assert!(image.exists("/usr/share/factory/etc/locale.conf"));
        // A path left out the build did not install.
        let mut less = destination(&systemd, 0o644);
        less.remove("/usr/share/factory/etc/nsswitch.conf")
            .expect("removed");
        assert_eq!(
            laid(&[Built {
                recipe: &systemd,
                destination: &less,
            }])
            .expect_err("refused")
            .to_string(),
            "systemd: the recipe declares /usr/share/factory/etc/nsswitch.conf, which its build \
             did not install"
        );
        // A path declared and left out, or declared below one.
        let mut both = systemd.clone();
        both.outputs.runtime.push(output(
            "file: /usr/share/factory/etc/pam.d/other\nmode: \"0644\"\n",
        ));
        // Refused before the tree is read: the systemd tree does.
        let tree = destination(&systemd, 0o644);
        assert_eq!(
            laid(&[Built {
                recipe: &both,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string(),
            "systemd: /usr/share/factory/etc/pam.d/other is declared and left out \
             (/usr/share/factory/etc/pam.d): a path is laid or left out, never both"
        );
    }

    /// Requirement: a unit a recipe installs where systemd reads is laid
    /// as the root's unpacking lays a package's, since the tree's writers
    /// keep systemd's directories to the unit builder (`Rootfs::admits`):
    /// with the bytes and the mode its build installed. Technique:
    /// partition -- a unit in the directory the systemd recipe installs
    /// whole, `/usr/lib/systemd`, beside its other files. Oracle: the
    /// unit's file as the build installed it.
    #[test]
    fn a_unit_a_recipe_installs_is_laid_where_systemd_reads_it() {
        let systemd = recipe("systemd");
        let unit = "/usr/lib/systemd/system/atomos-laid.service";
        let mut tree = destination(&systemd, 0o644);
        tree.write(unit, b"[Unit]\n", 0o644).expect("written");
        let image = laid(&[Built {
            recipe: &systemd,
            destination: &tree,
        }])
        .expect("laid");
        assert_eq!(
            image.entries().get(&unit[1..]),
            Some(&Entry::file(b"[Unit]\n".to_vec(), 0o644))
        );
        assert!(image.exists("/usr/lib/systemd/one.h"));
    }

    /// Requirement: no base lays mountfsd or nsresourced before atomos's
    /// authority answers their actions for the session in front alone
    /// (the coordinator's ruling of 2026-12-25 on systemdrecipe's review,
    /// decision 3). Technique: error guessing -- the systemd recipe with
    /// mountfsd no longer left out. Oracle: v263's install below
    /// `/usr/lib/systemd`.
    #[test]
    fn a_base_that_lays_mountfsd_or_nsresourced_is_refused() {
        let systemd = recipe("systemd");
        let mut answered = systemd.clone();
        answered
            .outputs
            .left_out
            .retain(|left| !left.path.to_string().contains("mountfsd"));
        let mut tree = destination(&answered, 0o644);
        tree.write("/usr/lib/systemd/systemd-mountfsd", b"x", 0o755)
            .expect("written");
        tree.write("/usr/lib/systemd/systemd-mountwork", b"x", 0o755)
            .expect("written");
        tree.write(
            "/usr/lib/systemd/system/systemd-mountfsd.service",
            b"x",
            0o644,
        )
        .expect("written");
        tree.write(
            "/usr/lib/systemd/system/systemd-mountfsd.socket",
            b"x",
            0o644,
        )
        .expect("written");
        assert!(
            laid(&[Built {
                recipe: &answered,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string()
            .starts_with(
                "systemd: /usr/lib/systemd/systemd-mountfsd is laid, a daemon whose actions every \
                 local user is allowed while no authority answers them"
            )
        );
    }

    /// Requirement: every base has root 0 and nobody 65534 -- a base
    /// composed without systemd's recipe, whose `basic.conf` declares them,
    /// is refused rather than laid with an empty `/etc/passwd` (review of
    /// systemdrecipe, 5). Technique: error guessing -- a base of zlib-rs
    /// alone, and one whose declarations give root another id. Oracle: the
    /// two fixed ids.
    #[test]
    fn a_base_without_root_and_nobody_at_their_ids_is_refused() {
        let zlib = recipe("zlib-rs");
        let tree = destination(&zlib, 0o644);
        assert_eq!(
            laid(&[Built {
                recipe: &zlib,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string(),
            "the base declares no root with the user and group id 0: every base has root 0 and \
             nobody 65534, which systemd's basic.conf declares"
        );
        let mut rooted = zlib.clone();
        rooted.outputs.runtime.push(output(
            "file: /usr/lib/sysusers.d/basic.conf\nmode: \"0644\"\nfrom: basic.conf\n",
        ));
        let mut tree = destination(&rooted, 0o644);
        tree.write("/usr/lib/sysusers.d/basic.conf", b"u root 0\n", 0o644)
            .expect("written");
        assert_eq!(
            laid(&[Built {
                recipe: &rooted,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string(),
            "the base declares no nobody with the user and group id 65534: every base has root 0 \
             and nobody 65534, which systemd's basic.conf declares"
        );
    }

    /// Requirement: owners are the accounts the base declares, by name, and
    /// a recipe's own sysusers.d(5) file declares accounts beside
    /// systemd's (brief baselayer: "accounts from sysusers files"). Technique:
    /// partitioning: a declared owner, an undeclared one, a file that is
    /// no declaration, declarations that conflict. Oracle: sysusers.d(5).
    #[test]
    fn owners_are_resolved_through_the_accounts_the_base_declares() {
        let mut zlib = recipe("zlib-rs");
        zlib.outputs.runtime.push(output(
            "file: /usr/lib/sysusers.d/zlib.conf\nmode: \"0644\"\nfrom: zlib.conf\n",
        ));
        zlib.outputs.runtime.push(output(
            "file: /var/lib/zlib/state\nmode: \"0640\"\nfrom: state\nowner: zlib\ngroup: tty\n",
        ));
        let with = |declared: &[u8]| {
            let mut tree = destination(&zlib, 0o644);
            tree.write("/usr/lib/sysusers.d/zlib.conf", declared, 0o644)
                .expect("written");
            tree
        };
        // The group `tty` is systemd's, whose files the base lays too.
        let systemd = recipe("systemd");
        let systemd_tree = destination(&systemd, 0o644);
        let with_systemd = |recipe: &Recipe, tree: &Rootfs| {
            laid(&[
                Built {
                    recipe,
                    destination: tree,
                },
                Built {
                    recipe: &systemd,
                    destination: &systemd_tree,
                },
            ])
        };
        let tree = with(b"u zlib 200 \"Compression\" /var/lib/zlib\n");
        let image = with_systemd(&zlib, &tree).expect("laid");
        assert_eq!(
            image
                .entry("/var/lib/zlib/state")
                .map(|entry| (entry.owner, entry.mode)),
            Some((Owner::user(200, 5), 0o640))
        );
        let passwd = image.read("/etc/passwd").expect("passwd");
        assert!(passwd.ends_with(b"zlib:x:200:200:Compression:/var/lib/zlib:/usr/sbin/nologin\n"));
        let refused = |declared: &[u8]| {
            let tree = with(declared);
            let error = with_systemd(&zlib, &tree).expect_err("refused");
            atomos_error::said(&error)
        };
        assert!(refused(b"u other 200\n").starts_with(
            "zlib-rs: /var/lib/zlib/state belongs to zlib, which no sysusers.d(5) file of \
                 the base declares"
        ));
        assert!(refused(b"u zlib -\n").starts_with("/usr/lib/sysusers.d/zlib.conf"));
        assert!(refused(b"u zlib 0\n").starts_with("the base's accounts"));
        assert_eq!(
            refused(b"u zlib 200 \xff\n"),
            "/usr/lib/sysusers.d/zlib.conf is a sysusers.d(5) file that is no UTF-8 text"
        );
        // What systemd does not read is laid and not read: a name without
        // `.conf`, a file in a directory below.
        let mut beside = zlib.clone();
        beside.outputs.runtime.push(output(
            "file: /usr/lib/sysusers.d/README\nmode: \"0644\"\nfrom: README\n",
        ));
        beside.outputs.runtime.push(output(
            "file: /usr/lib/sysusers.d/old/zlib.conf\nmode: \"0644\"\nfrom: old.conf\n",
        ));
        let mut tree = with(b"u zlib 200\n");
        tree.write("/usr/lib/sysusers.d/README", b"u zlib -\n", 0o644)
            .expect("written");
        tree.write("/usr/lib/sysusers.d/old/zlib.conf", b"u zlib -\n", 0o644)
            .expect("written");
        let image = with_systemd(&beside, &tree).expect("laid");
        assert!(image.exists("/usr/lib/sysusers.d/README"));
        let mut masking = zlib.clone();
        masking.outputs.runtime.push(output(
            "link: /usr/lib/sysusers.d/mask.conf\ntarget: /dev/null\n",
        ));
        let mut tree = with(b"u zlib 200\n");
        tree.link("/usr/lib/sysusers.d/mask.conf", "/dev/null")
            .expect("linked");
        assert_eq!(
            with_systemd(&masking, &tree)
                .expect_err("refused")
                .to_string(),
            "/usr/lib/sysusers.d/mask.conf is a sysusers.d(5) name laid as a link or a \
             directory: the base lays each declaration as a file, never a mask or a second name"
        );
        let mut groupless = zlib.clone();
        if let Some(last) = groupless.outputs.runtime.last_mut() {
            *last = output(
                "file: /var/lib/zlib/state\nmode: \"0640\"\nfrom: state\nowner: zlib\ngroup: none\n",
            );
        }
        let tree = with(b"u zlib 200\n");
        assert!(
            with_systemd(&groupless, &tree)
                .expect_err("refused")
                .to_string()
                .ends_with("belongs to none, which no sysusers.d(5) file of the base declares")
        );
    }

    /// Requirement: a path is laid by one recipe, or by the line; no lay
    /// decides between two (decision 0300 point 13: one base, never two
    /// mixed). Technique: error guessing: the same recipe twice, a recipe
    /// that installs systemd's `basic.conf`, a lay into an image that holds what
    /// is laid. Oracle: the refusal names both.
    #[test]
    fn a_path_two_lay_is_refused_naming_both() {
        let zlib = recipe("zlib-rs");
        let tree = destination(&zlib, 0o644);
        let twice = Built {
            recipe: &zlib,
            destination: &tree,
        };
        assert_eq!(
            laid(&[twice, twice]).expect_err("refused").to_string(),
            "/usr/lib/libz.so.1 is laid by zlib-rs and by zlib-rs: a path is laid by one"
        );
        let mut taking = zlib.clone();
        taking.outputs.runtime.push(output(
            "file: /usr/lib/sysusers.d/basic.conf\nmode: \"0644\"\nfrom: basic.conf\n",
        ));
        let tree = destination(&taking, 0o644);
        let systemd = recipe("systemd");
        let systemd_tree = destination(&systemd, 0o644);
        assert_eq!(
            laid(&[
                Built {
                    recipe: &taking,
                    destination: &tree,
                },
                Built {
                    recipe: &systemd,
                    destination: &systemd_tree,
                },
            ])
            .expect_err("refused")
            .to_string(),
            "/usr/lib/sysusers.d/basic.conf is laid by systemd and by zlib-rs: a path is laid by one"
        );
        let mut image = Rootfs::new();
        image
            .write("/etc/debian_version", b"13\n", 0o644)
            .expect("written");
        let tree = destination(&zlib, 0o644);
        let built = [Built {
            recipe: &zlib,
            destination: &tree,
        }];
        assert_eq!(
            lay(&mut image, &built, EPOCH)
                .expect_err("refused")
                .to_string(),
            "the image holds 2 paths already: layer zero is laid into an empty image, never \
             over another base"
        );
        // A path below another recipe's file: each recipe's own tree holds,
        // and the image cannot.
        let mut below = recipe("openssl");
        below
            .outputs
            .runtime
            .push(output("file: /usr/lib/libz.so.1/inner\nmode: \"0644\"\n"));
        let below_tree = destination(&below, 0o644);
        let error = laid(&[
            Built {
                recipe: &zlib,
                destination: &tree,
            },
            Built {
                recipe: &below,
                destination: &below_tree,
            },
            Built {
                recipe: &systemd,
                destination: &systemd_tree,
            },
        ])
        .expect_err("refused");
        assert!(
            matches!(&error, Error::Unlaid { path, .. } if path == "usr/lib/libz.so.1/inner"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(atomos_error::said(&error).starts_with("/usr/lib/libz.so.1/inner"));
    }

    /// Requirement: the base's accounts are what systemd-sysusers reads,
    /// and it reads them from /usr/lib/sysusers.d alone (review of
    /// baselayer, 2). Technique: one case per other place. Oracle:
    /// sysusers.d(5)'s list of directories.
    #[test]
    fn a_sysusers_file_elsewhere_than_usr_lib_is_refused() {
        for place in [
            "/etc/sysusers.d",
            "/run/sysusers.d",
            "/usr/local/lib/sysusers.d",
        ] {
            let mut zlib = recipe("zlib-rs");
            zlib.outputs.runtime.push(output(&format!(
                "file: {place}/basic.conf\nmode: \"0644\"\nfrom: basic.conf\n"
            )));
            let mut tree = destination(&zlib, 0o644);
            tree.write(&format!("{place}/basic.conf"), b"u root 0\n", 0o644)
                .expect("written");
            assert_eq!(
                laid(&[Built {
                    recipe: &zlib,
                    destination: &tree,
                }])
                .expect_err("refused")
                .to_string(),
                format!(
                    "{place}/basic.conf is a sysusers.d(5) file outside /usr/lib/sysusers.d: the \
                     base declares its accounts there alone, where nothing overrides them"
                )
            );
        }
    }

    /// The base laid from systemd's sysusers.d(5) files and `declared`, the file a
    /// recipe installs as `/usr/lib/sysusers.d/zlib.conf`, held to what
    /// `systemd-sysusers --root` writes from the same two files into an
    /// empty tree with `SOURCE_DATE_EPOCH` the image's date: each of the
    /// four databases, its text and its mode.
    fn as_systemd_sysusers_writes(declared: &str) -> Result<(), TestCaseError> {
        let mut zlib = recipe("zlib-rs");
        zlib.outputs.runtime.push(output(
            "file: /usr/lib/sysusers.d/zlib.conf\nmode: \"0644\"\nfrom: zlib.conf\n",
        ));
        let mut tree = destination(&zlib, 0o644);
        tree.write("/usr/lib/sysusers.d/zlib.conf", declared.as_bytes(), 0o644)
            .expect("written");
        let systemd = recipe("systemd");
        let systemd_tree = destination(&systemd, 0o644);
        let image = laid(&[
            Built {
                recipe: &zlib,
                destination: &tree,
            },
            Built {
                recipe: &systemd,
                destination: &systemd_tree,
            },
        ])
        .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        let root = tempfile::tempdir().expect("a directory");
        let configuration = root.path().join("sysusers.d");
        std::fs::create_dir_all(root.path().join("tree/etc")).expect("made");
        std::fs::create_dir_all(&configuration).expect("made");
        let mut command = atomos_testkit::run::command("systemd-sysusers");
        command.arg(format!("--root={}", root.path().join("tree").display()));
        // In the order of their names, as systemd reads one directory.
        for (path, text) in SYSTEMD_SYSUSERS {
            let name = path.rsplit('/').next().expect("a name");
            std::fs::write(configuration.join(name), text).expect("written");
            command.arg(configuration.join(name));
        }
        std::fs::write(configuration.join("zlib.conf"), declared).expect("written");
        let ran = command
            .arg(configuration.join("zlib.conf"))
            .env("SOURCE_DATE_EPOCH", EPOCH.to_string())
            .output()
            .expect("systemd-sysusers ran");
        prop_assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        for file in ["passwd", "group", "shadow", "gshadow"] {
            let path = root.path().join("tree/etc").join(file);
            // The shadow files are written readable by root alone: their
            // mode is held, then opened to this test's own user.
            let mode = std::fs::metadata(&path).expect(file).permissions().mode() & 0o7777;
            prop_assert_eq!(
                image.entry(&format!("/etc/{file}")).map(|entry| entry.mode),
                Some(mode),
                "{}",
                file
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the test opens a file its own sysusers run wrote"
            )]
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("opened");
            let written = std::fs::read(&path).expect(file);
            prop_assert_eq!(
                image
                    .read(&format!("/etc/{file}"))
                    .map(String::from_utf8_lossy),
                Some(String::from_utf8_lossy(&written)),
                "{}\n{}",
                file,
                declared
            );
        }
        Ok(())
    }

    /// Requirement: the image's `/etc/passwd`, `/etc/group`, `/etc/shadow`
    /// and `/etc/gshadow` are what `systemd-sysusers --root` writes from
    /// the base's sysusers.d(5) files (brief baselayer). Technique:
    /// differential, systemd's files and a recipe's file with a locked
    /// user, a quoted GECOS, a membership and an own group. Oracle:
    /// systemd-sysusers into an empty tree, `SOURCE_DATE_EPOCH` the
    /// image's date.
    #[test]
    #[ignore = "an oracle: needs systemd-sysusers, and the mechanism stage runs it"]
    fn the_account_databases_are_what_systemd_sysusers_writes_from_the_base() {
        as_systemd_sysusers_writes(
            "u! zlib 200 \"Compression, \\\"quoted\\\"\" /var/lib/zlib\n\
             u helper 201:tty - - /usr/bin/false\nm helper wheel\nm zlib wheel\n\
             m root users\n",
        )
        .expect("as systemd-sysusers writes");
    }

    /// One user a generated file declares: its primary group (0 its own,
    /// 1 a group's id, 2 a group's name), whether it is locked, and
    /// whether it sets its GECOS, home and shell.
    type Declared = (u8, bool, bool, bool, bool);

    /// The file of `groups` `g` lines, `users` and `members` memberships,
    /// its lines in the order of `order`'s keys: a `g` line may come after
    /// the user that names it, an `m` line before the user or the group it
    /// joins.
    fn declaration_file(
        groups: usize,
        users: &[Declared],
        members: &[(usize, usize)],
        order: &[u64],
    ) -> String {
        let group = |at: usize| {
            (
                format!("group{at}"),
                200 + 7 * u32::try_from(at).expect("few"),
            )
        };
        let mut lines: Vec<String> = (0..groups)
            .map(|at| {
                let (name, gid) = group(at);
                format!("g {name} {gid}")
            })
            .collect();
        // Members join a declared group, one of the table's, or a user's
        // own group; the table's root joins as well.
        let mut joined: Vec<String> = (0..groups).map(|at| group(at).0).collect();
        joined.extend(["wheel".to_owned(), "users".to_owned()]);
        let mut joining = vec!["root".to_owned()];
        for (at, &(primary, locked, gecos, home, shell)) in users.iter().enumerate() {
            let name = format!("user{at}");
            let uid = 300 + 11 * u32::try_from(at).expect("few");
            let (chosen, gid) = group(at % groups.max(1));
            let primary = match (primary, groups) {
                (0, _) => {
                    joined.push(name.clone());
                    String::new()
                }
                (1, 0) => ":100".to_owned(),
                (1, _) => format!(":{gid}"),
                (_, 0) => ":users".to_owned(),
                (_, _) => format!(":{chosen}"),
            };
            let field = |set: bool, value: &str| {
                if set {
                    value.to_owned()
                } else {
                    "-".to_owned()
                }
            };
            lines.push(format!(
                "u{} {name} {uid}{primary} {} {} {}",
                if locked { "!" } else { "" },
                field(gecos, &format!("\"User {at}\"")),
                field(home, &format!("/var/lib/{name}")),
                field(shell, "/usr/bin/false"),
            ));
            joining.push(name);
        }
        let mut pairs = std::collections::BTreeSet::new();
        for &(user, group) in members {
            let user = &joining[user % joining.len()];
            let group = &joined[group % joined.len()];
            if pairs.insert((user.clone(), group.clone())) {
                lines.push(format!("m {user} {group}"));
            }
        }
        let mut keyed: Vec<(u64, String)> = lines
            .into_iter()
            .enumerate()
            .map(|(at, line)| (order.get(at).copied().unwrap_or_default(), line))
            .collect();
        keyed.sort();
        keyed.into_iter().map(|(_, line)| line + "\n").collect()
    }

    proptest! {
        // Each case starts systemd-sysusers once: 24 hold the oracle stage
        // to about a second and still reach every shape the strategy has
        // (three primaries, locks, fields, memberships, orders).
        #![proptest_config(atomos_testkit::properties::with_cases(24))]

        /// Requirement: the image's account databases are what
        /// `systemd-sysusers --root` writes from the base's sysusers.d(5)
        /// files, whatever they declare (review of baselayer, 2).
        /// Technique: bounded property over generated files: own, numeric
        /// and named primary groups, locked users, set and unset fields,
        /// memberships to declared, the table's and own groups, the lines
        /// in any order. Oracle: systemd-sysusers into an empty tree.
        #[test]
        #[ignore = "an oracle: needs systemd-sysusers, and the mechanism stage runs it"]
        fn the_account_databases_are_what_systemd_sysusers_writes_from_the_base_whatever_is_declared(
            groups in 0_usize..4,
            users in prop::collection::vec(
                (0_u8..3, any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
                1..5,
            ),
            members in prop::collection::vec((0_usize..8, 0_usize..10), 0..8),
            order in prop::collection::vec(any::<u64>(), 24),
        ) {
            as_systemd_sysusers_writes(&declaration_file(groups, &users, &members, &order))?;
        }
    }
}
