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
//! **The root's links are the line's.** No recipe declares the merged
//! layout's links, and without `/lib64` no dynamic program starts: its
//! interpreter is `/lib64/ld-linux-x86-64.so.2`. The lay lays every link
//! of the one table of them ([`atomos_objects::ROOT_LINKS`]: `/bin`,
//! `/sbin`, `/lib`, `/lib64` and `/usr/lib64`, each into the line's one
//! place below `/usr`), and refuses a recipe's path below one, a second
//! spelling of a path below the directory it leads to.
//!
//! **The same inputs lay the same tree.** Recipes are laid in the order of
//! their names, whatever order they are given in, and no path is laid by
//! two of them: a path is one recipe's, or the line's own -- the four
//! account databases and the root's links -- and a second claim on it is
//! refused naming both. Nothing of the machine that builds enters -- no
//! time, no owner the build ran as, no mode its umask made.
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
use atomos_objects::{ROOT_LINKS, RootLink};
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
            "{}: layer zero is laid into an empty image, never over another base",
            OCCUPIED.english_counted(*.0 as u64)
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
        /// A recipe's path below a link of the root: a second spelling of a
        /// path below the directory the link leads to.
        #[error(
            "{recipe}: /{path} is declared below {link}, a link of the root to {directory}: a path \
         is declared where it lies"
        )]
        BelowLink {
            /// The recipe's name.
            recipe: String,
            /// The path, as the tree keys it.
            path: String,
            /// The link, from the root.
            link: &'static str,
            /// The directory it leads to, from the root.
            directory: String,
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
/// installed -- into `image`, with the root's links and the account
/// databases its declarations make dated by `epoch`, the image's
/// `SOURCE_DATE_EPOCH`; note in it the build's record of the base
/// ([`Rootfs::note_base`]): [`Laid::Recipes`], the recipes laid and every
/// account and group their declarations fix. Answers every path laid, in
/// order.
///
/// # Errors
///
/// [`Error`]: a destination that is not what its recipe declares, a path
/// two recipes lay or one lays below a link of the root, mountfsd or
/// nsresourced laid, an owner no account of the base is, declarations that
/// make no one set of accounts or lack root or nobody at their fixed ids,
/// or what the image refuses.
pub fn lay(image: &mut Rootfs, built: &[Built<'_>], epoch: u64) -> Result<Vec<String>, Error> {
    if !image.is_empty() {
        return Err(Error::Occupied(image.len()));
    }
    let mut built: Vec<&Built<'_>> = built.iter().collect();
    built.sort_by(|one, other| one.recipe.name.as_str().cmp(other.recipe.name.as_str()));
    let mut tree = Tree::new();
    for each in &built {
        for (path, placed) in held(each)? {
            let below = |link: &&RootLink| {
                let at = link.path.trim_start_matches('/');
                within(&path, at) && path != at
            };
            if let Some(link) = ROOT_LINKS.iter().find(below) {
                return Err(Error::BelowLink {
                    recipe: each.recipe.name.to_string(),
                    path,
                    link: link.path,
                    directory: link.directory(),
                });
            }
            claim(&mut tree, path, By::Recipe(each.recipe), placed)?;
        }
    }
    // The root's links, the line's own: where the psABI and the merged
    // layout name a path, it is the line's one place.
    for link in &ROOT_LINKS {
        let placed = Placed {
            entry: symlink(link.target),
            owner: None,
        };
        let at = link.path.trim_start_matches('/').to_owned();
        claim(&mut tree, at, By::Line, placed)?;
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
pub(crate) mod tests;
