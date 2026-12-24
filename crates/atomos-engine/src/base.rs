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
//! other recipes build against (`development`) is held and never laid.
//!
//! **Owners are data too.** An output names its owner by the account's
//! name; the ids come from the accounts the laid base declares: the line's
//! fixed table ([`atomos_recipe::line::ACCOUNTS`]) and every sysusers.d(5)
//! file a recipe installs, read in the order of their names as
//! `systemd-sysusers` reads `/usr/lib/sysusers.d/`. From the same
//! declarations the base's `/etc/passwd`, `/etc/group`, `/etc/shadow` and
//! `/etc/gshadow` are written as `systemd-sysusers --root` writes them
//! ([`atomos_accounts::sysusers::Accounts::databases`]), so that a boot with
//! an empty `/etc` makes the same accounts again.
//!
//! **The same inputs lay the same tree.** Recipes are laid in the order of
//! their names, whatever order they are given in, and no path is laid by
//! two of them: a path is one recipe's, or the line's own, and a second
//! claim on it is refused naming both. Nothing of the machine that builds
//! enters -- no time, no owner the build ran as, no mode its umask made.
//!
//! An image is laid either this way or from Debian's packages
//! ([`crate::bootstrap`]); the two are never mixed in one image (decision
//! 0300 point 13, until M24.29 removes the second).

use std::collections::{BTreeMap, BTreeSet};

use atomos_accounts::sysusers::{self, Accounts};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_recipe::Recipe;
use atomos_recipe::line::ACCOUNTS;
use atomos_recipe::outputs::{Kind, Output};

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

/// What a lay refuses.
#[derive(Debug, thiserror::Error)]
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
        "the image holds {0} path(s) already: layer zero is laid into an empty image, never \
         over another base"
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

/// What a lay puts at one path before owners are resolved: the entry, and
/// the account names it belongs to where they are not root's.
struct Laid {
    entry: Entry,
    owner: Option<(String, String)>,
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
    Ok(())
}

/// `built`'s destination held to its recipe's outputs: every runtime
/// output's entries, by path, as they are laid.
fn held(built: &Built<'_>) -> Result<BTreeMap<String, Laid>, Error> {
    let recipe = built.recipe.name.to_string();
    let entries = built.destination.entries();
    let mut declared: BTreeSet<String> = BTreeSet::new();
    let mut wholes: Vec<String> = Vec::new();
    let mut laid = BTreeMap::new();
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
            (Kind::File { mode, .. }, Content::File(bytes)) => {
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
            laid.insert(
                path.clone(),
                Laid {
                    entry,
                    owner: owner.clone(),
                },
            );
        }
        // What is below a directory installed whole is laid with it.
        if matches!(output.kind, Kind::Directory) {
            for (inner, entry) in whole(&recipe, entries, &path)? {
                if runtime.contains(&path) {
                    laid.insert(
                        inner,
                        Laid {
                            entry,
                            owner: owner.clone(),
                        },
                    );
                }
            }
        }
    }
    // Nothing installed that is not declared: a path is declared, below a
    // directory installed whole, or a directory above a declared one.
    let above: BTreeSet<&str> = declared
        .iter()
        .flat_map(|path| path.match_indices('/').map(move |(at, _)| &path[..at]))
        .collect();
    for (path, entry) in entries {
        let covered = declared.contains(path)
            || wholes.iter().any(|whole| {
                path.starts_with(whole.as_str()) && path[whole.len()..].starts_with('/')
            })
            || (above.contains(path.as_str()) && entry.content == Content::Directory);
        if !covered {
            return Err(Error::Undeclared {
                recipe: recipe.clone(),
                path: path.clone(),
            });
        }
    }
    Ok(laid)
}

/// The laid tree: each path, who lays it and what.
type Tree = BTreeMap<String, (String, Laid)>;

/// `path` laid by `by`, which no one else lays.
fn claim(tree: &mut Tree, path: String, by: String, laid: Laid) -> Result<(), Error> {
    if let Some((first, _)) = tree.get(&path) {
        return Err(Error::Twice {
            path,
            first: first.clone(),
            second: by,
        });
    }
    tree.insert(path, (by, laid));
    Ok(())
}

/// The accounts every sysusers.d(5) file of `tree` declares, the files
/// read in the order of their names, as systemd reads one directory: the
/// tree's order, all of them in one.
fn accounts(tree: &Tree) -> Result<Accounts, Error> {
    let mut declarations = Vec::new();
    for (path, (_, laid)) in tree {
        if ELSEWHERE.iter().any(|place| path.starts_with(place)) {
            return Err(Error::Elsewhere { path: path.clone() });
        }
        let Some(name) = path.strip_prefix(SYSUSERS) else {
            continue;
        };
        let conf = std::path::Path::new(name)
            .extension()
            .is_some_and(|extension| extension == "conf");
        if name.contains('/') || !conf {
            continue;
        }
        let Content::File(bytes) = &laid.entry.content else {
            return Err(Error::Unfiled { path: path.clone() });
        };
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Text { path: path.clone() })?;
        declarations.extend(sysusers::read(text).map_err(|why| Error::Declarations {
            path: path.clone(),
            why,
        })?);
    }
    Accounts::resolve(&declarations).map_err(Error::Accounts)
}

/// Lay the base of an image from `built` -- each recipe with what its build
/// installed -- into `image`, with the account databases its declarations
/// make dated by `epoch`, the image's `SOURCE_DATE_EPOCH`; answer every path
/// laid, in order.
///
/// # Errors
///
/// [`Error`]: a destination that is not what its recipe declares, a path
/// two recipes lay, an owner no account of the base is, declarations that
/// make no one set of accounts, or what the image refuses.
pub fn lay(image: &mut Rootfs, built: &[Built<'_>], epoch: u64) -> Result<Vec<String>, Error> {
    if !image.is_empty() {
        return Err(Error::Occupied(image.len()));
    }
    let mut built: Vec<&Built<'_>> = built.iter().collect();
    built.sort_by(|one, other| one.recipe.name.as_str().cmp(other.recipe.name.as_str()));
    let line = "the line".to_owned();
    let mut tree = Tree::new();
    claim(
        &mut tree,
        ACCOUNTS.path.trim_start_matches('/').to_owned(),
        line.clone(),
        Laid {
            entry: Entry::file(ACCOUNTS.text, 0o644),
            owner: None,
        },
    )?;
    for each in &built {
        for (path, laid) in held(each)? {
            claim(&mut tree, path, each.recipe.name.to_string(), laid)?;
        }
    }
    let accounts = accounts(&tree)?;
    for (path, mode, text) in accounts.databases(epoch).files() {
        claim(
            &mut tree,
            path.trim_start_matches('/').to_owned(),
            line.clone(),
            Laid {
                entry: Entry::file(text, mode),
                owner: None,
            },
        )?;
    }
    let mut paths = Vec::with_capacity(tree.len());
    for (path, (by, laid)) in tree {
        let mut entry = laid.entry;
        if let Some((user, group)) = laid.owner {
            let unknown = |account: &str| Error::Owner {
                recipe: by.clone(),
                path: format!("/{path}"),
                account: account.to_owned(),
            };
            let uid = accounts.uid(&user).ok_or_else(|| unknown(&user))?;
            let gid = accounts.gid(&group).ok_or_else(|| unknown(&group))?;
            entry = entry.owned_by(Owner::user(uid, gid));
        }
        let unlaid = |why| Error::Unlaid {
            path: path.clone(),
            why,
        };
        match entry.content {
            Content::Symlink(target) => image.link(&format!("/{path}"), &target),
            _ => image.put(&format!("/{path}"), entry),
        }
        .map_err(unlaid)?;
        paths.push(path);
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
    use atomos_recipe::Recipe;
    use atomos_recipe::line::{ACCOUNTS, recipes};
    use atomos_recipe::outputs::{Kind, Output};
    use proptest::prelude::*;

    use super::{Built, Error, lay};

    /// The image's date the tests lay with: 2025-12-17, day 20439.
    const EPOCH: u64 = 1_766_000_000;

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
    /// the release's install left, which the declaration overrides), and a
    /// directory installed whole holding one header.
    fn destination(recipe: &Recipe, mode: u32) -> Rootfs {
        let mut tree = Rootfs::new();
        for output in recipe.outputs.all() {
            let path = output.path.to_string();
            match &output.kind {
                Kind::File { .. } => tree
                    .put(&path, Entry::file(path.as_bytes(), mode))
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
        tree
    }

    /// `built` laid into an empty image.
    fn laid(built: &[Built<'_>]) -> Result<Rootfs, Error> {
        let mut image = Rootfs::new();
        lay(&mut image, built, EPOCH)?;
        Ok(image)
    }

    /// The line's own files, which no recipe lays.
    const LINE: [&str; 5] = [
        ACCOUNTS.path,
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
    ];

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
                Kind::File { mode, .. } => Entry::file(path.as_bytes(), mode.bits()),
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
    fn every_kind() -> Vec<Recipe> {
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

    /// Requirement: the line's accounts are one set of fixed accounts, and
    /// every owner and group a recipe's output names is one of them (brief
    /// baselayer: "the fixed accounts are one table"). Technique: the
    /// line's own data, every output. Oracle: sysusers.d(5) as
    /// `atomos_accounts::sysusers` reads it.
    #[test]
    fn the_line_s_accounts_are_fixed_and_hold_every_owner_a_recipe_names() {
        let declarations = atomos_accounts::sysusers::read(ACCOUNTS.text).expect("the table");
        let accounts =
            atomos_accounts::sysusers::Accounts::resolve(&declarations).expect("one set");
        assert_eq!(accounts.uid("root"), Some(0));
        assert_eq!(accounts.gid("root"), Some(0));
        assert_eq!(accounts.uid("nobody"), Some(65_534));
        assert_eq!(accounts.gid("nobody"), Some(65_534));
        assert_eq!(accounts.gid("tty"), Some(5));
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
    /// systemd-sysusers writes from the line's table.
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
        assert_eq!(image.read(ACCOUNTS.path), Some(ACCOUNTS.text.as_bytes()));
        let passwd =
            String::from_utf8(image.read("/etc/passwd").expect("passwd").to_vec()).expect("text");
        assert_eq!(
            passwd,
            "root:x:0:0:Super User:/root:/bin/sh\n\
             nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n"
        );
        let group = image.read("/etc/group").expect("group");
        assert!(group.starts_with(b"root:x:0:\nnobody:x:65534:\nadm:x:4:\n"));
        assert_eq!(
            image.read("/etc/shadow"),
            Some(&b"root:!unprovisioned:20439::::::\nnobody:!*:20439:::::1:\n"[..])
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
        let image = laid(&[Built {
            recipe: &openssl,
            destination: &tree,
        }])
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

    /// Requirement: owners are the accounts the base declares, by name, and
    /// a recipe's own sysusers.d(5) file declares accounts beside the
    /// line's (brief baselayer: "accounts from sysusers files"). Technique:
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
        let tree = with(b"u zlib 200 \"Compression\" /var/lib/zlib\n");
        let image = laid(&[Built {
            recipe: &zlib,
            destination: &tree,
        }])
        .expect("laid");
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
            let error = laid(&[Built {
                recipe: &zlib,
                destination: &tree,
            }])
            .expect_err("refused");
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
        let image = laid(&[Built {
            recipe: &beside,
            destination: &tree,
        }])
        .expect("laid");
        assert!(image.exists("/usr/lib/sysusers.d/README"));
        let mut masking = zlib.clone();
        masking.outputs.runtime.push(output(
            "link: /usr/lib/sysusers.d/mask.conf\ntarget: /dev/null\n",
        ));
        let mut tree = with(b"u zlib 200\n");
        tree.link("/usr/lib/sysusers.d/mask.conf", "/dev/null")
            .expect("linked");
        assert_eq!(
            laid(&[Built {
                recipe: &masking,
                destination: &tree,
            }])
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
            laid(&[Built {
                recipe: &groupless,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string()
            .ends_with("belongs to none, which no sysusers.d(5) file of the base declares")
        );
    }

    /// Requirement: a path is laid by one recipe, or by the line; no lay
    /// decides between two (decision 0300 point 13: one base, never two
    /// mixed). Technique: error guessing: the same recipe twice, a recipe
    /// that installs the line's table, a lay into an image that holds what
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
        taking.outputs.runtime.push(output(&format!(
            "file: {}\nmode: \"0644\"\nfrom: basic.conf\n",
            ACCOUNTS.path
        )));
        let mut tree = destination(&taking, 0o644);
        tree.write(ACCOUNTS.path, ACCOUNTS.text.as_bytes(), 0o644)
            .expect("written");
        assert_eq!(
            laid(&[Built {
                recipe: &taking,
                destination: &tree,
            }])
            .expect_err("refused")
            .to_string(),
            "/usr/lib/sysusers.d/basic.conf is laid by the line and by zlib-rs: a path is laid by one"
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
            "the image holds 2 path(s) already: layer zero is laid into an empty image, never \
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

    /// The base laid from the line's table and `declared`, the file a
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
        let image = laid(&[Built {
            recipe: &zlib,
            destination: &tree,
        }])
        .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        let root = tempfile::tempdir().expect("a directory");
        let configuration = root.path().join("sysusers.d");
        std::fs::create_dir_all(root.path().join("tree/etc")).expect("made");
        std::fs::create_dir_all(&configuration).expect("made");
        std::fs::write(configuration.join("basic.conf"), ACCOUNTS.text).expect("written");
        std::fs::write(configuration.join("zlib.conf"), declared).expect("written");
        let ran = atomos_testkit::run::command("systemd-sysusers")
            .arg(format!("--root={}", root.path().join("tree").display()))
            .arg(configuration.join("basic.conf"))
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
    /// differential, the line's table and a recipe's file with a locked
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
