// SPDX-License-Identifier: Apache-2.0

//! What an image takes of the base line: the outputs of the recipes its
//! steps' typed needs resolve to, laid by the build above the image's base
//! (decision 0300; roadmap M24.21).
//!
//! **One way.** A module states what its step's work uses as typed needs
//! ([`atomos_modulekit::step::Step::uses`]) and never names a recipe; which
//! recipe's output meets each is the composition's to say, from what every
//! recipe declares it installs ([`crate::needs::resolved`]). A need the
//! image's base meets takes nothing; one it does not is met by the recipes
//! of the line whose outputs meet it, and each such recipe's runtime part
//! is laid here, once, whichever steps need it.
//!
//! **What the line built, never a build of its own.** The build is handed
//! what the line built of each recipe ([`Line`]): nothing is compiled for
//! an image, at the person's place or anywhere else (the owner,
//! 2026-12-23 02:37). A recipe a need resolves to whose build was not
//! handed is refused by its name and the need.
//!
//! **Held as a base is.** Each build is held to its recipe's declarations
//! by the one holding the base's lay holds a recipe with (`base::held`):
//! every declared output there as declared, nothing undeclared, the
//! development part and what the recipe leaves out never laid; and each
//! entry is laid by the same door (`base::put`), its owner the image's
//! account of the name the output gives. A path the image holds already --
//! its base's, a step's or another recipe's -- is refused naming both: a
//! path is laid by one.
//!
//! **A linking need is met by one base** (D-20261231-2152). Above a base
//! laid from Debian's packages a step lays only outputs of the line that
//! link nothing -- data either base's programs read alike, a program that
//! needs no loader -- each file read by the one ELF reader and refused
//! where it names a loader, needs a library or is one; none is excepted
//! until the cluster member's k3s stack can be shown on a booted image to
//! load only the line's files (the coordinator, 2027-01-01: check 1's claim
//! is 06-k3sfromrecipes', and that of a taken file on a booted image
//! 04-modulesrecipes2's). Above a base laid from the recipes, whatever
//! links is held to load only outputs of the line laid in the same image,
//! the base's and what is taken: its loader and each library the loader's
//! search over the whole image would open, by the one search
//! (`deliver::needed`), and a file of no recipe found there first is
//! refused.
//!
//! **The record.** What was laid is the image's record's
//! ([`crate::manifest::Manifest::taken`]): each recipe by its name and
//! version, each file by its place, the SHA-256 of the bytes the image
//! holds there and the output that declared it, each link by its target.

use std::collections::BTreeMap;

use atomos_accounts::Database;
use atomos_modulekit::base::{Laid, RecipeBase};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::step::Declared;
use atomos_recipe::Recipe;
use atomos_recipe::outputs::{Kind, Output};

use crate::base::{self, Built, Placed};
use crate::manifest::{self, Taken, TakenFile, TakenLink};
use crate::needs::{self, Base, Meeting, Stated};

/// What the base line built, as a build is handed it: the line's recipes,
/// and of each whose output an image may take, the tree its build
/// installed into its destination ([`atomos_recipe::plan::DESTINATION`]),
/// as the line's run holds and keeps it (`crate::line`).
#[derive(Debug, Default)]
pub struct Line {
    /// The recipes, in the line's order.
    recipes: Vec<Recipe>,
    /// What the build of each installed, by the recipe's name.
    builds: BTreeMap<String, Rootfs>,
}

impl Line {
    /// The line of `recipes`, none of them built yet.
    #[must_use]
    pub fn of(recipes: Vec<Recipe>) -> Self {
        Self {
            recipes,
            builds: BTreeMap::new(),
        }
    }

    /// The base line atomos carries ([`atomos_base_line::recipes`]), none
    /// of its recipes built: what a build resolves its steps' needs with
    /// when it is handed no build of the line.
    ///
    /// # Errors
    ///
    /// [`atomos_recipe::Refused`]: a recipe the line carries that does not
    /// read, which its own tests refuse first.
    pub fn carried() -> Result<Self, atomos_recipe::Refused> {
        atomos_base_line::recipes().map(Self::of)
    }

    /// The same line, with what the line's build of the recipe `name`
    /// installed into its destination: `destination`.
    #[must_use]
    pub fn built(mut self, name: &str, destination: Rootfs) -> Self {
        self.builds.insert(name.to_owned(), destination);
        self
    }

    /// Its recipes.
    #[must_use]
    pub fn recipes(&self) -> &[Recipe] {
        &self.recipes
    }
}

atomos_error::error! {
    /// Why an image cannot take what its steps' needs resolve to.
    #[derive(Debug)]
    pub enum Refused {
        /// A need nothing meets, or a composition that cannot be made.
        #[error(transparent)]
        Unmet(#[from] needs::Unmet),
        /// A recipe a need resolves to whose build the build was not handed.
        #[error(
            "the {module} module's step \"{summary}\"{} needs {need}, which {recipe}'s output meets, \
             and this build was not handed the line's build of {recipe}: an image takes a recipe's \
             output from what the line built, and nothing is compiled for it (decision 0300)",
            crate::plan::declared_as(declared.as_deref())
        )]
        Unbuilt {
            /// The recipe.
            recipe: String,
            /// The module.
            module: ModuleId,
            /// The step's summary.
            summary: String,
            /// Where the configuration asked for the step.
            declared: Option<Box<Declared>>,
            /// The need, as its text.
            need: String,
        },
        /// A build that is not what its recipe declares.
        #[error("the line's build of {recipe}, taken into the image")]
        Held {
            /// The recipe.
            recipe: String,
            /// Why.
            #[source]
            why: Box<base::Error>,
        },
        /// A path two would lay.
        #[error("/{path} is laid by {recipe} and by {first}: a path is laid by one")]
        Twice {
            /// The path, as the image keys it.
            path: String,
            /// The recipe that would lay it.
            recipe: String,
            /// Who laid it first: another recipe, or the image itself.
            first: String,
        },
        /// An output that links, above a base laid from Debian's packages.
        #[error(
            "{recipe}: /{path} {links}, and the image's base is laid from Debian's packages, above \
             which a step lays only outputs of the line that link nothing: a linking need is met by \
             one base (D-20261231-2152)"
        )]
        Links {
            /// The recipe.
            recipe: String,
            /// The file, as the image keys it.
            path: String,
            /// What makes it link, as a phrase about "it".
            links: &'static str,
        },
        /// A file of an output that is an ELF file its reader refuses.
        #[error("{recipe}: /{path} is an ELF file that cannot be read")]
        Unread {
            /// The recipe.
            recipe: String,
            /// The file.
            path: String,
            /// Why.
            #[source]
            why: Box<atomos_elf::Error>,
        },
        /// A program or library of the line that needs what the image does not
        /// hold.
        #[error(
            "{recipe}: /{path} cannot be loaded from the image, and a program of the line loads only \
             the line's files laid in it (D-20261231-2152)"
        )]
        Unloadable {
            /// The recipe.
            recipe: String,
            /// The file.
            path: String,
            /// What the loader's search says.
            #[source]
            why: Box<atomos_elf::Unmet>,
        },
        /// A program or library of the line whose loader's search would open
        /// a file no recipe of the line laid.
        #[error(
            "{recipe}: the loader's search for what /{path} needs opens /{file}, which no recipe of \
             the line laid, and a program of the line loads only the line's files (D-20261231-2152)"
        )]
        Foreign {
            /// The recipe.
            recipe: String,
            /// The file.
            path: String,
            /// The file the search opens.
            file: String,
        },
        /// A program or library of the line whose loader's search goes round
        /// the image's links.
        #[error("{recipe}: the loader's search for what /{path} needs goes round the image's links")]
        Unresolvable {
            /// The recipe.
            recipe: String,
            /// The file.
            path: String,
            /// Where the walk went round.
            #[source]
            why: Box<atomos_modulekit::rootfs::Unresolvable>,
        },
        /// A file laid that no output of its recipe's runtime part declares,
        /// which the record would name with no origin.
        #[error("{recipe}: /{path} is declared by no output of its runtime part, and is not recorded")]
        Unrecorded {
            /// The recipe.
            recipe: String,
            /// The path.
            path: String,
        },
        /// An owner the image's accounts do not make.
        #[error("{recipe}: /{path} belongs to {account}, which the image's accounts do not make")]
        Owner {
            /// The recipe.
            recipe: String,
            /// The path.
            path: String,
            /// The account's name.
            account: String,
        },
        /// What the image refuses.
        #[error("/{path}")]
        Unlaid {
            /// The path.
            path: String,
            /// Why.
            #[source]
            why: Box<atomos_modulekit::rootfs::Error>,
        },
    }
}

/// Each recipe of `line` the needs `stated` resolve to, on the base `laid`
/// says the image's was laid as, its build's runtime part laid into
/// `image` above it and held as the module's documentation says; the
/// record of each, in the order of the recipes' names.
///
/// # Errors
///
/// [`Refused`]: a need nothing meets, a recipe whose build was not handed
/// or is not what it declares, a path two lay, an output that links above
/// Debian's packages or loads what the line did not lay, an owner the
/// image does not make, or what the image refuses.
pub fn taken(
    stated: &[Stated<'_>],
    laid: &Laid,
    line: &Line,
    image: &mut Rootfs,
) -> Result<Vec<Taken>, Refused> {
    let asked = asked(stated, laid, line, image)?;
    // Every path claimed first, as the image stood before any of it: which
    // of two recipes lays a path, or whether the image held it, never
    // turns on the order the recipes are laid in.
    let mut claimed: BTreeMap<String, (String, Placed)> = BTreeMap::new();
    let mut record = Vec::new();
    for (name, unbuilt) in asked {
        let Some((recipe, destination)) = line
            .recipes
            .iter()
            .find(|recipe| recipe.name.as_str() == name)
            .zip(line.builds.get(&name))
        else {
            return Err(unbuilt);
        };
        let placed = base::held(&Built {
            recipe,
            destination,
        })
        .map_err(|why| Refused::Held {
            recipe: name.clone(),
            why: Box::new(why),
        })?;
        let mut taken = Taken {
            recipe: name.clone(),
            version: recipe.version.as_str().to_owned(),
            files: Vec::new(),
            links: Vec::new(),
        };
        for (path, placed) in placed {
            if let Some((first, _)) = claimed.get(&path) {
                return Err(Refused::Twice {
                    path,
                    recipe: name,
                    first: first.clone(),
                });
            }
            if image.entry(&format!("/{path}")).is_some() {
                return Err(Refused::Twice {
                    first: holder(laid, line, image, &path),
                    path,
                    recipe: name,
                });
            }
            if let Content::File(bytes) = &placed.entry.content
                && matches!(laid, Laid::Debian)
                && let Some(links) = links(&name, &path, bytes)?
            {
                return Err(Refused::Links {
                    recipe: name,
                    path,
                    links,
                });
            }
            noted(&mut taken, recipe, &path, &placed.entry)?;
            claimed.insert(path, (name.clone(), placed));
        }
        record.push(taken);
    }
    // Then laid in path order, each directory before what is in it.
    let mut by: BTreeMap<String, String> = BTreeMap::new();
    for (path, (name, placed)) in claimed {
        let entry = owned(image, &name, &path, placed)?;
        base::put(image, &path, entry).map_err(|why| Refused::Unlaid {
            path: path.clone(),
            why: Box::new(why),
        })?;
        by.insert(path, name);
    }
    if let Laid::Recipes(base) = laid {
        loaded(base, line, image, &by)?;
    }
    Ok(record)
}

/// Each recipe of `line` the needs `stated` resolve to on the base `laid`
/// says `image`'s is, with the refusal of the first need it meets where
/// its build was not handed.
///
/// # Errors
///
/// [`Refused::Unmet`], as [`needs::resolved`] refuses.
fn asked(
    stated: &[Stated<'_>],
    laid: &Laid,
    line: &Line,
    image: &Rootfs,
) -> Result<BTreeMap<String, Refused>, Refused> {
    let base = match laid {
        Laid::Debian => Base::Debian { tree: image },
        Laid::Recipes(recipes) => Base::Recipes {
            tree: image,
            laid: &recipes.recipes,
        },
    };
    let mut asked: BTreeMap<String, Refused> = BTreeMap::new();
    for met in needs::resolved(line.recipes(), base, stated)? {
        let Meeting::Taken(recipes) = met.by else {
            continue;
        };
        for recipe in recipes {
            asked
                .entry(recipe.clone())
                .or_insert_with(|| Refused::Unbuilt {
                    recipe,
                    module: met.stated.module,
                    summary: met.stated.step.summary.clone(),
                    declared: met.stated.step.declared.clone().map(Box::new),
                    need: met.need.text(),
                });
        }
    }
    Ok(asked)
}

/// What makes `bytes`, the file `recipe` lays at `path`, link, as a phrase
/// about "it": none for a file that is no ELF object, and for one no
/// loader of this machine loads or that names no loader and needs no
/// library.
///
/// # Errors
///
/// [`Refused::Unread`] for an ELF file its reader refuses.
fn links(recipe: &str, path: &str, bytes: &[u8]) -> Result<Option<&'static str>, Refused> {
    if !atomos_elf::is_elf(bytes) {
        return Ok(None);
    }
    let object = match atomos_elf::read(bytes) {
        Ok(object) => object,
        Err(why)
            if why.foreign()
                || matches!(
                    why,
                    atomos_elf::Error::NotProgram
                        | atomos_elf::Error::NotObject
                        | atomos_elf::Error::BigEndian
                ) =>
        {
            return Ok(None);
        }
        Err(why) => {
            return Err(Refused::Unread {
                recipe: recipe.to_owned(),
                path: path.to_owned(),
                why: Box::new(why),
            });
        }
    };
    Ok(if object.interpreter.is_some() {
        Some("names a loader")
    } else if object.soname.is_some() {
        Some("is a library")
    } else if !object.needed.is_empty() {
        Some("needs a library")
    } else {
        None
    })
}

/// The output of `recipe`'s runtime part that declares `path`: itself, or
/// the directory installed whole it is below.
fn declaring<'r>(recipe: &'r Recipe, path: &str) -> Option<&'r Output> {
    recipe.outputs.runtime.iter().find(|output| {
        let declared = output.path.to_string();
        let declared = declared.trim_start_matches('/');
        declared == path
            || (matches!(output.kind, Kind::Directory)
                && path
                    .strip_prefix(declared)
                    .is_some_and(|below| below.starts_with('/')))
    })
}

/// Who laid `path`, which `image` holds already, as a refusal names it:
/// the base's recipe that declares it, on a base laid from the recipes;
/// the Debian package whose file list in dpkg's database names it -- by
/// its own path, or by the one below `/` that `/usr` merged -- on Debian's;
/// else a step of the image or atomos's own, which keep no such list.
fn holder(laid: &Laid, line: &Line, image: &Rootfs, path: &str) -> String {
    if let Laid::Recipes(base) = laid
        && let Some(recipe) = (line.recipes.iter())
            .filter(|recipe| base.recipes.contains_key(recipe.name.recipe_name()))
            .find(|recipe| declaring(recipe, path).is_some())
    {
        return format!("the base's recipe {}", recipe.name.as_str());
    }
    let named = std::iter::once(format!("/{path}"))
        .chain(path.strip_prefix("usr").map(str::to_owned))
        .collect::<Vec<_>>();
    let lists = (image.entries().range("var/lib/dpkg/info/".to_owned()..))
        .take_while(|(key, _)| key.starts_with("var/lib/dpkg/info/"))
        .filter_map(|(key, _)| Some((key.strip_suffix(".list")?, image.read(&format!("/{key}"))?)));
    for (stem, text) in lists {
        if String::from_utf8_lossy(text)
            .lines()
            .any(|listed| named.iter().any(|name| name == listed))
        {
            let package = stem.trim_start_matches("var/lib/dpkg/info/");
            let package = package.split_once(':').map_or(package, |(name, _)| name);
            return format!("Debian's package {package}");
        }
    }
    "a step of the image or atomos's own, which no package or recipe of its base lays".to_owned()
}

/// `entry`, laid at `path` by `recipe`, noted in its record `taken`: a
/// file by its digest, a link by its target, each with the output that
/// declared it; a directory has no bytes, and is not.
///
/// # Errors
///
/// [`Refused::Unrecorded`] where no output of `recipe`'s runtime part
/// declares `path`: the record names no file without its origin.
fn noted(taken: &mut Taken, recipe: &Recipe, path: &str, entry: &Entry) -> Result<(), Refused> {
    let output = declaring(recipe, path)
        .map(|output| output.path.to_string())
        .ok_or_else(|| Refused::Unrecorded {
            recipe: recipe.name.as_str().to_owned(),
            path: path.to_owned(),
        })?;
    match &entry.content {
        Content::File(bytes) => taken.files.push(TakenFile {
            path: format!("/{path}"),
            sha256: manifest::digest(bytes),
            output,
        }),
        Content::Symlink(target) => taken.links.push(TakenLink {
            path: format!("/{path}"),
            target: target.clone(),
            output,
        }),
        Content::Directory | Content::HardLink(_) => {}
    }
    Ok(())
}

/// `placed`'s entry, owned by the image's account and group of the names
/// its output gives, where they are not root's.
///
/// # Errors
///
/// [`Refused::Owner`] for a name the image's databases do not make.
fn owned(image: &Rootfs, recipe: &str, path: &str, placed: Placed) -> Result<Entry, Refused> {
    let Some((user, group)) = placed.owner else {
        return Ok(placed.entry);
    };
    let id = |database: Database, name: &str| {
        let text = String::from_utf8_lossy(image.read(database.path()).unwrap_or_default());
        database
            .identities(&text)
            .find(|identity| identity.name == name)
            .map(|identity| identity.id)
            .ok_or_else(|| Refused::Owner {
                recipe: recipe.to_owned(),
                path: path.to_owned(),
                account: name.to_owned(),
            })
    };
    let uid = id(Database::Passwd, &user)?;
    let gid = id(Database::Group, &group)?;
    Ok(placed.entry.owned_by(Owner::user(uid, gid)))
}

/// Every program and library the line laid above `base`, a base laid from
/// the recipes -- each path `by` names, with the recipe that laid it --
/// held to load only the line's own files laid in `image`: each file the
/// loader's whole search over the image opens for it one that a recipe of
/// the base declares or one that is taken. Above a base laid from Debian's
/// packages nothing that links is laid ([`Refused::Links`]), so nothing
/// there is asked.
///
/// # Errors
///
/// [`Refused::Unloadable`] for the first, in path order, that the loader's
/// search over the image cannot load, [`Refused::Unresolvable`] for one
/// whose search goes round the image's links, [`Refused::Foreign`] for one
/// whose search opens a file no recipe of the line laid.
fn loaded(
    base: &RecipeBase,
    line: &Line,
    image: &Rootfs,
    by: &BTreeMap<String, String>,
) -> Result<(), Refused> {
    let based: Vec<&Recipe> = (line.recipes.iter())
        .filter(|recipe| base.recipes.contains_key(recipe.name.recipe_name()))
        .collect();
    let lined = |file: &str| {
        by.contains_key(file) || based.iter().any(|recipe| declaring(recipe, file).is_some())
    };
    for (path, recipe) in by {
        let Some(bytes) = image.read(&format!("/{path}")) else {
            continue;
        };
        if links(recipe, path, bytes)?.is_none() {
            continue;
        }
        let opened = crate::deliver::needed(image, &format!("/{path}"), bytes).map_err(
            |unmet| match unmet {
                crate::deliver::Unmet::Loader(why) => Refused::Unloadable {
                    recipe: recipe.clone(),
                    path: path.clone(),
                    why: Box::new(why),
                },
                crate::deliver::Unmet::Unresolvable(why) => Refused::Unresolvable {
                    recipe: recipe.clone(),
                    path: path.clone(),
                    why: Box::new(why),
                },
            },
        )?;
        let foreign = opened.into_iter().find(|(file, content)| {
            matches!(content, atomos_image::initramfs::Content::File(_)) && !lined(file)
        });
        if let Some((file, _)) = foreign {
            return Err(Refused::Foreign {
                recipe: recipe.clone(),
                path: path.clone(),
                file,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! What an image takes of the line, over the kinds of need on either
    //! base -- met by a recipe's output, by the base and an output both, by
    //! nothing, a linking need above Debian's packages -- and the lay's
    //! refusals, against the recipes' own declarations (decision 0300,
    //! D-20261231-2152; roadmap M24.21).

    use std::collections::BTreeMap;

    use atomos_composition::Need;
    use atomos_modulekit::base::Laid;
    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
    use atomos_modulekit::step::Step;
    use atomos_recipe::Recipe;
    use atomos_recipe::outputs::Kind;
    use atomos_testkit::elf::interface;
    use proptest::prelude::*;

    use super::{Line, Refused, noted, taken};
    use crate::base::tests::{EPOCH, destination, every_kind, made};
    use crate::base::{Built, lay};
    use crate::manifest::{Taken, TakenFile, TakenLink, digest};
    use crate::needs::Stated;
    use crate::needs::tests::{path, shipping};

    /// A step of `module` whose work uses `needs`.
    fn step(module: &'static str, needs: Vec<Need>) -> Step {
        Step::new(
            ModuleId::new(module),
            format!("the {module} work"),
            Limit::minutes(1),
        )
        .using(needs)
    }

    /// `steps`, as the producer reads them.
    fn stated(steps: &[Step]) -> Vec<Stated<'_>> {
        steps
            .iter()
            .map(|step| Stated {
                module: step.module,
                step,
            })
            .collect()
    }

    /// The line's recipes of every kind laid as a base but those `left`
    /// names: the image, the lay's record of it, and the whole line.
    fn laid_without(left: &[&str]) -> (Rootfs, Laid, Vec<Recipe>) {
        let recipes = every_kind();
        let base: Vec<&Recipe> = recipes
            .iter()
            .filter(|recipe| !left.contains(&recipe.name.as_str()))
            .collect();
        let trees: Vec<Rootfs> = base
            .iter()
            .map(|recipe| destination(recipe, 0o644))
            .collect();
        let built: Vec<Built<'_>> = base
            .iter()
            .zip(&trees)
            .map(|(recipe, destination)| Built {
                recipe,
                destination,
            })
            .collect();
        let mut image = Rootfs::new();
        let record = image.recorded();
        lay(&mut image, &built, EPOCH)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        let laid = record
            .take_base(&mut image)
            .expect("in the record's custody")
            .expect("the lay notes its base");
        (image, laid, recipes)
    }

    /// An image laid from Debian's packages, as far as the lay reads one:
    /// its accounts, and a file of a package's.
    fn debian() -> Rootfs {
        let mut image = Rootfs::new();
        for (file, text) in [
            (
                "/etc/passwd",
                "root:x:0:0:root:/root:/bin/sh\nmessagebus:x:100:101::/:/usr/sbin/nologin\n",
            ),
            ("/etc/group", "root:x:0:\nmessagebus:x:101:\n"),
            (
                "/usr/lib/x86_64-linux-gnu/libdebian.so.1",
                "a library of Debian's",
            ),
        ] {
            image.write(file, text.as_bytes(), 0o644).expect("a file");
        }
        image
    }

    /// The record of `recipe` laid whole, as its declarations and
    /// [`destination`]'s build of it make it: each file with the digest of
    /// what the build installed, a directory's header below it, each link.
    fn recorded(recipe: &Recipe) -> Taken {
        let mut files = Vec::new();
        let mut links = Vec::new();
        for output in &recipe.outputs.runtime {
            let at = output.path.to_string();
            match &output.kind {
                Kind::File { .. } => files.push(TakenFile {
                    path: at.clone(),
                    sha256: digest(&made(output)),
                    output: at,
                }),
                Kind::Link { target } => links.push(TakenLink {
                    path: at.clone(),
                    target: target.as_str().to_owned(),
                    output: at,
                }),
                Kind::Directory => files.push(TakenFile {
                    path: format!("{at}/one.h"),
                    sha256: digest(b"h"),
                    output: at,
                }),
            }
        }
        files.sort_by(|one, other| one.path.cmp(&other.path));
        links.sort_by(|one, other| one.path.cmp(&other.path));
        Taken {
            recipe: recipe.name.to_string(),
            version: recipe.version.as_str().to_owned(),
            files,
            links,
        }
    }

    fn find<'a>(recipes: &'a [Recipe], name: &str) -> &'a Recipe {
        recipes
            .iter()
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("the line has {name}"))
    }

    /// `recipes` as a line, each with the build [`destination`] makes.
    fn built(recipes: Vec<Recipe>) -> Line {
        let trees: Vec<(String, Rootfs)> = recipes
            .iter()
            .map(|recipe| (recipe.name.to_string(), destination(recipe, 0o644)))
            .collect();
        trees
            .into_iter()
            .fold(Line::of(recipes), |line, (name, tree)| {
                line.built(&name, tree)
            })
    }

    /// Verifies: REQ-IMAGE-348. Technique: scenario, partition. Oracle: specification.
    /// A need the base does not meet, met by a real recipe's output (kbd):
    /// every runtime output laid as declared and named in the record with
    /// the output that declared it, the recipe and its version.
    #[test]
    fn a_need_the_recipe_base_does_not_meet_lays_the_recipe_whose_output_meets_it() {
        let (mut image, laid, recipes) = laid_without(&["kbd"]);
        let kbd = find(&recipes, "kbd").clone();
        let before = image.len();
        let steps = [step(
            "keyboard",
            vec![Need::path(path("/usr/bin/loadkeys"))],
        )];
        let record = taken(&stated(&steps), &laid, &built(recipes), &mut image)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(record, [recorded(&kbd)]);
        for file in &record[0].files {
            assert_eq!(
                image.read(&file.path).map(digest).as_deref(),
                Some(file.sha256.as_str()),
                "{}",
                file.path
            );
        }
        assert!(image.len() > before);
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// Met by the base; met by the base and an output both: what the base
    /// meets takes nothing (decision 0300).
    #[test]
    fn a_need_the_base_meets_takes_nothing_even_where_another_output_meets_it_too() {
        let (mut image, laid, mut recipes) = laid_without(&[]);
        let again = shipping(
            "gcrypt-again",
            &["file: /lib/x86_64-linux-gnu/libgcrypt.so.20"],
        );
        recipes.push(again);
        let before = image.entries().clone();
        let steps = [step(
            "keyring",
            vec![
                Need::path(path("/usr/bin/loadkeys")),
                Need::soname("libgcrypt.so.20"),
            ],
        )];
        let record = taken(&stated(&steps), &laid, &Line::of(recipes), &mut image)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(record, []);
        assert_eq!(image.entries(), &before);
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// An unmet need is refused at the module and the configuration's line
    /// that state it, naming the need and what leaves it unmet; a recipe's
    /// name is no interface, so a need that names one is met by nothing.
    #[test]
    fn a_need_nothing_meets_and_one_that_names_a_recipe_are_refused_at_their_step() {
        let (mut image, laid, recipes) = laid_without(&["kbd"]);
        let line = Line::of(recipes);
        for need in [
            Need::soname("libnothing.so.1"),
            Need::soname("kbd"),
            Need::path(path("/kbd")),
        ] {
            let steps = [step("keyboard", vec![need.clone()]).declared(
                "keyboard",
                atomos_config::error::Location { line: 7, column: 3 },
            )];
            let refused =
                taken(&stated(&steps), &laid, &line, &mut image).expect_err("nothing meets it");
            let text = atomos_error::said(&refused);
            assert!(
                matches!(refused, Refused::Unmet(_))
                    && text.contains("the keyboard module's step \"the keyboard work\"")
                    && text.contains("`keyboard` at line 7, column 3")
                    && text.contains(&need.text()),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: scenario, partition. Oracle: specification.
    /// A data need above Debian's packages (D-20261231-2152): the test
    /// recipe's file, directory's file and link laid, the record naming each.
    #[test]
    fn a_data_need_above_debian_s_packages_lays_the_line_s_output_that_links_nothing() {
        let greeting = shipping(
            "greeting-data",
            &[
                "file: /usr/share/greeting/hello.txt",
                "directory: /usr/share/greeting/more",
                "link: /usr/share/greeting/hi.txt\n  target: hello.txt",
            ],
        );
        let mut image = debian();
        let steps = [step(
            "greeter",
            vec![Need::path(path("/usr/share/greeting/hi.txt"))],
        )];
        let record = taken(
            &stated(&steps),
            &Laid::Debian,
            &built(vec![greeting.clone()]),
            &mut image,
        )
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(record, [recorded(&greeting)]);
        assert_eq!(
            image.read("/usr/share/greeting/hello.txt"),
            Some(made(&greeting.outputs.runtime[0]).as_slice())
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// A linking need above Debian's packages, a line output meeting it: a
    /// linking need is met by one base, Debian's there, and no build of the
    /// line is asked for it (D-20261231-2152).
    #[test]
    fn a_linking_need_above_debian_s_packages_is_theirs_and_takes_nothing() {
        let recipes = every_kind();
        let mut image = debian();
        let before = image.entries().clone();
        let steps = [step(
            "keyring",
            vec![
                Need::soname("libgcrypt.so.20"),
                Need::feature("systemd", "tpm"),
                Need::soname("libnothing.so.1"),
            ],
        )];
        let record = taken(
            &stated(&steps),
            &Laid::Debian,
            &Line::of(recipes),
            &mut image,
        )
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(record, []);
        assert_eq!(image.entries(), &before);
    }

    /// A program that the loader `interpreter` starts and that needs
    /// `needed`.
    fn program(interpreter: &str, needed: &[&str]) -> Vec<u8> {
        interface(None, Some(interpreter), needed, &[], &[]).bytes()
    }

    /// A recipe named `name` shipping `files`, each a file of mode 0755,
    /// with a build that installs each as `files` gives it.
    fn with_build(name: &str, files: &[(&str, Vec<u8>)]) -> (Recipe, Rootfs) {
        let outputs: Vec<String> = files
            .iter()
            .map(|(file, _)| format!("file: {file}"))
            .collect();
        let recipe = shipping(
            name,
            &outputs.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        let mut tree = Rootfs::new();
        for (file, bytes) in files {
            tree.put(file, Entry::file(bytes.clone(), 0o755))
                .expect("a file");
        }
        (recipe, tree)
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// A data need met by an output that names a loader, one that is a
    /// library, one that needs a library; one that needs no loader; each of
    /// any module's step, the cluster member's k3s module's too: above
    /// Debian's packages a step lays only outputs of the line that link
    /// nothing (D-20261231-2152), as the one ELF reader reads them, none
    /// excepted until the k3s stack's check 1 stands (the coordinator,
    /// 2027-01-01).
    #[test]
    fn an_output_that_links_is_refused_above_debian_s_packages() {
        let cases = [
            (
                program("/usr/lib/ld-linux-x86-64.so.2", &["libc.so.6"]),
                Some("names a loader"),
            ),
            (
                interface(Some("libhello.so.1"), None, &[], &[], &[]).bytes(),
                Some("is a library"),
            ),
            (
                interface(None, None, &["libc.so.6"], &[], &[]).bytes(),
                Some("needs a library"),
            ),
            (interface(None, None, &[], &[], &[]).bytes(), None),
        ];
        let cases = cases
            .into_iter()
            .flat_map(|case| ["greeter", "k3s"].map(|module| (module, case.clone())));
        for (module, (bytes, said_of)) in cases {
            let (recipe, tree) = with_build("hello-tool", &[("/usr/share/hello/tool", bytes)]);
            let line = Line::of(vec![recipe]).built("hello-tool", tree);
            let steps = [step(
                module,
                vec![Need::path(path("/usr/share/hello/tool"))],
            )];
            let mut image = debian();
            let result = taken(&stated(&steps), &Laid::Debian, &line, &mut image);
            match said_of {
                Some(phrase) => {
                    let refused = result.expect_err("it links");
                    let text = atomos_error::said(&refused);
                    assert!(
                        matches!(refused, Refused::Links { .. })
                            && text.contains(phrase)
                            && text.contains("D-20261231-2152"),
                        "{text}"
                    );
                }
                None => {
                    result.unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
                }
            }
        }
    }

    /// A directory of the line's own, which no Debian package lays.
    const OWN: &str = "/usr/libexec/atomos-line";

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// An output's own needs on a recipe base: a program of the line whose
    /// library the base's recipes ship loads; one whose library no recipe
    /// laid in the image ships is refused by name.
    #[test]
    fn an_output_whose_library_no_recipe_of_the_image_ships_is_refused() {
        let library = |soname: &str| interface(Some(soname), None, &[], &[], &[]).bytes();
        for (needed, loads) in [("libgcrypt.so.20", true), ("libnothing.so.1", false)] {
            let (mut image, laid, mut recipes) = laid_without(&[]);
            // The base's libgcrypt, as its build would make it: an ELF
            // object of its name.
            image
                .write(
                    "/usr/lib/libgcrypt.so.20.9.0",
                    &library("libgcrypt.so.20"),
                    0o644,
                )
                .expect("a file");
            let loader = format!("{OWN}/ld-linux-x86-64.so.2");
            let (tool, tree) = with_build(
                "hello-tool",
                &[
                    ("/usr/bin/hello-tool", program(&loader, &[needed])),
                    (loader.as_str(), library("ld-linux-x86-64.so.2")),
                ],
            );
            recipes.push(tool);
            let line = Line::of(recipes).built("hello-tool", tree);
            let steps = [step(
                "greeter",
                vec![Need::path(path("/usr/bin/hello-tool"))],
            )];
            let result = taken(&stated(&steps), &laid, &line, &mut image);
            if loads {
                result.unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
                continue;
            }
            let refused = result.expect_err("unloadable");
            let text = atomos_error::said(&refused);
            assert!(
                matches!(&refused, Refused::Unloadable { recipe, path, .. }
                    if recipe == "hello-tool" && path == "usr/bin/hello-tool")
                    && text.contains(needed),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// On a recipe base, a program of the line whose loader's search over
    /// the image opens a file no recipe of the line laid -- a step's library
    /// in a directory the loader trusts -- is refused naming the file; one
    /// whose loader's own path goes round the line's links is refused as the
    /// search says.
    #[test]
    fn a_program_of_the_line_that_would_open_a_step_s_file_or_goes_round_is_refused() {
        let loader = format!("{OWN}/ld-linux-x86-64.so.2");
        let library = |soname: &str| interface(Some(soname), None, &[], &[], &[]).bytes();
        let (mut image, laid, mut recipes) = laid_without(&[]);
        image
            .write(
                "/usr/lib/libgreeting.so.1",
                &library("libgreeting.so.1"),
                0o644,
            )
            .expect("a file");
        let (tool, tree) = with_build(
            "hello-tool",
            &[
                (
                    "/usr/bin/hello-tool",
                    program(&loader, &["libgreeting.so.1"]),
                ),
                (loader.as_str(), library("ld-linux-x86-64.so.2")),
            ],
        );
        recipes.push(tool);
        let line = Line::of(recipes).built("hello-tool", tree);
        let steps = [step(
            "greeter",
            vec![Need::path(path("/usr/bin/hello-tool"))],
        )];
        let refused = taken(&stated(&steps), &laid, &line, &mut image).expect_err("a step's");
        assert!(
            matches!(&refused, Refused::Foreign { recipe, path, file }
                if recipe == "hello-tool" && path == "usr/bin/hello-tool"
                    && file == "usr/lib/libgreeting.so.1"),
            "{}",
            atomos_error::said(&refused)
        );

        let (mut image, laid, mut recipes) = laid_without(&[]);
        let looping = format!("{OWN}/ld-loop.so.2");
        let declared = format!("link: {looping}\n  target: ld-loop.so.2");
        recipes.push(shipping(
            "hello-loop",
            &["file: /usr/bin/hello-loop", declared.as_str()],
        ));
        let mut tree = Rootfs::new();
        tree.put(
            "/usr/bin/hello-loop",
            Entry::file(program(&looping, &[]), 0o755),
        )
        .expect("a file");
        tree.link(&looping, "ld-loop.so.2").expect("a link");
        let line = Line::of(recipes).built("hello-loop", tree);
        let steps = [step(
            "greeter",
            vec![Need::path(path("/usr/bin/hello-loop"))],
        )];
        let refused = taken(&stated(&steps), &laid, &line, &mut image).expect_err("round");
        assert!(
            matches!(&refused, Refused::Unresolvable { recipe, path, .. }
                if recipe == "hello-loop" && path == "usr/bin/hello-loop"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition, boundary. Oracle: specification.
    /// Above Debian's packages, an ELF file no loader of this machine loads
    /// -- another machine's program, an object file -- links nothing and is
    /// laid; one whose header is cut short is refused as unread, never passed
    /// by as another machine's.
    #[test]
    fn an_elf_file_this_machine_loads_not_is_laid_and_one_cut_short_is_refused() {
        let mut arm = program("/usr/lib/ld-linux-aarch64.so.1", &["libc.so.6"]);
        // The header's machine (e_machine), 183: AArch64.
        arm.get_mut(0x12..0x14)
            .expect("a header")
            .copy_from_slice(&183u16.to_le_bytes());
        let mut cut = program("/usr/lib/ld-linux-x86-64.so.2", &["libc.so.6"]);
        cut.truncate(20);
        for (bytes, laid) in [
            (arm, true),
            (atomos_testkit::elf::Builder::relocatable().bytes(), true),
            (cut, false),
        ] {
            let (recipe, tree) =
                with_build("hello-tool", &[("/usr/share/hello/tool", bytes.clone())]);
            let line = Line::of(vec![recipe]).built("hello-tool", tree);
            let steps = [step(
                "greeter",
                vec![Need::path(path("/usr/share/hello/tool"))],
            )];
            let mut image = debian();
            let result = taken(&stated(&steps), &Laid::Debian, &line, &mut image);
            if laid {
                result.unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
                assert_eq!(image.read("/usr/share/hello/tool"), Some(bytes.as_slice()));
                continue;
            }
            let refused = result.expect_err("cut short");
            assert!(
                matches!(&refused, Refused::Unread { recipe, path, .. }
                    if recipe == "hello-tool" && path == "usr/share/hello/tool"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: boundary. Oracle: specification.
    /// An output whose path lies below a file the image holds -- a path the
    /// image does not hold, nor another output lays -- is refused as the
    /// image refuses it, naming the path.
    #[test]
    fn an_output_below_a_file_of_the_image_is_refused_as_the_image_refuses_it() {
        let (recipe, tree) =
            with_build("hello-data", &[("/usr/share/hello/tool", b"data".to_vec())]);
        let line = Line::of(vec![recipe]).built("hello-data", tree);
        let steps = [step(
            "greeter",
            vec![Need::path(path("/usr/share/hello/tool"))],
        )];
        let mut image = debian();
        image
            .write("/usr/share/hello", b"a step's file", 0o644)
            .expect("a file");
        let refused =
            taken(&stated(&steps), &Laid::Debian, &line, &mut image).expect_err("below a file");
        assert!(
            matches!(&refused, Refused::Unlaid { path, .. } if path == "usr/share/hello/tool"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: scenario. Oracle: specification.
    /// The line `atomos build` hands until 01-buildpath3's command runs it
    /// from the store: the line's recipes, in its order, none built, so that
    /// a need the line meets is refused by the recipe's name (decision 0300).
    #[test]
    fn the_carried_line_is_the_line_s_recipes_none_built() {
        let carried =
            Line::carried().unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        let names = |recipes: &[Recipe]| -> Vec<String> {
            recipes
                .iter()
                .map(|recipe| recipe.name.to_string())
                .collect()
        };
        assert_eq!(
            names(carried.recipes()),
            names(&crate::needs::tests::line())
        );
        let steps = [step(
            "keyboard",
            vec![Need::path(path("/usr/bin/loadkeys"))],
        )];
        let refused =
            taken(&stated(&steps), &Laid::Debian, &carried, &mut debian()).expect_err("none built");
        assert!(
            matches!(&refused, Refused::Unbuilt { recipe, .. } if recipe == "kbd"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// A laid path two claim -- two recipes' declarations, one directory
    /// installed whole holding another's file, the image's and an output's
    /// -- in either order of the recipes' names: two recipes that declare one
    /// file make no composition, and whatever two would lay is refused
    /// naming both (base.rs's one owner per path).
    #[test]
    fn a_path_two_would_lay_is_refused_naming_both() {
        let greeted = [step(
            "greeter",
            vec![Need::path(path("/usr/share/greeting/hello.txt"))],
        )];
        let one = shipping("greeting-one", &["file: /usr/share/greeting/hello.txt"]);
        let twice = shipping("greeting-twice", &["file: /usr/share/greeting/hello.txt"]);
        let refused = taken(
            &stated(&greeted),
            &Laid::Debian,
            &built(vec![one.clone(), twice]),
            &mut debian(),
        )
        .expect_err("two declare it");
        let text = atomos_error::said(&refused);
        assert!(
            matches!(refused, Refused::Unmet(crate::needs::Unmet::Composed(_)))
                && text.contains("component:local:greeting-one@")
                && text.contains("component:local:greeting-twice@"),
            "{text}"
        );
        let whole = shipping("greeting-one", &["directory: /usr/share/greeting"]);
        let within = shipping("greeting-two", &["file: /usr/share/greeting/one.h"]);
        let both = [step(
            "greeter",
            vec![
                Need::path(path("/usr/share/greeting")),
                Need::path(path("/usr/share/greeting/one.h")),
            ],
        )];
        let refused = taken(
            &stated(&both),
            &Laid::Debian,
            &built(vec![whole, within]),
            &mut debian(),
        )
        .expect_err("two lay it");
        assert!(
            matches!(&refused, Refused::Twice { path, recipe, first }
                if path == "usr/share/greeting/one.h"
                    && recipe == "greeting-two"
                    && first == "greeting-one"),
            "{}",
            atomos_error::said(&refused)
        );
        // The image's own, by who laid it: a Debian package by its file
        // list, else a step or atomos.
        for (listed, first) in [
            (
                Some("/.\n/usr/share/greeting\n/usr/share/greeting/hello.txt\n"),
                "Debian's package greeting-debian",
            ),
            (None, "a step of the image or atomos's own"),
        ] {
            let mut image = debian();
            image
                .write("/usr/share/greeting/hello.txt", b"a package's", 0o644)
                .expect("a file");
            if let Some(listed) = listed {
                image
                    .write(
                        "/var/lib/dpkg/info/greeting-debian:amd64.list",
                        listed.as_bytes(),
                        0o644,
                    )
                    .expect("a list");
            }
            let refused = taken(
                &stated(&greeted),
                &Laid::Debian,
                &built(vec![one.clone()]),
                &mut image,
            )
            .expect_err("the image has it");
            assert!(
                matches!(&refused, Refused::Twice { recipe, first: named, .. }
                    if recipe == "greeting-one" && named.starts_with(first)),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// Who laid a path the image holds, as a refusal names it: a recipe of
    /// a base laid from the recipes, by the output that declares it or the
    /// directory it is below; a Debian package by its file list, by its own
    /// path or the one below `/` that `/usr` merged; a step or atomos.
    #[test]
    fn a_path_the_image_holds_is_named_by_who_laid_it() {
        let (image, laid, recipes) = laid_without(&[]);
        let line = Line::of(recipes);
        for (path, named) in [
            ("usr/lib/libgcrypt.so.20.9.0", "the base's recipe libgcrypt"),
            ("usr/share/openssl/one.h", "the base's recipe openssl"),
            ("usr/share/nobody", "a step of the image"),
        ] {
            let said = super::holder(&laid, &line, &image, path);
            assert!(said.starts_with(named), "{path}: {said}");
        }
        let mut debian = debian();
        debian
            .write(
                "/var/lib/dpkg/info/coreutils.list",
                b"/.\n/bin\n/bin/ls\n",
                0o644,
            )
            .expect("a list");
        let line = Line::default();
        for (path, named) in [
            ("usr/bin/ls", "Debian's package coreutils"),
            ("bin/ls", "Debian's package coreutils"),
            ("usr/bin/dir", "a step of the image"),
        ] {
            let said = super::holder(&Laid::Debian, &line, &debian, path);
            assert!(said.starts_with(named), "{path}: {said}");
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// A recipe a need resolves to with no build handed; a build that
    /// installed what its recipe does not declare: laid from the line's
    /// build alone, nothing compiled for an image (decision 0300), held to
    /// the recipe's declarations by `base::lay`'s own holding.
    #[test]
    fn an_output_unbuilt_or_laid_without_its_declaration_is_refused() {
        let greeting = shipping("greeting-data", &["file: /usr/share/greeting/hello.txt"]);
        let steps = [step(
            "greeter",
            vec![Need::path(path("/usr/share/greeting/hello.txt"))],
        )];
        let mut image = debian();
        let refused = taken(
            &stated(&steps),
            &Laid::Debian,
            &Line::of(vec![greeting.clone()]),
            &mut image,
        )
        .expect_err("no build");
        let text = atomos_error::said(&refused);
        assert!(
            matches!(&refused, Refused::Unbuilt { recipe, .. } if recipe == "greeting-data")
                && text.contains("the greeter module's step")
                && text.contains("interface:path:/usr/share/greeting/hello.txt"),
            "{text}"
        );
        let mut tree = destination(&greeting, 0o644);
        tree.write("/usr/share/greeting/undeclared.txt", b"more", 0o644)
            .expect("a file");
        let line = Line::of(vec![greeting]).built("greeting-data", tree);
        let refused =
            taken(&stated(&steps), &Laid::Debian, &line, &mut debian()).expect_err("undeclared");
        assert!(
            matches!(
                &refused,
                Refused::Held { why, .. } if matches!(**why, crate::base::Error::Undeclared { .. })
            ),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// A file an output declares, one below a directory installed whole,
    /// and one no output declares: the record names each file with the
    /// output that declared it, and refuses one with none rather than
    /// naming it with no origin.
    #[test]
    fn a_file_no_output_declares_is_not_recorded() {
        let greeting = shipping(
            "greeting-data",
            &[
                "file: /usr/share/greeting/hello.txt",
                "directory: /usr/share/greeting/all",
            ],
        );
        let mut taken = Taken {
            recipe: "greeting-data".to_owned(),
            version: greeting.version.as_str().to_owned(),
            files: Vec::new(),
            links: Vec::new(),
        };
        let file = Entry::file(b"hello".to_vec(), 0o644);
        for (path, output) in [
            (
                "usr/share/greeting/hello.txt",
                Some("/usr/share/greeting/hello.txt"),
            ),
            (
                "usr/share/greeting/all/one.txt",
                Some("/usr/share/greeting/all"),
            ),
            ("usr/share/greeting/other.txt", None),
        ] {
            let before = taken.files.len();
            match (noted(&mut taken, &greeting, path, &file), output) {
                (Ok(()), Some(output)) => {
                    assert_eq!(taken.files.len(), before + 1, "{path}");
                    assert_eq!(taken.files[before].output, output, "{path}");
                }
                (Err(refused), None) => {
                    assert!(
                        matches!(&refused, Refused::Unrecorded { recipe, path: at }
                            if recipe == "greeting-data" && at == path),
                        "{}",
                        atomos_error::said(&refused)
                    );
                    assert_eq!(taken.files.len(), before, "{path}");
                }
                (result, _) => panic!(
                    "{path}: {}",
                    result.map_or_else(
                        |refused| atomos_error::said(&refused),
                        |()| "noted".to_owned()
                    )
                ),
            }
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// An output owned by an account the image makes; by one it does not:
    /// the ids passwd(5) and group(5) of the image give.
    #[test]
    fn an_owned_output_takes_the_image_s_ids_of_its_owner() {
        let owned = |owner: &str| {
            let output =
                format!("file: /usr/share/greeting/hello.txt\n  owner: {owner}\n  group: {owner}");
            shipping("greeting-data", &[output.as_str()])
        };
        let steps = [step(
            "greeter",
            vec![Need::path(path("/usr/share/greeting/hello.txt"))],
        )];
        let mut image = debian();
        taken(
            &stated(&steps),
            &Laid::Debian,
            &built(vec![owned("messagebus")]),
            &mut image,
        )
        .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
        assert_eq!(
            image
                .entry("/usr/share/greeting/hello.txt")
                .map(|entry| entry.owner),
            Some(Owner::user(100, 101))
        );
        let refused = taken(
            &stated(&steps),
            &Laid::Debian,
            &built(vec![owned("nobody")]),
            &mut debian(),
        )
        .expect_err("no such account");
        assert!(
            matches!(&refused, Refused::Owner { account, .. } if account == "nobody"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    proptest! {
        // A few dozen sets of needs over four recipes and three steps
        // cover every partition of which recipes are taken.
        #![proptest_config(atomos_testkit::properties::with_cases(48))]

        /// Verifies: REQ-IMAGE-348. Technique: property. Oracle: invariant.
        /// The files laid for any set of resolved needs are exactly the runtime
        /// outputs the resolved recipes declare, the same tree for any order of
        /// the steps.
        #[test]
        fn the_files_laid_are_the_resolved_recipes_runtime_outputs_in_any_order(
            needed in proptest::collection::vec((0usize..4, 0usize..2, 0usize..3), 0..8),
            reversed in any::<bool>(),
        ) {
            let recipes: Vec<Recipe> = (0..4)
                .map(|at| {
                    let files = [
                        format!("file: /usr/share/greeting-{at}/a.txt"),
                        format!("file: /usr/share/greeting-{at}/b.txt"),
                    ];
                    shipping(
                        &format!("greeting-{}", ["one", "two", "three", "four"][at]),
                        &files.iter().map(String::as_str).collect::<Vec<_>>(),
                    )
                })
                .collect();
            let mut by_step: BTreeMap<usize, Vec<Need>> = BTreeMap::new();
            let mut resolved: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
            for (recipe, file, at) in &needed {
                let name = ["a", "b"][*file];
                by_step
                    .entry(*at)
                    .or_default()
                    .push(Need::path(path(&format!("/usr/share/greeting-{recipe}/{name}.txt"))));
                resolved.insert(*recipe);
            }
            let mut steps: Vec<Step> = by_step
                .into_iter()
                .map(|(at, needs)| step(["one", "two", "three"][at], needs))
                .collect();
            if reversed {
                steps.reverse();
            }
            let mut image = debian();
            let before = image.entries().clone();
            let record = taken(&stated(&steps), &Laid::Debian, &built(recipes.clone()), &mut image)
                .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)));
            // The record is in the order of the recipes' names.
            let mut expected: Vec<Taken> =
                resolved.iter().map(|at| recorded(&recipes[*at])).collect();
            expected.sort_by(|one, other| one.recipe.cmp(&other.recipe));
            prop_assert_eq!(&record, &expected);
            let laid: std::collections::BTreeSet<String> = image
                .entries()
                .iter()
                .filter(|(path, entry)| {
                    !before.contains_key(*path) && matches!(entry.content, Content::File(_))
                })
                .map(|(path, _)| format!("/{path}"))
                .collect();
            let declared: std::collections::BTreeSet<String> = resolved
                .iter()
                .flat_map(|at| {
                    (recipes[*at].outputs.runtime.iter()).map(|output| output.path.to_string())
                })
                .collect();
            prop_assert_eq!(laid, declared);
        }
    }
}
