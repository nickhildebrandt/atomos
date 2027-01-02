// SPDX-License-Identifier: Apache-2.0

//! What meets a typed need on the base line: each recipe's declared
//! outputs drawn as what it provides (decision 0264's typed needs and its
//! derivation `listed`; roadmap M15.65, which the exit from Debian points
//! at the recipes, decision 0300).
//!
//! A module states what its work uses as typed needs
//! ([`atomos_composition::Need`]); which recipe meets each is read here
//! from what every recipe declares it installs ([`atomos_recipe::outputs`]),
//! never from a recipe's name in a module. [`listed`] draws each recipe as a
//! package of atomos's own that contains the files of its runtime part --
//! what the image ships; the part other recipes build against is never
//! there -- and is a member of every interface a file is found by:
//!
//! - its path, in the one spelling the root's links give it;
//! - its name as a soname, where it is a shared object's file in a
//!   directory the loader searches ([`Loader::trusted`]), which opens a
//!   library there by the name a program needs;
//! - its unit, where a service manager loads units from its directory
//!   ([`atomos_objects::UNIT_DIRECTORIES`]);
//! - its bus name, where it is an activation file of the system bus, which
//!   the bus finds by its name (the D-Bus Specification, "Message Bus
//!   Starting Services": a system service's file is named for it; a
//!   session's is not, which only its contents say once it is built);
//! - a text domain, by its catalogue's place ([`located`]).
//!
//! A directory output declares no file below it: what it holds is the
//! build's, and meets a need only once laid. [`needed`] draws what a root
//! of intent needs, and [`atomos_composition::Composition::resolve`] says
//! what meets each need: a recipe's outputs, a feature through the notes
//! of the files the base's build made ([`crate::edges::draw`]), each
//! file's features owned by its recipe's upstream project ([`owner`]), a
//! role through the registries.
//!
//! **The composition's producer at build** ([`resolved`]; roadmap M24.21):
//! every image build draws the line's recipes, the base's tree and every
//! step's needs ([`atomos_modulekit::step::Step::uses`]) into one
//! composition and asks it what meets each need. A need the base meets
//! takes nothing; one it does not is met by the recipes of the line whose
//! outputs meet it, each laid above the base by the build
//! ([`crate::taken`]); one nothing meets is refused at the module and the
//! configuration's line that state it, naming the need and each interface
//! that leaves it unmet. **A linking need is met by one base**
//! (D-20261231-2152): on a base laid from the recipes every need is asked
//! of them; on a base laid from Debian's packages only a need on what a
//! program reads -- a path, a text domain's catalogue -- is asked of the
//! line, whose output then links nothing ([`crate::taken`] holds it so),
//! and a need on what a program loads or starts -- a library, a feature, a
//! plugin's role or element, a unit, a name on the bus -- is Debian's
//! packages', which the step names beside it (REQ-IMAGE-349), the cluster
//! member's k3s module's too until its stack's check 1 stands (the
//! coordinator, 2027-01-01).

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::{
    Builder, Component, Composition, Derivation, Family, File, Intent, Interface, Need, Node,
    Provision, Reason, Slot, Tree,
};
use atomos_elf::Loader;
use atomos_graph::{Relation, Strength};
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::rootfs::{LastComponent, Rootfs};
use atomos_modulekit::step::Step;
use atomos_objects::Unspelled;
use atomos_objects::{Bus, BusName, DbusName, NormalPath, RecipeName, RecipeVersion, UnitName};
use atomos_recipe::BASE;
use atomos_recipe::Recipe;
use atomos_recipe::outputs::Kind;

use crate::edges::Owner;

/// The base's data directory, in its one spelling.
fn data() -> String {
    format!("{}/share", BASE.layout.prefix)
}

/// The package of atomos's own a recipe's outputs are:
/// `component:local:<name>@<version>`, the recipe by its name and version
/// in the composition's one grammar, which the recipe format's is.
#[must_use]
pub fn component(recipe: &Recipe) -> Component {
    Component::Local(atomos_composition::Recipe {
        name: recipe.name.recipe_name().clone(),
        version: recipe.version.recipe_version().clone(),
    })
}

/// What the file at `path` of a tree laid from `recipes` belongs to
/// ([`crate::edges::Owner`]): the recipe whose runtime output it is, or is
/// below as a directory installed whole, as its component, and the upstream
/// project the recipe declares, which owns the features the file's dlopen
/// notes name -- so that a recipe split from one release, or renamed, keeps
/// meeting a need on the feature. None for a file no recipe ships.
#[must_use]
pub fn owner(recipes: &[Recipe], path: &str) -> Option<Owner> {
    recipes
        .iter()
        .find(|recipe| {
            recipe.outputs.runtime.iter().any(|output| {
                let declared = output.path.to_string();
                declared == path
                    || (matches!(output.kind, Kind::Directory)
                        && path
                            .strip_prefix(declared.as_str())
                            .is_some_and(|below| below.starts_with('/')))
            })
        })
        .map(|recipe| Owner {
            component: component(recipe),
            project: recipe.project.as_str().to_owned(),
        })
}

/// The directories a file is found by in, each in its one spelling.
struct Places {
    /// Where the loader looks for a library by its name.
    libraries: Vec<String>,
    /// Where a service manager loads units from.
    units: Vec<String>,
    /// Where the system bus finds its services' activation files.
    activation: String,
}

impl Places {
    /// The base's.
    fn base() -> Self {
        // Each in the root's links' one spelling, as an output's path is:
        // `/lib` is `/usr/lib`.
        let spelled = |directory: &str| {
            NormalPath::read(directory)
                .ok()
                .map(|path| path.to_string())
        };
        Self {
            libraries: Loader::trusted()
                .directories
                .iter()
                .filter_map(|directory| spelled(directory))
                .collect(),
            units: atomos_objects::UNIT_DIRECTORIES
                .iter()
                .filter_map(|directory| spelled(directory))
                .collect(),
            activation: format!("{}/dbus-1/system-services", data()),
        }
    }
}

/// Draws into `builder` what each of `recipes` provides (the module's
/// documentation says what), each edge with the output that says it as its
/// evidence.
///
/// # Errors
///
/// [`Unspelled`] for an output's path that is no path in the root's
/// links' one spelling; never for a recipe the line reads, whose paths are
/// normalised (`atomos_recipe::value::ImagePath`).
pub fn listed(recipes: &[Recipe], builder: &mut Builder) -> Result<(), Unspelled> {
    let places = Places::base();
    for recipe in recipes {
        let package = Node::Component(component(recipe));
        builder.node(package.clone());
        for output in &recipe.outputs.runtime {
            let declared = output.path.to_string();
            let path = NormalPath::read(&declared)?;
            let evidence = match &output.kind {
                Kind::File { .. } => format!("file {declared}"),
                Kind::Link { target } => format!("link {declared} -> {target}"),
                Kind::Directory => format!("directory {declared}"),
            };
            let reason = |derivation| Reason {
                derivation,
                evidence: evidence.clone(),
            };
            let file = Node::File(File {
                tree: Tree::System,
                path: path.path().clone(),
            });
            builder.node(file.clone()).edge(
                package.clone(),
                Relation::Contains,
                file,
                reason(Derivation::Listed),
            );
            let directory = matches!(output.kind, Kind::Directory);
            for (interface, derivation) in places.found_by(&path, directory) {
                let interface = Node::Interface(interface);
                builder.node(interface.clone()).edge(
                    interface,
                    Relation::HasMember,
                    package.clone(),
                    reason(derivation),
                );
            }
        }
    }
    Ok(())
}

impl Places {
    /// Every interface the file at `path` meets, with the derivation that
    /// draws it: a directory only by its path.
    fn found_by(&self, path: &NormalPath, directory: bool) -> Vec<(Interface, Derivation)> {
        let mut found = vec![(Interface::Path(path.clone()), Derivation::Listed)];
        if directory {
            return found;
        }
        let text = path.to_string();
        // A path of an output is absolute, and never the root.
        let (parent, name) = text.rsplit_once('/').unwrap_or_default();
        let among =
            |directories: &[String]| directories.iter().any(|directory| directory == parent);
        if name.contains(".so") && among(&self.libraries) {
            found.push((Interface::Soname(name.to_owned()), Derivation::Listed));
        }
        if among(&self.units)
            && let Ok(unit) = UnitName::read(name)
        {
            found.push((Interface::Unit(unit), Derivation::Listed));
        }
        if parent == self.activation
            && let Some(bus_name) = name.strip_suffix(".service")
            && let Ok(bus_name) = BusName::read(bus_name)
        {
            found.push((
                Interface::Dbus(DbusName {
                    bus: Bus::System,
                    name: bus_name,
                }),
                Derivation::Listed,
            ));
        }
        if let Some(slot) = located(path) {
            found.push((Interface::Slot(slot), Derivation::Registry));
        }
        found
    }
}

/// The slot a file fills by its place alone, where its registry is a
/// directory its program looks in by name: a gettext catalogue,
/// `<data>/locale/<locale>/LC_MESSAGES/<domain>.mo`, which
/// `bindtextdomain(3)` finds for its text domain in any language. None for
/// any other file.
#[must_use]
pub fn located(path: &NormalPath) -> Option<Slot> {
    let text = path.to_string();
    let mut parts = text
        .strip_prefix(&format!("{}/locale/", data()))?
        .split('/');
    let (Some(_locale), Some("LC_MESSAGES"), Some(file), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let domain = file
        .strip_suffix(".mo")
        .filter(|domain| !domain.is_empty())?;
    Some(Slot {
        family: Family::Gettext,
        key: domain.to_owned(),
    })
}

/// Draws into `builder` that `intent` needs each of `needs`, hard: the
/// derivation `typed-need`, its evidence `declared by <who>`.
pub fn needed<'a>(
    intent: &Intent,
    who: &str,
    needs: impl IntoIterator<Item = &'a Need>,
    builder: &mut Builder,
) {
    let root = Node::Intent(intent.clone());
    builder.node(root.clone());
    for need in needs {
        let to = Node::Interface(need.interface().clone());
        builder.node(to.clone()).edge(
            root.clone(),
            Relation::Requires(Strength::Hard),
            to,
            Reason {
                derivation: Derivation::TypedNeed,
                evidence: format!("declared by {who}"),
            },
        );
    }
}

/// A step's typed needs as the producer reads them: the module that states
/// them, and the step -- its needs ([`Step::uses`]), its summary, and the
/// configuration's line that asked for it.
#[derive(Debug, Clone, Copy)]
pub struct Stated<'a> {
    /// The module.
    pub module: ModuleId,
    /// The step.
    pub step: &'a Step,
}

/// What an image's base is, as the composition draws it.
#[derive(Debug, Clone, Copy)]
pub enum Base<'a> {
    /// Laid from the line's recipes ([`crate::base::lay`]): its tree,
    /// whose files are the outputs of the recipes it names, each drawn
    /// with the edges its files draw ([`crate::edges::draw`]).
    Recipes {
        /// The tree.
        tree: &'a Rootfs,
        /// The recipes laid, by name, with their versions.
        laid: &'a BTreeMap<RecipeName, RecipeVersion>,
    },
    /// Laid from Debian's packages (decision 0055, until M24.29), whose
    /// files the composition does not draw: a need on what a program loads
    /// or starts is theirs there ([`Need`]'s kinds, [`links`]); one on what
    /// a program reads that the line does not meet is met by the tree or
    /// by nothing.
    Debian {
        /// The tree, as the steps left it.
        tree: &'a Rootfs,
    },
}

/// What meets one need of a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Meeting {
    /// The base's recipes, by name: nothing is laid for it.
    Base(BTreeSet<String>),
    /// The recipes of the line the base did not lay whose outputs meet it,
    /// by name: each laid above the base ([`crate::taken`]).
    Taken(BTreeSet<String>),
    /// Debian's packages, on a base laid from them: a need on what a
    /// program loads or starts, or one no output of the line meets
    /// (D-20261231-2152); the step names the packages beside the need
    /// (REQ-IMAGE-349).
    Debian,
}

/// One need of one step, and what meets it.
#[derive(Debug, Clone)]
pub struct Met<'a> {
    /// Who states it.
    pub stated: Stated<'a>,
    /// The need.
    pub need: &'a Need,
    /// What meets it.
    pub by: Meeting,
}

atomos_error::error! {
    /// A need the producer refuses, or a composition it cannot make.
    #[derive(Debug)]
    pub enum Unmet {
        /// A need nothing of the image or the line meets.
        #[error(
            "the {module} module's step \"{summary}\"{} needs {need}, which nothing the image's base \
             or the line's recipes ship meets: {}",
            crate::plan::declared_as(declared.as_deref()),
            interfaces.join(", ")
        )]
        Unmet {
            /// The module.
            module: ModuleId,
            /// The step's summary.
            summary: String,
            /// Where the configuration asked for the step.
            declared: Option<Box<atomos_modulekit::step::Declared>>,
            /// The need, as its text.
            need: String,
            /// Each interface that leaves it unmet, as its text.
            interfaces: Vec<String>,
        },
        /// A recipe's output whose path is no path in its one spelling.
        #[error("the line's recipes")]
        Unspelled(#[source] Unspelled),
        /// A composition its grammar refuses.
        #[error("the image's composition")]
        Composed(#[source] Box<atomos_composition::Error>),
    }
}

/// Whether `need` is on what a program loads or starts -- a library, a
/// feature's libraries, a plugin's role or element, a unit, a name on the
/// bus -- rather than on what it reads: a path, a text domain's catalogue.
/// A linking need is met by one base (D-20261231-2152).
#[must_use]
pub fn links(need: &Need) -> bool {
    !matches!(
        need.interface(),
        Interface::Path(_)
            | Interface::Slot(Slot {
                family: Family::Gettext,
                ..
            })
    )
}

/// What meets each need each of `stated` states, on `base`, with `line` the
/// base line's recipes, in the order stated, each step's needs in theirs:
/// what the base meets takes nothing; what it does not, the recipes of
/// `line` whose outputs meet it, one composition of them, the base's tree
/// and every step's needs asked ([`Composition::resolve`]); on a base laid
/// from Debian's packages, a need on what a program loads or starts is
/// Debian's ([`links`]).
///
/// # Errors
///
/// [`Unmet`]: the first need, in the order stated, that nothing meets; or
/// a composition that cannot be made of the recipes and the tree.
pub fn resolved<'a>(
    line: &[Recipe],
    base: Base<'_>,
    stated: &[Stated<'a>],
) -> Result<Vec<Met<'a>>, Unmet> {
    let steps = || stated.iter().map(|stated| (*stated, &stated.step.uses));
    // No need stated, nothing to compose.
    if steps().all(|(_, needs)| needs.is_empty()) {
        return Ok(Vec::new());
    }
    // The image's own composition -- what its base's recipes ship and its
    // tree draws -- and the line's, the base's tree in it too.
    let (own, tree, laid) = match base {
        Base::Recipes { tree, laid } => {
            let recipes: Vec<Recipe> = line
                .iter()
                .filter(|recipe| laid.contains_key(recipe.name.recipe_name()))
                .cloned()
                .collect();
            (
                Some(composed(&recipes, Some(tree), line, steps())?),
                Some(tree),
                laid.keys().map(ToString::to_string).collect(),
            )
        }
        Base::Debian { .. } => (None, None, BTreeSet::new()),
    };
    let whole = composed(line, tree, line, steps())?;
    let mut met = Vec::new();
    for (stated, needs) in steps() {
        for need in needs {
            let debian_s = matches!(base, Base::Debian { .. }) && links(need);
            let by = if debian_s {
                Meeting::Debian
            } else if let Some(Provision::Met(providers)) =
                own.as_ref().map(|composition| composition.resolve(need))
            {
                Meeting::Base(recipes_among(&providers))
            } else {
                match whole.resolve(need) {
                    // What the base lays of it is there: the rest is laid.
                    Provision::Met(providers) => Meeting::Taken(
                        recipes_among(&providers)
                            .difference(&laid)
                            .cloned()
                            .collect(),
                    ),
                    // What a program reads that the line does not ship
                    // is met by Debian's packages only where the tree
                    // holds it.
                    Provision::Unmet(_) if matches!(base, Base::Debian { tree } if in_the_tree(tree, need)) => {
                        Meeting::Debian
                    }
                    Provision::Unmet(interfaces) => {
                        return Err(Unmet::Unmet {
                            module: stated.module,
                            summary: stated.step.summary.clone(),
                            declared: stated.step.declared.clone().map(Box::new),
                            need: need.text(),
                            interfaces: interfaces
                                .into_iter()
                                .map(|interface| Node::Interface(interface).to_string())
                                .collect(),
                        });
                    }
                }
            };
            met.push(Met { stated, need, by });
        }
    }
    Ok(met)
}

/// The recipes among `providers`, by name: a component of another kind --
/// a package of Debian's, which no composition of the producer draws -- is
/// none.
fn recipes_among(providers: &BTreeSet<Node>) -> BTreeSet<String> {
    let recipe = |provider: &Node| match provider {
        Node::Component(Component::Local(recipe)) => Some(recipe.name.to_string()),
        _ => None,
    };
    providers.iter().filter_map(recipe).collect()
}

/// Whether `tree` holds what `need`, one on what a program reads
/// ([`links`] says it is none other), asks for: the file or directory at
/// its path, every link on the way followed; a catalogue of its text
/// domain in a language's messages, where gettext looks
/// (`/usr/share/locale/<language>/LC_MESSAGES/<domain>.mo`). A need of
/// another kind is none the tree is asked for.
fn in_the_tree(tree: &Rootfs, need: &Need) -> bool {
    match need.interface() {
        Interface::Path(path) => tree
            .resolve(&path.to_string(), LastComponent::Follow)
            .is_ok_and(|resolved| tree.entry(&format!("/{}", resolved.holder())).is_some()),
        Interface::Slot(Slot {
            family: Family::Gettext,
            key,
        }) => {
            let catalogue = format!("/LC_MESSAGES/{key}.mo");
            (tree.entries().range("usr/share/locale/".to_owned()..))
                .take_while(|(path, _)| path.starts_with("usr/share/locale/"))
                .any(|(path, _)| {
                    path.strip_prefix("usr/share/locale/")
                        .and_then(|rest| rest.strip_suffix(&catalogue))
                        .is_some_and(|language| !language.is_empty() && !language.contains('/'))
                })
        }
        _ => false,
    }
}

/// The composition of `recipes`' outputs ([`listed`]), of the edges
/// `tree`'s files draw where there is one, each owned by the recipe of
/// `line` that ships it ([`owner`], [`crate::edges::draw`]), and of each
/// step's needs, each step's module a root of intent ([`needed`]).
fn composed<'a>(
    recipes: &[Recipe],
    tree: Option<&Rootfs>,
    line: &[Recipe],
    steps: impl Iterator<Item = (Stated<'a>, &'a BTreeSet<Need>)>,
) -> Result<Composition, Unmet> {
    let mut builder = Builder::new();
    listed(recipes, &mut builder).map_err(Unmet::Unspelled)?;
    if let Some(tree) = tree {
        let owned = |path: &str| owner(line, path);
        // What a file does not say draws no edge, and a need through it
        // reads unmet, said by its interface.
        crate::edges::draw(tree, &Tree::System, &owned, &mut builder);
    }
    for (stated, needs) in steps {
        needed(
            &Intent::Module(stated.module.word().to_owned()),
            &format!(
                "the {} module's step \"{}\"",
                stated.module, stated.step.summary
            ),
            needs,
            &mut builder,
        );
    }
    builder
        .build()
        .map_err(|why| Unmet::Composed(Box::new(why)))
}

#[cfg(test)]
pub(crate) mod tests {
    //! A typed need met by the recipe whose declared runtime outputs
    //! provide its interface, never by a recipe a module names (roadmap
    //! M15.65 as the exit from Debian points it, the brief's correction of
    //! 2026-12-23): the kinds of output (a file, a link, a directory; the
    //! runtime part and the development part) over needs met by one recipe,
    //! by two, and by none, against the line's own recipes' declarations.

    use std::collections::BTreeSet;

    use atomos_composition::{
        Builder, Composition, Family, Intent, Need, Node, Provision, Slot, Tree,
    };
    use atomos_graph::Relation;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_objects::{BusName, NormalPath};
    use atomos_recipe::Recipe;
    use atomos_testkit::elf::Builder as Object;

    use super::{Base, Meeting, Stated, component, links, listed, located};
    use super::{Unmet, in_the_tree, needed, owner, recipes_among, resolved};

    pub(crate) fn line() -> Vec<Recipe> {
        atomos_base_line::recipes()
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)))
    }

    pub(crate) fn recipe<'a>(recipes: &'a [Recipe], name: &str) -> &'a Recipe {
        recipes
            .iter()
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("the line has {name}"))
    }

    /// A recipe of the line's form named `name`, of the project of its
    /// name, whose runtime part is `runtime`, each output a line
    /// `<kind>: <path>`, a file's mode 0644.
    pub(crate) fn shipping(name: &str, runtime: &[&str]) -> Recipe {
        let mut shipping = recipe(&line(), "xz").clone();
        shipping.name = atomos_yaml::read(name)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        shipping.project = shipping.name.clone();
        let outputs: String = runtime
            .iter()
            .map(|output| match output.strip_prefix("file: ") {
                Some(_) => format!("- {output}\n  mode: \"0644\"\n"),
                None => format!("- {output}\n"),
            })
            .collect();
        shipping.outputs = atomos_yaml::read(&format!("runtime:\n{outputs}"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        shipping
    }

    pub(crate) fn path(text: &str) -> NormalPath {
        NormalPath::read(text).expect("a path")
    }

    /// The members of the interface `text` names in `composition`: the
    /// interfaces no need is made for, a unit and a session bus's name,
    /// read where the need of another kind is resolved.
    fn members(composition: &Composition, text: &str) -> BTreeSet<String> {
        let graph = composition.graph();
        let node =
            Node::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        graph.node(&node).map_or_default(|at| {
            graph
                .dependencies(at)
                .filter(|step| step.relation == Relation::HasMember)
                .map(|step| step.to.to_string())
                .collect()
        })
    }

    /// `builder` with a module that needs `needs`, built.
    fn needing(mut builder: Builder, needs: &[Need]) -> Composition {
        needed(
            &Intent::Module("journal".to_owned()),
            "the module journal",
            needs,
            &mut builder,
        );
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The composition of `recipes`' outputs and of a module that needs
    /// `needs`.
    fn composed(recipes: &[Recipe], needs: &[Need]) -> Composition {
        let mut builder = Builder::new();
        listed(recipes, &mut builder)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        needing(builder, needs)
    }

    fn by(recipes: &[&Recipe]) -> Provision {
        Provision::Met(
            recipes
                .iter()
                .map(|recipe| Node::Component(component(recipe)))
                .collect(),
        )
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_soname_a_path_and_a_link_of_the_runtime_part_are_met_by_their_recipe() {
        let recipes = line();
        let gcrypt = recipe(&recipes, "libgcrypt");
        let needs = [
            Need::soname("libgcrypt.so.20"),
            Need::path(path("/usr/lib/libgcrypt.so.20")),
            Need::path(path("/usr/lib/libgcrypt.so.20.9.0")),
        ];
        let composition = composed(&recipes, &needs);
        for need in &needs {
            assert_eq!(composition.resolve(need), by(&[gcrypt]), "{}", need.text());
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// What only other recipes build against is never shipped, so no need
    /// meets it: a header, the unversioned link.
    #[test]
    fn the_development_part_meets_no_need() {
        let recipes = line();
        let needs = [
            Need::path(path("/usr/include/gcrypt.h")),
            Need::soname("libgcrypt.so"),
            Need::soname("libnothing.so.1"),
        ];
        let composition = composed(&recipes, &needs);
        for need in &needs {
            assert_eq!(
                composition.resolve(need),
                Provision::Unmet(BTreeSet::from([need.interface().clone()])),
                "{}",
                need.text()
            );
        }
    }

    /// Verifies: REQ-IMAGE-348, REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// Two recipes that ship one library, each in a directory the loader
    /// searches -- `/lib` in merged `/usr`'s spelling among them --, are
    /// two members of its group, either of which meets it: both are said.
    /// (One path is one recipe's: a second owner of a file the record
    /// refuses, as the base's laying does.)
    #[test]
    fn a_soname_two_recipes_ship_in_two_searched_directories_is_met_by_both() {
        let recipes = line();
        let twice = shipping(
            "gcrypt-again",
            &["file: /lib/x86_64-linux-gnu/libgcrypt.so.20"],
        );
        let both = [recipe(&recipes, "libgcrypt").clone(), twice.clone()];
        let need = Need::soname("libgcrypt.so.20");
        assert_eq!(
            composed(&both, std::slice::from_ref(&need)).resolve(&need),
            by(&[recipe(&recipes, "libgcrypt"), &twice])
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: exhaustive. Oracle: specification.
    /// Every runtime output of every recipe of the line is its recipe's,
    /// by its path: the recipes' declarations are what meets a need.
    #[test]
    fn every_runtime_output_of_the_line_meets_a_need_on_its_path_by_its_own_recipe() {
        let recipes = line();
        let needs: Vec<(Need, &Recipe)> = recipes
            .iter()
            .flat_map(|recipe| {
                recipe
                    .outputs
                    .runtime
                    .iter()
                    .map(move |output| (Need::path(path(&output.path.to_string())), recipe))
            })
            .collect();
        assert!(needs.len() > 20, "the line ships {}", needs.len());
        let composition = composed(
            &recipes,
            &needs
                .iter()
                .map(|(need, _)| need.clone())
                .collect::<Vec<_>>(),
        );
        for (need, recipe) in &needs {
            assert_eq!(composition.resolve(need), by(&[recipe]), "{}", need.text());
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// A system unit, a person's unit, a system service's activation file,
    /// a catalogue and a directory, each meeting the need its place names;
    /// a session service's file, a file named as no unit and the files
    /// below a directory meet none but their paths' (the module's
    /// documentation: a session's activation file says its name only in
    /// its contents).
    #[test]
    fn each_place_an_output_is_found_by_meets_its_need() {
        let shipping = shipping(
            "places",
            &[
                "file: /usr/lib/systemd/system/tpm2-abrmd.service",
                "file: /usr/lib/systemd/user/pipewire.socket",
                "file: /usr/share/dbus-1/system-services/org.freedesktop.login1.service",
                "file: /usr/share/dbus-1/services/org.gnome.clocks.service",
                "file: /usr/share/dbus-1/system-services/README",
                "file: /usr/lib/systemd/system/README",
                "file: /usr/share/locale/de/LC_MESSAGES/gnome-clocks.mo",
                "directory: /usr/lib/gstreamer-1.0",
            ],
        );
        let met = [
            Need::bus_name(BusName::read("org.freedesktop.login1").expect("a bus name")),
            Need::text_domain("gnome-clocks"),
            Need::path(path("/usr/lib/gstreamer-1.0")),
            Need::path(path("/usr/share/dbus-1/system-services/README")),
            Need::path(path("/usr/lib/systemd/system/README")),
            Need::path(path("/usr/share/dbus-1/services/org.gnome.clocks.service")),
        ];
        let unmet = [
            Need::soname("gstreamer-1.0"),
            Need::path(path("/usr/lib/gstreamer-1.0/libgstcoreelements.so")),
        ];
        let composition = composed(
            std::slice::from_ref(&shipping),
            &[met.as_slice(), unmet.as_slice()].concat(),
        );
        for need in &met {
            assert_eq!(
                composition.resolve(need),
                by(&[&shipping]),
                "{}",
                need.text()
            );
        }
        for need in &unmet {
            assert_eq!(
                composition.resolve(need),
                Provision::Unmet(BTreeSet::from([need.interface().clone()])),
                "{}",
                need.text()
            );
        }
        let member = BTreeSet::from([Node::Component(component(&shipping)).to_string()]);
        for unit in [
            "interface:unit:tpm2-abrmd.service",
            "interface:unit:pipewire.socket",
        ] {
            assert_eq!(members(&composition, unit), member, "{unit}");
        }
        assert_eq!(
            members(&composition, "interface:dbus:session:org.gnome.clocks"),
            BTreeSet::new()
        );
    }

    /// Verifies: REQ-IMAGE-348, REQ-IMAGE-350. Technique: boundary. Oracle: specification.
    /// The place a catalogue is found by, and the places next to it that
    /// fill no slot: another category, another suffix, no domain, a
    /// subdirectory, the locale directory's own files, another data
    /// directory, a library.
    #[test]
    fn a_catalogue_is_found_by_its_place_alone() {
        let domain = |key: &str| {
            Some(Slot {
                family: Family::Gettext,
                key: key.to_owned(),
            })
        };
        let cases = [
            (
                "/usr/share/locale/de/LC_MESSAGES/libgweather-4.mo",
                domain("libgweather-4"),
            ),
            (
                "/usr/share/locale/sr@latin/LC_MESSAGES/libgweather-4.mo",
                domain("libgweather-4"),
            ),
            ("/usr/share/locale/de/LC_TIME/libgweather-4.mo", None),
            ("/usr/share/locale/de/LC_MESSAGES/libgweather-4.po", None),
            ("/usr/share/locale/de/LC_MESSAGES/.mo", None),
            ("/usr/share/locale/de/LC_MESSAGES/a/b.mo", None),
            ("/usr/share/locale/de/LC_MESSAGES", None),
            ("/usr/share/locale/locale.alias", None),
            ("/usr/local/share/locale/de/LC_MESSAGES/x.mo", None),
            ("/usr/lib/libgcrypt.so.20", None),
        ];
        for (text, expected) in cases {
            assert_eq!(located(&path(text)), expected, "{text}");
        }
    }

    /// Verifies: REQ-IMAGE-347, REQ-IMAGE-348. Technique: scenario, partition. Oracle: specification.
    /// The TPM Software Stack's needs on a tree laid from two recipes:
    /// systemd's library names its feature `tpm` in three dlopen notes
    /// (decision 0264 as amended 2026-12-24), which `edges::draw` draws
    /// with the upstream project the library's recipe declares as the
    /// feature's owner ([`owner`]) -- the recipe named `systemd`, one
    /// renamed, and one split from systemd's release as its libraries
    /// alone each meet the need on `systemd:tpm`, and a recipe named
    /// `systemd` of another project meets none; the recipe that ships the
    /// three libraries and the device's TCTI meets both needs, and one
    /// library short leaves the feature unmet by that library. Held to:
    /// the coordinator's ruling on the review's third finding (a feature's
    /// owner is the project the recipe declares).
    #[test]
    fn the_tpm_stack_is_met_through_systemd_s_notes_by_the_recipe_that_ships_its_libraries() {
        const SHARED: &str = "/usr/lib/systemd/libsystemd-shared-260.so";
        const TSS: [&str; 3] = ["libtss2-esys.so.0", "libtss2-rc.so.0", "libtss2-mu.so.0"];
        let mut library = Object::new();
        library.named(14, "libsystemd-shared-260.so");
        for soname in TSS {
            library.note(
                b"FDO",
                0x407c_0c0a,
                format!(
                    "[{{\"feature\":\"tpm\",\"description\":\"Support for TPM\",\
                     \"priority\":\"suggested\",\"soname\":[\"{soname}\"]}}]\0"
                )
                .as_bytes(),
            );
        }
        let of_project = |name: &str, project: &str| -> Recipe {
            let mut recipe = shipping(name, &[&format!("file: {SHARED}")]);
            recipe.project = atomos_yaml::read(project)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            recipe
        };
        let stack = |sonames: &[&str]| -> Recipe {
            let outputs: Vec<String> = sonames
                .iter()
                .chain(&["libtss2-tcti-device.so.0"])
                .map(|soname| format!("file: /usr/lib/{soname}"))
                .collect();
            shipping(
                "tpm2-tss",
                &outputs.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        };
        let needs = [
            Need::feature("systemd", "tpm"),
            Need::soname("libtss2-tcti-device.so.0"),
        ];
        let resolved = |systemd: &Recipe, tss: &Recipe| -> Vec<Provision> {
            let recipes = [systemd.clone(), tss.clone()];
            let mut rootfs = Rootfs::new();
            rootfs
                .write(SHARED, &library.bytes(), 0o644)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut builder = Builder::new();
            listed(&recipes, &mut builder)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let owned = |file: &str| owner(&recipes, file);
            let undrawn = crate::edges::draw(&rootfs, &Tree::System, &owned, &mut builder);
            assert_eq!(undrawn, []);
            let composition = needing(builder, &needs);
            needs.iter().map(|need| composition.resolve(need)).collect()
        };
        let whole = stack(&TSS);
        for systemd in [
            of_project("systemd", "systemd"),
            of_project("systemd-renamed", "systemd"),
            of_project("systemd-libraries", "systemd"),
        ] {
            assert_eq!(
                resolved(&systemd, &whole),
                [by(&[&whole]), by(&[&whole])],
                "{}",
                systemd.name
            );
        }
        assert_eq!(
            resolved(&of_project("systemd", "elogind"), &whole),
            [
                Provision::Unmet(BTreeSet::from([Need::feature("systemd", "tpm")
                    .interface()
                    .clone()])),
                by(&[&whole])
            ]
        );
        let short = stack(&TSS[..2]);
        assert_eq!(
            resolved(&of_project("systemd", "systemd"), &short),
            [
                Provision::Unmet(BTreeSet::from([Need::soname("libtss2-mu.so.0")
                    .interface()
                    .clone()])),
                by(&[&short])
            ]
        );
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition. Oracle: specification.
    /// Each kind of need; a linking need and a data need above Debian's
    /// packages, met by a recipe's output and by none, of any module's step
    /// and of the k3s module's alike: a linking need is met by one base
    /// (D-20261231-2152), above Debian's packages only a need on what a
    /// program reads asked of the line, none excepted until the k3s stack's
    /// check 1 stands (the coordinator, 2027-01-01); one on what a program
    /// reads that neither the line nor the tree holds -- a path, a text
    /// domain -- met by nothing.
    #[test]
    fn a_linking_need_is_met_by_one_base() {
        use atomos_modulekit::limit::Limit;
        use atomos_modulekit::module::ModuleId;
        use atomos_modulekit::step::Step;

        for need in [
            Need::soname("libgcrypt.so.20"),
            Need::feature("systemd", "tpm"),
            Need::element("oggdemux"),
            Need::bus_name(BusName::read("org.freedesktop.login1").expect("a bus name")),
        ] {
            assert!(links(&need), "{}", need.text());
        }
        for need in [
            Need::path(path("/usr/bin/loadkeys")),
            Need::text_domain("kbd"),
        ] {
            assert!(!links(&need), "{}", need.text());
        }
        let recipes = line();
        let needs = [
            Need::soname("libgcrypt.so.20"),
            Need::path(path("/usr/lib/libgcrypt.so.20")),
            Need::path(path("/usr/share/nothing")),
        ];
        let keyring =
            Step::new(ModuleId::new("keyring"), "seal", Limit::minutes(1)).using(needs.clone());
        let k3s = Step::new(ModuleId::new("k3s"), "run the cluster", Limit::minutes(1))
            .using(needs.clone());
        let stated = [
            Stated {
                module: keyring.module,
                step: &keyring,
            },
            Stated {
                module: k3s.module,
                step: &k3s,
            },
        ];
        let gcrypt = Meeting::Taken(BTreeSet::from(["libgcrypt".to_owned()]));
        // What Debian's packages laid: the path the line does not ship, and
        // a catalogue of a domain of theirs.
        let mut tree = Rootfs::new();
        for file in [
            "/usr/share/nothing",
            "/usr/share/locale/de/LC_MESSAGES/debian-only.mo",
        ] {
            tree.write(file, b"Debian's", 0o644).expect("a file");
        }
        let debian = Base::Debian { tree: &tree };
        let met: Vec<(String, String, Meeting)> = resolved(&recipes, debian, &stated)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)))
            .into_iter()
            .map(|met| (met.stated.module.to_string(), met.need.text(), met.by))
            .collect();
        let expected: Vec<(String, String, Meeting)> = [
            // Each step's needs in their order: paths before sonames.
            ("keyring", &needs[1], gcrypt.clone()),
            ("keyring", &needs[2], Meeting::Debian),
            ("keyring", &needs[0], Meeting::Debian),
            ("k3s", &needs[1], gcrypt.clone()),
            ("k3s", &needs[2], Meeting::Debian),
            ("k3s", &needs[0], Meeting::Debian),
        ]
        .into_iter()
        .map(|(module, need, by)| (module.to_owned(), need.text(), by))
        .collect();
        assert_eq!(met, expected);
        assert_eq!(
            resolved(&recipes, debian, &[]).map(|met| met.len()).ok(),
            Some(0)
        );
        // What a program reads: the tree's where the line does not ship it,
        // refused where the tree does not hold it either.
        for (need, held) in [
            (Need::text_domain("debian-only"), true),
            (Need::text_domain("nowhere"), false),
            (Need::path(path("/usr/share/nowhere")), false),
            (Need::path(path("/usr/share/locale/de/LC_MESSAGES")), true),
        ] {
            let reads = Step::new(
                ModuleId::new("keyboard"),
                "write the keymap",
                Limit::minutes(1),
            )
            .using([need.clone()]);
            let stated = [Stated {
                module: reads.module,
                step: &reads,
            }];
            match resolved(&recipes, debian, &stated) {
                Ok(met) => {
                    assert!(held, "{} met", need.text());
                    assert_eq!(met[0].by, Meeting::Debian, "{}", need.text());
                }
                Err(refused) => {
                    let text = atomos_error::said(&refused);
                    assert!(
                        !held
                            && matches!(&refused, Unmet::Unmet { need: named, .. } if *named == need.text()),
                        "{text}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-IMAGE-348. Technique: partition, boundary. Oracle: specification.
    /// What a file is of and what the tree is asked, at the edges of their
    /// partitions: a file below a directory a recipe installs whole is that
    /// recipe's, one beside it or whose name only begins as the directory's
    /// is not; a need on what a program loads is none the tree is asked for,
    /// whatever it holds; a package of Debian's among the providers is no
    /// recipe.
    #[test]
    fn a_file_below_a_whole_directory_is_its_recipe_s_and_a_package_is_no_recipe() {
        let recipes = [shipping(
            "greeting-data",
            &["directory: /usr/share/greeting"],
        )];
        for (file, of) in [
            ("/usr/share/greeting", true),
            ("/usr/share/greeting/hello.txt", true),
            ("/usr/share/greeting/more/hi.txt", true),
            ("/usr/share/greetings/hello.txt", false),
            ("/usr/share/hello.txt", false),
        ] {
            assert_eq!(owner(&recipes, file).is_some(), of, "{file}");
        }
        let mut tree = Rootfs::new();
        tree.write("/usr/lib/libgreeting.so.1", b"a library", 0o644)
            .expect("a file");
        assert!(in_the_tree(
            &tree,
            &Need::path(path("/usr/lib/libgreeting.so.1"))
        ));
        assert!(!in_the_tree(&tree, &Need::soname("libgreeting.so.1")));
        let package = atomos_composition::Package {
            name: "greeting".to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
        };
        let providers = BTreeSet::from([
            Node::Component(component(&recipes[0])),
            Node::Component(atomos_composition::Component::Debian(package)),
        ]);
        assert_eq!(
            recipes_among(&providers),
            BTreeSet::from(["greeting-data".to_owned()])
        );
    }
}
