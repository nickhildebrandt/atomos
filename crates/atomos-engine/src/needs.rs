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
//! - its path, in merged `/usr`'s one spelling;
//! - its name as a soname, where it is a shared object's file in a
//!   directory the loader searches ([`Loader::trusted`]), which opens a
//!   library there by the name a program needs;
//! - its unit, where a service manager loads units from its directory
//!   ([`atomos_config::schema::UNIT_DIRECTORIES`]);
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
//! file's features owned by its recipe's upstream project ([`owner`]).

use atomos_composition::{
    Builder, Component, Derivation, Family, File, Intent, Interface, Need, Node, Package, Reason,
    Slot, Tree,
};
use atomos_elf::Loader;
use atomos_graph::{Relation, Strength};
use atomos_objects::{Bus, BusName, DbusName, NormalPath, UnitName, Unspelled};
use atomos_oci::manifest::ARCHITECTURE;
use atomos_recipe::outputs::Kind;
use atomos_recipe::{Line, Recipe};

/// The data directory of `line`'s layout, in its one spelling.
fn data(line: &Line) -> String {
    format!("{}/share", line.layout.prefix)
}

/// The package of atomos's own a recipe's outputs are:
/// `component:local:<name>_<version>_amd64`.
#[must_use]
pub fn component(recipe: &Recipe) -> Component {
    Component::Local(Package {
        name: recipe.name.as_str().to_owned(),
        version: recipe.version.as_str().to_owned(),
        architecture: ARCHITECTURE.to_owned(),
    })
}

/// The upstream project the file at `path` of a tree laid from `recipes`
/// belongs to, as [`crate::edges::draw`] asks: the project the recipe whose
/// runtime output it is declares, which owns the features the file's
/// dlopen notes name -- never the recipe's name, so that a recipe split
/// from one release, or renamed, keeps meeting a need on the feature. None
/// for a file no recipe ships.
#[must_use]
pub fn owner(recipes: &[Recipe], path: &str) -> Option<String> {
    recipes
        .iter()
        .find(|recipe| {
            recipe
                .outputs
                .runtime
                .iter()
                .any(|output| output.path.to_string() == path)
        })
        .map(|recipe| recipe.project.as_str().to_owned())
}

/// The directories a file is found by in, each in its one spelling.
struct Places {
    /// Where the loader looks for a library by its name.
    libraries: Vec<String>,
    /// Where a service manager loads units from.
    units: Vec<String>,
    /// Where the system bus finds its services' activation files.
    activation: String,
    /// The data directory, below which gettext's catalogues lie.
    data: String,
}

impl Places {
    /// The places of a tree of `line`'s layout.
    fn of(line: &Line) -> Self {
        // Each in merged `/usr`'s spelling, as an output's path is: `/lib`
        // is `/usr/lib`.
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
            units: atomos_config::schema::UNIT_DIRECTORIES
                .iter()
                .filter_map(|directory| spelled(directory))
                .collect(),
            activation: format!("{}/dbus-1/system-services", data(line)),
            data: data(line),
        }
    }
}

/// Draws into `builder` what each of `recipes`, of `line`, provides (the
/// module's documentation says what), each edge with the output that says
/// it as its evidence.
///
/// # Errors
///
/// [`Unspelled`] for an output's path that is no path in merged `/usr`'s
/// one spelling; never for a recipe the line reads, whose paths are
/// normalised (`atomos_recipe::value::ImagePath`).
pub fn listed(line: &Line, recipes: &[Recipe], builder: &mut Builder) -> Result<(), Unspelled> {
    let places = Places::of(line);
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
        if let Some(slot) = in_place(&self.data, path) {
            found.push((Interface::Slot(slot), Derivation::Registry));
        }
        found
    }
}

/// The slot a file of a tree of `line`'s layout fills by its place alone,
/// where its registry is a directory its program looks in by name: a
/// gettext catalogue, `<data>/locale/<locale>/LC_MESSAGES/<domain>.mo`,
/// which `bindtextdomain(3)` finds for its text domain in any language.
/// None for any other file.
#[must_use]
pub fn located(line: &Line, path: &NormalPath) -> Option<Slot> {
    in_place(&data(line), path)
}

/// [`located`] below the data directory `data`.
fn in_place(data: &str, path: &NormalPath) -> Option<Slot> {
    let text = path.to_string();
    let mut parts = text.strip_prefix(&format!("{data}/locale/"))?.split('/');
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

#[cfg(test)]
mod tests {
    //! A typed need met by the recipe whose declared runtime outputs
    //! provide its interface, never by a recipe a module names (roadmap
    //! M15.65 as the exit from Debian points it, the brief's correction of
    //! 2026-12-23): the kinds of output (a file, a link, a directory; the
    //! runtime part and the development part) over needs met by one recipe,
    //! by two, and by none, against the line's own recipes' declarations.

    use std::collections::BTreeSet;

    use atomos_base_line::BASE;
    use atomos_composition::{
        Builder, Composition, Family, Intent, Need, Node, Provision, Slot, Tree,
    };
    use atomos_graph::Relation;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_objects::{BusName, NormalPath};
    use atomos_recipe::Recipe;
    use atomos_testkit::elf::Builder as Object;

    use super::{component, listed, located, needed, owner};

    fn line() -> Vec<Recipe> {
        atomos_base_line::recipes()
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused)))
    }

    fn recipe<'a>(recipes: &'a [Recipe], name: &str) -> &'a Recipe {
        recipes
            .iter()
            .find(|recipe| recipe.name.as_str() == name)
            .unwrap_or_else(|| panic!("the line has {name}"))
    }

    /// A recipe of the line's form named `name`, of the project of its
    /// name, whose runtime part is `runtime`, each output a line
    /// `<kind>: <path>`, a file's mode 0644.
    fn shipping(name: &str, runtime: &[&str]) -> Recipe {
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

    fn path(text: &str) -> NormalPath {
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
        listed(&BASE, recipes, &mut builder)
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
            assert_eq!(located(&BASE, &path(text)), expected, "{text}");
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
            listed(&BASE, &recipes, &mut builder)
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
}
