// SPDX-License-Identifier: Apache-2.0

//! Typed needs and what meets them (decision 0264's typed needs, research
//! depmodel §5.6; roadmap M15.65).
//!
//! A module states what its work uses as a [`Need`] on an interface, never
//! as the name of what provides it: a path it runs or reads, a shared
//! object it loads by its soname, a feature a program's `.note.dlopen`
//! names, a role a plugin plays, an element, a text domain's catalogue, a
//! name on the system bus. Which component meets each is the composition's to say, from what
//! the providers declare and what their files draw ([`Composition::resolve`]),
//! so that the provider can change -- a recipe in place of a Debian package
//! (decision 0300) -- and no module changes with it.
//!
//! | Need | Its interface | Met by |
//! |---|---|---|
//! | a path | `interface:path:/usr/bin/tpm2_createprimary` | what ships the path |
//! | a soname | `interface:soname:libgcrypt.so.20` | what ships a file of the name where the loader looks |
//! | a feature | `interface:feature:systemd:tpm` | every library the feature's notes require, or one of a note's alternatives |
//! | a role | `interface:slot:egl:vendor`, `...:vulkan:icd`, `...:gbm:backend` | every package with a working entry of the role, any one of them |
//! | an element | `interface:slot:gst:element:oggdemux` | the plugin that registers it; verified only, never chosen by ([`Need::verified_only`]) |
//! | a text domain | `interface:slot:gettext:libgweather-4` | what ships the domain's catalogue in any language |
//! | a bus name | `interface:dbus:system:org.freedesktop.login1` | what ships its activation file on the system bus |
//!
//! GLib's and GTK's own kinds -- a GIO extension point's module
//! (`gio:tls-backend`), a gdk-pixbuf loader by its MIME type
//! (`pixbuf:<mime>`), a GSettings schema -- are no kind of need: their
//! registries are still drawn ([`Slot::gio`]), but GLib and GTK leave atomos
//! with its own UI library (the owner, 2026-12-26), and no module's work
//! asks for one. A session bus's name is none either: a session's
//! activation files are not where its bus asks, so nothing draws one.//!
//! An interface is a group of its providers, one of n (decision 0264): it
//! is met when one of its members is, and a member that is an interface
//! itself is met only by its own members; a role's group -- `egl:vendor`
//! and the others -- holds every provider, so that the hardware categories
//! choose among them (Q-466), never the need. An interface that requires
//! others -- a feature of several notes, each of whose libraries is needed
//! (decision 0264 as amended 2026-12-24) -- is met only when each is.

use std::collections::BTreeSet;

use atomos_graph::Relation;

use crate::footprint::Need;
use crate::name::BusName;
use crate::node::{Family, Feature, Interface, Node, PluginRole, Slot};
use crate::object::{Bus, DbusName};
use crate::path::NormalPath;
use crate::record::Composition;

impl Need {
    /// A path the work runs or reads.
    #[must_use]
    pub fn path(path: NormalPath) -> Self {
        Self(Interface::Path(path))
    }

    /// A shared object the work loads by `soname`. The texts a need is
    /// made of are its interface's (the module's documentation): a part
    /// with a `:` where the text has one reads back as another need, which
    /// a module's test of what it declares finds.
    #[must_use]
    pub fn soname(soname: &str) -> Self {
        Self(Interface::Soname(soname.to_owned()))
    }

    /// The feature `name` of `owner`'s `.note.dlopen`: `systemd`'s `tpm`.
    #[must_use]
    pub fn feature(owner: &str, name: &str) -> Self {
        Self(Interface::Feature(Feature {
            owner: owner.to_owned(),
            name: name.to_owned(),
        }))
    }

    /// A role some plugin plays, whichever plugin it is: an EGL vendor, a
    /// Vulkan driver, a GBM backend.
    #[must_use]
    pub fn role(role: PluginRole) -> Self {
        Self(Interface::Slot(role.slot()))
    }

    /// The GStreamer element `name`.
    #[must_use]
    pub fn element(name: &str) -> Self {
        Self(Interface::Slot(Slot {
            family: Family::Gst,
            key: format!("element:{name}"),
        }))
    }

    /// The gettext text domain `domain`: its message catalogue, which
    /// `bindtextdomain(3)` finds by the domain's name in any language.
    #[must_use]
    pub fn text_domain(domain: &str) -> Self {
        Self(Interface::Slot(Slot {
            family: Family::Gettext,
            key: domain.to_owned(),
        }))
    }

    /// The name `name` on the system bus, which the bus starts its
    /// service for by its activation file. A name on a session bus is no
    /// need: a session's activation files are not where its bus asks.
    #[must_use]
    pub fn bus_name(name: BusName) -> Self {
        Self(Interface::Dbus(DbusName {
            bus: Bus::System,
            name,
        }))
    }

    /// The interface the need is on, which what meets it is a member of
    /// or provides.
    #[must_use]
    pub fn interface(&self) -> &Interface {
        &self.0
    }

    /// Whether the need is verified only and never chooses what meets it:
    /// a GStreamer element, as the media module ships every codec's
    /// plugins and an app's elements are held to what they bring (the
    /// owner, 2026-12-22 ~07:45; decision 0264's "not chosen").
    #[must_use]
    pub fn verified_only(&self) -> bool {
        matches!(
            &self.0,
            Interface::Slot(Slot {
                family: Family::Gst,
                ..
            })
        )
    }

    /// Its text: the interface's, as the composition's nodes are written
    /// (`interface:feature:systemd:tpm`).
    #[must_use]
    pub fn text(&self) -> String {
        Node::Interface(self.0.clone()).to_string()
    }
}

/// What a composition answers for a need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// Met, by these components: every member of every group the need
    /// reaches that is met, so that several of one group are alternatives
    /// and each is a provider.
    Met(BTreeSet<Node>),
    /// Not met: each interface the need reaches that too few providers
    /// meet, the need's own where it reaches no other.
    Unmet(BTreeSet<Interface>),
}

impl Composition {
    /// What meets `need` in the composition (the module's documentation
    /// says how).
    #[must_use]
    pub fn resolve(&self, need: &Need) -> Resolution {
        match self.meet(&need.0) {
            Ok(providers) => Resolution::Met(providers),
            Err(missing) => Resolution::Unmet(missing),
        }
    }

    /// The providers of `interface`, or the interfaces that leave it unmet.
    /// The walk ends: by the grammar of edges (`crate::reason`) an
    /// interface reaches another only from a feature to a soname and from
    /// an account or a group to a package, whose members are components.
    fn meet(&self, interface: &Interface) -> Result<BTreeSet<Node>, BTreeSet<Interface>> {
        let unmet = || Err(BTreeSet::from([interface.clone()]));
        let graph = self.graph();
        let Some(at) = graph.node(&Node::Interface(interface.clone())) else {
            return unmet();
        };
        // The group's members, one of which meets it (decision 0264: an
        // interface's group needs one), and what it requires besides, each
        // of which must be met.
        let (mut members, mut met, mut required) = (0, 0, 0);
        let mut providers = BTreeSet::new();
        let mut members_missing = BTreeSet::new();
        let mut missing = BTreeSet::new();
        for step in graph.dependencies(at) {
            let Node::Interface(further) = step.to else {
                // A component, which the grammar reaches from an interface
                // only as a member of its group.
                members += 1;
                met += 1;
                providers.insert(step.to.clone());
                continue;
            };
            let found = self.meet(further);
            if step.relation == Relation::HasMember {
                members += 1;
                match found {
                    Ok(found) => {
                        met += 1;
                        providers.extend(found);
                    }
                    Err(left) => members_missing.extend(left),
                }
            } else {
                required += 1;
                match found {
                    Ok(found) => providers.extend(found),
                    Err(left) => missing.extend(left),
                }
            }
        }
        if members + required == 0 {
            return unmet();
        }
        if members > 0 && met == 0 {
            missing.extend(members_missing);
        }
        if missing.is_empty() {
            Ok(providers)
        } else {
            Err(missing)
        }
    }
}

#[cfg(test)]
mod tests {
    //! Each kind of need over met by one, met by two of one group, and
    //! unmet: decision 0264's typed needs as research depmodel §5.6 tables
    //! them, a need met by what its interface's group holds, one of n, and
    //! a feature of several notes by each note's library.

    use std::collections::BTreeSet;

    use atomos_graph::{Relation, Strength};

    use super::Resolution;
    use crate::footprint::Need;
    use crate::name::BusName;
    use crate::node::{Interface, Node, PluginRole};
    use crate::path::NormalPath;
    use crate::reason::{Derivation, Priority, Reason};
    use crate::record::{Builder, Composition};

    fn node(text: &str) -> Node {
        Node::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn interface(text: &str) -> Interface {
        match node(&format!("interface:{text}")) {
            Node::Interface(interface) => interface,
            other => panic!("{other} is no interface"),
        }
    }

    const ESYS: &str = "component:local:tpm2-tss_4.1.3_amd64";
    const MESA: &str = "component:local:mesa_25.3.2_amd64";
    const NVIDIA: &str = "component:debian:libnvidia-egl_550.163-1_amd64";
    const GCRYPT: &str = "component:local:libgcrypt_1.11.2_amd64";
    const OTHER_GCRYPT: &str = "component:debian:libgcrypt20_1.11.0-7_amd64";

    /// A composition with an edge of each kind a need meets through:
    /// `(from, relation, to, derivation)`.
    fn composition(edges: &[(&str, Relation, &str, Derivation)]) -> Composition {
        let mut builder = Builder::new();
        for (from, relation, to, derivation) in edges {
            let (from, to) = (node(from), node(to));
            builder.node(from.clone()).node(to.clone()).edge(
                from,
                *relation,
                to,
                Reason {
                    derivation: *derivation,
                    evidence: "the test's".to_owned(),
                },
            );
        }
        builder
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn met(providers: &[&str]) -> Resolution {
        Resolution::Met(providers.iter().map(|text| node(text)).collect())
    }

    fn unmet(interfaces: &[&str]) -> Resolution {
        Resolution::Unmet(interfaces.iter().map(|text| interface(text)).collect())
    }

    const HARD: Relation = Relation::Requires(Strength::Hard);
    const MEMBER: Relation = Relation::HasMember;

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    #[test]
    fn a_path_is_met_by_what_ships_it_and_unmet_where_nothing_does() {
        let shipped = composition(&[(
            "interface:path:/usr/bin/tpm2_createprimary",
            MEMBER,
            ESYS,
            Derivation::Listed,
        )]);
        let path = |text: &str| Need::path(NormalPath::read(text).expect("a path"));
        assert_eq!(
            shipped.resolve(&path("/usr/bin/tpm2_createprimary")),
            met(&[ESYS])
        );
        assert_eq!(
            shipped.resolve(&path("/usr/bin/tpm2_nvread")),
            unmet(&["path:/usr/bin/tpm2_nvread"])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    #[test]
    fn a_soname_two_packages_ship_is_met_by_either_and_names_both() {
        let two = composition(&[
            (
                "interface:soname:libgcrypt.so.20",
                MEMBER,
                GCRYPT,
                Derivation::Listed,
            ),
            (
                "interface:soname:libgcrypt.so.20",
                MEMBER,
                OTHER_GCRYPT,
                Derivation::Listed,
            ),
        ]);
        assert_eq!(
            two.resolve(&Need::soname("libgcrypt.so.20")),
            met(&[GCRYPT, OTHER_GCRYPT])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// systemd's `tpm` feature is three notes, each one library: a need on
    /// it is met only where every one is.
    #[test]
    fn a_feature_of_several_notes_is_met_by_each_of_its_libraries_and_unmet_by_one_missing() {
        const TSS: [&str; 3] = [
            "interface:soname:libtss2-esys.so.0",
            "interface:soname:libtss2-rc.so.0",
            "interface:soname:libtss2-mu.so.0",
        ];
        let notes = TSS.map(|soname| {
            (
                "interface:feature:systemd:tpm",
                HARD,
                soname,
                Derivation::Note(Priority::Suggested),
            )
        });
        let shipped = TSS.map(|soname| (soname, MEMBER, ESYS, Derivation::Listed));
        let tpm = Need::feature("systemd", "tpm");
        assert_eq!(
            composition(&[notes.as_slice(), shipped.as_slice()].concat()).resolve(&tpm),
            met(&[ESYS])
        );
        assert_eq!(
            composition(&[notes.as_slice(), &shipped[..2]].concat()).resolve(&tpm),
            unmet(&["soname:libtss2-mu.so.0"])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// A feature of one note names alternatives (UAPI.12): one met meets it.
    #[test]
    fn a_feature_of_one_note_is_met_by_one_of_its_alternatives() {
        let one = composition(&[
            (
                "interface:feature:systemd:qrencode",
                MEMBER,
                "interface:soname:libqrencode.so.4",
                Derivation::Note(Priority::Suggested),
            ),
            (
                "interface:feature:systemd:qrencode",
                MEMBER,
                "interface:soname:libqrencode.so.3",
                Derivation::Note(Priority::Suggested),
            ),
            (
                "interface:soname:libqrencode.so.4",
                MEMBER,
                "component:debian:libqrencode4_4.1.1-2_amd64",
                Derivation::Listed,
            ),
        ]);
        assert_eq!(
            one.resolve(&Need::feature("systemd", "qrencode")),
            met(&["component:debian:libqrencode4_4.1.1-2_amd64"])
        );
        let none = composition(&[
            (
                "interface:feature:systemd:qrencode",
                MEMBER,
                "interface:soname:libqrencode.so.4",
                Derivation::Note(Priority::Suggested),
            ),
            (
                "interface:feature:systemd:qrencode",
                MEMBER,
                "interface:soname:libqrencode.so.3",
                Derivation::Note(Priority::Suggested),
            ),
        ]);
        assert_eq!(
            none.resolve(&Need::feature("systemd", "qrencode")),
            unmet(&["soname:libqrencode.so.3", "soname:libqrencode.so.4"])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// `egl:vendor` names no driver: every vendor is a member, and any one
    /// meets it (Q-466: which ship is the hardware categories').
    #[test]
    fn a_role_two_vendors_fill_is_met_by_both_and_one_nobody_fills_is_not() {
        let two = composition(&[
            (
                "interface:slot:egl:vendor",
                MEMBER,
                MESA,
                Derivation::Registry,
            ),
            (
                "interface:slot:egl:vendor",
                MEMBER,
                NVIDIA,
                Derivation::Registry,
            ),
        ]);
        assert_eq!(
            two.resolve(&Need::role(PluginRole::EglVendor)),
            met(&[MESA, NVIDIA])
        );
        assert_eq!(
            two.resolve(&Need::role(PluginRole::VulkanDriver)),
            unmet(&["slot:vulkan:icd"])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_domain_and_an_element_are_met_by_their_registries_members() {
        let registries = composition(&[
            (
                "interface:slot:gettext:libgweather-4",
                MEMBER,
                "component:local:libgweather_4.4.4_amd64",
                Derivation::Registry,
            ),
            (
                "interface:slot:gst:element:oggdemux",
                MEMBER,
                "component:local:gst-plugins-base_1.28.10_amd64",
                Derivation::Registry,
            ),
        ]);
        assert_eq!(
            registries.resolve(&Need::text_domain("libgweather-4")),
            met(&["component:local:libgweather_4.4.4_amd64"])
        );
        assert_eq!(
            registries.resolve(&Need::element("oggdemux")),
            met(&["component:local:gst-plugins-base_1.28.10_amd64"])
        );
        assert_eq!(
            registries.resolve(&Need::element("vorbisdec")),
            unmet(&["slot:gst:element:vorbisdec"])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// An account a package makes is met through the package's interface,
    /// which only the package installed meets (decision 0264's `accounts`).
    #[test]
    fn an_account_is_met_only_where_a_package_that_makes_it_is_there() {
        let made = composition(&[
            (
                "interface:account:tss",
                MEMBER,
                "interface:package:tpm-udev",
                Derivation::Accounts,
            ),
            (
                "interface:package:tpm-udev",
                MEMBER,
                "component:debian:tpm-udev_0.6+nmu1_all",
                Derivation::Field(crate::reason::Field::Package),
            ),
        ]);
        let tss = Need(interface("account:tss"));
        assert_eq!(
            made.resolve(&tss),
            met(&["component:debian:tpm-udev_0.6+nmu1_all"])
        );
        let unmade = composition(&[(
            "interface:account:tss",
            MEMBER,
            "interface:package:tpm-udev",
            Derivation::Accounts,
        )]);
        assert_eq!(unmade.resolve(&tss), unmet(&["package:tpm-udev"]));
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// A bus name its activation file's package meets; an interface that is
    /// a node with no provider is unmet by itself.
    #[test]
    fn a_bus_name_is_met_by_its_activation_files_owner() {
        let name = |text: &str| Need::bus_name(BusName::read(text).expect("a bus name"));
        let activated = composition(&[(
            "interface:dbus:system:org.freedesktop.login1",
            MEMBER,
            "component:debian:systemd_257.9-1_amd64",
            Derivation::Listed,
        )]);
        assert_eq!(
            activated.resolve(&name("org.freedesktop.login1")),
            met(&["component:debian:systemd_257.9-1_amd64"])
        );
        let mut alone = Builder::new();
        alone.node(node("interface:dbus:system:org.freedesktop.timedate1"));
        let alone = alone
            .build()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            alone.resolve(&name("org.freedesktop.timedate1")),
            unmet(&["dbus:system:org.freedesktop.timedate1"])
        );
    }

    /// Verifies: REQ-IMAGE-347. Technique: partition. Oracle: specification.
    /// Every constructor's need is the interface its text names, read back
    /// as itself; only an element is verified only.
    #[test]
    fn every_kind_of_need_is_written_as_its_interface_and_only_an_element_is_verified_only() {
        let needs = [
            (
                Need::path(NormalPath::read("/usr/bin/kmod").expect("a path")),
                "interface:path:/usr/bin/kmod",
            ),
            (
                Need::soname("libgcrypt.so.20"),
                "interface:soname:libgcrypt.so.20",
            ),
            (
                Need::feature("systemd", "tpm"),
                "interface:feature:systemd:tpm",
            ),
            (
                Need::role(PluginRole::GbmBackend),
                "interface:slot:gbm:backend",
            ),
            (
                Need::element("oggdemux"),
                "interface:slot:gst:element:oggdemux",
            ),
            (
                Need::text_domain("libgweather-4"),
                "interface:slot:gettext:libgweather-4",
            ),
            (
                Need::bus_name(BusName::read("org.freedesktop.login1").expect("a bus name")),
                "interface:dbus:system:org.freedesktop.login1",
            ),
        ];
        let verified: BTreeSet<String> = needs
            .iter()
            .filter(|(need, _)| need.verified_only())
            .map(|(need, _)| need.text())
            .collect();
        assert_eq!(
            verified,
            BTreeSet::from(["interface:slot:gst:element:oggdemux".to_owned()])
        );
        for (need, text) in needs {
            assert_eq!(need.text(), text);
            assert_eq!(node(text), Node::Interface(need.0), "{text}");
        }
    }
}
