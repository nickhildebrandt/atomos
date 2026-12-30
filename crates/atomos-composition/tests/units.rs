// SPDX-License-Identifier: Apache-2.0

//! Units, drop-ins and enablements as resources (roadmap M3.142): the
//! enablement's realiser, the claims a unit and a drop-in make on its
//! directives, and the places the unit kinds own. A unit's and a drop-in's
//! realiser wait for the unit module to render their text.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::realise::{Body, Identifiers, Refusal, View};
use atomos_composition::realisers::{Realised, Realisers};
use atomos_composition::resource::{DropIn, Enablement, Mode, Sections, Start, Unit, Value};
use atomos_composition::{Claim, Resource};
use atomos_objects::{
    Aggregate, DirectiveName, DropInTarget, Line, Name, NormalPath, Object, ProjectPath,
    SectionName,
};

use common::{path, unit, valid_name};

fn said<E: std::error::Error>(error: &E) -> String {
    atomos_error::said(error)
}

/// The value `text` is, with no identifier in it.
fn value(text: &str) -> Value {
    Value::text(Line::read(text).unwrap_or_else(|error| panic!("{}", said(&error))))
}

/// The sections `entries` say, each directive in its order.
fn declared_sections(entries: &[(&str, &[(&str, &str)])]) -> Sections {
    entries
        .iter()
        .map(|(section, directives)| {
            (
                SectionName::read(section).unwrap_or_else(|error| panic!("{}", said(&error))),
                directives
                    .iter()
                    .map(|(directive, text)| {
                        (
                            DirectiveName::read(directive)
                                .unwrap_or_else(|error| panic!("{}", said(&error))),
                            value(text),
                        )
                    })
                    .collect(),
            )
        })
        .collect()
}

fn declared_unit(text: &str, entries: &[(&str, &[(&str, &str)])]) -> Resource {
    Resource::Unit(Unit {
        name: unit(text),
        sections: declared_sections(entries),
    })
}

fn drop_in(target: &str, file: &str, entries: &[(&str, &[(&str, &str)])]) -> Resource {
    Resource::DropIn(DropIn {
        target: DropInTarget::read(target).unwrap_or_else(|error| panic!("{}", said(&error))),
        name: valid_name(file),
        sections: declared_sections(entries),
    })
}

fn enablement(text: &str, start: Start) -> Resource {
    Resource::Enablement(Enablement {
        unit: unit(text),
        start,
    })
}

/// A composition with the accounts `kea` (uid 120, gid 130) and the group
/// `video` (44), the machine's own units at `own`, and the drop-ins
/// `beside`, which every unit's drop-ins' aggregate holds.
#[derive(Default)]
struct Composed {
    /// Where the machine's own units' files are.
    own: BTreeSet<String>,
    /// The drop-ins of the composition.
    beside: Vec<Resource>,
}

impl View for Composed {
    fn account(&mut self, account: &Name) -> Option<Identifiers> {
        (account.text() == "kea").then_some(Identifiers { uid: 120, gid: 130 })
    }

    fn group(&mut self, group: &Name) -> Option<u32> {
        (group.text() == "video").then_some(44)
    }

    fn path(&mut self, _: &NormalPath) -> Option<[u8; 32]> {
        None
    }

    fn entry(&mut self, _: &NormalPath) -> Option<atomos_composition::realise::Entry> {
        None
    }

    fn listing(&mut self, _: &NormalPath) -> Option<Vec<String>> {
        None
    }

    fn absent(&mut self, at: &NormalPath) -> bool {
        !self.own.contains(at.text())
    }

    fn project(&mut self, _: &ProjectPath) -> Option<Vec<u8>> {
        None
    }

    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource> {
        self.beside
            .iter()
            .filter(|resource| {
                matches!((resource, aggregate), (Resource::DropIn(drop_in), Aggregate::DropIns(target))
                    if drop_in.target == *target)
            })
            .cloned()
            .collect()
    }

    fn pin(&mut self, _: &Name) -> Option<[u8; 32]> {
        None
    }

    fn download(&mut self, _: &Name) -> Option<Vec<u8>> {
        None
    }

    fn source_date(&mut self) -> u64 {
        0
    }
}

/// The realisers the crate holds, the enablement's among them.
fn realisers() -> Realisers {
    Realisers::built()
}

/// `resource` realised in `world`, through the one entry every realisation
/// passes, its reads held to its footprint.
fn realised_in(world: &mut Composed, resource: &Resource) -> Result<Realised, Refusal> {
    realisers().realise(resource, world)
}

/// The refusal of `resource`, as it is said.
fn refusal_of(resource: &Resource) -> String {
    match realised_in(&mut Composed::default(), resource) {
        Ok(realised) => panic!("{resource:?} was realised: {realised:?}"),
        Err(refusal) => said(&refusal),
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: state-transition. Oracle: specification.
///
/// A unit's enablements -- wanted, masked, wanted again, required,
/// aliased -- with the set of links in the tree the expected state, for a
/// unit of the machine's own and a package's, a template's instance among
/// them, as systemctl(1) makes them (`enable`, `add-requires`, `mask`): by
/// the unit file's absolute path. Each state's tree is what its resources
/// realise, whatever the state before it, so that going back to a state
/// gives its tree again.
#[test]
fn an_enablement_s_links_follow_its_states() {
    let mut world = Composed {
        own: BTreeSet::from(["/etc/systemd/system/kea-dhcp4.service".to_owned()]),
        ..Composed::default()
    };
    let mut links = |states: &[Resource]| -> BTreeMap<String, String> {
        let mut tree = BTreeMap::new();
        for state in states {
            let made = realised_in(&mut world, state)
                .unwrap_or_else(|error| panic!("{state:?}: {}", said(&error)));
            for (at, entry) in made.patch.entries() {
                let Body::Link(target) = &entry.body else {
                    panic!("{state:?} made no link");
                };
                assert_eq!(entry.mode, Mode::LINK);
                tree.insert(at.text().to_owned(), target.text().to_owned());
            }
        }
        tree
    };
    let wanted = enablement("kea-dhcp4", Start::WantedBy(unit("multi-user.target")));
    let masked = enablement("kea-dhcp4", Start::Masked);
    let as_wanted = BTreeMap::from([(
        "/etc/systemd/system/multi-user.target.wants/kea-dhcp4.service".to_owned(),
        "/etc/systemd/system/kea-dhcp4.service".to_owned(),
    )]);
    assert_eq!(links(std::slice::from_ref(&wanted)), as_wanted);
    assert_eq!(
        links(std::slice::from_ref(&masked)),
        BTreeMap::from([(
            "/etc/systemd/system/kea-dhcp4.service".to_owned(),
            "/dev/null".to_owned()
        )])
    );
    assert_eq!(links(std::slice::from_ref(&wanted)), as_wanted);
    // A package's unit, by its absolute path; a template's instance by its
    // template's file; an alias beside it.
    assert_eq!(
        links(&[
            enablement(
                "getty@tty2",
                Start::RequiredBy(unit("boot-complete.target"))
            ),
            enablement("kea-dhcp4", Start::Alias(unit("dhcp.service"))),
            enablement("nftables", Start::Alias(unit("firewall.service"))),
        ]),
        BTreeMap::from([
            (
                "/etc/systemd/system/boot-complete.target.requires/getty@tty2.service".to_owned(),
                "/usr/lib/systemd/system/getty@.service".to_owned()
            ),
            (
                "/etc/systemd/system/dhcp.service".to_owned(),
                "/etc/systemd/system/kea-dhcp4.service".to_owned()
            ),
            (
                "/etc/systemd/system/firewall.service".to_owned(),
                "/usr/lib/systemd/system/nftables.service".to_owned()
            ),
        ])
    );
    let told = refusal_of(&enablement("kea-dhcp4", Start::Alias(unit("dhcp.socket"))));
    assert!(
        told.contains("an alias names a unit of its own type"),
        "{told}"
    );
}

/// The first object one of `resources`' footprints claims alone that
/// another claims at all -- alone, or adding to it: decision 0276's
/// contradiction, an intersection of claims, judged here on the footprints
/// themselves. The build's own judgement waits for the record to draw the
/// footprints of these kinds (roadmap M3.142's "Left"): today it draws
/// none, so that no build refuses what this refuses yet.
fn contradiction(resources: &[&Resource]) -> Option<Object> {
    let footprints: Vec<_> = resources
        .iter()
        .map(|resource| resource.footprint())
        .collect();
    footprints.iter().enumerate().find_map(|(n, first)| {
        first.claims.iter().find_map(|claim| {
            let Claim::Exclusive(object) = claim else {
                return None;
            };
            footprints
                .iter()
                .enumerate()
                .filter(|(m, _)| *m != n)
                .any(|(_, second)| second.claims.iter().any(|other| other.object() == object))
                .then(|| object.clone())
        })
    })
}

/// A service unit as the systemd base module declares one from a
/// program's manifest: the baseline's directives among its walls.
fn atomos_s_unit() -> Resource {
    declared_unit(
        "atomos-ingress-follow.service",
        &[
            (
                "Service",
                &[
                    ("ExecStart", "/usr/lib/atomos/atomos-ingress-follow"),
                    ("DynamicUser", "yes"),
                    ("NoNewPrivileges", "yes"),
                    ("ProtectSystem", "strict"),
                    ("SystemCallFilter", "@system-service"),
                    ("CapabilityBoundingSet", ""),
                    ("Restart", "on-failure"),
                ],
            ),
            ("Unit", &[("After", "network-online.target")]),
        ],
    )
}

/// Verifies: REQ-RESOURCE-54. Technique: combinatorial. Oracle: specification.
///
/// Every combination of (a baseline scalar, a unit's default scalar, a
/// list any resource adds to, a widening list, a deciding scalar), (over
/// atomos's unit, over a person's own declared unit, beside atomos's
/// drop-in over a package's unit) and (the unit says it, it leaves it
/// unsaid): a contradiction at the footprints or none, as the coordinator
/// ruled on 2026-12-28 -- the unit writes alone its walls' directives, whom
/// it runs as, the code it runs and every widening list, said or not; a
/// default it says (`Restart=`, `Nice=`, `CPUQuota=`) a drop-in may set
/// otherwise; drop-ins over a unit no resource writes add up a widening
/// list -- after the primitivesplan study's §2.9 and §2.10, CD-F1 (a),
/// CD-F5 (b), systemd.exec(5). A person's drop-in over their own unit
/// meets the same claims as one over atomos's: the footprint holds no
/// declarant, and telling a person's own pair -- CD-F1's acknowledged
/// weakening -- from a contradiction with atomos's component is the
/// judgement's, by the declarations' frames (decision 0276).
#[test]
fn a_second_writer_of_what_a_unit_decides_contradicts_and_of_a_default_or_an_addition_does_not() {
    // (section, directive, value, a unit claims it unsaid, two drop-ins
    // over a package's unit contradict)
    let cases = [
        ("Service", "NoNewPrivileges", "no", true, true),
        ("Service", "ProtectSystem", "full", true, true),
        ("Service", "Restart", "always", false, true),
        ("Service", "Nice", "5", false, true),
        ("Service", "CPUQuota", "50%", false, true),
        ("Service", "Environment", "A=1", false, false),
        ("Service", "IPAddressDeny", "any", false, false),
        ("Service", "InaccessiblePaths", "/home", false, false),
        ("Service", "SupplementaryGroups", "video", true, false),
        ("Service", "ExecStartPre", "+/usr/bin/true", true, false),
        ("Service", "ReadWritePaths", "/etc", true, false),
        ("Service", "ReadWriteDirectories", "/etc", true, false),
        ("Service", "InaccessibleDirectories", "/home", false, false),
        ("Service", "LoadCredential", "x:/etc/shadow", true, false),
        ("Service", "UnsetEnvironment", "PATH", true, false),
        ("Service", "User", "root", true, true),
        ("Service", "RootImage", "/srv/other.raw", true, true),
        ("Unit", "Description", "x", false, true),
        ("Unit", "After", "a.service", false, false),
        ("Unit", "BindTo", "a.service", false, false),
    ];
    for (section, directive, text, claims_unsaid, beside_contradicts) in cases {
        for (unit_name, says) in [
            ("atomos-ingress-follow.service", false),
            ("site.service", true),
        ] {
            // atomos's unit, leaving the directive unsaid; and a person's
            // own unit saying it.
            let written = match (says, section) {
                (false, _) => atomos_s_unit(),
                (true, "Service") => declared_unit(
                    unit_name,
                    &[(
                        "Service",
                        &[("ExecStart", "/usr/bin/site"), (directive, "x")],
                    )],
                ),
                (true, _) => declared_unit(
                    unit_name,
                    &[
                        ("Service", &[("ExecStart", "/usr/bin/site")]),
                        (section, &[(directive, "x")]),
                    ],
                ),
            };
            let over = drop_in(unit_name, "person", &[(section, &[(directive, text)])]);
            let met = contradiction(&[&written, &over]);
            // Said or not, a list any resource adds to and a default are
            // added to or set otherwise; what the unit decides is its alone.
            assert_eq!(
                met.is_some(),
                claims_unsaid,
                "{directive}={text} over {unit_name} ({}): {met:?}",
                if says { "said" } else { "unsaid" }
            );
        }
        // Over a package's unit, beside atomos's drop-in setting it.
        let ours = drop_in(
            "nftables.service",
            "atomos",
            &[(section, &[(directive, "x")])],
        );
        let theirs = drop_in(
            "nftables.service",
            "person",
            &[(section, &[(directive, text)])],
        );
        assert_eq!(
            contradiction(&[&ours, &theirs]).is_some(),
            beside_contradicts,
            "{directive} beside another drop-in"
        );
    }
}

/// Verifies: REQ-RESOURCE-54. Technique: partition. Oracle: specification.
///
/// A security invariant (class S: the baseline cannot be bypassed), held
/// by its breakers at the footprints: a drop-in weakening a unit atomos
/// writes -- by its baseline, its walls, what it runs, the code it runs and
/// whom it runs as --, against the same drop-in over a unit nobody else
/// writes (CD-F1 (a): a person's `NoNewPrivileges=no` on atomos's unit is
/// an error; the study's §2.10: `User=root` in any drop-in), against what a
/// unit leaves to its defaults. What the drop-in's realiser will refuse
/// beyond the claims waits for it (roadmap M3.142).
#[test]
fn a_drop_in_weakening_atomos_s_unit_is_refused() {
    for (directive, text) in [
        ("NoNewPrivileges", "no"),
        ("User", "root"),
        ("Group", "root"),
        ("DynamicUser", "no"),
        ("SystemCallFilter", "@privileged"),
        ("AmbientCapabilities", "CAP_SYS_ADMIN"),
        ("ExecStartPre", "+/usr/bin/sh"),
        ("ExecStartPost", "!/usr/bin/sh"),
        ("LoadCredential", "x:/etc/shadow"),
        ("EnvironmentFile", "/srv/environment"),
        ("SecureBits", "keep-caps"),
        ("PrivateDevices", "no"),
        ("RootImage", "/srv/other.raw"),
        ("RootDirectory", "/srv/other"),
        ("ExtensionImages", "/srv/extension.raw"),
        ("UnsetEnvironment", "PATH"),
    ] {
        let weakening = drop_in(
            "atomos-ingress-follow.service",
            "weaker",
            &[("Service", &[(directive, text)])],
        );
        let met = contradiction(&[&atomos_s_unit(), &weakening]);
        assert!(
            met.as_ref().is_some_and(|object| object
                .to_string()
                .ends_with(&format!("#Service.{directive}"))),
            "{directive}={text}: {met:?}"
        );
        // Alone, over a unit no resource writes, it is the one writer.
        assert_eq!(contradiction(&[&weakening]), None, "{directive}");
    }
    // What a unit leaves to its defaults a drop-in sets otherwise.
    for (directive, text) in [("Restart", "always"), ("Nice", "5"), ("CPUQuota", "50%")] {
        let other = drop_in(
            "atomos-ingress-follow.service",
            "person",
            &[("Service", &[(directive, text)])],
        );
        assert_eq!(
            contradiction(&[&atomos_s_unit(), &other]),
            None,
            "{directive}"
        );
    }
    // A socket's processes run as its own section says, as a service's
    // do: whom it runs them as and what it runs before it listens are its
    // unit's, said or not.
    let socket = declared_unit("x.socket", &[("Socket", &[("ListenStream", "/run/x")])]);
    // The service it starts, what it runs before it stops and every
    // listener are its unit's too (systemd.socket(5)).
    for directive in [
        "User",
        "ExecStartPre",
        "ExecStopPre",
        "Service",
        "ListenUSBFunction",
    ] {
        let weakening = drop_in("x.socket", "weaker", &[("Socket", &[(directive, "root")])]);
        assert!(
            contradiction(&[&socket, &weakening]).is_some(),
            "[Socket] {directive}"
        );
    }
}

/// Verifies: REQ-RESOURCE-55. Technique: partition, metamorphic. Oracle: specification, relation.
///
/// The places a daemon's, a udev link file's and a unit's drop-ins are
/// read from and the places beside them (systemd-system.conf(5),
/// logind.conf(5), systemd.link(5)); and the directory of the target a
/// path names is the path's own.
#[test]
fn a_drop_in_directory_is_known_by_its_target() {
    for (at, target) in [
        ("/etc/systemd/logind.conf.d/a.conf", "logind.conf"),
        (
            "/etc/systemd/network/99-default.link.d/a.conf",
            "99-default.link",
        ),
        ("/etc/systemd/system/x.service.d/a.conf", "x.service"),
    ] {
        let held = DropInTarget::holding(&path(at));
        assert_eq!(
            held.as_ref().map(ToString::to_string).as_deref(),
            Some(target),
            "{at}"
        );
        let directory = held.map(|target| target.directory().text().to_owned());
        assert_eq!(
            directory.as_deref(),
            at.rsplit_once('/').map(|(directory, _)| directory),
            "{at}"
        );
    }
    for free in [
        "/etc/systemd/logind.conf",
        "/etc/systemd/network/10-a.network",
        "/etc/systemd/network/10-a.netdev.d/a.conf",
        "/etc/systemd/logind.conf.d",
        "/etc/systemd/a/logind.conf.d/a.conf",
        "/etc/logind.conf.d/a.conf",
        "/usr/lib/systemd/system/x.service.d/a.conf",
        "/etc/systemd/system/x.service.d/a/b.conf",
    ] {
        assert_eq!(DropInTarget::holding(&path(free)), None, "{free}");
    }
}
