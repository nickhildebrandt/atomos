// SPDX-License-Identifier: Apache-2.0

//! Units, drop-ins and enablements as resources (roadmap M3.142): their
//! realisers, the one writer of a unit's text, the claims a unit and a
//! drop-in make on its directives, and the places the unit kinds own.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::realise::{Body, Identifiers, Refusal, View};
use atomos_composition::realisers::{Realised, Realisers};
use atomos_composition::resource::{DropIn, Enablement, Mode, Piece, Sections, Start, Unit, Value};
use atomos_composition::{Claim, Resource, unit_text};
use atomos_objects::{
    Aggregate, DirectiveName, DropInTarget, Line, Name, NormalPath, Object, ProjectPath,
    SectionName,
};
use proptest::prelude::{prop_assert_eq, proptest};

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

/// The realisers the crate holds, the three kinds' among them.
fn realisers() -> Realisers {
    Realisers::built()
}

/// `resource` realised in `world`, through the one entry every realisation
/// passes, its reads held to its footprint.
fn realised_in(world: &mut Composed, resource: &Resource) -> Result<Realised, Refusal> {
    realisers().realise(resource, world)
}

/// `resource` realised in a world with no unit of the machine's own.
fn realised_bare(resource: &Resource) -> Realised {
    realised_in(&mut Composed::default(), resource)
        .unwrap_or_else(|error| panic!("{resource:?}: {}", said(&error)))
}

/// The one entry of `resource`'s patch: its path, and its file's text or
/// its link's target.
fn entry(resource: &Resource) -> (String, String, u16) {
    let realised = realised_bare(resource);
    let entries = realised.patch.entries();
    assert_eq!(entries.len(), 1, "{resource:?}");
    let (at, entry) = entries
        .iter()
        .next()
        .unwrap_or_else(|| panic!("{resource:?} realised nothing"));
    assert_eq!((entry.uid, entry.gid), (0, 0), "{resource:?}");
    let body = match &entry.body {
        Body::File(bytes) => String::from_utf8(bytes.clone()).unwrap_or_else(|error| {
            panic!("{}", said(&error));
        }),
        Body::Link(target) => target.text().to_owned(),
        Body::Directory => panic!("{resource:?} realised a directory"),
    };
    (at.text().to_owned(), body, entry.mode.bits())
}

/// The refusal of `resource`, as it is said.
fn refusal_of(resource: &Resource) -> String {
    match realised_in(&mut Composed::default(), resource) {
        Ok(realised) => panic!("{resource:?} was realised: {realised:?}"),
        Err(refusal) => said(&refusal),
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// The classes: the sections a unit holds (`[Unit]`, its type's,
/// `[Install]`, declared in another order), the pieces of a value (text, a
/// user's and a group's identifier), and the characters systemd reads
/// otherwise -- `%` anywhere, a specifier, and `$` in a command line, a
/// variable --, each said as it is; expected from systemd.unit(5),
/// systemd.service(5) and systemd.syntax(7) and the writer's one order.
#[test]
fn a_unit_is_written_beside_the_machine_s_units_its_sections_in_one_order() {
    let mut kea = declared_sections(&[
        ("Install", &[("WantedBy", "multi-user.target")]),
        (
            "Service",
            &[
                (
                    "ExecStart",
                    "/usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4.conf $x",
                ),
                ("NoNewPrivileges", "yes"),
                ("SystemCallFilter", "@system-service"),
                ("SystemCallFilter", "~@privileged"),
                ("LoadCredential", "x:/srv/a%h"),
                ("WorkingDirectory", "/srv/50%n"),
            ],
        ),
        ("Unit", &[("Description", "Kea DHCPv4 100% $HOME")]),
    ]);
    let identifiers =
        DirectiveName::read("Environment").unwrap_or_else(|error| panic!("{}", said(&error)));
    let line = |text: &str| {
        Piece::Text(Line::read(text).unwrap_or_else(|error| panic!("{}", said(&error))))
    };
    kea.entry(SectionName::read("Service").unwrap_or_else(|error| panic!("{}", said(&error))))
        .or_default()
        .push((
            identifiers,
            Value(vec![
                line("OWNER="),
                Piece::Uid(valid_name("kea")),
                line(":"),
                Piece::Gid(valid_name("video")),
            ]),
        ));
    let resource = Resource::Unit(Unit {
        name: unit("kea-dhcp4"),
        sections: kea,
    });
    assert_eq!(
        entry(&resource),
        (
            "/etc/systemd/system/kea-dhcp4.service".to_owned(),
            "[Unit]\nDescription=Kea DHCPv4 100%% $HOME\n\n\
             [Service]\nExecStart=/usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4.conf $$x\n\
             NoNewPrivileges=yes\nSystemCallFilter=@system-service\n\
             SystemCallFilter=~@privileged\nLoadCredential=x:/srv/a%%h\n\
             WorkingDirectory=/srv/50%%n\nEnvironment=OWNER=120:44\n\n\
             [Install]\nWantedBy=multi-user.target\n"
                .to_owned(),
            0o644
        )
    );
    // A socket's command before it stops is a command line too: its `$`
    // doubled, which systemd would expand (systemd.socket(5)).
    let socket = declared_unit(
        "x.socket",
        &[(
            "Socket",
            &[
                ("ListenStream", "/run/x"),
                ("ExecStopPre", "/bin/echo $HOME"),
            ],
        )],
    );
    assert_eq!(
        entry(&socket).1,
        "[Socket]\nListenStream=/run/x\nExecStopPre=/bin/echo $$HOME\n"
    );
    // Its reads are the identifiers it names, each of its footprint.
    let reads: Vec<String> = realised_bare(&resource)
        .reads
        .iter()
        .map(|read| format!("{read:?}"))
        .collect();
    assert_eq!(reads.len(), 2, "{reads:?}");
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// The classes: a drop-in's targets -- a unit, a daemon's configuration, a
/// udev link file (systemd.unit(5), systemd-system.conf(5),
/// systemd.link(5)).
#[test]
fn a_drop_in_is_written_into_its_target_s_directory() {
    for (resource, at, text) in [
        (
            drop_in(
                "nftables.service",
                "atomos",
                &[("Unit", &[("After", "a.service")])],
            ),
            "/etc/systemd/system/nftables.service.d/atomos.conf",
            "[Unit]\nAfter=a.service\n",
        ),
        (
            drop_in(
                "logind.conf",
                "atomos",
                &[("Login", &[("HandleLidSwitch", "suspend")])],
            ),
            "/etc/systemd/logind.conf.d/atomos.conf",
            "[Login]\nHandleLidSwitch=suspend\n",
        ),
        (
            drop_in(
                "99-default.link",
                "atomos",
                &[("Link", &[("NamePolicy", "keep kernel")]), ("Match", &[])],
            ),
            "/etc/systemd/network/99-default.link.d/atomos.conf",
            "[Link]\nNamePolicy=keep kernel\n\n[Match]\n",
        ),
    ] {
        assert_eq!(entry(&resource), (at.to_owned(), text.to_owned(), 0o644));
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// The classes: a section systemd ignores where it stands -- another
/// type's in a unit, one in a target, `[Install]` in a drop-in, a unit's in
/// a link file's --, a kind of unit that has no file, a directive the
/// shipped systemd reads in another section or nowhere (its own
/// `--dump-configuration-items`), and the sections and directives it reads
/// (systemd.unit(5), systemd.scope(5), systemd.link(5)).
#[test]
fn a_section_systemd_would_ignore_is_refused() {
    for (resource, named) in [
        (
            declared_unit("x.service", &[("Socket", &[("ListenStream", "1")])]),
            "[Socket]",
        ),
        (
            declared_unit("x.target", &[("Service", &[("Type", "oneshot")])]),
            "[Service]",
        ),
        (
            drop_in(
                "x.service",
                "a",
                &[("Install", &[("WantedBy", "b.target")])],
            ),
            "[Install]",
        ),
        (
            drop_in("x.socket", "a", &[("Service", &[("Type", "simple")])]),
            "[Service]",
        ),
        (
            drop_in("a.link", "a", &[("Unit", &[("After", "b.service")])]),
            "[Unit]",
        ),
        (declared_unit("session-1.scope", &[]), "a scope"),
        (
            declared_unit("atomos-a@x.service", &[("Service", &[("User", "a")])]),
            "an instance is made from its template's file, atomos-a@.service",
        ),
        (
            declared_unit("x.service", &[("Service", &[("After", "a.service")])]),
            "reads no After= in [Service]",
        ),
        (
            drop_in("x.service", "a", &[("Unit", &[("ExecStart", "/bin/x")])]),
            "reads no ExecStart= in [Unit]",
        ),
        (
            declared_unit("x.service", &[("Service", &[("PrivateEverything", "yes")])]),
            "reads no PrivateEverything= in [Service]",
        ),
    ] {
        let told = refusal_of(&resource);
        assert!(told.contains(named), "{told}");
    }
    for resource in [
        declared_unit(
            "x.timer",
            &[("Timer", &[("OnCalendar", "daily")]), ("Install", &[])],
        ),
        declared_unit("x.target", &[("Unit", &[("Wants", "a.service")])]),
        declared_unit("dev-a.device", &[("Unit", &[])]),
        declared_unit("x.automount", &[("Automount", &[("Where", "/x")])]),
        declared_unit("x.swap", &[("Swap", &[("What", "/dev/a")])]),
        declared_unit("x.path", &[("Path", &[("PathExists", "/x")])]),
        declared_unit("x.slice", &[("Slice", &[("MemoryMax", "1G")])]),
        drop_in("x.mount", "a", &[("Mount", &[("Options", "ro")])]),
        drop_in(
            "a.link",
            "a",
            &[
                ("Link", &[("MACAddressPolicy", "none")]),
                ("SR-IOV", &[("VirtualFunction", "0")]),
            ],
        ),
        drop_in(
            "session-1.scope",
            "a",
            &[("Scope", &[("RuntimeMaxSec", "1h")])],
        ),
    ] {
        let _ = realised_bare(&resource);
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: boundary, fault-injection. Oracle: specification.
///
/// A backslash as the last character, and one before it (systemd.syntax(7):
/// a line ending in one goes on in the next); and an identifier the
/// composition has none of, injected.
#[test]
fn a_value_systemd_would_read_otherwise_cannot_be_said() {
    // A backslash at the end cannot be declared: no line ends in one. One
    // before the end is written as it is.
    assert!(Line::read("/bin/a \\").is_err());
    assert_eq!(
        entry(&declared_unit(
            "x.service",
            &[("Service", &[("ExecStart", "/bin/a \\ b")])],
        ))
        .1,
        "[Service]\nExecStart=/bin/a \\ b\n"
    );
    let nobody = Resource::DropIn(DropIn {
        target: DropInTarget::read("x.service").unwrap_or_else(|error| panic!("{}", said(&error))),
        name: valid_name("a"),
        sections: BTreeMap::from([(
            SectionName::read("Service").unwrap_or_else(|error| panic!("{}", said(&error))),
            vec![(
                DirectiveName::read("User").unwrap_or_else(|error| panic!("{}", said(&error))),
                Value(vec![Piece::Uid(valid_name("nobody-here"))]),
            )],
        )]),
    });
    let told = refusal_of(&nobody);
    assert!(told.contains("no account nobody-here"), "{told}");
    // The same in a unit's own file, named by the unit.
    let unit_of_nobody = Resource::Unit(Unit {
        name: unit("x.service"),
        sections: BTreeMap::from([(
            SectionName::read("Service").unwrap_or_else(|error| panic!("{}", said(&error))),
            vec![(
                DirectiveName::read("User").unwrap_or_else(|error| panic!("{}", said(&error))),
                Value(vec![Piece::Uid(valid_name("nobody-here"))]),
            )],
        )]),
    });
    let told = refusal_of(&unit_of_nobody);
    assert!(told.contains("x.service: no account nobody-here"), "{told}");
    let no_group = Resource::DropIn(DropIn {
        target: DropInTarget::read("x.service").unwrap_or_else(|error| panic!("{}", said(&error))),
        name: valid_name("a"),
        sections: BTreeMap::from([(
            SectionName::read("Service").unwrap_or_else(|error| panic!("{}", said(&error))),
            vec![(
                DirectiveName::read("Group").unwrap_or_else(|error| panic!("{}", said(&error))),
                Value(vec![Piece::Gid(valid_name("nobody-here"))]),
            )],
        )]),
    });
    let told = refusal_of(&no_group);
    assert!(told.contains("no group nobody-here"), "{told}");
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

/// The section, directive and value a drawn line of a unit is.
fn drawn_line() -> impl proptest::strategy::Strategy<Value = (String, String, String)> {
    use proptest::prelude::Strategy;
    (
        proptest::sample::select(vec![
            ("Unit", "After"),
            ("Unit", "Description"),
            ("Service", "ExecStart"),
            ("Service", "Environment"),
            ("Service", "User"),
            ("Install", "WantedBy"),
        ]),
        "[a-z0-9 =%$@/._-]{0,12}[a-z0-9]",
    )
        .prop_map(|((section, directive), text)| (section.to_owned(), directive.to_owned(), text))
}

/// `value` of `key` as systemd reads it when it loads and starts the unit:
/// `%%` a `%`, any other `%` a specifier it replaces (systemd.unit(5)), and
/// in a command line `$$` a `$`, any other `$` a variable it expands
/// (systemd.service(5)) -- each of the two written `<specifier>` and
/// `<variable>`, which no value drawn says.
fn read_value(key: &str, value: &str) -> String {
    let command = key.starts_with("Exec");
    let mut out = String::new();
    let mut characters = value.chars().peekable();
    while let Some(c) = characters.next() {
        match c {
            '%' if characters.peek() == Some(&'%') => {
                characters.next();
                out.push('%');
            }
            '%' => out.push_str("<specifier>"),
            '$' if command && characters.peek() == Some(&'$') => {
                characters.next();
                out.push('$');
            }
            '$' if command => out.push_str("<variable>"),
            c => out.push(c),
        }
    }
    out
}

/// The assignments of `text` as systemd.syntax(7) reads them, the test's
/// own oracle: each section's lines `Key=value`, in order, each value as
/// systemd reads it ([`read_value`]).
fn read_back(text: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut lines = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            name.clone_into(&mut section);
        } else if let Some((key, value)) = line.split_once('=') {
            lines.push((section.clone(), key.to_owned(), read_value(key, value)));
        } else {
            panic!("{line:?} is neither a section nor an assignment");
        }
    }
    lines
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-53. Technique: property. Oracle: invariant, relation.
    ///
    /// The same resource realised twice gives the same bytes, and the text
    /// read back as systemd.syntax(7) reads it gives every assignment
    /// declared, each section's in its order.
    #[test]
    fn a_unit_s_text_is_its_declaration_and_nothing_else(
        lines in proptest::collection::vec(drawn_line(), 0..12)
    ) {
        let mut declared: Sections = BTreeMap::new();
        for (section, directive, text) in &lines {
            declared
                .entry(SectionName::read(section).unwrap_or_else(|error| panic!("{}", said(&error))))
                .or_default()
                .push((
                    DirectiveName::read(directive).unwrap_or_else(|error| panic!("{}", said(&error))),
                    value(text),
                ));
        }
        let resource = Resource::Unit(Unit { name: unit("x.service"), sections: declared.clone() });
        let first = realised_bare(&resource);
        prop_assert_eq!(&first, &realised_bare(&resource));
        let text = unit_text(&declared, &mut Composed::default())
            .unwrap_or_else(|why| panic!("{why}"));
        let mut expected: Vec<(String, String, String)> = Vec::new();
        for section in ["Unit", "Service", "Install"] {
            expected.extend(lines.iter().filter(|(of, _, _)| of == section).cloned());
        }
        prop_assert_eq!(read_back(&text), expected);
    }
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
            // A directive systemd reads where it stands.
            let _ = realised_bare(&over);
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
/// unit leaves to its defaults. What the realiser refuses beyond the claims
/// is the next test's.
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

/// Verifies: REQ-RESOURCE-54. Technique: partition. Oracle: specification
/// (the coordinator's ruling of 2026-12-28; ld.so(8), systemd.unit(5)).
///
/// The same invariant, held by the realiser where a claim cannot say it: a
/// drop-in over every unit whose name begins alike, over an instance of
/// atomos's own template, emptying a list whose entries narrow the unit,
/// and the dynamic loader's variables over a unit atomos writes, against
/// the drop-ins of each class that stay their writer's alone.
#[test]
fn a_drop_in_reaching_past_its_claims_is_refused_by_its_realiser() {
    let mut world = Composed {
        own: BTreeSet::from([
            "/etc/systemd/system/atomos-a@.service".to_owned(),
            "/etc/systemd/system/atomos-ingress-follow.service".to_owned(),
        ]),
        ..Composed::default()
    };
    for (resource, named) in [
        (
            drop_in(
                "atomos-.service",
                "weaker",
                &[("Service", &[("User", "root")])],
            ),
            "every unit whose name begins",
        ),
        (
            drop_in(
                "atomos-a@x.service",
                "weaker",
                &[("Service", &[("User", "root")])],
            ),
            "an instance of atomos-a@.service",
        ),
        (
            drop_in(
                "atomos-ingress-follow.service",
                "weaker",
                &[("Service", &[("IPAddressDeny", "")])],
            ),
            "an empty IPAddressDeny=",
        ),
        (
            drop_in(
                "atomos-ingress-follow.service",
                "weaker",
                &[("Service", &[("Environment", "A=1 LD_PRELOAD=/srv/hook.so")])],
            ),
            "LD_PRELOAD is the dynamic loader's",
        ),
        (
            drop_in(
                "atomos-ingress-follow.service",
                "weaker",
                &[(
                    "Service",
                    &[("Environment", "\"LD_LIBRARY_PATH=/srv/lib\"")],
                )],
            ),
            "LD_LIBRARY_PATH is the dynamic loader's",
        ),
    ] {
        let told = match realised_in(&mut world, &resource) {
            Ok(_) => panic!("{resource:?} was realised"),
            Err(refusal) => said(&refusal),
        };
        assert!(told.contains(named), "{told}");
    }
    // An instance of a package's template, a list emptied in a section that
    // is no unit's executing one, the dynamic loader's variable over a
    // package's unit -- which no resource writes, whose service is the
    // person's to run as they say -- and an environment of other names over
    // atomos's unit are the drop-in's alone.
    for resource in [
        drop_in(
            "getty@tty1.service",
            "a",
            &[("Service", &[("TTYPath", "/dev/tty1")])],
        ),
        drop_in("x.service", "a", &[("Unit", &[("After", "")])]),
        drop_in(
            "nftables.service",
            "a",
            &[("Service", &[("Environment", "LD_PRELOAD=/srv/hook.so")])],
        ),
        drop_in(
            "atomos-ingress-follow.service",
            "a",
            &[("Service", &[("Environment", "OLD_LD=1 A=LD_PRELOAD")])],
        ),
    ] {
        if let Err(refusal) = realised_in(&mut world, &resource) {
            panic!("{resource:?}: {}", said(&refusal));
        }
    }
}

/// Verifies: REQ-RESOURCE-54. Technique: example. Oracle: specification
/// (systemd.exec(5): `ReadOnlyDirectories=` and `InaccessibleDirectories=`
/// are older names systemd still reads for `ReadOnlyPaths=` and
/// `InaccessiblePaths=`).
///
/// A narrowing list's older name is judged as the list: emptied by a
/// drop-in over atomos's unit, it would widen the unit again, and it is
/// refused.
#[test]
fn an_older_name_of_a_narrowing_list_is_judged_as_the_list() {
    let mut world = Composed {
        own: BTreeSet::from(["/etc/systemd/system/atomos-ingress-follow.service".to_owned()]),
        ..Composed::default()
    };
    for directive in ["ReadOnlyDirectories", "InaccessibleDirectories"] {
        let resource = drop_in(
            "atomos-ingress-follow.service",
            "weaker",
            &[("Service", &[(directive, "")])],
        );
        let told = match realised_in(&mut world, &resource) {
            Ok(_) => panic!("{resource:?} was realised"),
            Err(refusal) => said(&refusal),
        };
        assert!(told.contains(&format!("an empty {directive}=")), "{told}");
    }
}

/// Verifies: REQ-RESOURCE-54. Technique: decision-table. Oracle:
/// specification (the coordinator's ruling of 2026-12-28: a widening list
/// two drop-ins write adds up, each entry its writer's, and only the same
/// entry said differently contradicts; systemd.exec(5), systemd.service(5)).
///
/// Two drop-ins over one package's unit, each adding to a widening list:
/// different entries, the same entry alike, and the same entry -- a path,
/// a program, a call set -- said in another text.
#[test]
fn two_drop_ins_add_up_a_widening_list_and_say_no_entry_otherwise() {
    for (directive, first, second, holds) in [
        ("SupplementaryGroups", "video", "audio", true),
        ("SupplementaryGroups", "video audio", "video", true),
        ("ReadWritePaths", "/srv/a", "/srv/b", true),
        ("ReadWritePaths", "-/srv/a", "/srv/a", false),
        // Each word read as systemd reads it: a quote taken away, a C
        // escape resolved.
        ("ReadWritePaths", "\"-/srv/a\"", "/srv/a", false),
        ("ReadWritePaths", "\"/srv/a\"", "/srv/a", true),
        (
            "ExecStartPre",
            "'/usr/bin/a' --x",
            "/usr/bin/a \"--x\"",
            true,
        ),
        (
            "ExecStartPre",
            "\"+/usr/bin/a\" --x",
            "/usr/bin/a --x",
            false,
        ),
        ("BindPaths", "/srv/a:/a", "/srv/a:/b", true),
        ("ExecStartPre", "/usr/bin/a --x", "/usr/bin/b", true),
        ("ExecStartPre", "/usr/bin/a --x", "+/usr/bin/a --x", false),
        ("SystemCallFilter", "@mount", "~@mount", false),
        ("SystemCallFilter", "~@mount @swap", "~@swap", true),
    ] {
        let ours = drop_in(
            "nftables.service",
            "atomos",
            &[("Service", &[(directive, first)])],
        );
        let theirs = drop_in(
            "nftables.service",
            "person",
            &[("Service", &[(directive, second)])],
        );
        // At the footprints both add to the unit's drop-ins.
        assert_eq!(contradiction(&[&ours, &theirs]), None, "{directive}");
        let mut world = Composed {
            beside: vec![ours.clone(), theirs.clone()],
            ..Composed::default()
        };
        for resource in [&ours, &theirs] {
            let made = realised_in(&mut world, resource);
            assert_eq!(
                made.is_ok(),
                holds,
                "{directive}={first} beside {second}: {:?}",
                made.map_err(|refusal| said(&refusal))
            );
        }
        if !holds {
            let told = match realised_in(&mut world, &theirs) {
                Ok(_) => panic!("{theirs:?} was realised"),
                Err(refusal) => said(&refusal),
            };
            assert!(told.contains("is said otherwise by atomos"), "{told}");
        }
    }
    // An identifier is a word of its entry by its name: the same program
    // run with an account's number and with a group's is said otherwise.
    let with = |file: &str, piece: Piece| {
        let mut resource = drop_in(
            "nftables.service",
            file,
            &[("Service", &[("ExecStartPre", "/usr/bin/a --as=")])],
        );
        if let Resource::DropIn(declared) = &mut resource {
            for (_, value) in declared.sections.values_mut().flatten() {
                value.0.push(piece.clone());
            }
        }
        resource
    };
    let ours = with("atomos", Piece::Uid(valid_name("kea")));
    let theirs = with("person", Piece::Gid(valid_name("kea")));
    let mut world = Composed {
        beside: vec![ours.clone(), theirs.clone()],
        ..Composed::default()
    };
    for (resource, entry) in [(&ours, "{uid of kea}"), (&theirs, "{gid of kea}")] {
        let told = match realised_in(&mut world, resource) {
            Ok(_) => panic!("{resource:?} was realised"),
            Err(refusal) => said(&refusal),
        };
        assert!(
            told.contains(&format!("--as={entry} is said otherwise")),
            "{told}"
        );
    }
}

/// Verifies: REQ-RESOURCE-54. Technique: partition. Oracle: specification
/// (systemd.exec(5): `Environment=` takes its assignments apart as
/// `extract_first_word(EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE)` does;
/// systemd.syntax(7); ld.so(8)).
///
/// An assignment of the dynamic loader's variable in single quotes, and one
/// whose name a C escape spells, over a unit atomos writes, are the
/// loader's as plainly as written; an assignment systemd reads otherwise
/// than written is refused over any unit.
#[test]
fn a_drop_in_s_environment_is_read_as_systemd_reads_it() {
    let mut world = Composed {
        own: BTreeSet::from(["/etc/systemd/system/atomos-ingress-follow.service".to_owned()]),
        ..Composed::default()
    };
    for (resource, named) in [
        (
            drop_in(
                "atomos-ingress-follow.service",
                "weaker",
                &[("Service", &[("Environment", "'LD_PRELOAD=/srv/hook.so'")])],
            ),
            "LD_PRELOAD is the dynamic loader's",
        ),
        (
            drop_in(
                "atomos-ingress-follow.service",
                "weaker",
                &[(
                    "Service",
                    &[("Environment", "A=1 L\\x44_AUDIT=/srv/hook.so")],
                )],
            ),
            "LD_AUDIT is the dynamic loader's",
        ),
        (
            drop_in(
                "nftables.service",
                "weaker",
                &[("Service", &[("Environment", "\"A=1")])],
            ),
            "it says a word systemd reads otherwise than written: a \" it opens is never closed",
        ),
    ] {
        let told = match realised_in(&mut world, &resource) {
            Ok(_) => panic!("{resource:?} was realised"),
            Err(refusal) => said(&refusal),
        };
        assert!(told.contains(named), "{told}");
    }
}

/// Verifies: REQ-RESOURCE-54. Technique: fault-injection. Oracle:
/// specification (systemd.syntax(7): a quote never closed is no word).
///
/// A word systemd does not read as written refuses its own drop-in, and
/// the drop-in beside it over the same unit, which cannot be judged
/// against it.
#[test]
fn a_word_systemd_reads_otherwise_refuses_its_drop_in_and_the_one_beside_it() {
    let ours = drop_in(
        "nftables.service",
        "atomos",
        &[("Service", &[("ReadWritePaths", "/srv/a")])],
    );
    let theirs = drop_in(
        "nftables.service",
        "person",
        &[("Service", &[("ReadWritePaths", "\"/srv/b")])],
    );
    let mut world = Composed {
        beside: vec![ours.clone(), theirs.clone()],
        ..Composed::default()
    };
    for (resource, whose) in [(&theirs, "it"), (&ours, "the drop-in person beside it")] {
        let told = match realised_in(&mut world, resource) {
            Ok(_) => panic!("{resource:?} was realised"),
            Err(refusal) => said(&refusal),
        };
        assert!(
            told.contains(&format!(
                "{whose} says a word systemd reads otherwise than written: a \" it opens"
            )),
            "{told}"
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

/// Verifies: REQ-RESOURCE-53. Technique: differential. Oracle: reference.
///
/// Every unit and drop-in this file realises that systemd reads, asked of
/// systemd's own verifier, Debian's, pinned (decision 0077), which names
/// every word it would ignore or refuse.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_realised_unit() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-composition-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let root = temporary.path();
    let units = [
        atomos_s_unit(),
        declared_unit(
            "atomos-x.service",
            &[
                ("Unit", &[("Description", "A unit 100% $HOME")]),
                (
                    "Service",
                    &[
                        ("ExecStart", "/usr/bin/env true"),
                        ("NoNewPrivileges", "yes"),
                    ],
                ),
                ("Install", &[("WantedBy", "multi-user.target")]),
            ],
        ),
        declared_unit(
            "atomos-x.timer",
            &[
                ("Timer", &[("OnCalendar", "daily")]),
                ("Install", &[("WantedBy", "timers.target")]),
            ],
        ),
        declared_unit(
            "atomos-x.target",
            &[("Unit", &[("Wants", "atomos-x.service")])],
        ),
        drop_in(
            "atomos-x.service",
            "atomos",
            &[
                ("Unit", &[("After", "atomos-x.target")]),
                ("Service", &[("Environment", "A=1")]),
            ],
        ),
    ];
    let mut verified = Vec::new();
    for resource in &units {
        let resource = match resource {
            // The program it starts is there to run.
            Resource::Unit(unit) if unit.name.text() == "atomos-ingress-follow.service" => {
                let mut unit = unit.clone();
                for directives in unit.sections.values_mut() {
                    for (directive, value_of) in directives.iter_mut() {
                        if directive.text() == "ExecStart" {
                            *value_of = value("/usr/bin/env true");
                        }
                    }
                }
                Resource::Unit(unit)
            }
            other => other.clone(),
        };
        for (at, made) in realised_bare(&resource).patch.entries() {
            let Body::File(bytes) = &made.body else {
                continue;
            };
            let laid = root.join(&at.text()[1..]);
            std::fs::create_dir_all(laid.parent().unwrap_or(root))
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            std::fs::write(&laid, bytes).unwrap_or_else(|error| panic!("{}", said(&error)));
            if let Resource::Unit(_) = resource {
                verified.push(laid);
            }
        }
    }
    let argv = atomos_testkit::systemd::verify(&verified);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let told = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let complaints: Vec<&str> = told
        .lines()
        .filter(|line| {
            [
                "ignoring",
                "bad unit file setting",
                "fatal error",
                "Unknown section",
            ]
            .iter()
            .any(|complaint| line.contains(complaint))
        })
        .collect();
    assert!(complaints.is_empty(), "systemd-analyze verify:\n{told}");
    assert!(out.status.success(), "systemd-analyze verify:\n{told}");
}
