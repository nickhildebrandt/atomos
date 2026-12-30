// SPDX-License-Identifier: Apache-2.0

//! A unit as a resource (roadmap M3.142, M3.325): composition's realiser of
//! the kind says it typed, the unit module renders and writes it as it lays
//! what is realised of its kinds (`systemd::base`'s layer), and a service
//! declares its own through the unit module's constructor,
//! `systemd::service` -- one compiler of a unit's values, one writer of
//! its text (the coordinator's rulings (B) and (c) of 2026-12-30).

use std::collections::BTreeMap;

use atomos_composition::realise::{Body, Identifiers, Refusal, View};
use atomos_composition::realisers::{Realised, Realisers};
use atomos_composition::resource::{Piece, Sections, Unit, Value};
use atomos_composition::{Resource, ResourceKind};
use atomos_modulekit::declare::{Declarations, Facts, Input, compose};
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::systemd::{self, Service, Stage, SystemdUnit, UnitRef};
use atomos_modules::systemfile::{self, SystemFileModule};
use atomos_objects::{
    Aggregate, DirectiveName, Line, Name, NormalPath, ProjectPath, SectionName, UnitName,
};
use atomos_program_manifest::{Capability, Enforcement, ProgramManifest, Root, User};
use atomos_unit_file::UnitFile;
use atomos_unit_file::written::{command_line, literal};
use proptest::prelude::{prop_assert_eq, proptest};

/// The value `text` is, with no identifier in it.
fn value(text: &str) -> Value {
    Value::text(Line::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
}

/// The sections `entries` say, each directive in its order.
fn declared_sections(entries: &[(&str, &[(&str, &str)])]) -> Sections {
    entries
        .iter()
        .map(|(section, directives)| {
            (
                SectionName::read(section)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                directives
                    .iter()
                    .map(|(directive, text)| {
                        (
                            DirectiveName::read(directive)
                                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                            value(text),
                        )
                    })
                    .collect(),
            )
        })
        .collect()
}

/// The unit `name`, its sections `entries`.
fn declared_unit(name: &str, entries: &[(&str, &[(&str, &str)])]) -> Resource {
    Resource::Unit(Unit {
        name: UnitName::read(name).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        sections: declared_sections(entries),
    })
}

/// A composition with the account `kea` (uid 120, gid 130) and the group
/// `video` (44), and nothing else; where a tree is being laid, what that
/// tree holds so far, as the executor's view shows what was laid before.
#[derive(Default)]
struct KeaAndVideo<'a> {
    /// The tree laid so far: a path in it is not absent.
    laid: Option<&'a Rootfs>,
}

impl View for KeaAndVideo<'_> {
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

    fn absent(&mut self, path: &NormalPath) -> bool {
        self.laid
            .is_none_or(|rootfs| rootfs.entry(path.text()).is_none())
    }

    fn project(&mut self, _: &ProjectPath) -> Option<Vec<u8>> {
        None
    }

    fn contributions(&mut self, _: &Aggregate) -> Vec<Resource> {
        Vec::new()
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

/// The module that declares, in these tests: the one a declared action is
/// laid as.
const CALLER: ModuleId = ModuleId::new("caller");

/// A module that declares the unit of its service through the unit
/// module's constructor.
struct ServiceCaller(Service);

impl Module for ServiceCaller {
    fn id(&self) -> ModuleId {
        CALLER
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        let unit: UnitRef = systemd::service(out, &self.0)?;
        assert_eq!(
            unit.name().text(),
            format!("{}.service", self.0.program.name)
        );
        Ok(())
    }
}

/// A registry of `caller`, the unit module and the system file module, the
/// two base modules' framings registered.
fn registry_with(caller: Option<ServiceCaller>) -> Registry {
    let mut modules: Vec<Box<dyn Module>> = vec![Box::new(SystemdUnit), Box::new(SystemFileModule)];
    if let Some(caller) = caller {
        modules.push(Box::new(caller));
    }
    Registry::new(modules, |_| Derived::new([1; 32], false))
        .and_then(|registry| registry.with_bases([systemd::base(), systemfile::base()]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `resource` realised in the [`KeaAndVideo`], through the one entry every
/// realisation passes, its reads held to its footprint.
fn realised(resource: &Resource) -> Result<Realised, Refusal> {
    Realisers::built().realise(resource, &mut KeaAndVideo::default())
}

/// What `resources` make, laid into a tree as the engine's executor lays
/// them: each realised in view of what the ones before it laid (an
/// enablement links the unit declared before it as the machine's own), an
/// entry of a kind whose base module lays it through that module's layer,
/// as `CALLER`'s write, every other as the tree takes it.
fn laid_by_registry(registry: &Registry, resources: &[Resource]) -> Result<Rootfs, String> {
    let mut rootfs = Rootfs::new();
    for resource in resources {
        let made = Realisers::built()
            .realise(
                resource,
                &mut KeaAndVideo {
                    laid: Some(&rootfs),
                },
            )
            .map_err(|refusal| atomos_error::said(&refusal))?;
        match registry.layer(resource.kind()) {
            Some(lay) => {
                for (path, entry) in made.patch.entries() {
                    lay(&mut rootfs, CALLER, path, entry)
                        .map_err(|error| atomos_error::said(&error))?;
                }
            }
            None => rootfs
                .lay(&made.patch)
                .map_err(|error| atomos_error::said(&error))?,
        }
    }
    Ok(rootfs)
}

/// The text at `path` of `rootfs`.
fn text_at(rootfs: &Rootfs, path: &str) -> String {
    String::from_utf8(
        rootfs
            .read(path)
            .unwrap_or_else(|| panic!("{path} is laid"))
            .to_vec(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The unit `resource` laid, its text below the header every unit's file
/// starts with, which says it is `because`'s.
fn unit_written(resource: &Resource, because: &str) -> String {
    let Resource::Unit(unit) = resource else {
        panic!("{resource:?} is no unit");
    };
    let rootfs = laid_by_registry(&registry_with(None), std::slice::from_ref(resource))
        .unwrap_or_else(|why| panic!("{resource:?}: {why}"));
    let text = text_at(&rootfs, unit.path().text());
    text.strip_prefix(&atomos_composition::header(because))
        .unwrap_or_else(|| panic!("{text:?} is headed for {because}"))
        .to_owned()
}

/// The refusal of `resource`'s realisation, as it is said.
fn realisation_refused(resource: &Resource) -> String {
    match realised(resource) {
        Ok(made) => panic!("{resource:?} was realised: {made:?}"),
        Err(refusal) => atomos_error::said(&refusal),
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// The classes: the sections a unit holds (`[Unit]`, its type's,
/// `[Install]`, declared in another order), the pieces of a value (text, a
/// user's and a group's identifier), and the characters systemd reads
/// otherwise -- a percent sign said `%%`, a specifier, and in a command
/// line a dollar sign said `$$` and a variable --, each declared as
/// systemd's own text and written as declared, doubled by no one again
/// (the coordinator's ruling (B) of 2026-12-30); expected from
/// systemd.unit(5), systemd.service(5) and systemd.syntax(7), the one
/// order and the header every unit's file starts with. The realiser says
/// the unit typed; the unit module writes it.
#[test]
fn a_unit_is_written_beside_the_machine_s_units_its_sections_in_one_order() {
    let mut kea = declared_sections(&[
        ("Install", &[("WantedBy", "multi-user.target")]),
        (
            "Service",
            &[
                (
                    "ExecStart",
                    "/usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4.conf $$x $y",
                ),
                ("NoNewPrivileges", "yes"),
                ("SystemCallFilter", "@system-service"),
                ("SystemCallFilter", "~@privileged"),
                ("LoadCredential", "x:/srv/a%%h"),
                ("WorkingDirectory", "/srv/50%%n/%n"),
            ],
        ),
        ("Unit", &[("Description", "Kea DHCPv4 100%% $HOME")]),
    ]);
    let line = |text: &str| {
        Piece::Text(
            Line::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        )
    };
    kea.entry(
        SectionName::read("Service")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    )
    .or_default()
    .push((
        DirectiveName::read("Environment")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        Value(vec![
            line("OWNER="),
            Piece::Uid(
                Name::read("kea").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
            line(":"),
            Piece::Gid(
                Name::read("video")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            ),
        ]),
    ));
    let resource = Resource::Unit(Unit {
        name: UnitName::read("kea-dhcp4")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        sections: kea,
    });
    let made =
        realised(&resource).unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let entries: Vec<_> = made.patch.entries().iter().collect();
    let [(at, entry)] = entries.as_slice() else {
        panic!("one entry: {entries:?}");
    };
    assert_eq!(at.text(), "/etc/systemd/system/kea-dhcp4.service");
    assert_eq!((entry.uid, entry.gid, entry.mode.bits()), (0, 0, 0o644));
    assert!(
        matches!(&entry.body, Body::Unit(parts) if parts.len() == 3),
        "said typed: {entry:?}"
    );
    assert_eq!(
        unit_written(&resource, "the kea-dhcp4 service"),
        "[Unit]\nDescription=Kea DHCPv4 100%% $HOME\n\n\
         [Service]\nExecStart=/usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4.conf $$x $y\n\
         NoNewPrivileges=yes\nSystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged\nLoadCredential=x:/srv/a%%h\n\
         WorkingDirectory=/srv/50%%n/%n\nEnvironment=OWNER=120:44\n\n\
         [Install]\nWantedBy=multi-user.target\n"
    );
    // A socket's command before it stops is a command line too, written
    // as declared.
    let socket = declared_unit(
        "x.socket",
        &[(
            "Socket",
            &[
                ("ListenStream", "/run/x"),
                ("ExecStopPre", "/bin/echo $$HOME"),
            ],
        )],
    );
    assert_eq!(
        unit_written(&socket, "the unit x.socket"),
        "[Socket]\nListenStream=/run/x\nExecStopPre=/bin/echo $$HOME\n"
    );
    // Its reads are the identifiers it names, each of its footprint.
    assert_eq!(made.reads.len(), 2, "{:?}", made.reads);
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// The classes: a section systemd ignores where it stands -- another
/// type's in a unit, one in a target --, a kind of unit that has no file,
/// an instance, which is written as its template, a directive the shipped
/// systemd reads in another section or nowhere (its own
/// `--dump-configuration-items`), and the sections and directives each
/// type reads (systemd.unit(5), systemd.scope(5)).
#[test]
fn a_section_systemd_would_ignore_is_refused() {
    for (resource, named) in [
        (
            declared_unit("x.service", &[("Socket", &[("ListenStream", "1")])]),
            "x.service: systemd ignores a section [Socket] there",
        ),
        (
            declared_unit("x.target", &[("Service", &[("Type", "oneshot")])]),
            "[Service]",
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
            declared_unit("x.service", &[("Service", &[("PrivateEverything", "yes")])]),
            "reads no PrivateEverything= in [Service]",
        ),
    ] {
        let told = realisation_refused(&resource);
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
        declared_unit("atomos-a@.service", &[("Service", &[("User", "a")])]),
    ] {
        realised(&resource)
            .unwrap_or_else(|refusal| panic!("{resource:?}: {}", atomos_error::said(&refusal)));
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: boundary, fault-injection. Oracle: specification.
///
/// A value is systemd's own text, and what systemd would read otherwise
/// than declared is refused, read by the leaf's own readers (the
/// coordinator's ruling (B) of 2026-12-30): a backslash at the end, which
/// goes on in the next line (systemd.syntax(7)), and a blank at an end,
/// which systemd strips; a `%` that begins no specifier systemd knows
/// (systemd.unit(5)); a command line's escape systemd does not decode and
/// its quote never closed (systemd.syntax(7), "Quoting"); each beside the
/// one written as it is. And an identifier the composition has none of,
/// injected.
#[test]
fn a_value_systemd_would_read_otherwise_cannot_be_said() {
    // A backslash at the end cannot be declared: no line ends in one. An
    // escaped one is a backslash in the word, written as it is.
    assert!(Line::read("/bin/a \\").is_err());
    assert_eq!(
        unit_written(
            &declared_unit(
                "x.service",
                &[("Service", &[("ExecStart", "/bin/a \\\\ b")])],
            ),
            "the x service"
        ),
        "[Service]\nExecStart=/bin/a \\\\ b\n"
    );
    for (directive, text, told) in [
        ("ExecStart", "/bin/a \\ b", "no escape systemd decodes"),
        ("ExecStart", "/bin/a \"b c", "is never closed"),
        ("Description", "50% off", "says % "),
        ("Description", "all 5%", "says %,"),
        ("WorkingDirectory", "/srv/%z", "says %z"),
        ("Description", "a ", "which a unit's text cannot carry"),
    ] {
        let section = if directive == "Description" {
            "Unit"
        } else {
            "Service"
        };
        let told_now = realisation_refused(&declared_unit(
            "x.service",
            &[(section, &[(directive, text)])],
        ));
        assert!(
            told_now.starts_with("x.service: ") && told_now.contains(told),
            "{directive}={text}: {told_now}"
        );
    }
    let of_nobody = |directive: &str, piece: Piece| {
        Resource::Unit(Unit {
            name: UnitName::read("x.service")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            sections: BTreeMap::from([(
                SectionName::read("Service")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                vec![(
                    DirectiveName::read(directive)
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    Value(vec![piece]),
                )],
            )]),
        })
    };
    let nobody =
        Name::read("nobody-here").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let told = realisation_refused(&of_nobody("User", Piece::Uid(nobody.clone())));
    assert!(told.contains("x.service: no account nobody-here"), "{told}");
    let told = realisation_refused(&of_nobody("Group", Piece::Gid(nobody)));
    assert!(told.contains("x.service: no group nobody-here"), "{told}");
}

/// The section, directive and meant text a drawn line of a unit is.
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
        "([a-z0-9=%$@/._-][a-z0-9 =%$@/._-]{0,11})?[a-z0-9]",
    )
        .prop_map(|((section, directive), text)| (section.to_owned(), directive.to_owned(), text))
}

/// `meant` of `directive` as the unit module's one quoting says it: a
/// command line's one word ([`command_line`]), any other value as it
/// stands but for its specifiers ([`literal`]).
fn compiled_value(directive: &str, meant: &str) -> String {
    if directive.starts_with("Exec") {
        command_line(&[meant.to_owned()])
    } else {
        literal(meant)
    }
}

/// `value` of `directive` as systemd reads it when it loads and starts
/// the unit: a command line's word unquoted ([`atomos_unit_file::command::word`]),
/// `%%` a `%`, and in a command line `$$` a `$`.
fn meant_of(directive: &str, value: &str) -> String {
    if directive.starts_with("Exec") {
        let mut rest = value;
        let word = atomos_unit_file::command::word(&mut rest)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .unwrap_or_default();
        assert_eq!(rest, "", "{value:?} is one word");
        word.replace("%%", "%").replace("$$", "$")
    } else {
        value.replace("%%", "%")
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-53. Technique: property. Oracle: invariant, relation.
    ///
    /// The same resource realised twice says the same unit, and its text,
    /// read back by the one reader of unit files and as systemd reads each
    /// value, gives every assignment declared -- each section's in its
    /// order, each value the text it meant.
    #[test]
    fn a_unit_s_text_is_its_declaration_and_nothing_else(
        lines in proptest::collection::vec(drawn_line(), 0..12)
    ) {
        let mut declared: Sections = BTreeMap::new();
        for (section, directive, meant) in &lines {
            declared
                .entry(SectionName::read(section).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
                .or_default()
                .push((
                    DirectiveName::read(directive).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                    value(&compiled_value(directive, meant)),
                ));
        }
        let resource = Resource::Unit(Unit {
            name: UnitName::read("x.service").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            sections: declared,
        });
        let first = realised(&resource).unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        prop_assert_eq!(
            &first,
            &realised(&resource).unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
        );
        let text = unit_written(&resource, "the x service");
        let read = UnitFile::read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert_eq!(read.passed_over(), &[][..]);
        let back: Vec<(String, String, String)> = read
            .sections()
            .iter()
            .flat_map(|section| {
                section.assignments.iter().map(|assignment| {
                    (
                        section.name.clone(),
                        assignment.key.clone(),
                        meant_of(&assignment.key, &assignment.value),
                    )
                })
            })
            .collect();
        let mut expected: Vec<(String, String, String)> = Vec::new();
        for section in ["Unit", "Service", "Install"] {
            expected.extend(lines.iter().filter(|(of, _, _)| of == section).cloned());
        }
        prop_assert_eq!(back, expected);
    }
}

/// The plain service `thing`, its description `description` and its
/// command `command`.
fn thing(description: &str, command: &[&str]) -> Service {
    Service::declared(ProgramManifest::new("thing", description).running(command))
}

/// What `service` declares through the unit module's constructor, in the
/// machine's one canonical order, or the composer's refusal.
fn declared_by(service: Service) -> Result<Vec<Resource>, String> {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let registry = registry_with(Some(ServiceCaller(service)));
    let instances = registry.instances(|id| id == CALLER);
    compose(&registry, &instances, &config, &Facts::default())
        .map(|finished| {
            finished
                .resources()
                .iter()
                .map(|composed| composed.resource.clone())
                .collect()
        })
        .map_err(|error| atomos_error::said(&error))
}

/// Verifies: REQ-RESOURCE-53. Technique: partition. Oracle: specification.
///
/// A value said as it is: the meant text of a program's manifest -- a
/// description with a `%` and a `$`, a command with a variable's `$` and a
/// `%` -- declared through the unit module's constructor, realised and
/// written by the unit module: every `%` doubled anywhere -- `%n` is the
/// unit's name when systemd loads it --, every `$` doubled in a command
/// line alone, and nothing else changed (systemd.unit(5), "Specifiers";
/// systemd.service(5), "Command lines"). The doubling is the one
/// compiler's, the unit module's quoting; the realiser and the writer
/// write what it said, so that a meant `%` comes out `%%` once (the
/// coordinator's ruling of 2026-12-30, 13:5x).
#[test]
fn a_value_said_as_it_is_doubles_what_systemd_would_replace() {
    let resources = declared_by(thing("100% sure, %n $HOME", &["/usr/bin/a", "$x", "5%"]))
        .unwrap_or_else(|why| panic!("{why}"));
    let rootfs =
        laid_by_registry(&registry_with(None), &resources).unwrap_or_else(|why| panic!("{why}"));
    let text = text_at(&rootfs, "/etc/systemd/system/thing.service");
    for line in [
        "\nDescription=100%% sure, %%n $HOME\n",
        "\nExecStart=/usr/bin/a $$x 5%%\n",
    ] {
        assert!(text.contains(line), "{line:?} in {text}");
    }
}

/// Verifies: REQ-RESOURCE-53, REQ-RESOURCE-62. Technique: equivalence --
/// one service written for its module and declared through the
/// constructor; and the forms the declared unit does not carry yet.
/// Oracle: roadmap M3.325 (one compiler of a unit, the unit module's; a
/// declared unit carries no comment) and the unit module's documentation:
/// the two units say the same assignments in the same sections, each
/// headed for the service; the declaration passes through the unit
/// module's frame; its enablement's link is install's, `../` and the
/// unit's name; and a service run as root is refused, naming what waits
/// for the constructor's second part.
#[test]
fn a_service_s_declared_unit_says_what_its_written_unit_says() {
    // Started at every boot, so that it has an enablement to compare: a
    // service is started on demand alone unless it says why it starts.
    let service = thing("A thing that runs", &["/usr/bin/thing"])
        .at_boot(Stage::MultiUser, "a test's reason");
    let mut written_for_its_module = Rootfs::new();
    systemd::install(&mut written_for_its_module, CALLER, &service)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let resources = declared_by(service).unwrap_or_else(|why| panic!("{why}"));
    assert!(
        resources
            .iter()
            .any(|resource| resource.kind() == ResourceKind::Unit),
        "{resources:?}"
    );
    let declared =
        laid_by_registry(&registry_with(None), &resources).unwrap_or_else(|why| panic!("{why}"));
    let assignments = |rootfs: &Rootfs| {
        let text = text_at(rootfs, "/etc/systemd/system/thing.service");
        assert!(
            text.starts_with(&atomos_composition::header("the thing service")),
            "{text}"
        );
        UnitFile::read(&text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .sections()
            .iter()
            .flat_map(|section| {
                section
                    .assignments
                    .iter()
                    .map(|assignment| {
                        (
                            section.name.clone(),
                            assignment.key.clone(),
                            assignment.value.clone(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(assignments(&declared), assignments(&written_for_its_module));
    // Its links are the same links, in the module's one form: relative to
    // the unit beside the target's directory (`../thing.service`).
    let links = |rootfs: &Rootfs| {
        rootfs
            .entries()
            .iter()
            .filter_map(|(path, entry)| match &entry.content {
                atomos_modulekit::rootfs::Content::Symlink(target) => {
                    Some((path.clone(), target.clone()))
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert!(
        links(&declared)
            .iter()
            .any(|(_, target)| target == "../thing.service"),
        "{:?}",
        links(&declared)
    );
    assert_eq!(links(&declared), links(&written_for_its_module));
    // A profile is laid for an enforced service alone: this one has none
    // either way, and an enforced one's is the file its written unit has
    // beside it (`an_enforced_service_is_declared_loaded_by_the_one_loader_alone`).
    let profile = "/etc/apparmor.d/thing";
    assert_eq!(declared.read(profile), None, "{profile}");
    assert_eq!(
        declared.read(profile),
        written_for_its_module.read(profile),
        "{profile}"
    );
    let mut program =
        ProgramManifest::new("thing", "A thing that runs").running(&["/usr/bin/thing"]);
    program.user = User::Root(Root::Storage);
    let refused = declared_by(Service::declared(program)).map(|_| ());
    assert!(
        refused
            .as_ref()
            .is_err_and(|why| why.contains("roadmap M3.325's second part")),
        "{refused:?}"
    );
}

/// An enforced service, as `systemd`'s own tests make one: a name the
/// claims hold enforced (`atomos_config::expectations::ENFORCED`).
fn an_enforced_service() -> Service {
    Service::declared(ProgramManifest {
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new("atomos-zfs-arc", "A thing").running(&["/usr/bin/thing"])
    })
}

/// Verifies: REQ-RESOURCE-53, STD-SEC-77. Technique: partition. Oracle:
/// the coordinator's ruling of 2026-12-31 on the authority (an enforced
/// service is declared loaded by the one loader alone) and
/// `systemd.unit(5)` (a restart of a unit `Requires=` names restarts what
/// requires it; one `Wants=` names, nothing).
///
/// An enforced service is declared with its profile beside its unit -- the
/// file the unit written for its module has beside it --, its unit naming
/// the profile by `AppArmorProfile=`, wanting the one loader and ordered
/// after it; one whose unit requires the loader is refused, and so is a
/// loader of profiles, by the one name or another.
#[test]
fn an_enforced_service_is_declared_loaded_by_the_one_loader_alone() {
    let resources = declared_by(an_enforced_service()).unwrap_or_else(|why| panic!("{why}"));
    let declared =
        laid_by_registry(&registry_with(None), &resources).unwrap_or_else(|why| panic!("{why}"));
    let unit = text_at(&declared, "/etc/systemd/system/atomos-zfs-arc.service");
    for line in [
        "AppArmorProfile=atomos-zfs-arc",
        "Wants=atomos-apparmor-profiles.service",
        "After=atomos-apparmor-profiles.service",
    ] {
        assert!(unit.lines().any(|said| said == line), "{line}: {unit}");
    }
    let mut written_for_its_module = Rootfs::new();
    systemd::install(&mut written_for_its_module, CALLER, &an_enforced_service())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let profile = "/etc/apparmor.d/atomos-zfs-arc";
    assert!(declared.read(profile).is_some(), "{profile}");
    assert_eq!(
        declared.read(profile),
        written_for_its_module.read(profile),
        "{profile}"
    );
    let mut requiring = an_enforced_service();
    requiring.requires = vec!["atomos-apparmor-profiles.service".to_owned()];
    let refused = declared_by(requiring).map(|_| ());
    assert!(
        refused
            .as_ref()
            .is_err_and(|why| why.contains("says Requires=atomos-apparmor-profiles.service")),
        "{refused:?}"
    );
    for name in ["atomos-apparmor-profiles", "atomos-profile-thing"] {
        let mut program = ProgramManifest::new(name, "Load a profile").running(&[
            "/usr/sbin/apparmor_parser",
            "--replace",
            "--",
            "/etc/apparmor.d/thing",
        ]);
        program.user = User::Root(Root::Policy);
        program.capabilities = vec![Capability::LoadConfinement];
        let refused = declared_by(Service::declared(program)).map(|_| ());
        assert!(
            refused.as_ref().is_err_and(
                |why| why.contains("a loader of profiles, which a declared unit never is")
            ),
            "{name}: {refused:?}"
        );
    }
}

/// Verifies: REQ-RESOURCE-53. Technique: differential. Oracle: reference.
///
/// Every unit this file realises and the unit module writes, asked of
/// systemd's own verifier, Debian's, pinned (decision 0077), which names
/// every word it would ignore or refuse -- each specifier the realiser
/// takes among them, which systemd refuses to load where it cannot resolve
/// one.
#[test]
#[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_realised_unit() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-modules-units-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let root = temporary.path();
    let every_specifier: String = atomos_unit_file::SPECIFIERS
        .chars()
        .flat_map(|specifier| [' ', '%', specifier])
        .collect();
    let mut resources = vec![
        declared_unit(
            "atomos-x.service",
            &[
                (
                    "Unit",
                    &[(
                        "Description",
                        &format!("A unit 100%% $HOME{every_specifier}"),
                    )],
                ),
                (
                    "Service",
                    &[
                        ("ExecStart", "/usr/bin/env echo $$HOME %%n"),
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
    ];
    resources.extend(
        declared_by(thing("100% sure, %n $HOME", &["/usr/bin/env", "$x", "5%"]))
            .unwrap_or_else(|why| panic!("{why}")),
    );
    let rootfs =
        laid_by_registry(&registry_with(None), &resources).unwrap_or_else(|why| panic!("{why}"));
    let mut verified = Vec::new();
    for resource in &resources {
        let Resource::Unit(unit) = resource else {
            continue;
        };
        let at = unit.path();
        let laid = root.join(&at.text()[1..]);
        std::fs::create_dir_all(laid.parent().unwrap_or(root))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(&laid, text_at(&rootfs, at.text()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        verified.push(laid);
    }
    let argv = atomos_testkit::systemd::verify(&verified);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
                "specifier",
            ]
            .iter()
            .any(|complaint| line.contains(complaint))
        })
        .collect();
    assert!(complaints.is_empty(), "systemd-analyze verify:\n{told}");
    assert!(out.status.success(), "systemd-analyze verify:\n{told}");
}
