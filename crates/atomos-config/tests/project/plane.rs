// SPDX-License-Identifier: Apache-2.0

//! The project's kind and its plane's place (roadmap M9.56): each test
//! traced to the decision it holds -- Q-511 (the plane, indivisible, one
//! per managed project, written), Q-515 (two administrators need one; a
//! shared key is one), Q-621 (the boundary's list) and Q-622/Q-345 with
//! D-20261223-0828 (the perimeter, by facts) -- its technique named.

use std::fmt::Write as _;

use atomos_config::error::Error;
use atomos_config::project::placement::{self, Placement};
use atomos_config::project::plane::{self, Kind, Management, Trigger};
use atomos_config::project::{self, Entry, MachineFile, Project};
use proptest::prelude::*;

use crate::common::administrators::admitting_two;

/// What can make a project a managed one, each written alone (Q-621's
/// list, Q-515's administrators): the oracle of the partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    /// `alpha` serves `lan`.
    Network,
    /// `alpha` offers the service `web`.
    Service,
    /// `alpha` serves `vpn`, which devices reach through `WireGuard`: a
    /// VPN access, its end the network's provider.
    Access,
    /// The site link `tun` joins `alpha` and `beta`.
    Link,
    /// A pool of `beta` holds its site's backups.
    Backups,
    /// Two administrators, each admitted.
    Administrators,
}

impl Reason {
    /// Each, in the order the derivation names them: the machines' in the
    /// project's order -- what each serves, then its services, then its
    /// pools -- and the project file's after.
    const ALL: [Self; 6] = [
        Self::Network,
        Self::Access,
        Self::Service,
        Self::Backups,
        Self::Link,
        Self::Administrators,
    ];

    /// The reason the derivation is to name for it.
    fn trigger(self) -> Trigger {
        match self {
            Self::Network => Trigger::Network {
                machine: "alpha".to_owned(),
                network: "lan".to_owned(),
                access: false,
            },
            Self::Service => Trigger::Service {
                machine: "alpha".to_owned(),
                service: "web".to_owned(),
            },
            Self::Access => Trigger::Network {
                machine: "alpha".to_owned(),
                network: "vpn".to_owned(),
                access: true,
            },
            Self::Link => Trigger::Link {
                link: "tun".to_owned(),
            },
            Self::Backups => Trigger::Backups {
                machine: "beta".to_owned(),
            },
            Self::Administrators => Trigger::Administrators { count: 2 },
        }
    }
}

/// The project file of three machines -- `alpha` and `beta`, single, and
/// the class `desks` -- with what `written` adds to it, and `plane` where
/// it writes one.
fn project_text(written: &[Reason], plane: Option<&str>) -> String {
    let mut text = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 3\n\
                    proprietary: true\nnetworks:\n  - name: wan\n    internet: exposed\n  - \
                    name: lan\n    range: 192.168.10.0/24\n"
        .to_owned();
    if written.contains(&Reason::Access) {
        text.push_str(
            "  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - \
             name: phone\n          address: 10.99.0.2\n          key: generate\n",
        );
    }
    text.push_str(
        "machines:\n  - name: alpha\n    instances: one\n  - name: beta\n    instances: one\n  \
         - name: desks\n    instances: many\n",
    );
    if written.contains(&Reason::Link) {
        text.push_str("links:\n  - name: tun\n    between: [alpha, beta]\n");
    }
    if written.contains(&Reason::Administrators) {
        text.push_str(&admitting_two());
    }
    if let Some(machine) = plane {
        writeln!(text, "plane: {machine}").expect("a string takes every write");
    }
    text
}

/// `alpha`'s, `beta`'s and `desks`' files with what `written` adds.
fn files_text(written: &[Reason]) -> [String; 3] {
    let mut alpha = "networks:\n  - network: wan\n".to_owned();
    if written.contains(&Reason::Network) {
        alpha.push_str("  - network: lan\n    role: provider\n");
    }
    if written.contains(&Reason::Access) {
        alpha.push_str("  - network: vpn\n    role: provider\n");
    }
    if written.contains(&Reason::Service) {
        alpha.push_str(
            "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n",
        );
    }
    let mut beta = "networks:\n  - network: lan\n".to_owned();
    if written.contains(&Reason::Backups) {
        beta.push_str(
            "pools:\n  - name: data\n    disks: 2\n    holds: [backups]\n    datasets:\n      - \
             name: srv\n        path: /srv\n",
        );
    }
    [alpha, beta, "desktop:\n  users: [ada]\n".to_owned()]
}

/// The project and its machines' files, read as `atomos validate` reads
/// them, before anything is assembled.
struct Read {
    project: Project,
    files: Vec<(String, MachineFile)>,
}

impl Read {
    fn of(project_source: &str, files: &[String; 3]) -> Self {
        let project = project::read(project::FILE, project_source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let files = ["alpha", "beta", "desks"]
            .iter()
            .zip(files)
            .map(|(name, text)| {
                let path = format!("{name}.atomos.yaml");
                let file = project::machine(&path, text)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                (path, file)
            })
            .collect();
        Self { project, files }
    }

    fn written(written: &[Reason], plane: Option<&str>) -> Self {
        Self::of(&project_text(written, plane), &files_text(written))
    }

    fn files(&self) -> Vec<(&Entry, &str, &MachineFile)> {
        self.project
            .machines
            .iter()
            .zip(&self.files)
            .map(|(entry, (path, file))| (entry, path.as_str(), file))
            .collect()
    }

    fn kind(&self) -> Kind {
        plane::kind(&self.project, &self.files())
    }
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn each_reason_alone_makes_a_project_managed_and_none_leaves_an_image_project() {
    // Partition over Q-621's list and Q-515's administrators: each class
    // alone, and the empty class. Oracle: the decisions' lists.
    assert_eq!(Read::written(&[], None).kind(), Kind::Image);
    for written in Reason::ALL {
        assert_eq!(
            Read::written(&[written], None).kind(),
            Kind::Managed(vec![written.trigger()]),
            "{written:?}"
        );
    }
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_plane_written_makes_a_project_managed_with_no_other_reason() {
    // Q-511: no plane of an image project can be written -- the move is
    // up-only, and writing the plane is it.
    assert_eq!(
        Read::written(&[], Some("beta")).kind(),
        Kind::Managed(Vec::new())
    );
}

/// Verifies: REQ-PLANE-10. Technique: boundary-value. Oracle: specification.
#[test]
fn one_administrator_and_one_asked_to_be_one_make_no_managed_project() {
    // Boundary of Q-515's "two or more": one identity is below it, and a
    // person who asked and is not admitted is no administrator.
    let one = crate::common::administrators::admitted(&project_text(&[], None));
    assert_eq!(Read::of(&one, &files_text(&[])).kind(), Kind::Image);
    let two = Read::written(&[Reason::Administrators], None);
    assert_eq!(plane::administrators(&two.project), 2);
    // The second entry without its admission: asked, not admitted.
    let asked = project_text(&[Reason::Administrators], None);
    let (first, rest) = asked
        .split_once("  - name: second")
        .expect("the second entry");
    let second = rest
        .split_once("    admitted:")
        .map(|(entry, _)| entry)
        .expect("its admission");
    let pending = format!(
        "{first}  - name: second{}",
        second.replace("    rights:\n      - right: full\n", "")
    );
    assert_eq!(Read::of(&pending, &files_text(&[])).kind(), Kind::Image);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-10. Technique: property. Oracle: specification.
    #[test]
    fn a_project_is_managed_exactly_when_a_reason_is_written(
        chosen in proptest::collection::vec(any::<bool>(), Reason::ALL.len()),
    ) {
        // Property over every combination: the kind is the disjunction of
        // the reasons, and each reason written is named once, in order.
        let written: Vec<Reason> = Reason::ALL
            .iter()
            .zip(&chosen)
            .filter_map(|(written, chosen)| chosen.then_some(*written))
            .collect();
        let expected = if written.is_empty() {
            Kind::Image
        } else {
            Kind::Managed(written.iter().map(|written| written.trigger()).collect())
        };
        prop_assert_eq!(Read::written(&written, None).kind(), expected);
    }

    /// Verifies: REQ-PLANE-10. Technique: metamorphic. Oracle: specification.
    #[test]
    fn adding_a_reason_manages_an_image_project_and_taking_the_last_away_unmanages_it(
        chosen in proptest::collection::vec(any::<bool>(), Reason::ALL.len()),
        added in 0..Reason::ALL.len(),
        order in Just((0..Reason::ALL.len()).collect::<Vec<usize>>()).prop_shuffle(),
    ) {
        // Metamorphic: whatever reasons a project writes, one added to them
        // makes it managed; taken away one at a time, in any order, they
        // leave it managed while one is left, by exactly those left, and
        // an image project once none is.
        let mut left: Vec<usize> = (0..Reason::ALL.len())
            .filter(|at| chosen[*at] || *at == added)
            .collect();
        let of = |left: &[usize]| -> Vec<Reason> {
            left.iter().map(|at| Reason::ALL[*at]).collect()
        };
        prop_assert!(matches!(Read::written(&of(&left), None).kind(), Kind::Managed(_)));
        let taking: Vec<usize> = order.into_iter().filter(|at| left.contains(at)).collect();
        for taken in taking {
            left.retain(|at| *at != taken);
            let kind = Read::written(&of(&left), None).kind();
            if left.is_empty() {
                prop_assert_eq!(kind, Kind::Image);
            } else {
                prop_assert_eq!(
                    kind,
                    Kind::Managed(of(&left).iter().map(|reason| reason.trigger()).collect())
                );
            }
        }
    }
}

/// A project of single machines, each by its name with its file, and a
/// class `desks` -- what the placement model chooses among.
fn placing(machines: &[(&str, &str)]) -> Read {
    placing_on(machines, None)
}

/// [`placing`], its plane on `plane` where it writes one.
fn placing_on(machines: &[(&str, &str)], plane: Option<&str>) -> Read {
    let mut text = "name: plant\nsites:\n  - name: here\n    timezone: UTC\n    people: 3\n\
                    networks:\n  - name: wan\n    internet: exposed\n  - name: up\n    internet: \
                    outbound\n  - name: lan\n    range: 192.168.10.0/24\nmachines:\n"
        .to_owned();
    for (name, _) in machines {
        writeln!(text, "  - name: {name}\n    instances: one").expect("a string takes every write");
    }
    text.push_str("  - name: desks\n    instances: many\n");
    if let Some(machine) = plane {
        writeln!(text, "plane: {machine}").expect("a string takes every write");
    }
    let project = project::read(project::FILE, &text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut files: Vec<(String, MachineFile)> = machines
        .iter()
        .map(|(name, source)| {
            let path = format!("{name}.atomos.yaml");
            let file = project::machine(&path, source)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            (path, file)
        })
        .collect();
    files.push((
        "desks.atomos.yaml".to_owned(),
        project::machine("desks.atomos.yaml", "").expect("empty"),
    ));
    Read { project, files }
}

const ROUTER: &str = "networks:\n  - network: wan\n  - network: lan\n    role: provider\n";
const EXPOSED: &str = "networks:\n  - network: wan\n";
const BEHIND: &str = "networks:\n  - network: lan\n";
const MIRRORED: &str = "networks:\n  - network: lan\npools:\n  - name: data\n    disks: 2\n    \
                        datasets:\n      - name: srv\n        path: /srv\n";
const SLEEPS: &str = "networks:\n  - network: lan\nsleep: allowed\n";
const NEVER: &str = "networks:\n  - network: lan\nsleep: never\n";
const DESK: &str = "networks:\n  - network: lan\ndesktop:\n  users: [ada]\n";

fn best(machines: &[(&str, &str)]) -> Option<String> {
    let read = placing(machines);
    placement::best(&read.project, &read.files(), Placement::Plane, None)
}

/// Verifies: REQ-PLANE-12. Technique: partition. Oracle: specification.
#[test]
fn the_plane_goes_off_the_perimeter_before_anything_else_counts() {
    // Partition of the model's first fact (Q-345's precedent without kinds
    // of machine, D-20261223-0828): serving a network and being reached
    // from the internet each put a machine behind one that is neither,
    // whatever else the first has.
    assert_eq!(
        best(&[("gw", ROUTER), ("nas", SLEEPS)]).as_deref(),
        Some("nas")
    );
    assert_eq!(
        best(&[("edge", EXPOSED), ("inside", BEHIND)]).as_deref(),
        Some("inside")
    );
    // A way out the internet does not reach into is no perimeter.
    let outbound = "networks:\n  - network: up\n";
    assert_eq!(
        best(&[("out", outbound), ("inside", MIRRORED)]).as_deref(),
        Some("inside")
    );
    assert_eq!(
        best(&[("out", outbound), ("inside", BEHIND)]).as_deref(),
        Some("out"),
        "equal facts: the first listed"
    );
    // Where every machine is on the perimeter, the plane goes there all the
    // same (Q-622: a router may host it).
    assert_eq!(best(&[("gw", ROUTER)]).as_deref(), Some("gw"));
}

/// Verifies: REQ-PLANE-12. Technique: decision-table. Oracle: specification.
#[test]
fn a_desktop_session_then_an_unmirrored_pool_then_sleep_count_against_a_machine() {
    // The model's order, each fact the decider between two machines equal
    // in the ones before it (Q-622: not on a desktop; redundant pool; never
    // sleeps), and the project's order among equals.
    assert_eq!(
        best(&[("desk", DESK), ("plain", SLEEPS)]).as_deref(),
        Some("plain")
    );
    assert_eq!(
        best(&[("plain", BEHIND), ("mirrored", MIRRORED)]).as_deref(),
        Some("mirrored")
    );
    assert_eq!(
        best(&[("sleepy", SLEEPS), ("awake", NEVER)]).as_deref(),
        Some("awake")
    );
    assert_eq!(
        best(&[("one", NEVER), ("two", NEVER)]).as_deref(),
        Some("one")
    );
    // A class runs no plane: with no single machine, nothing is placed.
    assert_eq!(best(&[]), None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PLANE-12. Technique: metamorphic. Oracle: specification.
    #[test]
    fn renaming_the_machines_moves_the_choice_with_its_facts(
        facts in proptest::collection::vec(0..6_usize, 1..5),
    ) {
        // Metamorphic: the model reads facts, never names -- the same files
        // under other names choose the machine at the same place.
        let sources = [ROUTER, EXPOSED, BEHIND, MIRRORED, SLEEPS, DESK];
        let named = |prefix: &str| -> Vec<(String, &str)> {
            facts
                .iter()
                .enumerate()
                .map(|(index, fact)| (format!("{prefix}{index}"), sources[*fact]))
                .collect()
        };
        let place = |prefix: &str| {
            let machines = named(prefix);
            let borrowed: Vec<(&str, &str)> =
                machines.iter().map(|(name, source)| (name.as_str(), *source)).collect();
            best(&borrowed).and_then(|name| name.strip_prefix(prefix).map(str::to_owned))
        };
        prop_assert_eq!(place("m"), place("x"));
    }
}

/// Verifies: REQ-PLANE-10. Technique: state-transition. Oracle: specification.
#[test]
fn every_machine_is_told_what_it_is_to_the_plane() {
    // State: Q-511's states, and only them -- the plane's machine, its
    // consumers, or an image project's machines; no plane of an image
    // project is representable.
    let managed = Read::written(&[Reason::Network], Some("beta"));
    assert_eq!(
        plane::managed(&managed.project, &managed.files()),
        [
            Management::Consumer {
                plane: "beta".to_owned()
            },
            Management::Plane { perimeter: None },
            Management::Consumer {
                plane: "beta".to_owned()
            },
        ]
    );
    let image = Read::written(&[], None);
    assert_eq!(
        plane::managed(&image.project, &image.files()),
        [Management::Image, Management::Image, Management::Image]
    );
}

/// Verifies: REQ-PLANE-13. Technique: partition. Oracle: specification.
#[test]
fn a_plane_on_the_perimeter_where_another_machine_is_not_says_which() {
    // Q-345's precedent: `alpha` is reached from the internet and serves
    // `lan`; `beta` is neither -- the plane on `alpha` is told so, on
    // `beta` nothing is.
    let read = Read::written(&[Reason::Network], Some("alpha"));
    let said = plane::managed(&read.project, &read.files());
    let Management::Plane {
        perimeter: Some(perimeter),
    } = &said[0]
    else {
        panic!("{said:?}");
    };
    assert_eq!(perimeter.instead, "beta");
    assert_eq!(
        perimeter.why,
        ["the internet reaches it on wan", "it serves lan"]
    );
    // Where no machine stands off the perimeter, the plane's machine is as
    // good as any.
    let alone = placing_on(&[("gw", ROUTER)], Some("gw"));
    assert_eq!(
        plane::managed(&alone.project, &alone.files())[0],
        Management::Plane { perimeter: None }
    );
}

/// The refusal of `source` as a project file, as a person reads it.
fn read_refused(source: &str) -> String {
    match project::read(project::FILE, source) {
        Err(error) => atomos_error::said(&error),
        Ok(_) => panic!("{source}: accepted"),
    }
}

/// Verifies: REQ-PLANE-11. Technique: partition. Oracle: specification.
#[test]
fn the_plane_names_a_single_machine_of_the_project() {
    // Partition of what `plane` may name: a single machine is read;
    // an unknown name, a class and a router pair are refused at the line.
    assert!(project::read(project::FILE, &project_text(&[], Some("alpha"))).is_ok());
    let unknown = read_refused(&project_text(&[], Some("gamma")));
    assert!(
        unknown.contains("plane: a machine the project does not have"),
        "{unknown}"
    );
    let class = read_refused(&project_text(&[], Some("desks")));
    assert!(class.contains("a class as the plane's machine"), "{class}");
    let paired = project_text(&[], Some("pair")).replace(
        "  - name: desks\n    instances: many\n",
        "  - name: pair\n    instances: pair\n",
    );
    let pair = read_refused(&paired);
    assert!(
        pair.contains("a router pair as the plane's machine"),
        "{pair}"
    );
}

/// Verifies: REQ-PLANE-11. Technique: partition. Oracle: specification.
#[test]
fn nothing_of_the_plane_is_switched_off_listed_or_written_twice() {
    // Q-511, indivisible: `plane` is one field naming one machine, so a
    // component's switch, the plane's data or a list of machines where its
    // name goes is no name, and a second plane is a key written twice --
    // each refused by the reader at its line.
    let base = project_text(&[], None);
    for beneath in [
        "plane:\n  grafana: false\n",
        "plane:\n  data: /srv/plane\n",
        "plane:\n  machine: alpha\n",
    ] {
        let said = read_refused(&format!("{base}{beneath}"));
        assert!(
            said.contains("expected a single value here, and found `key: value` lines"),
            "{beneath}: {said}"
        );
    }
    let twice = read_refused(&format!("{base}plane: alpha\nplane: beta\n"));
    assert!(
        twice.contains("the key `plane` is written twice in one table"),
        "{twice}"
    );
    let list = read_refused(&format!("{base}plane: [alpha, beta]\n"));
    assert!(
        list.contains("expected a single value here, and found a list"),
        "{list}"
    );
}

/// Every machine of `written`'s project assembled from `files`, its choices
/// not filled: what `atomos validate` says.
fn assembled_files(project_source: &str, files: &[String; 3]) -> Result<Vec<String>, Error> {
    let read = Read::of(project_source, files);
    let files = read
        .project
        .machines
        .iter()
        .zip(read.files)
        .map(|(entry, (path, file))| (entry, path, file))
        .collect();
    project::assemble_every(&read.project, project::FILE, files)
        .map(|assembled| assembled.into_iter().map(|(_, path, _)| path).collect())
}

/// Verifies: REQ-PLANE-17. Technique: partition. Oracle: specification.
#[test]
fn a_managed_project_without_its_plane_is_refused_naming_why_and_where() {
    // Q-621: "validate enforces it" -- the refusal names every reason and
    // the machine the model chooses, with the line to copy.
    let written = [Reason::Network, Reason::Backups];
    let refusal =
        assembled_files(&project_text(&written, None), &files_text(&written)).expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(said.contains("`plane` is not written"), "{said}");
    assert!(
        said.contains("alpha serves lan; beta holds its site's backups"),
        "{said}"
    );
    assert!(said.contains("   | plane: beta  # where"), "{said}");
    assert!(said.contains("beta suits it best"), "{said}");
    assert!(
        !said.contains("Q-515"),
        "the shared key fits no project a machine of which provides"
    );
}

/// Verifies: REQ-PLANE-18. Technique: partition. Oracle: specification.
#[test]
fn a_project_managed_by_its_administrators_alone_hears_of_the_shared_key() {
    // R-17, Q-515: where two administrators are the one reason, sharing one
    // identity makes it an image project again -- said beside the plane.
    let written = [Reason::Administrators];
    let refusal =
        assembled_files(&project_text(&written, None), &files_text(&written)).expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(said.contains("the project has 2 administrators"), "{said}");
    assert!(said.contains("share one identity"), "{said}");
    assert!(said.contains("(Q-515)"), "{said}");
}

/// Verifies: REQ-PLANE-17. Technique: boundary-value. Oracle: specification.
#[test]
fn a_managed_project_of_classes_alone_has_no_machine_for_its_plane() {
    // Boundary: no single machine at all -- refused, the remedy a single
    // machine; nothing is recommended where nothing can run it.
    let source = project_text(&[Reason::Administrators], None).replace(
        "  - name: alpha\n    instances: one\n  - name: beta\n    instances: one\n",
        "",
    );
    let project = project::read(project::FILE, &source).expect("reads");
    let desks = project::machine("desks.atomos.yaml", "desktop:\n  users: [ada]\n").expect("read");
    let refusal = project::assemble_every(
        &project,
        project::FILE,
        vec![(&project.machines[0], "desks.atomos.yaml".to_owned(), desks)],
    )
    .expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(
        said.contains("a managed project with no single machine to run its plane"),
        "{said}"
    );
}

/// Verifies: REQ-PLANE-19. Technique: partition. Oracle: specification.
#[test]
fn the_plane_s_machine_never_sleeps_and_says_so_where_it_is_written() {
    // The plane provides to the project: its machine never sleeps, which
    // follows -- `sleep` written there is refused as said already.
    let source = project_text(&[], Some("beta"));
    let [alpha, beta, desks] = files_text(&[]);
    let refusal = assembled_files(&source, &[alpha, format!("{beta}sleep: allowed\n"), desks])
        .expect_err("refused");
    let said = atomos_error::said(&refusal);
    assert!(
        said.contains("it runs the project's Management Plane"),
        "{said}"
    );
    // A plane only recommended leaves a written `sleep` standing: the
    // refusal is the plane's, recommending the machine all the same and
    // saying that its `sleep` goes with it.
    let source = project_text(&[Reason::Administrators], None);
    let [alpha, beta, desks] = files_text(&[]);
    let Err(Error::Unwritten(unwritten)) =
        assembled_files(&source, &[alpha, format!("{beta}sleep: allowed\n"), desks])
    else {
        panic!("refused otherwise");
    };
    let fields: Vec<(&str, Option<&str>)> = unwritten
        .missing
        .iter()
        .filter(|missing| {
            missing.field == "plane"
                || (missing.field == "sleep" && missing.path == "beta.atomos.yaml")
        })
        .map(|missing| (missing.field.as_str(), missing.recommended.as_deref()))
        .collect();
    assert_eq!(fields, [("plane", Some("beta"))]);
    let plane = unwritten
        .missing
        .iter()
        .find(|missing| missing.field == "plane")
        .expect("the plane's");
    assert!(
        plane
            .why
            .contains("it writes `sleep: allowed`, which goes once the plane is written there"),
        "{}",
        plane.why
    );
}

/// Verifies: REQ-PLANE-10. Technique: partition. Oracle: specification.
#[test]
fn a_machine_of_no_project_is_never_managed_whatever_it_provides() {
    // A machine's file with no project beside it has no file to write a
    // plane in, and a plane is chosen in writing (Q-511): it is an image
    // project's machine whether it provides a service, a network or
    // nothing, asked no plane and sleeping where it writes so.
    let chosen = "target: installation\nkeyboard: us\nlocale: C.UTF-8\n";
    let alone = |text: &str| {
        project::alone("web.atomos.yaml", "web", text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let serving = alone(&format!(
        "{chosen}services:\n  - name: web\n    package: nginx\n    command: \
         [/usr/sbin/nginx]\n"
    ));
    assert_eq!(serving.management, Management::Image);
    assert_eq!(
        alone(&format!("{chosen}sleep: allowed\n")).management,
        Management::Image
    );
    // atomos's own reading of such a file, every choice it leaves out
    // written as recommended, writes no plane either.
    let recommended = atomos_config::recommended::alone(
        "web.atomos.yaml",
        "web",
        "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(recommended.management, Management::Image);
    // The same file in a project a person wrote is managed, and its plane
    // asked for.
    let file = project::machine(
        "web.atomos.yaml",
        "services:\n  - name: web\n    package: nginx\n    command: [/usr/sbin/nginx]\n",
    )
    .expect("read");
    let lone = project::lone("web").expect("read");
    assert_eq!(
        plane::kind(&lone, &[(&lone.machines[0], "web.atomos.yaml", &file)]),
        Kind::Image
    );
    let written = project::read(project::FILE, &project::alone_s("web")).expect("read");
    assert!(matches!(
        plane::kind(
            &written,
            &[(&written.machines[0], "web.atomos.yaml", &file)]
        ),
        Kind::Managed(_)
    ));
}
