// SPDX-License-Identifier: Apache-2.0

//! One machine of a project assembled while another machine's file is
//! refused (archreview-r82 R82-12, R89-5, the coordinator's ruling of
//! 2026-12-27): judged by the facts it is told of the others, each named by
//! the rule that tells it, never refused for another machine's fault.

use std::collections::BTreeSet;

use atomos_config::error::Error;
use atomos_config::project::told::{self, Facing, Fact, Seen, Unassembled};
use atomos_config::project::{self, Project};
use atomos_config::schema::variables::Datum;
use atomos_config::substitution::{Inherited, Scope, Values};

/// An office: a router `gw` that provides `lan`, a file server on it at a
/// fixed address, two desks whose addresses are derived from their names,
/// and a lab router `bench` that provides `lab`, where a probe is.
const OFFICE: &str = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
  - name: lab
    range: 10.0.0.0/24
    vlan: 30
    internet: none
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
  - name: desk
    instances: one
  - name: desk2
    instances: one
  - name: bench
    instances: one
  - name: probe
    instances: one
";

const ROUTER: &str = "\
networks:
  - network: lan
    role: provider
  - network: uplink
    role: consumer
dns:
  upstream: [9.9.9.9, 149.112.112.112]
vault:
  unlock: passphrase
";

const SERVER: &str = "networks:\n  - network: lan\n    role: consumer\n    address: 192.168.10.5\n";

const DESK: &str = "networks:\n  - network: lan\n    role: consumer\n";

const BENCH: &str =
    "networks:\n  - network: lab\n    role: provider\nvault:\n  unlock: passphrase\n";

const PROBE: &str = "networks:\n  - network: lab\n    role: consumer\n";

/// The office's files, by machine.
fn office_texts() -> Vec<(&'static str, String)> {
    [
        ("gw", ROUTER),
        ("files", SERVER),
        ("desk", DESK),
        ("desk2", DESK),
        ("bench", BENCH),
        ("probe", PROBE),
    ]
    .into_iter()
    .map(|(name, text)| (name, text.to_owned()))
    .collect()
}

/// A project as a person has it on the disk: its file and each machine's,
/// every choice they leave out written into them as recommended.
struct OnDisk {
    /// The project's file.
    project: String,
    /// Each machine's file, by its name -- `<name>.atomos.yaml`, a pair's
    /// by the pair's -- and what it says.
    files: Vec<(String, String)>,
}

/// `project` and its machines' `files`, each by the name its file is
/// called by, written with their choices.
fn written(project: &str, files: &[(&str, String)]) -> OnDisk {
    let at = tempfile::tempdir().expect("a directory");
    std::fs::write(at.path().join(project::FILE), project).expect("the project written");
    for (name, text) in files {
        std::fs::write(at.path().join(format!("{name}.atomos.yaml")), text).expect("written");
    }
    atomos_config::recommended::write(&at.path().join(project::FILE)).expect("its choices written");
    let read = |file: &str| std::fs::read_to_string(at.path().join(file)).expect("read");
    OnDisk {
        project: read(project::FILE),
        files: files
            .iter()
            .map(|(name, _)| ((*name).to_owned(), read(&format!("{name}.atomos.yaml"))))
            .collect(),
    }
}

impl OnDisk {
    /// The same, with the file called by `name` as `broken` makes it.
    fn with(&self, name: &str, broken: impl Fn(&str) -> String) -> Self {
        Self {
            project: self.project.clone(),
            files: self
                .files
                .iter()
                .map(|(machine, text)| {
                    let text = if machine == name {
                        broken(text)
                    } else {
                        text.clone()
                    };
                    (machine.clone(), text)
                })
                .collect(),
        }
    }

    /// The project read.
    fn read(&self) -> Project {
        project::read(project::FILE, &self.project).expect("the project reads")
    }

    /// Each machine's entry of `read` with its file's path.
    fn entries(read: &Project) -> Vec<(&project::Entry, String)> {
        read.machines
            .iter()
            .map(|entry| (entry, entry.file()))
            .collect()
    }

    /// The text of the file at `path`.
    fn text(&self, path: &str) -> &str {
        self.files
            .iter()
            .find(|(name, _)| format!("{name}.atomos.yaml") == path)
            .map_or("", |(_, text)| text)
    }

    /// The machine `asked` assembled as a command about it alone has it:
    /// its configuration, as said, and each refusal of another's file,
    /// by the machines' names.
    fn one(&self, asked: &str) -> Result<(String, Vec<Vec<String>>), Unassembled> {
        let read = self.read();
        let files = Self::entries(&read);
        let at = files
            .iter()
            .position(|(entry, _)| entry.name.value == asked)
            .expect("asked");
        let one = told::assemble_one(
            &read,
            project::FILE,
            &files,
            |index| project::image(&files[index].1, self.text(&files[index].1)),
            |index| {
                told::facing(
                    &files[index].1,
                    self.text(&files[index].1),
                    &Scope::default(),
                )
                .ok()
            },
            at,
        )?;
        let names = |of: &BTreeSet<usize>| {
            of.iter()
                .map(|index| files[*index].0.name.value.to_string())
                .collect()
        };
        Ok((
            format!("{:?}", one.asked.2),
            one.refused.iter().map(|(of, _)| names(of)).collect(),
        ))
    }

    /// The machine `asked` as every machine of the project assembled
    /// together says it.
    fn of_every(&self, asked: &str) -> String {
        let read = self.read();
        let files = Self::entries(&read);
        let images = files
            .iter()
            .map(|(entry, path)| {
                (
                    *entry,
                    path.clone(),
                    project::image(path, self.text(path)).expect("it reads"),
                )
            })
            .collect();
        let every = project::assemble_every(&read, project::FILE, images).expect("assembled");
        let (_, _, config) = every
            .iter()
            .find(|(entry, ..)| entry.name.value == asked)
            .expect("asked");
        format!("{config:?}")
    }

    /// The machine `asked` as every machine of the project but `left`
    /// assembled together says it, where they assemble.
    fn without(&self, left: &str, asked: &str) -> Option<String> {
        let read = self.read();
        let files = Self::entries(&read);
        let images = files
            .iter()
            .filter(|(entry, _)| entry.name.value != left)
            .map(|(entry, path)| {
                (
                    *entry,
                    path.clone(),
                    project::image(path, self.text(path)).expect("it reads"),
                )
            })
            .collect();
        let every = project::assemble_every(&read, project::FILE, images).ok()?;
        every
            .iter()
            .find(|(entry, ..)| entry.name.value == asked)
            .map(|(_, _, config)| format!("{config:?}"))
    }
}

/// A key no block of a machine's file takes, added at its end: a refusal
/// of its reading that leaves what it tells the others readable.
fn unknown_key(text: &str) -> String {
    format!("{text}colour: blue\n")
}

/// A text that is no YAML: nothing of it reads.
fn no_yaml(text: &str) -> String {
    format!("{text}networks: [\n")
}

/// A file copied in for an account the image does not have: a refusal of
/// the machine as it is assembled, its file read.
fn misspelt_owner(text: &str) -> String {
    format!("{text}files:\n  - from: ./a\n    to: /etc/a\n    owner: postgress\n")
}

/// The fact a refusal stopped the asked machine with, and whose.
fn stopped(
    result: Result<(String, Vec<Vec<String>>), Unassembled>,
) -> (Fact, String, Option<String>) {
    match result {
        Err(Unassembled::Told(told)) => (told.fact, told.of, told.through),
        Err(Unassembled::Refused(refused)) => panic!("refused as its own: {refused}"),
        Ok((_, refused)) => panic!("assembled, beside {refused:?}"),
    }
}

/// Verifies: REQ-CONFIG-712, REQ-CONFIG-713. Technique: partition, differential. Oracle: specification.
///
/// Partitioned by what the asked machine is told of the one whose file is
/// refused -- nothing, or a fact (R82-12, R89-5, the coordinator's ruling
/// of 2026-12-27, Q-271); a machine told nothing is the machine the whole
/// project assembles, unbroken.
#[test]
fn a_machine_told_nothing_of_a_refused_file_is_assembled_as_the_whole_project_has_it() {
    let office = written(OFFICE, &office_texts());
    let broken = office.with("desk", unknown_key);
    // The file server is at a fixed address on lan and provides nothing:
    // the desk's file tells it nothing, and it is what it is beside the
    // desk mended.
    let (files, refused) = broken.one("files").expect("assembled");
    assert_eq!(files, office.of_every("files"));
    assert_eq!(refused, [["desk"]]);
    // Nor the probe, on another network.
    let (probe, _) = broken.one("probe").expect("assembled");
    assert_eq!(probe, office.of_every("probe"));
    // Breaker: the router provides lan, which the desk is on -- its name,
    // address and openings there are what the router is told of it.
    assert_eq!(
        stopped(broken.one("gw")),
        (
            Fact::OnItsNetwork {
                network: "lan".to_owned()
            },
            "desk".to_owned(),
            None
        )
    );
}

/// Verifies: REQ-CONFIG-712, REQ-CONFIG-708. Technique: partition, differential. Oracle: specification.
///
/// Partitioned by where a file is refused -- its reading, its assembly --
/// and every refusal of the reading said at once where the asked machine's
/// own is among them (D-20261225-0413-6).
#[test]
fn a_machine_refused_as_it_is_assembled_is_left_out_with_its_refusal() {
    let office = written(OFFICE, &office_texts());
    let broken = office.with("desk2", misspelt_owner);
    let (files, refused) = broken.one("files").expect("assembled");
    assert_eq!(files, office.of_every("files"));
    assert_eq!(refused, [["desk2"]]);
    // The asked machine's own refusal is every refusal of the project's
    // files' reading, said at once.
    let twice = office.with("desk", unknown_key).with("files", unknown_key);
    match twice.one("files") {
        Err(Unassembled::Refused(Error::Refusals(every))) => assert_eq!(every.len(), 2),
        other => panic!("{other:?}"),
    }
    // And of its assembly: the other machine's refusal said beside its own.
    let twice = broken.with("files", misspelt_owner);
    match twice.one("files") {
        Err(Unassembled::Refused(Error::Refusals(every))) => assert_eq!(every.len(), 2),
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// One case per rule that tells a fact of a file that does not read, or
/// reads only for what it tells the others: the network plan, introduce,
/// the trust.
#[test]
fn each_fact_is_named_by_the_rule_that_tells_it() {
    let office = written(OFFICE, &office_texts());
    // A file that does not read at all may say anything: the provider of
    // every network, and so a clock every machine trusts.
    let unread = office.with("desk", no_yaml);
    assert_eq!(
        stopped(unread.one("probe")).0,
        Fact::AddressFromItsName {
            network: "lab".to_owned()
        }
    );
    assert_eq!(
        stopped(unread.one("files")).0,
        Fact::ProvidedBy {
            network: "lan".to_owned()
        }
    );
    // The provider of the network a machine is on.
    let router = office.with("gw", unknown_key);
    assert_eq!(
        stopped(router.one("files")).0,
        Fact::ProvidedBy {
            network: "lan".to_owned()
        }
    );
    // The clocks: the lab's router serves NTS under the domain, which
    // every machine trusts -- the server, on no network of its, too.
    let bench = office.with("bench", unknown_key);
    assert_eq!(stopped(bench.one("files")).0, Fact::Clocks);
}

/// The machines `views` of [`OFFICE`]'s files, every one seen, for
/// [`told::told`].
fn facts(project: &str, texts: &[(&str, &str)], asked: &str, of: &str) -> Vec<Fact> {
    let read = project::read(project::FILE, project).expect("reads");
    let facing: Vec<Facing> = read
        .machines
        .iter()
        .map(|entry| {
            let text = texts
                .iter()
                .find(|(name, _)| entry.name.value == *name)
                .map_or("", |(_, text)| text);
            told::facing("file", text, &Scope::default()).expect("reads")
        })
        .collect();
    let views: Vec<(&project::Entry, Option<Seen<'_>>)> = read
        .machines
        .iter()
        .zip(&facing)
        .map(|(entry, facing)| (entry, Some(Seen::from(facing))))
        .collect();
    let place = |name: &str| {
        read.machines
            .iter()
            .position(|entry| entry.name.value == name)
            .expect("a machine")
    };
    told::told(&read, project::FILE, &views, (place(asked), place(of))).expect("told")
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// One case per rule of the project's file that tells a fact -- a cluster,
/// a link, the backups, the plane -- and the pair, whose members are of one
/// file: each rule's module (cluster, links, backups, plane, pair).
#[test]
fn the_project_s_own_relations_tell_their_facts() {
    let project = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    cluster:
      machines: [one, two, three]
networks:
  - name: lan
    range: 192.168.10.0/24
links:
  - name: wan
    between: [one, far]
    networks: [lan]
plane: one
machines:
  - name: one
    instances: one
  - name: two
    instances: one
  - name: three
    instances: one
  - name: far
    instances: one
  - name: gw
    instances: pair
";
    let pool = |extra: &str| {
        format!(
            "pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
             datasets:\n      - name: srv\n        path: /srv\n{extra}"
        )
    };
    let (hub, member) = (pool("    holds: [backups]\n"), pool(""));
    let serving = format!("networks:\n  - network: lan\n    role: provider\n{member}");
    let texts = [
        ("one", serving.as_str()),
        ("two", hub.as_str()),
        ("three", ""),
        ("far", ""),
    ];
    let told = facts(project, &texts, "one", "two");
    assert_eq!(
        told,
        [
            Fact::Cluster {
                site: "berlin".to_owned()
            },
            Fact::BackupHub,
            Fact::Plane
        ]
    );
    assert_eq!(
        facts(project, &texts, "two", "one"),
        [
            Fact::Cluster {
                site: "berlin".to_owned()
            },
            Fact::BackupSources
        ]
    );
    assert_eq!(
        facts(project, &texts, "far", "one"),
        [Fact::Link {
            link: "wan".to_owned()
        }]
    );
    assert_eq!(facts(project, &texts, "three", "far"), []);
    // No file refused: nothing touched -- the plane is told of every
    // machine where it would stand better, which tells no address.
    assert_eq!(touched_of(project, &texts, "one", &[]), None);
    // A pair's members are of one file: neither is told the other's.
    assert_eq!(facts(project, &texts, "gw-a", "gw-b"), []);
    assert_eq!(facts(project, &texts, "one", "one"), []);
}

/// The fact `asked` of `project` is told of a machine of `refused`,
/// itself or through another, each machine's file by its name in `texts`
/// -- every one seen, read as what it tells the others.
fn touched_of(
    project: &str,
    texts: &[(&str, &str)],
    asked: &str,
    refused: &[&str],
) -> Option<(Fact, String, Option<String>)> {
    let read = project::read(project::FILE, project).expect("reads");
    let facing: Vec<Facing> = read
        .machines
        .iter()
        .map(|entry| {
            let text = texts
                .iter()
                .find(|(name, _)| entry.name.value == *name)
                .map_or("", |(_, text)| text);
            told::facing("file", text, &Scope::default()).expect("reads")
        })
        .collect();
    let views: Vec<(&project::Entry, Option<Seen<'_>>)> = read
        .machines
        .iter()
        .zip(&facing)
        .map(|(entry, facing)| (entry, Some(Seen::from(facing))))
        .collect();
    let name = |index: usize| read.machines[index].name.value.to_string();
    let place = |name: &str| {
        read.machines
            .iter()
            .position(|entry| entry.name.value == name)
            .expect("a machine")
    };
    let refused: BTreeSet<usize> = refused.iter().map(|name| place(name)).collect();
    told::touched(&read, project::FILE, &views, place(asked), &refused)
        .expect("told")
        .map(|found| (found.fact, name(found.of), found.through.map(name)))
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// One case per way a fact is told on through a third machine -- a hub's
/// address, which a refused machine's host moves; a neighbour's openings,
/// which its link to a refused machine opens (the backups' and the links'
/// modules, introduce's openings, Q-492).
#[test]
fn a_fact_told_through_a_neighbour_or_a_hub_is_told_of_what_it_follows_from() {
    let project = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    dhcp: 192.168.10.100-192.168.10.200
  - name: far
    range: 10.1.0.0/24
links:
  - name: wan
    between: [files, remote]
    networks: [lan, far]
machines:
  - name: gw
    instances: one
  - name: files
    instances: one
  - name: keeper
    instances: one
  - name: desk
    instances: one
  - name: remote
    instances: one
";
    let pool = |extra: &str| {
        format!(
            "pools:\n  - name: data\n    disks: 1\n    encrypted: true\n    \
             datasets:\n      - name: srv\n        path: /srv\n{extra}"
        )
    };
    let files = format!(
        "networks:\n  - network: lan\n    address: 192.168.10.5\n{}",
        pool("")
    );
    let keeper = format!(
        "networks:\n  - network: lan\n{}",
        pool("    holds: [backups]\n")
    );
    let gw = "networks:\n  - network: lan\n    role: provider\n";
    let remote = "networks:\n  - network: far\n    role: provider\n";
    let with_desk = |host: u8, asked: &str, refused: &[&str]| {
        let desk = format!("networks:\n  - network: lan\n    address: 192.168.10.{host}\n");
        touched_of(
            project,
            &[
                ("gw", gw),
                ("files", &files),
                ("keeper", &keeper),
                ("desk", &desk),
                ("remote", remote),
            ],
            asked,
            refused,
        )
    };
    // The desk at the host the keeper's name leads to moves the keeper's
    // address, which the file server is told as its hub's.
    let moved = (2..100)
        .map(|host| with_desk(host, "files", &["desk"]))
        .find(Option::is_some)
        .flatten();
    assert_eq!(
        moved,
        Some((
            Fact::BackupHub,
            "desk".to_owned(),
            Some("keeper".to_owned())
        ))
    );
    // A desk the keeper's address never meets tells the server nothing.
    assert_eq!(with_desk(250, "files", &["desk"]), None);
    // The server's link to the remote machine opens a port on lan, which
    // the router is told among what the server opens there.
    assert_eq!(
        with_desk(250, "gw", &["remote"]),
        Some((
            Fact::OnItsNetwork {
                network: "lan".to_owned()
            },
            "remote".to_owned(),
            Some("files".to_owned())
        ))
    );
    assert_eq!(with_desk(250, "keeper", &["remote"]), None);
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// An address a refused machine moves is told on by every fact that tells
/// the machine's address: a cluster member's, whose host a desk's fixed
/// address takes (the cluster's module); and an address a small network
/// has no host left for with the desk, on that network though another
/// comes first (the network plan).
#[test]
fn an_address_a_refused_machine_moves_is_told_by_each_fact_that_tells_it() {
    let clustered = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    cluster:
      machines: [one, two, three]
networks:
  - name: lan
    range: 192.168.10.0/24
machines:
  - name: gw
    instances: one
  - name: one
    instances: one
  - name: two
    instances: one
  - name: three
    instances: one
  - name: desk
    instances: one
";
    let gw = "networks:\n  - network: lan\n    role: provider\n    address: 192.168.10.1\n";
    let one = "networks:\n  - network: lan\n    address: 192.168.10.5\n";
    let two = "networks:\n  - network: lan\n";
    let three = "networks:\n  - network: lan\n    address: 192.168.10.7\n";
    let at = |host: u8| {
        let desk = format!("networks:\n  - network: lan\n    address: 192.168.10.{host}\n");
        touched_of(
            clustered,
            &[
                ("gw", gw),
                ("one", one),
                ("two", two),
                ("three", three),
                ("desk", &desk),
            ],
            "one",
            &["desk"],
        )
    };
    // The desk at the host two's name leads to moves two's address, which
    // one is told as its cluster member's.
    let moved = (8..=254).map(at).find(Option::is_some).flatten();
    assert_eq!(
        moved,
        Some((
            Fact::Cluster {
                site: "berlin".to_owned()
            },
            "desk".to_owned(),
            Some("two".to_owned())
        ))
    );
    let small = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
  - name: tiny
    range: 10.1.0.0/30
machines:
  - name: gw
    instances: one
  - name: two
    instances: one
  - name: desk
    instances: one
";
    let gw = "networks:\n  - network: lan\n    role: provider\n    address: 192.168.10.1\n  \
              - network: tiny\n    role: provider\n    address: 10.1.0.1\n";
    let two = "networks:\n  - network: lan\n  - network: tiny\n";
    let desk = "networks:\n  - network: tiny\n    address: 10.1.0.2\n";
    assert_eq!(
        touched_of(
            small,
            &[("gw", gw), ("two", two), ("desk", desk)],
            "two",
            &["desk"],
        ),
        Some((
            Fact::AddressFromItsName {
                network: "tiny".to_owned()
            },
            "desk".to_owned(),
            None
        ))
    );
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// A machine whose own file is not seen derives no address of its name, and
/// may provide every network: it may be told every machine on each.
#[test]
fn a_machine_whose_own_file_is_unseen_may_be_told_every_fact() {
    let project = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
machines:
  - name: files
    instances: one
  - name: desk
    instances: one
";
    let read = project::read(project::FILE, project).expect("reads");
    let desk = told::facing(
        "desk.atomos.yaml",
        "networks:\n  - network: lan\n",
        &Scope::default(),
    )
    .expect("reads");
    let views = [
        (&read.machines[0], None),
        (&read.machines[1], Some(Seen::from(&desk))),
    ];
    let found = told::touched(&read, project::FILE, &views, 0, &BTreeSet::from([1]))
        .expect("told")
        .expect("a fact");
    assert_eq!(
        (found.fact, found.of, found.through),
        (
            Fact::OnItsNetwork {
                network: "lan".to_owned()
            },
            1,
            None
        )
    );
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// Each fact is said by what the machine is told, and a machine stopped by
/// one says the fact, whose file says it, and the machine it is told of
/// where that is a third: one case per fact, and per way it is told.
#[test]
fn each_fact_and_each_stop_is_said_in_words() {
    let network = || "lan".to_owned();
    let said: Vec<String> = [
        Fact::OnItsNetwork { network: network() },
        Fact::ProvidedBy { network: network() },
        Fact::AddressFromItsName { network: network() },
        Fact::Clocks,
        Fact::Cluster {
            site: "berlin".to_owned(),
        },
        Fact::Link {
            link: "wan".to_owned(),
        },
        Fact::BackupHub,
        Fact::BackupSources,
        Fact::Plane,
        Fact::Allowance {
            name: "a.example.net".to_owned(),
        },
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        said,
        [
            "the machines on the network \"lan\" it provides -- their names, addresses and \
             openings there",
            "the provider of the network \"lan\" it is on -- its resolver, clock and way out",
            "its address on the network \"lan\", derived from its name among the hosts the \
             machines there hold",
            "the clocks the project's internal CA certifies",
            "the members of the cluster of the site \"berlin\"",
            "the far end of the link \"wan\"",
            "its site's backup hub",
            "the machines it pulls the backups of",
            "where the management plane would stand better",
            "the allowance of \"a.example.net\", held on the resolver of a machine it names",
        ]
    );
    let stop = |through: Option<&str>| {
        told::Told {
            asked: "files".to_owned(),
            fact: Fact::BackupHub,
            of: "desk".to_owned(),
            through: through.map(str::to_owned),
            refusal: Error::Refusals(Vec::new()),
        }
        .to_string()
    };
    assert_eq!(
        stop(None),
        "files is told its site's backup hub, which desk's file says, and desk's file is refused"
    );
    assert_eq!(
        stop(Some("keeper")),
        "files is told its site's backup hub, which keeper's follow from desk's file, and \
         desk's file is refused"
    );
}

/// Verifies: REQ-CONFIG-713, REQ-CONFIG-708. Technique: partition. Oracle: specification.
///
/// A router pair's one file refused: both members of it, one refusal
/// (the pair's module, D-20261225-0413-6).
#[test]
fn a_pair_s_one_file_refused_is_one_refusal_of_both_members() {
    let paired = "\
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: uplink
    internet: exposed
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    dhcp: 192.168.10.100-192.168.10.200
machines:
  - name: gw
    instances: pair
  - name: files
    instances: one
";
    let pair = "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
                consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let office = written(
        paired,
        &[("gw", pair.to_owned()), ("files", SERVER.to_owned())],
    );
    let broken = office.with("gw", unknown_key);
    match broken.one("files") {
        Err(Unassembled::Told(told)) => {
            assert_eq!(
                (told.fact, told.of.as_str()),
                (
                    Fact::ProvidedBy {
                        network: "lan".to_owned()
                    },
                    "gw-a"
                )
            );
            assert!(
                !matches!(told.refusal, Error::Refusals(_)),
                "{:?}",
                told.refusal
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(broken.one("gw-b"), Err(Unassembled::Refused(_))));
}

/// A site whose networks nobody of it provides -- `lan` behind a router
/// of somebody else's, `lab` with no internet -- the file server on `lan`
/// at a fixed address, a bench on `lab` and a desk on none: no domain and
/// no provider, so no machine is told a clock or a provider of another.
const LABS: &str = "\
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
networks:
  - name: lan
    range: 192.168.10.0/24
    vlan: 10
    internet: outbound
  - name: lab
    range: 10.0.0.0/24
    vlan: 30
    internet: none
machines:
  - name: files
    instances: one
  - name: bench
    instances: one
  - name: desk
    instances: one
";

/// The bench's file: on `lab`.
const ON_LAB: &str = "networks:\n  - network: lab\n";

/// `project` with `bench`'s file as `bench` says, the file server's -- its
/// way out and its resolvers somebody else's -- and the desk's, on no
/// network, beside it.
fn labs(project: &str, bench: &str) -> OnDisk {
    let files = format!(
        "{SERVER}    gateway: 192.168.10.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n"
    );
    written(
        project,
        &[
            ("files", files),
            ("bench", bench.to_owned()),
            ("desk", String::new()),
        ],
    )
}

/// What `result` was refused with, said.
fn refused_with(result: Result<(String, Vec<Vec<String>>), Unassembled>) -> String {
    match result {
        Err(Unassembled::Refused(error)) => atomos_error::said(&error),
        Err(Unassembled::Told(told)) => panic!("stopped: {told}"),
        Ok((_, refused)) => panic!("assembled, beside {refused:?}"),
    }
}

/// Verifies: REQ-CONFIG-712, REQ-CONFIG-714. Technique: partition, differential. Oracle: specification.
///
/// The project's own checks run over what a refused file tells the others
/// (the coordinator's ruling of 2026-12-28 on R82-12): one case per check
/// -- the internet of a network nobody provides, an address two machines
/// hold, a VLAN id two networks of a site have -- each refused beside the
/// refused file as the mended project is; and a file that does not read
/// may provide any network, which refuses nothing by itself.
#[test]
fn the_project_s_checks_see_what_a_refused_file_tells_the_others() {
    let office = labs(LABS, ON_LAB);
    let broken = office.with("bench", unknown_key);
    let (files, refused) = broken.one("files").expect("assembled");
    assert_eq!(files, office.of_every("files"));
    assert_eq!(refused, [["bench"]]);
    // Nobody provides lab, which the bench is on, and nothing says what
    // the internet is to it.
    let unsaid = labs(&LABS.replace("    internet: none\n", ""), ON_LAB).with("bench", unknown_key);
    let said = refused_with(unsaid.one("files"));
    assert!(
        said.contains("nothing says what the internet is to it"),
        "{said}"
    );
    // The bench at the file server's fixed address.
    let held = office.with("bench", |text| {
        unknown_key(&text.replace(
            "  - network: lab\n",
            "  - network: lan\n    address: 192.168.10.5\n",
        ))
    });
    let said = refused_with(held.one("files"));
    assert!(said.contains("192.168.10.5"), "{said}");
    assert!(said.contains("bench.atomos.yaml"), "{said}");
    // Lab on lan's VLAN id, at one site.
    let clashing = labs(&LABS.replace("vlan: 30", "vlan: 10"), ON_LAB).with("bench", unknown_key);
    let said = refused_with(clashing.one("files"));
    assert!(said.contains("VLAN 10 is two networks'"), "{said}");
    // A bench that does not read may provide lab, whose internet is then
    // its to say: the desk, on no network, is told nothing of it, and
    // nothing is refused.
    let unread = labs(&LABS.replace("    internet: none\n", ""), ON_LAB);
    let (_, refused) = unread
        .with("bench", no_yaml)
        .one("desk")
        .expect("assembled");
    assert_eq!(refused, [["bench"]]);
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// An allowance that names a machine whose file is refused holds on that
/// machine's resolver, which only its file says (decision 0089, the
/// coordinator's ruling of 2026-12-28): every machine asked is stopped by
/// it, naming the allowance; one that names no machine tells nothing of
/// the refused file.
#[test]
fn an_allowance_naming_a_refused_machine_stops_as_a_told_fact() {
    let allowed = |machines: &str| {
        format!(
            "{LABS}allowances:\n  - name: a.example.net\n    because: the lab's updates\n{machines}"
        )
    };
    let named = labs(&allowed("    machines: [bench]\n"), ON_LAB).with("bench", unknown_key);
    assert_eq!(
        stopped(named.one("files")),
        (
            Fact::Allowance {
                name: "a.example.net".to_owned()
            },
            "bench".to_owned(),
            None
        )
    );
    let every = labs(&allowed(""), ON_LAB);
    let (files, _) = every
        .with("bench", unknown_key)
        .one("files")
        .expect("assembled");
    assert_eq!(files, every.of_every("files"));
}

/// Verifies: REQ-CONFIG-713. Technique: partition. Oracle: specification.
///
/// A key of a refused file's own the reader takes for `networks` or
/// `pools`, misspelt, leaves what the file tells the others unknown -- read
/// as nothing, it would say the machine is on no network (the coordinator's
/// ruling of 2026-12-28, by the reader's own near match); a key near to
/// neither leaves what it tells as read.
#[test]
fn a_misspelt_networks_or_pools_key_leaves_what_a_file_tells_unknown() {
    let facing = |text: &str| told::facing("desk.atomos.yaml", text, &Scope::default());
    for misspelt in ["netwroks:\n  - network: lan\n", "pool:\n  - name: data\n"] {
        assert!(facing(misspelt).is_err(), "{misspelt}");
    }
    // A key near neither, or a value of another key refused, leaves it.
    for text in [
        "colour: blue\nnetworks:\n  - network: lan\n",
        "keyboard: [us]\nnetworks:\n  - network: lan\n",
    ] {
        let read = facing(text).expect("reads");
        assert_eq!(read.networks.len(), 1, "{text}");
    }
    // The router is told the desk may provide uplink, the first network
    // it is on -- read as on no network, the desk would tell it nothing.
    let office = written(OFFICE, &office_texts());
    let misspelt = office.with("desk", |text| text.replace("networks:", "netwroks:"));
    assert_eq!(
        stopped(misspelt.one("gw")),
        (
            Fact::ProvidedBy {
                network: "uplink".to_owned()
            },
            "desk".to_owned(),
            None
        )
    );
}

/// Verifies: REQ-CONFIG-712. Technique: partition. Oracle: specification.
///
/// A project's variable used only in a refused machine's file is used, as
/// what that file tells the others says it; one used nowhere it tells is
/// refused, as the mended project refuses it (decision 0282, T4).
#[test]
fn a_project_s_variable_is_used_by_what_a_refused_file_tells() {
    let source = "name: two\nsites:\n  - name: office\n    timezone: UTC\n    people: 1\nmachines:\n  \
                  - name: a\n    instances: one\n  - name: b\n    instances: one\nretention:\n  \
                  security_evidence: 90d\nvariables:\n  - name: release\n    value: 2.4.1\n\
                  organisation: Example Studio\ntitle: Two machines\nlanguage: en\n";
    let values: Values = [("release".to_owned(), Datum::Text("2.4.1".to_owned()))]
        .into_iter()
        .collect();
    let read = project::read_with(
        project::FILE,
        source,
        &Scope {
            own: Some(&values),
            project: None,
        },
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let none = Values::new();
    let scope = Scope {
        own: Some(&none),
        project: Some(Inherited {
            file: project::FILE,
            declared: &read.variables,
            values: &values,
        }),
    };
    let files = OnDisk::entries(&read);
    let common = "target: installation\nkeyboard: us\nlocale: C.UTF-8\nsleep: allowed\n";
    let beside = |b: &str| {
        let text = |index: usize| {
            if index == 0 {
                common.to_owned()
            } else {
                format!("{common}{b}colour: blue\n")
            }
        };
        told::assemble_one(
            &read,
            project::FILE,
            &files,
            |index| project::image_with(&files[index].1, &text(index), &scope),
            |index| told::facing(&files[index].1, &text(index), &scope).ok(),
            0,
        )
        .map(|one| one.refused.len())
    };
    assert_eq!(beside("description: \"b ${release}\"\n").ok(), Some(1));
    match beside("") {
        Err(Unassembled::Refused(error)) => {
            let said = atomos_error::said(&error);
            assert!(said.contains("a variable nothing uses"), "{said}");
        }
        other => panic!("{other:?}"),
    }
}

/// How a generated office breaks a machine's file.
#[derive(Debug, Clone, Copy)]
enum Break {
    UnknownKey,
    NoYaml,
    MisspeltOwner,
}

/// Verifies: REQ-CONFIG-712, REQ-CONFIG-713. Technique: exhaustive, differential. Oracle: specification.
///
/// Every machine of the office asked, every one's file broken in each way
/// -- all 108 -- against the whole project's assembly (R82-12, R89-5,
/// Q-271, D-20261225-0413-6): a machine assembled beside a refused file is
/// the machine the mended project assembles, and one stopped is stopped by
/// a fact of the broken machine that changes it -- assembled without that
/// machine it is not what the mended project assembles, so no stop is
/// needless where the broken file tells the others what it says.
#[test]
fn a_machine_assembled_beside_a_refused_file_is_what_the_mended_project_assembles() {
    let files = office_texts();
    let office = written(OFFICE, &files);
    for (broken, (name, _)) in files.iter().enumerate() {
        for how in [Break::UnknownKey, Break::NoYaml, Break::MisspeltOwner] {
            let mangled = office.with(name, |text| match how {
                Break::UnknownKey => unknown_key(text),
                Break::NoYaml => no_yaml(text),
                Break::MisspeltOwner => misspelt_owner(text),
            });
            for (asked, (wanted, _)) in files.iter().enumerate() {
                let case = format!("{name} broken by {how:?}, {wanted} asked");
                match mangled.one(wanted) {
                    Ok((config, refused)) => {
                        assert_ne!(broken, asked, "{case}");
                        assert_eq!(config, office.of_every(wanted), "{case}");
                        assert_eq!(refused, vec![vec![(*name).to_owned()]], "{case}");
                    }
                    Err(Unassembled::Told(told)) => {
                        assert_ne!(broken, asked, "{case}");
                        assert_eq!(told.of, *name, "{case}");
                        if !matches!(how, Break::NoYaml) {
                            assert_ne!(
                                office.without(name, wanted),
                                Some(office.of_every(wanted)),
                                "{case}: stopped by {}, which does not change it",
                                told.fact
                            );
                        }
                    }
                    Err(Unassembled::Refused(_)) => assert_eq!(broken, asked, "{case}"),
                }
            }
        }
    }
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning -- the
/// asked machine's own file refused while the project's file asks for a
/// part nothing builds. Oracle: D-20261226-1701 -- a file is refused for
/// every fault it holds, said at once, the parts not built after every
/// other refusal of the files.
#[test]
fn the_asked_machine_s_refused_file_is_said_before_the_parts_not_built() {
    let office = written(OFFICE, &office_texts());
    let asking = OnDisk {
        project: format!("{}passwords:\n  minimum_length: 20\n", office.project),
        files: office.files.clone(),
    }
    .with("desk", unknown_key);
    let every = match asking.one("desk") {
        Err(Unassembled::Refused(Error::Refusals(every))) => every,
        other => panic!("{other:?}"),
    };
    let [.., last] = every.as_slice() else {
        panic!("{every:?}");
    };
    assert_eq!(every.len(), 2, "{every:?}");
    assert!(
        matches!(last, Error::Unbuilt(refused) if refused.field == "passwords"),
        "the part not built last: {every:?}"
    );
    assert!(
        !matches!(every.first(), Some(Error::Unbuilt(_))),
        "the desk's own refusal first: {every:?}"
    );
}
