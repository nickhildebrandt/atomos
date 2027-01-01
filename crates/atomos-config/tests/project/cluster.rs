// SPDX-License-Identifier: Apache-2.0

//! A site's cluster (roadmap M5.1, decision 0148): each member told the
//! cluster's network, its own address and every member's, the first
//! named the founder -- and every member and every size held to what a
//! voter of etcd is, each refusal at the field it is of.

use atomos_config::error::Error;
use atomos_config::project::{self, ClusterMember as Member};

use super::{office_of, refused};
use crate::common::places::written;

/// Three servers of the site `lab` and a desk beside them on `lab`, which
/// runs no cluster.
const LAB: &str = "\
name: lab
sites:
  - name: lab
    timezone: UTC
    people: 10
    cluster:
      machines: [node1, node2, node3]
networks:
  - name: lab
    range: 10.9.1.0/24
    internet: none
machines:
  - name: node1
    instances: one
  - name: node2
    instances: one
  - name: node3
    instances: one
  - name: desk
    instances: one
";

/// A member's file at `address` on `lab`, its pool holding its state and
/// its vault opened by the hypervisor.
fn member(address: &str) -> String {
    format!(
        "target: vm\nnetworks:\n  - network: lab\n    address: {address}\n\
         pools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
         encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
         pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the disk on redundant storage\n"
    )
}

const DESK: &str = "networks:\n  - network: lab\n    address: 10.9.1.50\n";

/// The machines of `project`, each member's file by `files`, the desk's
/// [`DESK`].
fn cluster_lab(
    project: &str,
    files: [&str; 3],
) -> Result<Vec<atomos_config::schema::Config>, atomos_config::error::Error> {
    let [one, two, three] = files;
    office_of(
        project,
        &[
            ("node1", one),
            ("node2", two),
            ("node3", three),
            ("desk", DESK),
        ],
    )
}

fn members() -> [String; 3] {
    [
        member("10.9.1.11"),
        member("10.9.1.12"),
        member("10.9.1.13"),
    ]
}

fn three(files: &[String; 3]) -> [&str; 3] {
    [files[0].as_str(), files[1].as_str(), files[2].as_str()]
}

#[test]
fn every_member_is_told_the_cluster_and_the_first_founds_it() {
    let files = members();
    let machines = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    let told = |name: &str| {
        machines
            .iter()
            .find(|config| config.name.value == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .cluster
            .clone()
    };
    let every = vec![
        Member {
            name: "node1".to_owned(),
            address: "10.9.1.11".to_owned(),
        },
        Member {
            name: "node2".to_owned(),
            address: "10.9.1.12".to_owned(),
        },
        Member {
            name: "node3".to_owned(),
            address: "10.9.1.13".to_owned(),
        },
    ];
    for (name, address) in [
        ("node1", "10.9.1.11"),
        ("node2", "10.9.1.12"),
        ("node3", "10.9.1.13"),
    ] {
        let cluster = told(name).unwrap_or_else(|| panic!("{name} is a member"));
        assert_eq!(
            (
                cluster.name.as_str(),
                cluster.network.as_str(),
                cluster.network_at.is_some(),
                cluster.address.as_str(),
                cluster.founder(),
            ),
            ("lab", "lab", false, address, Some("node1")),
        );
        assert_eq!(cluster.members, every);
        assert_eq!(
            cluster
                .others(name)
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>()
                .len(),
            2
        );
        // Everything of it is derived from the block, which a claim names.
        assert_eq!(cluster.entered.line, 7, "{name}");
    }
    // The desk on the same network is no member of it.
    assert_eq!(told("desk"), None);
}

/// Requirement M3.22 with decisions 0094 and 0148: a service of the
/// project's on a member keeps its state in no directory of k3s's -- one
/// named `rancher` would hold k3s's dataset ([`project::CLUSTER_DATA`]), one
/// named `kubelet` or `cni` would be k3s's own beside it
/// ([`project::K3S_BESIDE`]) -- and the desk beside the members, which runs
/// no cluster, keeps its state where it is named. Technique: breakers, one
/// a directory of k3s's, and its control off the cluster. Oracle: the
/// member's own datasets, read from the list the refusal is.
#[test]
fn a_service_of_a_member_keeps_its_state_in_no_directory_of_k3s_s() {
    let files = members();
    for (name, met) in [
        ("rancher", project::CLUSTER_DATA),
        ("kubelet", project::K3S_BESIDE[0]),
        ("cni", project::K3S_BESIDE[1]),
    ] {
        let serving = format!(
            "{}services:\n  - name: {name}\n    command: [/usr/bin/true]\n",
            files[0]
        );
        let refusal = refused(cluster_lab(LAB, [&serving, &files[1], &files[2]]));
        assert_eq!(
            (refusal.field.as_str(), refusal.problem),
            (
                "services.name",
                format!("a state directory, /var/lib/{name}, at the image's or atomos's own {met}")
            ),
            "{name}"
        );
        // The desk runs no cluster: the name is its own there.
        let desk = format!("{DESK}services:\n  - name: {name}\n    command: [/usr/bin/true]\n");
        let machines = office_of(
            LAB,
            &[
                ("node1", &files[0]),
                ("node2", &files[1]),
                ("node3", &files[2]),
                ("desk", &desk),
            ],
        )
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(machines.len(), 4, "{name}");
    }
}

/// That the claim of the kernel setting `key` among `claims` is broken by
/// its kind, and holds a count above one: what the test daemon gives it
/// instead, one less, is a count the kernel takes.
fn broken_by_one_less(claims: &[atomos_config::expectations::Expectation], key: &str) {
    let claim = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:{key}"))
        .expect("claimed");
    assert!(
        matches!(
            &claim.breaker,
            atomos_config::expectations::Breaker::OfItsKind
        ),
        "{:?}",
        claim.breaker
    );
    let atomos_config::expectations::Check::KernelSetting { value, .. } = &claim.check else {
        panic!("{:?}", claim.check);
    };
    assert!(
        value.parse::<u64>().is_ok_and(|held| held > 1),
        "{key}: {value}"
    );
}

#[test]
fn a_member_keeps_k3s_s_data_on_its_pool_and_the_kubelet_s_settings() {
    let files = members();
    let machines = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    let node = machines
        .iter()
        .find(|config| config.name.value == "node1")
        .expect("node1");
    let dataset = node
        .datasets()
        .into_iter()
        .find(|dataset| dataset.name == project::CLUSTER_DATASET)
        .expect("k3s's dataset");
    assert_eq!(dataset.path, project::CLUSTER_DATA);
    assert!(node.forwards(), "a member forwards its pods' packets");
    // Each broken by its kind: the test daemon gives a count one less
    // (`atomos_testd::setting::another`), which neither refuses while the
    // count held is above one.
    let claims = atomos_config::expectations::derive(node);
    for key in ["kernel.keys.root_maxkeys", "kernel.keys.root_maxbytes"] {
        broken_by_one_less(&claims, key);
    }
    let desk = machines
        .iter()
        .find(|config| config.name.value == "desk")
        .expect("desk");
    assert!(!desk.forwards());
    assert_eq!(desk.cluster_sysctls(), &[] as &[(&str, &str)]);
    // And k3s's memory and processors beside the system's (measurement
    // 0136): its measured share at the least -- k3s itself, before anyone's
    // applications -- and two processors, two gibibytes and four
    // recommended; the desk, the same image otherwise, needs none of it.
    // Of node2, a member as node1 is but for the plane its site's cluster
    // asks (Q-621), which the placement model puts on node1, the first of
    // three alike, and which holds node1 to the plane's floor besides
    // (Q-513).
    let image = atomos_config::requirements::Image {
        uki: 100 << 20,
        fixed: 1 << 30,
    };
    let second = machines
        .iter()
        .find(|config| config.name.value == "node2")
        .expect("node2");
    let (member, alone) = (
        atomos_config::requirements::derived(second, &image),
        atomos_config::requirements::derived(desk, &image),
    );
    assert!(matches!(
        node.management,
        atomos_config::project::plane::Management::Plane { .. }
    ));
    assert!(matches!(
        second.management,
        atomos_config::project::plane::Management::Consumer { .. }
    ));
    let held = atomos_config::requirements::held_to(node);
    assert!(
        held.memory >= atomos_config::requirements::PLANE_MEMORY
            && held.nvme == atomos_config::requirements::PLANE_NVME,
        "{held:?}"
    );
    assert_eq!(atomos_config::requirements::held_to(second).nvme, 0);
    let k3s = atomos_config::requirements::K3S.share(1);
    assert_eq!(k3s, 836 << 20);
    assert!(
        member.minimum.memory - alone.minimum.memory >= k3s,
        "{member:?} against {alone:?}"
    );
    assert_eq!(
        member.recommended.memory - alone.recommended.memory,
        atomos_config::requirements::CLUSTER_RECOMMENDED
    );
    assert_eq!(member.minimum.cores, 2);
    assert_eq!(member.recommended.cores, 4);
    // The world a test boots it in names the other members, which a
    // disturbance takes one of away; the desk's names none.
    let world = atomos_config::expectations::wire::world(node);
    assert!(
        world.contains("member\tnode2\n") && world.contains("member\tnode3\n"),
        "{world}"
    );
    assert!(!world.contains("member\tnode1\n"), "{world}");
    assert_eq!(
        atomos_config::expectations::wire::world_read(&world)
            .expect("read back")
            .members,
        ["node2", "node3"]
    );
    assert!(
        !atomos_config::expectations::wire::world(desk).contains("member\t"),
        "the desk is no member"
    );
    // k3s's data, on the pool, is passed over by the claim that the image
    // holds no private key -- on a member alone.
    let passed_over = |config: &atomos_config::schema::Config| {
        atomos_config::expectations::derive(config)
            .into_iter()
            .find_map(|claim| match claim.check {
                atomos_config::expectations::Check::NoPrivateKeyMaterial { root, own } => {
                    Some((root, own))
                }
                _ => None,
            })
            .expect("the claim")
    };
    assert_eq!(
        passed_over(node),
        ("/".to_owned(), vec![project::CLUSTER_DATA.to_owned()])
    );
    assert_eq!(passed_over(desk), ("/".to_owned(), Vec::new()));
}

#[test]
fn a_member_reserves_no_huge_page_and_each_count_is_claimed_whole() {
    // No huge page on a member, whose kernel has no hugetlb controller to
    // bound one (roadmap M5.180): both counts in its settings at 0, each
    // asked whole -- 10 holds a 0 -- and broken by reserving one page,
    // mended by none.
    let files = members();
    let machines = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    let node = machines
        .iter()
        .find(|config| config.name.value == "node1")
        .expect("node1");
    // What the kubelet holds the kernel to, and the two counts of huge
    // pages at 0.
    assert_eq!(
        node.cluster_sysctls(),
        [
            ("vm.overcommit_memory", "1"),
            ("vm.panic_on_oom", "0"),
            ("kernel.panic_on_oops", "1"),
            ("kernel.keys.root_maxkeys", "1000000"),
            ("kernel.keys.root_maxbytes", "25000000"),
            ("vm.nr_hugepages", "0"),
            ("vm.nr_overcommit_hugepages", "0"),
        ]
    );
    let claims = atomos_config::expectations::derive(node);
    for key in ["vm.nr_hugepages", "vm.nr_overcommit_hugepages"] {
        let claim = claims
            .iter()
            .find(|claim| claim.id == format!("hardening:{key}"))
            .expect("claimed");
        // The whole of what the kernel holds, word by word: a count of 10
        // is no 0.
        assert_eq!(
            claim.check,
            atomos_config::expectations::Check::KernelSetting {
                name: key.to_owned(),
                value: "0".to_owned(),
                held: true,
            }
        );
        // Broken by its kind: the test daemon gives it one more.
        assert!(
            matches!(
                &claim.breaker,
                atomos_config::expectations::Breaker::OfItsKind
            ),
            "{:?}",
            claim.breaker
        );
    }
}

#[test]
fn a_cluster_of_one_server_is_read() {
    let one = LAB.replace("machines: [node1, node2, node3]", "machines: [node1]");
    let file = member("10.9.1.11");
    let (two, three) = (DESK.replace(".50", ".51"), DESK.replace(".50", ".52"));
    let machines = cluster_lab(&one, [&file, &two, &three]).expect("one server assembles");
    let cluster = machines[0].cluster.as_ref().expect("node1 is the member");
    assert_eq!(cluster.members.len(), 1);
    assert_eq!(cluster.others("node1").count(), 0);
    assert!(machines[1..].iter().all(|config| config.cluster.is_none()));
}

#[test]
fn a_cluster_of_a_size_that_votes_worse_is_refused() {
    // Eight machines in the project, so that every size up to eight can be
    // named; two, more than seven and none refused (Q-580, roadmap M5.14,
    // M16.5).
    let eight = (4..=8).fold(LAB.to_owned(), |project, number| {
        format!("{project}  - name: node{number}\n    instances: one\n")
    });
    let named = |count: usize| {
        let names: Vec<String> = (1..=count).map(|number| format!("node{number}")).collect();
        eight.replace("[node1, node2, node3]", &format!("[{}]", names.join(", ")))
    };
    for count in [1, 3, 4, 5, 6, 7] {
        project::read(project::FILE, &named(count))
            .unwrap_or_else(|error| panic!("{count} servers: {}", atomos_error::said(&error)));
    }
    for (project, found, remedy) in [
        (named(2), "2 machines", "no witness"),
        (named(8), "8 machines", "M16.5"),
        (named(0), "0 machines", "take the block out"),
    ] {
        let refusal = refused(project::read(project::FILE, &project));
        assert_eq!(
            (refusal.field.as_str(), refusal.found.as_str()),
            ("sites.cluster.machines", found),
            "{project}"
        );
        assert!(refusal.remedy.contains(remedy), "{refusal:?}");
    }
    assert_eq!(project::MOST_VOTERS, 7);
}

#[test]
fn an_even_cluster_is_built_and_said_to_add_no_fault_tolerance() {
    // Four servers: built, and the build says that the fourth adds nothing
    // to the losses the cluster survives -- information, no warning. Three
    // are said nothing of it.
    let four = format!(
        "{}  - name: node4\n    instances: one\n",
        LAB.replace("[node1, node2, node3]", "[node1, node2, node3, node4]")
    );
    let files = [
        member("10.9.1.11"),
        member("10.9.1.12"),
        member("10.9.1.13"),
        member("10.9.1.14"),
    ];
    let machines = office_of(
        &four,
        &[
            ("node1", &files[0]),
            ("node2", &files[1]),
            ("node3", &files[2]),
            ("node4", &files[3]),
            ("desk", DESK),
        ],
    )
    .expect("four servers assemble");
    let said = atomos_config::decisions::derive(&machines[0]);
    let size = said
        .iter()
        .find(|decision| decision.about == "cluster size")
        .expect("the size said");
    assert_eq!(size.decided, "4 servers, as the block names them");
    assert_eq!(
        size.because,
        "4 servers keep etcd's quorum through the loss of 1, as 3 do: the 4th adds no fault \
         tolerance, and one more voter for every write to wait for"
    );
    let cluster = said
        .iter()
        .find(|decision| decision.about == "cluster")
        .expect("the member said");
    assert_eq!(
        cluster.decided,
        "a server of lab's cluster of 4, a voter of its etcd, founding it where no other member \
         answers and its pool's record says it never did -- whether the cluster was founded is \
         not known to the build, no member's report having reached it, on lab at 10.9.1.11"
    );
    assert!(
        cluster.because.contains("at a fixed address"),
        "{cluster:?}"
    );
    // Six, as five; three, four and five nothing of it; the desk nothing.
    assert!(
        project::cluster_adds_nothing(6)
            .is_some_and(|note| note.contains("the loss of 2, as 5 do"))
    );
    for count in [1, 3, 5, 7] {
        assert_eq!(project::cluster_adds_nothing(count), None, "{count}");
    }
    let files = members();
    let three = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    let joining = atomos_config::decisions::derive(&three[1]);
    assert!(
        joining
            .iter()
            .all(|decision| decision.about != "cluster size")
    );
    assert!(joining.iter().any(|decision| {
        decision.about == "cluster"
            && decision
                .decided
                .contains("joining whichever member answers")
    }));
    assert!(
        atomos_config::decisions::derive(&three[3])
            .iter()
            .all(|decision| !decision.about.starts_with("cluster"))
    );
}

#[test]
fn a_member_that_is_no_single_machine_of_the_site_is_refused() {
    for (project, problem) in [
        (
            LAB.replace("[node1, node2, node3]", "[node1, node2, nodes]"),
            "a member the project does not have",
        ),
        (
            LAB.replace("[node1, node2, node3]", "[node1, node2, node2]"),
            "",
        ),
        (
            LAB.replace(
                "  - name: node3\n    instances: one",
                "  - name: node3\n    instances: many",
            ),
            "a member that is not one machine",
        ),
    ] {
        let refusal = refused(project::read(project::FILE, &project));
        assert_eq!(refusal.field, "sites.cluster.machines", "{refusal:?}");
        assert!(refusal.problem.contains(problem), "{refusal:?}");
    }
}

#[test]
fn a_member_at_another_site_is_refused() {
    // The desk, last, is at `away`; named a member, it is refused there.
    let project = LAB
        .replace(
            "sites:\n  - name: lab\n",
            "sites:\n  - name: away\n    timezone: UTC\n  - name: lab\n",
        )
        .replace("instances: one\n", "instances: one\n    site: lab\n")
        .replace("[node1, node2, node3]", "[node1, node2, desk]");
    let project = project.replace(
        "  - name: desk\n    instances: one\n    site: lab\n",
        "  - name: desk\n    instances: one\n    site: away\n",
    );
    let refusal = refused(project::read(project::FILE, &project));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        ("sites.cluster.machines", "a member at another site")
    );
    assert_eq!(refusal.found, "\"desk\", at \"away\"");
}

#[test]
fn a_router_is_a_member_as_any_machine_is() {
    // A machine that runs a network may host k3s (Q-622, R-101): no rule of
    // a role (Q-623) -- the layer k3s runs in keeps it below the router's own
    // services (decision 0152).
    let files = members();
    let router = files[1].replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n",
    );
    // A network a machine runs says which VLAN it is, and an instance a
    // machine serves names is named.
    let tagged = LAB
        .replace("    internet: none\n", "    internet: none\n    vlan: 9\n")
        .replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:");
    let machines =
        cluster_lab(&tagged, [&files[0], &router, &files[2]]).expect("the router is a member");
    let cluster = machines[1].cluster.as_ref().expect("node2 is a member");
    assert_eq!(cluster.address, "10.9.1.12");
    assert_eq!(cluster.members.len(), 3);
}

#[test]
fn a_member_that_cannot_keep_what_a_voter_keeps_is_refused() {
    // A member without a vault is refused as any machine is that reads
    // from a vault it does not have, before the cluster is asked.
    let files = members();
    let file = "target: vm\nnetworks:\n  - network: lab\n    address: \
                10.9.1.12\nvault:\n  unlock: hypervisor\n";
    let refusal = refused(cluster_lab(LAB, [&files[0], file, &files[2]]));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        (
            "sites.cluster.machines",
            "a member without a pool that holds its state"
        ),
        "{refusal:?}"
    );
    assert_eq!(refusal.found, "\"node2\"");
}

/// [`LAB`] with a second network, `storage`, and its three members' files,
/// each on both at a fixed address.
fn lab_with_storage() -> (String, [String; 3]) {
    let storage = LAB.replace(
        "machines:\n  - name: node1",
        "  - name: storage\n    range: 10.9.2.0/24\n    internet: none\nmachines:\n  - name: node1",
    );
    let on_both = |last: u8| {
        member(&format!("10.9.1.{last}")).replace(
            "pools:",
            &format!("  - network: storage\n    address: 10.9.2.{last}\npools:"),
        )
    };
    (storage, [on_both(11), on_both(12), on_both(13)])
}

#[test]
fn several_networks_shared_and_none_named_are_a_choice_not_written() {
    let (storage, files) = lab_with_storage();
    // A choice not written, with nothing recommended, after the block's
    // last line -- as `atomos validate` reads the files, every other choice
    // written.
    let missing = asked_once_assembled(&storage, three(&files), true);
    assert_eq!(
        missing
            .iter()
            .map(|missing| {
                (
                    missing.field.as_str(),
                    missing.after,
                    missing.text.as_str(),
                    missing.recommended.as_deref(),
                    missing.command.as_str(),
                )
            })
            .collect::<Vec<_>>(),
        [(
            "sites.cluster.advertised_on",
            7,
            "      advertised_on: <network>  # one of lab, storage: the network the members know \
             each other by",
            None,
            "atomos site set lab cluster.advertised_on=<network>",
        )]
    );
    assert!(
        missing.first().is_some_and(|missing| missing
            .why
            .contains("share several networks at fixed addresses -- \"lab\", \"storage\" --")),
        "{missing:?}"
    );
    // The tests' helper writes the first, as it writes any choice nothing
    // recommends.
    let filled = cluster_lab(&storage, three(&files)).expect("filled, it assembles");
    let cluster = filled[0].cluster.as_ref().expect("node1 is a member");
    assert_eq!(
        (cluster.network.as_str(), cluster.network_at.is_some()),
        ("lab", true)
    );
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning -- a
/// choice only every machine read together asks, not written, while the
/// project's file asks for a part not built. Oracle: D-20261226-1701 and
/// decision 0154 -- the choice is written as recommended all the same,
/// and the part not built is all that is refused.
#[test]
fn a_choice_not_written_beside_a_part_not_built_is_filled_and_the_part_refused() {
    let (storage, files) = lab_with_storage();
    let asking = format!("{storage}passwords:\n  minimum_length: 20\n");
    let error = cluster_lab(&asking, three(&files)).expect_err("refused");
    let said = atomos_error::said(&error);
    match &error {
        atomos_config::error::Error::Unbuilt(refused) => {
            assert_eq!(refused.field, "passwords", "{said}");
        }
        other => panic!("the part not built alone: {other:?}"),
    }
}

/// Verifies: S-CLASS-14. Technique: one case. Oracle: specification
/// (rules.md, "removed": a key whose meaning went to another key is a key
/// nobody knows, Q-331; decision 0082).
///
/// A cluster's `network` is a key nobody knows: it is refused as one, with
/// the keys a cluster's block takes offered -- `advertised_on`, which says
/// the network its members know each other by, among them.
#[test]
fn a_cluster_s_network_is_a_key_nobody_knows_offering_advertised_on() {
    let written = LAB.replace(
        "      machines: [node1, node2, node3]\n",
        "      machines: [node1, node2, node3]\n      network: lab\n",
    );
    let refusal = project::read(project::FILE, &written)
        .map(drop)
        .map_err(|error| atomos_error::said(&error));
    assert!(
        refusal.as_ref().is_err_and(|said| {
            said.contains("unknown field `network`, expected one of ")
                && said.contains("advertised_on")
                && said.contains("machines")
        }),
        "{refusal:?}"
    );
}

/// Verifies: S-CLASS-7. Technique: one case. Oracle: specification.
///
/// The cluster's network is asked with the project's other choices, all at
/// once: a project that leaves out its `language` too is told both in one
/// run -- not the cluster's network only once the language is written.
#[test]
fn the_cluster_s_network_is_asked_with_every_other_choice_at_once() {
    let (storage, files) = lab_with_storage();
    let missing = asked_once_assembled(&storage, three(&files), false);
    let fields: Vec<&str> = missing
        .iter()
        .map(|missing| missing.field.as_str())
        .collect();
    assert!(
        fields.contains(&"language") && fields.contains(&"sites.cluster.advertised_on"),
        "{fields:?}"
    );
    // Where the members share one network at fixed addresses, there is no
    // choice to ask, the others missing or not.
    let alone = asked_once_assembled(LAB, three(&members()), false);
    assert!(
        alone
            .iter()
            .all(|missing| missing.field != "sites.cluster.advertised_on"),
        "{alone:?}"
    );
}

/// Verifies: S-CLASS-7. Technique: partition. Oracle: specification.
///
/// The networks the cluster's choice is asked of are read as assembling
/// the members puts their addresses: one a member's name derives is fixed,
/// and one assembling refuses is refused as it refuses it, before the
/// choice is asked.
#[test]
fn the_networks_asked_of_are_the_addresses_the_members_are_to_have() {
    let files = members();
    let router = files[1].replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n",
    );
    let tagged = LAB
        .replace("    internet: none\n", "    internet: none\n    vlan: 9\n")
        .replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:");
    // node1 and node3 write no address: theirs derive from their names.
    let named = [
        files[0].replace("    address: 10.9.1.11\n", ""),
        router,
        files[2].replace("    address: 10.9.1.13\n", ""),
    ];
    let machines = cluster_lab(&tagged, three(&named)).expect("derived, they are members");
    let cluster = machines[0].cluster.as_ref().expect("node1 is a member");
    assert_eq!(
        (cluster.network.as_str(), cluster.network_at.is_some()),
        ("lab", false)
    );
    // An address written with the range's prefix length again, refused at
    // its line as assembling the member refuses it.
    let prefixed = files[0].replace("address: 10.9.1.11", "address: 10.9.1.11/24");
    let refusal = refused(cluster_lab(LAB, [&prefixed, &files[1], &files[2]]));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        (
            "networks.address",
            "a prefix length the network has already"
        )
    );
}

#[test]
fn the_cluster_s_network_is_the_one_shared_or_the_one_written() {
    let (storage, files) = lab_with_storage();
    // Named among them: the cluster speaks on it.
    let named = storage.replace(
        "      machines: [node1, node2, node3]\n",
        "      machines: [node1, node2, node3]\n      advertised_on: storage\n",
    );
    let machines = cluster_lab(&named, three(&files)).expect("named, it assembles");
    let cluster = machines[1].cluster.as_ref().expect("node2 is a member");
    assert_eq!(
        (
            cluster.network.as_str(),
            cluster.network_at.is_some(),
            cluster.address.as_str()
        ),
        ("storage", true, "10.9.2.12")
    );
    // Its claims of the network at the network's value, and of the voters
    // at the first member the block names -- each of the project's file.
    let claims = atomos_config::expectations::derive(&machines[1]);
    let said_at = |id: &str| {
        let origin = &claims
            .iter()
            .find(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("no {id}"))
            .origin;
        (
            origin.field().to_owned(),
            origin.place(),
            origin.in_project(),
        )
    };
    assert_eq!(
        said_at("k3s:tls/etcd_peers"),
        (
            "sites.cluster.advertised_on".to_owned(),
            Some(written(&named, "advertised_on:", "storage")),
            true
        )
    );
    assert_eq!(
        said_at("k3s:voters"),
        (
            "sites.cluster.machines".to_owned(),
            Some(written(&named, "machines: [", "node1")),
            true
        )
    );
    // And said so: the network written, as the block names it.
    let said = atomos_config::decisions::derive(&machines[1]);
    let decided = said
        .iter()
        .find(|decision| decision.about == "cluster")
        .expect("the member said");
    assert!(
        decided
            .decided
            .ends_with("joining whichever member answers, on storage at 10.9.2.12")
            && decided
                .because
                .ends_with("and the network its members speak on"),
        "{decided:?}"
    );
    // Named, and not one they share.
    let elsewhere = named
        .replace("advertised_on: storage", "advertised_on: dmz")
        .replace(
            "machines:\n  - name: node1",
            "  - name: dmz\n    range: 10.9.3.0/24\n    internet: none\nmachines:\n  - name: node1",
        );
    let refusal = refused(cluster_lab(&elsewhere, three(&files)));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        (
            "sites.cluster.advertised_on",
            "a network not every member is on at a fixed address"
        )
    );
    // Written where it does not apply: the one network shared is the
    // cluster's.
    let written = LAB.replace(
        "      machines: [node1, node2, node3]\n",
        "      machines: [node1, node2, node3]\n      advertised_on: lab\n",
    );
    let plain = members();
    let refusal = refused(cluster_lab(&written, three(&plain)));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        (
            "sites.cluster.advertised_on",
            "a choice written where it does not apply: the members share one network"
        )
    );
}

/// The choices `project` with its members' `files` and the desk's leaves
/// out, read as `atomos validate` reads them -- where `filled`, every
/// choice but those only the machines read together can ask written as
/// recommended.
fn asked_once_assembled(
    project: &str,
    files: [&str; 3],
    filled: bool,
) -> Vec<atomos_config::choices::Missing> {
    let mut read = project::read(project::FILE, project).expect("the project reads");
    let [one, two, three] = files;
    let mut machines: Vec<(usize, String, project::ImageFile)> = [one, two, three, DESK]
        .into_iter()
        .enumerate()
        .map(|(index, text)| {
            let path = read.machines[index].file();
            let file = project::image(&path, text).expect("the machine reads");
            (index, path, file)
        })
        .collect();
    if filled {
        atomos_config::recommended::fill(&mut read, project::FILE, &mut machines)
            .expect("its other choices are written");
    }
    let machines = machines
        .into_iter()
        .map(|(index, path, file)| (&read.machines[index], path, file))
        .collect();
    match project::assemble_every(&read, project::FILE, machines) {
        Err(atomos_config::error::Error::Unwritten(unwritten)) => unwritten.missing,
        other => panic!("expected choices not written, got {other:?}"),
    }
}

/// Requirement: acts-r8's corollary 3 to the owner's D-20261225-0413-3 --
/// no founder after the first founding: once a member reported the cluster
/// founded, no version names a founder, and every member only joins (the
/// coordinator's decision 2 of 2026-12-30 on madeonce: the report reaches
/// the build through the operator's console, and until it does the build
/// says that it does not know). Technique: state transition of the
/// project, never reported -> reported founded, each version assembled;
/// and the one value a report writes. Oracle: corollary 3 and the
/// decision's words.
/// Verifies: D-20261225-0413-3
#[test]
fn once_a_member_reported_the_cluster_founded_no_version_names_a_founder() {
    let files = members();
    let said = |machines: &[atomos_config::schema::Config], index: usize| {
        atomos_config::decisions::derive(&machines[index])
            .into_iter()
            .find(|decision| decision.about == "cluster")
            .expect("the member said")
            .decided
    };
    // Before: the first member founds, and the build says it does not know.
    let before = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    let cluster = before[0].cluster.as_ref().expect("a member");
    assert_eq!((cluster.founded, cluster.founder()), (false, Some("node1")));
    assert!(
        said(&before, 0).contains("whether the cluster was founded is not known to the build"),
        "{}",
        said(&before, 0)
    );
    // After: reported founded, no member founds, each says it joins.
    let reported = LAB.replace(
        "      machines: [node1, node2, node3]\n",
        "      machines: [node1, node2, node3]\n      founded: true\n",
    );
    let after = cluster_lab(&reported, three(&files)).expect("the lab assembles");
    for index in 0..3 {
        let cluster = after[index].cluster.as_ref().expect("a member");
        assert_eq!((cluster.founded, cluster.founder()), (true, None));
        assert!(
            said(&after, index)
                .contains("joining whichever member answers, the cluster reported founded"),
            "{}",
            said(&after, index)
        );
    }
    // Nothing reports a cluster not founded: `false` is refused.
    let unreported = LAB.replace(
        "      machines: [node1, node2, node3]\n",
        "      machines: [node1, node2, node3]\n      founded: false\n",
    );
    let refusal = refused(cluster_lab(&unreported, three(&files)));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        ("sites.cluster.founded", "a cluster said not founded"),
        "{refusal:?}"
    );
}

#[test]
fn members_that_share_no_network_at_fixed_addresses_are_refused() {
    let files = members();
    let leased = files[2].replace("address: 10.9.1.13", "address: dhcp");
    let refusal = refused(cluster_lab(LAB, [&files[0], &files[1], &leased]));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        (
            "sites.cluster.machines",
            "members that share no network at fixed addresses"
        ),
        "{refusal:?}"
    );
}

#[test]
fn a_network_within_the_pods_or_the_services_addresses_is_refused() {
    for (range, within) in [("10.42.9.0/24", "pods'"), ("10.43.0.0/24", "services'")] {
        let project = LAB.replace("10.9.1.0/24", range);
        let prefix = range.trim_end_matches(".0/24");
        let files = [
            member(&format!("{prefix}.11")),
            member(&format!("{prefix}.12")),
            member(&format!("{prefix}.13")),
        ];
        let desk = DESK.replace("10.9.1", prefix);
        let refusal = refused(office_of(
            &project,
            &[
                ("node1", &files[0]),
                ("node2", &files[1]),
                ("node3", &files[2]),
                ("desk", &desk),
            ],
        ));
        assert_eq!(refusal.field, "sites.cluster", "{refusal:?}");
        assert!(refusal.found.contains(within), "{refusal:?}");
    }
}

#[test]
fn a_member_read_without_the_others_is_refused() {
    let written = format!(
        "{LAB}retention:\n  security_evidence: 90d\norganisation: Example \
         Lab\ntitle: The lab's cluster\nlanguage: en\nplane: node1\n"
    );
    let read = project::read(project::FILE, &written).expect("the lab reads");
    // Every choice of the project's and the member's written -- the plane
    // its cluster asks (Q-621) on the member, which never sleeps for it --,
    // so that what refuses it is the cluster's.
    let file = member("10.9.1.11") + "keyboard: us\nlocale: C.UTF-8\nfile_cache: 25%\n";
    let alone: Vec<_> = read
        .machines
        .iter()
        .filter(|entry| entry.name.value == "node1")
        .map(|entry| {
            let path = entry.file();
            let machine = project::image(&path, &file).expect("its file reads");
            (entry, path, machine)
        })
        .collect();
    let refusal = refused(project::assemble_every(&read, project::FILE, alone));
    assert_eq!(
        (refusal.field.as_str(), refusal.problem.as_str()),
        ("sites.cluster.machines", "a member read without the others")
    );
}

/// The refusals of `result` in their order, each a field refused or a part
/// not built: the field's path and its problem, or its roadmap row.
fn refusals_said_of(
    result: Result<Vec<atomos_config::schema::Config>, Error>,
) -> Vec<(String, String)> {
    let error = result.err().unwrap_or_else(|| panic!("taken"));
    let each = match error {
        Error::Refusals(each) => each,
        one => vec![one],
    };
    each.into_iter()
        .map(|one| match one {
            Error::Invalid(invalid) => (invalid.field, invalid.problem),
            Error::Unbuilt(refused) => (refused.field, refused.row.to_owned()),
            other => panic!("{}", atomos_error::said(&other)),
        })
        .collect()
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning of the
/// projects -- no workload, a workload and one cluster, a workload and
/// two, an entry alone and two. Oracle: D-20261226-1701 and decision 0148
/// as amended 2026-12-25: what runs a workload or keeps an entry's data is
/// not built (roadmap M5.35, M23.7), so the project's workloads and
/// entries are refused at their block -- after a second cluster, which
/// the project's lines say wrong on their own terms, refused at its block
/// until the primary site (M5.30) says which; with none, every member is
/// given a file of no object.
#[test]
fn a_project_s_workloads_are_refused_as_not_built_after_a_second_cluster() {
    let image = "registry.example.org/shop@sha256:\
                 4f1c0e5b0d6a2f3e4c5b6a7d8e9f00112233445566778899aabbccddeeff0011";
    let workloads = format!(
        "workloads:\n  - name: shop\n    image: {image}\n    minimum_replicas: 2\n    \
         maximum_replicas: 2\n    memory: 64MiB\n"
    );
    let project = format!(
        "{}{workloads}",
        LAB.replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:")
    );
    let files = members();
    assert_eq!(
        refusals_said_of(cluster_lab(&project, three(&files))),
        [("workloads".to_owned(), "M5.35".to_owned())]
    );
    let none = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    assert!(
        none.iter()
            .filter_map(|config| config.cluster.as_ref())
            .all(|cluster| cluster.objects.is_empty())
    );
    // node3 alone at `away` and its cluster there, node2 a machine of the
    // lab's with nothing of k3s's to keep: the lab's cluster of one and
    // away's, where the project declares workloads, refused at the second.
    let two = project
        .replace(
            "sites:\n  - name: lab\n",
            "sites:\n  - name: away\n    timezone: UTC\n    cluster:\n      machines: [node3]\n  \
             - name: lab\n",
        )
        .replace("[node1, node2, node3]", "[node1]")
        .replace("instances: one\n", "instances: one\n    site: lab\n")
        .replace(
            "  - name: node3\n    instances: one\n    site: lab\n",
            "  - name: node3\n    instances: one\n    site: away\n",
        );
    let plain = DESK.replace(".50", ".12");
    let second = (
        "sites.cluster".to_owned(),
        "a second cluster in a project that declares workloads or entries".to_owned(),
    );
    assert_eq!(
        refusals_said_of(cluster_lab(&two, [&files[0], &plain, &files[2]])),
        [second.clone(), ("workloads".to_owned(), "M5.35".to_owned())]
    );
    // A project of an entry and no workload: its entry runs in one cluster
    // as a workload does, and the refusal says so.
    let entry_alone = two.replace(&workloads, "buckets:\n  - name: shop-media\n");
    assert!(entry_alone.contains("buckets:"), "{entry_alone}");
    assert_eq!(
        refusals_said_of(cluster_lab(&entry_alone, [&files[0], &plain, &files[2]])),
        [second, ("buckets".to_owned(), "M23.7".to_owned())]
    );
}

/// Verifies: REQ-CONFIG-732. Technique: equivalence partitioning of the
/// machines -- members, a machine outside the cluster. Oracle: decision
/// 0097 as amended 2026-12-25: every member publishes the entries the
/// version keeps, so that its updater counts each one a newer version
/// takes out -- none while entries are refused as not built (roadmap
/// M5.9, M5.101, M23.7, M19.29), each kind refused at its line where a
/// project that otherwise reads writes it -- and a machine that is no
/// member publishes none.
#[test]
fn every_member_publishes_the_entries_the_version_keeps_and_no_other_machine() {
    let project = crate::common::administrators::admitted(
        &LAB.replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:"),
    );
    let files = members();
    let machines = cluster_lab(&project, three(&files))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let entries = |name: &str| {
        machines
            .iter()
            .find(|config| config.name.value == name)
            .and_then(|config| config.published.as_ref())
            .map_or_else(
                || panic!("{name} takes updates"),
                |published| published.entries.text(),
            )
    };
    for member in ["node1", "node2", "node3", "desk"] {
        assert_eq!(entries(member), "", "{member}");
    }
    let kept = format!(
        "{project}database_clusters:\n  - name: shop-db\n    memory: 1GiB\n    machines: \
         [desk]\n    databases:\n      - name: shop\nkey_value_stores:\n  - name: shop-cache\n    \
         memory: 256MiB\n    evicting: false\nbuckets:\n  - name: shop-media\nvolumes:\n  - \
         name: data\n"
    );
    assert_eq!(
        refusals_said_of(cluster_lab(&kept, three(&files))),
        [
            ("database_clusters".to_owned(), "M5.9".to_owned()),
            ("key_value_stores".to_owned(), "M5.101".to_owned()),
            ("buckets".to_owned(), "M23.7".to_owned()),
            ("volumes".to_owned(), "M19.29".to_owned())
        ]
    );
}

/// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
///
/// A member's pods ask the resolver the member runs itself, on its address
/// on the cluster's network, and no other -- a member that runs none gives
/// them nobody to ask, never the resolver its network names, which they
/// would ask in the clear -- and each member says which. The partitions are
/// the machine's resolution (Q-053): its own resolver forwarding upstream,
/// its own serving the cluster's network, told one by the network's
/// provider, and told none; the desk beside them, no member, asks none.
#[test]
fn a_member_s_pods_ask_the_resolver_it_runs_itself_or_nobody() {
    let pods = |machines: &[atomos_config::schema::Config]| -> Vec<Option<String>> {
        machines
            .iter()
            .map(|config| config.pods_resolver().map(str::to_owned))
            .collect()
    };
    let said = |config: &atomos_config::schema::Config| {
        atomos_config::decisions::derive(config)
            .into_iter()
            .find(|decision| decision.about == "pods' resolver")
            .map(|decision| decision.decided)
    };
    // Told none: nobody runs `lab`, and it is no way out.
    let files = members();
    let alone = cluster_lab(LAB, three(&files)).expect("the lab assembles");
    assert_eq!(pods(&alone), [None, None, None, None]);
    assert_eq!(
        said(&alone[1]).as_deref(),
        Some("none: its pods ask nobody about names")
    );
    assert_eq!(said(&alone[3]), None, "the desk is no member");
    // Its own resolver, asking the resolvers its `dns` block names over TLS,
    // on a network the internet is behind.
    let asking = |address: &str| {
        member(address).replace(
            &format!("    address: {address}\n"),
            &format!(
                "    address: {address}\n    gateway: 10.9.1.1\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\n"
            ),
        )
    };
    let outbound = LAB.replace("    internet: none\n", "    internet: outbound\n");
    let asked = [
        asking("10.9.1.11"),
        asking("10.9.1.12"),
        asking("10.9.1.13"),
    ];
    // The desk beside them, behind the same router, asks through its own
    // resolver too: no member, and so no pods.
    let desk = "networks:\n  - network: lab\n    address: 10.9.1.50\n    gateway: 10.9.1.1\ndns:\n  \
                upstream: [9.9.9.9, 149.112.112.112]\n";
    let upstream = office_of(
        &outbound,
        &[
            ("node1", asked[0].as_str()),
            ("node2", asked[1].as_str()),
            ("node3", asked[2].as_str()),
            ("desk", desk),
        ],
    )
    .expect("the members assemble");
    assert_eq!(
        pods(&upstream),
        [
            Some("10.9.1.11".to_owned()),
            Some("10.9.1.12".to_owned()),
            Some("10.9.1.13".to_owned()),
            None,
        ]
    );
    assert_eq!(
        said(&upstream[1]).as_deref(),
        Some("this machine's own, on lab at 10.9.1.12")
    );
    // The member that serves `lab` answers its pods with the resolver its
    // network's clients ask; the members on its network run a resolver of
    // their own, which asks it over TLS alone (M5.132, Q-634), and answer
    // their pods with that.
    let router = files[1].replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n",
    );
    let tagged = LAB
        .replace("    internet: none\n", "    internet: none\n    vlan: 9\n")
        .replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:");
    let served = cluster_lab(&tagged, [&files[0], &router, &files[2]]).expect("the lab assembles");
    assert_eq!(
        pods(&served),
        [
            Some("10.9.1.11".to_owned()),
            Some("10.9.1.12".to_owned()),
            Some("10.9.1.13".to_owned()),
            None,
        ]
    );
}

#[test]
fn a_member_s_ports_are_let_through_by_the_router_from_the_other_members_alone() {
    // Verifies: REQ-SEC-236
    // Technique: partition of the senders of a member's cluster ports
    // through the provider of their network, whose clients are kept apart
    // (Q-492): each other member, and nobody else. Oracle: decision 0148,
    // "from that member's address alone" -- the openings' own narrowing,
    // carried over as the backup's and the failover's are (Q-454, 0128).
    let files = members();
    let router = files[1].replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n",
    );
    let tagged = LAB
        .replace("    internet: none\n", "    internet: none\n    vlan: 9\n")
        .replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:");
    let machines = cluster_lab(&tagged, [&files[0], &router, &files[2]]).expect("assembles");
    let mut through: Vec<(String, Option<String>)> =
        atomos_config::openings::hairpins(&machines[1])
            .into_iter()
            .filter(|hairpin| hairpin.port == project::ETCD_PEER_PORT)
            .map(|hairpin| (hairpin.machine, hairpin.source))
            .collect();
    through.sort();
    assert_eq!(
        through,
        [
            ("node1".to_owned(), Some("10.9.1.12".to_owned())),
            ("node1".to_owned(), Some("10.9.1.13".to_owned())),
            ("node3".to_owned(), Some("10.9.1.11".to_owned())),
            ("node3".to_owned(), Some("10.9.1.12".to_owned())),
        ]
    );
}

/// Verifies: REQ-RESOURCE-49. Technique: scenario, a router of the cluster
/// whose devices' tunnel takes `WireGuard`'s own port, which the pods'
/// tunnel answers on. Oracle: specification (decision 0276: the person's
/// holder beside atomos's own stands down, with its way out; the review of
/// block conflictalgebra, finding 3: the program's line named where the
/// files ask for it) -- the access refused, the cluster's opening named by
/// its text alone, as the site's block asks for it and no line of its own.
#[test]
fn an_access_on_a_member_is_refused_on_the_port_the_pods_tunnel_answers_on() {
    let files = members();
    let router = files[1].replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n  - network: uplink\n    address: dhcp\n",
    ) + "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let project = LAB
        .replace(
            "    internet: none\n",
            "    internet: none\n    vlan: 9\n    wireguard:\n      peers:\n        - name: \
             phone\n          address: 10.9.1.200\n          key: generate\n  - name: uplink\n    \
             internet: exposed\n",
        )
        .replace("name: lab\nsites:", "name: lab\ndomain: home.arpa\nsites:");
    let Err(Error::Contradiction(shared)) = cluster_lab(&project, [&files[0], &router, &files[2]])
    else {
        panic!("an access on the pods' tunnel's port is not refused");
    };
    assert!(
        shared
            .problem
            .starts_with("the WireGuard access of lab and the pods' tunnel of the cluster ")
            && shared
                .problem
                .contains(" both claim listen:inet:host:udp/51820:[::]"),
        "{shared:?}"
    );
    assert_eq!(shared.related.len(), 0, "{shared:?}");
    assert!(
        shared
            .remedy
            .starts_with("give the access a port of its own"),
        "{shared:?}"
    );
}

/// The lab of [`LAB`] and a branch beside it, its router `gw-branch` at a
/// fixed address, joined by the link `lab-branch` -- `port` its `port:`
/// line, or none -- whose end in the lab is `node2`, a member of the
/// cluster that runs the lab's network.
fn linked_lab(port: &str) -> Result<Vec<atomos_config::schema::Config>, Error> {
    let files = members();
    let node2 = files[1].replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n  - network: uplink\n    address: dhcp\n",
    ) + "dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
    let branch = super::router(
        "lan-br",
        "uplink-br",
        "198.51.100.40/24\n    gateway: 198.51.100.1",
    );
    let project = format!(
        "name: lab\ndomain: home.arpa\nsites:\n  - name: lab\n    timezone: UTC\n    people: 10\n    \
         cluster:\n      machines: [node1, node2, node3]\n  - name: branch\n    timezone: UTC\n\
         networks:\n  - name: lab\n    range: 10.9.1.0/24\n    internet: none\n    vlan: 9\n  - \
         name: uplink\n    internet: exposed\n  - name: uplink-br\n    internet: exposed\n  - \
         name: lan-br\n    range: 10.9.2.0/24\n    vlan: 20\nmachines:\n  - name: node1\n    \
         site: lab\n    instances: one\n  - name: node2\n    site: lab\n    instances: one\n  - \
         name: node3\n    site: lab\n    instances: one\n  - name: desk\n    site: lab\n    \
         instances: one\n  - name: gw-branch\n    site: branch\n    instances: one\nlinks:\n  - \
         name: lab-branch\n    between: [node2, gw-branch]\n{port}    networks: [lab, lan-br]\n"
    );
    office_of(
        &project,
        &[
            ("node1", &files[0]),
            ("node2", &node2),
            ("node3", &files[2]),
            ("desk", DESK),
            ("gw-branch", &branch),
        ],
    )
}

/// Verifies: REQ-NET-844. Technique: scenario, a member of the cluster
/// at the end of a link, the port written nowhere and then written on the
/// pods' tunnel's. Oracle: specification (the brief of block tunnelports,
/// items 2 to 4: a link's end may be a cluster member, the pods' tunnel
/// keeps a port no link's name leads to, and a `port:` the person writes on
/// it is the person's conflict, with both places and the way out; decision
/// 0148: the pods' tunnel on udp/51820) -- the member answers the pods'
/// tunnel and the link each on its own port, and the written one is
/// refused at its line, never as atomos's defect.
#[test]
fn a_member_of_the_cluster_ends_a_link_beside_the_pods_tunnel() {
    let machines = linked_lab("").expect("a member at a link's end assembles");
    let node2 = machines
        .iter()
        .find(|config| config.name.value == "node2")
        .expect("node2");
    assert!(node2.cluster.is_some(), "node2 is a member");
    // `lab-branch` leads to 62277: the first eight bytes of its SHA-256
    // modulo 3536, past 62000, worked out apart from atomos.
    assert_eq!(
        node2
            .links
            .iter()
            .map(|link| (link.name.as_str(), link.port))
            .collect::<Vec<_>>(),
        [("lab-branch", 62_277)]
    );
    let udp: Vec<(u16, String)> = atomos_config::openings::openings(node2)
        .iter()
        .filter(|opening| opening.port() == project::POD_TUNNEL_PORT || opening.port() == 62_277)
        .map(|opening| (opening.port(), opening.because().to_owned()))
        .collect();
    assert!(
        udp.iter()
            .any(|(port, why)| *port == project::POD_TUNNEL_PORT
                && why.starts_with("the pods' tunnel of the cluster"))
            && udp.iter().any(|(port, _)| *port == 62_277),
        "{udp:?}"
    );
    let Err(Error::Contradiction(shared)) = linked_lab("    port: 51820\n") else {
        panic!("a link written on the pods' tunnel's port is not refused");
    };
    assert!(
        shared.problem.starts_with(
            "the link lab-branch answers on udp/51820, which the pods' tunnel of the cluster "
        ),
        "{shared:?}"
    );
    assert_eq!(
        (shared.primary.field.as_str(), shared.primary.location.line),
        ("links.port", 42),
        "{shared:?}"
    );
    assert!(
        shared
            .remedy
            .starts_with("write another `port:` on the link lab-branch in the project file")
            && shared.remedy.contains("udp/62277")
            && !shared.remedy.contains("atomos is to mend"),
        "{shared:?}"
    );
}
