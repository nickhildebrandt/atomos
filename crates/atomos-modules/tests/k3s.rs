// SPDX-License-Identifier: Apache-2.0

//! `k3s` (roadmap M5.1, decision 0148): what the build writes for a member
//! of a site's cluster, run against an in-memory image with a stand-in for
//! the sandbox -- and read back by `atomos-node`'s own reader of what its
//! unit is told, so that what the build writes is what the program reads.
//! Whether the cluster forms is the acceptance test's to say, on three
//! booted members.

mod common;

use atomos_config::schema::telemetry::PROGRAM;
use atomos_modulekit::rootfs::Content;
use atomos_node::cluster::{DROP_INS, TOKEN, told};

use common::files::text;
use common::units::directives;

/// Where each unit is written.
fn service_unit(name: &str) -> String {
    format!("/etc/systemd/system/{name}.service")
}

/// The words `atomos-node` is started with before k3s, from its unit.
fn join_words(image: &atomos_modulekit::rootfs::Rootfs) -> Vec<String> {
    let written = text(image, &service_unit(atomos_modules::k3s::UNIT));
    let line = written
        .lines()
        .find_map(|line| line.strip_prefix("ExecStartPre="))
        .unwrap_or_else(|| panic!("k3s starts after atomos-node:\n{written}"));
    line.split(' ').map(str::to_owned).collect()
}

#[test]
fn each_member_is_told_whether_it_founds_and_whom_it_joins() {
    for (config, (founder, others)) in common::cluster().into_iter().zip([
        ("founder", ["10.9.1.12", "10.9.1.13"]),
        ("member", ["10.9.1.11", "10.9.1.13"]),
        ("member", ["10.9.1.11", "10.9.1.12"]),
    ]) {
        let built = common::built_assembled(config);
        let words = join_words(&built.image);
        assert_eq!(words[..2], [PROGRAM, "cluster-join"], "{words:?}");
        assert_eq!(words[2..], [founder, others[0], others[1]], "{words:?}");
        // What the program reads of them is what the build meant.
        let read = told(&words[2..]).expect("the program reads its words");
        assert_eq!(read.founder, founder == "founder");
        assert_eq!(read.others, others);
    }
}

#[test]
fn the_binary_is_the_download_laid_down_and_the_settings_name_the_member() {
    let built = common::built_assembled(common::cluster().swap_remove(1));
    let image = &built.image;
    assert_eq!(
        image.read(atomos_modules::k3s::PATH),
        Some(common::sandboxes::K3S)
    );
    assert_eq!(
        image
            .entries()
            .get(&atomos_modules::k3s::PATH[1..])
            .map(|entry| entry.mode),
        Some(0o755)
    );
    let settings = text(image, atomos_modules::k3s::SETTINGS);
    for line in [
        "node-name: node2\n",
        "node-ip: 10.9.1.12\n",
        "flannel-iface: lab\n",
        &format!("token-file: {TOKEN}\n"),
    ] {
        assert!(settings.contains(line), "{line:?}:\n{settings}");
    }
    // How it joins is written at every start, in memory, where k3s looks
    // beside its settings.
    assert_eq!(
        image
            .entries()
            .get("etc/rancher/k3s/config.yaml.d")
            .map(|entry| entry.content.clone()),
        Some(Content::Symlink(DROP_INS.to_owned()))
    );
    // The node's password is kept with etcd's data.
    assert_eq!(
        image
            .entries()
            .get("etc/rancher/node")
            .map(|entry| entry.content.clone()),
        Some(Content::Symlink("/var/lib/rancher/k3s/node".to_owned()))
    );
    // No registry is asked.
    assert!(
        text(image, atomos_modules::k3s::REGISTRIES).contains("mirrors: {}\n"),
        "{}",
        text(image, atomos_modules::k3s::REGISTRIES)
    );
    // The policy of the Pod Security labels, where the agent lays it among
    // k3s's manifests from: refusing, bound to every namespace, and none
    // excepted -- by name least of all, which whoever makes a namespace
    // gives it: one called `kubevirt` is held as any other.
    let policy = text(image, atomos_node::cluster::POLICY);
    for line in [
        "kind: ValidatingAdmissionPolicy\n",
        "        resources: [namespaces, namespaces/status, namespaces/finalize]\n",
        "    - expression: >-\n        !has(object.metadata.labels) ||\n",
        "        ['enforce', 'audit', 'warn'].all(mode,\n",
        "kind: ValidatingAdmissionPolicyBinding\n",
        "  policyName: atomos-pod-security-labels\n",
        "  validationActions: [Deny]\n",
    ] {
        assert!(policy.contains(line), "{line:?}:\n{policy}");
    }
    for excepting in ["metadata.name", "kubevirt", "cdi", "matchConditions"] {
        assert!(!policy.contains(excepting), "{excepting}:\n{policy}");
    }
}

#[test]
fn the_authorities_are_given_to_a_unit_with_no_network_and_k3s_is_given_nothing() {
    let built = common::built_assembled(common::cluster().swap_remove(0));
    let image = &built.image;
    let table = text(image, "/etc/atomos/credentials.d/k3s");
    assert!(
        table.ends_with("give\tatomos-k3s-authorities.service\tcluster\tk3s_lab\n"),
        "{table}"
    );
    let authorities = directives(&text(
        image,
        &service_unit(atomos_modules::k3s::AUTHORITIES_UNIT),
    ));
    assert_eq!(
        authorities
            .get("RestrictAddressFamilies")
            .map(String::as_str),
        Some("none")
    );
    assert!(
        authorities
            .get("LoadCredential")
            .is_some_and(|given| given.starts_with("cluster:")),
        "{authorities:?}"
    );
    assert_eq!(
        authorities.get("ExecStart").map(String::as_str),
        Some(&*format!("{PROGRAM} cluster-authorities"))
    );
    // Told the member's name, which its holder's certificate is issued for.
    assert_eq!(
        authorities.get("Environment").map(String::as_str),
        Some("ATOMOS_MEMBER=node1")
    );
    // Tried again until the keyring gives the entry, and never given up.
    for (directive, value) in [
        ("Restart", "on-failure"),
        ("RestartSec", "5s"),
        ("StartLimitIntervalSec", "0"),
    ] {
        assert_eq!(
            authorities.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {authorities:?}"
        );
    }
    let server = text(image, &service_unit(atomos_modules::k3s::UNIT));
    let k3s = directives(&server);
    assert!(!k3s.contains_key("LoadCredential"), "{server}");
    for (directive, value) in [
        ("Type", "notify"),
        ("Delegate", "yes"),
        ("KillMode", "process"),
        ("TimeoutStartSec", "infinity"),
        ("PartOf", "atomos-k3s-authorities.service"),
        (
            "Wants",
            "atomos-k3s-authorities.service network-online.target",
        ),
        ("LimitNOFILE", "1048576"),
        ("LimitNPROC", "infinity"),
        (
            "X-AtomosWholeProc",
            "a granted exception of CONTRIBUTING §15",
        ),
    ] {
        assert_eq!(
            k3s.get(directive).map(String::as_str),
            Some(value),
            "{directive}:\n{server}"
        );
    }
    // A failed laying down of the authorities does not fail k3s's start
    // once and for all: it is not required, only wanted.
    assert!(!k3s.contains_key("Requires"), "{server}");
    // The exception it is run under is written where it is, granted, and
    // what it lifts is not there: `NoNewPrivileges` among it, which every
    // container would inherit and KubeVirt's components cannot run under.
    assert!(
        server.contains(
            "is k3s, the container host of a member of the site's cluster (decision 0148), \
             under the exception granted under Q-550 (CONTRIBUTING §15.17)"
        ),
        "{server}"
    );
    for lifted in [
        "NoNewPrivileges",
        "CapabilityBoundingSet",
        "SystemCallFilter",
        "ProtectKernelTunables",
        "ProtectControlGroups",
        "RestrictNamespaces",
        "PrivateDevices",
    ] {
        assert!(!k3s.contains_key(lifted), "{lifted}:\n{server}");
    }
}

#[test]
fn a_machine_of_no_cluster_carries_nothing_of_k3s() {
    let built = common::built_assembled(common::alone(""));
    assert!(
        !built
            .plan
            .steps
            .iter()
            .any(|step| step.module == atomos_modules::k3s::ID)
    );
    assert_eq!(built.image.read(atomos_modules::k3s::PATH), None);
    let rules = built.text("/etc/nftables.conf");
    assert!(!rules.contains(atomos_node::pods::SET), "{rules}");
    assert!(!rules.contains(atomos_node::pods::DIRECTORY), "{rules}");
}

#[test]
fn on_a_member_no_interface_but_a_pod_s_begins_as_a_pod_s_does() {
    // Requirement (decision 0309, amended 2026-12-24): the member's
    // ruleset holds every interface whose name begins `veth` to its own
    // pods -- which rests on no other interface of the member being named
    // so. Every interface its ruleset names -- the networks', the pods'
    // bridge and tunnel, flannel's network -- is another name, and `veth*`
    // the one pattern of that beginning; the configuration refuses a
    // network, bond or link named so (`atomos-config`'s schema tests).
    use atomos_config::project::POD_INTERFACE_PREFIX;
    for config in common::cluster() {
        let member = common::built_assembled(config);
        let rules = member.text("/etc/nftables.conf");
        let named: Vec<&str> = rules
            .lines()
            .filter(|line| !line.trim_start().starts_with('#') && !line.contains("include "))
            .flat_map(|line| line.split('"').skip(1).step_by(2))
            .collect();
        assert!(named.contains(&"cni0"), "{rules}");
        let pods = format!("{POD_INTERFACE_PREFIX}*");
        assert!(named.contains(&pods.as_str()), "{rules}");
        let beginning: Vec<&&str> = named
            .iter()
            .filter(|name| name.starts_with(POD_INTERFACE_PREFIX) && **name != pods)
            .collect();
        assert_eq!(beginning, [] as [&&str; 0], "{rules}");
        let settings = member.text(atomos_modules::k3s::SETTINGS);
        let flannel = settings
            .lines()
            .find_map(|line| line.strip_prefix("flannel-iface: "))
            .unwrap_or_else(|| panic!("{settings}"));
        assert!(!flannel.starts_with(POD_INTERFACE_PREFIX), "{settings}");
    }
}

#[test]
fn a_members_pods_are_held_to_its_own_subnet_which_k3s_lays_at_its_start() {
    use atomos_node::pods::{DIRECTORY, FILE, SET, WAIT_SECONDS};
    let member = common::built_assembled(common::cluster().swap_remove(0));
    let rules = member.text("/etc/nftables.conf");
    // The set, the check of a pod's own interface against it -- never the
    // whole pods' range, which another member's pods are in -- and what
    // fills it at every load of the ruleset.
    assert!(
        rules.contains(&format!(
            "\tset {SET} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n"
        )),
        "{rules}"
    );
    assert!(
        rules.contains(&format!(
            "\t\tiifname \"veth*\" ip saddr != @{SET} counter drop\n"
        )),
        "{rules}"
    );
    assert!(
        !rules.contains(&format!(
            "ip saddr != {}",
            atomos_config::project::POD_RANGE
        )),
        "{rules}"
    );
    assert!(
        rules.ends_with(&format!("include \"{DIRECTORY}/*.nft\"\n")),
        "{rules}"
    );
    assert_eq!(
        FILE,
        format!("{DIRECTORY}/own.nft"),
        "what the include finds"
    );
    // k3s's unit lays it once flannel says the subnet, and loads it.
    let written = member.text(&service_unit(atomos_modules::k3s::UNIT));
    let posts: Vec<&str> = written
        .lines()
        .filter_map(|line| line.strip_prefix("ExecStartPost="))
        .collect();
    assert_eq!(
        posts,
        [
            format!(
                "{PROGRAM} cluster-pods {} {WAIT_SECONDS}",
                atomos_config::project::POD_RANGE
            ),
            format!("/usr/sbin/nft -f {FILE}"),
        ]
    );
}

#[test]
fn the_agent_and_the_configuration_name_one_data_directory_and_one_port() {
    // atomos-node runs in the image without the configuration's crate:
    // what both name is held to one value here, where both are.
    assert_eq!(
        atomos_node::cluster::DATA,
        atomos_config::project::CLUSTER_DATA
    );
    assert_eq!(
        atomos_node::cluster::API_PORT,
        atomos_config::project::API_PORT
    );
    // The set the agent lays the pods' subnet into, and its file, are
    // what the claim of the pods' sources asks and its mend loads.
    assert_eq!(atomos_node::pods::SET, atomos_config::project::PODS_SET);
    assert_eq!(atomos_node::pods::FILE, atomos_config::project::PODS_FILE);
    // Where the agent lays the labels' policy is where its breaker keeps
    // k3s from applying it again.
    assert_eq!(
        atomos_node::cluster::POLICY_MANIFEST,
        atomos_config::project::POLICY_MANIFEST
    );
    // The slice the agent enables the kubelet's controllers in is the
    // one the unit runs k3s in and the kubelet puts the pods' slice in.
    assert_eq!(atomos_node::kubelet::SLICE, atomos_config::layers::WORKLOAD);
    // The share of the tasks the kubelet leaves the pods is the one the
    // workload's slice is bounded by.
    assert_eq!(
        atomos_node::kubelet::WORKLOAD_TASKS_PERCENT,
        u64::from(atomos_modules::systemd::slices::WORKLOAD_TASKS)
    );
    assert_eq!(
        atomos_config::project::PODS_SLICE,
        format!(
            "{}/workload-kubepods.slice",
            atomos_config::layers::WORKLOAD
        )
    );
}

#[test]
fn a_cluster_of_one_server_lets_its_pods_reach_each_other_and_no_other_member() {
    // One server, as a cluster may be (decision 0148): its pods reach each
    // other, and there is no other member's API server to reach.
    let one = common::CLUSTERED.replace("[node1, node2, node3]", "[node1]");
    // The two others no members: machines on its network, nothing more.
    let beside = |address: &str| format!("networks:\n  - network: lab\n    address: {address}\n");
    let files = [
        common::member("10.9.1.11"),
        beside("10.9.1.12"),
        beside("10.9.1.13"),
    ];
    let mut machines = common::projects::every(
        &one,
        &[files[0].as_str(), files[1].as_str(), files[2].as_str()],
    )
    .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)));
    let rules = common::built_assembled(machines.swap_remove(0)).text("/etc/nftables.conf");
    assert!(
        rules.contains("# The cluster lab's pods, to each other."),
        "{rules}"
    );
    assert!(!rules.contains("other members' API servers"), "{rules}");
}

#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_pod_sends_only_from_its_own_members_subnet() {
    // A member's ruleset, loaded where a router is, with its own pods' set
    // as k3s's unit writes it for the subnet flannel gave it.
    let member = common::built_assembled(common::cluster().swap_remove(0));
    let written = member.text("/etc/nftables.conf");
    let own = common::oracle::scratch("atomos-k3s-pods");
    let laid = own.path().join("own.nft");
    let subnet = atomos_node::pods::Network::read("10.42.0.0/24").expect("a subnet");
    std::fs::write(&laid, atomos_node::pods::file(subnet)).expect("written");
    let laid = laid.to_str().expect("a path in UTF-8");
    let asked = |ruleset: &str, environment: &[(&str, &str)]| {
        common::oracle::behaviour(&member.image, ruleset, "pods", environment)
    };
    // As itself it passes; as another member's pod, or as an address of
    // no pod's, it is dropped at its own interface.
    let said = asked(&written, &[("PODS_OWN", laid)]);
    assert!(said.contains("from 10.42.0.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 10.42.1.7: dropped 1\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 2\n"), "{said}");
    // Held to the whole pods' range, as the check was, a pod sends as
    // another member's pod.
    let ranged = written.replace(
        &format!("ip saddr != @{}", atomos_node::pods::SET),
        &format!("ip saddr != {}", atomos_config::project::POD_RANGE),
    );
    assert_ne!(ranged, written, "the check names the set");
    let said = asked(&ranged, &[("PODS_OWN", laid)]);
    assert!(said.contains("from 10.42.1.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 1\n"), "{said}");
    // Before k3s says the subnet, nothing passes: the set is empty.
    let said = asked(&written, &[]);
    assert!(said.contains("from 10.42.0.7: dropped 1\n"), "{said}");
}

/// k3s's step for a founder of the cluster of `lab`, as the planner writes
/// it.
fn founding() -> atomos_modulekit::step::Step {
    atomos_modulekit::step::Step::new(
        atomos_modules::k3s::ID,
        "run a server of the site's cluster",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("name", "node1")
    .with("site", "lab")
    .with("network", "lab")
    .with("address", "10.9.1.11")
    .with("founder", "true")
    .with("others", "10.9.1.12 10.9.1.13")
    .with("members", "node1 node2 node3")
}

/// A sandbox that runs nothing and gives a step no download.
struct Undownloading;

impl atomos_modulekit::sandbox::Sandbox for Undownloading {
    fn run(
        &self,
        _: &mut atomos_modulekit::rootfs::Rootfs,
        _: &atomos_modulekit::sandbox::Grant,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        Ok(())
    }
}

/// k3s's step run on `image` with the build's downloads where `downloads`.
fn run_on(
    image: &mut atomos_modulekit::rootfs::Rootfs,
    step: &atomos_modulekit::step::Step,
    downloads: bool,
) -> Result<(), atomos_modulekit::module::Error> {
    use atomos_modulekit::module::Module as _;
    let recording = common::sandboxes::Recording::default();
    let sandbox: &dyn atomos_modulekit::sandbox::Sandbox = if downloads {
        &recording
    } else {
        &Undownloading
    };
    atomos_modules::k3s::K3s.run(
        step,
        &mut atomos_modulekit::build::Build {
            image,
            sources: &common::nothing_to_read(),
            sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    )
}

#[test]
fn a_step_short_of_an_input_or_of_its_download_or_its_places_is_refused() {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    // Each input the planner writes, missing.
    for missing in ["name", "site", "network", "address", "founder", "others"] {
        let mut step = founding();
        step.inputs.remove(missing);
        let refused = run_on(&mut Rootfs::new(), &step, true).expect_err("refused");
        assert!(
            refused.to_string().contains(&format!(
                "a step with no {missing} in it, which the planner does not produce"
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // No download given: the binary is said.
    let refused = run_on(&mut Rootfs::new(), &founding(), false).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("k3s"),
        "{}",
        atomos_error::said(&refused)
    );
    // Each place it writes taken by what it may not write over.
    for (taken, entry, doing) in [
        (
            atomos_modules::k3s::PATH,
            Entry::directory(0o755),
            "laying /usr/bin/k3s down",
        ),
        (
            "/etc/rancher/k3s/config.yaml.d",
            Entry::file("", 0o644),
            "linking k3s's drop-ins",
        ),
        (
            "/etc/rancher/node",
            Entry::file("", 0o644),
            "linking the node's password",
        ),
        (
            "/etc/atomos/credentials.d/k3s",
            Entry::directory(0o755),
            "its part of the keyring's table",
        ),
    ] {
        let mut image = Rootfs::new();
        image.put(taken, entry).expect("taken");
        let refused = run_on(&mut image, &founding(), true).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains(doing),
            "{taken}: {}",
            atomos_error::said(&refused)
        );
    }
}

/// Verifies: REQ-REPLICATION-17, REQ-REPLICATION-18, REQ-REPLICATION-19,
/// REQ-REPLICATION-20, REQ-REPLICATION-22.
/// Requirement: the holder of guard Leases runs under its own account with
/// this machine's API server alone, is killed outright by a watchdog of
/// w = 2 s, and its stop has the fence stop what it guarded; the fence is
/// a user of the moment started for each connection to a socket of the
/// holder's account's alone, with no network, writing the pods' control
/// groups and resetting the machine (decision 0127, Consequences;
/// REQ-REPLICATION-17, REQ-REPLICATION-18, REQ-REPLICATION-22). Technique:
/// one representative member, read for every directive the requirement
/// names. Oracle: systemd.service(5), systemd.exec(5), systemd.socket(5)
/// and systemd.resource-control(5).
#[test]
fn the_holder_is_watched_killed_outright_and_fenced_through_a_socket_of_its_own() {
    let built = common::built_assembled(common::cluster().swap_remove(1));
    let image = &built.image;
    let holder = directives(&text(
        image,
        &service_unit(atomos_modules::k3s::HOLDER_UNIT),
    ));
    let program = atomos_programs::HOLDER.path;
    for (directive, value) in [
        ("Type", "notify"),
        ("User", "atomos-holder"),
        ("WatchdogSec", "2000ms"),
        ("WatchdogSignal", "SIGKILL"),
        (
            "ExecStart",
            &*format!("{program} hold https://127.0.0.1:6443"),
        ),
        ("ExecStopPost", &*format!("{program} stop")),
        ("RuntimeDirectory", "atomos-holder"),
        // Its records outlast a stop the fence could not carry out.
        ("RuntimeDirectoryPreserve", "yes"),
        // Stopped before the fence's socket would be.
        (
            "After",
            "k3s.service atomos-k3s-authorities.service atomos-holder-fence.socket",
        ),
        ("IPAddressDeny", "any"),
        ("IPAddressAllow", "localhost"),
        ("CapabilityBoundingSet", ""),
        ("LoadCredential", "client:/run/atomos-k3s/holder.pem"),
        ("Wants", "k3s.service atomos-k3s-authorities.service"),
    ] {
        has_directive(&holder, directive, value);
    }
    let written = text(image, &service_unit(atomos_modules::k3s::HOLDER_UNIT));
    assert!(
        written
            .contains("LoadCredential=authority:/var/lib/rancher/k3s/server/tls/server-ca.crt\n"),
        "{written}"
    );
    assert!(!written.contains("BindsTo="), "{written}");
    let fence = directives(&text(
        image,
        &format!(
            "/etc/systemd/system/{}@.service",
            atomos_modules::k3s::FENCE_UNIT
        ),
    ));
    for (directive, value) in [
        ("DynamicUser", "yes"),
        ("StandardInput", "socket"),
        (
            "ExecStart",
            &*format!("{program} fence /sys/fs/cgroup/workload.slice/workload-kubepods.slice"),
        ),
        ("CapabilityBoundingSet", "CAP_DAC_OVERRIDE CAP_SYS_BOOT"),
        ("AmbientCapabilities", "CAP_DAC_OVERRIDE CAP_SYS_BOOT"),
        (
            "ReadWritePaths",
            "-/sys/fs/cgroup/workload.slice/workload-kubepods.slice",
        ),
        ("PrivateNetwork", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        // Started while the machine shuts down, and a failed run a reset.
        ("DefaultDependencies", "no"),
        ("Slice", "system.slice"),
        ("FailureAction", "reboot-immediate"),
    ] {
        has_directive(&fence, directive, value);
    }
    let fence_unit = text(
        image,
        &format!(
            "/etc/systemd/system/{}@.service",
            atomos_modules::k3s::FENCE_UNIT
        ),
    );
    assert!(
        fence_unit.contains("SystemCallFilter=@reboot\n"),
        "{fence_unit}"
    );
    assert!(!fence_unit.contains("shutdown.target"), "{fence_unit}");
    let socket = directives(&text(
        image,
        &format!(
            "/etc/systemd/system/{}.socket",
            atomos_modules::k3s::FENCE_UNIT
        ),
    ));
    for (directive, value) in [
        ("ListenStream", atomos_holder::program::FENCE_SOCKET),
        ("Accept", "yes"),
        ("SocketUser", "atomos-holder"),
        ("SocketMode", "0600"),
        ("DefaultDependencies", "no"),
        ("Before", "sockets.target"),
    ] {
        has_directive(&socket, directive, value);
    }
}

/// Asserts that the unit read into `directives` says `value` for
/// `directive`.
fn has_directive(
    directives: &std::collections::BTreeMap<String, String>,
    directive: &str,
    value: &str,
) {
    assert_eq!(
        directives.get(directive).map(String::as_str),
        Some(value),
        "{directive}: {directives:?}"
    );
}

/// Verifies: REQ-REPLICATION-19, REQ-REPLICATION-20.
/// Requirement: the guard Leases' policies, where `cluster-join` lays them
/// among k3s's manifests from: the role bound to every member's holder by
/// its user, which may create no Lease, and each admission policy bound to
/// refuse (decision 0127 rule 2, decision 0389). Technique: one
/// representative member. Oracle: Kubernetes' RBAC and
/// `ValidatingAdmissionPolicy` objects as the API server reads them; what
/// they admit is the claims' to say against k3s.
#[test]
fn every_member_s_holder_is_bound_to_its_role_and_held_to_the_guard_policies() {
    let built = common::built_assembled(common::cluster().swap_remove(1));
    let policies = text(&built.image, atomos_node::cluster::GUARD_POLICY);
    for line in [
        "kind: ClusterRole\n",
        "    verbs: [get, list, update]\n",
        "    name: atomos:holder:node1\n",
        "    name: atomos:holder:node2\n",
        "    name: atomos:holder:node3\n",
        "  policyName: atomos-guard-leases\n",
        "  policyName: atomos-guard-machines\n",
        "  policyName: atomos-guard-holders\n",
        "  policyName: atomos-guard-gate\n",
        "  policyName: atomos-guard-deletes\n",
        "        request.userInfo.username.substring(14)\n",
        // A guard Lease made unheld at none, deleted by the controller alone.
        "        oldObject != null || (variables.holder == '' && variables.transitions == 0)\n",
        "        operations: [DELETE]\n",
        "        request.userInfo.username == \
         'system:serviceaccount:atomos-csi:atomos-csi-controller'\n",
        // A released pod's every other field kept, a nested one step by step.
        "        (has(object.spec.containers)) == (has(oldObject.spec.containers)) && \
         (!(has(object.spec.containers)) || object.spec.containers == oldObject.spec.containers) &&\n",
        "        (has(object.spec.affinity) && has(object.spec.affinity.nodeAffinity) && \
         has(object.spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution)) == ",
        "        (has(object.metadata.ownerReferences)) == (has(oldObject.metadata.ownerReferences)) && \
         (!(has(object.metadata.ownerReferences)) || \
         object.metadata.ownerReferences == oldObject.metadata.ownerReferences)\n      message",
    ] {
        assert!(policies.contains(line), "{line:?}:\n{policies}");
    }
    assert_eq!(policies.matches("validationActions: [Deny]\n").count(), 5);
    assert!(!policies.contains("create"), "{policies}");
}
