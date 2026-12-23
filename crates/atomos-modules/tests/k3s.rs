// SPDX-License-Identifier: Apache-2.0

//! `k3s` (roadmap M5.1, decision 0148): what the build writes for a member
//! of a site's cluster, run against an in-memory image with a stand-in for
//! the sandbox -- and read back by `atomos-node`'s command line's tree,
//! so that what the build writes is what the program reads.
//! Whether the cluster forms is the acceptance test's to say, on three
//! booted members.

mod common;

use atomos_config::schema::telemetry::PROGRAM;
use atomos_modulekit::rootfs::Content;
use atomos_node::cluster::{DROP_INS, TOKEN, Told};

use common::files::text;
use common::units::{directives, values_of};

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
        // What the program's tree reads of them is what the build meant.
        let invocation = atomos_testkit::command_line::started(
            &atomos_node::command_line::COMMAND_LINE,
            &words[1..],
        )
        .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            atomos_node::command_line::role(&invocation),
            Some(atomos_node::command_line::Role::ClusterJoin(Told {
                founder: founder == "founder",
                others: others.map(str::to_owned).to_vec(),
            })),
            "{words:?}"
        );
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
        // The administrator's kubeconfig under /run, where every `k3s
        // kubectl` reads it: never in /etc/rancher/k3s, the image's
        // (STD-STRUCT-27).
        "write-kubeconfig: /run/k3s/k3s.yaml\nwrite-kubeconfig-mode: \"0600\"\n",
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
    // The policy of a workload's objects (roadmap M5.88, Q-396), where the
    // agent lays it from: every kind the applier writes matched by its
    // group and resource, and of a namespace the subresources that carry
    // its labels; every requester of the list let through by name with its
    // reason said -- the controllers by a credential no pod holds -- the
    // namespace told by the label the applier gives it, refusing, and
    // refusing where it cannot evaluate.
    let confining = text(image, atomos_modules::k3s::WORKLOAD_OBJECTS);
    for applied in atomos_config::workload::admission::Applied::ALL {
        let rule = confining
            .split("      - apiGroups: ")
            .find(|rule| rule.starts_with(&format!("[\"{}\"]", applied.group())))
            .unwrap_or_else(|| panic!("no rule of {:?}:\n{confining}", applied.group()));
        assert!(
            rule.contains("        operations: [CREATE, UPDATE, DELETE]\n")
                && rule
                    .lines()
                    .find_map(|line| line.strip_prefix("        resources: ["))
                    .is_some_and(|resources| resources
                        .trim_end_matches(']')
                        .split(", ")
                        .any(|resource| resource == applied.resource())),
            "{applied:?}:\n{confining}"
        );
    }
    for line in [
        "kind: ValidatingAdmissionPolicy\n",
        "  name: atomos-workload-objects\n",
        "  failurePolicy: Fail\n",
        "        resources: [namespaces, namespaces/status, namespaces/finalize, services, \
         configmaps, secrets, persistentvolumeclaims, serviceaccounts]\n",
        "        request.userInfo.username != 'system:k3s-supervisor' &&\n",
        "        !(has(request.userInfo.groups) && 'system:serviceaccounts:kube-system' in \
         request.userInfo.groups &&\n        !(has(request.userInfo.extra) && \
         'authentication.kubernetes.io/pod-name' in request.userInfo.extra)) &&\n",
        "        request.userInfo.username != 'system:kube-scheduler'\n",
        "        'app.kubernetes.io/managed-by' in namespaceObject.metadata.labels &&\n",
        "        namespaceObject.metadata.labels['app.kubernetes.io/managed-by'] == 'atomos')\n",
        "    - expression: '!variables.workloads'\n",
        "        \": a workload's objects are written by atomos alone: change the project and publish \
         it (roadmap M5.88, Q-396)\"\n",
        "      reason: Forbidden\n",
        "kind: ValidatingAdmissionPolicyBinding\n",
        "  policyName: atomos-workload-objects\n",
        "  validationActions: [Deny]\n",
        "#   system:k3s-supervisor: atomos's applier, k3s's deploy controller, applying the \
         manifests atomos-node cluster-join lays.\n",
    ] {
        assert!(confining.contains(line), "{line:?}:\n{confining}");
    }
}

/// Verifies: M5.88. Technique: partition. Oracle: specification.
/// The policy of the pods a node creates (decision 0148; attack-r65-1), as
/// the image ships it for the agent to lay: a pod's create alone -- no
/// subresource, so a node still says the status of the pods bound to it
/// and evicts them -- refused to every requester named as a node, with the
/// requester, the pod and why said, and refusing where it cannot evaluate.
/// Read back whole: its one rule, its one validation, its binding.
#[test]
fn the_policy_the_image_ships_refuses_a_pod_s_create_to_every_node() {
    let built = common::built_assembled(common::cluster().swap_remove(1));
    let podless = text(&built.image, atomos_modules::k3s::NODE_PODS);
    let (policy, binding) = podless
        .split_once("---\n")
        .unwrap_or_else(|| panic!("a policy and its binding:\n{podless}"));
    assert!(
        policy.ends_with(
            "apiVersion: admissionregistration.k8s.io/v1\n\
             kind: ValidatingAdmissionPolicy\n\
             metadata:\n\
             \x20 name: atomos-node-pods\n\
             spec:\n\
             \x20 failurePolicy: Fail\n\
             \x20 matchConstraints:\n\
             \x20   resourceRules:\n\
             \x20     - apiGroups: [\"\"]\n\
             \x20       apiVersions: [v1]\n\
             \x20       operations: [CREATE]\n\
             \x20       resources: [pods]\n\
             \x20 validations:\n\
             \x20   - expression: \"!request.userInfo.username.startsWith('system:node:')\"\n\
             \x20     messageExpression: >-\n\
             \x20       request.userInfo.username + ' may not CREATE pods ' + request.namespace +\n\
             \x20       '/' + request.name + \": a node creates no pod: atomos runs no static pod, \
             and a mirror pod would be a node's word alone about a workload (decision 0148)\"\n\
             \x20     reason: Forbidden\n"
        ),
        "{policy}"
    );
    // And why, said above it.
    assert!(
        policy.contains(
            "# atomos runs no static pod, so the one pod a node may create -- a mirror\n"
        ),
        "{policy}"
    );
    assert_eq!(
        binding,
        "apiVersion: admissionregistration.k8s.io/v1\n\
         kind: ValidatingAdmissionPolicyBinding\n\
         metadata:\n\
         \x20 name: atomos-node-pods\n\
         spec:\n\
         \x20 policyName: atomos-node-pods\n\
         \x20 validationActions: [Deny]\n"
    );
    // The reason is said inside a string of the expression's language:
    // nothing in it ends that string.
    assert!(!atomos_config::project::NODE_PODS_REFUSAL.contains(['"', '\\']));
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
    let unit = text(image, &service_unit(atomos_modules::k3s::AUTHORITIES_UNIT));
    let authorities = directives(&unit);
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
    // Laid down once the vault is open, and once: what the keyring could
    // not give is a failed start, said, never tried again.
    for (directive, value) in [("Type", "oneshot"), ("Restart", "no")] {
        assert_eq!(
            authorities.get(directive).map(String::as_str),
            Some(value),
            "{directive}: {authorities:?}"
        );
    }
    // As every unit the keyring gives a secret: the vault's gate required
    // and waited for, and nothing else waited for.
    for directive in ["Requires", "After"] {
        assert_eq!(
            values_of(&unit, directive),
            ["atomos-vault-opened.service"],
            "{directive}: {unit}"
        );
    }
    let server = text(image, &service_unit(atomos_modules::k3s::UNIT));
    let k3s = directives(&server);
    assert!(!k3s.contains_key("LoadCredential"), "{server}");
    for (directive, value) in [
        ("Type", "notify"),
        ("Delegate", "cpu cpuset memory pids"),
        ("KillMode", "process"),
        ("TimeoutStartSec", "infinity"),
        // Its authorities required: started with its token, or not at all;
        // and the act that answers what its pool records of etcd's data,
        // asked before a founding (D-20261225-0413-3).
        (
            "Requires",
            "basic.target atomos-k3s-authorities.service atomos-cluster-founding.socket",
        ),
        ("Wants", "network-online.target"),
        (
            "After",
            "basic.target atomos-k3s-authorities.service atomos-cluster-founding.socket \
             network-online.target nftables.service",
        ),
        // Started again after a crash or a start no member answered yet.
        ("Restart", "on-failure"),
        // Waited for by nothing of the machine's start: none of the default
        // dependencies that order multi-user.target after it, but those
        // that end it at a shutdown.
        ("DefaultDependencies", "no"),
        ("Conflicts", "shutdown.target"),
        ("Before", "shutdown.target"),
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

/// Requirement: the owner's D-20261225-0413-3 -- etcd's data are recorded
/// made on the pool that holds the member's state, and nothing is founded
/// on a record nobody can read. Technique: a member's configuration with
/// its pools taken away, which the project's coherence refuses, handed to
/// the module's planner. Oracle: the coherence rule of a member's pool
/// (`atomos_config::project`'s cluster: "a member without a pool that holds
/// its state") -- the module plans no step for what the project never
/// produces, rather than a record's act named for no pool.
/// Verifies: D-20261225-0413-3
#[test]
fn a_member_without_a_pool_that_holds_its_state_is_planned_no_step() {
    use atomos_modulekit::module::Legacy as _;
    let mut config = common::cluster().remove(0);
    // With its pool, the step names it.
    let steps = atomos_modules::k3s::K3s
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("a member with its pool");
    let pool = config
        .state_holder()
        .expect("the member's pool")
        .name
        .value
        .clone();
    assert_eq!(steps[0].inputs.get("pool"), Some(&pool));
    config.pools.clear();
    let refused = atomos_modules::k3s::K3s
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect_err("no step without the pool");
    assert!(
        matches!(
            &refused,
            atomos_modulekit::module::Error::Unsupported { problem, .. }
                if problem.contains("without a pool that holds its state")
        ),
        "{refused:?}"
    );
}

/// Requirement: acts-r8's corollary 3 to the owner's D-20261225-0413-3 --
/// no founder after the first founding: the founding record lives on a
/// member's pool, so a founder whose disk was replaced finds it planned
/// again; once any member reported the cluster founded, the next version
/// names no founder and every member only joins. Technique: state
/// transition never founded -> founded, the version built before and after,
/// each member's words read by `atomos-node` and its decision asked for a
/// member with a new disk -- its record holds etcd's data planned, which
/// answers `never` -- whom nobody answers. Oracle: corollary 3, and the
/// coordinator's decision 2 of 2026-12-30 on madeonce.
/// Verifies: D-20261225-0413-3
#[test]
fn a_version_built_after_the_founding_lets_no_member_with_a_new_disk_found() {
    use atomos_node::cluster::{Error, Joining, joining};
    use atomos_pools_model::datasets::things::founding::Answer;
    let new_disk = atomos_testkit::shallow::directory("k3s").expect("no etcd data");
    let founds = |config| {
        let built = common::built_assembled(config);
        let words = join_words(&built.image);
        // As the program's tree reads them.
        let invocation = atomos_testkit::command_line::started(
            &atomos_node::command_line::COMMAND_LINE,
            &words[1..],
        )
        .unwrap_or_else(|why| panic!("{why}"));
        let Some(atomos_node::command_line::Role::ClusterJoin(read)) =
            atomos_node::command_line::role(&invocation)
        else {
            panic!("the program joins: {words:?}")
        };
        joining(
            new_disk.path(),
            (read.founder, &read.others),
            |_| false,
            || Ok(Answer::Never),
        )
    };
    // Built before: the first member founds where its record says never.
    let before = common::cluster();
    let decided: Vec<_> = before.into_iter().map(founds).collect();
    assert!(matches!(decided[0], Ok(Joining::Founds)), "{decided:?}");
    assert!(
        decided[1..]
            .iter()
            .all(|one| matches!(one, Err(Error::NobodyAnswers))),
        "{decided:?}"
    );
    // Built after a member reported the founding: none founds.
    let after = common::cluster_of(&common::CLUSTERED.replace(
        "      machines: [node1, node2, node3]\n",
        "      machines: [node1, node2, node3]\n      founded: true\n",
    ));
    for decided in after.into_iter().map(founds) {
        assert!(matches!(decided, Err(Error::NobodyAnswers)), "{decided:?}");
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
            // etcd up: its data recorded made in the pool's record first
            // (D-20261225-0413-3).
            format!("{PROGRAM} cluster-founded"),
            format!(
                "{PROGRAM} cluster-pods {} {WAIT_SECONDS}",
                atomos_config::project::POD_RANGE
            ),
            format!("/usr/sbin/nft -f {FILE}"),
        ]
    );
}

/// Verifies: REQ-NET-849 -- the pods' range leaves a member by the pods'
/// tunnel, their bridge and their own interfaces alone, sent or forwarded,
/// first in both chains (the coordinator's ruling of 2026-12-30 on
/// attack-r7-1's flannel finding, form (c)): flannel routes the range in
/// `main`, where a lease's narrower route would take it out in the clear.
/// Technique: scenario (a member of the cluster fixture). Oracle:
/// specification (the rule's text, and its place before every accept).
#[test]
fn a_member_s_pods_range_leaves_by_their_tunnel_bridge_and_interfaces_alone() {
    let member = common::built_assembled(common::cluster().swap_remove(0));
    let rules = member.text("/etc/nftables.conf");
    let range = atomos_config::project::POD_RANGE;
    for (hook, links) in [
        ("forward", "{ \"cni0\", \"flannel-wg\" }"),
        ("output", "{ \"lo\", \"cni0\", \"flannel-wg\" }"),
    ] {
        let rule = format!(
            "\t\tip daddr {{ {range} }} oifname != {links} oifname != \"veth*\" counter drop"
        );
        let chain = rules
            .split(&format!("type filter hook {hook} priority filter;"))
            .nth(1)
            .and_then(|after| after.split("\n\t}").next())
            .unwrap_or_else(|| panic!("no {hook} chain:\n{rules}"));
        let at = chain
            .find(&rule)
            .unwrap_or_else(|| panic!("{hook} lacks {rule:?}:\n{chain}"));
        // After the chain's own line, with its policy.
        assert!(
            !chain[..at]
                .lines()
                .skip(1)
                .any(|line| line.contains(" accept")),
            "{hook}: an accept before the pods' range is held:\n{chain}"
        );
        // The one rule of the chain that names the pods' interfaces as a
        // way out, which `k3s:sealed`'s breaker takes out by it.
        assert_eq!(
            chain
                .lines()
                .filter(|line| line.contains("oifname != \"veth*\""))
                .count(),
            1,
            "{chain}"
        );
    }
}

/// Verifies: D-20261225-0413-3. Technique: partition of a member's units
/// (k3s's, the record's act's socket and service). Oracle: the brief of
/// madeonce, item 1 -- the founding asked of the pool's record before k3s
/// starts, by the pools' program alone, and told once etcd is up; k3s's
/// unit requires the act's socket and starts after it; the act is handed
/// the listening socket (`Accept=no`, systemd.socket(5)), root's alone.
#[test]
fn k3s_asks_its_pool_s_record_before_it_founds_and_tells_it_once_etcd_is_up() {
    use atomos_pools_model::datasets::things::founding::SOCKET;

    let built = common::built_assembled(common::cluster().swap_remove(0));
    let socket = text(
        &built.image,
        "/etc/systemd/system/atomos-cluster-founding.socket",
    );
    assert!(
        socket.contains(&format!("ListenStream={SOCKET}\n"))
            && socket.contains("Accept=no\n")
            && socket.contains("SocketMode=0600\n"),
        "{socket}"
    );
    let instance = text(
        &built.image,
        "/etc/systemd/system/atomos-cluster-founding.service",
    );
    let start = values_of(&instance, "ExecStart");
    assert_eq!(start.len(), 1, "{instance}");
    let words: Vec<&str> = start[0].split(' ').collect();
    assert_eq!(
        words[1..],
        [
            "founding",
            "data",
            "data/atomos-k3s",
            "/var/lib/rancher/k3s/server/db/etcd/member"
        ],
        "{instance}"
    );
    // The member directory the act judges `founded` by is the one
    // atomos-node finds k3s's data in, and the act may read it.
    assert_eq!(
        std::path::Path::new(words[4]),
        std::path::Path::new(atomos_node::cluster::DATA).join(atomos_node::cluster::ETCD_MEMBER)
    );
    assert!(
        values_of(&instance, "ReadOnlyPaths").contains(&"/var/lib/rancher/k3s"),
        "{instance}"
    );
    // What the program reads of them is the act the build meant.
    assert_eq!(
        atomos_pools_model::acts::Act::of(
            &words[1..]
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        ),
        Some(atomos_pools_model::acts::Act::Founding {
            pool: "data".to_owned(),
            dataset: "data/atomos-k3s".to_owned(),
            member: "/var/lib/rancher/k3s/server/db/etcd/member".to_owned()
        })
    );
    // The listening socket handed as its standard input, the connections
    // taken from it -- none handed as its output --; and no limit of starts
    // closes the founding after a burst of callers.
    assert!(instance.contains("\nStandardInput=socket\n"), "{instance}");
    assert!(!instance.contains("StandardOutput=socket"), "{instance}");
    assert!(
        instance.contains("\nStartLimitIntervalSec=0\n"),
        "{instance}"
    );
    // After every other writer of the pool's record at a start, so that one
    // writes it at a time.
    let after: Vec<String> = values_of(&instance, "After")
        .iter()
        .flat_map(|units| units.split(' ').map(str::to_owned).collect::<Vec<_>>())
        .collect();
    for writer in [
        "atomos-pool-import-data.service",
        "atomos-pool-key-data.service",
        atomos_config::schema::storage::EARLY_KEY_UNIT,
        atomos_config::schema::vault::RECORD_UNIT,
    ] {
        assert!(
            after.iter().any(|unit| unit == writer),
            "{writer}: {instance}"
        );
    }
    let k3s = text(&built.image, &service_unit(atomos_modules::k3s::UNIT));
    for directive in ["Requires", "After"] {
        assert!(
            values_of(&k3s, directive).iter().any(|units| units
                .split(' ')
                .any(|unit| unit == "atomos-cluster-founding.socket")),
            "{directive}: {k3s}"
        );
    }
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, D-20261230-0038-3 (a new unit
/// brings its own profile) -- the founding's unit runs under its own
/// `AppArmor` profile, enforced: the unit names the profile and starts
/// after the one loader of every enforced
/// profile, whose one parser run loads this one among them; the profile,
/// compiled from its
/// manifest, lets it read k3s's data, use `/dev/zfs` and hold
/// `CAP_SYS_ADMIN` alone; the claims ask the profile enforced and its
/// unit after the one loader, and hold no debt row for it. Technique:
/// scenario over a member's rendered unit, its profile and its claims.
/// Oracle: the claims' own list (`atomos_config::expectations::ENFORCED`)
/// and `systemd.exec(5)` (`AppArmorProfile=` without `-`).
#[test]
fn the_founding_s_unit_runs_under_its_own_profile_enforced() {
    use atomos_config::expectations::{
        UNPROFILED, derive, enforced_on, is_enforced, profiles_loader_unit,
    };
    use atomos_config::project::FOUNDING_UNIT;
    use atomos_test_world::claim::Check;
    let built = common::built_assembled(common::cluster().swap_remove(0));
    let profile = atomos_modules::k3s::FOUNDING_UNIT;
    let unit = text(
        &built.image,
        &format!("/etc/systemd/system/{FOUNDING_UNIT}"),
    );
    let loader = profiles_loader_unit();
    assert_eq!(FOUNDING_UNIT, format!("{profile}.service"));
    for line in [
        format!("AppArmorProfile={profile}"),
        format!("Wants={loader}"),
        format!("After={loader}"),
    ] {
        assert!(unit.lines().any(|said| said == line), "{line}: {unit}");
    }
    let loading = text(&built.image, &format!("/etc/systemd/system/{loader}"));
    let parsed = loading
        .lines()
        .find_map(|line| {
            line.strip_prefix("ExecStart=/usr/sbin/apparmor_parser --replace --skip-cache -- ")
        })
        .expect("the one loader runs the parser");
    assert!(
        parsed
            .split(' ')
            .any(|path| path == format!("/etc/apparmor.d/{profile}")),
        "{loading}"
    );
    let rules = text(&built.image, &format!("/etc/apparmor.d/{profile}"));
    for rule in [
        format!("profile \"{profile}\" {{"),
        "  /var/lib/rancher/k3s/** r,".to_owned(),
        "  /dev/zfs rw,".to_owned(),
        "  capability sys_admin,".to_owned(),
    ] {
        assert!(rules.lines().any(|said| said == rule), "{rule}: {rules}");
    }
    assert_eq!(
        rules
            .lines()
            .filter(|said| said.trim_start().starts_with("capability"))
            .count(),
        1,
        "{rules}"
    );
    assert!(is_enforced(FOUNDING_UNIT));
    assert!(
        enforced_on(&built.config)
            .iter()
            .any(|unit| unit == FOUNDING_UNIT)
    );
    assert!(UNPROFILED.iter().all(|debt| debt.unit != FOUNDING_UNIT));
    let claims = derive(&built.config);
    let enforced = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:apparmor/enforced/{profile}"))
        .expect("its profile is claimed enforced");
    assert_eq!(
        enforced.check,
        Check::ProfileEnforced {
            profile: profile.to_owned()
        }
    );
    let ordered = claims
        .iter()
        .find(|claim| claim.id == format!("hardening:apparmor/loaded_before/{FOUNDING_UNIT}"))
        .expect("its unit is claimed after the one loader");
    assert_eq!(
        ordered.check,
        Check::CommandOutputContains {
            argv: atomos_test_world::claim::Argv::new([
                "systemctl",
                "show",
                "--property=After",
                FOUNDING_UNIT,
            ]),
            needle: loader,
        }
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
    assert_eq!(
        atomos_node::cluster::WORKLOAD_OBJECTS_MANIFEST,
        atomos_config::project::WORKLOAD_OBJECTS_MANIFEST
    );
    assert_eq!(
        atomos_node::cluster::NODE_PODS_MANIFEST,
        atomos_config::project::NODE_PODS_MANIFEST
    );
    // And the manifest's name is the policy's, as k3s's deploy controller
    // names what it applied by its file.
    assert_eq!(
        atomos_config::project::NODE_PODS_MANIFEST,
        format!(
            "server/manifests/{}.yaml",
            atomos_config::project::NODE_PODS_POLICY
        )
    );
    // The kubelet's root is k3s's own control group in the workload's
    // slice, and the pods' group the kubelet makes below it there.
    assert_eq!(
        atomos_config::project::PODS_ROOT,
        format!(
            "/{}/{}",
            atomos_config::layers::WORKLOAD,
            atomos_config::project::K3S_UNIT
        )
    );
    assert_eq!(
        atomos_config::project::PODS_GROUP,
        format!("{}/kubepods", &atomos_config::project::PODS_ROOT[1..])
    );
    // The group whose controllers the agent enables for k3s's subgroup
    // before k3s starts is k3s's own, the kubelet's root.
    assert_eq!(
        atomos_node::supervised::GROUP,
        &atomos_config::project::PODS_ROOT[1..]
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

/// Verifies: REQ-FIREWALL-39. Technique: partition, metamorphic. Oracle: reference.
///
/// A member of a cluster of three on a network the internet is behind and
/// does not reach into (realuse-r26-1): each port of the cluster's is
/// opened to each other member's address alone (decision 0148), which lies
/// within the subnet -- every claim of an accept within the subnet, or of
/// none from beyond it, asked of nft's own listing of the ruleset its image
/// loads: held, failed once broken by its own breaker, held again once
/// mended, a claim of each port for each of the two others.
#[test]
#[ignore = "an oracle: needs the pinned nft, and unshare, and the mechanism stage runs it"]
fn a_member_holds_its_claims_of_each_other_member_s_accept_on_the_loaded_ruleset() {
    let mut machines = common::cluster_asking();
    let member = common::built_assembled(machines.swap_remove(0));
    let claims: Vec<_> = atomos_config::expectations::derive(&member.config)
        .into_iter()
        .filter(|claim| {
            claim.id.starts_with("firewall:within") || claim.id.starts_with("firewall:not_beyond")
        })
        .collect();
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    for port in ["tcp/6443", "tcp/2379", "tcp/2380", "tcp/10250", "udp/51820"] {
        for peer in ["10.9.1.12", "10.9.1.13"] {
            let id = format!("firewall:within/lab/{port}/{peer}");
            assert!(ids.contains(&id.as_str()), "{id}: {ids:?}");
        }
        let beyond = format!("firewall:not_beyond/lab/{port}");
        assert!(ids.contains(&beyond.as_str()), "{beyond}: {ids:?}");
    }
    let said = common::oracle::held_broken_mended(&common::files::rules(&member.image), &claims);
    assert_eq!(
        said.lines().collect::<Vec<_>>(),
        common::oracle::each_held_broken_mended(&claims),
        "{said}"
    );
}

#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_pod_sends_only_from_its_own_members_subnet() {
    // A member's ruleset, loaded where a router is, with its own pods' set
    // as k3s's unit writes it for the subnet flannel gave it.
    let pods = PodsMember::new();
    let (written, laid) = (&pods.written, pods.laid.as_str());
    // As itself it passes; as another member's pod, or as an address of
    // no pod's, it is dropped at its own interface.
    let said = pods.asked(written, &[("PODS_OWN", laid)]);
    assert!(said.contains("from 10.42.0.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 10.42.1.7: dropped 1\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 2\n"), "{said}");
    // Held to the whole pods' range, as the check was, a pod sends as
    // another member's pod.
    let ranged = written.replace(
        &format!("ip saddr != @{}", atomos_node::pods::SET),
        &format!("ip saddr != {}", atomos_config::project::POD_RANGE),
    );
    assert_ne!(&ranged, written, "the check names the set");
    let said = pods.asked(&ranged, &[("PODS_OWN", laid)]);
    assert!(said.contains("from 10.42.1.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 1\n"), "{said}");
    // Before k3s says the subnet, nothing passes: the set is empty.
    let said = pods.asked(written, &[]);
    assert!(said.contains("from 10.42.0.7: dropped 1\n"), "{said}");
}

#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_pod_whose_namespace_comes_late_is_given_its_card_once_it_is_there() {
    // What a loaded machine did to the oracle by chance, done on purpose:
    // every `unshare` it starts held back a second before it unshares
    // anything. A card moved into the pod's namespace before it is there
    // lands in the router's own, and the pod has none ("Cannot find device
    // eth0"); the oracle waits for the namespace, and the pod is judged as
    // above.
    let said = pods_judged_with_a_stand_in("unshare", |unshare| {
        format!("sleep 1\nexec '{unshare}' \"$@\"")
    });
    assert!(said.contains("from 10.42.0.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 10.42.1.7: dropped 1\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 2\n"), "{said}");
}

#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_pod_s_packet_is_counted_once_the_ruleset_has_judged_it_however_late() {
    // The pod's sender returning a second before its packet is sent: as
    // a packet waits, after its `sendto` returned, for the router's answer
    // of the gateway's address or in a loaded CPU's queue. Each count is
    // read once the ruleset has judged the packet, never a pause after it
    // was handed over.
    let said = pods_judged_with_a_stand_in("python3", |python| {
        format!("(sleep 1; exec '{python}' \"$@\") &")
    });
    assert!(said.contains("from 10.42.0.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 10.42.1.7: dropped 1\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 2\n"), "{said}");
}

/// A member of the cluster, as the pods' oracle asks of it: its ruleset as
/// written, and its own pods' set as k3s's unit writes it for the subnet
/// flannel gave it, `10.42.0.0/24`.
struct PodsMember {
    /// The member, built.
    member: common::Built,
    /// The member's ruleset.
    written: String,
    /// The directory the set's file is laid in, kept while it is read.
    _own: tempfile::TempDir,
    /// The set's file.
    laid: String,
}

impl PodsMember {
    /// The cluster's founder, its set's file laid.
    fn new() -> Self {
        let member = common::built_assembled(common::cluster().swap_remove(0));
        let written = member.text("/etc/nftables.conf");
        let own = common::oracle::scratch("atomos-k3s-pods");
        let laid = own.path().join("own.nft");
        let subnet = atomos_node::pods::Network::read("10.42.0.0/24").expect("a subnet");
        std::fs::write(&laid, atomos_node::pods::file(subnet)).expect("written");
        let laid = laid.to_str().expect("a path in UTF-8").to_owned();
        Self {
            member,
            written,
            _own: own,
            laid,
        }
    }

    /// What the oracle's `pods` says of `ruleset`, loaded where a router
    /// is, with `environment`.
    fn asked(&self, ruleset: &str, environment: &[(&str, &str)]) -> String {
        common::oracle::behaviour(&self.member.image, ruleset, "pods", environment)
    }
}

/// What the oracle says of the member's pods, as
/// [`a_pod_sends_only_from_its_own_members_subnet`] asks it first, with
/// `program` found first on its `PATH` as a stand-in whose shell lines
/// `run` makes of the program's own path: the program held back as a
/// loaded machine may hold it back.
fn pods_judged_with_a_stand_in(program: &str, run: impl FnOnce(&str) -> String) -> String {
    let pods = PodsMember::new();
    let searched = std::env::var_os("PATH").expect("a PATH");
    let found = std::env::split_paths(&searched)
        .map(|directory| directory.join(program))
        .find(|at| at.is_file())
        .unwrap_or_else(|| panic!("{program} is installed"));
    let held = common::oracle::scratch("atomos-k3s-held");
    // Written by a process of its own (§5d rule 36).
    atomos_testkit::executable::write(
        held.path().join(program),
        format!(
            "#!/bin/sh\n{}\n",
            run(found.to_str().expect("a path in UTF-8"))
        ),
        0o755,
    );
    let path = std::env::join_paths(
        std::iter::once(held.path().to_owned()).chain(std::env::split_paths(&searched)),
    )
    .expect("a PATH");
    pods.asked(
        &pods.written,
        &[
            ("PODS_OWN", &pods.laid),
            ("PATH", path.to_str().expect("a PATH in UTF-8")),
        ],
    )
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
    .with("objects", "")
    .with("pool", "data")
    .laying(
        atomos_modules::k3s::BINARY,
        atomos_modules::k3s::PATH,
        0o755,
    )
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
    use atomos_modulekit::module::Legacy as _;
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

/// Verifies: REQ-CLUSTER-322. The sites' agreement member's step short of
/// its settings, with settings that do not read, its download refused, or
/// a place it writes taken, is refused, saying which; seats whose settings
/// hold no line plan no step. Technique: error guessing. Oracle: the
/// refusal's words.
#[test]
fn the_sites_member_s_step_short_of_its_settings_download_or_places_is_refused() {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    let mut laid = common::linked_router_planed("plane: gw-hamburg\n");
    if let Some(seat) = laid.sites_group.as_mut() {
        seat.laid = true;
    }
    let step = atomos_modules::sitesgroup::steps(&laid)
        .expect("planned")
        .remove(0);
    // The seat's own step run alone: the k3s module hands it a step only
    // where its settings are there.
    let refused = |image: &mut Rootfs, step: &atomos_modulekit::step::Step, downloads| {
        let recording = common::sandboxes::Recording::default();
        let sandbox: &dyn atomos_modulekit::sandbox::Sandbox = if downloads {
            &recording
        } else {
            &Undownloading
        };
        let ran = atomos_modules::sitesgroup::run(
            step,
            &mut atomos_modulekit::build::Build {
                image,
                sources: &common::nothing_to_read(),
                sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        );
        atomos_error::said(&ran.expect_err("refused"))
    };
    let mut bare = step.clone();
    bare.inputs.remove("settings");
    let said = refused(&mut Rootfs::new(), &bare, true);
    assert!(
        said.contains("a step with no settings in it, which the planner does not produce"),
        "{said}"
    );
    bare.inputs
        .insert("settings".to_owned(), "seat\n".to_owned());
    let said = refused(&mut Rootfs::new(), &bare, true);
    assert!(
        said.contains("settings the planner wrote and that do not read"),
        "{said}"
    );
    let said = refused(&mut Rootfs::new(), &step, false);
    assert!(
        said.contains(atomos_modules::sitesgroup::ARCHIVE.name),
        "{said}"
    );
    for (taken, doing) in [
        (
            atomos_modules::sitesgroup::PATH,
            "laying /usr/bin/etcd down",
        ),
        (atomos_node::sites::SETTINGS, "the group's seats"),
    ] {
        let mut image = Rootfs::new();
        image.put(taken, Entry::directory(0o755)).expect("taken");
        let said = refused(&mut image, &step, true);
        assert!(said.contains(doing), "{taken}: {said}");
    }
    // Seats whose settings hold no line: no step.
    if let Some(seat) = laid.sites_group.as_mut() {
        seat.seats[0].site = "two\nlines".to_owned();
    }
    let refused = atomos_modules::sitesgroup::steps(&laid).expect_err("no line");
    assert!(
        atomos_error::said(&refused).contains("the group's seats hold no line"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_step_short_of_an_input_or_of_its_download_or_its_places_is_refused() {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    // Each input the planner writes, missing.
    for missing in [
        "name", "site", "network", "address", "founder", "others", "objects", "pool",
    ] {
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
    // The pods' resolver named without whether the member serves its
    // network, which the planner always says beside it.
    let refused = run_on(
        &mut Rootfs::new(),
        &founding().with("pods_ask", "10.9.1.11"),
        true,
    )
    .expect_err("refused");
    assert!(
        refused
            .to_string()
            .contains("a step with no served in it, which the planner does not produce"),
        "{}",
        atomos_error::said(&refused)
    );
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
    // And where the member answers its pods, the resolver's file of them
    // taken by a directory.
    let mut image = Rootfs::new();
    image
        .put(atomos_modules::unbound::PODS_FILE, Entry::directory(0o755))
        .expect("taken");
    let refused = run_on(
        &mut image,
        &founding()
            .with("pods_ask", "10.9.1.11")
            .with("served", "false"),
        true,
    )
    .expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("writing /etc/unbound/atomos.d/20-pods.conf"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// What becomes of a pod's question to `address` on `port` by `protocol`
/// from `source`, arriving on `interface` -- an address of the machine's
/// on another interface than the one it came in on, as a member's address
/// on the cluster's network is to its pods' bridge -- under `ruleset`, as
/// `atomos_ruleset`'s evaluation says it: every fate the question may
/// meet, whatever the pods' set holds, below every limit.
fn fates_of_a_question(
    ruleset: &str,
    (interface, source): (&str, &str),
    (address, protocol, port): (&str, u128, u16),
) -> Vec<atomos_ruleset::evaluation::Fate> {
    use atomos_ruleset::evaluation::{Evaluation, Included, Load};
    use atomos_ruleset::rules::{self, Interval, families, protocols, states};
    use atomos_ruleset::space::{Boundaries, Dimension, NO_INTERFACE, destination, reverse_path};

    let at = |text: &str| -> Interval {
        Interval::of(u32::from(text.parse::<std::net::Ipv4Addr>().expect("an address")).into())
    };
    let read = rules::read(ruleset).expect("the ruleset reads");
    let pods = format!("{}/*.nft", atomos_node::pods::DIRECTORY);
    let evaluation = Evaluation::new(
        &read,
        &[(
            pods.as_str(),
            Included::Elements(vec![atomos_node::pods::SET.to_owned()]),
        )],
        &[],
        &Boundaries {
            accounts: Vec::new(),
            names: vec![interface.to_owned()],
            intervals: vec![
                (Dimension::Ipv4Source, at(source)),
                (Dimension::Ipv4Destination, at(address)),
                (Dimension::Protocol, Interval::of(protocol)),
                (Dimension::DestinationPort, Interval::of(port.into())),
                (
                    Dimension::OriginalDestinationPort,
                    Interval::of(port.into()),
                ),
            ],
        },
    )
    .expect("the evaluation models the ruleset");
    let space = evaluation.space();
    let point = |dimension, value: u128| space.covering(dimension, &[Interval::of(value)]);
    let flags = if protocol == protocols::TCP { 2 } else { 0 };
    let class = space
        .everything()
        .narrowed(Dimension::InputInterface, &space.matching(interface))
        .expect("of one space")
        .narrowed(
            Dimension::OutputInterface,
            &space.only(Dimension::OutputInterface, NO_INTERFACE),
        )
        .expect("of one space")
        .narrowed(
            Dimension::Destination,
            &point(Dimension::Destination, destination::ELSEWHERE),
        )
        .expect("of one space")
        .narrowed(Dimension::Family, &point(Dimension::Family, families::IPV4))
        .expect("of one space")
        .narrowed(Dimension::State, &point(Dimension::State, states::NEW))
        .expect("of one space")
        .narrowed(Dimension::Flags, &point(Dimension::Flags, flags))
        .expect("of one space")
        .narrowed(Dimension::Direction, &point(Dimension::Direction, 0))
        .expect("of one space")
        .narrowed(
            Dimension::ReversePath,
            &point(Dimension::ReversePath, reverse_path::STRICT),
        )
        .expect("of one space")
        .narrowed(Dimension::Source, &point(Dimension::Source, 1))
        .expect("of one space")
        .narrowed(Dimension::Fragment, &point(Dimension::Fragment, 0))
        .expect("of one space")
        .narrowed(Dimension::Protocol, &point(Dimension::Protocol, protocol))
        .expect("of one space")
        .narrowed(
            Dimension::DestinationPort,
            &point(Dimension::DestinationPort, port.into()),
        )
        .expect("of one space")
        .narrowed(
            Dimension::OriginalDestinationPort,
            &point(Dimension::OriginalDestinationPort, port.into()),
        )
        .expect("of one space")
        .narrowed(
            Dimension::Ipv4Source,
            &space.covering(Dimension::Ipv4Source, &[at(source)]),
        )
        .expect("of one space")
        .narrowed(
            Dimension::Ipv4Destination,
            &space.covering(Dimension::Ipv4Destination, &[at(address)]),
        )
        .expect("of one space");
    assert!(!class.is_empty(), "a question to evaluate");
    evaluation
        .arriving(&class, Load::Within)
        .expect("of its space")
        .into_iter()
        .map(|outcome| outcome.fate)
        .collect()
}

/// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
///
/// A member that runs its own resolver tells the kubelet of atomos's own
/// resolver file -- never one k3s's agent writes itself -- which names that
/// resolver, on the member's address on the cluster's network, and no
/// other; the resolver answers the pods' range and the member there; and
/// the firewall's one table lets a pod's question in from the pods' bridge,
/// by UDP and TCP, to port 53 of that address alone, and from the pods'
/// range alone: its ruleset evaluated for a pod's question and for the
/// neighbours of it -- another port, a source outside the pods, another
/// interface -- every fate accepted or none, and the question dropped once
/// its rule is taken out.
#[test]
fn a_member_s_pods_ask_its_own_resolver_on_its_address_and_nothing_else() {
    use atomos_ruleset::evaluation::Fate;
    use atomos_ruleset::rules::protocols;

    let built = common::built_assembled(common::cluster_asking().swap_remove(1));
    let settings = built.text(atomos_modules::k3s::SETTINGS);
    assert!(
        settings.contains("resolv-conf: /etc/rancher/k3s/resolv.conf\n"),
        "{settings}"
    );
    let told = built.text(atomos_config::project::PODS_RESOLVER);
    let named: Vec<&str> = told.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(named, ["nameserver 10.9.1.12"], "{told}");
    let answered = built.text(atomos_modules::unbound::PODS_FILE);
    let lines: Vec<&str> = answered
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "server:",
            "access-control: 10.42.0.0/16 allow",
            "interface: 10.9.1.12",
            "access-control: 10.9.1.12/32 allow",
        ],
        "{answered}"
    );
    let rules = built.text("/etc/nftables.conf");
    let accepted = |fates: &[Fate]| fates.iter().all(|fate| *fate == Fate::Accepted);
    for protocol in [protocols::UDP, protocols::TCP] {
        let fates = fates_of_a_question(&rules, ("cni0", "10.42.0.7"), ("10.9.1.12", protocol, 53));
        assert!(!fates.is_empty() && accepted(&fates), "{fates:?}");
    }
    for (from, to) in [
        // Another port of the member's.
        (("cni0", "10.42.0.7"), ("10.9.1.12", protocols::UDP, 54)),
        // A source no pod has.
        (("cni0", "10.9.1.50"), ("10.9.1.12", protocols::UDP, 53)),
        // Another interface than the pods' bridge.
        (("eth9", "10.42.0.7"), ("10.9.1.12", protocols::UDP, 53)),
    ] {
        let fates = fates_of_a_question(&rules, from, to);
        assert!(
            !fates.is_empty() && fates.iter().all(|fate| matches!(fate, Fate::Dropped(_))),
            "{from:?} -> {to:?}: {fates:?}"
        );
    }
    // Without its rule, the pods' question is dropped: the rule is what
    // lets it in.
    let unopened = rules
        .lines()
        .filter(|line| !line.contains("th dport 53 accept"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(unopened, rules, "the ruleset names the rule");
    let fates = fates_of_a_question(
        &unopened,
        ("cni0", "10.42.0.7"),
        ("10.9.1.12", protocols::UDP, 53),
    );
    assert!(
        !fates.is_empty() && fates.iter().all(|fate| matches!(fate, Fate::Dropped(_))),
        "{fates:?}"
    );
}

/// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
///
/// A member that runs no resolver of its own -- here one on a network
/// nobody of the project runs and no way out -- tells the kubelet of
/// atomos's file all the same, which names no name server: its pods ask
/// nobody, never a resolver k3s's agent chooses. Nothing answers them and
/// nothing lets them in.
#[test]
fn a_member_that_runs_no_resolver_gives_its_pods_nobody_to_ask() {
    let built = common::built_assembled(common::cluster().swap_remove(1));
    assert!(
        built
            .text(atomos_modules::k3s::SETTINGS)
            .contains("resolv-conf: /etc/rancher/k3s/resolv.conf\n")
    );
    let told = built.text(atomos_config::project::PODS_RESOLVER);
    assert_eq!(
        told.lines().filter(|line| !line.starts_with('#')).count(),
        0,
        "{told}"
    );
    assert!(
        told.contains("# Nobody: this member runs no resolver"),
        "{told}"
    );
    assert_eq!(built.image.read(atomos_modules::unbound::PODS_FILE), None);
    let rules = built.text("/etc/nftables.conf");
    assert!(
        rules.contains("# The cluster lab's pods, to this member's API server.\n"),
        "{rules}"
    );
    assert!(
        rules
            .lines()
            .filter(|line| line.contains("iifname \"cni0\""))
            .all(|line| line.contains("tcp dport 6443 accept")),
        "{rules}"
    );
}

/// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
///
/// A member that serves the cluster's network answers its pods with the
/// resolver that network's clients ask, bound to its address there once --
/// by the network's file -- and answers the pods' range beside the
/// network's.
#[test]
fn a_member_that_serves_the_cluster_s_network_answers_its_pods_there_too() {
    let project = common::CLUSTERED
        .replace("    internet: none\n", "    internet: none\n    vlan: 9\n")
        .replace(
            "name: clustered\nsites:",
            "name: clustered\ndomain: home.arpa\nsites:",
        );
    let router = common::member("10.9.1.12").replace(
        "    address: 10.9.1.12\n",
        "    role: provider\n    address: 10.9.1.12\n",
    );
    let files = [
        common::member("10.9.1.11"),
        router,
        common::member("10.9.1.13"),
    ];
    let mut machines = common::projects::every(
        &project,
        &[files[0].as_str(), files[1].as_str(), files[2].as_str()],
    )
    .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)));
    let built = common::built_assembled(machines.swap_remove(1));
    let answered = built.text(atomos_modules::unbound::PODS_FILE);
    assert!(
        !answered.contains("interface:")
            && !answered.contains("/32")
            && answered
                .contains("# Bound already, and the member answered, as lab is served here.\n")
            && answered.contains("access-control: 10.42.0.0/16 allow\n"),
        "{answered}"
    );
    let served = built.text(&atomos_modules::unbound::served_file("lab"));
    assert!(served.contains("interface: 10.9.1.12\n"), "{served}");
    let told = built.text(atomos_config::project::PODS_RESOLVER);
    assert!(told.contains("\nnameserver 10.9.1.12\n"), "{told}");
}

/// Requirement: decision 0148, amended 2026-12-27 (the review of block
/// k3sordered, finding 4) -- the claim `k3s:with_its_authorities` holds a
/// failed start of the authorities' unit to naming the credential it was
/// not handed, by the name `atomos-node cluster-authorities` reads it
/// under. Technique: the one name, as the configuration's claims write it
/// and as the program reads it. Oracle: atomos-node's own constant.
#[test]
fn the_credential_a_failed_start_names_is_the_one_the_authorities_read() {
    assert_eq!(
        atomos_config::project::AUTHORITIES_CREDENTIAL,
        atomos_node::cluster::CREDENTIAL
    );
}

/// Verifies: REQ-CLUSTER-321. Technique: partition. Oracle: specification.
///
/// Every member -- the founder and the two that join -- has k3s encrypt
/// every Secret it keeps in etcd with its own `secretbox` provider (decision
/// 0148 as amended 2026-12-30: the lasting form, KMS v2 struck), and k3s
/// keeps that key with etcd's data in its data directory, which no setting
/// moves from its default (k3s's `--data-dir`, `/var/lib/rancher/k3s`):
/// the dataset `atomos-k3s` of the member's encrypted pool, under the
/// machine's early key (Q-399), which the key that opens its vault derives.
#[test]
fn every_member_keeps_its_secrets_under_secretbox_on_its_encrypted_pool() {
    use atomos_config::project::{CLUSTER_DATA, CLUSTER_DATASET};
    use atomos_config::schema::storage::Key;

    for config in common::cluster() {
        let built = common::built_assembled(config);
        let settings = text(&built.image, atomos_modules::k3s::SETTINGS);
        for line in [
            "secrets-encryption: true\n",
            "secrets-encryption-provider: secretbox\n",
        ] {
            assert!(settings.contains(line), "{line:?}:\n{settings}");
        }
        assert!(!settings.contains("data-dir:"), "{settings}");
        assert_eq!(CLUSTER_DATA, "/var/lib/rancher/k3s");
        let kept: Vec<_> = built
            .config
            .datasets()
            .into_iter()
            .filter(|dataset| dataset.name == CLUSTER_DATASET)
            .map(|dataset| (dataset.path.into_owned(), dataset.encrypted))
            .collect();
        assert_eq!(kept, [(CLUSTER_DATA.to_owned(), Some(Key::Early))]);
    }
}
