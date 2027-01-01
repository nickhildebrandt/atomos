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
        // Its authorities required: started with its token, or not at all.
        ("Requires", "basic.target atomos-k3s-authorities.service"),
        ("Wants", "network-online.target"),
        (
            "After",
            "basic.target atomos-k3s-authorities.service network-online.target nftables.service",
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
    assert!(
        !rules.contains(atomos_modules::firewall::POD_PORTS_FILE),
        "{rules}"
    );
    assert_eq!(
        built.image.read(atomos_modules::firewall::POD_PORTS_FILE),
        None
    );
    assert!(!rules.contains("chain pods_share"), "{rules}");
    assert_eq!(built.image.read(HELD_WHILE_LOADING), None);
}

/// The drop-in by which a member's ruleset loads holding the file its pods'
/// plugin holds.
const HELD_WHILE_LOADING: &str =
    "/etc/systemd/system/nftables.service.d/15-atomos-ruleset-held.conf";

/// Verifies: REQ-FIREWALL-234. Technique: scenario. Oracle: specification.
/// Inputs: a member of a cluster. Decided by: decision 0148 as amended
/// 2026-12-31, systemd.service(5)'s `ExecStart=` and `ExecReload=`,
/// systemd.exec(5)'s `RuntimeDirectory=`, flock(1). A member's
/// `nftables.service` starts and reloads its ruleset with `nft -f` under
/// util-linux's flock of the pods' directory -- the directory the plugin
/// `atomos-pod-ports` locks for each of its commands --, each package's command
/// reset first; the directory is the unit's runtime directory, made by systemd
/// before the first load, root's alone and kept across a stop, so that no other
/// user opens it to hold it. Its drop-in is read before the feeds' sets'
/// (`20-atomos-feeds-sets`), whose reload then runs after its own.
#[test]
fn a_member_s_ruleset_loads_holding_the_directory_its_pods_plugin_holds() {
    let member = common::built_assembled(common::cluster().swap_remove(0));
    let held = member.text(HELD_WHILE_LOADING);
    let directives: Vec<&str> = held
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    let load = "/usr/bin/flock --wait 30 /run/atomos-k3s-pods /usr/sbin/nft -f /etc/nftables.conf";
    assert_eq!(
        directives,
        [
            "[Service]",
            "ExecStart=",
            &format!("ExecStart={load}"),
            "RuntimeDirectory=atomos-k3s-pods",
            "RuntimeDirectoryMode=0700",
            "RuntimeDirectoryPreserve=yes",
            "ExecReload=",
            &format!("ExecReload={load}"),
        ],
        "{held}"
    );
    assert_eq!(
        format!("/run/{}", atomos_pod_ports_definition::RUNTIME),
        atomos_pod_ports_definition::DIRECTORY
    );
}

#[test]
fn on_a_member_no_interface_but_the_pods_bridge_is_named_as_it_is() {
    // Requirement (decision 0148 as amended 2026-12-31): the table of the
    // pods' bridge holds the ports of the bridge `cni0` to their pods, and
    // the member's networks pass the strict reverse-path check where the
    // bridge's own routes lead back -- which rests on no other interface of
    // the member being named so. Every interface its ruleset names -- the
    // networks', the pods' tunnel, flannel's network -- is another name, and
    // no name in it a pattern; the configuration refuses a network, bond or
    // link named `cni0` (`atomos-config`'s schema tests).
    use atomos_config::project::POD_BRIDGE;
    for config in common::cluster() {
        let member = common::built_assembled(config);
        let rules = member.text("/etc/nftables.conf");
        let bridged = member.text(atomos_modules::firewall::POD_PORTS_FILE);
        let named: Vec<&str> = [rules.as_str(), bridged.as_str()]
            .iter()
            .flat_map(|text| text.lines())
            .filter(|line| !line.trim_start().starts_with('#') && !line.contains("include "))
            .flat_map(|line| line.split('"').skip(1).step_by(2))
            .collect();
        assert!(named.contains(&POD_BRIDGE), "{rules}");
        let patterns: Vec<&&str> = named.iter().filter(|name| name.ends_with('*')).collect();
        assert_eq!(patterns, [] as [&&str; 0], "{rules}");
        let settings = member.text(atomos_modules::k3s::SETTINGS);
        let flannel = settings
            .lines()
            .find_map(|line| line.strip_prefix("flannel-iface: "))
            .unwrap_or_else(|| panic!("{settings}"));
        assert_ne!(flannel, POD_BRIDGE, "{settings}");
    }
}

#[test]
fn a_members_pods_are_held_to_their_ports_by_the_table_of_their_bridge() {
    use atomos_pod_ports_definition::{DIRECTORY, SET, TABLE};
    let member = common::built_assembled(common::cluster().swap_remove(0));
    let rules = member.text("/etc/nftables.conf");
    let bridged = member.text(atomos_modules::firewall::POD_PORTS_FILE);
    // The ruleset loads the bridge's table with its own, last, and the
    // table every pod's element after it.
    assert!(
        rules.ends_with(&format!(
            "include \"{}\"\n",
            atomos_modules::firewall::POD_PORTS_FILE
        )),
        "{rules}"
    );
    assert!(rules.contains("\nflush ruleset\n"), "{rules}");
    assert!(
        bridged.contains(&format!("\ntable bridge {TABLE} {{\n")),
        "{bridged}"
    );
    assert!(
        bridged.ends_with(&format!("include \"{DIRECTORY}/*.nft\"\n")),
        "{bridged}"
    );
    // One set keyed by the port, the hardware and the IPv4 address, and
    // every frame of the bridge's ports held to it at both hooks the
    // bridge hands a pod's frame to.
    assert!(
        bridged.contains(&format!(
            "\tset {SET} {{\n\t\ttype ifname . ether_addr . ipv4_addr\n\t}}\n"
        )),
        "{bridged}"
    );
    for hook in ["prerouting", "input"] {
        assert!(
            bridged.contains(&format!(
                "\t\ttype filter hook {hook} priority filter; policy accept;\n\
                 \t\tmeta ibrname \"cni0\" jump pod_port\n"
            )),
            "{hook}: {bridged}"
        );
    }
    let checks: Vec<&str> = bridged
        .lines()
        .map(str::trim)
        .filter(|line| line.ends_with("counter drop"))
        .collect();
    assert_eq!(
        checks,
        [
            "ether type != { ip, arp } counter drop".to_owned(),
            format!("ether type ip iifname . ether saddr . ip saddr != @{SET} counter drop"),
            "ether type arp arp htype != 1 counter drop".to_owned(),
            "ether type arp arp ptype != ip counter drop".to_owned(),
            "ether type arp arp hlen != 6 counter drop".to_owned(),
            "ether type arp arp plen != 4 counter drop".to_owned(),
            format!("ether type arp iifname . ether saddr . arp saddr ip != @{SET} counter drop"),
            format!(
                "ether type arp iifname . arp saddr ether . arp saddr ip != @{SET} counter drop"
            ),
        ]
    );
    // Nothing of a pod's interfaces in the table of the machine's own: no
    // exception of the strict check, no port's set.
    assert!(!rules.contains("veth"), "{rules}");
    // k3s is told of the plugin, last in the pods' chain, by its own
    // conflist, which it lays verbatim.
    let settings = member.text(atomos_modules::k3s::SETTINGS);
    assert!(
        settings.contains(&format!(
            "flannel-cni-conf: {}\n",
            atomos_modules::k3s::PODS_NETWORK
        )),
        "{settings}"
    );
    assert_eq!(
        member.text(atomos_modules::k3s::PODS_NETWORK),
        atomos_modules::k3s::pods_network()
    );
    // And k3s's unit no longer lays nor loads anything after its start.
    let written = member.text(&service_unit(atomos_modules::k3s::UNIT));
    assert!(!written.contains("ExecStartPost="), "{written}");
}

/// A member of a cluster of `size` servers on `lab`, `node1` at
/// 10.9.1.11 and each next one at the next address, the first of them
/// built.
fn first_of_a_cluster_of(size: usize) -> common::Built {
    let names: Vec<String> = (1..=size).map(|index| format!("node{index}")).collect();
    let mut project = common::CLUSTERED.replace(
        "machines: [node1, node2, node3]",
        &format!("machines: [{}]", names.join(", ")),
    );
    let machines = project
        .find("machines:\n  - name: node1")
        .expect("the fixture's machines");
    project.truncate(machines);
    project.push_str("machines:\n");
    for name in &names {
        project.push_str("  - name: ");
        project.push_str(name);
        project.push_str("\n    instances: one\n");
    }
    let files: Vec<String> = (1..=size)
        .map(|index| common::member(&format!("10.9.1.{}", 10 + index)))
        .collect();
    let read: Vec<&str> = files.iter().map(String::as_str).collect();
    let mut members = common::projects::every(&project, &read)
        .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)));
    common::built_assembled(members.swap_remove(0))
}

/// Verifies: REQ-FIREWALL-165. Technique: boundary. Oracle: specification.
/// As amended 2026-12-31. Inputs: a cluster of one server, the smallest, of
/// three, the fixture's, and of seven. Decided by: attack-r26's T1 and T2: the
/// bridge's table the same on every member whatever its cluster's size, the
/// pods' share counted towards each other member's API server and towards no
/// other address.
#[test]
fn the_pods_bridge_and_their_share_are_written_for_clusters_of_one_three_and_seven() {
    let mut tables = Vec::new();
    for size in [1, 3, 7] {
        let member = first_of_a_cluster_of(size);
        let rules = member.text("/etc/nftables.conf");
        tables.push(member.text(atomos_modules::firewall::POD_PORTS_FILE));
        let others: Vec<String> = (2..=size)
            .map(|index| format!("10.9.1.{}", 10 + index))
            .collect();
        if others.is_empty() {
            assert!(!rules.contains("chain pods_share"), "{rules}");
            assert!(!rules.contains("pods.share"), "{rules}");
            continue;
        }
        let share = atomos_config::openings::PODS_TO_A_SERVER;
        let asked = format!(
            "iifname \"cni0\" oifname \"lab\" ip daddr {{ {} }} tcp dport 6443 ct state new",
            others.join(", ")
        );
        let chain = rules
            .split("\tchain pods_share {\n")
            .nth(1)
            .and_then(|after| after.split("\n\t}").next())
            .unwrap_or_else(|| panic!("no chain of the pods' share:\n{rules}"));
        let counted: Vec<&str> = chain
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            counted,
            [
                "type filter hook forward priority 10; policy accept;".to_owned(),
                format!(
                    "{asked} update @pods.share {{ ip saddr limit rate over {} }} counter drop\t# {}",
                    share.each.nft(),
                    share.each.counts
                ),
                format!(
                    "{asked} limit rate over {} counter drop\t# {}",
                    share.together.nft(),
                    share.together.counts
                ),
            ],
            "{size}"
        );
        assert!(
            rules.contains("\tset pods.share {\n\t\ttype ipv4_addr\n\t\tsize 65535\n"),
            "{rules}"
        );
    }
    // The bridge's table names no member: the same for every size.
    assert_eq!(tables[0], tables[1]);
    assert_eq!(tables[1], tables[2]);
}

/// Verifies: M5.157. Technique: partition. Oracle: specification.
///
/// The list of CNI plugins k3s is told of is flannel's, as k3s writes it,
/// with the pods' ports' plugin last: it records a pod's pair once the
/// others gave the pod its address.
#[test]
fn the_pods_chain_is_flannel_s_with_the_ports_plugin_last() {
    let listed = atomos_modules::k3s::pods_network();
    let read: atomos_json::Value = atomos_json::from_str(&listed).expect("the conflist reads");
    assert_eq!(read["name"], "cbr0");
    assert_eq!(read["cniVersion"], "1.1.0");
    let plugins: Vec<&str> = read["plugins"]
        .as_array()
        .expect("a list of plugins")
        .iter()
        .map(|plugin| plugin["type"].as_str().expect("a type"))
        .collect();
    assert_eq!(
        plugins,
        [
            "flannel",
            "portmap",
            "bandwidth",
            atomos_pod_ports_definition::PLUGIN
        ]
    );
    let ours = &read["plugins"][3];
    assert_eq!(ours["bridge"], atomos_config::project::POD_BRIDGE);
    assert!(listed.ends_with("}\n"), "{listed}");
}

/// Verifies: REQ-NET-849 -- the pods' range leaves a member by the pods'
/// tunnel and their bridge alone, sent or forwarded,
/// first in both chains (the coordinator's ruling of 2026-12-30 on
/// attack-r7-1's flannel finding, form (c)): flannel routes the range in
/// `main`, where a lease's narrower route would take it out in the clear.
/// Technique: scenario (a member of the cluster fixture). Oracle:
/// specification (the rule's text, and its place before every accept).
#[test]
fn a_member_s_pods_range_leaves_by_their_tunnel_and_bridge_alone() {
    let member = common::built_assembled(common::cluster().swap_remove(0));
    let rules = member.text("/etc/nftables.conf");
    let range = atomos_config::project::POD_RANGE;
    for (hook, links) in [
        ("forward", "{ \"cni0\", \"flannel-wg\" }"),
        ("output", "{ \"lo\", \"cni0\", \"flannel-wg\" }"),
    ] {
        let rule = format!("\t\tip daddr {{ {range} }} oifname != {links} counter drop");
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
        // In `output`, the one rule that names the pods' tunnel, which
        // `k3s:sealed`'s breaker takes out by it.
        if hook == "output" {
            assert_eq!(
                chain
                    .lines()
                    .filter(|line| line.contains("\"flannel-wg\""))
                    .count(),
                1,
                "{chain}"
            );
        }
    }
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

#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_pod_sends_only_as_itself_through_its_bridge() {
    // A member's ruleset, loaded where a router is, with the table of its
    // pods' bridge and the pod's element as the CNI plugin writes it.
    let pods = PodsMember::new(true);
    // As itself it passes; as another pod of the member, as another
    // member's pod, or as an address of no pod's, it is dropped at its
    // port.
    let said = pods.asked(&pods.bridged);
    assert!(said.contains("from 10.42.0.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 10.42.0.8: dropped 1\n"), "{said}");
    assert!(said.contains("from 10.42.1.7: dropped 2\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 3\n"), "{said}");
    // Without the check of a frame's IPv4 source, the pod sends as another
    // pod of its member: nothing of the member's own table sees its port.
    let unchecked = common::oracle::without(&pods.bridged, "ip saddr != @");
    assert_ne!(unchecked, pods.bridged, "the check is there");
    let said = pods.asked(&unchecked);
    assert!(said.contains("from 10.42.0.8: dropped 0\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 0\n"), "{said}");
    // Before the plugin recorded the pod, nothing of it passes.
    let unrecorded = PodsMember::new(false);
    let said = unrecorded.asked(&unrecorded.bridged);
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
    assert!(said.contains("from 10.42.0.8: dropped 1\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 3\n"), "{said}");
}

#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_pod_s_packet_is_counted_once_the_ruleset_has_judged_it_however_late() {
    // The pod's sender returning a second before its packet is sent: as
    // a packet waits, after its `sendto` returned, in a loaded CPU's queue.
    // Each count is read once the ruleset has judged the packet, never a
    // pause after it was handed over.
    let said = pods_judged_with_a_stand_in("python3", |python| {
        format!("(sleep 1; exec '{python}' \"$@\") &")
    });
    assert!(said.contains("from 10.42.0.7: dropped 0\n"), "{said}");
    assert!(said.contains("from 10.42.0.8: dropped 1\n"), "{said}");
    assert!(said.contains("from 5.1.0.99: dropped 3\n"), "{said}");
}

/// A member of the cluster, as the pods' oracle asks of it: its ruleset,
/// including the table of its pods' bridge from a directory of the test's
/// own, which includes the pod's element from there in turn.
struct PodsMember {
    /// The member, built.
    member: common::Built,
    /// The member's ruleset, which includes [`Self::bridged`]'s file.
    written: String,
    /// The table of the pods' bridge, which includes the pod's element.
    bridged: String,
    /// The directory the table's file and the pod's element are laid in,
    /// kept while they are read.
    own: tempfile::TempDir,
}

impl PodsMember {
    /// The cluster's founder; the element of its pod `vethpod0`,
    /// `02:00:00:2a:00:07`, 10.42.0.7, laid where `recorded`, as the CNI
    /// plugin lays it at the pod's start.
    fn new(recorded: bool) -> Self {
        let member = common::built_assembled(common::cluster().swap_remove(0));
        let own = common::oracle::scratch("atomos-k3s-pods");
        let elements = own.path().join("elements");
        std::fs::create_dir(&elements).expect("made");
        if recorded {
            std::fs::write(
                elements.join(format!(
                    "pod.vethpod0{}",
                    atomos_pod_ports_definition::SUFFIX
                )),
                format!(
                    "{}\n",
                    atomos_pod_ports_definition::line(
                        "vethpod0",
                        [0x02, 0, 0, 0x2a, 0, 0x07],
                        std::net::Ipv4Addr::new(10, 42, 0, 7)
                    )
                ),
            )
            .expect("written");
        }
        let laid = |path: &std::path::Path| path.to_str().expect("a path in UTF-8").to_owned();
        let bridged = member
            .text(atomos_modules::firewall::POD_PORTS_FILE)
            .replace(atomos_pod_ports_definition::DIRECTORY, &laid(&elements));
        let written = member.text("/etc/nftables.conf").replace(
            atomos_modules::firewall::POD_PORTS_FILE,
            &laid(&own.path().join("pod-ports.nft")),
        );
        Self {
            member,
            written,
            bridged,
            own,
        }
    }

    /// What the oracle's `pods` says of the ruleset, `bridged` the table
    /// of the pods' bridge it includes, loaded where a router is, with
    /// `environment` beside the table's name.
    fn asked_with(&self, bridged: &str, environment: &[(&str, &str)]) -> String {
        std::fs::write(self.own.path().join("pod-ports.nft"), bridged).expect("written");
        let mut environment = environment.to_vec();
        environment.push(("PODS_TABLE", atomos_pod_ports_definition::TABLE));
        common::oracle::behaviour(&self.member.image, &self.written, "pods", &environment)
    }

    /// The same, with no other environment.
    fn asked(&self, bridged: &str) -> String {
        self.asked_with(bridged, &[])
    }
}

/// What the oracle says of the member's pods, as
/// [`a_pod_sends_only_as_itself_through_its_bridge`] asks it first, with
/// `program` found first on its `PATH` as a stand-in whose shell lines
/// `run` makes of the program's own path: the program held back as a
/// loaded machine may hold it back.
fn pods_judged_with_a_stand_in(program: &str, run: impl FnOnce(&str) -> String) -> String {
    let pods = PodsMember::new(true);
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
    pods.asked_with(
        &pods.bridged,
        &[("PATH", path.to_str().expect("a PATH in UTF-8"))],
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

#[test]
fn a_step_short_of_an_input_or_of_its_download_or_its_places_is_refused() {
    use atomos_modulekit::rootfs::{Entry, Rootfs};

    // Each input the planner writes, missing.
    for missing in [
        "name", "site", "network", "address", "founder", "others", "objects",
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
/// meet, whatever the bridge's table lets pass, below every limit.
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
    let evaluation = Evaluation::new(
        &read,
        &[(atomos_modules::firewall::POD_PORTS_FILE, Included::Bridged)],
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
            .filter(|line| line.contains("iifname \"cni0\"") && line.ends_with(" accept"))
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
