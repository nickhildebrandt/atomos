// SPDX-License-Identifier: Apache-2.0

//! The claims of a k3s cluster member, read by their words and breakers.

use super::derive;
use crate::expectations::{Breaker, Check, Outcome};

#[test]
fn a_machine_of_no_cluster_is_claimed_nothing_of_one() {
    let config = crate::recommended::on("", "").expect("it assembles");
    assert_eq!(derive(&config).len(), 0);
}

/// The one member of a cluster of one.
fn member() -> crate::schema::Config {
    member_with("none", "")
}

/// The one member of a cluster of one, its network's `internet`
/// `internet`, and `beside` written after its address.
fn member_with(internet: &str, beside: &str) -> crate::schema::Config {
    let mut machines = crate::recommended::every(
        &format!(
            "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
             machines: [node1]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
             internet: {internet}\nmachines:\n  - name: node1\n    instances: one\n"
        ),
        &[&format!(
            "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\n{beside}pools:\n  \
             - name: data\n    capacity: 8GiB\n    disks: 1\n    \
             encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
             pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the \
             disk\n"
        )],
    )
    .expect("one server assembles");
    machines.remove(0)
}

/// The claims of the one member of a cluster of one.
fn one_member() -> Vec<crate::expectations::Expectation> {
    derive(&member())
}

/// The claims of the one member of a cluster of one, its network's
/// `internet` `internet`, and `beside` written after its address.
fn member_of_one(internet: &str, beside: &str) -> Vec<crate::expectations::Expectation> {
    derive(&member_with(internet, beside))
}

/// The command of the claim `id` among `claims`.
fn argv(claims: &[crate::expectations::Expectation], id: &str) -> Vec<String> {
    match &claims
        .iter()
        .find(|claim| claim.id == id)
        .expect("claimed")
        .check
    {
        Check::CommandSucceeds { argv } | Check::Attack { argv, .. } => argv.to_vec(),
        other => panic!("{id}: {other:?}"),
    }
}

/// Technique: partition -- a member with a way out, and one with none.
/// Oracle: the coordinator's ruling of 2026-12-30 on attack-r7-1's
/// flannel finding, form (c): the pods' range is carried by the pods'
/// tunnel, beside their bridge and their own interfaces, held by the
/// firewall alone -- no table of the tunnel's own, so no routing of a
/// project tunnel's -- and claimed refused on the way out.
#[test]
fn a_member_s_pods_range_is_carried_by_their_tunnel_and_claimed_refused_on_its_way_out() {
    let member = member_with(
        "outbound",
        "    gateway: 10.9.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    );
    let pods = member.carried();
    let [pods] = pods.as_slice() else {
        panic!("the pods' tunnel alone: {pods:?}");
    };
    assert_eq!(pods.interface, crate::project::POD_TUNNEL);
    assert_eq!(pods.prefixes, [crate::project::POD_PREFIX]);
    assert_eq!(pods.beside, ["cni0", "veth*"]);
    assert!(member.tunnelled().is_empty(), "no project tunnel");
    assert!(member.tunnels().is_empty(), "no reverse path of its own");
    assert_eq!(member.tunnel_routing(crate::project::POD_TUNNEL), None);
    let claims = derive(&member);
    let sealed = claims
        .iter()
        .find(|claim| claim.id == "k3s:sealed")
        .expect("claimed");
    assert_eq!(
        sealed.check,
        Check::SentRefused {
            link: "lab".to_owned(),
            destination: std::net::Ipv4Addr::new(10, 42, 255, 254),
        }
    );
    assert!(
        matches!(
            &sealed.breaker,
            Breaker::Commands { breaks, .. }
                if breaks.contains("oifname != \"veth*\"")
                    && breaks.contains("inet atomos output")
        ),
        "{:?}",
        sealed.breaker
    );
    // A member with no way out sends the range nowhere else to refuse.
    assert!(!one_member().iter().any(|claim| claim.id == "k3s:sealed"));
}

/// Technique: partition -- a member whose way out dials (`PPPoE`),
/// bound to its port, beside the member above whose way out does not
/// dial. Oracle: the coordinator's ruling on row 2f6a17b6f7 of the open
/// reds: the range is asked refused on the port the dial runs over,
/// which is there whether the dial is up or not, never on the dial,
/// which a shut vault keeps down.
#[test]
fn a_member_whose_way_out_dials_is_asked_the_pods_range_refused_on_its_port() {
    let mut machines = crate::recommended::every(
        "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
         machines: [node1]\nnetworks:\n  - name: lab\n    range: \
         10.9.1.0/24\n    internet: none\n  - name: uplink\n    internet: \
         outbound\nmachines:\n  - name: node1\n    instances: one\n",
        &[
            "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\n  - network: \
           uplink\n    socket: \"52:54:00:00:1f:0b\"\n    tagged: false\n    pppoe:\n      \
           username: isp\n      password: vault:isp\ndns:\n  upstream: [9.9.9.9, \
           149.112.112.112]\npools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
           encrypted: true\nvault:\n  unlock: hypervisor\nacknowledge:\n  - warning: \
           pool-without-integrity\n    subject: data\n    because: the hypervisor keeps the \
           disk\n",
        ],
    )
    .expect("one server assembles");
    let claims = derive(&machines.remove(0));
    let sealed = claims
        .iter()
        .find(|claim| claim.id == "k3s:sealed")
        .expect("claimed");
    assert_eq!(
        sealed.check,
        Check::SentRefused {
            link: "uplink_port".to_owned(),
            destination: std::net::Ipv4Addr::new(10, 42, 255, 254),
        }
    );
}

#[test]
fn a_member_is_claimed_tls_1_3_on_every_listener_and_its_layer_below_the_base() {
    let claims = one_member();
    let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "k3s:release",
            "k3s:founding",
            "k3s:running",
            "k3s:ready",
            "k3s:node",
            "k3s:voters",
            "k3s:memory",
            "k3s:with_its_authorities",
            "k3s:apart_from_the_start",
            "k3s:started",
            "k3s:below_the_base",
            "k3s:controllers",
            "k3s:tls/api",
            "k3s:tls/kubelet",
            "k3s:tls/etcd",
            "k3s:tls/etcd_peers",
            "k3s:pod_security_labels",
            "k3s:workload_objects",
            "k3s:node_pods",
            "k3s:workload_bounds",
            "k3s:pod_sources",
            "k3s:pods_resolver",
            "k3s:granted_devices",
            "k3s:pods_tasks",
        ]
    );
    let argv = |id: &str| argv(&claims, id);
    // etcd's clients show a certificate of its own authority, and are
    // refused TLS 1.2 showing it; the API server asks for none.
    let tls = "/var/lib/rancher/k3s/server/tls";
    assert_eq!(
        argv("k3s:tls/etcd")[..2],
        ["timeout".to_owned(), "140".to_owned()]
    );
    assert!(argv("k3s:tls/etcd")[4].starts_with("for i in $(seq 45); do ss "));
    assert_eq!(
        argv("k3s:tls/etcd")[5..],
        [
            "10.9.1.11".to_owned(),
            "2379".to_owned(),
            format!("{tls}/etcd/server-ca.crt"),
            format!("{tls}/etcd/client.crt"),
            format!("{tls}/etcd/client.key"),
        ]
    );
    assert_eq!(argv("k3s:tls/etcd_peers")[6], "2380");
    assert_eq!(argv("k3s:tls/kubelet")[6], "10250");
    assert_eq!(
        argv("k3s:tls/api")[6..],
        [
            "6443".to_owned(),
            format!("{tls}/server-ca.crt"),
            String::new(),
            String::new()
        ]
    );
    assert!(argv("k3s:tls/api")[4].contains("-tls1_2 $shown"));
    // The layer: the slice, the pods' group and k3s's subgroup, under a
    // timeout of its own that the daemon gives it.
    let layer = argv("k3s:below_the_base");
    assert_eq!(layer[..2], ["timeout".to_owned(), "420".to_owned()]);
    assert_eq!(
        layer[5..],
        [
            "workload.slice".to_owned(),
            "workload.slice/k3s.service/kubepods".to_owned(),
            "10250".to_owned(),
            "supervisor".to_owned()
        ]
    );
    // Frozen and thawed the one way the claims freeze a unit, and by no
    // other: every end of the claim thaws k3s and fails where its
    // freeze is still written (QA's effect of a474931de2, 2026-12-27).
    let freezing = super::super::layers::freezing();
    assert!(layer[4].starts_with(&format!("{freezing}\n")));
    assert!(!layer[4].replace(&freezing, "").contains("systemctl freeze"));
    assert!(!layer[4].replace(&freezing, "").contains("systemctl thaw"));
    for step in [
        "thawed() { thaw_unit k3s.service || exit 1; }\ntrap 'trap \"\" TERM; thawed' EXIT; \
         trap 'exit 124' TERM\n",
        "freeze_unit k3s.service || exit 1\n",
        "thaw_unit k3s.service || exit 1\n",
        "echo 1 > \"/sys/fs/cgroup/$0/k3s.service/$3/cgroup.kill\" || exit 1",
        // atomos's own rules, not their counters, which traffic moves,
        // nor k3s's, which it writes itself.
        "nft -s -t list table inet atomos",
        "ready 60 || {",
        "ready 120 && exit 0",
        "get --raw=/readyz",
    ] {
        assert!(layer[4].contains(step), "{step}");
    }
    assert!(matches!(
        claims
            .iter()
            .find(|claim| claim.id == "k3s:started")
            .map(|claim| &claim.check),
        Some(Check::CommandOutputContains { needle, .. }) if needle == "k3s starts: "
    ));
}

/// Whether `commands` stop, start again or kill k3s's unit: a
/// `systemctl` of one of those verbs whose first word past its options
/// is the unit's own name, read word by word, never by a pattern over
/// the text.
fn takes_k3s_away(commands: &str) -> bool {
    let words: Vec<&str> = commands
        .split(|c: char| c.is_whitespace() || c == ';')
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(2).enumerate().any(|(at, pair)| {
        pair[0] == "systemctl"
            && ["stop", "start", "restart", "kill"].contains(&pair[1])
            && words[at + 2..].iter().find(|word| !word.starts_with('-')) == Some(&super::K3S_UNIT)
    })
}

#[test]
fn every_claim_and_breaker_that_takes_k3s_away_says_it_takes_the_voter() {
    // Requirement: decision 0148, amended 2026-12-26 -- a claim or a
    // breaker that stops, starts again or kills k3s says it takes this
    // server's voter, and nothing else says so. Technique: partition of
    // a member's claims by what their breaker's own commands do to
    // k3s's unit, read from the claims themselves, so that a breaker
    // added later is judged as it is written; and the layer's attack,
    // which kills k3s. Oracle: systemctl(1), whose stop, start, restart
    // and kill act on the unit named.
    let claims = one_member();
    let saying: Vec<&str> = claims
        .iter()
        .filter(|claim| matches!(claim.breaker, Breaker::TakesAVoter(_)))
        .map(|claim| claim.id.as_str())
        .collect();
    let taking: Vec<&str> = claims
        .iter()
        .filter(|claim| match &claim.breaker {
            Breaker::Commands { breaks, mends, .. }
            | Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends, .. })
            | Breaker::Refusing { breaks, mends, .. } => {
                takes_k3s_away(breaks) || takes_k3s_away(mends)
            }
            Breaker::Stopped(held) | Breaker::TakesAVoter(super::Guarded::Stopped(held)) => {
                held.units.iter().any(|unit| unit == super::K3S_UNIT)
            }
            Breaker::OfItsKind
            | Breaker::WireguardPeerRemoved { .. }
            | Breaker::WireguardPresharedChanged { .. }
            | Breaker::Unbreakable(..) => false,
        })
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(saying, taking);
    // The partition is no empty one: the running cluster's breaker
    // stops k3s, the pods' resolver's starts it again, and the pods'
    // set emptied leaves it running.
    for (id, takes) in [
        ("k3s:running", true),
        ("k3s:pods_resolver", true),
        ("k3s:pods_tasks", true),
        ("k3s:pod_sources", false),
        ("k3s:with_its_authorities", true),
        ("k3s:apart_from_the_start", false),
    ] {
        assert_eq!(taking.contains(&id), takes, "{id}");
    }
    // The reader of the commands itself: a systemctl of another unit,
    // or a look at k3s's, takes nothing.
    assert!(takes_k3s_away(
        "touch /x && systemctl restart k3s.service && true"
    ));
    assert!(takes_k3s_away(
        "systemctl kill --signal=SIGKILL k3s.service"
    ));
    assert!(!takes_k3s_away("systemctl restart unbound.service"));
    assert!(!takes_k3s_away(
        "systemctl show -p MainPID --value k3s.service"
    ));
    // The layer's attack kills k3s: it says it takes the voter.
    let layer = claims
        .iter()
        .find(|claim| claim.id == "k3s:below_the_base")
        .expect("claimed");
    assert!(matches!(
        layer.check,
        Check::Attack {
            takes: super::Takes::Voter,
            ..
        }
    ));
}

#[test]
fn an_attack_takes_the_voter_on_a_member_of_a_cluster_and_the_workload_elsewhere() {
    // Requirement: decision 0148, amended 2026-12-26, and decision
    // 0152 -- k3s runs in the workload every attack freezes, kills or
    // starves. Technique: equivalence partitioning over the machine: a
    // member of a cluster, a machine of none. Oracle: the decisions.
    assert_eq!(super::taken_by_an_attack(&member()), super::Takes::Voter);
    let alone = crate::recommended::on("", "").expect("it assembles");
    assert_eq!(super::taken_by_an_attack(&alone), super::Takes::Workload);
    // And so every attack the whole derivation makes says it: k3s's,
    // the layers' and each exhaustion attack.
    for (config, expected) in [
        (member(), super::Takes::Voter),
        (alone, super::Takes::Workload),
    ] {
        let attacks: Vec<(String, super::Takes)> = crate::expectations::derive(&config)
            .into_iter()
            .filter_map(|claim| match claim.check {
                Check::Attack { takes, .. } => Some((claim.id, takes)),
                _ => None,
            })
            .collect();
        for prefix in ["layers:", "exhaustion:"] {
            assert!(
                attacks.iter().any(|(id, _)| id.starts_with(prefix)),
                "{prefix} {attacks:?}"
            );
        }
        assert!(
            attacks.iter().all(|(_, takes)| *takes == expected),
            "{expected:?}: {attacks:?}"
        );
    }
    assert!(
        crate::expectations::derive(&member())
            .iter()
            .any(|claim| claim.id == "k3s:below_the_base")
    );
}

#[test]
fn the_kubelet_s_controllers_are_asked_of_systemd_after_a_reload_and_broken_by_a_drop_in() {
    // Requirement: decision 0148, amended 2026-12-27 -- the claim looks
    // and takes nothing, and is asked after each start of k3s the round
    // makes. Technique: the claim's command read step by step, and its
    // place among a member's claims. Oracle: systemctl(1),
    // systemd.resource-control(5).
    let claims = one_member();
    let asked = argv(&claims, "k3s:controllers");
    // The shell, then the node, the kubelet's root, the controller
    // systemd does not manage and each one k3s is delegated, under a
    // timeout of its own that the daemon gives it.
    assert_eq!(
        [&asked[..4], &asked[5..]].concat(),
        [
            "timeout",
            "180",
            "sh",
            "-c",
            "node1",
            "workload.slice/k3s.service",
            "hugetlb",
            "cpu",
            "cpuset",
            "memory",
            "pids"
        ]
    );
    let script = &asked[4];
    let steps = [
        "kernel=\" $(cat /sys/fs/cgroup/cgroup.controllers) \"",
        "for controller in \"$@\" \"$unmanaged\"; do",
        "[ \" $required\" = \"$delegated\" ] || {",
        "systemctl daemon-reload || {",
        "said=\" $(systemctl show -p DelegateControllers --value k3s.service) \"",
        "echo \"systemd does not delegate$missing to k3s.service: it delegates$said\"",
        "[ \"$said\" = \"$delegated\" ] || {",
        "has=\" $(cat \"$root/cgroup.controllers\") \"",
        "echo \"$root lacks$missing: it has$has\"",
        "get --raw=\"/api/v1/nodes/$node/proxy/healthz\"",
        "[ \"$said\" = ok ]",
        "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}')\" = True ] && exit 0",
    ];
    // Each step there, in this order: the kernel's requirement, the
    // reload, systemd's delegation, each controller it lacks named, the
    // kubelet's root, each it lacks named, and the kubelet's answer.
    let at: Vec<usize> = steps
        .iter()
        .map(|step| script.find(step).unwrap_or_else(|| panic!("{step}")))
        .collect();
    assert!(at.is_sorted(), "{at:?}");
    // And it stops, starts again, freezes or kills nothing of k3s.
    assert!(!commands(&asked).iter().any(|command| takes_k3s(command)));
    assert!(matches!(
        &claims.iter().find(|claim| claim.id == "k3s:controllers").map(|claim| &claim.breaker),
        Some(Breaker::Commands { breaks, mends, outcome: Outcome::Otherwise })
            if breaks == "mkdir -p '/run/systemd/system/k3s.service.d' && printf %s \
                '[Service]\nDelegate=no\n' > \
                '/run/systemd/system/k3s.service.d/atomos-broken.conf' && systemctl daemon-reload"
                && mends == "rm '/run/systemd/system/k3s.service.d/atomos-broken.conf' && \
                systemctl daemon-reload"
    ));
    // Asked after every claim whose breaker stops k3s and starts it
    // again before it, so that the breaking run asks it after each of
    // those starts.
    let place = |id: &str| {
        claims
            .iter()
            .position(|claim| claim.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    };
    let restarted: Vec<&str> = claims
        .iter()
        .filter(|claim| claim.breaker == super::stopped())
        .map(|claim| claim.id.as_str())
        .filter(|id| place(id) < place("k3s:controllers"))
        .collect();
    assert_eq!(
        restarted,
        [
            "k3s:running",
            "k3s:ready",
            "k3s:node",
            "k3s:voters",
            "k3s:below_the_base"
        ]
    );
}

/// The commands `argv` runs, each as its words: `argv` itself where it
/// is one command -- after a `timeout` and its bound -- and each command
/// of its script where it is a shell's ([`scripted`]).
fn commands(argv: &[String]) -> Vec<Vec<String>> {
    let argv = match argv {
        [timeout, _, rest @ ..] if timeout == "timeout" => rest,
        whole => whole,
    };
    match argv {
        [shell, dash_c, script, ..] if shell == "sh" && dash_c == "-c" => scripted(script),
        words => vec![words.to_vec()],
    }
}

/// The commands of a shell's `script`, each as its words, split where
/// the shell splits them: at `;`, `&`, `|`, a line's end, and a group's
/// or a substitution's bounds. Quoted text is one word, so that what a
/// message says is never taken for what is run; a substitution inside
/// double quotes is a command of its own.
fn scripted(script: &str) -> Vec<Vec<String>> {
    fn ended(word: &mut String, command: &mut Vec<String>) {
        if !word.is_empty() {
            command.push(std::mem::take(word));
        }
    }
    let (mut all, mut command, mut word) = (Vec::new(), Vec::new(), String::new());
    // For each substitution open, whether inside double quotes there.
    let mut quoted = vec![false];
    let mut signs = script.chars().peekable();
    while let Some(sign) = signs.next() {
        let inside = quoted.last().copied().unwrap_or(false);
        match sign {
            '\\' => match signs.next() {
                Some('\n') | None => {}
                Some(escaped) => word.push(escaped),
            },
            '\'' if !inside => word.extend(signs.by_ref().take_while(|sign| *sign != '\'')),
            '"' => {
                if let Some(open) = quoted.last_mut() {
                    *open = !inside;
                }
            }
            '$' if signs.peek() == Some(&'(') => {
                signs.next();
                ended(&mut word, &mut command);
                all.push(std::mem::take(&mut command));
                quoted.push(false);
            }
            ')' if !inside && quoted.len() > 1 => {
                ended(&mut word, &mut command);
                all.push(std::mem::take(&mut command));
                quoted.pop();
            }
            sign if inside => word.push(sign),
            ' ' | '\t' => ended(&mut word, &mut command),
            ';' | '&' | '|' | '\n' | '(' | ')' | '{' | '}' | '`' => {
                ended(&mut word, &mut command);
                all.push(std::mem::take(&mut command));
            }
            sign => word.push(sign),
        }
    }
    ended(&mut word, &mut command);
    all.push(command);
    all.retain(|command| !command.is_empty());
    all
}

/// Whether `command` stops, starts again, freezes or kills k3s's unit:
/// systemctl with such a verb (systemctl(1)), after a `timeout` and its
/// bound where one is first, and the unit among its words; or the
/// layers' one way to freeze a unit, `freeze_unit` (the shell function
/// of `expectations::layers`, which freezes with `systemctl freeze`),
/// given k3s's.
fn takes_k3s(command: &[String]) -> bool {
    let command = match command {
        [timeout, _, rest @ ..] if timeout == "timeout" => rest,
        whole => whole,
    };
    let is_k3s = |unit: &String| {
        unit == crate::project::K3S_UNIT
            || crate::project::K3S_UNIT.strip_suffix(".service") == Some(unit.as_str())
    };
    if let [function, unit, ..] = command
        && function == "freeze_unit"
    {
        return is_k3s(unit);
    }
    let mut words = command.iter().filter(|word| !word.starts_with('-'));
    words.next().is_some_and(|program| program == "systemctl")
        && words.next().is_some_and(|verb| {
            [
                "stop",
                "restart",
                "try-restart",
                "reload-or-restart",
                "try-reload-or-restart",
                "kill",
                "freeze",
            ]
            .contains(&verb.as_str())
        })
        && words.any(is_k3s)
}

/// Whether `claim` takes k3s away unsaid: a plain check, or a plain
/// breaker's commands, that stop, start again, freeze or kill it --
/// what does so says it takes the voter instead ([`Breaker::TakesAVoter`],
/// [`Check::Attack`]).
fn takes_k3s_unsaid(claim: &crate::expectations::Expectation) -> bool {
    let checked = match &claim.check {
        Check::CommandSucceeds { argv }
        | Check::CommandOutputContains { argv, .. }
        | Check::CommandOutputExcludes { argv, .. }
        | Check::CommandRefused { argv, .. } => {
            commands(argv).iter().any(|command| takes_k3s(command))
        }
        _ => false,
    };
    let broken = match &claim.breaker {
        Breaker::Commands { breaks, mends, .. } => [breaks, mends]
            .into_iter()
            .any(|script| scripted(script).iter().any(|command| takes_k3s(command))),
        _ => false,
    };
    checked || broken
}

#[test]
fn no_plain_check_or_breaker_takes_k3s_away_unsaid() {
    // Requirement: decision 0148, amended 2026-12-26 and 2026-12-27 --
    // a check or a breaker that stops, starts again, freezes or kills
    // k3s says it takes this server's voter; a plain one never does.
    // Technique: every claim of a member read command by command, its
    // check's typed where it is one command, a shell's split as the
    // shell splits it; the claim of the kubelet's controllers as it was
    // before 2026-12-27 -- k3s started again in its check -- the red
    // case. Oracle: systemctl(1), sh(1).
    let claims = crate::expectations::derive(&member());
    let unsaid: Vec<&str> = claims
        .iter()
        .filter(|claim| takes_k3s_unsaid(claim))
        .map(|claim| claim.id.as_str())
        .collect();
    assert_eq!(unsaid, Vec::<&str>::new());
    // What says it takes the voter is read as taking k3s: each of k3s's
    // own such breakers, and its layer's attack.
    for claim in claims.iter().filter(|claim| claim.id.starts_with("k3s:")) {
        match &claim.breaker {
            Breaker::TakesAVoter(super::Guarded::Commands { breaks, .. }) => assert!(
                scripted(breaks).iter().any(|command| takes_k3s(command)),
                "{}: {breaks}",
                claim.id
            ),
            // Its units held stopped: k3s's own among them.
            Breaker::TakesAVoter(super::Guarded::Stopped(held)) => assert!(
                held.units.iter().any(|unit| unit == super::K3S_UNIT),
                "{}: {:?}",
                claim.id,
                held.units
            ),
            _ => {}
        }
    }
    assert!(
        commands(&argv(&claims, "k3s:below_the_base"))
            .iter()
            .any(|command| takes_k3s(command))
    );
    // The claim as it was: refused.
    let mut before = claims
        .iter()
        .find(|claim| claim.id == "k3s:controllers")
        .cloned()
        .expect("claimed");
    let Check::CommandSucceeds { argv } = &mut before.check else {
        panic!("{:?}", before.check);
    };
    let mut words = argv.to_vec();
    let at = words[4].find("has=").expect("the kubelet's root asked");
    words[4].insert_str(
        at,
        "systemctl restart k3s.service || { echo 'k3s did not start again'; exit 1; }\n",
    );
    *argv = super::Scripted::K3sControllers.claim("", words).1;
    assert!(takes_k3s_unsaid(&before));
    // A message that names a restart runs none, nor does a status asked.
    for script in [
        "echo 'systemctl restart k3s.service'",
        "echo \"systemctl stop k3s.service\"",
        "said=$(systemctl show -p DelegateControllers --value k3s.service)",
        "systemctl is-active --quiet k3s.service",
    ] {
        assert!(
            !scripted(script).iter().any(|command| takes_k3s(command)),
            "{script}"
        );
    }
    // And each way a command is written to take it: typed, in a
    // substitution, after a timeout, with options, by its stem.
    assert!(takes_k3s(&[
        "systemctl".to_owned(),
        "restart".to_owned(),
        "k3s.service".to_owned()
    ]));
    for script in [
        "x=\"$(systemctl restart k3s.service)\"",
        "timeout 30 systemctl --no-block stop k3s",
        "true && systemctl kill --signal=SIGKILL k3s.service; true",
    ] {
        assert!(
            scripted(script).iter().any(|command| takes_k3s(command)),
            "{script}"
        );
    }
}

#[test]
fn a_member_s_kernel_turns_off_the_one_controller_systemd_does_not_manage() {
    assert_eq!(
        super::CLUSTER_COMMAND_LINE,
        [format!(
            "cgroup_disable={}",
            crate::project::UNMANAGED_CONTROLLER
        )]
    );
}

#[test]
fn the_pod_security_labels_are_asked_of_the_api_server_and_broken_by_a_warning() {
    // The policy of the Pod Security labels: asked of the API server
    // without making anything, broken by binding it to warn alone.
    let claims = one_member();
    let labels = argv(&claims, "k3s:pod_security_labels");
    assert_eq!(
        [&labels[..2], &labels[5..]].concat(),
        ["timeout", "200", "atomos-pod-security-labels"]
    );
    for step in [
        "create --dry-run=server",
        "namespace atomos-claim privileged",
        // KubeVirt's name gives no namespace anything: refused as any.
        "said=$(namespace kubevirt privileged | made) && { echo \"admitted by its name",
        "namespace atomos-claim ''",
        "violates PodSecurity \"restricted:latest\"",
    ] {
        assert!(labels[4].contains(step), "{step}");
    }
    let Some(Breaker::TakesAVoter(super::Guarded::Commands {
        breaks,
        mends,
        outcome,
    })) = claims
        .iter()
        .find(|claim| claim.id == "k3s:pod_security_labels")
        .map(|claim| &claim.breaker)
    else {
        panic!("a breaker of commands");
    };
    // A policy that warns admits the pod the claim makes: the claim's
    // script says so, another answer.
    assert_eq!(*outcome, Outcome::Otherwise);
    // k3s kept from applying it again at the start the breaker makes,
    // and let again by the mend.
    let skip = "/var/lib/rancher/k3s/server/manifests/atomos-pod-security-labels.yaml.skip";
    assert!(
        breaks.starts_with(&format!(
            "touch {skip} && systemctl restart k3s.service && "
        )),
        "{breaks}"
    );
    assert!(mends.starts_with(&format!("rm -f {skip} && ")), "{mends}");
    for (command, action) in [(breaks, "Warn"), (mends, "Deny")] {
        assert!(
            command.contains(
                "do /usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s patch validatingadmissionpolicybinding \
                 atomos-pod-security-labels --type=merge"
            ) && command.contains(&format!("[\"{action}\"]"))
                && command.ends_with("[ -n \"$bound\" ] && sleep 3"),
            "{command}"
        );
    }
}

/// Verifies: M5.88. Technique: partition. Oracle: specification.
/// The claim asks the API server the policy's breakers -- an
/// administrator's namespace marked as a workload's, an administrator's
/// Deployment into a workload's namespace and its delete, the mark
/// taken away by a label and through `status`, the namespace's delete
/// -- each refused with the requester, the object and the policy's
/// reason named, and its controls -- the applier's namespace and
/// Deployment, the administrator's scale, an administrator's Deployment
/// where no workload is -- admitted, in a namespace of the member's own
/// taken away however the claim ends; and the policy bound to warn
/// breaks it (research `platform-services.md` §7.1's admission row,
/// Q-396).
#[test]
fn a_workload_s_objects_are_asked_as_an_administrator_and_as_the_applier() {
    let claims = one_member();
    let objects = argv(&claims, "k3s:workload_objects");
    assert_eq!(
        [&objects[..2], &objects[5..]].concat(),
        [
            "timeout",
            "300",
            "atomos-workload-objects",
            "system:k3s-supervisor",
            "atomos-claim-workload-node1",
            "app.kubernetes.io/managed-by",
            "atomos",
            "a workload's objects are written by atomos alone: change the project and publish it \
             (roadmap M5.88, Q-396)",
            "system:serviceaccounts:kube-system",
        ]
    );
    for step in [
        "kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s",
        "applier=\"--as=$1 --as-group=system:masters --as-group=system:authenticated\"",
        "refused() { case $1 in *\"$2: $refusal\"*) ;;",
        "said=$(namespace | kc create --dry-run=server -f - 2>&1) && { echo \"admitted: \
         $said\"; exit 1; }",
        "refused \"$said\" \"system:admin may not CREATE namespaces $ns\"",
        "said=$(namespace | kc apply $applier -f - 2>&1) || {",
        "trap 'trap \"\" INT TERM; kc delete namespace \"$ns\" $applier --wait=false \
         >/dev/null 2>&1' EXIT; trap 'exit 1' INT TERM\n",
        "refused \"$said\" \"system:admin may not CREATE deployments $ns/$ns\"",
        "said=$(deployment \"$ns\" | kc create $applier -f - 2>&1)",
        "said=$(kc scale deployment \"$ns\" -n \"$ns\" --replicas=0 --dry-run=server 2>&1) \\\n|| {",
        "refused \"$said\" \"system:admin may not DELETE deployments $ns/$ns\"",
        "refused \"$said\" \"system:admin may not UPDATE namespaces $ns\"",
        "-p \"{\\\"metadata\\\":{\\\"labels\\\":{\\\"$mark\\\":null}}}\"",
        "refused \"$said\" \"system:admin may not UPDATE namespaces/status $ns\"",
        "refused \"$said\" \"system:admin may not DELETE namespaces $ns\"",
        "said=$(deployment default | kc create --dry-run=server -f - 2>&1)",
        // The brief's controls and the partition's three sides: the
        // controller's ReplicaSet admitted, a workload's own account
        // refused, a controller of kube-system admitted.
        "kc wait '--for=jsonpath={.status.observedGeneration}=1' \"deployment/$ns\" -n \"$ns\" \
         --timeout=60s >/dev/null 2>&1 && [ -n \"$(kc get replicasets -n \"$ns\" -o name)\" ] || {",
        "workload=\"--as=system:serviceaccount:$ns:default --as-group=system:serviceaccounts \
         --as-group=system:serviceaccounts:$ns --as-group=system:masters \
         --as-group=system:authenticated\"",
        "refused \"$said\" \"system:serviceaccount:$ns:default may not CREATE configmaps $ns/$ns\"",
        "controller=\"--as=system:serviceaccount:kube-system:namespace-controller \
         --as-group=system:serviceaccounts --as-group=$6 --as-group=system:masters \
         --as-group=system:authenticated\"",
        "said=$(kc create configmap \"$ns\" -n \"$ns\" --from-literal=claim=asked --dry-run=server \
         $controller 2>&1) \\\n|| { echo \"a controller refused: $said\"; exit 1; }",
    ] {
        assert!(objects[4].contains(step), "{step}");
    }
    let Some(Breaker::TakesAVoter(super::Guarded::Commands {
        breaks,
        mends,
        outcome: Outcome::Otherwise,
    })) = claims
        .iter()
        .find(|claim| claim.id == "k3s:workload_objects")
        .map(|claim| &claim.breaker)
    else {
        panic!("a breaker of commands");
    };
    let skip = "/var/lib/rancher/k3s/server/manifests/atomos-workload-objects.yaml.skip";
    assert!(
        breaks.starts_with(&format!(
            "touch {skip} && systemctl restart k3s.service && "
        )) && breaks.contains("atomos-workload-objects --type=merge")
            && breaks.contains("[\"Warn\"]"),
        "{breaks}"
    );
    assert!(
        mends.starts_with(&format!("rm -f {skip} && ")) && mends.contains("[\"Deny\"]"),
        "{mends}"
    );
}

/// Verifies: M5.272. Technique: partition. Oracle: decision 0431 and
/// Kubernetes' autoscaler, which clamps its target to its bounds before
/// it asks for a metric -- the claim asks the applier's autoscaler of
/// atomos's own derivation, between two and three copies, admitted
/// where an administrator's is refused, and the Deployment raised to
/// its fewest and brought back to its most after an administrator's
/// scale past it, in a namespace of the member's own.
#[test]
fn a_workload_s_autoscaler_is_the_applier_s_and_holds_its_bounds() {
    let claims = one_member();
    let bounds = argv(&claims, "k3s:workload_bounds");
    assert_eq!(
        [&bounds[..2], &bounds[5..11]].concat(),
        [
            "timeout",
            "420",
            "atomos-workload-objects",
            "system:k3s-supervisor",
            "atomos-claim-bounds-node1",
            "app.kubernetes.io/managed-by",
            "atomos",
            "a workload's objects are written by atomos alone: change the project and publish it \
             (roadmap M5.88, Q-396)",
        ]
    );
    let read = |text: &str| -> atomos_json::Value {
        atomos_json::from_str(text)
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    };
    let deployment = read(&bounds[11]);
    // What it runs, and the pods it owns: its count Kubernetes'
    // default, one, which the autoscaler is to raise.
    let spec: Vec<&String> = deployment
        .pointer("/spec")
        .and_then(atomos_json::Value::as_object)
        .map_or_else(Vec::new, |spec| spec.keys().collect());
    assert_eq!(spec, ["selector", "template"], "{deployment}");
    assert_eq!(
        deployment.pointer("/metadata/name"),
        Some(&atomos_json::json!("claim"))
    );
    let autoscaler = read(&bounds[12]);
    let derived = crate::workload::objects::autoscaler(
        crate::workload::objects::Metadata {
            name: "claim".to_owned(),
            namespace: None,
            labels: crate::workload::objects::Labels {
                name: "claim".to_owned(),
                managed_by: "atomos",
            },
        },
        2,
        3,
    );
    assert_eq!(
        autoscaler,
        atomos_json::to_value(&derived).expect("JSON"),
        "atomos's own derivation"
    );
    assert_eq!(
        (
            autoscaler.pointer("/spec/minReplicas"),
            autoscaler.pointer("/spec/maxReplicas"),
            autoscaler.pointer("/spec/scaleTargetRef/name"),
        ),
        (
            Some(&atomos_json::json!(2)),
            Some(&atomos_json::json!(3)),
            Some(&atomos_json::json!("claim"))
        )
    );
    for step in [
        "kc delete namespace \"$ns\" $applier --ignore-not-found --timeout=60s",
        "trap 'trap \"\" INT TERM; kc delete namespace \"$ns\" $applier --wait=false \
         >/dev/null 2>&1' EXIT; trap 'exit 1' INT TERM\n",
        "said=$(printf '%s' \"$autoscaler\" | kc create -n \"$ns\" --dry-run=server -f - 2>&1)",
        "*\"system:admin may not CREATE horizontalpodautoscalers $ns/claim: $refusal\"*) ;;",
        "said=$(printf '%s' \"$deployment\" | kc create $applier -n \"$ns\" -f - 2>&1)",
        "said=$(printf '%s' \"$autoscaler\" | kc create $applier -n \"$ns\" -f - 2>&1)",
        "kc wait \"--for=jsonpath={.spec.replicas}=$1\" deployment/claim -n \"$ns\" --timeout=60s",
        "held 2 'not raised to its fewest, 2'\n",
        "kc scale deployment/claim -n \"$ns\" --replicas=5",
        "held 3 'not brought back to its most, 3'",
    ] {
        assert!(bounds[4].contains(step), "{step}\n{}", bounds[4]);
    }
}

/// Verifies: M5.272. Technique: error guessing -- the one way the
/// claim's steps fail while k3s runs: the autoscaler's scale refused.
/// Oracle: decision 0431 and Kubernetes' admission, which reads a policy
/// as written -- the claim is broken by a policy that refuses every
/// scale of a Deployment in its namespace but the administrator's, as
/// one document each the API server reads, waited for until it acts,
/// and mended by its delete.
#[test]
fn the_claim_of_a_workload_s_autoscaler_is_broken_by_its_scale_refused() {
    let claims = one_member();
    let read = |text: &str| -> atomos_json::Value {
        atomos_json::from_str(text)
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    };
    let breaker = claims
        .iter()
        .find(|claim| claim.id == "k3s:workload_bounds")
        .map(|claim| &claim.breaker);
    // A breaker of commands, which takes no voter.
    assert!(matches!(breaker, Some(Breaker::Commands { .. })));
    if let Some(Breaker::Commands { breaks, mends, .. }) = breaker {
        // The policy and its binding, each a document the API server reads.
        let quoted: Vec<&str> = breaks.split('\'').skip(3).step_by(2).take(2).collect();
        let policy = read(quoted[0]);
        assert_eq!(
            policy.pointer("/spec/matchConstraints/resourceRules/0/resources"),
            Some(&atomos_json::json!(["deployments/scale"]))
        );
        assert_eq!(
            policy.pointer("/spec/validations/0/expression"),
            Some(&atomos_json::json!(
                "request.userInfo.username == \"system:admin\""
            ))
        );
        let binding = read(quoted[1]);
        assert_eq!(
            binding.pointer("/spec/matchResources/namespaceSelector/matchExpressions/0/values"),
            Some(&atomos_json::json!(["atomos-claim-bounds-node1"]))
        );
        assert_eq!(
            binding.pointer("/spec/validationActions"),
            Some(&atomos_json::json!(["Deny"]))
        );
        assert!(
            breaks.ends_with(
                "/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \
                 wait --for=jsonpath='{.status.observedGeneration}'=1 \
                 validatingadmissionpolicy/atomos-claim-bounds-refused --timeout=60s"
            ),
            "{breaks}"
        );
        assert_eq!(
            mends,
            "/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s \
             delete validatingadmissionpolicybinding,validatingadmissionpolicy \
             atomos-claim-bounds-refused --ignore-not-found"
        );
    }
}

/// The breaker of the claim `id` among `claims`.
fn breaker_of(claims: &[crate::expectations::Expectation], id: &str) -> Breaker {
    let Some(claim) = claims.iter().find(|claim| claim.id == id) else {
        panic!("{id} claimed");
    };
    claim.breaker.clone()
}

/// Requirement: decision 0148 as amended 2026-12-27 (D-20261226-1701,
/// Q-623; the review of block k3sordered, finding 4) -- k3s starts with
/// its authorities, laid once the vault was open, or not at all, and
/// a failed start of theirs names the credential it was not handed.
/// Technique: the claim's script and its breaker, each by the steps it
/// takes, read in order. Oracle: systemd.unit(5) (`Requires=`),
/// systemd.exec(5) (`LoadCredential=`, an empty assignment resetting
/// the list) and systemctl(1)'s properties -- each measured on systemd
/// 257.13 (atomos-build10 and -build3, 2026-12-27).
#[test]
fn k3s_is_claimed_started_with_its_authorities_or_not_at_all() {
    let claims = one_member();
    let breaker = |id: &str| breaker_of(&claims, id);
    // With its authorities: laid down, after the vault's gate,
    // and k3s begun after them.
    let laid = argv(&claims, "k3s:with_its_authorities");
    assert_eq!(
        laid[3..],
        [
            "atomos-k3s-authorities.service".to_owned(),
            "k3s.service".to_owned(),
            "atomos-vault-opened.service".to_owned()
        ]
    );
    for step in [
        "[ \"$laid\" = active/success ]",
        "[ \"$restart\" = no ]",
        "case \" $(show \"$1\" Requires) \" in *\" $0 \"*) ;;",
        "ready=$(show \"$2\" ActiveEnterTimestampMonotonic)",
        "[ \"$asked\" -ge \"$ready\" ]",
        "began=$(show \"$1\" InactiveExitTimestampMonotonic)",
        "[ \"$began\" -ge \"$done\" ]",
    ] {
        assert!(laid[2].contains(step), "{step}");
    }
    // Broken by a credential the keyring gives nothing for, laid as
    // every breaker's drop-in is: k3s's start fails at once, and nothing
    // starts it again.
    let ungiven = super::DropIn::new(
        "atomos-k3s-authorities.service",
        crate::expectations::BROKEN_DROP_IN,
    );
    let Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends, .. }) =
        breaker("k3s:with_its_authorities")
    else {
        panic!("the authorities' breaker takes the voter");
    };
    assert_eq!(
        breaks,
        format!(
            "cursor=$({} journal-cursor) && systemctl stop k3s.service \
             atomos-k3s-authorities.service && {} || exit 1; \
             timeout 20 systemctl start k3s.service && {{ echo 'k3s started without its \
             authorities' >&2; exit 1; }}; k3s=$(systemctl show -P ActiveState k3s.service); \
             laid=$(systemctl show -P Result atomos-k3s-authorities.service); [ \
             \"$k3s/$laid\" = inactive/exit-code ] || {{ echo \"k3s is $k3s, its \
             authorities' run $laid\" >&2; exit 1; }}; \
             run=$(systemctl show -P InvocationID atomos-k3s-authorities.service); \
             [ -n \"$run\" ] || {{ echo 'the authorities ran no start' >&2; exit 1; }}; \
             {} journal-says --within 5 --contains 'the credential `cluster` was not handed \
             over' -- _SYSTEMD_UNIT=atomos-k3s-authorities.service \
             --after-cursor=\"$cursor\" -o cat || {{ echo \"the authorities' failed start \
             did not name its credential cluster\" >&2; exit 1; }}",
            crate::expectations::reading::TESTD,
            ungiven.laid(&[(
                super::Section::Service,
                "LoadCredential=\nLoadCredential=ungiven:/run/atomos-keyring/give\n"
            )]),
            crate::expectations::reading::TESTD,
        )
    );
    assert_eq!(
        mends,
        format!("{} && systemctl start k3s.service", ungiven.taken())
    );
}

/// Requirement: decision 0148 as amended 2026-12-27 (Q-623; the review
/// of block k3sordered, finding 5) -- the boot's own targets are
/// ordered after no k3s, and a start that wants k3s ends before k3s
/// answers. Technique: the claim's script and its breaker, each by the
/// steps it takes, read in order. Oracle: systemd.target(5) ("Default
/// Dependencies") and systemctl(1)'s `list-dependencies --after --all`.
#[test]
fn k3s_is_claimed_apart_from_the_start() {
    let claims = one_member();
    let breaker = |id: &str| breaker_of(&claims, id);
    // Apart from the start: an attack on k3s that takes its voter, its
    // target made in memory, reached before k3s answered, the script
    // killed 20 s past its own time.
    let Some(Check::Attack { takes, argv }) = claims
        .iter()
        .find(|claim| claim.id == "k3s:apart_from_the_start")
        .map(|claim| &claim.check)
    else {
        panic!("an attack");
    };
    assert_eq!(*takes, super::Takes::Voter);
    assert_eq!(
        [&argv[..3], &argv[6..]].concat(),
        [
            "timeout",
            "--kill-after=20",
            "660",
            "atomos-claim-start.target",
            "k3s.service",
            "multi-user.target",
            "boot-complete.target"
        ]
    );
    for step in [
        "for start in \"$2\" \"$3\"; do\nsystemctl list-dependencies --after --all --plain \
         \"$start\" | awk '{ print $1 }' | grep -qx \"$1\" && { echo \"$start waits for \
         $1\"; exit 1; }\ndone\n",
        "t=/run/systemd/system/$0",
        "timeout 90 systemctl stop \"$1\" || {",
        "Wants=%s\\n' \"$1\" > \"$t\" && systemctl daemon-reload",
        "gone() { systemctl stop \"$0\"; rm -f \"$t\"; systemctl daemon-reload; }\n\
         trap 'trap \"\" TERM; gone' EXIT; trap 'exit 1' TERM\n",
        "timeout 60 systemctl start \"$0\" || {",
        "timeout 240 systemctl start \"$1\" || {",
        "[ \"$target\" -lt \"$k3s\" ]",
    ] {
        assert!(argv[5].contains(step), "{step}");
    }
    // Broken by k3s's default dependencies given back, a plain breaker:
    // the drop-in takes nothing, the attack takes the voter.
    let defaulted = super::DropIn::new("k3s.service", crate::expectations::BROKEN_DROP_IN);
    assert_eq!(
        breaker("k3s:apart_from_the_start"),
        Breaker::Commands {
            breaks: defaulted.laid(&[(super::Section::Unit, "DefaultDependencies=yes\n")]),
            mends: defaulted.taken(),
            outcome: Outcome::Otherwise,
        }
    );
}

#[test]
fn the_pods_sources_are_the_nodes_subnet_and_broken_by_emptying_the_set() {
    let claims = one_member();
    let sources = argv(&claims, "k3s:pod_sources");
    assert_eq!(
        [&sources[..2], &sources[5..]].concat(),
        ["timeout", "90", "node1", "pods_own"]
    );
    for step in [
        "kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get node \"$0\" -o \
         'jsonpath={.spec.podCIDR}'",
        "/usr/sbin/nft list set inet atomos \"$1\"",
        "*\"elements = { $cidr }\"*) ;;",
    ] {
        assert!(sources[4].contains(step), "{step}");
    }
    assert!(matches!(
        &claims.iter().find(|claim| claim.id == "k3s:pod_sources").map(|claim| &claim.breaker),
        Some(Breaker::Commands { breaks, mends, outcome })
            if breaks == "/usr/sbin/nft flush set inet atomos pods_own"
                && mends == "/usr/sbin/nft -f /run/atomos-k3s-pods/own.nft"
                && *outcome == Outcome::Otherwise
    ));
}

/// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
///
/// The claim of where a member's pods ask about names reads the file the
/// kubelet says it reads, which must be atomos's own, and names the
/// member's own resolver -- asked there -- or, where the member runs
/// none, no name server; broken by taking `resolv-conf` out of k3s's
/// configuration and starting k3s again, and mended by putting the
/// image's configuration back and the agent's file away where it wrote
/// one: a member told its resolver by its network has none, and the
/// mend goes on to start k3s again all the same. Both partitions of the
/// member's resolver.
#[test]
fn the_pods_resolver_is_the_kubelet_s_own_file_and_broken_by_taking_it_out() {
    let none = argv(&one_member(), "k3s:pods_resolver");
    assert_eq!(
        [&none[..2], &none[5..]].concat(),
        [
            "timeout",
            "180",
            "node1",
            "/etc/rancher/k3s/resolv.conf",
            ""
        ]
    );
    for step in [
        "end=$(($(date +%s) + 120))",
        "until said=$(/usr/bin/k3s kubectl --kubeconfig=/run/k3s/k3s.yaml --request-timeout=30s get --raw \"/api/v1/nodes/$0/proxy/configz\"",
        "[ \"$(date +%s)\" -lt \"$end\" ] || { echo",
        "case $said in *\"\\\"resolvConf\\\":\\\"$1\\\"\"*) ;;",
        "named=$(grep '^nameserver' \"$1\")",
        "if [ -z \"$2\" ]; then [ -z \"$named\" ] && exit 0;",
        "[ \"$named\" = \"nameserver $2\" ]",
        "dig +time=5 +tries=2 +short @\"$2\" localhost A",
        "[ \"$answer\" = 127.0.0.1 ]",
    ] {
        assert!(none[4].contains(step), "{step}:\n{}", none[4]);
    }
    let own = member_of_one(
        "outbound",
        "    gateway: 10.9.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
    );
    assert_eq!(argv(&own, "k3s:pods_resolver")[7], "10.9.1.11");
    assert!(matches!(
        &own.iter().find(|claim| claim.id == "k3s:pods_resolver").map(|claim| &claim.breaker),
        Some(Breaker::TakesAVoter(super::Guarded::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        }))
            if breaks == "cp -p /etc/rancher/k3s/config.yaml /run/atomos-claim-k3s-settings \
                          && sed -i '/^resolv-conf: /d' /etc/rancher/k3s/config.yaml && \
                          systemctl restart k3s.service"
                && mends == "cp -p /run/atomos-claim-k3s-settings \
                             /etc/rancher/k3s/config.yaml && rm \
                             /run/atomos-claim-k3s-settings && rm -f \
                             /var/lib/rancher/k3s/agent/etc/resolv.conf && systemctl \
                             restart k3s.service"
    ));
}

/// A device granted as `KubeVirt` grants a hotplugged volume: placed as
/// the kubelet places a best-effort pod's container, by the driver and
/// root it says; refused before the grant, opened after it and after
/// each event that makes systemd apply its units' groups again; broken
/// by putting k3s back on systemd's driver and its kubelet's root on a
/// slice, and mended by taking both away (roadmap M11.22, measurement
/// 0408).
#[test]
fn a_granted_device_is_asked_through_what_makes_systemd_apply_its_groups_again() {
    let claims = one_member();
    let granted = argv(&claims, "k3s:granted_devices");
    assert_eq!(
        [&granted[..4], &granted[5..]].concat(),
        [
            "timeout",
            "300",
            "sh",
            "-c",
            "node1",
            "/usr/bin/k3s",
            "k3s.service",
            "workload.slice",
            "/usr/lib/atomos/atomos-testd",
            "/var/lib/rancher/k3s/data/current/bin/runc"
        ]
    );
    // One line: the daemon's line of a failed claim carries its
    // command and, after it, what it printed -- why it failed.
    assert!(!granted[4].contains('\n'), "{}", granted[4]);
    for step in [
        "node=$0 K=$1 k3s=$2 slice=$3 T=$4 R=$5; ",
        // What an ask cut short left taken away before anything is
        // made.
        "pool=$(zpool list -H -o name | head -n 1) && [ -n \"$pool\" ] || { echo 'no pool'; exit 1; }; gone; configz=",
        // What it found and held through, to the journal; why it
        // failed, alone, printed.
        "note() { echo \"$*\" | systemd-cat -t atomos-claim; }; ",
        "held() { opened || { note \"the grant was lost after $1\"; echo \"the grant was lost after $1\"; exit 1; }; note \"held after $1\"; }; ",
        "run() { said=$(\"$@\" 2>&1) || { echo \"failed: $*: $said\"; exit 1; }; }; ",
        // runc's own update of the container's resources.
        "run /var/lib/rancher/k3s/data/current/bin/runc --root /run/containerd/runc/atomos-claims update --resources \"$at/resources.json\" \"$id\"; held 'its resources updated by runc'; ",
        "*'\"cgroupDriver\":\"cgroupfs\"'*) driver=; group=\"$root/kubepods/besteffort/$id\" ;;",
        "*'\"cgroupDriver\":\"systemd\"'*) driver=--runc-systemd-cgroup;",
        "-kubepods-besteffort.slice:atomos-claims:$id\"",
        "run zfs create -V 16M \"$pool/$id\"",
        "run c run -d $driver --cgroup \"$group\" --rootfs \"$at/root\" \"$id\" /usr/bin/sleep infinity",
        "run mknod \"/proc/$pid/root/dev/volume\" b \"$1\" \"$2\"",
        "opened && { echo 'the volume was opened before it was granted'; exit 1; }",
        "run /usr/lib/atomos/atomos-testd grant-device \"$pid\" \"$volume\"",
        "run systemctl daemon-reload; held 'a reload of systemd'",
        "*.scope) run systemctl set-property --runtime \"$unit\" CPUWeight=100; held",
        "held \"a property of $slice set again\"",
        "run systemd-run --wait --quiet --slice=\"$slice\" /usr/bin/true; held",
        "run systemctl restart \"$k3s\"; ready || exit 1; held 'a restart of k3s'",
        // Whatever ends it, a timeout too, everything it made taken
        // away, the bound `/usr` never walked into.
        "trap 'trap \"\" HUP INT TERM; gone' EXIT; trap 'exit 1' HUP INT TERM; ",
        "rm -rf --one-file-system \"$at\"",
        "[ -z \"$weight\" ] || { rm -f \"$weighed\"; systemctl daemon-reload; }",
    ] {
        assert!(granted[4].contains(step), "{step}");
    }
    // k3s started again: the breaker takes the voter (decision 0148).
    let Some(Breaker::TakesAVoter(super::Guarded::Commands { breaks, mends, .. })) = claims
        .iter()
        .find(|claim| claim.id == "k3s:granted_devices")
        .map(|claim| &claim.breaker)
    else {
        panic!("a breaker that takes the voter");
    };
    // The shared drop-in of a breaker's over k3s's unit, and k3s's
    // settings' own beside it.
    let unit = "'/run/systemd/system/k3s.service.d/atomos-broken.conf'";
    let settings = "'/etc/rancher/k3s/config.yaml.d/atomos-broken.yaml'";
    assert_eq!(
        breaks,
        &format!(
            "mkdir -p '/run/systemd/system/k3s.service.d' && printf %s \
             '[Service]\nUnsetEnvironment=\n' > {unit} && systemctl daemon-reload && \
             mkdir -p '/etc/rancher/k3s/config.yaml.d' && printf %s \
             'kubelet-arg+:\n  - cgroup-root=/workload\n' > {settings} && \
             systemctl restart k3s.service"
        )
    );
    assert_eq!(
        mends,
        &format!(
            "rm {unit} && systemctl daemon-reload && rm {settings} && \
             systemctl restart k3s.service"
        )
    );
}

/// Verifies: REQ-BOOT-225. Technique: the claim's figures against
/// decision 0152 as amended 2026-12-31. Oracle: the division's own
/// constants, which the daemon judges the kubelet's configuration
/// (`podPidsLimit`, `kubeReserved`, `maxPods`) and the kernel's
/// `pids.max` of the pods' group and of the workload's slice by.
#[test]
fn the_pods_tasks_are_the_workload_s_less_k3s_s_and_a_pod_holds_its_part() {
    assert_eq!(
        one_member()
            .into_iter()
            .find(|claim| claim.id == "k3s:pods_tasks")
            .map(|claim| claim.check),
        Some(Check::PodsTasks {
            member: "node1".to_owned(),
            group: "workload.slice/k3s.service/kubepods".to_owned(),
            pod_parts: 4,
            k3s_parts: 8,
            k3s_alone: 27,
            k3s_per_pod: 13,
            most_pods: 110,
            task_bytes: 573_440,
        })
    );
    assert!(matches!(
        &one_member().iter().find(|claim| claim.id == "k3s:pods_tasks").map(|claim| &claim.breaker),
        Some(Breaker::TakesAVoter(super::Guarded::Commands {
            breaks,
            mends,
            outcome: super::Outcome::Otherwise,
        }))
            if breaks == "printf 'kubelet-arg+:\\n  - pod-max-pids=-1\\n' > \
                          /run/atomos-k3s/config.yaml.d/90-claim-pods-unbounded.yaml && \
                          systemctl restart k3s.service"
                && mends == "rm -f /run/atomos-k3s/config.yaml.d/90-claim-pods-unbounded.yaml \
                             && systemctl restart k3s.service"
    ));
}

#[test]
fn every_request_to_the_api_server_reads_the_kubeconfig_under_run_and_is_given_up_in_time() {
    // A frozen API server answers nothing: no claim waits for it for
    // ever, and none holds every claim after it. Each reads the
    // kubeconfig where k3s writes it, under /run (STD-STRUCT-27).
    let claims = one_member();
    let mut asked = 0;
    for claim in &claims {
        let (Check::CommandSucceeds { argv }
        | Check::Attack { argv, .. }
        | Check::CommandOutputContains { argv, .. }) = &claim.check
        else {
            continue;
        };
        let said = argv.join(" ");
        for (at, _) in said.match_indices("kubectl ") {
            asked += 1;
            // The node's own request reads its kubelet's kubeconfig,
            // k3s's under its data, named by the claim's argument.
            let as_the_node = claim.id == "k3s:node_pods"
                && said[at..]
                    .starts_with("kubectl --kubeconfig=\"$kubelet\" --request-timeout=30s ")
                && argv.contains(&format!(
                    "{}/{}",
                    crate::project::CLUSTER_DATA,
                    crate::project::KUBELET_KUBECONFIG
                ));
            assert!(
                as_the_node
                    || said[at..].starts_with(&format!(
                        "kubectl --kubeconfig={} --request-timeout=30s ",
                        crate::project::K3S_KUBECONFIG
                    )),
                "{}: {said}",
                claim.id
            );
        }
    }
    // The client of the readiness, the node, the voters, the layer,
    // the labels' policy's two, the workload objects' policy's one
    // function, the node pods' one function and the node's own
    // request, the autoscaler's one function, the kubelet's health and
    // its node after its controllers, the pods' sources and their
    // resolver, and the granted device's node and kubelet: the pods'
    // tasks are asked by the daemon's own reader.
    assert_eq!(asked, 16);
}

/// Verifies: D-20261225-0413-3. Technique: decision table over the
/// report of the founding. Oracle: the coordinator's note of
/// 2026-12-30 13:55, decision 2 -- once a member reported the cluster
/// founded, the build plans no founder again.
#[test]
fn the_founder_is_claimed_started_as_one_until_the_founding_is_reported() {
    let started_as = |beside: &str| {
        let mut machines = crate::recommended::every(
            &format!(
                "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
                 machines: [node1]\n{beside}networks:\n  - name: lab\n    range: \
                 10.9.1.0/24\n    internet: none\nmachines:\n  - name: node1\n    instances: one\n"
            ),
            &[
                "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.1.11\npools:\n  \
                 - name: data\n    capacity: 8GiB\n    disks: 1\n    encrypted: true\nvault:\n  \
                 unlock: hypervisor\nacknowledge:\n  - warning: pool-without-integrity\n    \
                 subject: data\n    because: the hypervisor keeps the disk\n",
            ],
        )
        .expect("one server assembles");
        let claims = derive(&machines.remove(0));
        let claim = claims
            .iter()
            .find(|claim| claim.id == "k3s:founding")
            .expect("claimed");
        match &claim.check {
            Check::CommandOutputContains { argv, needle } => {
                assert_eq!(argv[..4], ["systemctl", "show", "-P", "ExecStartPre"]);
                (claim.origin.field.clone(), needle.clone())
            }
            other => panic!("{other:?}"),
        }
    };
    // Said of the founder the block names first, until the report,
    // which it is said of from then on.
    assert_eq!(
        started_as(""),
        (
            "sites.cluster.machines".to_owned(),
            "cluster-join founder".to_owned()
        )
    );
    assert_eq!(
        started_as("      founded: true\n"),
        (
            "sites.cluster.founded".to_owned(),
            "cluster-join member".to_owned()
        )
    );
}

#[test]
fn the_scripts_ask_the_members_and_the_address() {
    let Check::CommandSucceeds { argv } = &super::voters(
        &crate::project::Cluster {
            name: "berlin".to_owned(),
            network: "lan".to_owned(),
            network_at: None,
            members: ["node1", "node2", "node3"]
                .iter()
                .map(|name| crate::project::ClusterMember {
                    name: (*name).to_owned(),
                    address: String::new(),
                })
                .collect(),
            founded: false,
            founded_at: None,
            address: "192.168.10.11".to_owned(),
            entered: crate::error::Location { line: 9, column: 5 },
            members_at: None,
            objects: String::new(),
            secrets: Vec::new(),
            generations: crate::workload::projection::Generations::new(),
        },
        crate::expectations::Origin::defaulted("sites.cluster"),
    )
    .check
    else {
        panic!("a script");
    };
    assert_eq!(argv[3..], ["node1", "node2", "node3"], "{argv:?}");
    assert_eq!(
        super::stopped(),
        Breaker::TakesAVoter(super::Guarded::Stopped(super::Stopped::units(
            ["k3s.service"],
            Outcome::Otherwise
        )))
    );
}
