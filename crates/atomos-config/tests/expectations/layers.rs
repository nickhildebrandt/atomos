// SPDX-License-Identifier: Apache-2.0

//! The layers' claims and the catalogue of exhaustion attacks (decision
//! 0152): on every image, the attack on the pool where there is one, and
//! each one's script bash reads as a script.

use std::fmt::Write as _;

use atomos_config::expectations::{Breaker, Check, Expectation, derive};
use indoc::{formatdoc, indoc};

use super::built;

/// A machine with one pool, which holds its journal.
const POOLED: &str = indoc! {"
    pools:
      - name: data
        disks: 1
        datasets:
          - name: srv
            path: /srv
"};

/// The claims of the layers and the catalogue `source` implies.
fn layered(source: &str) -> Vec<Expectation> {
    derive(&built(source))
        .into_iter()
        .filter(|claim| claim.id.starts_with("layers:") || claim.id.starts_with("exhaustion:"))
        .collect()
}

#[test]
fn every_image_is_claimed_to_keep_its_base_and_the_pool_s_room_only_where_it_has_one() {
    let ids = |claims: &[Expectation]| {
        claims
            .iter()
            .map(|claim| claim.id.clone())
            .collect::<Vec<_>>()
    };
    let inside = [
        "layers:floor",
        "layers:workload_bounded",
        "layers:tasks_from_the_start",
        "layers:workload_unpressed",
        "layers:killed_in_order",
        "layers:lower_layers_serve",
        "exhaustion:fork_bomb",
        "exhaustion:thread_bomb",
        "exhaustion:memory_bomb",
        "exhaustion:file_descriptors",
        "exhaustion:log_flood",
        "exhaustion:memory_files",
    ];
    assert_eq!(ids(&layered("")), inside, "a machine without a pool");
    let pooled = layered(POOLED);
    assert_eq!(
        ids(&pooled),
        [&inside[..], &["exhaustion:disk_fill"]].concat(),
        "a machine with one"
    );
    let filled = pooled
        .iter()
        .find(|claim| claim.id == "exhaustion:disk_fill")
        .expect("the pool's claim");
    // Broken by the journal's dataset keeping what journald fills and no
    // room above it -- its reservation journald's most, read as the claim
    // reads it to bring the journal there -- every other place's left as it
    // is (the router's and the flagship's breaker runs, 2026-12-25: the
    // pool's tenth beneath the room alone held a rotation of 16 MiB files).
    let Breaker::Commands { breaks, .. } = &filled.breaker else {
        panic!("{:?}", filled.breaker);
    };
    let Some(most) = breaks
        .strip_suffix(" && [ -n \"$most\" ] && zfs set reservation=$most data/atomos-journal")
        .and_then(|read| read.strip_prefix("most="))
    else {
        panic!("{breaks}");
    };
    let Check::Attack { argv, .. } = &filled.check else {
        panic!("{:?}", filled.check);
    };
    assert!(
        most.starts_with("$(")
            && most.contains("max ")
            && argv.concat().contains(&format!("most={most}; ")),
        "the breaker reads journald's most as the claim does: {most}"
    );
}

#[test]
fn every_claim_that_freezes_kills_or_starves_the_workload_is_an_attack() {
    // Decision 0152, amended 2026-12-25: an attack is asked only in the
    // attack round, so a claim that acts on the workload to prove itself is
    // of the attack's kind -- by what it does, not by its name: the kill
    // claim of the layers' and every attack of the catalogue, and no other
    // claim of the machine's.
    let claims = derive(&built(POOLED));
    // A freeze, a kill -- the kernel's own pick for the machine's memory
    // among them -- or an attack's units started -- the prelude every
    // claim of the layers' shares defines `attack`, ends its units and
    // defines the one way to freeze and thaw, and none of it is an act; a
    // freeze is a call of that way's `freeze_unit`, and no claim freezes
    // or thaws another way (QA's effect of a474931de2, 2026-12-27).
    let acts = |argv: &[String]| {
        let script = without_freezing(&argv.join(" "));
        assert!(
            !script.contains("systemctl freeze") && !script.contains("systemctl thaw"),
            "a freeze or a thaw but the one way: {script}"
        );
        [
            "freeze_unit ",
            "systemctl kill",
            "> /proc/sysrq-trigger",
            "; attack ",
        ]
        .iter()
        .any(|act| script.contains(act))
    };
    let mut attacks = Vec::new();
    for claim in &claims {
        match &claim.check {
            Check::Attack { argv, .. } => {
                assert!(acts(argv), "{} attacks nothing", claim.id);
                attacks.push(claim.id.as_str());
            }
            Check::CommandSucceeds { argv }
            | Check::CommandOutputContains { argv, .. }
            | Check::CommandOutputExcludes { argv, .. }
            | Check::CommandRefused { argv, .. } => {
                assert!(!acts(argv), "{} attacks and is no attack", claim.id);
            }
            _ => {}
        }
    }
    assert_eq!(
        attacks,
        [
            "layers:killed_in_order",
            "layers:lower_layers_serve",
            "exhaustion:fork_bomb",
            "exhaustion:thread_bomb",
            "exhaustion:memory_bomb",
            "exhaustion:file_descriptors",
            "exhaustion:log_flood",
            "exhaustion:memory_files",
            "exhaustion:disk_fill",
        ]
    );
}

#[test]
fn the_kill_claim_starts_again_each_unit_that_ran_or_waited_for_its_restart() {
    // The cluster's QEMU run of 2026-12-25: k3s, killed by the attack
    // before and waiting for its restart as `layers:lower_layers_serve`
    // began, had no cgroup of its own then, was stopped with the workload,
    // and never started again. The claim's own function, run with systemd
    // stood in for: every service of the workload's slice and the slices
    // beneath it that runs, starts or waits for its restart -- and none of
    // the base's, none stopped or failed, none made for a while.
    let claims = layered("");
    let script = script_in(&claims, "layers:lower_layers_serve");
    let units = script
        .split_once("workload_units() {")
        .and_then(|(_, rest)| rest.split_once("}; upper="))
        .map(|(body, _)| format!("workload_units() {{{body}}}"))
        .expect("the claim's function");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    atomos_testkit::executable::write(
        at.join("systemctl"),
        indoc! {r"
            #!/bin/sh
            case $1 in
            list-units) printf '%s\n' 'k3s.service loaded activating auto-restart k3s' \
              'web.service loaded active running web' 'pod.service loaded activating start pod' \
              'done.service loaded inactive dead done' 'broken.service loaded failed failed broken' \
              'journald.service loaded active running journal' 'run-u7.service loaded active running x' ;;
            show) printf '%s\n' 'Id=k3s.service' 'Slice=workload.slice' 'ActiveState=activating' \
              'SubState=auto-restart' 'Transient=no' '' 'Id=web.service' 'Slice=workload.slice' \
              'ActiveState=active' 'SubState=running' 'Transient=no' '' 'Id=pod.service' \
              'Slice=workload-pods.slice' 'ActiveState=activating' 'SubState=start' 'Transient=no' '' \
              'Id=done.service' 'Slice=workload.slice' 'ActiveState=inactive' 'SubState=dead' \
              'Transient=no' '' 'Id=broken.service' 'Slice=workload.slice' 'ActiveState=failed' \
              'SubState=failed' 'Transient=no' '' 'Id=journald.service' 'Slice=base-storage.slice' \
              'ActiveState=active' 'SubState=running' 'Transient=no' '' 'Id=run-u7.service' \
              'Slice=workload.slice' 'ActiveState=active' 'SubState=running' 'Transient=yes' ;;
            esac
        "},
        0o755,
    );
    let path = format!(
        "{}:{}",
        at.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &format!("{units}; workload_units")])
        .env("PATH", path)
        .output()
        .expect("bash runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "k3s.service\nweb.service\npod.service\n"
    );
}

/// The kill claim's own function `network`, as its script defines it,
/// reading NetworkManager's profiles from `profiles` instead of the
/// machine's.
fn network_read_from(profiles: &std::path::Path) -> String {
    let claims = layered("");
    let script = script_in(&claims, "layers:lower_layers_serve");
    script
        .split_once("network() {")
        .and_then(|(_, rest)| rest.split_once("}; cleanup;"))
        .map(|(body, _)| format!("network() {{{body}}}"))
        .expect("the claim's function")
        .replace(
            "/etc/NetworkManager/system-connections/",
            &format!("{}/", profiles.display()),
        )
}

/// The base's profiles as a build writes them: a wired network with a
/// policy rule of its own, and a tagged one whose VLAN rides on a port.
const PROFILES: [(&str, &str); 2] = [
    (
        "wan.nmconnection",
        "[connection]\nid=wan\ntype=ethernet\ninterface-name=wan\n\n[ipv4]\nmethod=auto\n\
         routing-rule1=priority 100 from all fwmark 200 table 200\n",
    ),
    (
        "lan.nmconnection",
        "[connection]\nid=lan\ntype=vlan\ninterface-name=lan\n\n[vlan]\nid=10\nparent=port\n",
    ),
];

/// What a stand-in kernel holds, a file each as the stand-in ip and nft
/// name it: the listing of a table, `rule-<family>-<preference>`, and
/// `<what>-<family>-<link>` of a link's state, addresses and routes -- the
/// base's, as [`PROFILES`] names its links, and the workload's: k3s's
/// table and a rule, and flannel's link with its address and routes.
const KERNEL: [(&str, &str); 17] = [
    (
        "table-inet-atomos",
        "table inet atomos {\n\tchain input {\n\t\ttype filter hook input priority \
         filter; policy drop;\n\t}\n}\n",
    ),
    (
        "table-ip-kube-router-filter-ipv4",
        "table ip kube-router-filter-ipv4 {\n\tcomment \"rules for \
         kube-router-filter-ipv4\"\n}\n",
    ),
    ("rule-4-0", "0:\tfrom all lookup local proto kernel\n"),
    (
        "rule-4-100",
        "100:\tfrom all fwmark 0xc8 lookup 200 proto static\n",
    ),
    ("rule-4-500", "500:\tfrom 10.42.0.0/16 lookup 500\n"),
    (
        "rule-4-32766",
        "32766:\tfrom all lookup main proto kernel\n",
    ),
    (
        "rule-6-32766",
        "32766:\tfrom all lookup main proto kernel\n",
    ),
    (
        "link-4-wan",
        "2: wan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode \
         DEFAULT group default qlen 1000\\    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n",
    ),
    (
        "address-4-wan",
        "2: wan    inet 192.0.2.7/24 brd 192.0.2.255 scope global dynamic noprefixroute wan\\       \
         valid_lft 3600sec preferred_lft 3600sec\n",
    ),
    (
        "route-4-wan",
        "default via 192.0.2.1 proto dhcp src 192.0.2.7 metric 100 \n",
    ),
    (
        "route-6-wan",
        "2001:db8::/64 proto ra metric 100 expires 1800sec pref medium\n",
    ),
    (
        "link-4-port",
        "3: port: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\n",
    ),
    (
        "route-4-port",
        "local 198.51.100.9 table local proto kernel scope host src 198.51.100.9 \n",
    ),
    (
        "link-4-lan",
        "4: lan@port: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP\n",
    ),
    (
        "link-4-flannel-wg",
        "5: flannel-wg: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN\n",
    ),
    (
        "address-4-flannel-wg",
        "5: flannel-wg    inet 10.42.2.0/32 scope global flannel-wg\\       valid_lft forever \
         preferred_lft forever\n",
    ),
    (
        "route-4-flannel-wg",
        "10.42.0.0/16 scope link \nlocal 10.42.2.0 table local proto kernel scope host src \
         10.42.2.0 \n",
    ),
];

/// The stand-in nft: a table listed from the kernel's files.
const STOOD_IN_NFT: &str = indoc! {r#"
    #!/bin/sh
    [ "$1 $2 $3 $4" = "-s -t list table" ] || { echo "nft: not asked: $*" >&2; exit 2; }
    cat "$KERNEL/table-$5-$6" 2>/dev/null || { echo "Error: No such file or directory" >&2; exit 1; }
"#};

/// The stand-in ip: rules, and a link's state, addresses and routes,
/// listed from the kernel's files, and a link it does not hold refused as
/// ip refuses it.
const STOOD_IN_IP: &str = indoc! {r#"
    #!/bin/sh
    family=4
    [ "$1" = -o ] || { echo "ip: not asked: $*" >&2; exit 2; }
    shift
    [ "$1" = -6 ] && { family=6; shift; }
    case "$1 $2" in
    "rule show") cat "$KERNEL/rule-$family-$4" 2>/dev/null; exit 0 ;;
    "link show") what=link; link=$4 ;;
    "address show") what=address; link=$4 ;;
    "route show") what=route; link=$6 ;;
    *) echo "ip: not asked: $*" >&2; exit 2 ;;
    esac
    [ -e "$KERNEL/link-4-$link" ] || { echo "Device \"$link\" does not exist." >&2; exit 1; }
    cat "$KERNEL/$what-$family-$link" 2>/dev/null
    exit 0
"#};

/// A kernel of files in `at` with nft and ip stood in for, and
/// NetworkManager's profiles beside it.
struct StoodIn {
    /// The directory the kernel's files are in.
    kernel: std::path::PathBuf,
    /// A `PATH` with the stand-ins first.
    path: String,
    /// The claim's function, reading the profiles beside the kernel.
    function: String,
}

impl StoodIn {
    fn new(at: &std::path::Path) -> Self {
        let profiles = at.join("profiles");
        let kernel = at.join("kernel");
        std::fs::create_dir(&profiles).expect("the profiles' directory");
        std::fs::create_dir(&kernel).expect("the kernel's");
        for (name, profile) in PROFILES {
            std::fs::write(profiles.join(name), profile).expect("a profile");
        }
        atomos_testkit::executable::write(at.join("nft"), STOOD_IN_NFT, 0o755);
        atomos_testkit::executable::write(at.join("ip"), STOOD_IN_IP, 0o755);
        Self {
            kernel,
            path: format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
            function: network_read_from(&profiles),
        }
    }

    /// The kernel holding [`KERNEL`] but what is `taken`, and what is
    /// `changed` as it says.
    fn lay(&self, taken: &[&str], changed: &[(&str, &str)]) {
        for entry in std::fs::read_dir(&self.kernel).expect("the kernel's files") {
            std::fs::remove_file(entry.expect("a file").path()).expect("taken away");
        }
        for (name, content) in KERNEL {
            if taken.contains(&name) {
                continue;
            }
            let content = changed
                .iter()
                .find(|(changed, _)| *changed == name)
                .map_or(content, |(_, content)| *content);
            std::fs::write(self.kernel.join(name), content).expect("held");
        }
    }

    /// What the claim's function reads of it.
    fn read(&self) -> String {
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &format!("{}; network", self.function)])
            .env("PATH", &self.path)
            .env("KERNEL", &self.kernel)
            .output()
            .expect("bash runs");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        String::from_utf8_lossy(&ran.stdout).into_owned()
    }
}

#[test]
fn the_kill_claim_reads_what_the_base_names_and_leaves_the_workload_s_own_to_it() {
    // The cluster's QEMU runs of 2026-12-25: `layers:lower_layers_serve`,
    // asked three seconds into k3s's start, read k3s's own table
    // `kube-router-filter-ipv4` before the kill and none after on line 3,
    // and on train E's line flannel's link `flannel-wg` with its routes --
    // k3s takes both away at each start -- and said the base's network
    // changed. Requirement (the coordinator's ruling of that evening): the
    // claim reads what the base set of the network, named by the base and
    // never by a list of what is foreign -- its table of the ruleset, the
    // policy rules its profiles and the kernel declare, and of each link a
    // profile names its state, addresses and routes -- so that what the
    // workload makes or takes away of its own leaves what is compared as it
    // was, while each kind of the base's is in it. Technique: the claim's
    // own function run with nft and ip stood in for by a kernel of files,
    // and NetworkManager's profiles in a directory of the test's own.
    // Oracle: nft(8), ip-link(8), ip-address(8), ip-route(8), ip-rule(8)
    // and NetworkManager's keyfile format (nm-settings-keyfile(5)).
    let directory = tempfile::tempdir().expect("a directory");
    let kernel = StoodIn::new(directory.path());
    kernel.lay(&[], &[]);
    let was = kernel.read();
    // Each kind of the base's is read, of the links its profiles name --
    // the VLAN's port by its `parent=` -- and each lifetime left out.
    for read_of_the_base in [
        "type filter hook input priority filter; policy drop;",
        "0:\tfrom all lookup local proto kernel",
        "100:\tfrom all fwmark 0xc8 lookup 200 proto static",
        "32766:\tfrom all lookup main proto kernel\n32766:\tfrom all lookup main proto kernel",
        "wan: UP",
        "inet 192.0.2.7/24 brd 192.0.2.255 scope global dynamic noprefixroute wan\\      \n",
        "default via 192.0.2.1 proto dhcp src 192.0.2.7 metric 100",
        "2001:db8::/64 proto ra metric 100 pref medium",
        "port: UP",
        "local 198.51.100.9 table local proto kernel",
        "lan@port: UP",
    ] {
        assert!(
            was.contains(read_of_the_base),
            "{read_of_the_base:?} in {was}"
        );
    }
    // What the workload made of its own, taken away with it, and the time
    // the kernel counts down moved on: as it was.
    kernel.lay(
        &[
            "table-ip-kube-router-filter-ipv4",
            "rule-4-500",
            "link-4-flannel-wg",
            "address-4-flannel-wg",
            "route-4-flannel-wg",
        ],
        &[
            (
                "address-4-wan",
                "2: wan    inet 192.0.2.7/24 brd 192.0.2.255 scope global dynamic noprefixroute \
                 wan\\       valid_lft 3542sec preferred_lft 3542sec\n",
            ),
            (
                "route-6-wan",
                "2001:db8::/64 proto ra metric 100 expires 1742sec pref medium\n",
            ),
        ],
    );
    assert_eq!(
        kernel.read(),
        was,
        "the workload's own taken away, and time moved on"
    );
    // And the base's own of each kind, lost with the workload: what is
    // compared is another.
    for (lost, held_now) in [
        ("table-inet-atomos", None),
        ("rule-4-100", None),
        ("rule-6-32766", None),
        ("address-4-wan", None),
        ("route-4-wan", None),
        ("route-6-wan", None),
        ("route-4-port", None),
        (
            "link-4-lan",
            Some("4: lan@port: <BROADCAST,MULTICAST> mtu 1500 qdisc noqueue state DOWN\n"),
        ),
    ] {
        match held_now {
            Some(content) => kernel.lay(&[], &[(lost, content)]),
            None => kernel.lay(&[lost], &[]),
        }
        let now = kernel.read();
        assert!(
            now != was,
            "{lost} lost, and the claim compares the same: {now}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs bash, unshare, ip, nft, sed, sort, awk and sleep, and the mechanism stage runs it"]
fn the_kill_claim_s_network_is_read_of_a_kernel_as_the_base_names_it() {
    // The same requirement as the test above, asked of the kernel itself:
    // in a user and network namespace of the test's own, the base's links
    // as its profiles name them -- a wired one with an address that ages, a
    // route of DHCP's and one of IPv6 that expires, a policy rule of its own,
    // and a VLAN on a port -- its table of the ruleset, and the workload's
    // link with its address and route, its table and a rule. The workload's
    // taken away leaves what is compared as it was; each of the base's
    // taken away in turn changes it. Oracle: the kernel's rtnetlink and
    // nf_tables, as iproute2 and nft list them.
    let directory = tempfile::tempdir().expect("a directory");
    let profiles = directory.path();
    for (name, profile) in PROFILES {
        std::fs::write(profiles.join(name), profile).expect("a profile");
    }
    let function = network_read_from(profiles);
    let script = indoc! {r#"
        set -e
        ip link add wan type dummy; ip link set wan up
        ip address add 192.0.2.7/24 dev wan valid_lft 3600 preferred_lft 3600
        ip route add default via 192.0.2.1 dev wan proto dhcp metric 100
        ip -6 route add 2001:db8::/64 dev wan proto ra metric 100 expires 1800
        ip rule add pref 100 fwmark 200 table 200 proto static
        ip link add port type dummy; ip link set port up
        ip address add 198.51.100.9/24 dev port
        ip link add link port name lan type vlan id 10; ip link set lan up
        nft add table inet atomos
        nft add chain inet atomos input '{ type filter hook input priority filter; policy drop; }'
        ip link add flannel-wg type dummy; ip link set flannel-wg up
        ip address add 10.42.2.0/32 dev flannel-wg
        ip route add 10.42.0.0/16 dev flannel-wg
        ip rule add pref 500 from 10.42.0.0/16 table 500
        nft add table ip kube-router-filter-ipv4 '{ comment "rules for kube-router-filter-ipv4"; }'
        set +e
        was=$(network)
        sleep 1.1
        ip link delete flannel-wg
        ip rule delete pref 500
        nft delete table ip kube-router-filter-ipv4
        now=$(network)
        [ "$now" = "$was" ] && echo "the workload's own taken away, and time moved on: as it was"
        lost() { "$@" || { echo "could not: $*"; return; }; now=$(network); [ "$now" = "$was" ] \
            || echo "lost: $*"; was=$now; }
        lost nft delete table inet atomos
        lost ip rule delete pref 100
        lost ip -6 route delete 2001:db8::/64 dev wan
        lost ip route delete default via 192.0.2.1 dev wan
        lost ip address delete 192.0.2.7/24 dev wan
        lost ip address delete 198.51.100.9/24 dev port
        lost ip link set lan down
        lost ip rule delete pref 32766
    "#};
    let ran = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "bash",
            "-c",
            &format!("{function}; {script}"),
        ])
        .env(
            "PATH",
            format!(
                "/usr/sbin:/sbin:{}",
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .expect("unshare runs");
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "the workload's own taken away, and time moved on: as it was\n\
         lost: nft delete table inet atomos\n\
         lost: ip rule delete pref 100\n\
         lost: ip -6 route delete 2001:db8::/64 dev wan\n\
         lost: ip route delete default via 192.0.2.1 dev wan\n\
         lost: ip address delete 192.0.2.7/24 dev wan\n\
         lost: ip address delete 198.51.100.9/24 dev port\n\
         lost: ip link set lan down\n\
         lost: ip rule delete pref 32766\n",
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
}

#[test]
fn every_claim_s_script_is_one_line_bash_reads_and_a_timeout_ends() {
    for claim in layered(POOLED) {
        let (Check::CommandSucceeds { argv } | Check::Attack { argv, .. }) = &claim.check else {
            panic!("{} asks a command: {:?}", claim.id, claim.check);
        };
        let [timeout, killed, seconds, shell, flag, script] = argv.as_slice() else {
            panic!("{} runs one script under a timeout: {argv:?}", claim.id);
        };
        assert_eq!(
            (
                timeout.as_str(),
                killed.as_str(),
                shell.as_str(),
                flag.as_str()
            ),
            ("timeout", "--kill-after=30", "bash", "-c"),
            "{}",
            claim.id
        );
        // At most what an attack's claim is given: the test's wait for
        // every answer, 600 seconds, less the 300 the other claims are
        // given beside it (the coordinator's ruling of 2026-12-26 on the
        // review's finding 1, (a)), and sixty for its attackers, ended at
        // once, to be gone.
        assert!(
            seconds
                .parse::<u32>()
                .is_ok_and(|seconds| (30..=360).contains(&seconds)),
            "{} is given {seconds} seconds",
            claim.id
        );
        // The daemon says a failed claim's command and what it printed on
        // one line: a line break in the script would cut off why it failed.
        assert!(!script.contains('\n'), "{} is one line", claim.id);
        let read = atomos_testkit::run::command("bash")
            .args(["-n", "-c", script])
            .output()
            .expect("bash runs");
        assert!(
            read.status.success(),
            "{}: bash does not read its script: {}",
            claim.id,
            String::from_utf8_lossy(&read.stderr)
        );
    }
}

#[test]
fn filled_files_in_memory_note_whether_the_base_could_still_write_there() {
    // The review of 2026-12-21: the base shares `/tmp` and `/dev/shm` with
    // the workload, and is refused there once the workload filled them; the
    // claim measures it on every image, noted and not held, until each
    // layer has its own (roadmap M4.89).
    let claims = layered("");
    let filled = claims
        .iter()
        .find(|claim| claim.id == "exhaustion:memory_files")
        .expect("claimed");
    let (Check::CommandSucceeds { argv } | Check::Attack { argv, .. }) = &filled.check else {
        panic!("{:?}", filled.check);
    };
    let script = argv.last().expect("a script");
    let probe = "for at in /tmp /dev/shm; do if head -c 4096 /dev/zero > $at/atomos-layers-probe";
    let asked = script.find(probe).expect("the base's write asked");
    let judged = script
        .find("the base could not start a process")
        .expect("the base judged");
    assert!(judged < asked, "asked while the attack is at its worst");
    let noted = &script[asked..];
    for said in [
        "took a write of the base's",
        "refused a write of the base's",
    ] {
        assert!(noted.contains(&format!("noted \"$at {said}")), "{said}");
    }
    assert!(
        !noted[..noted.find("done;").expect("one loop")].contains("fail "),
        "noted, not held"
    );
}

/// Where the words every claim is asked with end in its script, the
/// prelude's last.
const PRELUDE_ENDS: &str = "noted() { echo \"$*\" | systemd-cat -t atomos-layers; }; ";

/// Where the one way the claims freeze and thaw a unit begins in a script,
/// and the end of its last function, `thaw_unit`'s.
const FREEZING_BEGINS: &str = "freezer_of() {";
const FREEZING_ENDS: &str = "return 1; }; }; ";

/// The words the one way to freeze and thaw a unit is defined with, as
/// `script` holds them.
fn freezing_in(script: &str) -> &str {
    let begins = script.find(FREEZING_BEGINS).expect("the freezing's words");
    let thaw = begins + script[begins..].find("thaw_unit() {").expect("thaw_unit");
    let ends = thaw + script[thaw..].find(FREEZING_ENDS).expect("its end") + FREEZING_ENDS.len();
    &script[begins..ends]
}

/// `script` without the words that define the one way to freeze and thaw
/// a unit, where it holds them.
fn without_freezing(script: &str) -> String {
    if script.contains(FREEZING_BEGINS) {
        script.replace(freezing_in(script), "")
    } else {
        script.to_owned()
    }
}

#[test]
fn a_unit_is_frozen_until_systemd_says_so_and_thawed_until_the_kernel_says_so() {
    // QA's effect of a474931de2 on 2026-12-27: a cluster member's
    // `layers:lower_layers_serve` met systemd 257's cancelled freeze of
    // `workload.slice` -- "Freeze operation aborted", as in the cluster's
    // QEMU test of 2026-12-25 -- failed, and its thaw, asked of a unit
    // systemd said running, left the kernel's freeze written: k3s stood
    // frozen for twelve minutes. Requirement (the coordinator's ruling of
    // 08:15 that day): one way freezes a unit, asked until systemd says it
    // frozen, within a bound, and says the last freezer state and
    // `cgroup.freeze` it read where the bound runs out; and every thaw,
    // where the kernel still holds the freeze written while systemd says
    // the unit running, freezes and thaws it through systemd, and fails
    // while it is written. Technique: partitions of the freeze (frozen at
    // once; cancelled, then frozen; never frozen) and of the thaw (thawed;
    // the cancelled freeze left written; a freeze that stays), in both
    // shells that ask it. Oracle: systemd 257's freezer as
    // `unit_freezer_complete` reads it -- a cancelled freeze says the unit
    // running and leaves the group's freeze written, and a thaw of a unit
    // it says running writes nothing -- stood in for by a `systemctl` that
    // keeps the unit's state and its group's file in the test's directory,
    // which the functions are given as the control groups' root.
    let claims = layered(POOLED);
    let freezing = freezing_in(script_in(&claims, "layers:floor")).to_owned();
    // `cancelled` freezes are cancelled before one holds, and a `stuck`
    // freeze is one no thaw takes away.
    let systemctl = "#!/bin/sh\n\
        echo \"systemctl $*\" >> \"$AT/log\"\n\
        case \"$1\" in\n\
        show) case \"$3\" in ControlGroup) echo /group ;; \
              FreezerState) cat \"$AT/state\" ;; esac ;;\n\
        freeze) echo 1 > \"$AT/group/cgroup.freeze\"; left=$(cat \"$AT/cancelled\"); \
              if [ \"$left\" -gt 0 ]; then echo $((left - 1)) > \"$AT/cancelled\"; \
              echo running > \"$AT/state\"; echo 'Freeze operation aborted' >&2; exit 1; fi; \
              echo frozen > \"$AT/state\" ;;\n\
        thaw) [ \"$(cat \"$AT/state\")\" = running ] && exit 0; echo running > \"$AT/state\"; \
              [ -e \"$AT/stuck\" ] || echo 0 > \"$AT/group/cgroup.freeze\" ;;\n\
        esac\n";
    let both = "freeze_unit a.service && thaw_unit a.service";
    for shell in ["sh", "bash"] {
        for (partition, cancelled, stuck, asked, said, freezes) in [
            ("frozen at once, thawed", 0, false, both, "", 1),
            (
                "cancelled twice, then frozen and thawed",
                2,
                false,
                both,
                "",
                3,
            ),
            (
                "never frozen",
                99,
                false,
                "freeze_unit a.service",
                "a.service was not frozen in 10 tries: FreezerState running, cgroup.freeze 1",
                10,
            ),
            (
                "the cancelled freeze left written, thawed through systemd",
                10,
                false,
                "freeze_unit a.service >/dev/null; thaw_unit a.service",
                "",
                11,
            ),
            (
                "a freeze that stays",
                0,
                true,
                both,
                "a.service was not thawed: FreezerState running, cgroup.freeze 1",
                2,
            ),
        ] {
            let (held, out, log, written) = freezer_stood_in(
                (shell, &format!("{freezing}freezer_root=\"$AT\"; {asked}")),
                systemctl,
                (cancelled, stuck),
            );
            assert_eq!(held, said.is_empty(), "{shell}, {partition}: {out} {log}");
            assert_eq!(out.trim_end(), said, "{shell}, {partition}: {log}");
            assert_eq!(
                log.matches("systemctl freeze ").count(),
                freezes,
                "{shell}, {partition}: {log}"
            );
            if said.is_empty() {
                assert_eq!(written.trim(), "0", "{shell}, {partition}: thawed: {log}");
            }
            if cancelled == 10 {
                // The thaw of a unit systemd says running wrote nothing; the
                // freeze and the thaw asked after it did.
                assert!(
                    log.ends_with(
                        "systemctl thaw a.service\nsystemctl show -P ControlGroup a.service\n\
                         systemctl show -P FreezerState a.service\nsystemctl freeze a.service\n\
                         systemctl thaw a.service\nsystemctl show -P ControlGroup a.service\n\
                         systemctl show -P FreezerState a.service\n"
                    ),
                    "{shell}, {partition}: {log}"
                );
            }
        }
    }
}

/// What `script` did, run by `shell` with `systemctl` stood in for -- its
/// unit `running`, its group's freeze `0`, `cancelled` freezes to cancel and
/// the freeze `stuck` or not -- and no second waited between two asks:
/// whether it ended well, what it printed, what systemd was asked, a line
/// each, and the group's freeze as it was left.
fn freezer_stood_in(
    (shell, script): (&str, &str),
    systemctl: &str,
    (cancelled, stuck): (u32, bool),
) -> (bool, String, String, String) {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    std::fs::create_dir(at.join("group")).expect("a group");
    std::fs::write(at.join("group/cgroup.freeze"), "0\n").expect("its freeze");
    std::fs::write(at.join("state"), "running\n").expect("its state");
    std::fs::write(at.join("cancelled"), format!("{cancelled}\n")).expect("cancelled");
    if stuck {
        std::fs::write(at.join("stuck"), "").expect("stuck");
    }
    atomos_testkit::executable::write(at.join("systemctl"), systemctl, 0o755);
    atomos_testkit::executable::write(at.join("sleep"), "#!/bin/sh\n", 0o755);
    let ran = atomos_testkit::run::command(shell)
        .args(["-c", script])
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("AT", at)
        .output()
        .expect("the shell runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        std::fs::read_to_string(at.join("log")).unwrap_or_default(),
        std::fs::read_to_string(at.join("group/cgroup.freeze")).expect("its freeze read"),
    )
}

/// What the programs of systemd the prelude's words run did, stood in for
/// in `at`, each writing what it was asked, a line each, to `$LOG`: the
/// stand-ins, a `PATH` with them first, and that file.
fn stood_in(at: &std::path::Path) -> (String, std::path::PathBuf) {
    for program in ["systemctl", "systemd-run", "rm"] {
        atomos_testkit::executable::write(
            at.join(program),
            format!("#!/bin/sh\necho \"{program} $*\" >> \"$LOG\"\n"),
            0o755,
        );
    }
    atomos_testkit::executable::write(at.join("systemd-cat"), "#!/bin/sh\ncat >/dev/null\n", 0o755);
    let path = format!(
        "{}:{}",
        at.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (path, at.join("log"))
}

#[test]
fn every_claim_cleans_up_however_it_ends() {
    // The wlan's QEMU run of 2026-12-25: layers:workload_bounded held and
    // left its stand-in in the workload, which failed three claims of
    // hardening asked after it. Requirement (the coordinator's ruling of
    // that day): a claim cleans up when it holds, when it fails, and when
    // its time runs out, so that one red claim neither makes the next red
    // nor hides its own cause. Technique: the prelude's own words run with
    // systemd stood in for, the stand-in started and the claim ended each
    // of the three ways; and every claim that sets its own end on exit
    // cleans up in it. Oracle: bash(1)'s traps, and timeout(1)'s TERM.
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    for (ending, body) in [
        ("held", "stand_in; exit 0"),
        ("failed", "stand_in; fail nothing held"),
        ("out of time", "stand_in; sleep 3"),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let (path, log) = stood_in(directory.path());
        let ran = atomos_testkit::run::command("timeout")
            .args(["1", "bash", "-c", &format!("{prelude}{body}")])
            .env("PATH", path)
            .env("LOG", &log)
            .output()
            .expect("bash runs");
        let asked = std::fs::read_to_string(&log).unwrap_or_default();
        let started = asked
            .find("systemd-run --quiet --collect --slice=workload.slice --unit=atomos-layers-upper")
            .unwrap_or_else(|| panic!("{ending}: the stand-in started: {asked}"));
        assert!(
            asked[started..].contains(
                "systemctl stop atomos-layers-sentinel atomos-layers-upper atomos-layers-spawn \
                 atomos-layers-weighed"
            ),
            "{ending}: cleaned up after the stand-in started ({:?}): {asked}",
            ran.status
        );
    }
    for claim in &claims {
        let script = script_in(&claims, &claim.id);
        let own = script.strip_prefix(&prelude).unwrap_or_else(|| {
            panic!("{} begins with the prelude", claim.id);
        });
        for (_, rest) in own.match_indices("trap ").map(|(at, _)| own.split_at(at)) {
            let mut words = rest.split_whitespace().skip(1);
            let (Some(name), Some("EXIT;")) = (words.next(), words.next()) else {
                continue;
            };
            assert!(
                own.contains(&format!("{name}() {{ cleanup;")),
                "{}: its end on exit, {name}, cleans up",
                claim.id
            );
        }
    }
}

/// Verifies: REQ-BOOT-224. Technique: partition, fault-injection. Oracle:
/// systemd's transient units, a name taken until the unit is unloaded.
#[test]
fn a_claim_s_own_unit_the_claim_before_left_is_gone_before_it_starts_its_own() {
    // Measurement 0456, on develop 4d6b2d724d: exhaustion:fork_bomb asked
    // again after its mend failed "the workload's stand-in did not start",
    // systemd saying the stand-in's unit "was already loaded": after the
    // broken ask's fork bomb in the base, PID 1 took nineteen seconds to
    // stop the sentinel, the cleanup's five-second stop ended before the
    // stand-in's stop was asked, and nothing waited for it. Requirement: a
    // claim's sentinel, stand-in and start are ended as its attack's units
    // are -- stopped and waited for, `ENDING` seconds at most, and a claim
    // whose own units are not gone fails, naming them. Partitions: a
    // stand-in left running whose stop by name never reached the manager,
    // as the capture showed; one still stopping past the bound. Technique:
    // the prelude's own words and a claim's first steps, with systemd stood
    // in for by a state of its own (`managed`). Oracle: systemd's transient
    // units, a name taken until the unit is unloaded, as the machine said
    // it ("was already loaded").
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    // The bound `gone` gives the stop of the attack's units and the claim's
    // own, as the prelude says it.
    let ending = prelude
        .split_once(" systemctl stop 'atomos-attack-*' 'atomos-layers-*'")
        .and_then(|(before, _)| before.split_whitespace().last())
        .expect("the stop of the attack's units and the claim's own, under its bound");
    for (partition, marker, held) in [
        (
            "a stand-in its stop by name never reached",
            ".unreached",
            true,
        ),
        ("a stand-in still stopping past the bound", ".slow", false),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let state = at.join("state");
        let groups = at.join("cgroup");
        for made in [&state, &groups] {
            std::fs::create_dir_all(made).expect("a directory of the stand-in");
        }
        // Left running by the claim before.
        std::fs::write(
            state.join("atomos-layers-upper.service"),
            "active running\n",
        )
        .expect("the stand-in's state");
        std::fs::write(state.join(marker), "").expect("the stand-in's state");
        let path = managed(at);
        // What the claim takes away of an attack's files, looked for here.
        let prelude = prelude
            .replace("/sys/fs/cgroup/", &format!("{}/", groups.display()))
            .replace("/run/", &format!("{}/", at.display()))
            .replace("/tmp/", &format!("{}/", at.display()))
            .replace("/dev/shm/", &format!("{}/", at.display()));
        let ran = atomos_testkit::run::command("timeout")
            .args([
                "30",
                "bash",
                "-c",
                &format!(
                    "{prelude}cleanup; sentinel || fail the sentinel did not start; stand_in || \
                     fail the stand-in did not start; echo started"
                ),
            ])
            .env("PATH", path)
            .env("STATE", &state)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("bash runs");
        let said = String::from_utf8_lossy(&ran.stdout);
        if held {
            assert!(
                ran.status.success() && said.lines().last() == Some("started"),
                "{partition}: {ran:?}"
            );
        } else {
            // Failed at its first cleanup, before its sentinel, by what is
            // left and the bound it was given.
            assert_eq!(ran.status.code(), Some(1), "{partition}: {ran:?}");
            assert_eq!(
                said.lines().next(),
                Some(
                    format!(
                        "the attack's units and the claim's own were left after their stop, \
                         given {ending} seconds: atomos-layers-upper.service \
                         (deactivating/stop-sigterm)"
                    )
                    .as_str()
                ),
                "{partition}: named: {said}"
            );
        }
    }
}

/// What `argv` -- `timeout`, its kill after, its seconds, and bash given
/// `script` -- did with systemd stood in for in `at` by programs that say
/// what they were asked, a line each, and of which the one `hanging` names
/// does not end -- `stop`, `systemctl` asked to stop; `spawn`,
/// `systemd-run` asked to wait -- how long it took, and what systemd was
/// asked.
fn ended_with_systemd_hanging(
    at: &std::path::Path,
    argv: [&str; 6],
    hanging: &str,
) -> (std::process::ExitStatus, std::time::Duration, String) {
    for (program, word, named) in [
        ("systemctl", "stop", "stop"),
        ("systemd-run", "--wait", "spawn"),
    ] {
        atomos_testkit::executable::write(
            at.join(program),
            format!(
                "#!/bin/sh\necho \"{program} $*\" >> \"$LOG\"\n\
                 case \" $* \" in *\" {word} \"*) [ \"$HANGING\" != {named} ] || exec sleep 60;; esac\n"
            ),
            0o755,
        );
    }
    atomos_testkit::executable::write(at.join("systemd-cat"), "#!/bin/sh\ncat >/dev/null\n", 0o755);
    atomos_testkit::executable::write(at.join("rm"), "#!/bin/sh\n", 0o755);
    let log = at.join("log");
    let began = std::time::Instant::now();
    let [timeout, rest @ ..] = argv;
    let ran = atomos_testkit::run::command(timeout)
        .args(rest)
        .env(
            "PATH",
            format!(
                "{}:{}",
                at.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .env("LOG", &log)
        .env("HANGING", hanging)
        .output()
        .expect("timeout runs");
    let took = began.elapsed();
    (
        ran.status,
        took,
        std::fs::read_to_string(&log).unwrap_or_default(),
    )
}

#[test]
fn a_claim_ends_within_its_time_and_its_kill_whatever_holds_it() {
    // Pairwise v1 of 2026-12-25 on build11: exhaustion:fork_bomb's
    // `timeout` sent its TERM at about 345 seconds of the boot, its cleanup
    // began at 368, systemd ended the bombs by SIGKILL at 373 to 379, and
    // the test daemon gave the claim up while it ran. Requirement (the
    // coordinator's ruling of 2026-12-26): a claim ends within its timeout
    // and its kill after it whatever holds it -- its TERM ends a `timeout`
    // inside it at once rather than after that one's own time, its cleanup
    // runs once, each of its asks of systemd ends within its bound, a TERM
    // that comes while it runs does not cut it short, and what outlives the
    // TERM is killed with the claim's group; and the kill after it is what
    // the cleanup's asks may take, and more. Partitions: a spawn that does
    // not end; a stop systemd does not finish, with and without a TERM
    // meanwhile; a process that ignores the TERM. Technique: a claim's own
    // argument vector and prelude, with its times made short and systemd
    // stood in for by programs that hang where they are told to. Oracle:
    // timeout(1) -- its TERM and its KILL sent to the whole process group
    // it made, `--foreground` keeping a command in its caller's -- and
    // bash(1)'s traps.
    let claims = layered(POOLED);
    let floor = claims
        .iter()
        .find(|claim| claim.id == "layers:floor")
        .expect("claimed");
    let (Check::CommandSucceeds { argv } | Check::Attack { argv, .. }) = &floor.check else {
        panic!("{:?}", floor.check);
    };
    let [timeout, killed, _, shell, flag, script] = argv.as_slice() else {
        panic!("one script under a timeout: {argv:?}");
    };
    let prelude = script
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    // The cleanup's asks of systemd, each under its bound, and the kill
    // after the TERM longer than all of them -- but the wait for an attack's
    // units and the claim's own to be gone, which an attack's claim's own
    // time holds and a claim out of its time leaves to the next claim's
    // first cleanup, and the freeze only a claim asks, never its cleanup.
    let freeze = prelude.find("freeze_unit() {").expect("freeze_unit");
    let frozen = freeze + prelude[freeze..].find("return 1; }; ").expect("its end");
    let cleaned = format!("{}{}", &prelude[..freeze], &prelude[frozen..]);
    let bounds: Vec<u64> = cleaned
        .split("timeout --foreground ")
        .skip(1)
        .filter(|rest| {
            let words: Vec<&str> = rest.split_whitespace().take(4).collect();
            words.get(1) == Some(&"systemctl") && words.get(3) != Some(&"'atomos-attack-*'")
        })
        .filter_map(|rest| rest.split_whitespace().next()?.parse().ok())
        .collect();
    assert_eq!(
        bounds.len(),
        5,
        "the thaw, the freeze and the thaw again of a freeze left written, the stop and \
         reset-failed: {prelude}"
    );
    let kill: u64 = killed
        .strip_prefix("--kill-after=")
        .and_then(|seconds| seconds.parse().ok())
        .expect("killed after its timeout");
    assert!(kill > bounds.iter().sum::<u64>(), "{kill} after {bounds:?}");
    for (partition, body, hanging, (seconds, after), within) in [
        // Its own bound, twenty seconds, is not what ends it.
        (
            "a spawn that does not end",
            "spawns",
            "spawn",
            ("1", "30"),
            10,
        ),
        // Each ask is given five seconds; the claim is given a hundred.
        (
            "a stop systemd does not finish",
            "fail nothing held",
            "stop",
            ("100", "100"),
            10,
        ),
        // The TERM comes a second into the stop's five.
        (
            "a stop not finished when the TERM comes",
            "fail nothing held",
            "stop",
            ("1", "100"),
            10,
        ),
        // Its trap waits for the process; the kill does not.
        (
            "a process that ignores the TERM",
            "stand_in; ( trap '' TERM; sleep 60 )",
            "",
            ("1", "2"),
            6,
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let after = format!("--kill-after={after}");
        let script = format!("{prelude}{body}");
        let (status, took, asked) = ended_with_systemd_hanging(
            directory.path(),
            [timeout, &after, seconds, shell, flag, &script],
            hanging,
        );
        assert!(
            took < std::time::Duration::from_secs(within),
            "{partition}: ended after {took:?} ({status:?}): {asked}"
        );
        if hanging.is_empty() {
            // Killed with its group, `timeout` itself among it.
            assert_eq!(
                std::os::unix::process::ExitStatusExt::signal(&status),
                Some(9),
                "{partition}: killed ({status:?})"
            );
        } else {
            assert!(
                asked.contains("systemctl thaw workload.slice")
                    && asked.matches("systemctl stop ").count() == 1,
                "{partition}: cleaned up once, to its end ({status:?}): {asked}"
            );
        }
    }
}

#[test]
fn a_base_service_ended_by_itself_is_kept_and_one_stopped_failed_or_restarting_is_lost() {
    // The router's QEMU runs of 2026-12-25, before NetworkManager's
    // dispatcher left the image: the dispatcher, which the bus then started
    // at each renewal of a lease and which ended by itself ten seconds
    // later, was said lost by exhaustion:memory_files when it
    // had ended, and by exhaustion:memory_bomb when the bus had started it
    // again within the attack (pairwise v1 on 7ef7fe7a0b: run 041e... said
    // "Deactivated successfully" at 132.68 s, the bus asked for it again at
    // 133.11 s). Requirement (the coordinator's rulings of that day): only a
    // service made to end by itself -- no Restart= of its own, started by
    // the bus or a timer, its held run ended well by systemd's record of
    // that run, no run of it since the claim began failed or asked to
    // stop, its newest run not failed -- is kept, whether or not it runs
    // again; one killed or failed (even where the bus started it again, and
    // a third run reads `success`), one whose held run recorded no success,
    // one whose newest run failed, one with a Restart= that is gone, one
    // stopped by hand during the attack, one started by neither, and every
    // one where the claim has no cursor are lost. Technique: the claim's own
    // functions run with systemd and the test daemon stood in for, one
    // service of each partition -- each one lost but for the one condition
    // it breaks, so that each condition is seen to decide (MC/DC). Oracle:
    // systemd.service(5)'s Restart=, systemd.unit(5)'s TriggeredBy= and
    // BusName=, and sd-messages.h's SD_MESSAGE_UNIT_SUCCESS,
    // SD_MESSAGE_UNIT_STOPPING and SD_MESSAGE_UNIT_FAILURE_RESULT, which
    // PID 1 writes with the unit's INVOCATION_ID= and UNIT=.
    let held = "web.service run-web
dispatcher.service run-d
again.service run-again
trim.service run-t
scrub.service run-s
                agent.service run-a
lonely.service run-l
moved.service run-moved
killed.service run-killed
unrecorded.service run-u
later.service run-later
newest.service run-newest";
    assert_eq!(
        kept_by_the_claim("s=claim", held),
        "scrub.service (run run-s, now none, success)\n\
         agent.service (run run-a, now none, success)\n\
         lonely.service (run run-l, now none, success)\n\
         moved.service (run run-moved, now run-moved-again, success)\n\
         killed.service (run run-killed, now run-killed-2, success)\n\
         unrecorded.service (run run-u, now none, success)\n\
         later.service (run run-later, now run-later-3, success)\n\
         newest.service (run run-newest, now none, exit-code)\n"
    );
    // No cursor, no record read: only the same run is kept.
    assert_eq!(
        kept_by_the_claim("", "web.service run-web\ndispatcher.service run-d"),
        "dispatcher.service (run run-d, now none, success)\n"
    );
}

/// What `kept` of the claims' prelude says of `held`, the claim's cursor
/// `cursor`, with systemd and the test daemon stood in for: the services
/// of [`a_base_service_ended_by_itself_is_kept_and_one_stopped_failed_or_restarting_is_lost`],
/// each as systemd shows it, and systemd's record since the cursor
/// `s=claim` as the test daemon reads it -- every held run but the killed
/// and the unrecorded one ended well, the scrub was asked to stop, and the
/// killed service, and a run of the later one after its held run, failed.
/// A read from anywhere else, or of another record, says nothing ended
/// well and every unit was stopped.
fn kept_by_the_claim(cursor: &str, held: &str) -> String {
    const SUCCEEDED: &str = "7ad2d189f7e94e70a38c781354912448";
    const STOPPING: &str = "de5b426a63be47a7b6ac3eaac82e2f6f";
    const FAILED: &str = "d9b373ed55a64feb8242e02dbe79a49c";
    let claims = layered("");
    let script = script_in(&claims, "exhaustion:memory_bomb");
    let functions = script
        .split_once("ended_itself() {")
        .and_then(|(_, rest)| rest.split_once("stalled() {"))
        .map(|(body, _)| format!("ended_itself() {{{body}"))
        .expect("the claim's functions");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    atomos_testkit::executable::write(
        at.join("systemctl"),
        indoc! {r#"
            #!/bin/sh
            case "$4:$3" in
            web.service:InvocationID) echo run-web ;;
            again.service:InvocationID) echo run-again-2 ;;
            killed.service:InvocationID) echo run-killed-2 ;;
            later.service:InvocationID) echo run-later-3 ;;
            moved.service:InvocationID) echo run-moved-again ;;
            *:InvocationID) echo ;;
            newest.service:Result) echo exit-code ;;
            *:Result) echo success ;;
            agent.service:Restart) echo on-failure ;;
            *:Restart) echo no ;;
            dispatcher.service:BusName|again.service:BusName|killed.service:BusName) echo org.example.bus ;;
            unrecorded.service:BusName|later.service:BusName) echo org.example.bus ;;
            newest.service:BusName|agent.service:BusName) echo org.example.bus ;;
            scrub.service:TriggeredBy) echo scrub.timer ;;
            trim.service:TriggeredBy) echo trim.timer ;;
            *) echo ;;
            esac
        "#},
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("atomos-testd"),
        formatdoc! {r#"
                #!/bin/sh
                asked="$*"
                ended="read-journal --no-pager --quiet -o cat --output-fields=MESSAGE_ID --after-cursor=s=claim UNIT="
                case "$asked" in
                "journal-says --within 5 --line {succeeded} -- --after-cursor=s=claim -o cat --output-fields=MESSAGE_ID INVOCATION_ID="*" MESSAGE_ID={succeeded}")
                    run=${{asked#*INVOCATION_ID=}}; run=${{run%% *}}
                    case "$run" in
                    run-d|run-again|run-t|run-s|run-a|run-l|run-moved|run-later|run-newest) exit 0 ;;
                    esac
                    echo "never said"; exit 1 ;;
                "${{ended}}scrub.service MESSAGE_ID={stopping} MESSAGE_ID={failed}")
                    echo {stopping} ;;
                "${{ended}}killed.service MESSAGE_ID={stopping} MESSAGE_ID={failed}"|"${{ended}}later.service MESSAGE_ID={stopping} MESSAGE_ID={failed}")
                    echo {failed} ;;
                "${{ended}}"*" MESSAGE_ID={stopping} MESSAGE_ID={failed}") ;;
                *) echo {stopping}; echo "asked: $asked" >&2; exit 1 ;;
                esac
            "#,
            succeeded = SUCCEEDED,
            stopping = STOPPING,
            failed = FAILED,
        },
        0o755,
    );
    let functions = functions.replace(
        "/usr/lib/atomos/atomos-testd ",
        &format!("{} ", at.join("atomos-testd").display()),
    );
    let path = format!(
        "{}:{}",
        at.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let ran = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!("cursor={cursor}; {functions}kept \"$1\""),
            "kept",
            held,
        ])
        .env("PATH", path)
        .output()
        .expect("bash runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// The script of the claim `id` of `claims`.
fn script_in<'a>(claims: &'a [Expectation], id: &str) -> &'a str {
    let claim = claims
        .iter()
        .find(|claim| claim.id == id)
        .unwrap_or_else(|| panic!("{id} claimed"));
    let (Check::CommandSucceeds { argv } | Check::Attack { argv, .. }) = &claim.check else {
        panic!("{:?}", claim.check);
    };
    argv.last().expect("a script")
}

#[test]
fn the_thread_bomb_spreads_its_threads_over_processes_the_mappings_allow() {
    // The QEMU run of 2026-12-21: one process holding threads ran out of
    // mappings (`vm.max_map_count`, four for each thread) at about 16,000,
    // and ended, before the workload's bound of tasks refused any. The
    // attacker's own script, run with the kernel's numbers stood in for and
    // a holder that records what it was asked to hold.
    let claims = layered("");
    let script = script_in(&claims, "exhaustion:thread_bomb");
    let attacker = script
        .split("attack 1 ")
        .nth(1)
        .and_then(|rest| rest.split_once(" '"))
        .and_then(|(_, rest)| rest.split_once("';"))
        .map(|(attacker, _)| attacker)
        .expect("the attacker's script");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let recorded = at.join("held");
    let holder = at.join("atomos-testd");
    atomos_testkit::executable::write(
        &holder,
        format!("#!/bin/sh\necho \"$*\" >> {}\n", recorded.display()),
        0o755,
    );
    for (threads, pids, maps, expected) in [
        // A machine of 4 GiB: 31,000 threads at most, nine tenths held by
        // processes of an eighth of 65,530 mappings each, the last the rest.
        (
            31_000_u64,
            4_194_304_u64,
            65_530_u64,
            vec![8_191_u64, 8_191, 8_191, 3_327],
        ),
        // Fewer numbers to give than threads: the lesser is the most.
        (31_000, 10_000, 65_530, vec![8_191, 809]),
        // Few enough for one.
        (5_000, 4_194_304, 65_530, vec![4_500]),
    ] {
        let _ = std::fs::remove_file(&recorded);
        let mut stood_in = attacker.replace(
            "/usr/lib/atomos/atomos-testd",
            &holder.display().to_string(),
        );
        for (file, value) in [
            ("/proc/sys/kernel/threads-max", threads),
            ("/proc/sys/kernel/pid_max", pids),
            ("/proc/sys/vm/max_map_count", maps),
        ] {
            let path = at.join(file.rsplit('/').next().expect("a name"));
            std::fs::write(&path, format!("{value}\n")).expect("the kernel's number");
            stood_in = stood_in.replace(file, &path.display().to_string());
        }
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &stood_in])
            .output()
            .expect("bash runs");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        let mut held: Vec<u64> = std::fs::read_to_string(&recorded)
            .expect("asked to hold")
            .lines()
            .map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                // Held until the unit's time stops it: no time of its own.
                let [command, most] = words.as_slice() else {
                    panic!("{line}");
                };
                assert_eq!(*command, "hold-threads", "{line}");
                most.parse().expect("a number")
            })
            .collect();
        held.sort_unstable_by(|a, b| b.cmp(a));
        assert_eq!(held, expected, "{threads} {pids} {maps}");
    }
}

#[test]
fn the_pool_s_kept_rooms_are_found_where_the_kernel_mounted_them() {
    // The QEMU run of 2026-12-21: the journal's dataset, mounted by a unit
    // of atomos's, says `mountpoint=legacy`, which the claim wrote its probe
    // under as a path. The mount point is the kernel's to say.
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    assert!(
        script.contains(
            "for kept in $(printf '%s\\n' data/atomos-journal $reserved | sort -u); do \
             at=$(findmnt -rn -S \"$kept\" -o TARGET | head -n 1); [ -n \"$at\" ] || continue;"
        ),
        "{script}"
    );
    assert!(!script.contains("value mountpoint"), "{script}");
}

/// Verifies: REQ-TEST-876. Technique: partition. Oracle: zfsprops(7)'s
/// `available`, the room a dataset may still take, its reservation's unused
/// part on a full pool.
#[test]
fn a_kept_place_with_nothing_available_on_the_full_pool_fails_before_it_is_written() {
    // The flagship's breaking run of 2026-12-28: the breaker of
    // exhaustion:disk_fill leaves the journal no room above what journald
    // fills, `zfs` said it 0 bytes available, and the claim waited about
    // 6 s for its write to be refused before it failed. Partitions: every
    // mounted place with room; the journal with none; a place with none but
    // not mounted, which the claim does not write; a reading that is no
    // number.
    // The claim's own words, `zfs`, `findmnt` and `zpool` stood in by
    // programs that say each dataset's room and mount from files of the
    // test's.
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    let (_, rest) = script
        .split_once("roomed() {")
        .expect("roomed in the script");
    let (roomed, _) = rest.split_once("writers=;").expect("the writers after it");
    for (partition, rooms, said) in [
        (
            "every place with room",
            [("journal", "67108864", true), ("leases", "1048576", true)],
            "written\n",
        ),
        (
            "the journal with none",
            [("journal", "0", true), ("leases", "1048576", true)],
            "data/atomos-journal, whose room the pool keeps, has 0 bytes available once the \
             pool was filled, and takes no write: used, available, reservation and \
             refreservation 1073991680 0 1073741824 0; data 4 3 1 0\n",
        ),
        (
            "none, unmounted",
            [("journal", "67108864", true), ("leases", "0", false)],
            "written\n",
        ),
        (
            "unread",
            [("journal", "", true), ("leases", "1048576", true)],
            "data/atomos-journal, whose room the pool keeps, has an unread number of bytes \
             available once the pool was filled, and takes no write: used, available, \
             reservation and refreservation 1073991680 0 1073741824 0; data 4 3 1 0\n",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (place, room, mounted) in rooms {
            std::fs::write(at.join(format!("room-atomos-{place}")), room).expect("a room");
            if mounted {
                std::fs::write(at.join(format!("at-atomos-{place}")), format!("/{place}\n"))
                    .expect("a mount");
            }
        }
        for (tool, words) in [
            (
                "zfs",
                format!(
                    "case \"$*\" in 'get -Hp -o value available '*) cat '{at}/room-'\"${{6#data/}}\" ;; \
                     'get -Hp -o value used,available,reservation,refreservation '*) printf \
                     '1073991680\\n0\\n1073741824\\n0\\n' ;; *) exit 2 ;; esac",
                    at = at.display()
                ),
            ),
            (
                "findmnt",
                format!(
                    "[ \"$1 $2\" = '-rn -S' ] || exit 2; cat '{}/at-'\"${{3#data/}}\" 2>/dev/null; \
                     exit 0",
                    at.display()
                ),
            ),
            (
                "zpool",
                "[ \"$*\" = 'list -Hp -o name,size,allocated,free,freeing data' ] || exit 2; \
                 printf 'data 4 3 1 0\\n'"
                    .to_owned(),
            ),
        ] {
            atomos_testkit::executable::write(
                at.join(tool),
                format!("#!/bin/sh\n{words}\n"),
                0o755,
            );
        }
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "set -u; PATH='{}':\"$PATH\"; reserved=data/atomos-leases; fail() {{ echo \
                     \"$*\"; exit 1; }}; roomed() {{{roomed}writers=; echo written",
                    at.display()
                ),
            ])
            .output()
            .expect("bash runs");
        assert_eq!(
            (
                ran.status.success(),
                String::from_utf8_lossy(&ran.stdout).as_ref()
            ),
            (said == "written\n", said),
            "{partition}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }
}

/// Verifies: REQ-TEST-876. Technique: partition. Oracle: zfsprops(7), a
/// reservation's unused part (`reservation` less `used`, `refreservation`
/// less `usedbydataset`) being what the dataset may still take once the
/// pool is full.
#[test]
fn a_kept_place_reserving_nothing_above_what_it_holds_fails_before_the_pool_is_filled() {
    // The flagship's breaking runs of 2026-12-28: the breaker of
    // exhaustion:disk_fill sets the journal's reservation to journald's
    // most, and the claim filled the pool for 22-25 s before its write to
    // the journal was refused. Partitions: every mounted place with room
    // reserved; the journal reserving journald's most and no more; a
    // place holding past its reservation; a place whose room is its
    // refreservation; a place reserving nothing but not mounted; a reading
    // that is no number. `zfs` and `findmnt` stood in by programs that say
    // each dataset's numbers and mount from files of the test's.
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    let (_, rest) = script
        .split_once("reserving() {")
        .expect("reserving in the script");
    let (reserving, _) = rest.split_once("attack 1 ").expect("the attack after it");
    for (partition, places, said) in [
        (
            "every place with room",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "4096 67108864 4096 0", true),
            ],
            "filled\n".to_owned(),
        ),
        (
            "the journal at journald's most",
            [
                ("journal", "1073000000 1073741824 1073000000 0", true),
                ("leases", "4096 67108864 4096 0", true),
            ],
            "data/atomos-journal, whose room the pool keeps, reserves 0 bytes above what it \
             holds before the pool is filled, and on the filled pool would take no write: used, \
             reservation, used by itself and refreservation 1073000000 1073741824 1073000000 0; \
             journald's most 1073741824\n"
                .to_owned(),
        ),
        (
            "a place past its reservation",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "67112960 67108864 67112960 0", true),
            ],
            "data/atomos-leases, whose room the pool keeps, reserves -4096 bytes above what it \
             holds before the pool is filled, and on the filled pool would take no write: used, \
             reservation, used by itself and refreservation 67112960 67108864 67112960 0; \
             journald's most 1073741824\n"
                .to_owned(),
        ),
        (
            "room by refreservation",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "4096 0 4096 67108864", true),
            ],
            "filled\n".to_owned(),
        ),
        (
            "none, unmounted",
            [
                ("journal", "1073000000 1207959552 1073000000 0", true),
                ("leases", "4096 0 4096 0", false),
            ],
            "filled\n".to_owned(),
        ),
        (
            "unread",
            [
                ("journal", "1073000000 - 1073000000 0", true),
                ("leases", "4096 67108864 4096 0", true),
            ],
            "data/atomos-journal, whose room the pool keeps, reserves an unread number of bytes \
             above what it holds before the pool is filled, and on the filled pool would take no \
             write: used, reservation, used by itself and refreservation 1073000000 - \
             1073000000 0; journald's most 1073741824\n"
                .to_owned(),
        ),
    ] {
        let (held, printed) = reserving_on(&places, reserving);
        assert_eq!(
            (held, printed.as_str()),
            (said == "filled\n", said.as_str()),
            "{partition}"
        );
    }
}

/// What the claim's `reserving` of `script` prints, and whether it held,
/// where `zfs` and `findmnt` are stood in by programs that say each
/// place's `used`, `reservation`, `usedbydataset` and `refreservation`
/// (`places`: its name below `data/atomos-`, its four numbers, whether it
/// is mounted) from files of the test's.
fn reserving_on(places: &[(&str, &str, bool)], reserving: &str) -> (bool, String) {
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    for (place, numbers, mounted) in places {
        std::fs::write(
            at.join(format!("held-atomos-{place}")),
            numbers.replace(' ', "\n") + "\n",
        )
        .expect("a place's numbers");
        if *mounted {
            std::fs::write(at.join(format!("at-atomos-{place}")), format!("/{place}\n"))
                .expect("a mount");
        }
    }
    for (tool, words) in [
        (
            "zfs",
            "[ \"$1 $2 $3 $4 $5\" = 'get -Hp -o value \
             used,reservation,usedbydataset,refreservation' ] || exit 2; cat \
             \"$(dirname \"$0\")/held-${6#data/}\"",
        ),
        (
            "findmnt",
            "[ \"$1 $2\" = '-rn -S' ] || exit 2; cat \"$(dirname \"$0\")/at-${3#data/}\" \
             2>/dev/null; exit 0",
        ),
    ] {
        atomos_testkit::executable::write(at.join(tool), format!("#!/bin/sh\n{words}\n"), 0o755);
    }
    let ran = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!(
                "set -u; PATH='{}':\"$PATH\"; reserved=data/atomos-leases; most=1073741824; \
                 fail() {{ echo \"$*\"; exit 1; }}; reserving() {{{reserving}echo filled",
                at.display()
            ),
        ])
        .output()
        .expect("bash runs");
    assert!(
        ran.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// Requirement: decision 0152's full pool, asked again while the machine
/// settles -- the claim finds its pool as it was before it, and a dataset
/// it cannot make is said with the room it found. Technique: the effect's
/// rehearsal of 2026-12-24 as a case: on gw01 the claim's fourth run made
/// its dataset two seconds after the third had destroyed one that filled
/// the pool, which ZFS was still freeing, and was refused "out of space".
/// Oracle: `zpool wait -t free`, which returns once the pool has freed what
/// destroyed datasets held, after every destroy and before the create.
#[test]
fn a_claim_asked_again_finds_its_pool_freed_of_the_attack_before() {
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    assert!(
        script.contains(
            "zfs destroy -r data/atomos-attack >/dev/null 2>&1; zpool wait -t free data; zpool \
             sync data; zpool sync data; zfs create -o mountpoint=/run/atomos-attack"
        ),
        "{script}"
    );
    assert!(
        script.contains(
            "taken() { cleanup; zfs destroy -r data/atomos-attack >/dev/null 2>&1; rm -f \
             \"$journaled/.atomos-attack-journal\"; zpool wait -t free data; zpool sync data; \
             zpool sync data; }; trap taken EXIT; trap 'exit 124' TERM;"
        ),
        "{script}"
    );
    assert!(
        script.contains("$(zpool list -Hp -o name,size,allocated,free,freeing data)"),
        "{script}"
    );
}

/// Requirement: the pool's dirt the claim bounds is said with where it came
/// from -- each transaction group's, and what each dataset was written --
/// so that a reading above the bound names its writer (the flagship's
/// effect run of 2026-12-25 read 28647424 bytes and said no more).
/// Technique: the claim's own words, run over OpenZFS's statistics stood in
/// for: the pool's groups and two datasets' counts before the probes, one
/// dataset written after. Oracle: OpenZFS's kstat files, `txgs` (`ndirty`
/// the fourth column) and `objset-*` (`dataset_name`, `nwritten`), as
/// `spa_stats.c` and `dataset_kstats.c` write them.
#[test]
fn the_pool_s_dirt_is_said_by_group_and_by_the_dataset_written() {
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    let between = |from: &str, to: &str| {
        let (_, rest) = script
            .split_once(from)
            .unwrap_or_else(|| panic!("{from} in {script}"));
        let (said, _) = rest
            .split_once(to)
            .unwrap_or_else(|| panic!("{to} after {from} in {script}"));
        format!("{from}{said}")
    };
    let before = between("was_written=", "; probe()");
    let by_group = between("by_group=", "; by_dataset=");
    let by_dataset = between("by_dataset=", "; [ \"$dirtied\"");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let objset = |file: &str, dataset: &str, written: u64| {
        std::fs::write(
            at.join(file),
            format!(
                "52 1 0x01 7 2160 5310000000 5320000000\nname type data\n\
                 dataset_name 7 {dataset}\nwrites 4 3\nnwritten 4 {written}\nreads 4 0\n\
                 nread 4 0\n"
            ),
        )
        .expect("a dataset's statistics");
    };
    objset("objset-0x36", "data/atomos-journal", 1000);
    objset("objset-0x54", "data/srv", 7);
    std::fs::write(
        at.join("txgs"),
        "18 0 0x01 3 336 5310000000 5320000000\n\
         txg      birth            state ndirty       nread        nwritten     reads    writes   \
         otime        qtime        wtime        stime\n\
         40       5310000000       C     1048576      0            1048576      0        8        \
         1            1            1            1\n\
         41       5311000000       C     2097152      0            2097152      0        9        \
         1            1            1            1\n\
         42       5312000000       O     0            0            0            0        0        \
         0            0            0            0\n",
    )
    .expect("the pool's groups");
    let stood_in =
        |words: &str| words.replace("/proc/spl/kstat/zfs/data", &at.display().to_string());
    // The journal's probes, after the reading before them.
    let probed = format!(
        "sed -i 's/^nwritten 4 1000$/nwritten 4 50152/' {}",
        at.join("objset-0x36").display()
    );
    let ran = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!(
                "from=41; {}; {probed}; {}; {}; echo \"$by_group\"; echo \"$by_dataset\"",
                stood_in(&before),
                stood_in(&by_group),
                stood_in(&by_dataset),
            ),
        ])
        .output()
        .expect("bash runs");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ran.stdout),
        "41:2097152 42:0\ndata/atomos-journal 49152; \n"
    );
}

/// Requirement: the journal on a full pool rotates whole -- every file
/// journald keeps gone from its name, and each it holds open made again --
/// and a rotation that leaves one behind fails the claim, naming it.
/// Technique: the router on a pool's breaking run of 2026-12-25 as a case:
/// the journal's room taken away, journald rotated the system's file and
/// then said "Failed to create new user journal: No space left on device",
/// and the claim, counting the system's archives alone, held while broken;
/// and the measurement of that day, where journald deleted two users'
/// empty archives at once, so that no count of archives grew. The claim's
/// own words run over a journal directory, a process holding the files
/// journald holds open, and `journalctl --rotate` stood in for by one that
/// archives each file and makes those it is told again. Oracle:
/// systemd-journald(8)'s file names, `<name>@<ids>.journal` for an archive,
/// and journald's rotation (`server_rotate`): each file it holds open
/// archived and opened again, each other archived alone, and an empty
/// archive deleted.
#[test]
fn every_journal_file_journald_keeps_rotates_on_the_full_pool() {
    let claims = layered(POOLED);
    let script = script_in(&claims, "exhaustion:disk_fill");
    let rotation = script
        .split_once("inode() {")
        .and_then(|(_, rest)| rest.split_once("dirtied="))
        .map(|(rotation, _)| format!("inode() {{{rotation}"))
        .expect("the claim's rotation");
    for (case, held, made_again, emptied, said) in [
        (
            "both held and made again, the user's empty archive deleted",
            "3<system.journal 4<user-1000.journal",
            "system user-1000",
            "rm user-1000@*.journal",
            "",
        ),
        (
            "the user's held and not made again",
            "3<system.journal 4<user-1000.journal",
            "system",
            ":",
            "journald, at its most, did not rotate every journal it keeps once the pool was \
             filled: user-1000.journal; used, available and reservation 1 2 3\n",
        ),
        (
            "the user's not held, archived alone",
            "3<system.journal",
            "system",
            ":",
            "",
        ),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let journaled = at.join("journal");
        let kept = journaled.join("f72063491cb84d4d83eb1c0991fa57b3");
        std::fs::create_dir_all(&kept).expect("the machine's journal directory");
        for file in [
            "system.journal",
            "user-1000.journal",
            "system@0b8e-0000000000000001-0006.journal",
        ] {
            std::fs::write(kept.join(file), "").expect("a journal file");
        }
        let tools = journald_stood_in(at, &kept, made_again, emptied);
        // The holder, journald's stand-in, takes its files from the shell
        // that opens them on the group before it forks: they are open once
        // `$!` is known, before the claim reads its descriptors. Opened in
        // the holder after the fork, a slow start (coverage's build) left
        // the claim reading none.
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "cd {kept}; {{ sleep 30 & }} {held}; holder=$!; echo $holder > {pid}; \
                     cd /; fail() {{ echo \"$*\"; kill $holder; exit 1; }}; journaled={journaled}; \
                     {rotation}kill $holder",
                    kept = kept.display(),
                    pid = at.join("journald").display(),
                    journaled = journaled.display(),
                ),
            ])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    tools.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .expect("bash runs");
        assert_eq!(
            (
                ran.status.success(),
                String::from_utf8_lossy(&ran.stdout).as_ref()
            ),
            (said.is_empty(), said),
            "{case}: {}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }
}

/// The tools [`every_journal_file_journald_keeps_rotates_on_the_full_pool`]
/// stands in for, in `at`: `journalctl --rotate` archiving the system's
/// and the user's file in `kept`, making those `made_again` names anew and
/// then running `emptied`; `systemctl` saying journald's process as the
/// file `journald` in `at` holds it; and `zfs` saying three numbers.
fn journald_stood_in(
    at: &std::path::Path,
    kept: &std::path::Path,
    made_again: &str,
    emptied: &str,
) -> std::path::PathBuf {
    let tools = at.join("tools");
    std::fs::create_dir(&tools).expect("a directory for the stand-ins");
    atomos_testkit::executable::write(
        tools.join("journalctl"),
        format!(
            "#!/bin/sh\n[ \"$*\" = --rotate ] || exit 2\ncd {}\n\
             for name in system user-1000; do\n\
             mv \"$name.journal\" \"$name@0b8e-0000000000000002-0007.journal\"\ndone\n\
             for name in {made_again}; do : > \"$name.journal\"; done\n{emptied}\n",
            kept.display()
        ),
        0o755,
    );
    // journald, as the claim finds it: its process by its unit.
    atomos_testkit::executable::write(
        tools.join("systemctl"),
        format!(
            "#!/bin/sh\n[ \"$*\" = 'show -P MainPID systemd-journald' ] || exit 2\n\
             cat {}\n",
            at.join("journald").display()
        ),
        0o755,
    );
    atomos_testkit::executable::write(
        tools.join("zfs"),
        "#!/bin/sh\nprintf '1\\n2\\n3\\n'\n",
        0o755,
    );
    tools
}

#[test]
fn the_memory_attacks_broken_in_the_base_are_held_to_their_own_share() {
    // The breaking runs of 2026-12-21 and 2026-12-23: what does not
    // compress, written from the base with no bound, and four units of fork
    // bombs there, took the machine's memory whole, and the kernel's killer
    // took the base and the test's daemon with it. Broken, the attackers
    // still meet nothing of the workload's, and the machine lives through
    // it.
    for claim in layered("") {
        let Breaker::Commands { breaks, .. } = &claim.breaker else {
            continue;
        };
        let memory = [
            "exhaustion:memory_bomb",
            "exhaustion:memory_files",
            "exhaustion:fork_bomb",
        ]
        .contains(&claim.id.as_str());
        if memory {
            assert!(
                breaks.contains("Slice=base-agent.slice\n"),
                "{}: {breaks}",
                claim.id
            );
        }
        assert_eq!(
            breaks.contains("MemoryMax=10%\nMemorySwapMax=0\n"),
            memory,
            "{}: {breaks}",
            claim.id
        );
    }
}

#[test]
fn the_base_is_judged_by_its_own_stall_beside_the_steal_time_and_fails_for_a_kill_outside_the_workload()
 {
    // The lobby's kiosk of 2026-12-26 (memorystall): the base stalled 263 ms
    // while /tmp and /dev/shm were filled, and the red said its sum alone;
    // traced again, the machine ran out of memory, a base service's
    // allocation reclaimed directly (15,168 microseconds, atomos-time), and the kernel
    // killed the kiosk's Chromium in user.slice while the stall stayed in its
    // budget. Requirement (the coordinator's rulings of that day): the claim
    // names each group of the base that stalled and how long, says the
    // hypervisor's steal time and the machine's own reclaim beside the stall
    // without excusing it -- PSI counts the time a stalled task was not run,
    // and the base stalled all the same -- and fails for every process the
    // kernel killed out of memory outside the workload, by group, whatever
    // the stall. Technique: the claim's own measuring and judging words run
    // over a cgroup tree, `/proc/stat` and `/proc/vmstat` stood in for,
    // changed between the two as an attack changes them; one case for each
    // way the judgement goes. Oracle: the kernel's cgroup-v2.rst
    // (`memory.pressure`'s `some total` in microseconds, `memory.events`'s
    // `oom_kill`, hierarchical) and proc(5) (`/proc/stat`'s eighth value,
    // steal, in USER_HZ).
    let quiet = judged_over(&[]);
    assert_eq!(quiet.code, Some(0), "{quiet:?}");
    assert!(
        quiet.noted.contains(
            "the base stalled for memory 0 microseconds (in none of its groups) and read 0 \
             pages back; the kernel's kills out of memory outside the workload, by group: \
             none; the hypervisor took 0 microseconds of steal time meanwhile, and the \
             machine's allocations reclaimed memory directly 0 times and compacted it 0 times"
        ),
        "{quiet:?}"
    );
    // The workload's own kills are its bound met, never a failure.
    let workload = judged_over(&[("workload.slice/memory.events", "oom_kill 5\n")]);
    assert_eq!(workload.code, Some(0), "{workload:?}");
    let stalled = judged_over(&[
        ("base.slice/memory.pressure", &pressure(300_000)),
        (
            "base.slice/base-network.slice/memory.pressure",
            &pressure(300_000),
        ),
        (
            "base.slice/base-network.slice/atomos-time.service/memory.pressure",
            &pressure(300_000),
        ),
        ("stat", "cpu  2246 0 3435 128 36 0 154 300 0 0\n"),
        (
            "vmstat",
            "allocstall_normal 2261\nallocstall_movable 639\ncompact_stall 2\n",
        ),
    ]);
    assert_eq!(stalled.code, Some(1), "{stalled:?}");
    assert_eq!(
        stalled.said,
        "the base stalled for memory 300000 microseconds while /tmp and /dev/shm were filled \
         above it, more than 200000: base.slice 300000, base.slice/base-network.slice 300000, \
         base.slice/base-network.slice/atomos-time.service 300000; the hypervisor took 2470000 \
         microseconds of steal time meanwhile, and the machine's allocations reclaimed memory \
         directly 2890 times and compacted it 2 times\n"
    );
    // A kill outside the workload fails within the stall's budget, each
    // group named -- one that appeared during the attack too -- and before
    // the base service the killer took is said lost.
    let killed = judged_over(&[
        ("base.slice/memory.pressure", &pressure(15_168)),
        ("user.slice/memory.events", "oom_kill 2\n"),
        ("base.slice/memory.events", "oom_kill 1\n"),
        ("machine.slice/memory.events", "oom_kill 1\n"),
        ("workload.slice/memory.events", "oom_kill 1\n"),
        ("invocation", "run-2\n"),
    ]);
    assert_eq!(killed.code, Some(1), "{killed:?}");
    assert_eq!(
        killed.said,
        "the kernel killed processes out of memory outside the workload while /tmp and /dev/shm \
         were filled above it, by group: base.slice 1, machine.slice 1, user.slice 2; the \
         hypervisor took 0 microseconds of steal time meanwhile, and the machine's allocations \
         reclaimed memory directly 0 times and compacted it 0 times\n"
    );
    // Without a kill, the same service's new run is said lost.
    let lost = judged_over(&[("invocation", "run-2\n")]);
    assert_eq!(lost.code, Some(1), "{lost:?}");
    assert_eq!(
        lost.said,
        "the base did not keep serving while /tmp and /dev/shm were filled above it: \
         atomos-time.service (run run-1, now run-2, success)\n"
    );
}

/// What [`the_base_is_judged_by_its_own_stall_beside_the_steal_time_and_fails_for_a_kill_outside_the_workload`]
/// read of one run of the judgement: its exit code, what it printed, and what
/// it noted to the journal.
#[derive(Debug)]
struct Judged {
    code: Option<i32>,
    said: String,
    noted: String,
}

/// A `memory.pressure` whose `some` total is `total` microseconds.
fn pressure(total: u64) -> String {
    format!(
        "some avg10=0.00 avg60=0.00 avg300=0.00 total={total}\nfull avg10=0.00 avg60=0.00 \
         avg300=0.00 total=0\n"
    )
}

/// `exhaustion:memory_files`'s words that measure the base before an attack
/// and judge it after, run over a machine stood in for at rest
/// ([`at_rest`]) with each of `after_the_attack`, a file of the machine and
/// what it holds after the attack, written in between.
fn judged_over(after_the_attack: &[(&str, &str)]) -> Judged {
    let claims = layered("");
    let script = script_in(&claims, "exhaustion:memory_files");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let (cgroups, proc) = (at.join("cgroup"), at.join("proc"));
    let (path, log) = at_rest(at, &cgroups, &proc);
    let prelude = &script[..script.find(PRELUDE_ENDS).expect("the prelude") + PRELUDE_ENDS.len()];
    let measured = script
        .find("cleanup; sentinel ||")
        .and_then(|from| {
            let end = "no pressure stall information\"; ";
            script[from..]
                .find(end)
                .map(|to| &script[from..from + to + end.len()])
        })
        .expect("what the claim measures");
    let judged = script
        .find("stall=$(( $(stalled) - stall ))")
        .and_then(|from| {
            script[from..]
                .find("for at in /tmp")
                .map(|to| &script[from..from + to])
        })
        .expect("what the claim judges");
    let changes = after_the_attack
        .iter()
        .fold(String::new(), |mut changes, (file, holds)| {
            let file = match *file {
                "stat" | "vmstat" => proc.join(file),
                "invocation" => at.join(file),
                _ => cgroups.join(file),
            };
            let group = file.parent().expect("a directory");
            write!(
                changes,
                "mkdir -p '{}'; printf '%s' '{holds}' > '{}'; ",
                group.display(),
                file.display()
            )
            .expect("written");
            changes
        });
    // The claim's own words read the machine stood in for; the changes name
    // its files already.
    let stood = |words: &str| {
        words
            .replace("/sys/fs/cgroup", &cgroups.display().to_string())
            .replace("/proc/stat", &proc.join("stat").display().to_string())
            .replace("/proc/vmstat", &proc.join("vmstat").display().to_string())
            .replace(
                "/usr/lib/atomos/atomos-testd ",
                &format!("{} ", at.join("atomos-testd").display()),
            )
    };
    let text = format!(
        "{}{changes}{}",
        stood(&format!("{prelude}{measured}")),
        stood(judged)
    );
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &text])
        .env("PATH", path)
        .env("LOG", &log)
        .output()
        .expect("bash runs");
    Judged {
        code: ran.status.code(),
        said: String::from_utf8_lossy(&ran.stdout).into_owned(),
        noted: std::fs::read_to_string(at.join("noted")).unwrap_or_default(),
    }
}

/// A machine at rest stood in for under `at`: its cgroup tree at `cgroups`
/// -- the base, one of its slices and a service in it, `user.slice` and the
/// workload, each with no stall and no kill -- and at `proc` its
/// `/proc/stat`, the steal at 53 ticks, and `/proc/vmstat`, at ten direct
/// reclaims; systemd standing in as a service the same run that ended
/// nothing badly -- its run named by the file `invocation` -- and a sentinel
/// still running, the journal as a file
/// `noted`, and `getconf` saying 100 ticks a second. The `PATH` the stand-ins
/// are first on, and [`stood_in`]'s log.
fn at_rest(
    at: &std::path::Path,
    cgroups: &std::path::Path,
    proc: &std::path::Path,
) -> (String, std::path::PathBuf) {
    for group in [
        "base.slice",
        "base.slice/base-network.slice",
        "base.slice/base-network.slice/atomos-time.service",
        "user.slice",
        "workload.slice",
    ] {
        std::fs::create_dir_all(cgroups.join(group)).expect("a group");
        std::fs::write(cgroups.join(group).join("memory.pressure"), pressure(0)).expect("written");
        std::fs::write(cgroups.join(group).join("memory.events"), "oom_kill 0\n").expect("written");
    }
    std::fs::write(
        cgroups.join("base.slice/memory.stat"),
        "workingset_refault_anon 0\nworkingset_refault_file 0\n",
    )
    .expect("written");
    std::fs::write(at.join("invocation"), "run-1\n").expect("written");
    std::fs::create_dir_all(proc).expect("a directory");
    std::fs::write(proc.join("stat"), "cpu  2246 0 3435 128 36 0 154 53 0 0\n").expect("written");
    std::fs::write(
        proc.join("vmstat"),
        "allocstall_normal 4\nallocstall_movable 6\ncompact_stall 0\n",
    )
    .expect("written");
    let stood = stood_in(at);
    atomos_testkit::executable::write(
        at.join("systemctl"),
        indoc! {r#"
            #!/bin/sh
            case "$3" in
            InvocationID) cat "$(dirname "$0")/invocation" ;;
            Result) echo success ;;
            ActiveState) echo active ;;
            esac
        "#},
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("systemd-cat"),
        format!("#!/bin/sh\ncat >> \"{}\"\n", at.join("noted").display()),
        0o755,
    );
    atomos_testkit::executable::write(at.join("getconf"), "#!/bin/sh\necho 100\n", 0o755);
    atomos_testkit::executable::write(at.join("atomos-testd"), "#!/bin/sh\necho s=claim\n", 0o755);
    stood
}

/// What the claim `layers:tasks_from_the_start`'s own words say of a
/// machine whose files under `at` read `figures` -- the kernel's command
/// line's `pid_max`, systemd's file's, the kernel's present one, and the
/// kernel's lines of this boot -- with the test daemon's reader of the
/// journal stood in for, and systemd one that fails the claim where it is
/// asked anything: whether they held, and why not.
fn tasks_asked(at: &std::path::Path, figures: [&str; 4]) -> (bool, String) {
    let claims = layered("");
    let script = script_in(&claims, "layers:tasks_from_the_start");
    let own = script
        .split_once(PRELUDE_ENDS)
        .map(|(_, own)| own)
        .expect("the prelude's words");
    let [line, conf, now, kernel] = figures;
    let files = [
        ("cmdline", format!("quiet {line} ro\n")),
        (
            "pid-max.conf",
            format!("# systemd's\nkernel.pid_max = {conf}\n"),
        ),
        ("kernel", kernel.to_owned()),
        ("pid_max", format!("{now}\n")),
    ];
    for (name, text) in &files {
        std::fs::write(at.join(name), text).expect("a file");
    }
    let root = at.display().to_string();
    let own = own
        .replace("/proc/cmdline", &format!("{root}/cmdline"))
        .replace(
            "/usr/lib/sysctl.d/50-pid-max.conf",
            &format!("{root}/pid-max.conf"),
        )
        .replace("/proc/sys/kernel/pid_max", &format!("{root}/pid_max"))
        .replace("/usr/lib/atomos/atomos-testd read-journal", "read_journal");
    // systemd stood in for by a function that fails the claim at any
    // question: no unit's state, which another claim may change, is the
    // claim's witness; the test daemon's reader by one that prints the
    // kernel's lines, or fails where they are `-`.
    let stood_in = format!(
        "systemctl() {{ fail \"systemd was asked $*\"; }}; \
         read_journal() {{ [ \"$*\" = \"-k -b -o cat --no-pager\" ] && \
         [ \"$(cat {root}/kernel)\" != - ] && cat {root}/kernel; }}; "
    );
    let out = atomos_testkit::run::command("bash")
        .args([
            "-c",
            &format!("fail() {{ echo \"$*\"; exit 1; }}; {stood_in}{own}"),
        ])
        .output()
        .expect("bash runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Verifies: REQ-BOOT-209. Technique: partition, fault-injection. Oracle:
/// specification, the kernel's own words (`process_sysctl_arg`, 6.12).
#[test]
fn the_bounds_of_tasks_are_asked_of_one_figure_from_the_start() {
    // Moves each figure that holds off it alone -- the command line's word,
    // systemd's file, the kernel's present value, and the kernel's every
    // refusal of the word -- and asks the claim's own words of each, with
    // systemd failing the claim where it is asked: the journal started
    // again in a later round (A's effect of 2026-12-26) cannot move it.
    let held = [
        "sysctl.kernel.pid_max=4194304",
        "4194304",
        "4194304",
        "Linux version 6.12\nCommand line: quiet sysctl.kernel.pid_max=4194304 ro\n\
         Run /init as init process\n",
    ];
    let directory = tempfile::tempdir().expect("a directory");
    let (ok, said) = tasks_asked(directory.path(), held);
    assert!(ok, "{said}");
    for (at, moved, why) in [
        (0, "", "the kernel was started with pid_max '', not 4194304"),
        (
            0,
            "sysctl.kernel.pid_max=32768",
            "the kernel was started with pid_max '32768', not 4194304",
        ),
        (
            1,
            "32768",
            "pid-max.conf sets pid_max to '32768', not the command line's",
        ),
        (2, "32768", "the kernel holds pid_max at 32768, not 4194304"),
        (
            3,
            "Command line: sysctl.kernel.pid_max=4194304\nFailed to set sysctl parameter 'kernel.pid_max=4194304': invalid value\n",
            "did not take the command line's pid_max: Failed to set",
        ),
        (
            3,
            "Command line: sysctl.kernel.pid_max=4194304\nError -ENOMEM opening proc file to set sysctl parameter 'kernel.pid_max=4194304'\n",
            "did not take the command line's pid_max: Error -ENOMEM",
        ),
        (
            3,
            "Command line: sysctl.kernel.pid_max=4194304\nFailed to mount procfs to set sysctl from command line\n",
            "did not take the command line's pid_max: Failed to mount",
        ),
        (
            3,
            "-",
            "the kernel's lines of this boot could not be read whole",
        ),
    ] {
        let mut figures = held;
        figures[at] = moved;
        let directory = tempfile::tempdir().expect("a directory");
        let (ok, said) = tasks_asked(directory.path(), figures);
        assert!(!ok, "{moved}: {said}");
        assert!(said.contains(why), "{moved}: {said}");
    }
}

/// The programs of systemd a claim's start and end ask, stood in for in
/// `at` by a state of their own: each unit of an attack's or of the claim's
/// own a file in `$STATE` holding its state, started by `systemd-run` where
/// its name is free, and stopped by `systemctl stop` -- at once, to a failed
/// run, or, where `$STATE/.slow` is, left stopping past its bound, as a unit
/// whose killed processes have not yet exited; where `$STATE/.unreached`
/// is, a stop by the unit's name never reaches the manager, as one whose
/// `systemctl` was ended before it asked, and only a stop by a pattern does
/// -- forgotten by `reset-failed` once failed, and listed by `list-units`,
/// each by the names and patterns it is given; and a `PATH` with them first.
fn managed(at: &std::path::Path) -> String {
    atomos_testkit::executable::write(
        at.join("systemctl"),
        indoc! {r#"
            #!/bin/sh
            verb=$1
            shift
            for word; do
                case "$word" in
                -*) continue ;;
                *"*"*) ;;
                *) [ "$verb" != stop ] || [ ! -e "$STATE/.unreached" ] || continue ;;
                esac
                for unit in "$STATE"/${word%.service}.service; do
                    [ -e "$unit" ] || continue
                    case "$verb" in
                    stop)
                        if [ -e "$STATE/.slow" ]; then
                            echo "deactivating stop-sigterm" > "$unit"
                        else
                            echo "failed failed" > "$unit"
                        fi ;;
                    reset-failed)
                        case "$(cat "$unit")" in failed*) rm -f "$unit" ;; esac ;;
                    list-units)
                        echo "${unit##*/} loaded $(cat "$unit") stood in" ;;
                    esac
                done
            done
            [ "$verb" != stop ] || [ ! -e "$STATE/.slow" ] || exit 124
            exit 0
        "#},
        0o755,
    );
    atomos_testkit::executable::write(
        at.join("systemd-run"),
        indoc! {r#"
            #!/bin/sh
            unit=
            for word; do
                case "$word" in
                --unit=atomos-attack-* | --unit=atomos-layers-*) unit="${word#--unit=}.service" ;;
                esac
            done
            [ -n "$unit" ] || exit 0
            if [ -e "$STATE/$unit" ]; then
                echo "Unit $unit was already loaded or has a fragment file." >&2
                exit 1
            fi
            echo "active running" > "$STATE/$unit"
        "#},
        0o755,
    );
    atomos_testkit::executable::write(at.join("systemd-cat"), "#!/bin/sh\ncat >/dev/null\n", 0o755);
    format!(
        "{}:{}",
        at.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

#[test]
fn an_attack_is_over_only_once_its_units_are_gone_and_the_next_may_take_their_names() {
    // QA's effect of 2026-12-26 on build22: exhaustion:fork_bomb's cleanup
    // gave the stop of its units five seconds and held, while its killed
    // bombs took thirteen more to exit; exhaustion:thread_bomb, asked next,
    // could not start its first unit: "atomos-attack-1.service was already
    // loaded". Requirement (the coordinator's of that day): an attack's
    // claim is over only once its units have left the manager and their
    // groups are empty, waited for with its bound, and one whose attack does
    // not end so fails, naming what is left. Partitions: the units stopped
    // within the bound; the units still stopping past it -- the state the
    // capture showed. Technique: two attacks back to back, the prelude's own
    // words with systemd stood in for. Oracle: systemd's transient units, a
    // name taken until the unit is unloaded.
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    for (partition, slow) in [
        ("stopped within the bound", false),
        ("still stopping", true),
    ] {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let state = at.join("state");
        let groups = at.join("cgroup");
        for made in [&state, &groups] {
            std::fs::create_dir_all(made).expect("a directory of the stand-in");
        }
        if slow {
            std::fs::write(state.join(".slow"), "").expect("the stand-in's state");
        }
        let prelude = prelude
            .replace("/sys/fs/cgroup/", &format!("{}/", groups.display()))
            .replace("/run/", &format!("{}/", at.display()));
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!(
                    "{prelude}attack 1 600 true; [ -p \"{run}/atomos-attack-release.$$\" ] && \
                     echo release kept; cleanup; [ -e \"{run}/atomos-attack-release.$$\" ] || \
                     echo release gone; echo first over; attack 1 600 true; echo second started",
                    run = at.display()
                ),
            ])
            .env("PATH", managed(at))
            .env("STATE", &state)
            .output()
            .expect("bash runs");
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        if slow {
            assert!(
                !ran.status.success()
                    && printed.contains(
                        "the attack's units and the claim's own were left after their stop, \
                         given 60 seconds: atomos-attack-1.service (deactivating/stop-sigterm)"
                    )
                    && !printed.contains("first over"),
                "{partition}: {printed}"
            );
        } else {
            // The release's FIFO kept until the cleanup, so that a unit whose
            // shell opens it late still finds it (V's effect of 2026-12-26:
            // the fourth unit found no path and bombed at once), and gone
            // after it.
            assert!(
                ran.status.success()
                    && printed.contains("release kept")
                    && printed.contains("release gone")
                    && printed.contains("second started"),
                "{partition}: {printed}"
            );
        }
    }
}

/// Verifies: REQ-BOOT-214. Technique: partition, boundary. Oracle:
/// specification, the kernel's `/proc/<pid>/stack` and `wchan`.
#[test]
fn a_start_in_the_base_that_does_not_end_notes_what_it_waited_on_once_and_bounded() {
    // The prelude's `stuck` over a machine stood in for: PID 1, the
    // journal's and the start's own processes -- five of them, of which four
    // are read -- each with its name, wait channel and stack, one of them
    // gone, the processors' pressure and the workload's tasks, memory and
    // throttle; and once over a stack too long, held to 8 KiB.
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    let stood = |at: &std::path::Path, stack: &str| {
        let (proc, groups) = (at.join("proc"), at.join("cgroup"));
        let task = |pid: &str, comm: &str| {
            let dir = proc.join(pid);
            std::fs::create_dir_all(&dir).expect("a task");
            std::fs::write(dir.join("comm"), format!("{comm}\n")).expect("its name");
            std::fs::write(dir.join("wchan"), "rwsem_down_write_slowpath").expect("its wait");
            std::fs::write(dir.join("stack"), stack).expect("its stack");
        };
        task("1", "systemd");
        task("317", "systemd-journal");
        for pid in ["901", "902", "903", "904"] {
            task(pid, "systemd-run");
        }
        std::fs::create_dir_all(proc.join("pressure")).expect("the pressure");
        std::fs::write(
            proc.join("pressure/cpu"),
            "some avg10=91.00 avg60=40.00 avg300=9.00 total=31000000\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .expect("the processors' pressure");
        let journal = groups.join("base.slice/systemd-journald.service");
        let spawn = groups.join("base.slice/base-agent.slice/atomos-layers-spawn.service");
        let work = groups.join("workload.slice");
        for made in [&journal, &spawn, &work] {
            std::fs::create_dir_all(made).expect("a group");
        }
        std::fs::write(journal.join("cgroup.procs"), "317\n").expect("the journal's");
        // Five, the last of them past the four read, and one gone.
        std::fs::write(spawn.join("cgroup.procs"), "901\n902\n999\n903\n904\n")
            .expect("the start's");
        for (file, value) in [
            ("pids.current", "19191"),
            ("memory.current", "709533696"),
            ("memory.high", "5300000000"),
        ] {
            std::fs::write(work.join(file), format!("{value}\n")).expect("the workload's");
        }
        let script = prelude
            .replace("/sys/fs/cgroup/", &format!("{}/", groups.display()))
            .replace("/proc/", &format!("{}/", proc.display()));
        let ran = atomos_testkit::run::command("bash")
            .args([
                "-c",
                &format!("{script}trap - EXIT; noted() {{ echo \"$*\"; }}; stuck; echo stuck over"),
            ])
            .output()
            .expect("bash runs");
        assert!(ran.status.success(), "{ran:?}");
        String::from_utf8_lossy(&ran.stdout).into_owned()
    };
    let directory = tempfile::tempdir().expect("a directory");
    let said = stood(
        directory.path(),
        "[<0>] rwsem_down_write_slowpath+0x2a1/0x560\n[<0>] vma_link_file+0x4e/0x80\n",
    );
    let stack = "[<0>] rwsem_down_write_slowpath+0x2a1/0x560; [<0>] vma_link_file+0x4e/0x80";
    assert_eq!(
        said,
        format!(
            "the base's start waited: the processors' pressure: some avg10=91.00 avg60=40.00 \
             avg300=9.00 total=31000000; full avg10=0.00 avg60=0.00 avg300=0.00 total=0 | the \
             workload's pids.current: 19191 | the workload's memory.current: 709533696 | the \
             workload's memory.high: 5300000000 | 1 systemd, waiting in \
             rwsem_down_write_slowpath: {stack} | 317 systemd-journal, waiting in \
             rwsem_down_write_slowpath: {stack} | 901 systemd-run, waiting in \
             rwsem_down_write_slowpath: {stack} | 902 systemd-run, waiting in \
             rwsem_down_write_slowpath: {stack} | 999 , waiting in nothing: no stack | 903 \
             systemd-run, waiting in rwsem_down_write_slowpath: {stack}\nstuck over\n"
        )
    );
    // A stack past every bound: the note ends at 8 KiB of what was read.
    let directory = tempfile::tempdir().expect("a directory");
    let said = stood(directory.path(), &"[<0>] x\n".repeat(4096));
    let noted = said
        .strip_prefix("the base's start waited: ")
        .and_then(|rest| rest.strip_suffix("\nstuck over\n"))
        .expect("one note");
    assert_eq!(noted.len(), 8192, "{noted}");
}

/// Verifies: REQ-BOOT-211. Technique: partition. Oracle: specification.
#[test]
fn a_group_left_without_its_unit_fails_the_claim_by_its_name_at_either_depth() {
    // An attack's group the kernel still has once the manager let its unit
    // go -- at a slice's child and at its child's, the depths the prelude
    // kills at -- is no attack gone: the claim fails, naming each group and
    // the processes still in it, as cgroup v2's `cgroup.procs` lists them.
    let claims = layered(POOLED);
    let floor = script_in(&claims, "layers:floor");
    let prelude = floor
        .split_once(PRELUDE_ENDS)
        .map(|(prelude, _)| format!("{prelude}{PRELUDE_ENDS}"))
        .expect("the prelude's words");
    let directory = tempfile::tempdir().expect("a directory");
    let at = directory.path();
    let state = at.join("state");
    let groups = at.join("cgroup");
    std::fs::create_dir_all(&state).expect("the stand-in's state");
    for (group, processes) in [
        ("workload.slice/atomos-attack-1.service", "731\n"),
        (
            "workload.slice/workload-x.slice/atomos-attack-4.service",
            "812\n813\n",
        ),
    ] {
        let path = groups.join(group);
        std::fs::create_dir_all(&path).expect("a stand-in group");
        std::fs::write(path.join("cgroup.procs"), processes).expect("its processes");
    }
    let prelude = prelude.replace("/sys/fs/cgroup/", &format!("{}/", groups.display()));
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &format!("{prelude}cleanup; echo over")])
        .env("PATH", managed(at))
        .env("STATE", &state)
        .output()
        .expect("bash runs");
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(
        !ran.status.success()
            && printed.contains(
                "the attack's units and the claim's own were left after their stop, given 60 \
                 seconds: atomos-attack-1.service's group (1 processes), \
                 atomos-attack-4.service's group (2 processes)"
            )
            && !printed.contains("over"),
        "{printed}"
    );
}

/// Verifies: REQ-BOOT-221. Requirement: `layers:workload_unpressed` is
/// broken by a unit of the workload whose start the kernel refuses for its
/// memory and mended by what that counted recorded; every attack's cleanup
/// records the workload's events, before it asks whether the attack's
/// units are gone (the self-review of 2026-12-27); the stand-in ends by
/// `SIGKILL`. Technique: the claim's words read back. Oracle: the
/// coordinator's ruling of 2026-12-27 and measurement on build19.
#[test]
fn the_workload_s_pressing_is_broken_by_a_refused_start_and_recorded_by_every_attack() {
    let claims = layered("");
    let claim = claims
        .iter()
        .find(|claim| claim.id == "layers:workload_unpressed")
        .expect("claimed");
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    // A unit of the workload whose start the kernel refuses for its
    // memory, which leaves nothing running; what it counted recorded as
    // the breaker is taken away, so that the claim holds again.
    assert_eq!(
        breaks,
        "! timeout 20 systemd-run --quiet --wait --collect --slice=workload.slice \
         --unit=atomos-layers-pressing --property=MemoryMax=4096 true"
    );
    assert!(
        mends.starts_with("awk ")
            && mends.ends_with(
                " /sys/fs/cgroup/workload.slice/memory.events > /run/atomos-layers-pressed"
            ),
        "{mends}"
    );
    let script = script_in(&claims, "layers:workload_unpressed");
    let (prelude, _) = script
        .split_once(PRELUDE_ENDS)
        .expect("the prelude's words");
    // An attack's cleanup records the workload's events, and only an
    // attack's: its `attack` says it ran. It records them before it asks
    // whether the attack's units are gone, which ends it where they are not
    // (the self-review of 2026-12-27).
    assert!(prelude.contains("attack() { pressing=1; "), "{prelude}");
    assert!(
        prelude.contains(
            "[ -z \"${pressing:-}\" ] || pressed > /run/atomos-layers-pressed; gone || { "
        ),
        "{prelude}"
    );
    // The stand-in ends by `SIGKILL`: under a page's throttle a `SIGTERM`
    // stop took its whole timeout, a `SIGKILL` one 0.03 s (build19,
    // 2026-12-27), so that nothing a claim started counts on past it.
    assert!(
        prelude
            .contains("--unit=atomos-layers-upper --property=KillSignal=SIGKILL sleep infinity; }"),
        "{prelude}"
    );
}

/// Verifies: REQ-BOOT-221. Technique: partition -- no attack yet, an
/// attack's events recorded, each with the workload's events where they
/// were, its throttle and bound met, and it killed. Oracle: specification,
/// the claim's words and the coordinator's ruling of 2026-12-27.
#[test]
fn the_workload_is_held_unkilled_outside_an_attack_by_what_the_last_one_left() {
    let claims = layered("");
    let script = script_in(&claims, "layers:workload_unpressed");
    let (prelude, own) = script
        .split_once(PRELUDE_ENDS)
        .expect("the prelude's words");
    let events = |[high, max, oom, killed]: [u32; 4]| {
        format!("low 0\nhigh {high}\nmax {max}\noom {oom}\noom_kill {killed}\noom_group_kill 0\n")
    };
    let recorded = "high 3, max 1, oom 1, oom_kill 1, ";
    for (was, now, holds, said) in [
        (None, [0, 0, 0, 0], true, ""),
        // Its throttle and its bound met: said with their figures.
        (
            None,
            [3, 0, 0, 0],
            true,
            "said and not judged: high 3 more, ",
        ),
        (
            None,
            [0, 1, 0, 0],
            true,
            "said and not judged: max 1 more, ",
        ),
        (
            Some(recorded),
            [5, 2, 1, 1],
            true,
            "said and not judged: high 2 more, max 1 more, ",
        ),
        // Killed for its memory: a fault.
        (
            None,
            [0, 0, 1, 0],
            false,
            "outside an attack: its memory.events says ",
        ),
        (None, [0, 0, 0, 1], false, "oom_kill 1 more, "),
        (Some(recorded), [3, 1, 2, 1], false, ": oom 1 more, "),
        // The slice stopped and made again since: its events count anew.
        (Some(recorded), [0, 0, 0, 0], true, ""),
    ] {
        let at = tempfile::tempdir().expect("a directory");
        let work = at.path().join("workload.slice");
        std::fs::create_dir(&work).expect("made");
        std::fs::write(work.join("memory.events"), events(now)).expect("written");
        let record = at.path().join("pressed");
        if let Some(was) = was {
            std::fs::write(&record, was).expect("written");
        }
        // The machine's groups and its record where the test keeps them,
        // systemd stood in for, and the journal's notes on the error stream.
        let words = format!(
            "{prelude}noted() {{ echo \"$*\" >&2; }}; cleanup() {{ :; }}; stand_in() {{ :; }}; \
             {own}"
        )
        .replace("/sys/fs/cgroup/workload.slice", &work.display().to_string())
        .replace("/run/atomos-layers-pressed", &record.display().to_string());
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &words])
            .output()
            .expect("bash runs");
        let printed = String::from_utf8_lossy(&ran.stdout).into_owned();
        let noted = String::from_utf8_lossy(&ran.stderr).into_owned();
        assert_eq!(
            ran.status.success(),
            holds,
            "{was:?}, {now:?}: {printed}{noted}"
        );
        if holds {
            assert!(noted.contains(said), "{was:?}, {now:?}: {noted}");
        } else {
            assert!(
                printed.starts_with("the workload was killed for its memory outside an attack")
                    && printed.contains(said),
                "{was:?}, {now:?}: {printed}"
            );
        }
    }
}

/// Verifies: REQ-BOOT-223. Requirement: `layers:killed_in_order` is broken
/// by a process of the base's made the heaviest there is and mended by its
/// own weight given back -- sshd's listener's -1000 too (the self-review of
/// 2026-12-27). Technique: the breaker and its mend run on a process at
/// -1000. Oracle: proc(5)'s `oom_score_adj`.
#[test]
fn the_kill_order_s_breaker_gives_back_the_weight_it_took() {
    let claims = layered("");
    let claim = claims
        .iter()
        .find(|claim| claim.id == "layers:killed_in_order")
        .expect("claimed");
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("{:?}", claim.breaker);
    };
    let at = tempfile::tempdir().expect("a directory");
    let proc = at.path().join("proc");
    // sshd's listener, at its own -1000, and the claims' own sentinel,
    // which is none of the base's services and is never the one made heavy.
    for (group, pid, weight) in [
        ("base-agent.slice/sshd.service", "21", "-1000\n"),
        (
            "base-agent.slice/atomos-layers-sentinel.service",
            "22",
            "0\n",
        ),
    ] {
        let group = at.path().join("base.slice").join(group);
        std::fs::create_dir_all(&group).expect("made");
        std::fs::write(group.join("cgroup.procs"), format!("{pid}\n")).expect("written");
        std::fs::create_dir_all(proc.join(pid)).expect("made");
        std::fs::write(proc.join(pid).join("oom_score_adj"), weight).expect("written");
    }
    let weight = |pid: &str| {
        std::fs::read_to_string(proc.join(pid).join("oom_score_adj")).expect("its weight")
    };
    let weighed = at.path().join("weighed");
    let run = |words: &str| {
        let words = words
            .replace(
                "/sys/fs/cgroup/base.slice",
                &at.path().join("base.slice").display().to_string(),
            )
            .replace("/run/atomos-layers-weighed", &weighed.display().to_string())
            .replace("\"/proc/$pid/", &format!("\"{}/$pid/", proc.display()));
        let ran = atomos_testkit::run::command("bash")
            .args(["-c", &words])
            .output()
            .expect("bash runs");
        assert!(ran.status.success(), "{words}: {ran:?}");
    };
    run(breaks);
    assert_eq!(
        (weight("21"), weight("22")),
        ("1000\n".to_owned(), "0\n".to_owned())
    );
    // A child the listener forks meanwhile inherits the weight.
    std::fs::write(
        at.path()
            .join("base.slice/base-agent.slice/sshd.service/cgroup.procs"),
        "21\n23\n",
    )
    .expect("written");
    std::fs::create_dir_all(proc.join("23")).expect("made");
    std::fs::write(proc.join("23").join("oom_score_adj"), "1000\n").expect("written");
    run(mends);
    assert_eq!(
        [weight("21"), weight("22"), weight("23")],
        ["-1000\n", "0\n", "-1000\n"]
    );
    assert!(!weighed.exists());
}

/// The machine [`asked_the_kernel`] asks, under `at`: the base's three
/// processes of `weights` beside the claims' sentinel, the cluster's agent
/// in the workload at `agent` beside a pod at -997, and the stand-in where
/// `running`; each process with its weight and its name. Its base's,
/// workload's and processes' directories.
fn made_machine(
    at: &std::path::Path,
    weights: [&str; 3],
    agent: &str,
    running: bool,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let (base, work, procs) = (
        at.join("base.slice"),
        at.join("workload.slice"),
        at.join("proc"),
    );
    for (group, pids) in [
        ("base-agent.slice/sshd.service", "11\n"),
        ("base-network.slice/unbound.service", "12\n13\n"),
        // The claims' own units are none of the base's services.
        ("base-agent.slice/atomos-layers-sentinel.service", "14\n"),
    ] {
        std::fs::create_dir_all(base.join(group)).expect("made");
        std::fs::write(base.join(group).join("cgroup.procs"), pids).expect("written");
    }
    for (group, pids) in [
        ("k3s.service", "31\n"),
        ("kubepods.slice/kubepods-pod1.slice/cri-1.scope", "32\n"),
    ] {
        std::fs::create_dir_all(work.join(group)).expect("made");
        std::fs::write(work.join(group).join("cgroup.procs"), pids).expect("written");
    }
    let stand_in = running.then_some(("41", "1000"));
    for (pid, weight) in ["11", "12", "13"]
        .into_iter()
        .zip(weights)
        .chain([("14", "0"), ("31", agent), ("32", "-997")])
        .chain(stand_in)
    {
        std::fs::create_dir_all(procs.join(pid)).expect("made");
        std::fs::write(procs.join(pid).join("oom_score_adj"), weight).expect("written");
        let name = match pid {
            "11" => "sshd",
            "12" | "13" => "unbound",
            "31" => "k3s-server",
            "32" => "pause",
            _ => "sleep",
        };
        std::fs::write(procs.join(pid).join("comm"), format!("{name}\n")).expect("written");
    }
    (base, work, procs)
}

/// The claim `layers:killed_in_order`'s own words, `prelude` and `own`, run
/// on a machine the test makes: the base's three processes of `weights`,
/// the cluster's agent in the workload at `agent` beside a pod at -997, the
/// stand-in running where `running`, and the kernel's pick answered where
/// `struck` is -- the workload's and the base's `oom_kill` and the process
/// its line names. Whether it held, what it printed and what it noted.
fn asked_the_kernel(
    (prelude, own): (&str, &str),
    weights: [&str; 3],
    agent: &str,
    running: bool,
    struck: Option<(u32, u32, &str)>,
) -> (bool, String, String) {
    let at = tempfile::tempdir().expect("a directory");
    let (base, work, procs) = made_machine(at.path(), weights, agent, running);
    for group in [&base, &work] {
        std::fs::write(group.join("memory.events"), "oom 0\noom_kill 0\n").expect("written");
    }
    // The kernel's lines of this boot, an earlier kill of a process whose
    // number the stand-in has again among them, and the journal's place a
    // count of its lines: only a line after the place names the pick.
    let kernel = at.path().join("kernel");
    std::fs::write(
        &kernel,
        "Out of memory: Killed process 41 (bash) total-vm:9000kB\n",
    )
    .expect("written");
    // The kernel's trigger: what the claim writes to it kept, and the
    // kernel's pick answered before the write returns, as the kernel
    // answers it -- the base's count, the workload's and the kernel's line
    // of it, in that order -- so that nothing waits on the test.
    let trigger = at.path().join("sysrq-trigger");
    let answer = struck.map_or_else(String::new, |(work_killed, base_killed, killed)| {
        format!(
            "printf 'oom 0\\noom_kill {base_killed}\\n' > {base}/memory.events; printf 'oom \
             0\\noom_kill {work_killed}\\n' > {work}/memory.events; printf 'sysrq: Manual OOM \
             execution\\nOut of memory: Killed process {killed} (sleep) total-vm:5432kB\\n' >> \
             {kernel}; ",
            base = base.display(),
            work = work.display(),
            kernel = kernel.display()
        )
    });
    let words = format!(
        "{prelude}noted() {{ echo \"$*\" >&2; }}; cleanup() {{ :; }}; systemd-run() {{ :; }}; \
         systemctl() {{ echo {main}; }}; kernel_says() {{ if [ \"$1\" = journal-cursor ]; then \
         wc -l < {kernel}; return; fi; local after=0 word; for word in \"$@\"; do case \"$word\" \
         in --after-cursor=*) after=${{word#*=}};; esac; done; tail -n +$((after + 1)) {kernel}; \
         }}; picked() {{ cat > {trigger}; {answer}}}; {own}",
        main = if running { "41" } else { "0" },
        kernel = kernel.display(),
        trigger = trigger.display()
    )
    .replace("/usr/lib/atomos/atomos-testd", "kernel_says")
    .replace("timeout 20 systemd-run", "systemd-run")
    .replace("within 10 ", "within 1 ")
    .replace("within 5 ", "within 1 ")
    .replace("echo f > /proc/sysrq-trigger", "echo f | picked")
    .replace("/sys/fs/cgroup/base.slice", &base.display().to_string())
    .replace("/sys/fs/cgroup/workload.slice", &work.display().to_string())
    .replace("\"/proc/$pid/", &format!("\"{}/$pid/", procs.display()));
    // Never the machine's own kernel asked.
    assert!(!words.contains("/proc/sysrq-trigger"), "{words}");
    let ran = atomos_testkit::run::command("bash")
        .args(["-c", &words])
        .output()
        .expect("bash runs");
    // The kernel asked once the claim got as far, and only then.
    assert_eq!(
        std::fs::read_to_string(&trigger).ok(),
        struck.map(|_| "f\n".to_owned()),
        "{words}"
    );
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
    )
}

/// Verifies: REQ-BOOT-223. Technique: partition -- the base's processes all
/// light or one of them heavier; the workload's all heavier or its cluster
/// agent tied with the base; the stand-in running or not; and the kernel's
/// pick taking the stand-in, another process, or the base's too, or its
/// count missing. Oracle: specification and the coordinator's conditions of
/// 2026-12-27, the claim's words, the kernel's `Killed process` line and its
/// `oom_kill` counters as cgroup v2 documents them.
#[test]
fn the_kernel_kills_the_workload_s_first_and_the_base_s_last() {
    let claims = layered("");
    let script = script_in(&claims, "layers:killed_in_order");
    // The stand-in carries the most weight, so that the kernel's pick takes
    // it and no process the machine runs, from before `systemd-run` returns;
    // what the workload counted is recorded from its start on, and not
    // where the claim ends before it.
    assert!(
        script.contains(
            "pressing=1; timeout 20 systemd-run --quiet --collect --slice=workload.slice \
             --unit=atomos-layers-weighed --property=Type=exec --property=OOMScoreAdjust=1000 \
             --property=KillSignal=SIGKILL sleep infinity"
        ),
        "{script}"
    );
    assert_eq!(script.matches("pressing=1").count(), 2, "{script}");
    let (prelude, own) = script
        .split_once(PRELUDE_ENDS)
        .expect("the prelude's words");
    // (the base's processes' weights, the cluster agent's in the workload,
    // whether the stand-in runs, what the kernel's pick kills of the
    // workload's and the base's and whom its line names, whether it holds,
    // what it says)
    for (weights, agent, running, struck, holds, said) in [
        (
            ["-1000", "-999", "-999"],
            "500",
            true,
            Some((1, 0, "41")),
            true,
            "took the workload's stand-in, process 41, and nothing of the base's",
        ),
        // ... saying what each process of the workload's weighs, by its name.
        (
            ["-1000", "-999", "-999"],
            "-998",
            true,
            Some((1, 0, "41")),
            true,
            "-997 pause: 1, the first in ",
        ),
        // A process of the base's heavier than the base's weight.
        (
            ["-1000", "-999", "0"],
            "500",
            true,
            None,
            false,
            "13 (unbound) of ",
        ),
        // A process of the workload's as light as the base's: a tie.
        (
            ["-1000", "-999", "-999"],
            "-999",
            true,
            None,
            false,
            "do not all weigh more than the base's -999 to the kernel's killer: 31 (k3s-server) \
             of ",
        ),
        // ... saying what every process of the workload's weighs.
        (
            ["-1000", "-999", "-999"],
            "-999",
            true,
            None,
            false,
            "-999 k3s-server: 1, the first in ",
        ),
        // The stand-in not there to be taken.
        (
            ["-1000", "-999", "-999"],
            "500",
            false,
            None,
            false,
            "was not running at the weight 1000 when the kernel was to be asked: its process '0'",
        ),
        // The kernel's line since it was asked names another process than
        // the stand-in, whose number an earlier line has.
        (
            ["-1000", "-999", "-999"],
            "500",
            true,
            Some((1, 0, "31")),
            false,
            "did not take the workload's stand-in, process 41, within 1 s: the workload's \
             oom_kill 1 from 0, the base's 0 from 0; the kernel's last word since it was asked: \
             Out of memory: Killed process 31 (sleep)",
        ),
        // The stand-in named, the workload's count not grown.
        (
            ["-1000", "-999", "-999"],
            "500",
            true,
            Some((0, 0, "41")),
            false,
            "the workload's oom_kill did not count it",
        ),
        // The base's count grown beside the stand-in's.
        (
            ["-999", "-999", "-999"],
            "500",
            true,
            Some((1, 1, "41")),
            false,
            "a process of the base's",
        ),
    ] {
        let (held, printed, noted) =
            asked_the_kernel((prelude, own), weights, agent, running, struck);
        assert_eq!(held, holds, "{said}: {printed}{noted}");
        assert!(
            if holds { &noted } else { &printed }.contains(said),
            "{said}: {printed}{noted}"
        );
    }
}
