// SPDX-License-Identifier: Apache-2.0

//! IPv6 where a machine joins a network somebody else runs, as a client,
//! and nowhere else (A-6, Q-570): the ruleset's text, and what a frame
//! meets in it, asked of nftables and the kernel themselves.
//!
//! The behaviour oracle loads the ruleset in a network namespace of a user
//! namespace of the test's own, where the machine's interface `home` -- and
//! `private`, a network it serves, where one is asked -- is one end of a
//! veth pair whose other end, `wire0` (`wire1`), stays in the same
//! namespace with IPv6 off: frames sent on it with a packet socket arrive
//! on the machine's interface as a neighbour's would, through the ruleset,
//! and what the machine answers is read on it. Nothing of the host is
//! touched. Each answer is checked against its specification -- RFC 4890
//! 4.4, RFC 4861, RFC 3810, RFC 8201, RFC 6890 and A-6's "v4 = v6" -- and
//! each with a breaker: the ruleset without the rule, where the answer
//! turns.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_interface_name::InterfaceName;
use atomos_packet::checksum::{ipv4_pseudo_header, ipv6_pseudo_header};
use atomos_packet::frame::{Network, Transport};
use atomos_packet::{arp, ethernet, icmp, ipv4, ipv6, protocol, tcp};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::net::{self as net, AddressFamily, RecvFlags, SocketAddrLink, SocketType};
use atomos_syscall::time::Timespec;

use common::files::rules;
use common::oracle::without;

/// The project of a machine that joins `home`, somebody else's network the
/// internet is behind (Q-330), narrowed to its range.
const PROJECT: &str = "networks:\n  - name: home\n    internet: outbound\n    range: \
                       192.168.1.0/24\n";

/// [`PROJECT`] and `private`, which [`SERVED`] serves.
const SERVING: &str = "domain: home.arpa\nnetworks:\n  - name: home\n    internet: outbound\n    range: \
                       192.168.1.0/24\n  - name: private\n    vlan: 20\n    range: \
                       192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n";

/// A machine that joins `home` and answers a page on tcp/80 there.
const JOINED: &str = "networks:\n  - network: home\nservices:\n  - name: page\n    package: \
                      nginx\n    command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: \
                      [tcp/80]\n    reachable_from: [home]\n";

/// [`JOINED`], serving `private` beside it.
const SERVED: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: home\n  - network: private\n    role: \
                      provider\nservices:\n  - name: page\n    package: nginx\n    command: \
                      [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [tcp/80]\n    \
                      reachable_from: [home]\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";

/// The ruleset of `machine` in `project`.
fn built_ruleset(project: &str, machine: &str) -> String {
    rules(&common::build_on(
        project,
        machine,
        &common::sandboxes::Recording::default(),
    ))
}

/// [`PROJECT`] with `home` neither narrowed nor behind the internet: an
/// opening there is accepted from any sender on its interface.
fn unnarrowed() -> String {
    PROJECT.replace(
        "  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "  - name: home\n    internet: none\n",
    )
}

/// A desktop session, of which a machine joins links at run time.
const SEATED: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// [`SERVED`] as a router: a route from `private` out to `home`.
fn routed() -> String {
    format!("{SERVED}firewall:\n  routes:\n    - from: private\n      to: home\n")
}

#[test]
fn ipv6_is_taken_on_the_joined_network_alone_and_dropped_elsewhere_before_the_tracker() {
    let written = built_ruleset(SERVING, SERVED);
    for line in [
        "\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop\n",
        "\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t\telements = { \"home\" }\n\t}\n",
        "\t\tip6 saddr :: ip6 daddr != ff02::/16 counter drop\n",
        "\t\tmeta nfproto ipv6 fib saddr . mark . iif oif missing counter drop\n",
    ] {
        assert!(written.contains(line), "{line}\n{written}");
    }
    // The boundary a chain of its own, below the kernel's reassembly of
    // fragments, at -400: before anything else of IPv6's, but the
    // loopback's.
    let boundary = written
        .split("\tchain boundary {")
        .nth(1)
        .and_then(|chain| chain.split("\t}").next())
        .expect("a chain of the boundary");
    let at = |needle: &str| boundary.find(needle).unwrap_or_else(|| panic!("{needle}"));
    assert!(
        boundary.contains("\t\ttype filter hook prerouting priority -500; policy accept;\n"),
        "{boundary}"
    );
    assert!(at("iifname \"lo\" accept") < at("meta nfproto ipv6 iifname"));
    // A router joins nothing: its uplink is a network a route leads to,
    // "outside" (F06), and the set is written empty and constant -- the
    // boundary drops all of IPv6 but the loopback's, and nothing of IPv6's
    // is written past it: no opening, no counting path (REQ-FIREWALL-159).
    let router = built_ruleset(SERVING, &routed());
    for line in [
        "\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop\n",
        "\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t}\n",
    ] {
        assert!(router.contains(line), "{line}\n{router}");
    }
    let past: Vec<&str> = router
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| {
            ["ip6 ", "ipv6", "icmpv6", ".6 "]
                .iter()
                .any(|word| line.contains(word))
        })
        .collect();
    assert_eq!(
        past,
        [
            "\tset ipv6.links {",
            "\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop"
        ],
        "{router}"
    );
    // The same router with a desktop, whose set a link joined at run time
    // may enter, carries IPv6's rules for it.
    let seated = built_ruleset(SERVING, &format!("{}{SEATED}", routed()));
    for line in [
        "\t\tip6 saddr :: ip6 daddr != ff02::/16 counter drop\n",
        "\t\tmeta l4proto icmpv6 counter drop\n",
    ] {
        assert!(seated.contains(line), "{line}\n{seated}");
    }
}

#[test]
fn a_host_takes_rfc_4890_s_essentials_from_the_link_alone_and_counts_the_rest() {
    let written = built_ruleset(PROJECT, JOINED);
    let input = written
        .split("chain input {")
        .nth(1)
        .expect("an input chain");
    for line in [
        "\t\ticmpv6 type nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 accept\t# a \
         router's advertisement (RFC 4890 4.4.1; RFC 4861 6.1.2)\n",
        "\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept\t# \
         neighbour discovery (RFC 4890 4.4.1; RFC 4861 7.1.1, 7.1.2)\n",
        "\t\ticmpv6 type mld-listener-query ip6 hoplimit 1 ip6 saddr fe80::/10 accept\t# a \
         multicast router's query (RFC 4890 4.4.1; RFC 3810 5, 6.2)\n",
        "\t\tmeta l4proto icmpv6 counter drop\n",
    ] {
        assert!(input.contains(line), "{line}\n{input}");
    }
    // After the state check, which accepts the errors of a conversation as
    // related, and before every opening.
    let at = |needle: &str| input.find(needle).unwrap_or_else(|| panic!("{needle}"));
    assert!(at("ct state { established, related } accept") < at("icmpv6 type nd-router-advert"));
    assert!(at("meta l4proto icmpv6 counter drop") < at("tcp dport 80 update @"));
}

#[test]
fn ipv6_bogons_are_the_registry_s_unreachable_space_refused_to_a_global_address() {
    let written = built_ruleset(PROJECT, JOINED);
    assert!(
        written
            .contains("\t\tct state new ip6 saddr @bogons.6 ip6 daddr != @bogons.6 counter drop\n"),
        "{written}"
    );
    let elements = atomos_config::ipv6::bogons().join(", ");
    assert!(
        written.contains(&format!(
            "\tset bogons.6 {{\n\t\ttype ipv6_addr\n\t\tflags constant, interval\n\t\telements = {{ \
             {elements} }}\n\t}}\n"
        )),
        "{written}"
    );
    assert!(elements.contains("2001:db8::/32"), "{elements}");
    assert!(
        elements.starts_with("::-64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff, "),
        "{elements}"
    );
}

/// An opening as the input chain accepts it: its interface, protocol and
/// port.
type Opened = (String, String, String);

/// Every opening a ruleset's input chain accepts over IPv6 (`ipv6`) or
/// over IPv4: an accept of a port on an interface, over IPv6 where it
/// matches an IPv6 source or records its sender in an IPv6 set
/// (`.6.seen`), over IPv4 otherwise.
fn opened(written: &str, ipv6: bool) -> Vec<Opened> {
    let mut out: Vec<Opened> = written
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("iifname \"") && line.contains(" accept\t# "))
        .filter(|line| (line.contains(" ip6 ") || line.contains(".6.seen ")) == ipv6)
        .filter_map(|line| {
            let words: Vec<&str> = line.split(' ').collect();
            let at = words.iter().position(|word| *word == "dport")?;
            Some((
                line.split('"').nth(1)?.to_owned(),
                (*words.get(at.checked_sub(1)?)?).to_owned(),
                (*words.get(at + 1)?).to_owned(),
            ))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The ceilings per sender's address in `written` over IPv6 or IPv4:
/// (interface, protocol, port, rate) of each.
fn guarded(written: &str, ipv6: bool) -> Vec<(String, String, String, String)> {
    let mut out: Vec<_> = written
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("iifname \"") && line.contains(" limit rate over "))
        .filter(|line| line.contains(if ipv6 { "{ ip6 saddr " } else { "{ ip saddr " }))
        .filter_map(|line| {
            let words: Vec<&str> = line.split(' ').collect();
            let at = words.iter().position(|word| *word == "dport")?;
            let rate = line.split(" limit rate over ").nth(1)?.split(" }").next()?;
            Some((
                line.split('"').nth(1)?.to_owned(),
                (*words.get(at.checked_sub(1)?)?).to_owned(),
                (*words.get(at + 1)?).to_owned(),
                rate.to_owned(),
            ))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The ruleset the firewall's ruleset step carries for `config`, as a
/// person is shown it: its openings and its ceilings per sender, what
/// [`opened`] and [`guarded`] read, without building the rest of the
/// image.
fn shown_of(config: &atomos_config::schema::Config) -> String {
    use atomos_modulekit::module::Legacy as _;
    let steps = atomos_modules::firewall::Firewall
        .steps(config, &atomos_modulekit::material::Generated::default())
        .expect("the firewall's steps");
    let declaration = steps
        .iter()
        .find_map(|step| step.inputs.get("declaration"))
        .expect("the ruleset step carries its declaration");
    let mut ruleset = atomos_firewall_interface::file::read(declaration.as_bytes())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .ruleset;
    ruleset.lay_out();
    ruleset.to_string()
}

#[test]
fn ipv6_may_be_on_where_a_machine_joins_a_network_nobody_of_its_project_runs() {
    // Equivalence classes of the predicate over the examples and the
    // fixtures: a network somebody outside the project runs (IPv6 may be
    // on); one this machine runs, one another machine of its project runs
    // -- a single machine's and a class's --, one it routes, one it is
    // reached on from the internet and a provider's session (IPv4 alone,
    // F06).
    let exposed = PROJECT.replace(
        "  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "  - name: home\n    internet: exposed\n",
    );
    let cases: Vec<(&str, atomos_config::schema::Config, &[&str])> = vec![
        ("joined", common::on(PROJECT, JOINED), &["home"]),
        (
            "dialled",
            common::on(
                "networks:\n  - name: line\n    internet: outbound\n",
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: line\n    pppoe:\n      \
                 username: isp-user\n      password: vault:line\n",
            ),
            &[],
        ),
        ("served beside", common::on(SERVING, SERVED), &["home"]),
        ("routed", common::on(SERVING, &routed()), &[]),
        (
            "exposed",
            common::on(
                &exposed,
                &format!(
                    "{}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
                    JOINED.replace(
                        "  - network: home\n",
                        "  - network: home\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\n",
                    )
                ),
            ),
            &[],
        ),
        (
            "the laptop",
            common::assembled("laptop-desktop/kq7zvx.atomos.yaml").0,
            &["home"],
        ),
        (
            "the lobby",
            common::assembled("lobby/kiosk01.atomos.yaml").0,
            &["office"],
        ),
        (
            "the office's gateway",
            common::assembled("office/gw01.atomos.yaml").0,
            &[],
        ),
        (
            "the office's file server",
            common::assembled("office/files.atomos.yaml").0,
            &[],
        ),
        (
            "the studio's router",
            common::assembled("studio/router.atomos.yaml").0,
            &[],
        ),
        (
            "the studio's file server",
            common::assembled("studio/files.atomos.yaml").0,
            &[],
        ),
        (
            "the studio's intranet",
            common::assembled("studio/intranet.atomos.yaml").0,
            &[],
        ),
        (
            "the studio's desk",
            common::assembled("studio/desk.atomos.yaml").0,
            &[],
        ),
    ];
    for (case, config, expected) in cases {
        assert_eq!(atomos_config::ipv6::networks(&config), expected, "{case}");
    }
}

#[test]
fn every_opening_where_ipv6_is_on_is_the_same_opening_over_ipv6_and_none_elsewhere() {
    // Metamorphic over the family (A-6, "v4 = v6"): for every machine, the
    // (network, protocol, port) open over IPv6 are those open over IPv4 on
    // the networks IPv6 may be on, and nothing on any other network --
    // whatever else the machine serves, routes or is reached on.
    let exposed = PROJECT.replace(
        "  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "  - name: home\n    internet: exposed\n",
    );
    let cases: Vec<(String, atomos_config::schema::Config)> = vec![
        ("joined".to_owned(), common::on(PROJECT, JOINED)),
        ("unnarrowed".to_owned(), common::on(&unnarrowed(), JOINED)),
        ("served beside".to_owned(), common::on(SERVING, SERVED)),
        (
            "with ssh".to_owned(),
            common::on(
                SERVING,
                &format!(
                    "{SERVED}users:\n  - name: nick\n    service: false\nssh:\n  \
                     reachable_from: [home, private]\n  users:\n    - user: nick\n      \
                     keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n"
                ),
            ),
        ),
        ("routed".to_owned(), common::on(SERVING, &routed())),
        (
            "exposed".to_owned(),
            common::on(
                &exposed,
                &format!(
                    "{}dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
                    JOINED.replace(
                        "  - network: home\n",
                        "  - network: home\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\n",
                    )
                ),
            ),
        ),
        (
            "the laptop".to_owned(),
            common::assembled("laptop-desktop/kq7zvx.atomos.yaml").0,
        ),
        (
            "the lobby".to_owned(),
            common::assembled("lobby/kiosk01.atomos.yaml").0,
        ),
        (
            "the office's gateway".to_owned(),
            common::assembled("office/gw01.atomos.yaml").0,
        ),
        (
            "the studio's router".to_owned(),
            common::assembled("studio/router.atomos.yaml").0,
        ),
        (
            "the studio's desk".to_owned(),
            common::assembled("studio/desk.atomos.yaml").0,
        ),
        (
            "the office's file server".to_owned(),
            common::assembled("office/files.atomos.yaml").0,
        ),
        (
            "the studio's file server".to_owned(),
            common::assembled("studio/files.atomos.yaml").0,
        ),
        (
            "the studio's intranet".to_owned(),
            common::assembled("studio/intranet.atomos.yaml").0,
        ),
    ];
    let (mut compared, mut counted) = (0, 0);
    for (case, config) in cases {
        let on = atomos_config::ipv6::networks(&config);
        let written = shown_of(&config);
        let over_ipv4: Vec<_> = opened(&written, false)
            .into_iter()
            .filter(|(interface, ..)| on.contains(&interface.as_str()))
            .collect();
        compared += over_ipv4.len();
        assert_eq!(opened(&written, true), over_ipv4, "{case}\n{written}");
        // And each sender counted over IPv6 as over IPv4, at the same rate.
        let written = shown_of(&config);
        let over_ipv4: Vec<_> = guarded(&written, false)
            .into_iter()
            .filter(|(interface, ..)| on.contains(&interface.as_str()))
            .collect();
        counted += over_ipv4.len();
        assert_eq!(guarded(&written, true), over_ipv4, "{case}\n{written}");
    }
    // Openings over both families were compared at all: the laptop's SSH,
    // the page, the lobby's.
    assert!(compared >= 3, "{compared}");
    assert!(counted >= 3, "{counted}");
}

/// Set where the oracle runs inside its namespace: what it is to ask.
const INSIDE: &str = "ATOMOS_IPV6_ORACLE_INSIDE";

/// Where the ruleset the inside loads is.
const RULESET: &str = "ATOMOS_IPV6_ORACLE_RULESET";

/// The machine's hardware address on each of its interfaces, and the
/// neighbour's on the other end.
const MACHINE_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const NEIGHBOUR_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x09];

/// The machine's addresses on `home`: link-local, a global one -- an
/// address of the internet's own, which never leaves the namespace -- and
/// IPv4's in its range.
const MACHINE_LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const MACHINE_GLOBAL: Ipv6Addr = Ipv6Addr::new(0x2a00, 1, 2, 0, 0, 0, 0, 1);
const MACHINE_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

/// The neighbour's: link-local, global on the same /64, unique-local (a
/// bogon to a global address, RFC 4193), and IPv4's in the range and
/// beyond it.
const NEIGHBOUR_LINK: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
const NEIGHBOUR_GLOBAL: Ipv6Addr = Ipv6Addr::new(0x2a00, 1, 2, 0, 0, 0, 0, 9);
const NEIGHBOUR_UNIQUE_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfd00, 9, 0, 0, 0, 0, 0, 9);
const NEIGHBOUR_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 9);
const BEYOND_V4: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
/// The machine's IPv4 address on the served network's wire and the
/// neighbour's there: the marker's alone ([`Wire::settled`]).
const PRIVATE_V4: (Ipv4Addr, Ipv4Addr) =
    (Ipv4Addr::new(192, 168, 2, 1), Ipv4Addr::new(192, 168, 2, 9));

/// What the oracle prints asked `what` of `ruleset`: each line `<what>:
/// <answer>`. Run as the test `test` of this binary inside a user, a
/// network and a mount namespace of its own ([`asked_in_the_namespace`]),
/// where the environment's programs and accounts -- the resolver's, which
/// the ruleset names by `meta skuid` -- are laid over the machine's
/// ([`atomos_testkit::oracle::laid_over`]).
fn asked_in_a_namespace(test: &str, ruleset: &str, what: &str) -> String {
    let file = tempfile::Builder::new()
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(file.path(), ruleset).expect("a writable temporary directory");
    let out = atomos_testkit::run::command("timeout")
        .args([
            "120",
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "--mount",
            "sh",
            "-c",
        ])
        .arg(format!(
            "{}\nexec \"$0\" \"$@\"",
            atomos_testkit::oracle::laid_over()
        ))
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, what)
        .env(RULESET, file.path())
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .expect("timeout, unshare and sh are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{what}: {said}");
    said
}

/// Where the test is its own inside: what [`asked_in_a_namespace`] asked, answered,
/// and the process ended -- `None` outside. Every answer is a whole line,
/// which the standard output, line-buffered, has written before the exit.
fn asked_in_the_namespace() -> Option<()> {
    let what = std::env::var(INSIDE).ok()?;
    let ruleset = std::env::var(RULESET).expect("the ruleset's file");
    if what == "unnamed" {
        loaded_where_no_protocols_file_is(&ruleset);
        std::process::exit(0);
    }
    // One processor for the frames and the markers after them
    // ([`Wire::settled`]): the receive backlog a frame waits in is the one
    // of the processor that sent it.
    let thread = atomos_syscall::thread::gettid().expect("its number");
    let first = *atomos_syscall::process::sched_getaffinity(thread)
        .expect("the processors it may run on")
        .first()
        .expect("one processor at least");
    atomos_syscall::process::sched_setaffinity(thread, &[first]).expect("held to one processor");
    let world = World::made(
        &ruleset,
        matches!(what.as_str(), "boundary" | "unanswerable" | "held"),
    );
    world.ask(&what);
    std::process::exit(0);
}

/// `ruleset` loaded with `/etc` a directory of its own that holds the
/// loader's cache and the name service's configuration and no
/// `/etc/protocols`, as on an image without netbase: what nft said.
#[expect(
    clippy::print_stdout,
    reason = "the oracle's answers, on the standard output the test hands its child in the namespace, which [`asked_in_a_namespace`] reads: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
fn loaded_where_no_protocols_file_is(ruleset: &str) {
    // All of /etc the load needs but the protocols file: the loader's
    // cache, the name service's switch, and the accounts the ruleset names.
    let kept: Vec<(&str, Vec<u8>)> = ["ld.so.cache", "nsswitch.conf", "passwd", "group"]
        .into_iter()
        .filter_map(|name| Some((name, std::fs::read(format!("/etc/{name}")).ok()?)))
        .collect();
    atomos_syscall::mount::mount(
        "tmpfs",
        "/etc",
        "tmpfs",
        atomos_syscall::mount::MountFlags::empty(),
        "mode=0755",
    )
    .expect("a directory of the namespace's own at /etc");
    for (name, bytes) in kept {
        std::fs::write(format!("/etc/{name}"), bytes).expect("written again");
    }
    assert!(
        !std::path::Path::new("/etc/protocols").exists(),
        "a protocols file is found"
    );
    let loaded = atomos_testkit::run::command("nft")
        .args(["--file", ruleset])
        .output()
        .expect("nft is installed");
    println!(
        "loaded: {} {}",
        loaded.status.success(),
        String::from_utf8_lossy(&loaded.stderr).trim()
    );
}

/// `ip` with `arguments`, which has to succeed.
fn ip(arguments: &[&str]) {
    let out = atomos_testkit::run::command("ip")
        .args(arguments)
        .output()
        .expect("ip is installed");
    assert!(
        out.status.success(),
        "ip {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `nft` with `arguments`, which has to succeed.
fn nft(arguments: &[&str]) {
    let out = atomos_testkit::run::command("nft")
        .args(arguments)
        .output()
        .expect("nft is installed");
    assert!(
        out.status.success(),
        "nft {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// How many packets the kernel has handed to a protocol of its own in the
/// namespace, over IPv6 (RFC 4293 `ipSystemStatsInDelivers`).
fn delivered() -> u64 {
    let counted = std::fs::read_to_string("/proc/net/snmp6").expect("the namespace's counters");
    counted
        .lines()
        .find_map(|line| line.strip_prefix("Ip6InDelivers"))
        .and_then(|value| value.trim().parse().ok())
        .expect("a count of deliveries")
}

/// What `ip` prints with `arguments`.
fn ip_said(arguments: &[&str]) -> String {
    let out = atomos_testkit::run::command("ip")
        .args(arguments)
        .output()
        .expect("ip is installed");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A kernel setting of the namespace set.
fn sysctl(path: &str, value: &str) {
    std::fs::write(format!("/proc/sys/{path}"), value)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
}

/// The namespace the machine is: its interfaces, addresses, routes and
/// listeners, and the ruleset loaded -- and the neighbour's end of each
/// wire, a packet socket.
struct World {
    home: Wire,
    private: Option<Wire>,
    /// Kept open for the oracle's length: a port something listens on.
    _listeners: Vec<std::net::TcpListener>,
}

/// The neighbour's end of one wire.
struct Wire {
    socket: OwnedFd,
    index: u32,
    /// The machine's IPv4 address on the wire and the neighbour's, which
    /// the marker of [`Wire::settled`] asks for and from.
    marker: (Ipv4Addr, Ipv4Addr),
}

#[expect(
    clippy::print_stdout,
    reason = "the oracle's answers, on the standard output the test hands its child in the namespace, which [`asked_in_a_namespace`] reads: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
impl World {
    /// The machine as the image's hardening leaves IPv6 -- off on every
    /// interface -- but for `home`, which the Network Manager is to turn it
    /// on for where the network is foreign (M21.28), and `private` as well
    /// where `two_wires` asks: the boundary the firewall holds on its own,
    /// or a second link a prefix is routed through.
    fn made(ruleset: &str, two_wires: bool) -> Self {
        ip(&["link", "set", "lo", "up"]);
        for scope in ["all", "default"] {
            sysctl(&format!("net/ipv6/conf/{scope}/disable_ipv6"), "1");
            sysctl(&format!("net/ipv6/conf/{scope}/addr_gen_mode"), "1");
        }
        let home = Self::wire("home", "wire0", (MACHINE_V4, NEIGHBOUR_V4));
        ip(&["address", "add", "fe80::1/64", "dev", "home", "nodad"]);
        ip(&["address", "add", "2a00:1:2::1/64", "dev", "home", "nodad"]);
        // The unique-local and the IPv4 senders beyond the range are on the
        // link too, so that what turns them away is the ruleset and not
        // the reverse path.
        ip(&["route", "add", "fd00:9::/64", "dev", "home"]);
        ip(&["route", "add", "10.9.9.0/24", "dev", "home"]);
        for (address, family) in [
            ("fe80::9", "-6"),
            ("2a00:1:2::9", "-6"),
            ("fd00:9::9", "-6"),
            ("192.168.1.9", "-4"),
            ("10.9.9.9", "-4"),
        ] {
            ip(&[
                family,
                "neighbour",
                "replace",
                address,
                "lladdr",
                "02:00:00:00:00:09",
                "dev",
                "home",
                "nud",
                "permanent",
            ]);
        }
        let private = two_wires.then(|| {
            let wire = Self::wire("private", "wire1", PRIVATE_V4);
            ip(&["address", "add", "fe80::1/64", "dev", "private", "nodad"]);
            wire
        });
        let listeners = [22, 80]
            .into_iter()
            .map(|port| {
                std::net::TcpListener::bind(("::", port)).expect("a port of the namespace's")
            })
            .collect();
        let loaded = atomos_testkit::run::command("nft")
            .args(["-f", ruleset])
            .output()
            .expect("nft is installed");
        assert!(
            loaded.status.success(),
            "the ruleset: {}",
            String::from_utf8_lossy(&loaded.stderr)
        );
        Self {
            home,
            private,
            _listeners: listeners,
        }
    }

    /// The machine's interface `name`, IPv6 on, and the neighbour's end
    /// `end` of its wire, IPv6 off, with a packet socket on it.
    fn wire(name: &str, end: &str, marker: (Ipv4Addr, Ipv4Addr)) -> Wire {
        ip(&["link", "add", name, "type", "veth", "peer", "name", end]);
        ip(&["link", "set", name, "address", "02:00:00:00:00:01"]);
        ip(&["link", "set", end, "address", "02:00:00:00:00:09"]);
        sysctl(&format!("net/ipv6/conf/{name}/disable_ipv6"), "0");
        sysctl(&format!("net/ipv6/conf/{name}/accept_ra"), "1");
        sysctl(&format!("net/ipv6/conf/{name}/autoconf"), "0");
        ip(&["link", "set", name, "up"]);
        ip(&["link", "set", end, "up"]);
        ip(&["address", "add", &format!("{}/24", marker.0), "dev", name]);
        let socket = net::socket(AddressFamily::PACKET, SocketType::RAW, Some(net::eth::ALL))
            .expect("a packet socket in the namespace");
        let end = InterfaceName::read(end.as_bytes()).expect("the wire's end's name");
        let index = atomos_syscall_process::netdevice::name_to_index(&socket, &end)
            .expect("the wire's end");
        net::bind(&socket, &SocketAddrLink::new(net::eth::ALL, index, [0; 6]))
            .expect("bound to the wire's end");
        Wire {
            socket,
            index,
            marker,
        }
    }

    /// `what`, asked and answered on the standard output.
    fn ask(&self, what: &str) {
        match what {
            "neighbour" => self.neighbour(),
            "duplicate" => self.duplicate(),
            "advertisement" => self.advertisement(),
            "query" => self.query(),
            "inbound" => self.inbound(),
            "opening" => self.opening(),
            "forged" => self.forged(),
            "boundary" => self.boundary(),
            "held" => self.held(),
            "unanswerable" => self.unanswerable(),
            "links" => self.links(),
            "path" => self.path(),
            "fragment" => self.fragment(),
            "unasked" => self.unasked(),
            other => panic!("nothing is asked as {other}"),
        }
    }

    /// A neighbour's solicitation from the link, answered; one with hop limit 254, dropped by the ruleset.
    fn neighbour(&self) {
        let asked = solicitation(NEIGHBOUR_LINK, MACHINE_LINK, 255);
        println!(
            "neighbour: {}",
            self.home.answered(&asked, is_advertisement)
        );
        let before = counted(CATCH_ALL);
        let low = solicitation(NEIGHBOUR_LINK, MACHINE_LINK, 254);
        self.home.send(&low);
        self.home.settled();
        println!(
            "hop limit 254 dropped by the ruleset: {}",
            counted(CATCH_ALL) - before
        );
    }

    /// A neighbour's duplicate address detection, from the unspecified address; and that address to a unicast one, dropped.
    fn duplicate(&self) {
        let asked = solicitation(Ipv6Addr::UNSPECIFIED, MACHINE_LINK, 255);
        println!(
            "duplicate address detection: {}",
            self.home.answered(&asked, is_advertisement)
        );
        // From the unspecified address to anything but the link's
        // own multicast: no node sends that (RFC 4861 7.1.1).
        let needle = "ip6 saddr :: ip6 daddr != ff02::/16 counter";
        let before = counted(needle);
        self.home.send(&ipv6_frame(
            Ipv6Addr::UNSPECIFIED,
            MACHINE_LINK,
            protocol::ICMPV6,
            255,
            &solicitation_message(Ipv6Addr::UNSPECIFIED, MACHINE_LINK, MACHINE_LINK),
        ));
        self.home.settled();
        println!(
            "unspecified source to a unicast address dropped: {}",
            counted(needle) - before
        );
    }

    /// A router's advertisement with hop limit 254, from a global source, and from the link: each one's drop and the default route after it.
    fn advertisement(&self) {
        for (label, source, hop_limit) in [
            ("hop limit 254", NEIGHBOUR_LINK, 254),
            ("global source", NEIGHBOUR_GLOBAL, 255),
            ("on the link", NEIGHBOUR_LINK, 255),
        ] {
            let before = counted(CATCH_ALL);
            self.home.send(&advertisement(source, hop_limit));
            self.home.settled();
            println!(
                "advertisement {label}: dropped {} default {}",
                counted(CATCH_ALL) - before,
                ip_said(&["-6", "route", "show", "default"]).trim()
            );
        }
    }

    /// A multicast router's general query: whether the machine reports its groups.
    ///
    /// And one with hop limit 2 and one from a global source: how many of
    /// each the ruleset dropped.
    fn query(&self) {
        println!(
            "query: {}",
            self.home.answered(&query(NEIGHBOUR_LINK, 1), is_report)
        );
        for (label, source, hop_limit) in [
            ("hop limit 2", NEIGHBOUR_LINK, 2),
            ("global source", NEIGHBOUR_GLOBAL, 1),
        ] {
            let before = counted(CATCH_ALL);
            self.home.send(&query(source, hop_limit));
            self.home.settled();
            println!("query {label}: dropped {}", counted(CATCH_ALL) - before);
        }
    }

    /// A handshake to a port something listens on but nothing opens.
    fn inbound(&self) {
        println!(
            "inbound to a listener: {}",
            self.home.connect6(NEIGHBOUR_GLOBAL, MACHINE_GLOBAL, 22)
        );
    }

    /// A handshake to the page from its network and from beyond it, over both families.
    fn opening(&self) {
        println!(
            "ipv6 from the link: {}",
            self.home.connect6(NEIGHBOUR_LINK, MACHINE_LINK, 80)
        );
        println!(
            "ipv6 from beyond the link: {}",
            self.home.connect6(NEIGHBOUR_GLOBAL, MACHINE_GLOBAL, 80)
        );
        println!(
            "ipv4 from the range: {}",
            self.home.connect4(NEIGHBOUR_V4, MACHINE_V4, 80)
        );
        println!(
            "ipv4 from beyond the range: {}",
            self.home.connect4(BEYOND_V4, MACHINE_V4, 80)
        );
    }

    /// Handshakes from the loopback's, a multicast, a unique-local and a global address.
    ///
    /// Each with what the kernel counted on `home` as a source it refused
    /// before any hook (`Ip6InHdrErrors`, `ip6_rcv_core`): an unanswered
    /// connection alone would not tell its drop from the firewall's.
    fn forged(&self) {
        for (what, source) in [
            ("the loopback's address", Ipv6Addr::LOCALHOST),
            (
                "a multicast address",
                Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 9),
            ),
            ("a unique-local address", NEIGHBOUR_UNIQUE_LOCAL),
            ("a global address", NEIGHBOUR_GLOBAL),
        ] {
            let before = header_errors();
            let answer = self.home.connect6(source, MACHINE_GLOBAL, 80);
            println!(
                "from {what}: {answer}, refused by the kernel {}",
                header_errors() - before
            );
        }
    }

    /// A neighbour's solicitation on the served network's wire and on the joined one's.
    fn boundary(&self) {
        let wire = self.private.as_ref().expect("the served network's wire");
        let asked = solicitation(NEIGHBOUR_LINK, MACHINE_LINK, 255);
        println!(
            "served network: {}",
            wire.answered(&asked, is_advertisement)
        );
        println!(
            "joined network: {}",
            self.home.answered(&asked, is_advertisement)
        );
    }

    /// The first fragment of a handshake, more to come, from the served
    /// network's wire -- outside the set of links -- to an address beyond
    /// the machine, which no chain of its own drops as one to itself: how
    /// many of it the boundary dropped. One where it drops before the
    /// kernel reassembles fragments; none where it comes after, the
    /// fragment held waiting for the rest.
    fn held(&self) {
        let wire = self.private.as_ref().expect("the served network's wire");
        let beyond = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
        let mut segment = tcp_segment(
            NEIGHBOUR_LINK.into(),
            beyond.into(),
            next_port(),
            80,
            (0, 0),
            tcp::SYN,
        );
        // A fragment with more to come carries a multiple of eight bytes
        // (RFC 8200 4.5).
        segment.resize(segment.len().next_multiple_of(8), 0);
        let mut packet = vec![protocol::TCP, 0, 0, MORE_FRAGMENTS];
        packet.extend_from_slice(&u32::from(next_port()).to_be_bytes());
        packet.extend_from_slice(&segment);
        let needle = "iifname != @ipv6.links";
        let before = counted(needle);
        wire.send(&ipv6_frame(
            NEIGHBOUR_LINK,
            beyond,
            ipv6::FRAGMENT,
            64,
            &packet,
        ));
        wire.settled();
        println!(
            "a first fragment from outside the set: dropped {}",
            counted(needle) - before
        );
    }

    /// A handshake to the page from a global source whose prefix this
    /// machine routes through its other link, and a neighbour solicitation
    /// from the unspecified source to its link-local address -- which the
    /// reverse-path lookup lets through, as it lets through duplicate
    /// address detection (`ICMPv6` from the unspecified source to a
    /// link-local destination): how many of each the ruleset dropped, and
    /// how many reached a protocol of the kernel's.
    fn unanswerable(&self) {
        ip(&["-6", "route", "add", "2a00:7::/64", "dev", "private"]);
        let routed = Ipv6Addr::new(0x2a00, 7, 0, 0, 0, 0, 0, 9);
        let handshake = tcp_segment(
            routed.into(),
            MACHINE_GLOBAL.into(),
            next_port(),
            80,
            (0, 0),
            tcp::SYN,
        );
        let unspecified = Ipv6Addr::UNSPECIFIED;
        let solicited = solicitation_message(unspecified, MACHINE_LINK, MACHINE_LINK);
        for (label, needle, frame) in [
            (
                "a source routed through another link",
                "meta nfproto ipv6 fib saddr . mark . iif oif missing counter",
                ipv6_frame(routed, MACHINE_GLOBAL, protocol::TCP, 64, &handshake),
            ),
            (
                "the unspecified source to a unicast address",
                "ip6 saddr :: ip6 daddr != ff02::/16 counter",
                ipv6_frame(unspecified, MACHINE_LINK, protocol::ICMPV6, 255, &solicited),
            ),
        ] {
            let (dropped, reached) = (counted_if(needle), delivered());
            self.home.send(&frame);
            self.home.settled();
            let dropped = match (dropped, counted_if(needle)) {
                (Some(before), Some(after)) => format!("dropped {}, ", after - before),
                _ => String::new(),
            };
            println!("{label}: {dropped}delivered {}", delivered() - reached);
        }
    }

    /// A neighbour's solicitation on `home` with the set of links IPv6 is
    /// taken on as written, with `home` added to it as the firewall's owner
    /// adds a link at run time, and with it taken away again.
    fn links(&self) {
        let asked = solicitation(NEIGHBOUR_LINK, MACHINE_LINK, 255);
        let element = ["inet", "atomos", atomos_config::ipv6::LINKS, "{ \"home\" }"];
        println!(
            "as written: {}",
            self.home.answered(&asked, is_advertisement)
        );
        let added = atomos_testkit::run::command("nft")
            .args([&["add", "element"][..], &element].concat())
            .output()
            .expect("nft is installed");
        if !added.status.success() {
            println!("home added: refused");
            return;
        }
        println!(
            "home added: {}",
            self.home.answered(&asked, is_advertisement)
        );
        nft(&[&["delete", "element"][..], &element].concat());
        println!(
            "home taken away: {}",
            self.home.answered(&asked, is_advertisement)
        );
    }

    /// A Packet Too Big about an established connection: the path MTU after it.
    fn path(&self) {
        println!("path: {}", self.home.path_mtu());
    }

    /// An echo request from the link, and a redirect from the machine's
    /// router to another of the link's for a destination beyond it: what
    /// each is answered with or changes, and how many of them the ruleset
    /// counted as dropped.
    fn unasked(&self) {
        let needle = CATCH_ALL;
        let before = counted_if(needle);
        let echoed = self.home.answered(&echo_request(), is_echo_reply);
        let dropped = |before: Option<u64>| match (before, counted_if(needle)) {
            (Some(before), Some(after)) => format!(", dropped {}", after - before),
            _ => String::new(),
        };
        println!("echo request: {echoed}{}", dropped(before));
        // The machine's way to 2a00:9::/64 is the neighbour; a redirect
        // from it names another router on the link (RFC 4861 8).
        ip(&[
            "-6",
            "route",
            "add",
            "2a00:9::/64",
            "via",
            "fe80::9",
            "dev",
            "home",
        ]);
        let before = counted_if(needle);
        self.home.send(&redirect());
        self.home.settled();
        let via = ip_said(&["-6", "route", "get", "2a00:9::1"]);
        let via = via
            .split_whitespace()
            .skip_while(|word| *word != "via")
            .nth(1)
            .unwrap_or("nobody");
        println!("redirect: via {via}{}", dropped(before));
    }

    /// A handshake to the page whole, and one in a fragment of its own
    /// (an atomic one, RFC 8021): what each is answered with, and how many
    /// the ruleset dropped before reassembly.
    fn fragment(&self) {
        let needle = "exthdr frag exists";
        println!(
            "a handshake whole: {}",
            self.home.connect6(NEIGHBOUR_LINK, MACHINE_LINK, 80)
        );
        let before = counted_if(needle);
        let answer = self
            .home
            .connect6_fragment(NEIGHBOUR_LINK, MACHINE_LINK, 80);
        match (before, counted_if(needle)) {
            (Some(before), Some(after)) => println!(
                "a handshake in a fragment: {answer}, dropped before reassembly {}",
                after - before
            ),
            _ => println!("a handshake in a fragment: {answer}"),
        }
    }
}

/// How many packets the kernel has refused on `home` for their headers --
/// a source no packet from a wire has among them (RFC 4293
/// `ipIfStatsInHdrErrors`).
fn header_errors() -> u64 {
    let counted = std::fs::read_to_string("/proc/net/dev_snmp6/home").expect("home's counters");
    counted
        .lines()
        .find_map(|line| line.strip_prefix("Ip6InHdrErrors"))
        .and_then(|value| value.trim().parse().ok())
        .expect("a count of header errors")
}

#[expect(
    clippy::print_stdout,
    reason = "the oracle's answers, on the standard output the test hands its child in the namespace, which [`asked_in_a_namespace`] reads: a channel handed to a child (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "its test sends frames on a packet socket to the machine's end of a wire, the IPv6 the firewall judges (ci/raw-datagram-senders.tsv)"
)]
impl Wire {
    /// `frame` sent from the neighbour's end, what the machine sent before
    /// it read and passed over: an answer is what comes after.
    fn send(&self, frame: &[u8]) {
        let mut buffer = [0_u8; 2048];
        while net::recv(&self.socket, &mut buffer, RecvFlags::DONTWAIT).is_ok() {}
        net::sendto(
            &self.socket,
            frame,
            &SocketAddrLink::new(net::eth::ALL, self.index, MACHINE_MAC),
        )
        .expect("the frame is sent");
    }

    /// What the machine made of every frame sent before: settled once a
    /// marker sent after them is answered -- an ARP request for its IPv4
    /// address, which no table of the `inet` family sees and the kernel
    /// answers in the same receive path. Frames from one end of a wire, sent
    /// by one thread held to one processor ([`asked_in_the_namespace`]),
    /// wait in that processor's backlog in the order sent, so once the
    /// marker's answer is heard each frame before it has been counted,
    /// dropped or acted on, and a counter that has not moved will not. A
    /// marker unanswered within two seconds fails the test: nothing before
    /// it could be judged.
    fn settled(&self) {
        self.mark();
        assert!(
            self.heard_within(|frame| is_arp_reply(frame, self.marker.0))
                .is_some(),
            "the marker was not answered, so what was sent before it cannot be judged"
        );
    }

    /// The marker of [`Self::settled`] sent, what the machine sent before
    /// left to be read.
    fn mark(&self) {
        net::sendto(
            &self.socket,
            &arp_request(self.marker),
            &SocketAddrLink::new(net::eth::ALL, self.index, [0xff; 6]),
        )
        .expect("the marker is sent");
    }

    /// The first frame the machine sends on this wire that `wanted` takes,
    /// the frames before it passed over: within two seconds, or else before
    /// its answer to a marker sent then ([`Self::settled`]) -- so that a
    /// frame the machine has not answered is one it has taken and not
    /// answered, never one still waiting.
    fn heard(&self, wanted: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        if let Some(frame) = self.heard_within(&wanted) {
            return Some(frame);
        }
        self.mark();
        let mut late = None;
        let marked = self.heard_within(|frame| {
            if late.is_none() && wanted(frame) {
                late = Some(frame.to_vec());
            }
            is_arp_reply(frame, self.marker.0)
        });
        assert!(
            marked.is_some(),
            "the marker was not answered, so what was sent before it cannot be judged"
        );
        late
    }

    /// The first frame the machine sends on this wire within two seconds
    /// that `wanted` takes, the frames before it passed over.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn heard_within(&self, mut wanted: impl FnMut(&[u8]) -> bool) -> Option<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buffer = [0_u8; 2048];
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            // Waited for by poll(2) for what is left of the window, and read
            // without waiting: a socket's own timeout is set nowhere
            // (CONTRIBUTING.md §5d rule 38). A signal ends the wait early,
            // and the turn after it waits again.
            let mut polled = [PollFd::new(&self.socket, PollFlags::IN)];
            if atomos_syscall::event::poll(&mut polled, Some(&Timespec::from(left))).unwrap_or(0)
                == 0
            {
                continue;
            }
            let Ok((length, _)) = net::recv(&self.socket, &mut buffer, RecvFlags::DONTWAIT) else {
                continue;
            };
            let frame = &buffer[..length];
            let from_the_machine = atomos_packet::frame::walk(frame)
                .is_some_and(|walked| walked.source == MACHINE_MAC);
            if from_the_machine && wanted(frame) {
                return Some(frame.to_vec());
            }
        }
        None
    }

    /// Whether the machine answers `frame` with one `wanted` takes.
    fn answered(&self, frame: &[u8], wanted: fn(&[u8]) -> bool) -> &'static str {
        self.send(frame);
        if self.heard(wanted).is_some() {
            "answered"
        } else {
            "unanswered"
        }
    }

    /// A TCP handshake begun over IPv6 from `from` to `to`'s `port`: what
    /// the machine answers it with.
    fn connect6(&self, from: Ipv6Addr, to: Ipv6Addr, port: u16) -> &'static str {
        let source_port = next_port();
        self.send(&ipv6_frame(
            from,
            to,
            protocol::TCP,
            64,
            &tcp_segment(from.into(), to.into(), source_port, port, (0, 0), tcp::SYN),
        ));
        handshake(self.heard(|frame| replies_tcp(frame, from.into(), source_port)))
    }

    /// The same in a fragment of its own: a fragment header, at offset 0,
    /// with no fragment after it (RFC 8200 4.5).
    fn connect6_fragment(&self, from: Ipv6Addr, to: Ipv6Addr, port: u16) -> &'static str {
        let source_port = next_port();
        let mut packet = vec![protocol::TCP, 0, 0, 0];
        packet.extend_from_slice(&u32::from(source_port).to_be_bytes());
        packet.extend_from_slice(&tcp_segment(
            from.into(),
            to.into(),
            source_port,
            port,
            (0, 0),
            tcp::SYN,
        ));
        self.send(&ipv6_frame(from, to, ipv6::FRAGMENT, 64, &packet));
        handshake(self.heard(|frame| replies_tcp(frame, from.into(), source_port)))
    }

    /// The same over IPv4.
    fn connect4(&self, from: Ipv4Addr, to: Ipv4Addr, port: u16) -> &'static str {
        let source_port = next_port();
        let segment = tcp_segment(from.into(), to.into(), source_port, port, (0, 0), tcp::SYN);
        self.send(&ipv4_frame(from, to, &segment));
        handshake(self.heard(|frame| replies_tcp(frame, from.into(), source_port)))
    }

    /// A connection from the neighbour's global address to the page,
    /// established, and then a Packet Too Big of 1,280 bytes from the same
    /// address about the machine's next segment of it (RFC 8201): the path
    /// MTU the machine keeps for the neighbour afterwards.
    fn path_mtu(&self) -> String {
        let (from, to, port, source_port) = (NEIGHBOUR_GLOBAL, MACHINE_GLOBAL, 80, next_port());
        let (a, b) = (IpAddr::V6(from), IpAddr::V6(to));
        self.send(&ipv6_frame(
            from,
            to,
            protocol::TCP,
            64,
            &tcp_segment(a, b, source_port, port, (1000, 0), tcp::SYN),
        ));
        let Some(answer) = self.heard(|frame| replies_tcp(frame, a, source_port)) else {
            return "no handshake".to_owned();
        };
        let (_, answered) = tcp_header(&answer).expect("the handshake's answer, a TCP segment");
        let theirs = answered.sequence;
        self.send(&ipv6_frame(
            from,
            to,
            protocol::TCP,
            64,
            &tcp_segment(
                a,
                b,
                source_port,
                port,
                (1001, theirs.wrapping_add(1)),
                tcp::ACK,
            ),
        ));
        self.settled();
        // The machine's next segment, as it would send it, whole: what the
        // message quotes, which the tracker finds the connection by and
        // TCP the window it is in (RFC 4443 3.2, RFC 5927 4.1).
        let quoted = ipv6_packet(
            to,
            from,
            protocol::TCP,
            64,
            &tcp_segment(
                b,
                a,
                port,
                source_port,
                (theirs.wrapping_add(1), 1001),
                tcp::ACK,
            ),
        );
        self.send(&ipv6_frame(
            from,
            to,
            protocol::ICMPV6,
            64,
            &icmpv6(from, to, (PACKET_TOO_BIG, 1280_u32.to_be_bytes()), &quoted),
        ));
        self.settled();
        let route = ip_said(&["-6", "route", "get", "2a00:1:2::9"]);
        println!("route: {}", route.trim());
        println!(
            "cached: {}",
            ip_said(&["-6", "route", "list", "cache"]).trim()
        );
        println!("dropped by the ruleset: {}", counted(CATCH_ALL));
        route
            .split_whitespace()
            .skip_while(|word| *word != "mtu")
            .nth(1)
            .map_or_else(|| "unchanged".to_owned(), |mtu| format!("mtu {mtu}"))
    }
}

/// What a handshake was answered with.
fn handshake(answer: Option<Vec<u8>>) -> &'static str {
    match answer.map(|frame| tcp_flags(&frame)) {
        Some(flags) if flags & (tcp::SYN | tcp::ACK) == tcp::SYN | tcp::ACK => "connected",
        Some(_) => "reset",
        None => "unanswered",
    }
}

/// The catch-all of `ICMPv6` as the loaded ruleset lists it, its protocol
/// by number ([`counted_if`]).
const CATCH_ALL: &str = "meta l4proto 58 counter";

/// The packets in the loaded ruleset's counter on the line holding
/// `needle`.
fn counted(needle: &str) -> u64 {
    counted_if(needle).unwrap_or_else(|| panic!("no counted line holds {needle}"))
}

/// The same, where a line holds `needle`.
fn counted_if(needle: &str) -> Option<u64> {
    let out = atomos_testkit::run::command("nft")
        // Each protocol by its number: a name would be the host's
        // `/etc/protocols`' to give, or none.
        .args(["--numeric-protocol", "list", "ruleset"])
        .output()
        .expect("nft is installed");
    let listed = String::from_utf8_lossy(&out.stdout);
    let line = listed.lines().find(|line| line.contains(needle))?;
    Some(
        line.split_whitespace()
            .skip_while(|word| *word != "packets")
            .nth(1)
            .and_then(|count| count.parse().ok())
            .unwrap_or_else(|| panic!("no count: {line}")),
    )
}

/// A fragment header's flag that more fragments follow, in its offset's
/// last byte (RFC 8200 4.5).
const MORE_FRAGMENTS: u8 = 1;
/// The `ICMPv6` types the oracle sends and listens for (RFC 4443, RFC
/// 4861, RFC 3810).
const PACKET_TOO_BIG: u8 = 2;
const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
const MULTICAST_LISTENER_QUERY: u8 = 130;
const ROUTER_ADVERTISEMENT: u8 = 134;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;
const REDIRECT: u8 = 137;
const MULTICAST_LISTENER_REPORT: u8 = 143;

/// A TCP segment of no data from `source` to `destination`, written and
/// sealed by `atomos-packet`: a SYN offering a segment of 1,440 bytes (RFC
/// 9293 3.7.1), which a smaller path's Packet Too Big then lowers --
/// without it, TCP assumes the least, and takes no such message as news.
fn tcp_segment(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    port: u16,
    (sequence, acknowledged): (u32, u32),
    flags: u8,
) -> Vec<u8> {
    let offered = flags & tcp::SYN == tcp::SYN;
    let [high, low] = 1440_u16.to_be_bytes();
    let options: &[u8] = if offered {
        &[tcp::MAXIMUM_SEGMENT_SIZE, 4, high, low]
    } else {
        &[]
    };
    let length = tcp::LEAST_HEADER + options.len();
    let pseudo_header = match (source, destination) {
        (IpAddr::V6(source), IpAddr::V6(destination)) => ipv6_pseudo_header(
            source,
            destination,
            protocol::TCP,
            u32::try_from(length).expect("a short segment"),
        ),
        (IpAddr::V4(source), IpAddr::V4(destination)) => ipv4_pseudo_header(
            source,
            destination,
            protocol::TCP,
            u16::try_from(length).expect("a short segment"),
        ),
        _ => panic!("a segment's two addresses are of one family"),
    };
    tcp::Header {
        source_port,
        destination_port: port,
        sequence,
        acknowledgement: acknowledged,
        header_words: if offered { 6 } else { 5 },
        reserved: 0,
        flags,
        window: 0xfaf0,
        checksum: 0,
        urgent: 0,
    }
    .sealed(pseudo_header, options, &[])
    .write(options, &[])
}

/// An `ICMPv6` message of `kind`, the four bytes its type gives a meaning
/// to and `body`, its checksum sealed over IPv6's pseudo-header (RFC 4443
/// 2.3) by `atomos-packet`.
fn icmpv6(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    (kind, rest): (u8, [u8; 4]),
    body: &[u8],
) -> Vec<u8> {
    let length = u32::try_from(icmp::HEADER + body.len()).expect("a short message");
    icmp::Header {
        kind,
        code: 0,
        checksum: 0,
        rest,
    }
    .sealed_over(
        ipv6_pseudo_header(source, destination, protocol::ICMPV6, length),
        body,
    )
    .write(body)
}

/// An IPv6 packet: its header, written by `atomos-packet`, and `payload`.
fn ipv6_packet(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    ipv6::Header {
        version: ipv6::VERSION,
        traffic_class: 0,
        flow_label: 0,
        payload_length: u16::try_from(payload.len()).expect("a short packet"),
        next_header: next,
        hop_limit,
        source,
        destination,
    }
    .write(payload)
}

/// An IPv6 packet in its frame from the neighbour, to the machine's
/// hardware address -- or to the multicast address of its destination
/// where that is multicast (RFC 2464 7).
fn ipv6_frame(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let octets = destination.octets();
    let to = if destination.is_multicast() {
        [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]]
    } else {
        MACHINE_MAC
    };
    ethernet::write(
        to,
        NEIGHBOUR_MAC,
        ethernet::IPV6,
        &ipv6_packet(source, destination, next, hop_limit, payload),
    )
}

/// An IPv4 packet carrying `segment` over TCP, in its frame from the
/// neighbour to the machine.
fn ipv4_frame(source: Ipv4Addr, destination: Ipv4Addr, segment: &[u8]) -> Vec<u8> {
    let header = ipv4::Header::new(source, destination, protocol::TCP, segment.len())
        .expect("a short packet");
    ethernet::write(
        MACHINE_MAC,
        NEIGHBOUR_MAC,
        ethernet::IPV4,
        &header.write(&[], segment),
    )
}

/// The solicited-node multicast address of `address` (RFC 4291 2.7.1).
fn solicited_node(address: Ipv6Addr) -> Ipv6Addr {
    let octets = address.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(octets[13]),
        u16::from_be_bytes([octets[14], octets[15]]),
    )
}

/// A Neighbor Solicitation for `target`, from `source` with `hop_limit`, to
/// the target's solicited-node group -- with the sender's hardware address
/// but from the unspecified address, which says none (RFC 4861 4.3).
fn solicitation(source: Ipv6Addr, target: Ipv6Addr, hop_limit: u8) -> Vec<u8> {
    let group = solicited_node(target);
    ipv6_frame(
        source,
        group,
        protocol::ICMPV6,
        hop_limit,
        &solicitation_message(source, group, target),
    )
}

/// A Neighbor Solicitation's message for `target`, as `source` sends it to
/// `destination`.
fn solicitation_message(source: Ipv6Addr, destination: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
    let mut body = target.octets().to_vec();
    if !source.is_unspecified() {
        body.extend_from_slice(&[1, 1]);
        body.extend_from_slice(&NEIGHBOUR_MAC);
    }
    icmpv6(source, destination, (NEIGHBOR_SOLICITATION, [0; 4]), &body)
}

/// A Router Advertisement from `source` with `hop_limit`, to every node: a
/// default router for half an hour (RFC 4861 4.2).
fn advertisement(source: Ipv6Addr, hop_limit: u8) -> Vec<u8> {
    let [high, low] = 1800_u16.to_be_bytes();
    let mut body = vec![0; 8];
    body.extend_from_slice(&[1, 1]);
    body.extend_from_slice(&NEIGHBOUR_MAC);
    let every = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    ipv6_frame(
        source,
        every,
        protocol::ICMPV6,
        hop_limit,
        &icmpv6(
            source,
            every,
            (ROUTER_ADVERTISEMENT, [64, 0, high, low]),
            &body,
        ),
    )
}

/// An `MLDv2` general query from the neighbour's link-local address, hop
/// limit 1 and the router alert (RFC 3810 5.1), answering within a second.
fn query(source: Ipv6Addr, hop_limit: u8) -> Vec<u8> {
    let every = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let [high, low] = 1000_u16.to_be_bytes();
    // The hop-by-hop header before it: the router alert of MLD (RFC 2711).
    let mut payload = vec![protocol::ICMPV6, 0, 5, 2, 0, 0, 1, 0];
    payload.extend_from_slice(&icmpv6(
        source,
        every,
        (MULTICAST_LISTENER_QUERY, [high, low, 0, 0]),
        &[0; 20],
    ));
    ipv6_frame(source, every, ipv6::HOP_BY_HOP, hop_limit, &payload)
}

/// The `ICMPv6` message a frame of the machine's carries right after its
/// IPv6 header, or after one hop-by-hop header, read by `atomos-packet`.
fn icmpv6_message(frame: &[u8]) -> Option<icmp::Message<'_>> {
    let Network::Ipv6(packet, transport) = atomos_packet::frame::walk(frame)?.network else {
        return None;
    };
    match transport {
        Transport::Icmp(message) => Some(message),
        Transport::Other(ipv6::HOP_BY_HOP) => {
            let hop_by_hop = ipv6::extension(ipv6::HOP_BY_HOP, packet.payload).ok()?;
            if hop_by_hop.next_header != protocol::ICMPV6 {
                return None;
            }
            icmp::read(packet.payload.get(hop_by_hop.length()..)?).ok()
        }
        _ => None,
    }
}

/// The `ICMPv6` type a frame of the machine's carries ([`icmpv6_message`]).
fn icmpv6_type(frame: &[u8]) -> Option<u8> {
    icmpv6_message(frame).map(|message| message.header.kind)
}

/// An Echo Request from the neighbour's link-local address to the
/// machine's (RFC 4443 4.1).
fn echo_request() -> Vec<u8> {
    ipv6_frame(
        NEIGHBOUR_LINK,
        MACHINE_LINK,
        protocol::ICMPV6,
        64,
        &icmpv6(
            NEIGHBOUR_LINK,
            MACHINE_LINK,
            (ECHO_REQUEST, [0, 1, 0, 1]),
            b"atom",
        ),
    )
}

/// A Redirect from the neighbour, the machine's router to `2a00:9::1`, to
/// the link's `fe80::7` with the hardware address it is at (RFC 4861 4.5).
fn redirect() -> Vec<u8> {
    let mut body = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 7).octets().to_vec();
    body.extend_from_slice(&Ipv6Addr::new(0x2a00, 9, 0, 0, 0, 0, 0, 1).octets());
    body.extend_from_slice(&[2, 1, 0x02, 0, 0, 0, 0, 0x07]);
    ipv6_frame(
        NEIGHBOUR_LINK,
        MACHINE_LINK,
        protocol::ICMPV6,
        255,
        &icmpv6(NEIGHBOUR_LINK, MACHINE_LINK, (REDIRECT, [0; 4]), &body),
    )
}

/// Whether a frame is an Echo Reply.
fn is_echo_reply(frame: &[u8]) -> bool {
    icmpv6_type(frame) == Some(ECHO_REPLY)
}

/// An ARP request from the neighbour's IPv4 address for the machine's,
/// `(machine, neighbour)` (RFC 826), to everyone on the wire.
fn arp_request((machine, neighbour): (Ipv4Addr, Ipv4Addr)) -> Vec<u8> {
    arp::frame(
        ethernet::BROADCAST,
        NEIGHBOUR_MAC,
        &arp::Packet {
            operation: arp::Operation::Request,
            sender_hardware: NEIGHBOUR_MAC,
            sender_address: neighbour,
            target_hardware: [0; 6],
            target_address: machine,
        },
    )
}

/// Whether `frame` is an ARP reply that gives `machine`, the machine's IPv4
/// address.
fn is_arp_reply(frame: &[u8], machine: Ipv4Addr) -> bool {
    matches!(
        atomos_packet::frame::walk(frame).map(|walked| walked.network),
        Some(Network::Arp(packet))
            if packet.operation == arp::Operation::Reply && packet.sender_address == machine
    )
}

/// Whether a frame is a Neighbor Advertisement.
fn is_advertisement(frame: &[u8]) -> bool {
    icmpv6_type(frame) == Some(NEIGHBOR_ADVERTISEMENT)
}

/// Whether a frame is an `MLDv2` report of the groups the machine is in, as
/// it answers a query -- its first record of the current state,
/// `MODE_IS_EXCLUDE` (RFC 3810 5.2.12) -- and not one of the changes it
/// reports unasked as an address comes.
fn is_report(frame: &[u8]) -> bool {
    icmpv6_message(frame).is_some_and(|message| {
        message.header.kind == MULTICAST_LISTENER_REPORT && message.body.first() == Some(&2)
    })
}

/// The destination and the TCP header of a frame that carries a TCP
/// segment over IPv6 or IPv4, read by `atomos-packet`.
fn tcp_header(frame: &[u8]) -> Option<(IpAddr, tcp::Header)> {
    match atomos_packet::frame::walk(frame)?.network {
        Network::Ipv6(packet, Transport::Tcp(segment)) => {
            Some((IpAddr::V6(packet.header.destination), segment.header))
        }
        Network::Ipv4(packet, Transport::Tcp(segment)) => {
            Some((IpAddr::V4(packet.header.destination), segment.header))
        }
        _ => None,
    }
}

/// Whether a frame is a TCP segment to the neighbour's address `to` and
/// its `port`.
fn replies_tcp(frame: &[u8], to: IpAddr, port: u16) -> bool {
    tcp_header(frame)
        .is_some_and(|(destination, header)| destination == to && header.destination_port == port)
}

/// A source port no handshake of the oracle's has used: an answer to an
/// earlier one -- a SYN-ACK sent again after a second -- is never taken for
/// the answer to this.
fn next_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(40_000);
    // Ordering: Relaxed -- a counter alone, which orders nothing else.
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A TCP segment's flags, in an IPv6 frame or an IPv4 one.
fn tcp_flags(frame: &[u8]) -> u8 {
    tcp_header(frame).map_or(0, |(_, header)| header.flags)
}

/// Requirement: the image's ruleset loads on an image that carries no
/// `/etc/protocols` -- netbase's, which atomos's images need not carry --
/// as nft resolves a protocol's name through that file and refuses the
/// whole ruleset where one does not resolve, and the firewall, the network
/// and the boot's completion fail with it. Technique: every ruleset of the
/// test's projects, IPv6 on, on the joined network alone and as a router,
/// loaded with no such file to be found. Oracle: nft itself.
#[test]
#[ignore = "an oracle: needs the pinned nft and unshare, and the mechanism stage runs it"]
fn every_ruleset_loads_where_no_protocols_file_is_found() {
    const TEST: &str = "every_ruleset_loads_where_no_protocols_file_is_found";
    if asked_in_the_namespace().is_some() {
        return;
    }
    for (project, machine) in [
        (PROJECT, JOINED),
        (unnarrowed().as_str(), JOINED),
        (SERVING, SERVED),
        (SERVING, routed().as_str()),
    ] {
        let said = asked_in_a_namespace(TEST, &built_ruleset(project, machine), "unnamed");
        assert!(said.contains("loaded: true"), "{machine}\n{said}");
    }
    // The breaker: the name of `ICMPv6` that only the protocols file
    // gives, which nft refuses there, naming it.
    let named =
        built_ruleset(PROJECT, JOINED).replace("meta l4proto icmpv6", "meta l4proto ipv6-icmp");
    let said = asked_in_a_namespace(TEST, &named, "unnamed");
    assert!(
        said.contains("loaded: false") && said.contains("ipv6-icmp"),
        "{said}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn neighbour_discovery_passes_from_the_link_and_nothing_with_a_lower_hop_limit() {
    const TEST: &str =
        "neighbour_discovery_passes_from_the_link_and_nothing_with_a_lower_hop_limit";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(PROJECT, JOINED);
    let said = asked_in_a_namespace(TEST, &written, "neighbour");
    assert!(said.contains("neighbour: answered"), "{said}");
    assert!(
        said.contains("hop limit 254 dropped by the ruleset: 1"),
        "{said}"
    );
    // Without the essentials, no neighbour is found: no address of the
    // link is reached at all.
    let broken = asked_in_a_namespace(TEST, &without(&written, "nd-neighbor-solicit"), "neighbour");
    assert!(broken.contains("neighbour: unanswered"), "{broken}");
    // Without the hop limit, the firewall takes one from beyond the link
    // (the kernel's own check of RFC 4861 7.1.1 still refuses it, unseen
    // by the counter).
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace(
            "nd-neighbor-advert } ip6 hoplimit 255 ",
            "nd-neighbor-advert } ",
        ),
        "neighbour",
    );
    assert!(
        broken.contains("hop limit 254 dropped by the ruleset: 0"),
        "{broken}"
    );
    // A neighbour's duplicate address detection, from the unspecified
    // address: the machine defends the address it holds (RFC 4862 5.4.3)
    // -- past the strict reverse path, whose lookup lets the unspecified
    // source through -- and nothing else from that address is taken.
    let said = asked_in_a_namespace(TEST, &written, "duplicate");
    assert!(
        said.contains("duplicate address detection: answered"),
        "{said}"
    );
    assert!(
        said.contains("unspecified source to a unicast address dropped: 1"),
        "{said}"
    );
    let broken = asked_in_a_namespace(TEST, &without(&written, "nd-neighbor-solicit"), "duplicate");
    assert!(
        broken.contains("duplicate address detection: unanswered"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_router_s_advertisement_is_taken_from_the_link_alone() {
    const TEST: &str = "a_router_s_advertisement_is_taken_from_the_link_alone";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(PROJECT, JOINED);
    let said = asked_in_a_namespace(TEST, &written, "advertisement");
    assert!(
        said.contains("advertisement hop limit 254: dropped 1 default \n"),
        "{said}"
    );
    assert!(
        said.contains("advertisement global source: dropped 1 default \n"),
        "{said}"
    );
    assert!(
        said.contains("advertisement on the link: dropped 0 default default via fe80::9 dev home"),
        "{said}"
    );
    // Breakers: without the essentials no router is learnt; without the
    // hop limit, the firewall takes one from beyond the link (the kernel's
    // own check of RFC 4861 6.1.2 still refuses it, unseen by the counter).
    let broken = asked_in_a_namespace(
        TEST,
        &without(&written, "nd-router-advert"),
        "advertisement",
    );
    assert!(
        broken.contains("advertisement on the link: dropped 1 default \n"),
        "{broken}"
    );
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace("nd-router-advert ip6 hoplimit 255 ", "nd-router-advert "),
        "advertisement",
    );
    assert!(
        broken.contains("advertisement hop limit 254: dropped 0"),
        "{broken}"
    );
    // Without the link-local source, so it is with one from a global
    // address.
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace(
            "nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 ",
            "nd-router-advert ip6 hoplimit 255 ",
        ),
        "advertisement",
    );
    assert!(
        broken.contains("advertisement global source: dropped 0"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_multicast_router_s_query_is_answered_with_the_groups_slaac_needs() {
    const TEST: &str = "a_multicast_router_s_query_is_answered_with_the_groups_slaac_needs";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(PROJECT, JOINED);
    let said = asked_in_a_namespace(TEST, &written, "query");
    assert!(said.contains("query: answered"), "{said}");
    for line in [
        "query hop limit 2: dropped 1",
        "query global source: dropped 1",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let broken = asked_in_a_namespace(TEST, &without(&written, "mld-listener-query"), "query");
    assert!(broken.contains("query: unanswered"), "{broken}");
    // Without the hop limit, or the link-local source, the firewall takes
    // such a query from beyond the link.
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace("mld-listener-query ip6 hoplimit 1 ", "mld-listener-query "),
        "query",
    );
    assert!(broken.contains("query hop limit 2: dropped 0"), "{broken}");
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace(
            "mld-listener-query ip6 hoplimit 1 ip6 saddr fe80::/10 ",
            "mld-listener-query ip6 hoplimit 1 ",
        ),
        "query",
    );
    assert!(
        broken.contains("query global source: dropped 0"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn nothing_new_comes_in_over_ipv6_but_an_opening() {
    const TEST: &str = "nothing_new_comes_in_over_ipv6_but_an_opening";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(&unnarrowed(), JOINED);
    let said = asked_in_a_namespace(TEST, &written, "inbound");
    assert!(said.contains("inbound to a listener: unanswered"), "{said}");
    // The default deny taken away, the listener answers.
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace(
            "type filter hook input priority filter; policy drop;",
            "type filter hook input priority filter; policy accept;",
        ),
        "inbound",
    );
    assert!(
        broken.contains("inbound to a listener: connected"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn an_opening_is_reached_over_both_families_from_its_network_and_from_nowhere_else() {
    const TEST: &str =
        "an_opening_is_reached_over_both_families_from_its_network_and_from_nowhere_else";
    if asked_in_the_namespace().is_some() {
        return;
    }
    // Metamorphic over the family (A-6): the same pairs, the other family
    // -- the network's own (its range; its link) answered, a sender
    // beyond it not.
    let written = built_ruleset(PROJECT, JOINED);
    let said = asked_in_a_namespace(TEST, &written, "opening");
    for line in [
        "ipv6 from the link: connected",
        "ipv6 from beyond the link: unanswered",
        "ipv4 from the range: connected",
        "ipv4 from beyond the range: unanswered",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    // Without the opening's IPv6 line, the link is refused too.
    let broken = asked_in_a_namespace(TEST, &without(&written, "the same, over IPv6"), "opening");
    assert!(
        broken.contains("ipv6 from the link: unanswered"),
        "{broken}"
    );
    assert!(
        broken.contains("ipv4 from the range: connected"),
        "{broken}"
    );
    // Without its narrowing to the link, a sender beyond it is answered.
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace("ip6 saddr fe80::/10 tcp dport 80", "tcp dport 80"),
        "opening",
    );
    assert!(
        broken.contains("ipv6 from beyond the link: connected"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_forged_or_bogon_source_is_dropped_and_a_global_one_answered() {
    const TEST: &str = "a_forged_or_bogon_source_is_dropped_and_a_global_one_answered";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(&unnarrowed(), JOINED);
    let said = asked_in_a_namespace(TEST, &written, "forged");
    // The loopback's address from a wire and a multicast source are the
    // kernel's to drop, before any hook of the firewall's (RFC 4291 2.5.3,
    // 2.7, `ip6_rcv_core`), counted as header errors -- which is
    // why the ruleset has no rule of its own for them, as it has over IPv4.
    // A bogon is the ruleset's, which the kernel takes, as it takes the
    // global source.
    for line in [
        "from the loopback's address: unanswered, refused by the kernel 1",
        "from a multicast address: unanswered, refused by the kernel 1",
        "from a unique-local address: unanswered, refused by the kernel 0",
        "from a global address: connected, refused by the kernel 0",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let broken = asked_in_a_namespace(TEST, &without(&written, "@bogons.6"), "forged");
    assert!(
        broken.contains("from a unique-local address: connected"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn ipv6_on_a_served_network_s_interface_is_dropped_whatever_its_switch_says() {
    // A security invariant (class S, F06): on a network the machine serves
    // IPv6 is dropped by the ruleset itself, even where the interface's
    // own switch were on -- the boundary does not rest on the Network
    // Manager alone.
    const TEST: &str = "ipv6_on_a_served_network_s_interface_is_dropped_whatever_its_switch_says";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(SERVING, SERVED);
    let said = asked_in_a_namespace(TEST, &written, "boundary");
    assert!(said.contains("served network: unanswered"), "{said}");
    assert!(said.contains("joined network: answered"), "{said}");
    let broken = asked_in_a_namespace(
        TEST,
        &without(&written, "meta nfproto ipv6 iifname"),
        "boundary",
    );
    assert!(broken.contains("served network: answered"), "{broken}");
}

/// The interfaces among `home` and `private` the proof before the version
/// finds IPv6 let in on in `ruleset`, where the plan lets it be on
/// `permitted` alone, and on the links joined at run time where `joined`:
/// those a finding of V6's, the IPv6 boundary, names.
fn proved_open(ruleset: &str, permitted: &[&str], joined: bool) -> Vec<&'static str> {
    use atomos_ruleset::proof::{Error, Essential, Intent, Ipv6, Property, prove};
    let read = atomos_ruleset::rules::read(ruleset).expect("the ruleset reads");
    let intent = Intent {
        interfaces: vec!["home".to_owned(), "private".to_owned()],
        ipv6: Ipv6 {
            interfaces: permitted.iter().map(|name| (*name).to_owned()).collect(),
            joined,
            links: Some(atomos_config::ipv6::LINKS.to_owned()),
            essentials: atomos_config::ipv6::ESSENTIALS
                .iter()
                .map(|essential| Essential {
                    types: essential
                        .types
                        .iter()
                        .map(|name| {
                            atomos_ruleset::rules::icmp::v6(name).expect("a type nft names")
                        })
                        .collect(),
                    hop_limit: essential.hop_limit,
                    link_local_source: essential.link_local_source,
                })
                .collect(),
        },
        ..Intent::default()
    };
    let findings = match prove(&read, &intent, &[]) {
        Ok(_) => Vec::new(),
        Err(Error::Refuted(findings)) => findings,
        Err(error) => panic!("{}", atomos_error::said(&error)),
    };
    ["home", "private"]
        .into_iter()
        .filter(|wire| {
            findings.iter().any(|finding| {
                finding.property == Property::Ipv6
                    && finding.what.starts_with("IPv6 in on ")
                    && finding
                        .what
                        .split(", where")
                        .next()
                        .is_some_and(|on| on.split([' ', ',']).any(|word| word == *wire))
            })
        })
        .collect()
}

/// Verifies: REQ-FIREWALL-159. Technique: boundary, the boundary's chain
/// below the kernel's reassembly of fragments, at -400, and above it at
/// raw. Oracle: the kernel (nft in a namespace, a first fragment with more
/// to come on a link outside the set): below, it is dropped at once and
/// nothing of it is held; above, the reassembly holds it before the
/// boundary sees anything.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_fragment_from_a_link_outside_the_set_is_never_held() {
    const TEST: &str = "a_fragment_from_a_link_outside_the_set_is_never_held";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(SERVING, SERVED);
    let below = "\t\ttype filter hook prerouting priority -500; policy accept;\n";
    assert!(written.contains(below), "{written}");
    let said = asked_in_a_namespace(TEST, &written, "held");
    assert!(
        said.contains("a first fragment from outside the set: dropped 1\n"),
        "{said}"
    );
    let after = written.replace(
        below,
        "\t\ttype filter hook prerouting priority raw; policy accept;\n",
    );
    let broken = asked_in_a_namespace(TEST, &after, "held");
    assert!(
        broken.contains("a first fragment from outside the set: dropped 0\n"),
        "{broken}"
    );
}

/// Verifies: REQ-FIREWALL-159. Technique: differential, the rulesets of a
/// machine that joins `home` and serves `private`, and of the same machine
/// as a router, whose set of links is empty, and their breakers -- the
/// boundary's drop left out, its comparison turned round, a link too many
/// in its set -- each judged by the proof before the version and by the
/// kernel. Oracle: the kernel (nft in a namespace, a neighbour's
/// solicitation on each wire) and the proof agree on every wire the plan
/// lets IPv6 be on none of: the kernel answers there exactly where the
/// proof finds IPv6 let in.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn the_proof_and_the_kernel_agree_where_ipv6_is_let_in() {
    const TEST: &str = "the_proof_and_the_kernel_agree_where_ipv6_is_let_in";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let served = built_ruleset(SERVING, SERVED);
    let links = "\t\telements = { \"home\" }\n";
    assert!(served.contains(links), "{served}");
    // A router that joins no link at run time writes no rule of IPv6's past
    // the boundary (REQ-FIREWALL-159): nothing would answer there, the
    // boundary broken or not. The seated router writes them, its set empty
    // until a link is joined, so a broken boundary shows.
    let router = built_ruleset(SERVING, &format!("{}{SEATED}", routed()));
    let empty = "\tset ipv6.links {\n\t\ttype ifname\n\t}\n";
    assert!(router.contains(empty), "{router}");
    let breakers = |written: &str| {
        [
            ("none", written.to_owned()),
            (
                "the drop left out",
                without(written, "meta nfproto ipv6 iifname"),
            ),
            (
                "the comparison turned round",
                written.replace("iifname != @ipv6.links", "iifname @ipv6.links"),
            ),
        ]
    };
    let mut cases: Vec<(&str, &[&str], &str, String)> = Vec::new();
    for (breaker, ruleset) in breakers(&served) {
        cases.push(("served", &["home"], breaker, ruleset));
    }
    cases.push((
        "served",
        &["home"],
        "a link too many",
        served.replace(links, "\t\telements = { \"home\", \"private\" }\n"),
    ));
    for (breaker, ruleset) in breakers(&router) {
        cases.push(("routed", &[], breaker, ruleset));
    }
    cases.push((
        "routed",
        &[],
        "a link too many",
        router.replace(
            empty,
            "\tset ipv6.links {\n\t\ttype ifname\n\t\telements = { \"home\" }\n\t}\n",
        ),
    ));
    for (machine, permitted, breaker, ruleset) in cases {
        let said = asked_in_a_namespace(TEST, &ruleset, "boundary");
        let mut answered = Vec::new();
        for (wire, line) in [("home", "joined network"), ("private", "served network")] {
            if permitted.contains(&wire) {
                continue;
            }
            if said.contains(&format!("{line}: answered")) {
                answered.push(wire);
            } else {
                assert!(
                    said.contains(&format!("{line}: unanswered")),
                    "{machine}, {breaker}: {said}"
                );
            }
        }
        assert_eq!(
            answered.is_empty(),
            breaker == "none",
            "{machine}, {breaker}: {said}"
        );
        assert_eq!(
            proved_open(&ruleset, permitted, machine == "routed"),
            answered,
            "{machine}, {breaker}: {said}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn an_echo_request_and_a_redirect_from_the_link_are_dropped() {
    // Outside RFC 4890 4.4.1's essentials of a host, each is dropped: no
    // echo where the machine joins a network (Q-255, as over IPv4), and no
    // router's word on another way out -- what the machine's way out is,
    // its router advertises.
    const TEST: &str = "an_echo_request_and_a_redirect_from_the_link_are_dropped";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(PROJECT, JOINED);
    let said = asked_in_a_namespace(TEST, &written, "unasked");
    // The redirect is invalid to the tracker, as no conversation begins
    // with one, and dropped before the catch-all counts it.
    for line in [
        "echo request: unanswered, dropped 1",
        "redirect: via fe80::9, dropped 0",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    // Without the state check's drop, the catch-all holds it.
    let unchecked = without(&written, "ct state invalid drop");
    let broken = asked_in_a_namespace(TEST, &unchecked, "unasked");
    assert!(
        broken.contains("redirect: via fe80::9, dropped 1"),
        "{broken}"
    );
    // And the catch-all accepting too: each is taken.
    let broken = asked_in_a_namespace(
        TEST,
        &unchecked.replace(
            "meta l4proto icmpv6 counter drop",
            "meta l4proto icmpv6 counter accept",
        ),
        "unasked",
    );
    for line in ["echo request: answered", "redirect: via fe80::7"] {
        assert!(broken.contains(line), "{line}\n{broken}");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_fragment_to_the_machine_is_dropped_before_reassembly_where_nothing_needs_one() {
    // On the joined network nothing the machine runs needs a fragment (no
    // UDP service, no TCP port the internet reaches): one is dropped before
    // the kernel holds it for reassembly, over IPv6 as over IPv4.
    const TEST: &str =
        "a_fragment_to_the_machine_is_dropped_before_reassembly_where_nothing_needs_one";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(&unnarrowed(), JOINED);
    let said = asked_in_a_namespace(TEST, &written, "fragment");
    for line in [
        "a handshake whole: connected",
        "a handshake in a fragment: unanswered, dropped before reassembly 1",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let broken = asked_in_a_namespace(TEST, &without(&written, "exthdr frag exists"), "fragment");
    assert!(
        broken.contains("a handshake in a fragment: connected"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_source_the_machine_would_not_answer_there_is_dropped_before_the_tracker() {
    // Over IPv6 as over IPv4: a source whose prefix this machine routes
    // through another link (strict reverse-path filtering), and the
    // unspecified source to anything but the link's multicast (RFC 4861
    // 7.1.1), each dropped and counted, and neither reaches the kernel's
    // protocols; without its rule, each does.
    const TEST: &str = "a_source_the_machine_would_not_answer_there_is_dropped_before_the_tracker";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(&unnarrowed(), JOINED);
    let said = asked_in_a_namespace(TEST, &written, "unanswerable");
    for line in [
        "a source routed through another link: dropped 1, delivered 0",
        "the unspecified source to a unicast address: dropped 1, delivered 0",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let broken = asked_in_a_namespace(
        TEST,
        &without(&written, "meta nfproto ipv6 fib saddr"),
        "unanswerable",
    );
    assert!(
        broken.contains("a source routed through another link: delivered 1"),
        "{broken}"
    );
    let broken = asked_in_a_namespace(TEST, &without(&written, "ip6 saddr :: "), "unanswerable");
    assert!(
        broken.contains("the unspecified source to a unicast address: delivered 1"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn a_link_added_to_the_set_at_run_time_takes_ipv6_and_one_taken_away_drops_it() {
    // Layer U's way in (decision 0245, roadmap M21.19, M21.31): on a router
    // with a desktop, whose networks are IPv4's alone, the set is written
    // empty and IPv6 is dropped everywhere; a link added to it as the
    // firewall's owner adds one takes IPv6 at once, with every rule of
    // IPv6's already there, and one taken away drops it again -- the closed
    // floor. Without a desktop nothing joins a link at run time, and the
    // kernel refuses to change the set at all.
    const TEST: &str = "a_link_added_to_the_set_at_run_time_takes_ipv6_and_one_taken_away_drops_it";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let constant = built_ruleset(SERVING, &routed());
    let said = asked_in_a_namespace(TEST, &constant, "links");
    for line in ["as written: unanswered", "home added: refused"] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let written = built_ruleset(SERVING, &format!("{}{SEATED}", routed()));
    assert!(
        written.contains("\tset ipv6.links {\n\t\ttype ifname\n\t}\n"),
        "{written}"
    );
    let said = asked_in_a_namespace(TEST, &written, "links");
    for line in [
        "as written: unanswered",
        "home added: answered",
        "home taken away: unanswered",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    // With the boundary not asking the set, an element changes nothing.
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace("iifname != @ipv6.links ", ""),
        "links",
    );
    assert!(broken.contains("home added: unanswered"), "{broken}");
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and unshare, and the mechanism stage runs it"]
fn packet_too_big_reaches_an_established_connection() {
    const TEST: &str = "packet_too_big_reaches_an_established_connection";
    if asked_in_the_namespace().is_some() {
        return;
    }
    let written = built_ruleset(&unnarrowed(), JOINED);
    let said = asked_in_a_namespace(TEST, &written, "path");
    assert!(said.contains("path: mtu 1280"), "{said}");
    // Related to the connection, and so accepted by the state check: taken
    // out of it, the message is dropped and the path stays as it was.
    let broken = asked_in_a_namespace(
        TEST,
        &written.replace(
            "ct state { established, related } accept",
            "ct state established accept",
        ),
        "path",
    );
    assert!(broken.contains("path: unchanged"), "{broken}");
}
