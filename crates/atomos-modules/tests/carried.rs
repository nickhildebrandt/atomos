// SPDX-License-Identifier: Apache-2.0

//! What the firewall's first rules do on a kernel with what a tunnel
//! carries while the tunnel is down (the ruling attack-r7-1, item 5, form
//! (b)): the ruleset of a link's end, as the module writes it, loaded by
//! Debian's `nft`, pinned and laid over the machine's (decision 0077), in
//! network namespaces of a user namespace of the test's own, and datagrams
//! sent by the router and forwarded from its client
//! (`tests/fixtures/filtering/carried.sh`). The rules' text and their
//! place are `tests/firewall.rs`'s; what the ruleset's model makes of them,
//! its `atomos_ruleset` evaluation.

mod common;

use atomos_config::schema::Config;

use common::files::rules;
use common::oracle::{laid_over_then_script, without};

/// Berlin's router of [`common::linked_router`]'s project, whose clients of
/// `lan-ber` are routed out by `uplink-ber` too: what a link carries is then
/// refused by the rule that keeps it to the link, not by the forward
/// chain's policy.
fn linked_and_routed() -> Config {
    let source = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                  timezone: Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: \
                  exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: lan-ber\n    \
                  range: 192.168.10.0/24\n    vlan: 10\n  - name: lan-ham\n    range: \
                  192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    \
                  instances: one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  - name: \
                  ber-ham\n    between: [gw-berlin, gw-hamburg]\n    networks: [lan-ber, \
                  lan-ham]\n";
    let router = |lan: &str, uplink: &str, address: &str| {
        format!(
            "networks:\n  - network: {lan}\n    role: provider\n  - network: {uplink}\n    role: \
             consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nvault:\n  unlock: passphrase\nfirewall:\n  routes:\n    - from: \
             {lan}\n      to: {uplink}\n"
        )
    };
    let files = [
        router("lan-ber", "uplink-ber", "dhcp"),
        router(
            "lan-ham",
            "uplink-ham",
            "198.51.100.20/24\n    gateway: 198.51.100.1",
        ),
    ];
    let mut berlin = common::projects::every(source, &[&files[0], &files[1]])
        .expect("assembled")
        .swap_remove(0);
    // As the build reads it, from where the build that made the key wrote it.
    berlin.links[0].peer.key = Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned());
    berlin
}

/// What `carried.sh` says of `ruleset`, loaded where the router is: by
/// Debian's `nft`, `ip` and `python3`, pinned, laid over the machine's.
fn met(ruleset: &str) -> String {
    let file = tempfile::Builder::new()
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(file.path(), ruleset).expect("a writable temporary directory");
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/filtering/carried.sh"
    );
    let asked = atomos_testkit::run::command("timeout")
        .args([
            "90",
            "unshare",
            "--map-root-user",
            "--net",
            "--mount",
            "sh",
            "-c",
        ])
        .arg(laid_over_then_script())
        .arg(script)
        .arg(file.path())
        .output()
        .expect("timeout, unshare and sh are installed");
    format!(
        "{}{}",
        String::from_utf8_lossy(&asked.stdout),
        String::from_utf8_lossy(&asked.stderr)
    )
}

/// The lines of `said` that begin with `what`, in order, after it.
fn lines_after<'s>(said: &'s str, what: &str) -> Vec<&'s str> {
    said.lines()
        .filter_map(|line| line.strip_prefix(what))
        .collect()
}

/// Verifies: REQ-NET-847 (attack-r7-1 item 5, form (b), and K5) -- while a
/// link's tunnel is down -- no device of its name, no table or rule of its
/// own -- and a lease's route aims at what it carries, the kernel refuses
/// it on the way out: a datagram the router sends to the other site by
/// its way out is refused to the sender (`EPERM`) and never leaves, one a
/// client sends there is dropped before it is forwarded, each counted by
/// its chain's rule; the internet is reached by both, the client's
/// datagram forwarded. And the breaker: the two rules taken out of the
/// ruleset, both datagrams to the other site leave by the way out in the
/// clear. Technique: scenario with a breaker. Oracle: the kernel, with
/// Debian's `nft`, and what the other end of the wire received.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and unshare and nsenter, and the mechanism stage runs it"]
fn what_a_link_carries_is_refused_on_the_way_out_by_the_kernel_sent_and_forwarded() {
    let written = rules(&common::built_assembled(linked_and_routed()).image);
    let said = met(&written);
    assert_eq!(
        lines_after(&said, "sent "),
        ["192.168.20.5:7: refused", "9.9.9.9:7: delivered"],
        "{said}"
    );
    assert_eq!(
        lines_after(&said, "heard: "),
        ["9.9.9.9:7", "9.9.9.9:9"],
        "{said}"
    );
    assert_eq!(lines_after(&said, "counter forward: "), ["1"], "{said}");
    assert_eq!(lines_after(&said, "counter output: "), ["1"], "{said}");
    // The breaker: what keeps the link's prefixes to it taken out of both
    // chains.
    let broken = without(
        &without(&written, "oifname != \"ber-ham\" counter drop"),
        "\"ber-ham\" } counter drop",
    );
    let leaked = met(&broken);
    assert_eq!(
        lines_after(&leaked, "sent "),
        ["192.168.20.5:7: delivered", "9.9.9.9:7: delivered"],
        "{leaked}"
    );
    assert_eq!(
        lines_after(&leaked, "heard: "),
        ["192.168.20.5:7", "9.9.9.9:7", "192.168.20.5:9", "9.9.9.9:9"],
        "{leaked}"
    );
    assert!(lines_after(&leaked, "counter ").is_empty(), "{leaked}");
}
