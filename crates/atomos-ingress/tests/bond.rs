// SPDX-License-Identifier: Apache-2.0

//! The wait for a bond's cards against the kernel the tests run on: in a
//! user and network namespace of each test's own, where it is root and
//! every link is the namespace's, a bond and two cards -- ends of pairs of
//! virtual wire, as a container has them -- made by `ip`, the oracle of
//! what the kernel holds (rtnetlink(7) and the bond's membership, as `ip`
//! shows it). Each card joins the bond only once the wait has looked and
//! is waiting, one after the other, so the wait is held to end on the
//! announcement of the second and on no earlier look; a card that never
//! joins is named once the wait has waited out its deadline.

use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_ingress::joined::{Links, Member, Rtnetlink, waited};

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_INGRESS_BOND_INSIDE";

/// Where the kernel lists its interfaces: the wait asks it only of a card
/// named by its PCI slot, and these are named by their addresses. sysfs,
/// mounted for the machine's network namespace, shows none of the test's.
const INTERFACES: &str = "/sys/class/net";

/// `ip`, by its full path: `/usr/sbin` is not on every `PATH`.
const IP: &str = "/usr/sbin/ip";

/// Runs `inside` as root of a user and network namespace of its own: the
/// test `name` runs itself again there.
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        // `timeout` ends it within 90 s, past the testkit's strictest bound.
        .timeout(atomos_testkit::timeout::Timeout::Boot)
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// `ip` with `arguments`, which has to succeed: what it printed.
fn ip(arguments: &[&str]) -> String {
    let out = atomos_testkit::run::command(IP)
        .args(arguments)
        .output()
        .expect("ip is installed");
    assert!(
        out.status.success(),
        "ip {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// What `ip` says of the link `name`, in detail, on one line.
fn link(name: &str) -> String {
    ip(&["-o", "-d", "link", "show", "dev", name])
}

/// The word after `word` in `line`.
fn after<'a>(line: &'a str, word: &str) -> &'a str {
    let mut words = line.split_whitespace();
    words
        .by_ref()
        .find(|said| *said == word)
        .unwrap_or_else(|| panic!("no {word} in {line}"));
    words
        .next()
        .unwrap_or_else(|| panic!("nothing after {word} in {line}"))
}

/// A bond `trunk`, down, and two cards for it, `card_a` and `card_b`, each
/// one end of a pair of virtual wire: the bond's index, and the address
/// each card came with -- the socket a binding names it by.
fn cabled() -> (u32, [String; 2]) {
    ip(&[
        "link",
        "add",
        "trunk",
        "type",
        "bond",
        "mode",
        "active-backup",
    ]);
    for card in ["card_a", "card_b"] {
        ip(&[
            "link",
            "add",
            card,
            "type",
            "veth",
            "peer",
            "name",
            &format!("{card}_peer"),
        ]);
    }
    let trunk = link("trunk");
    let bond = trunk
        .split(':')
        .next()
        .and_then(|index| index.trim().parse().ok())
        .unwrap_or_else(|| panic!("no index in {trunk}"));
    let address = |card: &str| after(&link(card), "link/ether").to_owned();
    (bond, [address("card_a"), address("card_b")])
}

/// The kernel's links, which tell `waiting` each time the wait waits.
struct Told {
    kernel: Rtnetlink,
    waiting: mpsc::Sender<()>,
    looks: u32,
}

impl Links for Told {
    type Error = atomos_ingress::joined::Error;

    fn members(&mut self) -> Result<Vec<Member>, Self::Error> {
        self.looks += 1;
        self.kernel.members()
    }

    fn announced(&mut self, until: Instant) -> Result<(), Self::Error> {
        // The cards' thread hears the first two waits; it may have ended
        // by a later one.
        let _ = self.waiting.send(());
        self.kernel.announced(until)
    }
}

/// Verifies: REQ-FIREWALL-214. Technique: state transition. Oracle:
/// rtnetlink(7) and the bond's membership, as `ip` shows it.
#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn a_bond_s_second_card_joining_while_it_is_waited_for_ends_the_wait() {
    namespaced(
        "a_bond_s_second_card_joining_while_it_is_waited_for_ends_the_wait",
        || {
            let (bond, sockets) = cabled();
            let (waiting, waited_for) = mpsc::channel();
            let mut links = Told {
                kernel: Rtnetlink::new().expect("route netlink"),
                waiting,
                looks: 0,
            };
            // Both cards join after the wait began, one after the other:
            // each once the wait has looked, found it missing, and waits.
            let joining = std::thread::spawn(move || {
                for card in ["card_a", "card_b"] {
                    waited_for.recv().expect("the wait waits");
                    ip(&["link", "set", card, "master", "trunk"]);
                }
            });
            let deadline = Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
            let unheld = waited(&sockets, bond, &mut links, Path::new(INTERFACES), deadline)
                .expect("the kernel's links");
            joining.join().expect("the second card joined");
            assert_eq!(unheld, [] as [String; 0]);
            // Looked with neither card the bond's, with the first alone, and
            // after the second's announcement with both.
            assert!(links.looks >= 3, "looked {} times", links.looks);
            assert!(Instant::now() < deadline);
            // The oracle: the kernel holds both cards in the bond, each by
            // the address it came with.
            for (card, socket) in ["card_a", "card_b"].iter().zip(&sockets) {
                let said = link(card);
                assert_eq!(after(&said, "master"), "trunk", "{said}");
                assert_eq!(after(&said, "perm_hwaddr"), socket, "{said}");
            }
        },
    );
}

/// Verifies: REQ-FIREWALL-214. Technique: boundary value. Oracle:
/// rtnetlink(7) and the bond's membership, as `ip` shows it.
#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn a_bond_s_card_that_never_joins_is_named_at_the_deadline() {
    namespaced(
        "a_bond_s_card_that_never_joins_is_named_at_the_deadline",
        || {
            let (bond, sockets) = cabled();
            ip(&["link", "set", "card_a", "master", "trunk"]);
            let (waiting, waits) = mpsc::channel();
            let mut links = Told {
                kernel: Rtnetlink::new().expect("route netlink"),
                waiting,
                looks: 0,
            };
            // A deadline still to come, which the wait waits out: the second
            // card never joins, and its running out is the test's subject.
            let deadline = Instant::now() + Duration::from_millis(200);
            let unheld = waited(&sockets, bond, &mut links, Path::new(INTERFACES), deadline)
                .expect("the kernel's links");
            // Waited to the deadline -- a lower bound, which load only
            // lengthens --, then looked again, and named the card missing.
            assert!(Instant::now() >= deadline);
            assert_eq!(unheld, [sockets[1].clone()]);
            assert!(waits.try_iter().count() >= 1);
            assert!(links.looks >= 2, "looked {} times", links.looks);
            // The oracle: the kernel holds the first card in the bond and
            // the second in none.
            assert_eq!(after(&link("card_a"), "master"), "trunk");
            assert!(!link("card_b").contains(" master "), "{}", link("card_b"));
        },
    );
}
