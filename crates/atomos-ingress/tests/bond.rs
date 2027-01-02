// SPDX-License-Identifier: Apache-2.0

//! A bond's card judged by its own unit's run (`attach-card`) against the
//! kernel the tests run on: in a user, network and mount namespace of the
//! test's own, where it is root and every link is the namespace's, a bond
//! and two cards -- ends of pairs of virtual wire, as a container has them
//! -- made by `ip`, the oracle of what the kernel holds (the bond's
//! membership and the address it keeps of each card, as `ip` shows them),
//! and sysfs mounted for the namespace, which the run reads.
//!
//! The bond takes its cards one after the other. Before the bond takes a
//! card, the card's run finds it by the address it came with; while the
//! bond is taking it -- the card carrying the bond's address, another
//! card's, and no address of its own kept yet (`bond_enslave`, Linux 6.12)
//! -- the run finds no card by its socket and fails, and never takes the
//! card whose address it carries for it; once the bond holds it, the run
//! finds it by the address the bond keeps of it (`bonding_slave/
//! perm_hwaddr`). The moment inside the taking is held still by setting
//! the bond's address on the card before the bond takes it, which is what
//! a run that reads sysfs a file at a time may meet of that moment -- the
//! kernel makes the card's `bonding_slave` first and keeps its address in
//! it last, and the run reads the one before the other. The bond's network
//! started and stopped then -- as the router's was on 2026-12-29 -- leaves
//! what the card's unit judged on it.
//!
//! The run asks the kernel's sysfs through a view of it: each interface's
//! own files, as the kernel writes them, linked from a directory of the
//! test's, and each card given a device beneath it -- a card of virtual
//! wire has none, and the run judges only an interface with a device as a
//! card, on PCI here, where the sockets say the cards were found. The
//! program's table and links are a stand-in's: a user namespace gives no
//! right to load a program.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_arguments::Invocation;
use atomos_ingress::command_line::COMMAND_LINE;
use atomos_ingress::program::{Context, Kernel, run};
use atomos_ingress::xdp::Mode;
use atomos_syscall::mount::MountFlags;

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_INGRESS_BOND_INSIDE";

/// `ip`, by its full path: `/usr/sbin` is not on every `PATH`.
const IP: &str = "/usr/sbin/ip";

/// Runs `inside` as root of a user, network and mount namespace of its
/// own: the test `name` runs itself again there.
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net", "--mount"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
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

/// The index `ip` says of the link `name`.
fn index(name: &str) -> u32 {
    let said = link(name);
    said.split(':')
        .next()
        .and_then(|index| index.trim().parse().ok())
        .unwrap_or_else(|| panic!("no index in {said}"))
}

/// A bond `trunk`, down, and two cards for it, `card_a` and `card_b`, each
/// one end of a pair of virtual wire: the address each card came with --
/// the socket a binding names it by.
fn cabled() -> [String; 2] {
    ip(&[
        "link",
        "add",
        "trunk",
        "type",
        "bond",
        "mode",
        "active-backup",
    ]);
    for card in CARDS {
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
    CARDS.map(|card| after(&link(card), "link/ether").to_owned())
}

/// The two cards of [`cabled`].
const CARDS: [&str; 2] = ["card_a", "card_b"];

/// The namespace's sysfs, mounted at `root`'s `sys`: its interfaces.
fn mounted(root: &Path) -> PathBuf {
    let sys = root.join("sys");
    std::fs::create_dir(&sys).expect("a mount point");
    atomos_syscall::mount::mount("sysfs", &sys, "sysfs", MountFlags::empty(), "")
        .unwrap_or_else(|errno| panic!("sysfs mounted: {}", atomos_error::said(&errno)));
    sys.join("class").join("net")
}

/// The view at `view` of the interfaces the kernel lists under `net`, as
/// they are now: each interface a directory of links to its own files, and
/// each of [`CARDS`] a device on PCI beneath it, under `root`'s `devices`.
fn viewed(net: &Path, view: &Path, root: &Path) {
    if view.exists() {
        std::fs::remove_dir_all(view).expect("the view before");
    }
    for interface in std::fs::read_dir(net).expect("the kernel's interfaces") {
        let interface = interface.expect("an interface").file_name();
        // The bonding driver lists its own file among the interfaces
        // (`bonding_masters`), which is none.
        if !net.join(&interface).is_dir() {
            continue;
        }
        let into = view.join(&interface);
        std::fs::create_dir_all(&into).expect("the interface's view");
        for file in std::fs::read_dir(net.join(&interface)).expect("its files") {
            let file = file.expect("a file").file_name();
            std::os::unix::fs::symlink(net.join(&interface).join(&file), into.join(&file))
                .expect("a link to the kernel's file");
        }
        if let Some(at) = CARDS.iter().position(|card| interface == *card) {
            // A device on PCI, in a slot of its own, where its socket says
            // its card was found (REQ-NET-888).
            let device = root.join("devices").join(format!("0000:00:0{}.0", at + 1));
            if !device.exists() {
                std::fs::create_dir_all(&device).expect("its device");
                std::os::unix::fs::symlink(
                    root.join("sys").join("bus").join("pci"),
                    device.join("subsystem"),
                )
                .expect("its bus");
            }
            std::os::unix::fs::symlink(&device, into.join("device")).expect("a card's device");
        }
    }
}

/// The program's table and links as a stand-in keeps them, which a user
/// namespace cannot load.
#[derive(Debug, Default)]
struct Table {
    entries: BTreeMap<[u32; 2], [u32; 2]>,
    links: BTreeMap<u32, u32>,
}

/// What the stand-in refuses: what neither a card's run nor a network's
/// asks.
#[derive(Debug, thiserror::Error)]
#[error("a card's or a network's run asks no {0}")]
struct Unasked(&'static str);

impl Kernel for Table {
    type Error = Unasked;

    fn load(&mut self, _: &[u8]) -> Result<u64, Unasked> {
        Err(Unasked("load"))
    }

    fn unload(&mut self) -> Result<(), Unasked> {
        Err(Unasked("unload"))
    }

    fn entries(&mut self) -> Result<BTreeMap<[u32; 2], [u32; 2]>, Unasked> {
        Ok(self.entries.clone())
    }

    fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Unasked> {
        self.entries.insert(at, network);
        Ok(())
    }

    fn remove(&mut self, at: [u32; 2]) -> Result<(), Unasked> {
        self.entries.remove(&at);
        Ok(())
    }

    fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Unasked> {
        Ok(self.links.clone())
    }

    fn link(&mut self, port: u32) -> Result<Mode, Unasked> {
        self.links.insert(port, port);
        Ok(Mode::Generic)
    }

    fn unlink(&mut self, port: u32) -> Result<(), Unasked> {
        self.links.remove(&port);
        Ok(())
    }
}

/// The bond's own network's attachment: its two cards, each by the address
/// it came with and found on PCI, as the machine's binding names them.
fn trunk(sockets: &[String; 2]) -> String {
    format!("1:trunk+{}~pci+{}~pci=early", sockets[0], sockets[1])
}

/// `attach-card` of the card `socket` for the bond's own network, as its
/// unit starts it -- by the card's name, `trunk-1` or `trunk-2`: its code
/// and what it said.
fn carded(
    socket: &str,
    sockets: &[String; 2],
    context: &Context,
    table: &mut Table,
) -> (u8, String) {
    let number = sockets
        .iter()
        .position(|named| named == socket)
        .expect("a card of the bond")
        + 1;
    let words = [
        "attach-card".to_owned(),
        format!("trunk-{number}"),
        trunk(sockets),
    ];
    let mut journal = Vec::new();
    let code = run(&invoked(&words), context, table, &mut journal);
    (code, String::from_utf8(journal).expect("text"))
}

/// `verb` -- `attach` or `detach` -- of the bond's own network, as its unit
/// starts or stops it, told its bond's cards have units of their own
/// (`carded`): its code and what it said.
fn networked(
    verb: &str,
    sockets: &[String; 2],
    context: &Context,
    table: &mut Table,
) -> (u8, String) {
    let words = [
        verb.to_owned(),
        trunk(sockets),
        atomos_ingress_definition::units::CARDED.to_owned(),
    ];
    let mut journal = Vec::new();
    let code = run(&invoked(&words), context, table, &mut journal);
    (code, String::from_utf8(journal).expect("text"))
}

/// Verifies: REQ-FIREWALL-219, REQ-FIREWALL-222. Technique: scenario, state-transition. Oracle: reference.
///
/// The states of a card a bond takes -- not the bond's, inside the
/// taking, the bond's -- as the kernel makes them, `ip` the oracle of
/// each.
#[test]
#[ignore = "an oracle: needs unshare and ip, and the mechanism stage runs it"]
fn a_bond_s_card_is_found_by_its_socket_outside_the_taking_and_its_network_leaves_it_judged_inside()
{
    namespaced(
        "a_bond_s_card_is_found_by_its_socket_outside_the_taking_and_its_network_leaves_it_judged_inside",
        || {
            let scratch = tempfile::tempdir().expect("a directory");
            let root = scratch.path();
            let net = mounted(root);
            let sockets = cabled();
            let view = root.join("net");
            let context = Context {
                interfaces: view.clone(),
                pins: root.to_owned(),
                protected: root.join("protected"),
                cards: root.join("cards"),
                ..Context::of_the_machine()
            };
            let (a, b) = (index("card_a"), index("card_b"));
            let mut table = Table::default();
            // Neither card the bond's: the second judged by the address it
            // came with, not the bond's yet.
            viewed(&net, &view, root);
            let (code, journal) = carded(&sockets[1], &sockets, &context, &mut table);
            assert_eq!(code, 0, "{journal}");
            assert!(journal.contains("not the bond's yet"), "{journal}");
            assert_eq!(table.entries, BTreeMap::from([([b, 0], [1, 1])]));
            // The first card the bond's, the bond's address its own; the
            // second inside the bond's taking of it: the bond's address --
            // the first card's -- and none of its own kept yet.
            ip(&["link", "set", "card_a", "master", "trunk"]);
            let bond = after(&link("trunk"), "link/ether").to_owned();
            assert_eq!(bond, sockets[0]);
            ip(&["link", "set", "card_b", "address", &bond]);
            viewed(&net, &view, root);
            let (code, journal) = carded(&sockets[1], &sockets, &context, &mut table);
            assert_eq!(
                code,
                atomos_ingress_definition::units::NO_CARD_YET,
                "{journal}"
            );
            assert!(
                journal.contains(&format!("no card is the socket {}", sockets[1])),
                "{journal}"
            );
            // The first card's run finds the first card, by the address
            // the bond keeps of it, never the second, which carries it now.
            let (code, journal) = carded(&sockets[0], &sockets, &context, &mut table);
            assert_eq!(code, 0, "{journal}");
            assert!(journal.contains("the bond's already"), "{journal}");
            assert_eq!(
                table.entries,
                BTreeMap::from([([a, 0], [1, 1]), ([b, 0], [1, 1])])
            );
            // The bond's network started and stopped at that moment -- as
            // the router's of 2026-12-29 started, which read the second
            // card as no card of the bond's and by no socket: what the
            // second card's unit made stays, and the first card is judged.
            std::fs::create_dir_all(context.protected.join("trunk")).expect("its directory");
            for verb in ["attach", "detach", "attach"] {
                let (code, journal) = networked(verb, &sockets, &context, &mut table);
                assert_eq!(code, 0, "{verb}: {journal}");
                assert_eq!(
                    table.entries,
                    BTreeMap::from([([a, 0], [1, 1]), ([b, 0], [1, 1])]),
                    "{verb}: {journal}"
                );
                assert_eq!(table.links.get(&b), Some(&b), "{verb}: {journal}");
            }
            // The second the bond's: found by the address the bond keeps of
            // it, though it carries the bond's.
            ip(&["link", "set", "card_b", "address", &sockets[1]]);
            ip(&["link", "set", "card_b", "master", "trunk"]);
            viewed(&net, &view, root);
            let (code, journal) = carded(&sockets[1], &sockets, &context, &mut table);
            assert_eq!(code, 0, "{journal}");
            assert!(journal.contains("the bond's already"), "{journal}");
            assert_eq!(table.links, BTreeMap::from([(a, a), (b, b)]));
            // The oracle: the kernel holds both cards in the bond, each
            // with the bond's address and kept by the address it came with.
            for (card, socket) in CARDS.iter().zip(&sockets) {
                let said = link(card);
                assert_eq!(after(&said, "master"), "trunk", "{said}");
                assert_eq!(after(&said, "link/ether"), bond, "{said}");
                assert_eq!(after(&said, "perm_hwaddr"), socket, "{said}");
            }
        },
    );
}

/// The invocation `words` are, as the program's tree reads them -- the
/// words its unit starts it with.
fn invoked(words: &[String]) -> Invocation {
    atomos_testkit::command_line::started(&COMMAND_LINE, words)
        .unwrap_or_else(|why| panic!("{why}"))
}
