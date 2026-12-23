// SPDX-License-Identifier: Apache-2.0

//! The acceptance tests' fixtures as the tests change them before they build
//! them: each change a named function here, which the test that builds the
//! form calls and `tests/validate.rs` validates in seconds ([`FORMS`]) -- so
//! that a form a rule refuses fails at stage 2, not at stage 3 (M0.58's
//! review, M5). And the fixtures whose tests build them with no
//! administrator.

use super::guarding::{ALLOWANCE, NARROWED, POOL, tests};

/// `text`, a fixture's, with `from` -- which it holds exactly once -- in
/// place of `to`. A fixture changed under a test fails the test here, by
/// name, rather than leaving it to test a machine it never described: stage
/// 3 at 0ee0371e found a backup's second dataset never made, its anchor
/// indented as the fixture no longer was.
pub(crate) fn edited(text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        text.matches(from).count(),
        1,
        "the fixture does not hold {from:?} exactly once:\n{text}"
    );
    text.replacen(from, to, 1)
}

/// The fixtures, by their directory under `data/machines` and the name
/// their project gives itself, that their tests build with no administrator
/// admitted -- each with what it is: validated as they are alone. One list,
/// `data/built-without-an-administrator.tsv`, which atomos-config's tests
/// read too. The acceptance tests' `admitted` refuses a project of these
/// names but where [`FORMS`] holds a form of the fixture, which is
/// validated admitted: a test of one that starts admitting an administrator
/// is told to take it off that list or to name the form it builds.
pub(crate) fn built_without_an_administrator() -> Vec<(&'static str, &'static str, &'static str)> {
    include_str!("../../data/built-without-an-administrator.tsv")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let mut fields = line.splitn(3, '\t');
            let mut field = || {
                fields
                    .next()
                    .expect("a fixture, its project's name and why")
            };
            (field(), field(), field())
        })
        .collect()
}

/// A change of a fixture's file, of its text.
pub(crate) type Change = fn(&str) -> String;

/// A fixture as a test changes it before it builds it, with an administrator
/// admitted: what [`FORMS`] lists.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Form {
    /// The form, as a test calls it.
    pub(crate) name: &'static str,
    /// Its fixture, by its directory under `data/machines`.
    pub(crate) fixture: &'static str,
    /// The machine's file it changes, by its name, and the change of its
    /// text.
    pub(crate) machine: Option<(&'static str, Change)>,
    /// The change of its project's file, where it changes that.
    pub(crate) project: Option<Change>,
}

/// Every fixture as a test changes it before it builds it.
pub(crate) const FORMS: [Form; 7] = [
    Form {
        name: "kept, its pool encrypted",
        fixture: "kept",
        machine: Some(("kept.atomos.yaml", kept_encrypted)),
        project: None,
    },
    Form {
        name: "kept, its vault opened by a passphrase typed",
        fixture: "kept",
        machine: Some(("kept.atomos.yaml", kept_unlocked_by_a_passphrase)),
        project: None,
    },
    Form {
        name: "the gateway, with its WireGuard access",
        fixture: "gateway",
        machine: None,
        project: Some(gateway_project_with_wireguard),
    },
    Form {
        name: "the guarding gateway",
        fixture: "gateway",
        machine: Some(("gateway.atomos.yaml", guarding_gateway)),
        project: None,
    },
    Form {
        name: "the guarding gateway on a pool",
        fixture: "gateway",
        machine: Some(("gateway.atomos.yaml", gateway_on_a_pool)),
        project: None,
    },
    Form {
        name: "the flipped machine, taking pushed versions",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_pushed)),
        project: Some(flipped_project_wired),
    },
    Form {
        name: "the bounded machine, of a project with administrators",
        fixture: "bounded",
        machine: Some(("bounded.atomos.yaml", bounded_updated_by_stick)),
        project: None,
    },
];

/// The kept machine with its pool encrypted (Q-128): the early key its
/// first start makes, and the rest by the key its vault derives.
pub(crate) fn kept_encrypted(fixture: &str) -> String {
    edited(
        fixture,
        "    mirrored: false\n",
        "    mirrored: false\n    encrypted: true\n",
    )
}

/// The kept machine with its vault opened by `unlock`.
pub(crate) fn kept_unlocked_by(fixture: &str, unlock: &str) -> String {
    edited(fixture, "unlock: hypervisor", &format!("unlock: {unlock}"))
}

/// The kept machine with its vault opened by a passphrase typed at its
/// console ([`kept_unlocked_by`]).
fn kept_unlocked_by_a_passphrase(fixture: &str) -> String {
    kept_unlocked_by(fixture, "passphrase")
}

/// The gateway's `WireGuard` access beside the private network's wire
/// (Q-132), a camera whose address the wire answers for, which only a host
/// on the wire can ask -- the private network's tunnel, which its project
/// declares with it.
const GATEWAY_WIREGUARD: &str = "    wireguard:\n      peers:\n        - name: camera-lobby\n          \
                                 tunnel: split\n          address: 192.168.10.30\n          key: \
                                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";

/// The gateway's project with its `WireGuard` access on the private network
/// ([`GATEWAY_WIREGUARD`]).
pub(crate) fn gateway_project_with_wireguard(project: &str) -> String {
    let private = "  - name: private\n";
    edited(project, private, &format!("{private}{GATEWAY_WIREGUARD}"))
}

/// Where the gateway names the resolvers it asks upstream.
const UPSTREAM: &str = "  upstream: [9.9.9.9, 149.112.112.112]\n";

/// The gateway as it ships, a name let through, the tests of the threat
/// protection added and a page narrowed to countries
/// ([`super::guarding`]).
pub(crate) fn guarding_gateway(shipped: &str) -> String {
    let allowed = edited(shipped, UPSTREAM, &format!("{UPSTREAM}{ALLOWANCE}"));
    let tested = edited(&allowed, "\ntests:\n", &format!("\ntests:\n{}", tests()));
    format!("{tested}{NARROWED}")
}

/// The gateway as it ships, a name let through, on a pool its services keep
/// their state on (decision 0094) -- so that its state in memory is
/// acknowledged no more, an acknowledgement nothing answers being refused
/// (decision 0154) -- the pool's lack of integrity acknowledged, and the
/// share of its memory its file cache may take written, as every machine
/// with a pool writes it.
pub(crate) fn gateway_on_a_pool(shipped: &str) -> String {
    let allowed = edited(shipped, UPSTREAM, &format!("{UPSTREAM}{ALLOWANCE}"));
    let kept = edited(
        &allowed,
        "  - warning: state-in-memory\n    because: a test machine, started for its claims and \
         thrown away with all it handed out\n",
        "",
    );
    let acknowledged = edited(
        &kept,
        "\nacknowledge:\n",
        "\nacknowledge:\n  - warning: pool-without-integrity\n    subject: state\n    because: \
         the hypervisor keeps the virtual disk on redundant storage\n  - warning: \
         data-without-backup\n    because: a test's gateway, whose leases and zones nobody \
         restores\n",
    );
    format!("{acknowledged}\n{POOL}file_cache: 50%\n")
}

/// The network a machine that takes pushed versions is on, as its project
/// declares it -- which the internet is not on -- and the machine's
/// attachment to it: a card on QEMU's network, in the slot it names.
const WIRED: (&str, &str) = (
    "networks:\n  - name: lan\n    internet: none\n",
    "networks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    tagged: false\n",
);

/// What a machine that takes pushed versions carries besides: a vault its
/// hypervisor opens, which gives its receiver the key the project made --
/// the one `atomos publish` accepts it by (decision 0098) -- and QEMU's
/// network named for the receiver to answer on: nobody of the project runs
/// it, so none is derived.
const VAULTED: &str = "vault:\n  unlock: hypervisor\nupdates:\n  reachable_from: [lan]\n";

/// The flipped machine taking pushed versions: on [`WIRED`]'s network, with
/// [`VAULTED`]'s vault and receiver.
pub(crate) fn flipped_pushed(fixture: &str) -> String {
    format!("{fixture}{}{VAULTED}", WIRED.1)
}

/// The flipped machine's project, declaring [`WIRED`]'s network.
pub(crate) fn flipped_project_wired(project: &str) -> String {
    format!("{project}{}", WIRED.0)
}

/// The bounded machine of a project that admits administrators, whose
/// versions it then takes signed (decision 0098): booted from its first
/// build and pushed none, its vault opened at no boot, so that no receiver
/// runs there and the stick is written and acknowledged as its one way to
/// a version.
pub(crate) fn bounded_updated_by_stick(fixture: &str) -> String {
    edited(
        fixture,
        "acknowledge:\n",
        "updates: { reachable_from: [] }\nacknowledge:\n  - warning: updates-by-stick-alone\n    \
         because: the test boots the first build and pushes no version to it\n",
    )
}

/// The settings file of the machine `machine` in the project at `at`,
/// binding each of `networks` to a PCI slot of its own, untagged --
/// `pci-0000:00:10.0`, `pci-0000:00:11.0` and on -- written there as
/// `<machine>.settings.yaml`: what a test validates a machine with
/// (`atomos validate --settings`) whose file leaves its networks to the
/// settings, as its build would be given them (Q-119). Its name, as the
/// project's directory names it.
pub(crate) fn settings_binding_slots(
    at: &std::path::Path,
    machine: &str,
    networks: &[&str],
) -> String {
    use std::fmt::Write as _;
    let mut settings = format!("hostname: {machine}\nnetworks:\n");
    for (slot, network) in (0x10..).zip(networks) {
        let _ = write!(
            settings,
            "  - network: {network}\n    socket: pci-0000:00:{slot:02x}.0\n    tagged: false\n"
        );
    }
    let name = format!("{machine}.settings.yaml");
    std::fs::write(at.join(&name), settings).expect("the machine's settings");
    name
}

/// The network of the `wired` fixture its router goes out by, which the
/// internet reaches into.
pub(crate) const WAY_OUT: &str = "uplink";

/// The `wired` router's cards, by the addresses its settings bind: its way
/// out, and two wires to the client, which it bundles into one bond
/// (Q-116).
pub(crate) const UPLINK_CARD: &str = "52:54:00:00:01:01";

/// The `wired` router's two cards on the wires to the client.
pub(crate) const PRIVATE_CARDS: [&str; 2] = ["52:54:00:00:01:02", "52:54:00:00:01:03"];

/// The settings the `wired` fixture's router is built with: its way out to
/// [`UPLINK_CARD`], and `private` and `guests` to a bond of
/// [`PRIVATE_CARDS`] -- a stateless image whose networks its file leaves to
/// them (Q-119).
pub(crate) fn wired_router_settings() -> String {
    settings_binding(
        "router",
        &PRIVATE_CARDS,
        &[(WAY_OUT, UPLINK_CARD), ("private", "trunk")],
        &[("guests", "trunk")],
    )
}

/// The machines of the fixtures that their tests build with a settings file,
/// by the fixture's directory under `data/machines` and the machine's file,
/// with the settings' text: what `tests/validate.rs` validates each with, as
/// a build of it is given them (`atomos validate --settings`).
pub(crate) fn built_with_settings() -> Vec<(&'static str, &'static str, String)> {
    vec![("wired", "router.atomos.yaml", wired_router_settings())]
}

/// Settings that bundle these cards into a bond called `trunk`, and bind each
/// named network to the card with this address -- or to the bond -- untagged,
/// and each `tagged` one with its VLAN id.
fn settings_binding(
    hostname: &str,
    trunk: &[&str],
    cards: &[(&str, &str)],
    tagged: &[(&str, &str)],
) -> String {
    use std::fmt::Write as _;
    let mut settings = format!("hostname: {hostname}\n");
    if !trunk.is_empty() {
        let _ = write!(
            settings,
            "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [{}]\n",
            trunk.join(", ")
        );
    }
    settings.push_str("networks:\n");
    let bound = cards
        .iter()
        .map(|binding| (binding, false))
        .chain(tagged.iter().map(|binding| (binding, true)));
    for ((network, socket), tagged) in bound {
        let _ = write!(
            settings,
            "  - network: {network}\n    socket: {socket}\n    tagged: {tagged}\n"
        );
    }
    settings
}
