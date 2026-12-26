// SPDX-License-Identifier: Apache-2.0

//! The acceptance tests' fixtures as the tests change them before they build
//! them: each change a named function here, which the test that builds the
//! form calls and `tests/validate.rs` validates in seconds ([`FORMS`]) -- so
//! that a form a rule refuses fails at stage 2, not at stage 3 (M0.58's
//! review, M5). And the fixtures whose tests build them with no
//! administrator.

use std::path::{Path, PathBuf};

use super::administrator::{Acknowledged, acknowledging};
use super::guarding::{ALLOWANCE, NARROWED, NARROWED_ACKNOWLEDGED, POOL, collection, tests};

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
    /// What its machine raises and the test acknowledges, after the
    /// changes: written by [`acknowledging`] as the findings raised say it.
    pub(crate) acknowledges: &'static [Acknowledged],
}

/// Every fixture as a test changes it before it builds it.
pub(crate) const FORMS: [Form; 10] = [
    Form {
        name: "kept, its pool encrypted",
        fixture: "kept",
        machine: Some(("kept.atomos.yaml", kept_encrypted)),
        project: None,
        acknowledges: &[],
    },
    Form {
        name: "kept, its vault opened by a passphrase typed",
        fixture: "kept",
        machine: Some(("kept.atomos.yaml", kept_unlocked_by_a_passphrase)),
        project: None,
        acknowledges: &[],
    },
    Form {
        name: "the gateway, with its WireGuard access",
        fixture: "gateway",
        machine: None,
        project: Some(gateway_project_with_wireguard),
        acknowledges: &[],
    },
    Form {
        name: "the guarding gateway",
        fixture: "gateway",
        machine: Some(("gateway.atomos.yaml", guarding_gateway)),
        project: Some(guarding_project),
        acknowledges: &[],
    },
    Form {
        name: "the guarding gateway on a pool",
        fixture: "gateway",
        machine: Some(("gateway.atomos.yaml", gateway_on_a_pool)),
        project: None,
        acknowledges: ON_A_POOL,
    },
    Form {
        name: "the flipped machine, taking pushed versions",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_pushed)),
        project: Some(flipped_project_wired),
        acknowledges: &[],
    },
    Form {
        name: "the flipped machine, taking pushed versions, its vault the one its TPM opens",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_sealed)),
        project: Some(flipped_project_wired),
        acknowledges: SEALED_ACKNOWLEDGES,
    },
    Form {
        name: "the flipped machine, restarting in its maintenance windows",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_maintained_nightly)),
        project: Some(flipped_project_wired),
        acknowledges: &[],
    },
    Form {
        name: "the flipped machine with a desktop for ada, of a project restarting within minutes",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_desktop_of_the_example)),
        project: Some(flipped_project_of_a_desktop_restarting_soon),
        acknowledges: ROOT_READS_THE_DESKTOP,
    },
    Form {
        name: "the bounded machine, of a project with administrators",
        fixture: "bounded",
        machine: Some(("bounded.atomos.yaml", bounded_updated_by_stick)),
        project: None,
        acknowledges: BY_STICK,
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
/// protection added and a page narrowed to countries, acknowledged where
/// the internet reaches it ([`super::guarding`]).
pub(crate) fn guarding_gateway(shipped: &str) -> String {
    let allowed = edited(shipped, UPSTREAM, &format!("{UPSTREAM}{ALLOWANCE}"));
    let tested = edited(&allowed, "\ntests:\n", &format!("\ntests:\n{}", tests()));
    let acknowledged = edited(
        &tested,
        "\nacknowledge:\n",
        &format!("\nacknowledge:\n{NARROWED_ACKNOWLEDGED}"),
    );
    format!("{acknowledged}{NARROWED}")
}

/// The guarding gateway's project: its organisation's TAXII 2.1 collection
/// first among its threats (roadmap M5.175), fetched with the credentials
/// its vault holds.
pub(crate) fn guarding_project(project: &str) -> String {
    edited(
        project,
        "\nthreats:\n",
        &format!("\nthreats:\n{}", collection()),
    )
}

/// The gateway as it ships, a name let through, on a pool its services keep
/// their state on (decision 0094) -- so that its state in memory is
/// acknowledged no more, an acknowledgement nothing answers being refused
/// (decision 0154) -- and the share of its memory its file cache may take
/// written, as every machine with a pool writes it. What the pool raises,
/// its test acknowledges ([`ON_A_POOL`]).
pub(crate) fn gateway_on_a_pool(shipped: &str) -> String {
    let allowed = edited(shipped, UPSTREAM, &format!("{UPSTREAM}{ALLOWANCE}"));
    let kept = withdrawn(&allowed, "state-in-memory");
    format!("{kept}\n{POOL}file_cache: 50%\n")
}

/// What [`gateway_on_a_pool`] raises, and why its test builds it anyway.
pub(crate) const ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
    Acknowledged {
        warning: "data-without-backup",
        because: "a test's gateway, whose leases and zones nobody restores",
    },
];

/// `text`, a machine's file, without its acknowledgement of the finding
/// `id`: the item -- which it holds exactly once -- with every line
/// indented beneath it, whatever its subject, digest or reason say; and the
/// list's key with it where the item was its only one.
fn withdrawn(text: &str, id: &str) -> String {
    let item = format!("  - warning: {id}\n");
    assert_eq!(
        text.matches(&item).count(),
        1,
        "the fixture does not acknowledge {id} exactly once:\n{text}"
    );
    let (before, after) = text.split_once(&item).expect("counted once");
    let rest = after
        .split_inclusive('\n')
        .skip_while(|line| line.starts_with("    "))
        .collect::<String>();
    let emptied = before.ends_with("\nacknowledge:\n") && !rest.starts_with("  - ");
    let before = if emptied {
        before.strip_suffix("acknowledge:\n").expect("its key")
    } else {
        before
    };
    format!("{before}{rest}")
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
/// it, so none is derived -- and a restart into each as soon as it is
/// written (M9.63).
const VAULTED: &str =
    "vault:\n  unlock: hypervisor\nupdates:\n  reachable_from: [lan]\nmaintenance: any\n";

/// The flipped machine taking pushed versions: on [`WIRED`]'s network, with
/// [`VAULTED`]'s vault and receiver.
pub(crate) fn flipped_pushed(fixture: &str) -> String {
    format!("{fixture}{}{VAULTED}", WIRED.1)
}

/// What a machine that takes pushed versions carries where its TPM opens
/// its vault (decision 0258): [`VAULTED`] with the TPM's way.
const SEALED: &str = "vault:\n  unlock: tpm\nupdates:\n  reachable_from: [lan]\nmaintenance: any\n";

/// What [`flipped_sealed`] raises, and why its test builds it anyway.
pub(crate) const SEALED_ACKNOWLEDGES: &[Acknowledged] = &[Acknowledged {
    warning: "unbuilt-tpm-staging",
    because: "the test stands in for atomos Setup, which seals the vault at the first start",
}];

/// The flipped machine taking pushed versions on [`WIRED`]'s network, its
/// vault the one its TPM opens ([`SEALED`]), which its test acknowledges
/// ([`SEALED_ACKNOWLEDGES`]).
pub(crate) fn flipped_sealed(fixture: &str) -> String {
    format!("{fixture}{}{SEALED}", WIRED.1)
}

/// The flipped machine's project, declaring [`WIRED`]'s network.
pub(crate) fn flipped_project_wired(project: &str) -> String {
    format!("{project}{}", WIRED.0)
}

/// The flipped machine taking pushed versions ([`flipped_pushed`]),
/// restarting into them in the windows `maintenance` writes alone, in place
/// of the fixture's `any` (M9.63): a machine without a desktop.
pub(crate) fn flipped_maintained(fixture: &str, maintenance: &str) -> String {
    edited(
        &flipped_pushed(fixture),
        "maintenance: any\n",
        &format!("maintenance: {maintenance}\n"),
    )
}

/// [`flipped_maintained`] in half an hour each night: the form validated
/// for the windows a test writes by the clock it runs at.
fn flipped_maintained_nightly(fixture: &str) -> String {
    flipped_maintained(fixture, "daily 02:00-02:30")
}

/// The key the fixtures give `ada` where a test puts one it makes in its
/// place, as `data/machines/bounded` writes it.
pub(crate) const EXAMPLE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop";

/// The flipped machine taking pushed versions ([`flipped_pushed`]) with a
/// desktop session for `ada`, a person, whose key is `key`: its maintenance
/// not written, as a desktop's person decides when it restarts (M9.63);
/// and SSH on its network, for her and for root by the key its build
/// makes, which its tests acknowledge ([`ROOT_READS_THE_DESKTOP`]).
pub(crate) fn flipped_desktop(fixture: &str, key: &str) -> String {
    let carried = edited(&flipped_pushed(fixture), "maintenance: any\n", "");
    format!(
        "{carried}users:\n  - name: ada\n    shell: /bin/bash\n    service: false\nssh:\n  \
         reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - {key}\n    - \
         user: root\n      keys: [generate]\ndesktop:\n  users: [ada]\n"
    )
}

/// What [`flipped_desktop`] raises, and why its tests build it anyway.
pub(crate) const ROOT_READS_THE_DESKTOP: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test logs in as root with the key its build made",
}];

/// [`flipped_desktop`] with [`EXAMPLE_KEY`]: the form validated for the
/// key a test makes.
fn flipped_desktop_of_the_example(fixture: &str) -> String {
    flipped_desktop(fixture, EXAMPLE_KEY)
}

/// How long after its publication a version of [`flipped_desktop`]'s
/// project must run: longer than the warning a person is given, so that
/// the restart waits for its deadline (M9.63).
pub(crate) const RESTART_WITHIN: &str = "20min";

/// A project with the choices its admission makes apply, its versions run
/// within [`RESTART_WITHIN`] of their publication.
pub(crate) fn restarting_soon(project: &str) -> String {
    edited(
        project,
        "restart_within: 7d",
        &format!("restart_within: {RESTART_WITHIN}"),
    )
}

/// The flipped machine's project wired ([`flipped_project_wired`]) for
/// [`flipped_desktop`]: its desktop's choice of whom it asks where it is
/// written (decision 0201), nobody, as the test is not about where it is.
pub(crate) fn flipped_project_of_a_desktop(project: &str) -> String {
    format!(
        "{}location:\n  lookup: none\n",
        flipped_project_wired(project)
    )
}

/// [`flipped_project_of_a_desktop`], admitted, and [`restarting_soon`].
fn flipped_project_of_a_desktop_restarting_soon(project: &str) -> String {
    restarting_soon(&flipped_project_of_a_desktop(project))
}

/// The bounded machine of a project that admits administrators, whose
/// versions it then takes signed (decision 0098): booted from its first
/// build and pushed none, its vault opened at no boot, so that no receiver
/// runs there and the stick is written, and acknowledged by its test
/// ([`BY_STICK`]), as its one way to a version.
pub(crate) fn bounded_updated_by_stick(fixture: &str) -> String {
    edited(
        fixture,
        "acknowledge:\n",
        "updates: { reachable_from: [] }\nacknowledge:\n",
    )
}

/// What [`bounded_updated_by_stick`] raises, and why its tests build it
/// anyway.
pub(crate) const BY_STICK: &[Acknowledged] = &[Acknowledged {
    warning: "updates-by-stick-alone",
    because: "the test boots the first build and pushes no version to it",
}];

/// The office's range as QEMU's user network hands it out, which SSH is
/// accepted from: a network the internet is behind names the subnet an
/// inward service is accepted from.
const OFFICE_RANGE: &str = "10.0.2.0/24";

/// The kiosk example: an installed machine that shows one page, the one
/// machine of the lobby's project.
pub(crate) const KIOSK_CONFIGURATION: &str = "../../examples/lobby/kiosk01.atomos.yaml";

/// root reaching a machine of the lobby over SSH from the office, by a key
/// its build makes: what a kiosk's test reads it by.
pub(crate) const ROOT_OVER_SSH: &str =
    "ssh:\n  reachable_from: [office]\n  users:\n    - user: root\n      keys: [generate]\n";

/// What [`ROOT_OVER_SSH`] raises, and why the kiosks' tests build it anyway.
const ROOT_READS_THE_KIOSK: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads the kiosk as root, with the key its build made",
}];

/// The lobby example's project in `at`, its office given QEMU's range
/// ([`OFFICE_RANGE`]), and its kiosk's file `kiosk`, which root reaches
/// over SSH ([`ROOT_OVER_SSH`]), acknowledged ([`ROOT_READS_THE_KIOSK`]):
/// the kiosk a test reads as root. Answers the kiosk's file.
pub(crate) fn lobby_kiosk_reached_as_root(at: &Path, kiosk: &str) -> PathBuf {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join(KIOSK_CONFIGURATION);
    let project = std::fs::read_to_string(example.with_file_name(atomos_config::project::FILE))
        .expect("the example's project");
    std::fs::write(
        at.join(atomos_config::project::FILE),
        edited(
            &project,
            "    internet: outbound\n",
            &format!("    internet: outbound\n    range: {OFFICE_RANGE}\n"),
        ),
    )
    .expect("the project");
    assert!(
        kiosk.contains(ROOT_OVER_SSH),
        "root reaches no kiosk:\n{kiosk}"
    );
    let file = at.join("kiosk01.atomos.yaml");
    std::fs::write(&file, kiosk).expect("the kiosk");
    acknowledging(at, "kiosk01.atomos.yaml", ROOT_READS_THE_KIOSK);
    file
}
