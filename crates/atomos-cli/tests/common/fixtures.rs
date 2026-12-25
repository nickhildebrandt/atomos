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
pub(crate) const FORMS: [Form; 11] = [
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
        name: "the bounded machine, of a project with administrators",
        fixture: "bounded",
        machine: Some(("bounded.atomos.yaml", bounded_updated_by_stick)),
        project: None,
        acknowledges: BY_STICK,
    },
    POOLED_SERVING,
    Form {
        name: "the flipped machine, a service keeping its data on a pool",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_keeping)),
        project: Some(flipped_project_planed),
        acknowledges: KEEPING_ON_A_POOL,
    },
    Form {
        name: "the flipped machine's version after, the service's data kept",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_kept)),
        project: Some(flipped_project_planed),
        acknowledges: KEEPING_ON_A_POOL,
    },
];

/// The project's own services the pooled machine serves (M3.22): each of
/// the first five a probe of the devices its words open, running coreutils'
/// `dd` once against a device file the test makes or loads after the boot
/// -- opening it and nothing more (`count=0`) -- and so failing at the boot,
/// before the file is there, and started again by the test; and `keeper`,
/// which runs on, whose sandbox the test writes into as its account.
///
/// - `chip-owned`, granted `gpio`, opens `/dev/gpiochip0`, the group
///   `atomos-gpio`'s, `0660`, as udev's rule gives a GPIO chip.
/// - `chip-unowned`, granted `serial` alone, opens the same file: its
///   group refuses it.
/// - `chip-unallowed`, granted `serial` alone, opens `/dev/gpiochip1`,
///   everybody's, `0666`: the device policy refuses it.
/// - `listener`, granted `microphone`, reads a sound card's capture.
/// - `player`, granted `audio`, reads the same capture: its group refuses it.
/// - `player-out`, granted `audio`, writes the card's playback.
pub(crate) const NATIVE_SERVICES: &str = "
services:
  - name: chip-owned
    command: [/usr/bin/dd, if=/dev/gpiochip0, of=/dev/null, count=0]
    devices: [gpio]
  - name: chip-unowned
    command: [/usr/bin/dd, if=/dev/gpiochip0, of=/dev/null, count=0]
    devices: [serial]
  - name: chip-unallowed
    command: [/usr/bin/dd, if=/dev/gpiochip1, of=/dev/null, count=0]
    devices: [serial]
  - name: listener
    command: [/usr/bin/dd, if=/dev/snd/pcmC0D0c, of=/dev/null, count=0]
    devices: [microphone]
  - name: player
    command: [/usr/bin/dd, if=/dev/snd/pcmC0D0c, of=/dev/null, count=0]
    devices: [audio]
  - name: player-out
    command: [/usr/bin/dd, if=/dev/zero, of=/dev/snd/pcmC0D0p, count=0]
    devices: [audio]
  - name: keeper
    command: [/usr/bin/sleep, infinity]
";

/// The line of a fixture that lets the machine sleep: a machine that runs
/// a service of the project's never does (Q-518), and the line follows
/// from the services, so it is not written.
const SLEEPS: &str =
    "sleep: allowed  # lid, keys and idle time may suspend it; never for one that must stay up\n";

/// The pooled machine serving the project's own services
/// ([`pooled_serving`]), its project managed with its plane there.
pub(crate) const POOLED_SERVING: Form = Form {
    name: "the pooled machine, serving the project's own services",
    fixture: "pooled",
    machine: Some(("pooled.atomos.yaml", pooled_serving)),
    project: Some(pooled_project_planed),
    acknowledges: SERVING_ON_A_POOL,
};

/// What a pool of one disk raises once its machine serves a service of the
/// project's, which the risk analysis holds to a redundant pool, and why
/// the tests build it anyway.
const SERVING_ON_A_POOL: &[Acknowledged] = &[Acknowledged {
    warning: "pool-without-integrity",
    because: "the hypervisor keeps the virtual disk on redundant storage",
}];

/// The pooled machine serving [`NATIVE_SERVICES`], never asleep.
pub(crate) fn pooled_serving(fixture: &str) -> String {
    format!("{}{NATIVE_SERVICES}", edited(fixture, SLEEPS, ""))
}

/// The flipped machine's pool, the pooled machine's: one disk, the
/// installer's, holding the slots and the pool.
const KEEPING_POOL: &str = "pools:\n  - name: data\n    capacity: 2GiB\n    disks: 1\n    \
                            mirrored: false\nfile_cache: 50%\n";

/// `project` with its plane on `machine`: a project whose machine offers a
/// service of its own is managed, and its one atomos Management Plane runs
/// on the one machine it has (Q-511, Q-621).
fn planed(project: &str, machine: &str) -> String {
    format!("{project}plane: {machine}  # a project that offers a service is managed\n")
}

/// The pooled machine's project, its plane on it: [`pooled_serving`]'s.
pub(crate) fn pooled_project_planed(project: &str) -> String {
    planed(project, "pooled")
}

/// The flipped machine's project, declaring [`WIRED`]'s network, its plane
/// on it: [`flipped_keeping`]'s and [`flipped_kept`]'s.
pub(crate) fn flipped_project_planed(project: &str) -> String {
    planed(&flipped_project_wired(project), "flipped")
}

/// What [`flipped_keeping`] and [`flipped_kept`] raise, and why their test
/// builds them anyway.
pub(crate) const KEEPING_ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
    Acknowledged {
        warning: "data-without-backup",
        because: "the test's disk is thrown away with the test",
    },
];

/// The flipped machine taking pushed versions ([`flipped_pushed`]) on a
/// pool, its service `keeper` making a file in what it keeps as it starts:
/// `flock` opens, and so creates, the file it locks, then runs `sleep`
/// under the lock.
pub(crate) fn flipped_keeping(fixture: &str) -> String {
    format!(
        "{}{KEEPING_POOL}services:\n  - name: keeper\n    command: [/usr/bin/flock, \
         /var/lib/keeper/written-by-the-version-before, /usr/bin/sleep, infinity]\n",
        flipped_pushed(&edited(fixture, SLEEPS, ""))
    )
}

/// [`flipped_keeping`]'s version after: `keeper` makes nothing, and the
/// project's test asks that the file the version before made is there.
pub(crate) fn flipped_kept(fixture: &str) -> String {
    format!(
        "{}{KEEPING_POOL}services:\n  - name: keeper\n    command: [/usr/bin/sleep, \
         infinity]\ntests:\n  - name: kept-through-the-update\n    command: [/usr/bin/test, \
         -f, /var/lib/keeper/written-by-the-version-before]\n",
        flipped_pushed(&edited(fixture, SLEEPS, ""))
    )
}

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
/// it, so none is derived.
const VAULTED: &str = "vault:\n  unlock: hypervisor\nupdates:\n  reachable_from: [lan]\n";

/// The flipped machine taking pushed versions: on [`WIRED`]'s network, with
/// [`VAULTED`]'s vault and receiver.
pub(crate) fn flipped_pushed(fixture: &str) -> String {
    format!("{fixture}{}{VAULTED}", WIRED.1)
}

/// What a machine that takes pushed versions carries where its TPM opens
/// its vault (decision 0258): [`VAULTED`] with the TPM's way.
const SEALED: &str = "vault:\n  unlock: tpm\nupdates:\n  reachable_from: [lan]\n";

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
