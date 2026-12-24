// SPDX-License-Identifier: Apache-2.0

//! A machine whose vault opens at boot: built with its vault, behind the
//! provider it dials, opened by its hypervisor, and tested by `atomos test`;
//! and the machine that joins a WLAN beside its wire.

use std::path::{Path, PathBuf};

use atomos_provider_simulator::{Concentrator, Proof, Terms};
use atomos_qemu::machine::Card;
use atomos_testkit::qemu::{card, user_network};

use super::atomos_test::{FIREWALL_ANSWERS, atomos_test_told};
use super::building::built_answering;
use super::kept::vault_secret;
use super::vm::in_its_project;

/// A machine on a wire that joins a WLAN too, with a radio and a sound
/// card: the drivers module's scenario.
pub(crate) const RADIO_CONFIGURATION: &str = "data/machines/radio/radio.atomos.yaml";

/// A virtual machine that opens its vault from its hypervisor.
const VAULTED_CONFIGURATION: &str = "data/machines/vaulted/vaulted.atomos.yaml";

/// Its one card, in the slot its configuration names: on QEMU's own network
/// where nothing is to answer it, as for a machine that halts before its
/// network comes up.
pub(crate) fn vaulted_card() -> Card {
    card("52:54:00:00:03:01", Some(0x10), user_network())
}

/// The vaulted machine's office, which nothing but the machine is on: what
/// its `WireGuard` access beside the wire is asked about is the machine's.
pub(crate) fn vaulted_office() -> Card {
    card("52:54:00:00:03:02", Some(0x11), user_network())
}

/// The provider its PPPoE session dials: the account the fixture names, and
/// the password the test puts in its vault -- the only ones it lets in, by
/// `proof` first.
pub(crate) fn its_provider(at: &Path, proof: Proof) -> Concentrator {
    Concentrator::start(
        at,
        Terms {
            account: "atomos".to_owned(),
            password: atomos_secret::SecretBox::new(Box::from(&b"the ISP's password"[..])),
            proof,
            beyond: false,
        },
    )
    .unwrap_or_else(|why| panic!("the provider: {why}"))
}

/// The passphrase of the administrator key in this test, which opens the
/// project's vault.
pub(crate) const PASSPHRASE: &str = "a passphrase for an acceptance test";

/// The acceptance tests' administrator key, one for every test: made by
/// the first `atomos admin init`, and opened by every one after it
/// ([`admitted`]).
pub(crate) const ADMINISTRATOR_KEY: &str = concat!(
    env!("CARGO_TARGET_TMPDIR"),
    "/acceptance-administrator/id_atomos"
);

/// The acceptance tests' administrator admitted to the project `project` --
/// a project's directory or one of its files -- as `atomos admin init`
/// admits a person: with [`ADMINISTRATOR_KEY`], made once, by whichever test
/// comes first ([`admitted_at`]); then, as a person writes what `atomos
/// validate` asks for next, the choices that apply from the admission on
/// written with the values recommended -- the networks a pushed version may
/// arrive on (`updates.reachable_from`, decision 0098), where its files do
/// not write them already.
///
/// [`admitted_at`]: crate::common::administrator::admitted_at
///
/// Never a project of a fixture its tests build without an administrator
/// ([`built_without_an_administrator`]) but one of the forms stage 2
/// validates admitted: a test that admits one is told to take it off that
/// list, or to name the form it builds.
///
/// [`built_without_an_administrator`]: crate::common::fixtures::built_without_an_administrator
pub(crate) fn admitted(project: &std::ffi::OsStr) {
    let path = Path::new(project);
    let file = if path.is_dir() {
        path.join(atomos_config::project::FILE)
    } else {
        path.with_file_name(atomos_config::project::FILE)
    };
    let declared = std::fs::read_to_string(&file).expect("the project");
    let named = declared
        .lines()
        .find_map(|line| line.strip_prefix("name: "))
        .expect("the project's name");
    for (fixture, name, _) in crate::common::fixtures::built_without_an_administrator() {
        let formed = crate::common::fixtures::FORMS
            .iter()
            .any(|form| form.fixture == fixture);
        assert!(
            named != name || formed,
            "{fixture} is built without an administrator \
             (data/built-without-an-administrator.tsv): take it off that list, or name the \
             form this test builds in tests/common/fixtures.rs's FORMS, and stage 2 validates \
             it admitted"
        );
    }
    crate::common::administrator::admitted_at(Path::new(ADMINISTRATOR_KEY), project, PASSPHRASE);
    atomos_config::recommended::write(&file).expect("its choices written");
}

/// `atomos <arguments>`, with these lines on standard input, done within
/// [`Timeout::Start`]: what it said.
///
/// [`Timeout::Start`]: atomos_testkit::timeout::Timeout::Start
pub(crate) fn atomos_typed(arguments: &[&std::ffi::OsStr], typed: &[&str]) -> String {
    crate::common::administrator::atomos_typed_as(ADMINISTRATOR_KEY.as_ref(), arguments, typed)
}

/// `atomos <arguments>`, an `atomos install` -- which builds the machine
/// before it writes its disks -- done within [`Timeout::Build`]: what it
/// said.
///
/// [`Timeout::Build`]: atomos_testkit::timeout::Timeout::Build
pub(crate) fn atomos_installed(arguments: &[&std::ffi::OsStr]) -> String {
    crate::common::administrator::atomos_typed_within(
        ADMINISTRATOR_KEY.as_ref(),
        arguments,
        &[],
        atomos_testkit::timeout::Timeout::Build,
    )
}

/// What the vaulted machine cannot make true in its harness: past the PPPoE
/// provider there is no world, so its resolver -- which it runs because it
/// serves its `WireGuard` network -- has no upstream to reach, and its
/// fetcher no threat feed. Its clock it keeps all the same: a guest under
/// KVM reads its hypervisor's (M5.7).
pub(crate) const BEHIND_THE_PROVIDER: &[(&str, &str)] = &[
    (
        "dns:reaches/",
        "the harness's provider answers PPP and nothing past it: there is no resolver to reach",
    ),
    (
        "dns:answers_for_the_world",
        "and so nothing to forward a query to",
    ),
    (
        "dns:refuses_rebinding",
        "and nothing to answer with a private address either",
    ),
    ("dns:validates", "nor any signed answer to check"),
    ("dns:refuses_forgeries", "nor a forged one to refuse"),
    (
        "dns:threats/feodo",
        "nor a threat feed to fetch, which comes from the internet: the resolver loads no \
         list, and says no version of one",
    ),
];

/// The ids, or beginnings of ids, a list of what is not built names: what a
/// machine's daemon is told fails where it boots ([`Disk::failing`]), so
/// that it does not wait for those to settle -- and the test still checks
/// that each failed.
pub(crate) fn named<'a>(not_built: &'a [(&'a str, &'a str)]) -> Vec<&'a str> {
    not_built.iter().map(|(claim, _)| *claim).collect()
}

/// The vaulted fixture's project in `at`, its machine's file changed as
/// `changed` says, with the project's vault made as an operator makes it:
/// the ISP's password set and the key its domain is kept with -- the server
/// key of each `WireGuard` access and the internal CA's root are the build's
/// to make. Answers the machine's file.
pub(crate) fn vaulted(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, VAULTED_CONFIGURATION);
    let configuration = at.join("vaulted.atomos.yaml");
    std::fs::write(
        &configuration,
        changed(std::fs::read_to_string(VAULTED_CONFIGURATION).expect("the fixture")),
    )
    .expect("a writable configuration");
    let project = at.as_os_str();
    admitted(project);
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), project, "isp".as_ref()],
        &[PASSPHRASE, "the ISP's password"],
    );
    // As `tsig-keygen` prints a key's secret: 32 bytes, base64.
    atomos_typed(
        &["vault".as_ref(), "set".as_ref(), project, "tsig".as_ref()],
        &[PASSPHRASE, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="],
    );
    configuration
}

/// A build of the vaulted machine's project in `at`, its disk written by
/// the installer ([`super::building::its_raw_disk`]): the project's vault's
/// passphrase typed, from which the build makes the machine's own vault.
/// The machine's own passphrase, which its hypervisor is handed.
pub(crate) fn vaulted_built(at: &Path, configuration: &Path) -> String {
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "passphrase_vaulted");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    own
}

/// What the vaulted machine answers of what its vault opens, each by its
/// claim.
pub(crate) const VAULTED_CLAIMS: &[&str] = &[
    "vault:held_open/hypervisor",
    "vault:opened_by/hypervisor",
    "vault:not_opened_degrades/hypervisor",
    // Ordered after the system bus, as the machine's systemd loaded the
    // keyring's unit: it stops before the bus.
    "vault:ordered_after_the_bus",
    // NetworkManager took the keyring, asked it for the PPPoE password once
    // the provider answered, and was given it (decision 0032) -- and the
    // session is up, which the provider lets happen with that password
    // alone.
    "vault:known_to_networkmanager",
    "networks:secret_from_vault/external",
    "networks:pppoe_session/external",
    // And the WireGuard access's key, which only the keyring can have
    // given NetworkManager: the tunnel is up with its address, answers
    // on its port, holds a key and lets its peer in (Q-132).
    "networks:up/vpn",
    "wireguard:keyed/vpn",
    "wireguard:listens/vpn",
    "wireguard:peer/vpn/sensor-hall",
    "wireguard:routed/vpn/sensor-hall",
    "firewall:reverse_path/vpn",
    // And beside the office's wire: the tunnel up with the machine's
    // address there alone, the laptop routed through it, and the wire
    // answering for the laptop's address.
    "networks:up/office",
    "wireguard:up/office",
    "wireguard:keyed/office",
    "wireguard:listens/office",
    "wireguard:peer/office/branch-office",
    "wireguard:routed/office/branch-office",
    "firewall:reverse_path/office-wg",
    "wireguard:proxied/office",
    // And the program that keeps the domain: given its key by the keyring,
    // confined, reading its settings as the build wrote them, and
    // learning the address the PPPoE session brought -- which it then
    // fails to keep here, past a provider that answers nothing else: the
    // record is the prober's to ask, standing for the provider, below.
    "dyndns:given",
    "dyndns:reads/protocol",
    "dyndns:reads/server",
    "dyndns:reads/key_name",
    "dyndns:reads/interface",
    "dyndns:learns/external",
    "hardening:confined/atomos-dyndns.service",
    "hardening:running/atomos-dyndns.service",
    // And the clock served over NTS (Q-263): `atomos-time serve` given the
    // certificate the keyring issues from the internal CA's servers'
    // intermediate at every boot. What the office's clients are shown is the prober's to
    // ask, from the network, in the vaulted machine's atomos-test.
    "time:nts_given",
];

/// What the vaulted machine does not do where its vault does not open, each
/// claim's beginning and why (Q-499, roadmap M7.34): exactly what needs a
/// secret of the vault -- nothing else stays down. The clock is kept:
/// the time server's NTS certificate is optional to it (the coordinator's
/// ruling of 2026-12-24).
pub(crate) const WITHOUT_ITS_VAULT: &[(&str, &str)] = &[
    (
        "vault:held_open/",
        "the keyring is up without the vault, and says so instead",
    ),
    (
        "networks:secret_from_vault/external",
        "NetworkManager is given no PPPoE password",
    ),
    (
        "networks:pppoe_session/external",
        "and so no session comes up, though the provider answers",
    ),
    (
        "networks:way_out/external",
        "and so the machine has no way out",
    ),
    (
        "networks:serves_nothing/external",
        "nor is the session's link there to be asked whether DHCP serves on it",
    ),
    ("networks:up/vpn", "the WireGuard access is given no key"),
    ("networks:up/lab", "nor the lab's"),
    (
        "wireguard:listens/",
        "nor any tunnel its key, so none is there",
    ),
    ("wireguard:keyed/", "with no key of its own"),
    ("wireguard:peer/", "and no peer"),
    ("wireguard:routed/", "and no route to one"),
    ("wireguard:up/office", "the office's tunnel among them"),
    (
        "dyndns:reads/",
        "the program that keeps the domain needs the vault's key, and does not start",
    ),
    ("dyndns:learns/", "so it learns no address"),
    ("dyndns:given", "and is given no key"),
    (
        "hardening:running/atomos-dyndns.service",
        "nor is it running",
    ),
    (
        "time:answers/vpn",
        "the clock is kept and served, but not on the tunnels, which are not up",
    ),
    ("time:answers/lab", "the lab's among them"),
    (
        "updates:receiver_",
        "the receiver of pushed versions is given the vault's key, and does not start: no \
         version is pushed to the machine until its vault is recovered",
    ),
];

/// The operator's own tests of the vaulted machine's clock (Q-186): the
/// certificate it agrees NTS keys with, trusted as a device given the
/// instance's root trusts it, and the port, which speaks TLS.
pub(crate) const OPERATORS_TESTS_OF_THE_CLOCK: &str = "\ntests:\n  - name: the-clock-is-trusted\n    tls: \
                                            vaulted.office.example.com:4460\n    from: office\n  \
                                            - name: the-clock-is-encrypted\n    encrypted: \
                                            tcp/4460\n    from: office\n  - name: \
                                            the-clock-is-audited\n    audit: \
                                            vaulted.office.example.com:4460\n    from: office\n";

/// The vaulted configuration built above as `atomos test` tests it -- its
/// build the cache's -- booted twice, the second time to break what it
/// claims (Q-239): the tunnel beside the office's wire,
/// the program that keeps its domain and the record it keeps, the session
/// and the keyring, each mended again -- and the sensor on the network of its
/// own `WireGuard` makes, which the prober joins as, with the file the build
/// made it (Q-159), and the provider of its domain, which the prober stands
/// for (Q-135).
pub(crate) fn the_vaulted_machine_as_atomos_test_tests_it(at: &Path, configuration: &Path) {
    // Its cables and the world's resolvers are the gateway's to disturb: a session's keepalive outlasts ten seconds of cable, and a
    // resolver gone is the same to both. What only this machine is -- its
    // provider hanging up, after which it dials again at another address
    // its domain and its devices follow -- is disturbed here. A reset and a
    // reboot, each a round more of the prober's audits, are the release tier's
    // here, the vault copy's and the radio's in a merge (Q-189).
    // The machine's keys directory the build above kept, as one machine has
    // one: its vault and the passphrase the project's vault keeps for it are
    // one pair, and a build without the vault is refused.
    let keys = at.join("keys");
    let keys = keys.to_str().expect("a workspace's path in UTF-8");
    let (said, passed) = atomos_test_told(
        configuration,
        at,
        &[
            "--yes",
            "--keys",
            keys,
            "--leave-out",
            "disk",
            "--unbroken",
            FIREWALL_ANSWERS,
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
            "--leave-out",
            "cables",
            "--leave-out",
            "dns",
            "--leave-out",
            "reset",
            "--leave-out",
            "reboot",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    // The clock of the internal CA's, asked by the instance's root from the
    // keys directory beside the configuration (Q-198): trusted as a device
    // that was given it trusts it, and audited with its chain (Q-249), by
    // the claims and by the operator's own tests of it. The sensor, joined
    // from the internet with its own file. And the domain, kept at the
    // provider the prober stands for with the key the vault holds: the
    // address the PPPoE session brought (Q-135). And the lab, whose camera's
    // key is its own, asked from as the test's own device there (Q-251).
    for claim in [
        "time:nts/office",
        "time:nts_audited/office",
        "wireguard:joined/vpn/sensor-hall",
        "dyndns:kept",
        "firewall:closed/lab->external",
        "tests:the-clock-is-trusted",
        "tests:the-clock-is-audited",
        "tests:the-clock-is-encrypted",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}

/// The file the build made for the sensor, whose pair is the build's (Q-158):
/// kept for the operator alone, naming the device's key, the machine's --
/// the one the build wrote as it made the key -- and the domain it is
/// reached at.
/// That the machine lets that key in is `wireguard:peer/vpn/sensor-hall`'s.
pub(crate) fn the_sensor_is_handed_its_file(at: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let handed = at.join("keys/wireguard/sensor-hall/vpn.conf");
    let file = std::fs::read_to_string(&handed).expect("the sensor's file");
    let mode = std::fs::metadata(&handed)
        .expect("there")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the operator's alone");
    // Beside the project, where the build that made the key wrote it.
    let server = std::fs::read_to_string(at.join("atomos.project.keys/wireguard-vpn.pub"))
        .expect("the server's public half");
    for line in [
        format!("PublicKey = {}\n", server.trim()),
        "Endpoint = office.example.com:51820\n".to_owned(),
        "Address = 10.99.0.2/32\n".to_owned(),
        "AllowedIPs = 10.99.0.0/24\n".to_owned(),
    ] {
        assert!(file.contains(&line), "{line:?} in:\n{file}");
    }
    let private = std::fs::read_to_string(at.join("keys/wireguard-vpn-sensor-hall"))
        .expect("the device's key");
    assert!(file.contains(&format!("PrivateKey = {}\n", private.trim())));
}
