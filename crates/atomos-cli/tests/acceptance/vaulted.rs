// SPDX-License-Identifier: Apache-2.0

//! A machine whose vault opens at boot: built with its vault, behind the
//! provider it dials, opened by its TPM, and tested by `atomos test`; and
//! the machine that joins a WLAN beside its wire.

use std::path::{Path, PathBuf};

use atomos_provider_simulator::{Concentrator, Proof, Terms};
use atomos_qemu::machine::{Card, Network, StaticAddress};
use atomos_testkit::qemu::{Machine, card, user_network};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use super::atomos_test::{
    FIREWALL_ANSWERS, THE_FLAGSHIP_ATTACKS, THE_FLAGSHIP_BREAKS, atomos_test_told,
    broken_and_mended,
};
use super::building::{built_answering, output, started_from};
use super::disclosure;
use super::kept::{machine_id, vault_secret};
use super::login::output_as;
use super::vm::{in_its_project, root_logs_in};
use crate::common::administrator::Acknowledged;
use crate::common::fixtures::{edited, unlocked_by_a_passphrase, with_no_machine_sealed};

/// A machine on a wire that joins a WLAN too, with a radio and a sound
/// card: the drivers module's scenario.
pub(crate) const RADIO_CONFIGURATION: &str = "data/machines/radio/radio.atomos.yaml";

/// A virtual machine that opens its vault by its virtual TPM.
const VAULTED_CONFIGURATION: &str = "data/machines/vaulted/vaulted.atomos.yaml";

/// Its one card, in the slot its configuration names: on QEMU's own network
/// where nothing is to answer it, as for a machine that halts before its
/// network comes up.
pub(crate) fn vaulted_card() -> Card {
    card("52:54:00:00:03:01", Some(0x10), user_network())
}

/// The vaulted machine's office, on QEMU's user network: no other machine
/// of the test's is on it, but QEMU's own gateway and resolver are -- the
/// gateway the build host's way out, and its loopback at the gateway's
/// address, where a forwarded port comes in. What its `WireGuard` access
/// beside the wire is asked about is answered by the machine, or by QEMU
/// for the build host, never by a second machine.
pub(crate) fn vaulted_office() -> Card {
    vaulted_office_on(user_network())
}

/// [`vaulted_office`], plugged into `network`.
pub(crate) fn vaulted_office_on(network: Network) -> Card {
    card("52:54:00:00:03:02", Some(0x11), network)
}

/// Where the vaulted machine stands on its office: the first address of the
/// range its project gives the office, which the machine provides.
pub(crate) fn on_its_office() -> StaticAddress {
    StaticAddress::new(std::net::Ipv4Addr::new(192, 168, 10, 1), 24)
        .expect("an address QEMU's network can stand beside")
}

/// The vaulted fixture, as root logs in to it over SSH from its office by the
/// key its build makes: how the test reads the machine's journal, which the
/// vault's secrets are searched for in ([`super::disclosure`]). What it
/// raises is acknowledged by [`ROOT_READS_THE_JOURNAL`].
pub(crate) fn with_root_over_ssh(fixture: &str) -> String {
    edited(
        fixture,
        "\nacknowledge:\n",
        "\nssh:\n  reachable_from: [office]\n  users:\n    - user: root\n      keys: [generate]\n\n\
         acknowledge:\n",
    )
}

/// What [`with_root_over_ssh`] raises, and why the vaulted machine's test
/// builds it anyway.
pub(crate) const ROOT_READS_THE_JOURNAL: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads the machine's journal as root, by the key its build made",
}];

/// The password of the account its provider lets in: what the test puts in
/// its vault, and what a capture of the line is searched for.
pub(crate) const ISP_PASSWORD: &str = "the ISP's password";

/// The provider its PPPoE session dials: the account the fixture names, and
/// the password the test puts in its vault -- the only ones it lets in, by
/// `proof` first.
pub(crate) fn its_provider(at: &Path, proof: Proof) -> Concentrator {
    Concentrator::start(
        at,
        Terms {
            account: "atomos".to_owned(),
            password: atomos_secret::SecretBox::new(Box::from(ISP_PASSWORD.as_bytes())),
            proof,
            beyond: false,
        },
    )
    .unwrap_or_else(|why| panic!("the provider: {why}"))
}

/// The passphrase of the administrator key in this test, which opens the
/// project's vault.
pub(crate) const PASSPHRASE: &str = "a passphrase for an acceptance test";

/// What `atomos admin init` keeps of the acceptance tests' administrator,
/// in the order it keeps them: the key, its public half, and the seed its
/// keys come from (decision 0452).
const ADMINISTRATOR_FILES: [&str; 3] = ["id_atomos", "id_atomos.pub", "id_atomos.seed"];

/// The revision of the form the administrator's files are kept in: raised
/// where one of them is kept in another form under the same name.
const ADMINISTRATOR_FORM: u32 = 1;

/// The acceptance tests' administrator key, one for every test: made by
/// the first `atomos admin init`, and opened by every one after it
/// ([`admitted`]). Its directory is named for what it holds
/// ([`atomos_cli::program::named_for`]): a key a tree made before an
/// administrator's keys came from one sealed seed still lies in the
/// targets of trees built then, and a test that met it there found a seed
/// no key beside it opened.
pub(crate) fn administrator_key_file() -> PathBuf {
    atomos_cli::program::named_for(
        &Path::new(env!("CARGO_TARGET_TMPDIR")).join("acceptance-administrator"),
        &ADMINISTRATOR_FILES,
        ADMINISTRATOR_FORM,
    )
    .join("id_atomos")
}

/// The acceptance tests' administrator admitted to the project `project` --
/// a project's directory or one of its files -- as `atomos admin init`
/// admits a person: with [`administrator_key_file`], made once, by whichever test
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
    crate::common::administrator::admitted_at(&administrator_key_file(), project, PASSPHRASE);
    atomos_config::recommended::write(&file).expect("its choices written");
}

/// `atomos <arguments>`, handed these lines as a person or a script hands
/// them (`crate::common::given`), done within
/// [`Timeout::Start`]: what it said.
///
/// [`Timeout::Start`]: atomos_testkit::timeout::Timeout::Start
pub(crate) fn atomos_typed(arguments: &[&std::ffi::OsStr], typed: &[&str]) -> String {
    crate::common::administrator::atomos_typed_as(
        administrator_key_file().as_ref(),
        arguments,
        typed,
    )
}

/// `secret` stored as the entry `entry` of the vault of `project` -- a
/// project, its directory or one of its machines' files -- by `atomos vault
/// set --file -` as [`atomos_typed`] runs it, the passphrase [`PASSPHRASE`]:
/// what it said.
pub(crate) fn atomos_stored((project, entry): (&std::ffi::OsStr, &str), secret: &str) -> String {
    crate::common::administrator::atomos_stored_as(
        administrator_key_file().as_ref(),
        (project, entry),
        (PASSPHRASE, secret),
    )
}

/// `atomos <arguments>`, an `atomos install` -- which builds the machine
/// before it writes its disks -- done within [`Timeout::Build`]: what it
/// said.
///
/// [`Timeout::Build`]: atomos_testkit::timeout::Timeout::Build
pub(crate) fn atomos_installed(arguments: &[&std::ffi::OsStr]) -> String {
    crate::common::administrator::atomos_typed_within(
        administrator_key_file().as_ref(),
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
    ("dns:explains_refusals", "nor a refusal of one to explain"),
    (
        "dns:threats/feodo",
        "nor a threat feed to fetch, which comes from the internet: the resolver loads no \
         list",
    ),
    ("dns:threats/feodo/version", "and says no version of one"),
];

/// The ids, or beginnings of ids ending in `/` or `:`, a list of what is
/// not built names ([`atomos_test_world::selection::names`]): what a
/// machine's daemon is told fails where it boots
/// ([`atomos_testkit::qemu::failing`]), so that it does not wait for those
/// to settle -- and the test still checks that each failed.
pub(crate) fn named<'a>(not_built: &'a [(&'a str, &'a str)]) -> Vec<&'a str> {
    not_built.iter().map(|(claim, _)| *claim).collect()
}

/// The vaulted fixture's project in `at`, its machine's file changed as
/// `changed` says, with the project's vault made as an operator makes it:
/// the ISP's password set and the key its domain is kept with -- the server
/// key of each `WireGuard` access and the project's CA root are the build's
/// to make. Answers the machine's file.
pub(crate) fn vaulted(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    vaulted_with_its_project(at, changed, str::to_owned)
}

/// [`vaulted`], the machine's file as `changed` makes it of the fixture's
/// with its vault opened by a passphrase typed at its console rather than
/// by its TPM ([`unlocked_by_a_passphrase`]), and its project's file
/// without what only a machine its TPM opens raises
/// ([`with_no_machine_sealed`]). Answers the machine's file.
pub(crate) fn vaulted_typed(at: &Path, changed: impl FnOnce(String) -> String) -> PathBuf {
    vaulted_with_its_project(
        at,
        |fixture| unlocked_by_a_passphrase(&changed(fixture)),
        with_no_machine_sealed,
    )
}

/// [`vaulted`], its project's file as `project` makes it of the fixture's.
fn vaulted_with_its_project(
    at: &Path,
    changed: impl FnOnce(String) -> String,
    project: fn(&str) -> String,
) -> PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    in_its_project(at, VAULTED_CONFIGURATION);
    let declared = at.join(atomos_config::project::FILE);
    let fixture = std::fs::read_to_string(&declared).expect("the project");
    std::fs::write(&declared, project(&fixture)).expect("a writable project");
    let configuration = at.join("vaulted.atomos.yaml");
    std::fs::write(
        &configuration,
        changed(std::fs::read_to_string(VAULTED_CONFIGURATION).expect("the fixture")),
    )
    .expect("a writable configuration");
    let project = at.as_os_str();
    admitted(project);
    atomos_stored((project, "isp"), "the ISP's password");
    // As `tsig-keygen` prints a key's secret: 32 bytes, base64.
    atomos_stored(
        (project, "tsig"),
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
    );
    // Each device's preshared key, kept as `atomos vpn add` keeps the one
    // of a device the project lets in already (decision 0066): the router
    // mixes it into every handshake, and the prober joins as the sensor
    // with it from the test's copy of the vault.
    for device in DEVICES {
        preshared_kept(project, device);
    }
    configuration
}

/// The preshared key of `device` -- its name, network and key, as the
/// project at `project` lets it in -- kept in the project's vault as `atomos
/// vpn add` keeps the one its side made ([`PRESHARED`]): what every project
/// that lets a foreign device in holds (decision 0066).
pub(crate) fn preshared_kept(project: &std::ffi::OsStr, device: (&str, &str, &str)) {
    crate::common::administrator::atomos_vpn_added_as(
        &administrator_key_file(),
        project,
        device,
        (PASSPHRASE, PRESHARED),
    );
}

/// The devices the vaulted project lets in: each name, network and key, as
/// its file writes them.
const DEVICES: [(&str, &str, &str); 3] = [
    (
        "sensor-hall",
        "vpn",
        "1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM=",
    ),
    (
        "camera",
        "lab",
        "AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI=",
    ),
    (
        "branch-office",
        "office",
        "+/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=",
    ),
];

/// The preshared key the vaulted project keeps for each of its devices:
/// 32 bytes, as `wg genpsk` prints them.
const PRESHARED: &str = "cHJlc2hhcmVkIGtleSBvZiB0aGUgdmF1bHRlZCBsYWI=";

/// A build of the vaulted machine's project in `at`, its disk written by
/// the installer ([`super::building::its_raw_disk`]): the project's vault's
/// passphrase typed, from which the build makes the machine's own vault.
/// The machine's own passphrase, which gives the unlock key the test's
/// stand-in for atomos Setup seals to its TPM
/// ([`super::building::setup_credential`]).
pub(crate) fn vaulted_built(at: &Path, configuration: &Path) -> String {
    built_answering(
        at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let own = vault_secret(at, "machines/vaulted/passphrase");
    assert_ne!(own, PASSPHRASE, "the machine's passphrase is its own");
    own
}

/// What the vaulted machine answers of what its vault opens, each by its
/// claim.
pub(crate) const VAULTED_CLAIMS: &[&str] = &[
    "vault:held_open/tpm",
    "vault:opened_by/tpm",
    "vault:not_opened_stops_itself/tpm",
    "vault:not_opened_falls_back/tpm",
    "vault:network_never_waits/tpm",
    // Its seal on the ESP it started from, which atomos Setup's stand-in
    // made at its first start. The moment the seal opens in is claimed by
    // its SSH host key's claims, which is sealed too.
    "vault:sealed/tpm",
    // NetworkManager took the keyring, asked it for the PPPoE password once
    // the provider answered, and was given it (decision 0032) -- and the
    // session is up, which the provider lets happen with that password
    // alone -- dialled only once the keyring had it to give, the vault
    // opened late in a test image, and never refused by the provider
    // before it came up.
    "vault:known_to_networkmanager",
    "networks:secret_from_vault/external",
    "networks:pppoe_session/external",
    "networks:pppoe_dials_with_its_password/external",
    // And the WireGuard access's key, which only the keyring can have
    // given NetworkManager: the tunnel is up with its address, answers
    // on its port, holds a key and lets its peer in (Q-132).
    "networks:up/vpn",
    "wireguard:keyed/vpn",
    "wireguard:listens/vpn",
    "wireguard:peer/vpn/sensor-hall",
    "wireguard:routed/vpn/sensor-hall",
    // And each device's preshared key, which only the keyring can have
    // given NetworkManager, with the access's key (decision 0066).
    "wireguard:preshared_from_vault/vpn/sensor-hall",
    "wireguard:preshared_from_vault/lab/camera",
    "wireguard:preshared_from_vault/office/branch-office",
    "firewall:reverse_path/vpn",
    // And the test's own device on each network of its own with room for
    // one, let in by the profile the test's layer laid over the image's
    // (Q-251).
    "wireguard:test_peer/vpn",
    "wireguard:test_peer/lab",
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
    ("networks:up/vpn", "the WireGuard access is given no key"),
    ("networks:up/lab", "nor the lab's"),
    (
        "wireguard:listens/",
        "nor any tunnel its key, so none is there",
    ),
    ("wireguard:keyed/", "with no key of its own"),
    ("wireguard:peer/", "and no peer"),
    ("wireguard:routed/", "and no route to one"),
    (
        "wireguard:preshared_from_vault/",
        "nor any device its preshared key",
    ),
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
        "hardening:running/atomos-resolver-tls.service",
        "the resolver's front over TLS is given no certificate by the keyring, and does not \
         start: the networks are answered over plain DNS alone",
    ),
    ("dns:answered_over_tls/", "so nothing is answered over TLS"),
    (
        "time:answers/vpn",
        "the clock is kept and served, but not on the tunnels, which are not up",
    ),
    ("time:answers/lab", "the lab's among them"),
    (
        "updates:receiver_powerless",
        "the receiver of pushed versions is given the vault's key, and does not start: no \
         version is pushed to the machine until its vault is recovered",
    ),
    (
        "updates:receiver_unnetworked",
        "nor is it there to be asked",
    ),
    ("updates:receiver_unix_alone", "nor what it reaches"),
    ("updates:receiver_sees_its_sockets", "nor what it sees"),
    (
        "networks:pppoe_dials_with_its_password/external",
        "and NetworkManager dials with no password the keyring gave",
    ),
    (
        "wireguard:test_peer/",
        "nor is the test's own peer let into a tunnel that is not there",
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
/// own `WireGuard` makes, which the prober joins as, with the pair the test
/// world makes for it and the preshared key the project's vault keeps for it
/// (Q-251, decision 0066), and the provider of its domain, which the prober stands
/// for (Q-135).
pub(crate) fn the_vaulted_machine_as_atomos_test_tests_it(at: &Path, configuration: &Path) {
    // Its cables and the world's resolvers are the gateway's to disturb: a session's keepalive outlasts ten seconds of cable, and a
    // resolver gone is the same to both. What only this machine is -- its
    // provider hanging up, after which it dials again at another address
    // its domain and its devices follow -- is disturbed here. A reset and a
    // reboot, each a round more of the prober's audits, are the release tier's
    // here, the vault copy's and the radio's in a merge (Q-189).
    let (said, passed) = atomos_test_told(
        configuration,
        at,
        &[
            "--yes",
            "--leave-out",
            "disk",
            "--unbroken",
            FIREWALL_ANSWERS,
            "--unbroken",
            THE_FLAGSHIP_BREAKS,
            "--leave-out",
            THE_FLAGSHIP_ATTACKS,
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
    // from the internet as the test world's own device there, whose pair
    // the test world alone makes and whose public half the project writes
    // (Q-251, D-20261229-2152-19). And the domain, kept at the
    // provider the prober stands for with the key the vault holds: the
    // address the PPPoE session brought (Q-135). And the lab, whose camera's
    // key is its own, asked from as the test's own device there (Q-251) --
    // which the lab's profile lets in: broken by taking the profile down and
    // mended by starting it again, the device is in the tunnel again once
    // the profile is, with nothing to put it back. And each access's
    // ceiling, spent by nothing sent in its device's name (attack-r9-1):
    // the device's handshake made anew under initiations no key made from
    // its own address -- broken by the count line before, each initiation
    // from an answered address counted.
    let proven = [
        "firewall:proven/external/udp/51820",
        "firewall:proven/external/udp/51822",
    ];
    broken_and_mended(&said, &proven);
    for claim in [
        "firewall:proven/external/udp/51820",
        "firewall:proven/external/udp/51822",
        "wireguard:test_peer/lab",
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

/// The journal of the vaulted machine's boot, every field of every record as
/// `journalctl --output=export` writes it, read by root over SSH through
/// `port` with the key its build made in `at`; then the machine powered
/// off, its disk as it left it: an ordinary shutdown, by the power button,
/// as a person ends a day, held up by nothing.
pub(crate) fn its_journal_and_powered_off(at: &Path, machine: &mut Machine, port: u16) -> Vec<u8> {
    let key = at.join("keys/ssh-root");
    root_logs_in(machine, port, &key);
    let journal = output_as(
        "root",
        port,
        &key,
        "journalctl --boot --no-pager --output=export",
        Timeout::Start,
    );
    super::booted::powered_off_at_once(machine);
    journal
}

/// A vault secret reaches only its named consumer (class S, decision 0279,
/// [`super::disclosure`]): none of the vaulted machine's secrets in `at` --
/// its vault's entries, its own passphrase `own` and the administrator's --
/// on its console (`said`), in its boot's journal (`journal`, every field of
/// every record as `journalctl --output=export` writes it), on the disk it
/// left behind, powered off, or in the system its image carries; each place
/// beside its control.
pub(crate) fn every_secret_reaches_only_its_consumer(
    at: &Path,
    own: &str,
    (said, journal): (&str, &[u8]),
) {
    let system = output(at, "root.raw");
    let secrets = disclosure::of_the_machine(&system, own);
    // The ID atomos-init said, which it keeps on the ESP: what the machine
    // itself wrote to its disk.
    let (id, _) = machine_id(said);
    disclosure::none_in(
        "the console",
        said.as_bytes(),
        format!("the machine ID is {id}").as_bytes(),
        &secrets,
    );
    // The keyring's record of the moment the password passed to
    // NetworkManager, the consumer its configuration names: its
    // keyring-network-secret-given entry's text, the network and the setting
    // first.
    disclosure::none_in(
        "the boot's journal",
        journal,
        b"external, pppoe.password: NetworkManager was given its secret",
        &secrets,
    );
    // The disk the machine wrote -- the overlay over what the build wrote --
    // read as the machine reads it, whole.
    let raw = at.join("as-left.raw");
    ended_well(
        Run::new("qemu-img")
            .args(["convert", "-O", "raw"])
            .args([started_from(at), raw.clone()]),
    );
    disclosure::none_on_the_disk("the disk the machine left", &raw, id.as_bytes(), &secrets);
    std::fs::remove_file(&raw).expect("the raw disk taken away");
    // Every file of the system, read whole -- its squashfs compresses what
    // a search of its bytes would not see -- as `unsquashfs` writes them,
    // after their definitions; the carried vault's line of the PPPoE
    // password's entry, whose name it keeps in the clear, the control.
    let every_file = at.join("system.pseudo");
    ended_well(
        Run::new("/usr/bin/unsquashfs")
            .args(["-pf"])
            .args([&every_file, &system]),
    );
    disclosure::none_in(
        "the system its image carries",
        std::fs::File::open(&every_file).expect("the system's files, written"),
        b"\nisp\t",
        &secrets,
    );
    std::fs::remove_file(&every_file).expect("the system's files taken away");
}

/// `run` run to its end, within a build's time: and ended well.
fn ended_well(run: Run) {
    let out = run
        .timeout(Timeout::Build)
        .output()
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
