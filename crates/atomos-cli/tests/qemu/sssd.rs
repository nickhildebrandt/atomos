// SPDX-License-Identifier: Apache-2.0

//! SSSD's NSS responder, recorded as Debian ships it (roadmap M15.115;
//! CONTRIBUTING §7 rule 18, "Real peers, recorded"): the replies
//! `atomos_accounts::sssd` reads, as Debian 13's own SSSD writes them, kept
//! in `crates/atomos-accounts/data/sssd/debian-13.tsv` and read
//! there by the reader's tests and the fuzz target's seeds.
//!
//! A throwaway machine, never a build machine itself (the coordinator,
//! 2026-12-28): Debian 13's own cloud image as Debian publishes it -- its
//! digest pinned, fetched through the engine's own verified download --
//! under Secure Boot with Microsoft's UEFI CAs in its db. What the test
//! hands it is systemd's credentials alone, the units that set it up and
//! record, and a disk of what they need: Debian's `sssd-common` and
//! `sssd-proxy`, pinned, which `apt-get` installs with what they depend on
//! from Debian's archive; SSSD's configuration, one domain whose accounts
//! are `/etc/passwd`'s (the proxy provider, no range of subordinate ids
//! served); and a recorder, a client of SSSD's protocol written from SSSD's
//! own client in C, apart from atomos's reader
//! (`tests/fixtures/debian/sssd-recorder.c`). It asks the protocol's
//! version; a user's entry, of a user the domain knows and of one it does
//! not; and the ranges of a user without any and of a user it does not
//! know. What it recorded is held to the fixture, which `ATOMOS_BLESS=1`
//! writes.
//!
//! The one reply a machine without a FreeIPA domain cannot give, a range
//! served from one, stays open under M15.115 until 2027-01-31.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{Credential, Display, Format, Written};
use atomos_testkit::qemu::{
    self, Firmware, Machine, Machines, NETWORK_CARD, card, described, plain, user_network,
    workspace,
};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use crate::ubuntu::{
    MICROSOFT_UEFI_CA_2011, MICROSOFT_UEFI_CA_2023, Pinned, credential, disk, downloaded,
};

/// Debian 13's generic cloud image of 2026-12-17, its SHA-256 measured
/// from the file whose SHA-512 Debian's `SHA512SUMS` beside it gives
/// (`95353a3ba848...269867a2e42`, compared 2026-12-28).
const IMAGE: Pinned = Pinned {
    sources: &[
        "https://cloud.debian.org/images/cloud/trixie/20261217-2695/\
                debian-13-genericcloud-amd64-20261217-2695.qcow2",
    ],
    sha256: "439392024a2d372cd83d32f115196f3eec70436ae98a5d3adbf3f9232b1b4369",
    size: 341_835_776,
    name: "debian-13.qcow2",
    gone: "20261217-2695 is gone from Debian's cloud images: pin anew",
};

/// Debian 13's SSSD, as its `Packages` gives it: from Debian's archive or,
/// once it has let it go, from Debian's snapshot archive, which keeps
/// every file it published by its SHA-1.
const SSSD: [Pinned; 2] = [
    Pinned {
        sources: &[
            "https://deb.debian.org/debian/pool/main/s/sssd/\
             sssd-common_2.10.1-2+deb13u1_amd64.deb",
            "https://snapshot.debian.org/file/1df5bcc20516e574062e289ad4b421a1ef69cf74",
        ],
        sha256: "72317628a61ce4be8235ff8a6cd2a82b9b3d195521678c112d4a15db8fbdfbcc",
        size: 1_265_452,
        name: "sssd-common.deb",
        gone: SUPERSEDED,
    },
    Pinned {
        sources: &[
            "https://deb.debian.org/debian/pool/main/s/sssd/\
             sssd-proxy_2.10.1-2+deb13u1_amd64.deb",
            "https://snapshot.debian.org/file/8e1d8fd45a340b36071be7840ebd54b7ab84b6b8",
        ],
        sha256: "0aa1655b6cd7fd9bbaed2811d11cc74572d30133908a36403796b7e7076fbdca",
        size: 48_232,
        name: "sssd-proxy.deb",
        gone: SUPERSEDED,
    },
];

/// What it means that neither Debian's archive nor its snapshot archive
/// has a pinned package any more.
const SUPERSEDED: &str = "gone from Debian's archive and its snapshot archive: pin anew";

/// The memory the Debian machine is given, in mebibytes.
const MEMORY: std::num::NonZeroU64 = atomos_qemu::machine::mebibytes(2048);

/// The recording, which atomos's reader is held to.
const RECORDED: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../atomos-accounts/data/sssd/debian-13.tsv"
);

/// The recorder's source.
const RECORDER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/debian/sssd-recorder.c"
);

/// Where the payload is, in the machine.
const PAYLOAD: &str = "/run/payload";

/// SSSD's NSS responder's socket.
const SOCKET: &str = "/var/lib/sss/pipes/nss";

/// The user the domain knows, by `/etc/passwd`, and their id.
const KNOWN: (&str, u32) = ("ada", 1500);

/// A user id and a name the domain does not know.
const UNKNOWN: (&str, u32) = ("nobody-here", 4242);

/// What each unit says as it ends, before its name.
const ENDED: &str = "ATOMOS-DEBIAN ";

/// How the recorder begins each line it says.
const SAID: &str = "ATOMOS-SSSD ";

/// How the package's version is said.
const PACKAGE: &str = "ATOMOS-SSSD-PACKAGE ";

/// SSSD's configuration: one domain, whose accounts the C library's
/// `files` module gives (the proxy provider), and no range of
/// subordinate ids served -- what a machine without FreeIPA answers. The
/// NSS responder is started by its socket.
const CONFIGURATION: &str = "[sssd]\ndomains = local\n\n[domain/local]\nid_provider = proxy\n\
                             proxy_lib_name = files\nauth_provider = none\n";

/// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: scenario. Oracle:
/// reference (Debian 13's SSSD).
///
/// The recording of Debian's own SSSD is what that SSSD answers today:
/// each question asked of it by the recorder, its replies held to the
/// fixture atomos's reader is tested against.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn debian_s_sssd_answers_as_recorded() {
    let _machines = qemu::declared(Machines::of(1, MEMORY, Display::OF_A_MACHINE));
    let at = workspace();
    let payload = recorder_s_payload(&at);
    let firmware =
        Firmware::enrolled_beside(MICROSOFT_UEFI_CA_2023, &[MICROSOFT_UEFI_CA_2011], &at);
    let machine = Machine::start(
        &firmware,
        &at,
        &atomos_qemu::machine::Machine {
            processors: std::num::NonZeroU32::new(2).expect("two"),
            memory: MEMORY,
            disks: vec![
                disk(downloaded(&IMAGE), Format::Qcow2, None, Written::Discarded),
                disk(
                    payload,
                    Format::Directory,
                    Some("ATOMOS-PAYLOAD"),
                    Written::Discarded,
                ),
            ],
            cards: vec![card(NETWORK_CARD, None, user_network())],
            credentials: recording_units(&at),
            ..described(&at)
        },
    );
    let said = plain(&machine.until(&[&format!("{ENDED}done ")], Timeout::Scenario.duration()));
    drop(machine);
    eprintln!("{said}");
    for unit in ["setup", "record"] {
        assert_eq!(how_ended(&said, unit), "success 0", "{unit}");
    }
    let recorded = as_recorded(&said);
    eprintln!("the recording:\n{recorded}");
    atomos_testkit::golden::held(RECORDED, recorded);
}

/// The recording, as the fixture keeps it: what it is, then one line for
/// each packet, the question, which way it went and its bytes.
fn as_recorded(said: &str) -> String {
    let package = said
        .lines()
        .find_map(|line| line.split_once(PACKAGE).map(|(_, version)| version.trim()))
        .expect("the package's version said");
    let mut recorded = format!(
        "# SSSD's NSS responder as Debian 13 ships it, sssd-common {package}, one\n\
         # domain of the proxy provider over /etc/passwd and no range of\n\
         # subordinate ids served, recorded by crates/atomos-cli/tests/qemu/sssd.rs\n\
         # (ATOMOS_BLESS=1). The user {} is {}; {} and {} are\n\
         # unknown. Each packet in the bytes that went over the socket,\n\
         # x86-64's byte order.\n\
         # question\tway\tpacket\n",
        KNOWN.0, KNOWN.1, UNKNOWN.0, UNKNOWN.1
    );
    for line in said.lines() {
        let Some((_, packet)) = line.split_once(SAID) else {
            continue;
        };
        let words: Vec<&str> = packet.split_whitespace().collect();
        let [question, way, bytes] = words[..] else {
            panic!("a recorder's line of other words: {line}");
        };
        recorded.extend([question, "\t", way, "\t", bytes, "\n"]);
    }
    recorded
}

/// How the unit `unit` ended, as it said in `said`: its result and its
/// status.
fn how_ended<'a>(said: &'a str, unit: &str) -> &'a str {
    let marker = format!("{ENDED}{unit} ");
    said.lines()
        .find_map(|line| line.split_once(marker.as_str()).map(|(_, end)| end))
        .unwrap_or_else(|| panic!("{unit} said nothing as it ended"))
}

/// The payload the machine is handed, made in `at`: SSSD's packages and
/// configuration, the network, and the recorder.
fn recorder_s_payload(at: &Path) -> PathBuf {
    let payload = at.join("payload");
    std::fs::create_dir_all(&payload).expect("the payload's directory");
    for package in &SSSD {
        std::fs::copy(downloaded(package), payload.join(package.name))
            .unwrap_or_else(|why| panic!("{}, into the payload: {why}", package.name));
    }
    std::fs::write(payload.join("sssd.conf"), CONFIGURATION).expect("SSSD's configuration");
    std::fs::write(
        payload.join("wired.network"),
        "[Match]\nType=ether\n\n[Network]\nDHCP=yes\n",
    )
    .expect("the machine's network, into the payload");
    let ran = Run::new("cc")
        .current_dir(&payload)
        .args([
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
            "sssd-recorder",
            RECORDER,
        ])
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("cc: {}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "the recorder:\n{}",
        String::from_utf8_lossy(&ran.stdout)
    );
    payload
}

/// The units the machine is handed, each a credential of systemd's in a
/// file of `at`: the setup, the recording, and `done`, one after another,
/// each saying as it ends how it ended.
fn recording_units(at: &Path) -> Vec<Credential> {
    let (known, known_id) = KNOWN;
    let (unknown, unknown_id) = UNKNOWN;
    let setup = [
        "/usr/bin/udevadm wait --timeout=120 /dev/disk/by-id/virtio-ATOMOS-PAYLOAD-part1"
            .to_owned(),
        format!("/usr/bin/mkdir -p {PAYLOAD}"),
        format!("/usr/bin/mount -o ro /dev/disk/by-id/virtio-ATOMOS-PAYLOAD-part1 {PAYLOAD}"),
        format!("/usr/sbin/useradd --uid {known_id} --no-create-home {known}"),
        format!("/usr/bin/install -D -m 0600 {PAYLOAD}/sssd.conf /etc/sssd/sssd.conf"),
        format!(
            "/usr/bin/install -D -m 0644 {PAYLOAD}/wired.network \
             /run/systemd/network/20-wired.network"
        ),
        "/usr/bin/systemctl start systemd-networkd.service".to_owned(),
        "/usr/bin/networkctl reload".to_owned(),
        "/usr/lib/systemd/systemd-networkd-wait-online --any --ipv4 --timeout=120".to_owned(),
        "/usr/bin/apt-get update -o DPkg::Lock::Timeout=300".to_owned(),
        format!(
            "/usr/bin/apt-get install --yes --no-install-recommends -o DPkg::Lock::Timeout=300 \
             {PAYLOAD}/sssd-common.deb {PAYLOAD}/sssd-proxy.deb"
        ),
        "/usr/bin/systemctl restart sssd.service".to_owned(),
        "/usr/bin/systemctl start sssd-nss.socket".to_owned(),
        format!("/usr/bin/dpkg-query -W \"--showformat={PACKAGE}$${{Version}}\\n\" sssd-common"),
    ];
    let record = format!(
        "{PAYLOAD}/sssd-recorder {SOCKET} version passwd:{known_id} passwd:{unknown_id} \
         subid:{known} subid:{unknown}"
    );
    let services = [
        (
            "setup",
            setup
                .iter()
                .flat_map(|command| ["ExecStart=", command.as_str(), "\n"])
                .collect(),
        ),
        ("record", format!("ExecStart={record}\n")),
        ("done", "ExecStart=/usr/bin/true\n".to_owned()),
    ];
    let mut handed = Vec::new();
    let mut before: Option<String> = None;
    for (name, service) in services {
        let after = before
            .as_ref()
            .map_or_else(String::new, |unit| format!("Wants={unit}\nAfter={unit}\n"));
        let text = format!(
            "[Unit]\nDescription=SSSD recorded on Debian: {name}\n{after}\n[Service]\n\
             Type=oneshot\nTimeoutStartSec=20min\nStandardOutput=journal+console\n\
             StandardError=inherit\n{service}ExecStopPost=/usr/bin/echo \"{ENDED}{name} \
             ${{SERVICE_RESULT}} ${{EXIT_STATUS}}\"\n"
        );
        handed.push(credential(
            at,
            &format!("systemd.extra-unit.atomos-debian-{name}.service"),
            &text,
        ));
        before = Some(format!("atomos-debian-{name}.service"));
    }
    handed.push(credential(
        at,
        "systemd.unit-dropin.multi-user.target",
        "[Unit]\nWants=atomos-debian-done.service\n",
    ));
    // The printk rate limit off, as the kit's own machines have it on their
    // command line (`atomos_testkit::qemu::refusals::FITTING`), which
    // Debian's own boot loader does not take from a test: with no audit
    // daemon, past ten records in five seconds the kernel drops the rest
    // from the console, which the check of every machine's console refuses
    // as lost. systemd-sysctl reads it from its credential early at boot.
    handed.push(credential(
        at,
        "sysctl.extra",
        "kernel.printk_ratelimit = 0\n",
    ));
    handed
}
