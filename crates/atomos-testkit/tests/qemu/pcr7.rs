// SPDX-License-Identifier: Apache-2.0

//! PCR 7 across Secure Boot's certificate update of 2023 (archreview-r28,
//! R28-3): a machine whose firmware holds Microsoft's certificates of 2011
//! alone beside the run's own key, started under Secure Boot; the same
//! firmware after Microsoft's update of KEK and db, written by atomos's own
//! writer of the variable store (decision 0062), started again. Each start's
//! event log and PCRs are read by a probe the UKI's initramfs starts, and
//! held to `atomos_attestation::event_log`: each log replays to the PCRs
//! its start read, and PCR 7 predicted from the first start's log and the
//! update's new KEK and db is the PCR 7 the second start reads. The probe
//! hands both over on its port (`atomos_testkit::qemu::probe_data`), never
//! on the console, whose log QEMU now and then writes a byte of twice.
//!
//! What the two starts give is the oracle of the attestation crate's own
//! tests of the update case: run with `--nocapture`, the test prints each
//! start's PCRs and log, which its recorded starts `data/ovmf/2011.log`
//! and `2023.log`, each with its `.pcrs`, were recorded from.
//!
//! And PCR 7 across Secure Boot switched on (pcr7switch): a firmware whose
//! owner switched it off, started, then switched on at the menu
//! (`SecureBootEnable` 1); and one in setup mode, started, then its PK, KEK
//! and db put in. PCR 7 predicted from the first start's log, the UKI
//! named as the image the next start loads, is the PCR 7 the second reads.
//!
//! Microsoft's certificates are those Debian's `python3-virt-firmware`
//! carries, which its `virt-fw-vars --enroll-microsoft` enrols into a
//! guest's store: KEK CA 2011, the Windows Production PCA 2011 and the UEFI
//! CA 2011, then the KEK 2K CA 2023, the Windows UEFI CA 2023 and the
//! Microsoft UEFI CA 2023 the update adds.

use std::path::Path;

use atomos_attestation::event_log::prediction::{Change, Components, Database, SecureBoot};
use atomos_attestation::event_log::replay::Verified;
use atomos_attestation::event_log::{Log, variable};
use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_image::signature_list::{self, List, Signature, X509};
use atomos_image::signed_data::Presented;
use atomos_qemu::machine;
use atomos_qemu::variables::{AUTHENTICATED_KEYS, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};
use atomos_testkit::qemu::{
    Firmware, Machine, Machines, declared, described, esp, plain, probe_data, workspace,
};
use atomos_testkit::timeout::Timeout;

use super::{Parts, SMALL_GUEST_MEMORY, firmware, reported, uki_of};

/// Where Debian's `python3-virt-firmware` keeps the certificates it enrols.
const CERTIFICATES: &str = "/usr/lib/python3/dist-packages/virt/firmware/certs";

/// Microsoft's owner of every entry it publishes for KEK and db,
/// `77fa9abd-0359-4d32-bd60-28f4e78f784b`, as stored.
const MICROSOFT: [u8; 16] = [
    0xbd, 0x9a, 0xfa, 0x77, 0x59, 0x03, 0x32, 0x4d, 0xbd, 0x60, 0x28, 0xf4, 0xe7, 0x8f, 0x78, 0x4b,
];

/// The PCRs the probe reads: every one the PFP allots the firmware and the
/// boot (its table 1), but PCR 10, which the kernel's IMA extends without a
/// firmware's log.
const READ: [u32; 17] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 15, 16, 23];

/// What the probe does: the PCRs of the SHA-256 bank as the kernel reads
/// them, a line `<PCR> <value>` each, and the firmware's event log, whole,
/// each handed over on the probe's port as a piece of its own, `pcrs` and
/// `events` (`probe_data::SEND`).
const PROBE: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B mount -t securityfs securityfs /sys/kernel/security
for n in 0 1 2 3 4 5 6 7 8 9 11 12 13 14 15 16 23; do
  echo "$n $($B cat /sys/class/tpm/tpm0/pcr-sha256/$n)"
done > /pcrs
$B cat /sys/kernel/security/tpm0/binary_bios_measurements > /events
/bin/send pcrs /pcrs && /bin/send events /events && echo PROBE done
$B poweroff -f
"#;

/// The certificate `file` of [`CERTIFICATES`], from its PEM into DER.
fn certificate(file: &str) -> Vec<u8> {
    let path = Path::new(CERTIFICATES).join(file);
    let pem = std::fs::read_to_string(&path).unwrap_or_else(|why| {
        panic!(
            "{}: {why}; python3-virt-firmware is a host tool of the effect stage (ci/tools.tsv)",
            path.display()
        )
    });
    // The file says the certificate as text before its PEM, as `openssl
    // x509 -text` writes it: the base64 between the markers is what counts.
    let base64: String = pem
        .lines()
        .skip_while(|line| *line != "-----BEGIN CERTIFICATE-----")
        .skip(1)
        .take_while(|line| *line != "-----END CERTIFICATE-----")
        .collect();
    atomos_cryptography::base64::decode(&base64).expect("a certificate in PEM")
}

/// `certificates`, each a list of one, owned by Microsoft: as Microsoft
/// publishes its entries of KEK and db.
fn microsoft_s(certificates: &[&str]) -> Vec<u8> {
    let lists: Vec<List> = certificates
        .iter()
        .map(|file| {
            let data = certificate(file);
            List {
                kind: X509,
                header: Vec::new(),
                size: 16 + data.len(),
                signatures: vec![Signature {
                    owner: atomos_image::gpt::Guid::stored(MICROSOFT),
                    data,
                }],
            }
        })
        .collect();
    signature_list::bytes(&lists)
}

/// `firmware` with KEK and db each its own content followed by `kek` and
/// `db`, written into `at` as `name`, and the two contents written: as a
/// machine's KEK and db are after an update appends to them.
fn appended(
    firmware: &Firmware,
    at: &Path,
    name: &str,
    kek: &[u8],
    db: &[u8],
) -> (Firmware, [Vec<u8>; 2]) {
    let mut written = [Vec::new(), Vec::new()];
    let changed = firmware.changed(at, name, |store| {
        for ((variable, vendor, added), written) in [
            ("KEK", GLOBAL_VARIABLE, kek),
            ("db", IMAGE_SECURITY_DATABASE, db),
        ]
        .into_iter()
        .zip(&mut written)
        {
            let mut content = store
                .find(variable, vendor)
                .expect("an enrolled store holds KEK and db")
                .data
                .clone();
            content.extend(added);
            store
                .set(variable, vendor, AUTHENTICATED_KEYS, &content)
                .expect("room");
            *written = content;
        }
    });
    (changed, written)
}

/// What a start of `firmware` in `at`, from the ESP there, read: its PCRs
/// and its event log.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn read_at_its_start(
    firmware: &Firmware,
    at: &Path,
    name: &str,
) -> (Vec<(u32, [u8; 32])>, Vec<u8>) {
    let mut machine = Machine::start(
        firmware,
        at,
        &machine::Machine {
            memory: SMALL_GUEST_MEMORY,
            disks: vec![esp(&at.join("esp"))],
            ports: vec![probe_data::port(at)],
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    assert!(
        reported(&said).contains_key("done"),
        "the {name} start did not reach the probe's end:\n{said}"
    );
    let unreceived = |error: &probe_data::Error| {
        format!(
            "the {name} start's probe: {}\n{said}",
            atomos_error::said(error)
        )
    };
    let pieces = probe_data::received(at).unwrap_or_else(|error| panic!("{}", unreceived(&error)));
    let handed = |piece: &str| {
        pieces
            .piece(piece)
            .unwrap_or_else(|error| panic!("{}", unreceived(&error)))
    };
    let listed = std::str::from_utf8(handed("pcrs")).expect("the PCRs as text");
    let read: std::collections::BTreeMap<u32, &str> = listed
        .lines()
        .map(|line| {
            let (pcr, value) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("no PCR and its value in {line:?} of {listed:?}"));
            let pcr = pcr.parse().unwrap_or_else(|error| {
                panic!(
                    "{pcr:?} of {listed:?} is no PCR's number: {}",
                    atomos_error::said(&error)
                )
            });
            (pcr, value)
        })
        .collect();
    let pcrs: Vec<(u32, [u8; 32])> = READ
        .iter()
        .map(|pcr| {
            let value = read
                .get(pcr)
                .unwrap_or_else(|| panic!("the {name} start read no PCR {pcr}: {read:?}"));
            let bytes: [u8; 32] = atomos_hexadecimal::decode_either_case(value)
                .unwrap_or_else(|why| panic!("PCR {pcr} of the {name} start, {value}: {why}"));
            (*pcr, bytes)
        })
        .collect();
    let events = handed("events").to_vec();
    for (pcr, value) in &pcrs {
        println!(
            "RECORDED {name} pcr{pcr} {}",
            atomos_hexadecimal::encode(value)
        );
    }
    println!(
        "RECORDED {name} events {}",
        atomos_hexadecimal::encode(&events)
    );
    (pcrs, events)
}

/// That `log`'s start loaded `image` alone, by its Authenticode digest:
/// what a prediction is vouched for (`Components::Vouched`), as `image` is
/// signed once, by the run's key, and the next start loads it again.
fn loaded_alone(log: &Verified<'_>, image: &[u8]) {
    let authenticode = Presented::of(image).expect("a signed UKI").authenticode;
    let loaded: Vec<[u8; 32]> = log
        .loaded()
        .expect("PCRs 2 and 4 held")
        .iter()
        .map(|component| component.authenticode)
        .collect();
    assert_eq!(
        loaded,
        [authenticode],
        "the start loaded another component than the UKI alone"
    );
}

/// `log` held to `read`, the PCRs its start, `name`, read.
fn verified_against<'a>(log: &'a Log, read: &[(u32, [u8; 32])], name: &str) -> Verified<'a> {
    log.verify(read).unwrap_or_else(|error| {
        panic!(
            "the {name} start's log and its PCRs part: {}",
            atomos_error::said(&error)
        )
    })
}

/// The UKI of [`PROBE`] made of `parts` -- fetched once the test has
/// taken its workspace -- signed with the run's key as a build signs.
fn the_probe(parts: &Parts) -> Vec<u8> {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Entry::File(PROBE.as_bytes().to_vec()))
        .unwrap();
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    fs.add(
        probe_data::SENDER,
        0o755,
        Entry::File(probe_data::SEND.as_bytes().to_vec()),
    )
    .unwrap();
    for directory in ["proc", "sys", "dev"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    uki_of(parts, &fs, b"ID=atomos\n", b"console=ttyS0 panic=1")
}

/// `image` as the fallback loader of the ESP in `start`, where a start of
/// that directory finds it.
fn on_its_esp(start: &Path, image: &[u8]) {
    let boot = start.join("esp/EFI/BOOT");
    std::fs::create_dir_all(&boot).expect("a writable workspace");
    std::fs::write(boot.join("BOOTX64.EFI"), image).expect("a writable ESP");
}

#[test]
fn pcr_7_after_the_2023_certificate_update_is_the_one_the_log_of_the_start_before_predicts() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let image = the_probe(&Parts::fetched());
    let before = at.directory("2011");
    let after = at.directory("2023");
    for start in [&before, &after] {
        on_its_esp(start, &image);
    }
    let (of_2011, _) = appended(
        &firmware(&before),
        &before,
        "2011.vars.fd",
        &microsoft_s(&["MicrosoftCorporationKEKCA2011.pem"]),
        &microsoft_s(&[
            "MicrosoftWindowsProductionPCA2011.pem",
            "MicrosoftCorporationUEFICA2011.pem",
        ]),
    );
    let (of_2023, [kek, db]) = appended(
        &of_2011,
        &after,
        "2023.vars.fd",
        &microsoft_s(&["MicrosoftCorporationKEK2KCA2023.pem"]),
        &microsoft_s(&["WindowsUEFICA2023.pem", "MicrosoftUEFICA2023.pem"]),
    );

    let (read_2011, log_2011) = read_at_its_start(&of_2011, &before, "2011");
    let (read_2023, log_2023) = read_at_its_start(&of_2023, &after, "2023");
    let log_2011 = atomos_attestation::event_log::read(&log_2011)
        .unwrap_or_else(|error| panic!("the 2011 start's log: {}", atomos_error::said(&error)));
    let log_2023 = atomos_attestation::event_log::read(&log_2023)
        .unwrap_or_else(|error| panic!("the 2023 start's log: {}", atomos_error::said(&error)));

    // Oracle: the TPM. Each start's log replays to the PCRs it read.
    let verified_2011 = verified_against(&log_2011, &read_2011, "2011");
    verified_against(&log_2023, &read_2023, "2023");
    // The second start measured the KEK and db written: the firmware took
    // the update.
    for (name, written) in [("KEK", &kek), ("db", &db)] {
        assert!(
            log_2023.events().iter().any(|event| {
                event.pcr == 7
                    && variable::read(&event.data).is_ok_and(|held| {
                        held.name.iter().copied().eq(name.encode_utf16()) && held.data == *written
                    })
            }),
            "the 2023 start measured no {name} as written into its store"
        );
    }

    // Oracle: the second start. Its PCR 7 is what the first start's log
    // predicts for the KEK and db written.
    let changes = [
        Change {
            database: Database::KeyExchangeKeys,
            content: kek,
        },
        Change {
            database: Database::Allowed,
            content: db,
        },
    ];
    loaded_alone(&verified_2011, &image);
    let predicted = verified_2011
        .predicted(&changes, Components::Vouched, SecureBoot::Kept)
        .unwrap_or_else(|error| panic!("no prediction: {}", atomos_error::said(&error)));
    assert_eq!(
        atomos_hexadecimal::encode(predicted),
        atomos_hexadecimal::encode(pcr_7_of(&read_2023)),
        "PCR 7 predicted from the 2011 start's log is not what the 2023 start read"
    );
}

/// PCR 7 of `read`, the PCRs a start read.
fn pcr_7_of(read: &[(u32, [u8; 32])]) -> [u8; 32] {
    read.iter()
        .find(|(pcr, _)| *pcr == 7)
        .map(|(_, value)| *value)
        .expect("PCR 7 read")
}

/// That what `before`, started on `off`, predicts for `changes` and Secure
/// Boot switched on with `image` loaded is the PCR 7 that `after`, started
/// on `on`, reads: the prediction's oracle, OVMF and swtpm themselves.
fn switched_on_as_predicted(
    (off, before): (&Firmware, &Path),
    (on, after): (&Firmware, &Path),
    changes: &[Change],
    image: &[u8],
) {
    let (read_off, log_off) = read_at_its_start(off, before, "off");
    let log_off = atomos_attestation::event_log::read(&log_off)
        .unwrap_or_else(|error| panic!("the start's log: {}", atomos_error::said(&error)));
    let verified = verified_against(&log_off, &read_off, "off");
    // What the start with Secure Boot off loaded, as the log says it: the
    // UKI, once, and after it the kernel systemd's stub starts from the
    // UKI's own bytes, which the firmware does not verify -- so the
    // prediction derives one authority, the UKI's, and passes over the
    // kernel.
    let loaded = [Presented::of(image).expect("the signed UKI")];
    let components = verified.loaded().expect("PCRs 2 and 4 held");
    let Some((uki, after_it)) = components.split_first() else {
        panic!("the start with Secure Boot off loaded nothing");
    };
    assert_eq!(
        (uki.pcr, uki.authenticode),
        (4, loaded[0].authenticode),
        "the first application started is not the UKI"
    );
    assert!(
        !after_it.is_empty()
            && after_it
                .iter()
                .all(|component| component.authenticode != uki.authenticode),
        "the UKI's kernel is not started after the UKI alone: {after_it:?}"
    );
    let predicted = verified
        .predicted(
            changes,
            Components::Unknown,
            SecureBoot::SwitchedOn { loaded: &loaded },
        )
        .unwrap_or_else(|error| panic!("no prediction: {}", atomos_error::said(&error)));
    let (read_on, log_on) = read_at_its_start(on, after, "on");
    let log_on = atomos_attestation::event_log::read(&log_on)
        .unwrap_or_else(|error| panic!("the start's log: {}", atomos_error::said(&error)));
    verified_against(&log_on, &read_on, "on");
    assert_eq!(
        atomos_hexadecimal::encode(predicted),
        atomos_hexadecimal::encode(pcr_7_of(&read_on)),
        "PCR 7 predicted from the start with Secure Boot off is not what the start with it on read"
    );
}

#[test]
fn pcr_7_after_secure_boot_is_switched_on_at_the_menu_is_the_one_the_log_before_predicts() {
    use atomos_qemu::variables::{SECURE_BOOT_ENABLE_DISABLE, SETTING};
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let image = the_probe(&Parts::fetched());
    let before = at.directory("off");
    let after = at.directory("on");
    for start in [&before, &after] {
        on_its_esp(start, &image);
    }
    // The run's key enrolled, Secure Boot switched off by its owner, as
    // `atomos test`'s `with_secure_boot_off` leaves a machine; then on
    // again at the menu.
    let switched = |enable: u8| {
        move |store: &mut atomos_qemu::variables::Store| {
            store
                .set(
                    "SecureBootEnable",
                    SECURE_BOOT_ENABLE_DISABLE,
                    SETTING,
                    &[enable],
                )
                .expect("room for the setting");
        }
    };
    let off = firmware(&before).changed(&before, "secure-boot-off.vars.fd", switched(0));
    let on = firmware(&after).changed(&after, "secure-boot-on.vars.fd", switched(1));
    switched_on_as_predicted((&off, &before), (&on, &after), &[], &image);
}

#[test]
fn pcr_7_after_pk_kek_and_db_are_put_into_a_firmware_in_setup_mode_is_the_one_predicted() {
    let _machines = declared(Machines::of(
        1,
        SMALL_GUEST_MEMORY,
        machine::Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let image = the_probe(&Parts::fetched());
    let before = at.directory("setup-mode");
    let after = at.directory("keyed");
    for start in [&before, &after] {
        on_its_esp(start, &image);
    }
    // The run's key enrolled as `atomos test` enrols it, PK, KEK and db
    // taken out before: setup mode, then the keys put in.
    let on = firmware(&after);
    let mut changes = Vec::new();
    let off = firmware(&before).changed(&before, "setup-mode.vars.fd", |store| {
        for (database, name, vendor) in [
            (Database::PlatformKey, "PK", GLOBAL_VARIABLE),
            (Database::KeyExchangeKeys, "KEK", GLOBAL_VARIABLE),
            (Database::Allowed, "db", IMAGE_SECURITY_DATABASE),
        ] {
            let content = store
                .find(name, vendor)
                .expect("an enrolled store holds PK, KEK and db")
                .data
                .clone();
            changes.push(Change { database, content });
            store.remove(name, vendor);
        }
    });
    switched_on_as_predicted((&off, &before), (&on, &after), &changes, &image);
}
