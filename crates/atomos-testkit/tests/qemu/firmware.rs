// SPDX-License-Identifier: Apache-2.0

//! The hardware harness's `boot-authority` claim (research ms-own-keys,
//! claim L2; roadmap M9.67) proven on OVMF before the test laptop is asked
//! it. A guest is started under Secure Boot from a UKI signed by a leaf
//! whose authority's certificate is the one entry of the firmware's `db`,
//! the layout the plane's signer gives every image. The guest says what
//! the claim reads -- the firmware's event log, PCR 7 as the kernel reads
//! it from the TPM, and the `SecureBoot` and `SetupMode` variables -- and
//! the claim judges what it said, laid out as the machine's own files.
//!
//! EDK2 measures the `db` entry that verified an image into PCR 7, once
//! (research ms-own-keys, section 2.2), and not the leaf that signed it:
//! the claim holds, which it would not if the leaf were measured, as the
//! leaf is no entry of `db`. The breakers, on the same firmware: the guest started with Secure Boot off, which
//! verifies nothing and measures no authority (unmet); and the first
//! boot's event log judged against the second boot's PCR 7, a log that is
//! not the record of the boot it is read with (invalid).
//!
//! The harness's program is not started in the guest: the effect stage
//! builds the programs a release ships, and the harness is none of them
//! (decision 0263). Its claims of the TPM itself, `unlock-policy` and
//! `tpm-parameters`, are proven against libtpms by the harness's own
//! oracle tests -- the software TPM these guests have -- and on the laptop.

use atomos_cryptography::certificate::{self, Issuer, Request, Role, Serial};
use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
use atomos_engine::secure_boot::Signer;
use atomos_hardware_harness::claims::boot_authority::{
    EVENT_LOG, PCR_7, SECURE_BOOT, SETUP_MODE, VARIABLES,
};
use atomos_hardware_harness::command::{Claim, Settings};
use atomos_hardware_harness::machine::Machine as Laid;
use atomos_hardware_harness::record::{Record, Verdict};
use atomos_image::initramfs::Content as Entry;
use atomos_qemu::machine;
use atomos_qemu::variables::{SECURE_BOOT_ENABLE_DISABLE, SETTING};
use atomos_testkit::qemu::{Firmware, Machine, booted_from, described, plain, workspace};
use atomos_testkit::timeout::Timeout;

use super::{Parts, disk_guest, reported, uki_signed_by, vm_disk};

/// The vendor of the firmware's global variables, as efivarfs names it.
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// What PID 1 does: mounts what the claim reads, and says it whole, as
/// hexadecimal -- the event log, PCR 7, and the two variables.
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t securityfs securityfs /sys/kernel/security
$B insmod /modules/efivarfs.ko.xz
$B mount -t efivarfs efivarfs /sys/firmware/efi/efivars
hexed() { $B hexdump -v -e '1/1 "%02x"' "$1"; }
echo "PROBE log $(hexed /sys/kernel/security/tpm0/binary_bios_measurements)"
echo "PROBE pcr7 $($B cat /sys/class/tpm/tpm0/pcr-sha256/7)"
for name in SecureBoot SetupMode; do
    echo "PROBE $name $(hexed /sys/firmware/efi/efivars/$name-8be4df61-93ca-11d2-aa0d-00e098032b8c)"
done
echo PROBE done
$B poweroff -f
"#;

/// A Secure Boot authority of the run's own and a signer of a leaf it
/// issued: the authority's certificate, in DER, for the firmware's `db`,
/// and the leaf's signer for the image -- so that the entry that verifies
/// the image and the certificate that signed it are two.
fn chain() -> (Vec<u8>, Signer) {
    let request = |subject, role| Request {
        subject,
        serial: Serial::Random,
        from: 0,
        // 2100-01-01: a firmware holds no certificate to its dates.
        until: 4_102_444_800,
        role,
        purpose: None,
        names: &[],
        permitted: None,
    };
    let key = || PrivateKey::generate(Kind::Rsa(RsaBits::B2048)).expect("an RSA key");
    let (authority_key, leaf_key) = (key(), key());
    let authority = certificate::issue(
        &request(
            "atomos acceptance Secure Boot authority",
            Role::Authority { path_length: 0 },
        ),
        &authority_key.public().expect("its public half"),
        Issuer::Itself(&authority_key),
    )
    .expect("an authority");
    let leaf = certificate::issue(
        &request("atomos acceptance image signer", Role::Leaf),
        &leaf_key.public().expect("its public half"),
        Issuer::Authority(&authority, &authority_key),
    )
    .expect("a leaf");
    let signer = Signer::new(
        leaf_key.pem().expect("in PEM").expose_secret(),
        &leaf.pem().expect("in PEM"),
    )
    .expect("the leaf's key and certificate");
    (authority.der().expect("in DER"), signer)
}

/// What the claim reads, as the guest of [`GUEST`] said it.
struct Said {
    log: Vec<u8>,
    pcr7: String,
    secure_boot: Vec<u8>,
    setup_mode: Vec<u8>,
}

/// The guest started on `firmware` in `at` from a UKI `signer` signed: what
/// it said.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn guest_said(parts: &Parts, at: &std::path::Path, firmware: &Firmware, signer: &Signer) -> Said {
    let mut fs = disk_guest(parts, GUEST);
    fs.add("bin/busybox", 0o755, Entry::File(parts.busybox.clone()))
        .unwrap();
    fs.add(
        "modules/efivarfs.ko.xz",
        0o644,
        Entry::File(parts.module("fs/efivarfs/efivarfs.ko.xz")),
    )
    .unwrap();
    let uki = uki_signed_by(parts, &fs, b"ID=atomos\n", b"console=ttyS0 panic=1", signer);
    let disk = vm_disk(at, &uki, Vec::new());
    let mut machine = Machine::start(
        firmware,
        at,
        &machine::Machine {
            memory: machine::mebibytes(1024),
            disks: vec![booted_from(&disk)],
            ..described(at)
        },
    );
    let said = plain(&machine.finished(Timeout::Boot.duration()));
    // The whole console, kept in the run's log as its evidence.
    eprintln!("the guest said:\n{said}");
    let probe = reported(&said);
    assert!(
        probe.contains_key("done"),
        "the guest did not finish:\n{said}"
    );
    let bytes = |key: &str| hex::decode(probe.get(key).copied().unwrap_or("")).expect("hex");
    Said {
        log: bytes("log"),
        pcr7: probe.get("pcr7").copied().unwrap_or("").to_owned(),
        secure_boot: bytes("SecureBoot"),
        setup_mode: bytes("SetupMode"),
    }
}

/// The claim judged of what `log` and the rest say, laid out under a
/// directory as the machine's own files.
fn judged(log: &[u8], said: &Said) -> Record {
    let root = tempfile::tempdir().expect("a directory");
    let machine = Laid::under(root.path());
    for (path, bytes) in [
        (EVENT_LOG.to_owned(), log.to_vec()),
        (PCR_7.to_owned(), format!("{}\n", said.pcr7).into_bytes()),
        (
            format!("{VARIABLES}/{SECURE_BOOT}-{GLOBAL}"),
            said.secure_boot.clone(),
        ),
        (
            format!("{VARIABLES}/{SETUP_MODE}-{GLOBAL}"),
            said.setup_mode.clone(),
        ),
    ] {
        let at = machine.path(&path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("a directory");
        std::fs::write(at, bytes).expect("written");
    }
    atomos_hardware_harness::claims::run(Claim::BootAuthority, &machine, &Settings::default())
}

/// The value of `record`'s measure `name`.
fn measure(record: &Record, name: &str) -> i64 {
    record
        .measures
        .iter()
        .find(|measure| measure.name == name)
        .map_or_else(
            || panic!("no measure {name}: {record:?}"),
            |measure| measure.value,
        )
}

#[test]
fn ovmf_measures_the_db_entry_that_verified_the_boot_and_the_claim_holds_it() {
    // Oracle: the TCG PC Client PFP's rule (the db entry used, measured
    // once as EV_EFI_VARIABLE_AUTHORITY), which EDK2 keeps; the breakers
    // below show the claim tells it from what it must not hold.
    let at = workspace();
    let parts = Parts::fetched();
    let (authority, signer) = chain();

    let secure = at.join("secure");
    std::fs::create_dir_all(&secure).expect("a directory");
    let on = guest_said(
        &parts,
        &secure,
        &Firmware::enrolled(&authority, &secure),
        &signer,
    );
    let record = judged(&on.log, &on);
    // The leaf is no entry of db: had EDK2 measured the certificate that
    // signed the image, the claim would fail.
    assert_eq!(record.verdict, Verdict::Held, "{record:?}");
    assert_eq!(measure(&record, "secure-boot"), 1, "{record:?}");
    assert_eq!(measure(&record, "setup-mode"), 0, "{record:?}");
    // The UKI, verified by the one entry, which is measured once.
    assert_eq!(measure(&record, "authorities-from-db"), 1, "{record:?}");
    assert_eq!(measure(&record, "authority-events"), 1, "{record:?}");
    assert_eq!(measure(&record, "db-entries"), 1, "{record:?}");
    // EDK2 measures an authority in PFP 1.06's form, the digest of its whole
    // variable, which binds the name the claim judges by.
    assert_eq!(
        measure(&record, "authorities-of-their-entry-alone"),
        0,
        "{record:?}"
    );

    // The breaker of the firmware's state: Secure Boot off, nothing
    // verified, no authority measured -- the claim is not met.
    let off = at.join("off");
    std::fs::create_dir_all(&off).expect("a directory");
    let without =
        Firmware::enrolled(&authority, &off).changed(&off, "secure-boot-off.vars.fd", |store| {
            store
                .set(
                    "SecureBootEnable",
                    SECURE_BOOT_ENABLE_DISABLE,
                    SETTING,
                    &[0],
                )
                .expect("room for the setting");
        });
    let unverified = guest_said(&parts, &off, &without, &signer);
    let record = judged(&unverified.log, &unverified);
    assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
    assert_eq!(measure(&record, "authority-events"), 0, "{record:?}");
    assert_ne!(on.pcr7, unverified.pcr7, "Secure Boot's state is in PCR 7");

    // The breaker of the evidence: the first boot's log read with the
    // second boot's PCR 7 is not the record of that boot.
    let record = judged(&on.log, &unverified);
    assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
}
