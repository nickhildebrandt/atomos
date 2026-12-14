// SPDX-License-Identifier: Apache-2.0

//! The firmware every machine of a test starts in (roadmap M0.47, [decision
//! 0062](../../../../docs/decisions/0062-an-ovmf-variable-store-of-our-own.md)):
//! Secure Boot always, enforced (owner, 2026-12-13). Debian's OVMF built for
//! Secure Boot, starting from variables that enrol the machine's db
//! certificate in PK, KEK and db ([`atomos_qemu::variables`]). So the machine
//! starts as it would on hardware that trusts its project's key, and loads
//! the modules its build signed under `module.sig_enforce=1`, OpenZFS's among
//! them. Every project has its keys; a machine whose keys hold no db key is
//! refused before anything is built. The test reads the db certificate
//! alone, never the key, and holds the image's boot loader to it before
//! anything boots.
//!
//! **What the test makes of an image is never signed with the db key**
//! ([the UKI](../../../../docs/output/uki.md)): it carries a rescue shell and
//! a daemon that runs what it is asked, and every machine that trusts the
//! db key would start it. It is signed with a key of the run's own instead,
//! made for the machine in memory and gone with the run, whose certificate
//! the firmware's db holds beside the db certificate -- and nothing else
//! anywhere does. The prober, atomos's own, is signed with it too and starts
//! in the same firmware.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use atomos_engine::secure_boot::{Signer, Vouching};
use atomos_output::Output;

use super::Carried;
use super::qemu::Firmware;

/// The firmware that trusts a machine's db certificate, and the key of the
/// run's own it trusts beside it.
pub(crate) struct Enrolled {
    /// The run's own key, which signs what the test makes of an image.
    signer: Signer,
    firmware: Firmware,
    /// The keys directory the key is in, which what is said names.
    keys: PathBuf,
    /// The db certificate the firmware enrols.
    project: Vouching,
}

impl Enrolled {
    /// The firmware it starts in.
    pub(crate) fn firmware(&self) -> &Firmware {
        &self.firmware
    }

    /// `uki`, an image the test made, signed with the run's own key: the
    /// firmware starts nothing unsigned.
    ///
    /// # Errors
    ///
    /// An image the signature cannot be put in.
    pub(crate) fn signed(&self, uki: Vec<u8>) -> Result<Vec<u8>> {
        (self.signer.sign(uki)).context("signing the image the test made with the run's own key")
    }
}

/// What the machine `display`, whose keys are in `keys`, is tested under:
/// the firmware enrolling its db certificate and a key of the run's own,
/// which signs the images the test makes for it.
///
/// # Errors
///
/// No keys directory named, or no db certificate in it; one that is no
/// certificate of a key firmware verifies; a run's key OpenSSL could not
/// make; or Debian's empty store that cannot be read or enrolled.
pub(crate) fn enrolled(keys: Option<&Path>, display: &str) -> Result<Enrolled> {
    use crate::material::SECURE_BOOT_CERTIFICATE;
    let keys = keys.ok_or_else(|| {
        anyhow!(
            "{display}: every machine is tested under Secure Boot, on firmware that trusts its \
             project's key: name its keys directory with --keys"
        )
    })?;
    // The certificate alone: testing signs nothing with the db key, and
    // never reads it.
    let path = keys.join(SECURE_BOOT_CERTIFICATE);
    let certificate = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "{display}: no Secure Boot db certificate in {} ({SECURE_BOOT_CERTIFICATE}): every \
             machine is tested under Secure Boot, on firmware that trusts its project's key -- \
             name the keys directory it was built with",
            keys.display()
        )
    })?;
    let project = Vouching::new(&certificate)
        .with_context(|| format!("the db certificate in {}", keys.display()))?;
    let signer = Signer::of_a_test_run().context("a key of the run's own")?;
    let blank = std::fs::read(atomos_qemu::VARIABLES)
        .context("reading OVMF's empty variables, which Debian's ovmf installs")?;
    let variables =
        atomos_qemu::variables::enrolled(&blank, project.certificate(), &[signer.certificate()])
            .context("enrolling the db certificate in OVMF's variables")?;
    Ok(Enrolled {
        signer,
        firmware: Firmware { variables },
        keys: keys.to_owned(),
        project,
    })
}

/// As [`enrolled`], for the image `carried`, and said: what the test
/// derives from the keys directory, it says out loud (§6a). The boot loader
/// the image is started by is held to the db certificate before anything
/// boots: firmware that trusts another key would refuse it, which a boot
/// would say only by never starting.
///
/// # Errors
///
/// As [`enrolled`]; and a boot loader the db certificate's key did not sign.
pub(super) fn told(
    keys: Option<&PathBuf>,
    (display, carried): (&str, &Carried),
    output: &Output,
) -> Result<Enrolled> {
    let enrolled = enrolled(keys.map(PathBuf::as_path), display)?;
    if let Some(loader) = carried.loader() {
        enrolled.project.vouches_for(loader).with_context(|| {
            format!(
                "{display}: its boot loader, systemd-boot, is not one the db key of {} signed, \
                 and the firmware that trusts that key would not start it -- name the keys \
                 directory the image was built with",
                enrolled.keys.display()
            )
        })?;
    }
    output.note(&format!(
        "{display} starts under Secure Boot: on OVMF enrolling the db certificate in {}, every \
         image the test makes for it, and the prober, signed with a key of the run's own",
        enrolled.keys.display()
    ));
    Ok(enrolled)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_output::Output;
    use atomos_qemu::variables::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

    use super::{enrolled, told};

    /// A db key and its self-signed certificate in `keys`, as a build reads
    /// them: the key PKCS #8 in PEM, the builder's alone; the certificate's
    /// DER beside them.
    pub(crate) fn a_db_key(keys: &Path) -> Vec<u8> {
        let rsa = openssl::rsa::Rsa::generate(2048).expect("a key");
        let key = openssl::pkey::PKey::from_rsa(rsa).expect("a key");
        let mut name = openssl::x509::X509NameBuilder::new().expect("a name");
        name.append_entry_by_text("CN", "atomos test db")
            .expect("a name");
        let name = name.build();
        let mut certificate = openssl::x509::X509Builder::new().expect("a certificate");
        certificate.set_subject_name(&name).expect("named");
        certificate.set_issuer_name(&name).expect("named");
        certificate.set_pubkey(&key).expect("its key");
        let days = |days| openssl::asn1::Asn1Time::days_from_now(days).expect("a time");
        certificate.set_not_before(&days(0)).expect("from now");
        certificate.set_not_after(&days(1)).expect("for a day");
        certificate
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .expect("signed");
        let certificate = certificate.build();
        std::fs::set_permissions(keys, std::fs::Permissions::from_mode(0o700)).expect("its own");
        let file = keys.join("secure-boot-db.key");
        std::fs::write(&file, key.private_key_to_pem_pkcs8().expect("PKCS #8")).expect("written");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("its own");
        std::fs::write(
            keys.join("secure-boot-db.crt"),
            certificate.to_pem().expect("PEM"),
        )
        .expect("written");
        certificate.to_der().expect("DER")
    }

    /// The system [`an_image`]'s command line names, and its verity
    /// partition: the two files a build writes beside its UKI.
    pub(crate) fn a_system() -> (Vec<u8>, Vec<u8>) {
        let system = vec![7; 3 * atomos_image::verity::BLOCK];
        let held = atomos_image::verity::write(&system, [1; 32], [2; 16]).expect("held");
        (system, held.partition)
    }

    /// The least of a PE image a stub of systemd's is: its headers, with
    /// room for a section and the certificate table a signature hangs from.
    pub(crate) fn an_image() -> Vec<u8> {
        // Its command line names a system in a slot, as every UKI a build
        // writes does (decision 0063): [`a_system`]'s.
        let held = atomos_image::verity::write(&a_system().0, [1; 32], [2; 16]).expect("held");
        an_image_saying(&format!("quiet {}", held.verity.cmdline()))
    }

    /// [`an_image`], its command line `cmdline`.
    pub(crate) fn an_image_saying(cmdline: &str) -> Vec<u8> {
        use atomos_image::uki::{Section, open};
        let mut stub = vec![0u8; 1024];
        stub[0..2].copy_from_slice(b"MZ");
        stub[0x3C..0x40].copy_from_slice(&128u32.to_le_bytes());
        stub[128..132].copy_from_slice(b"PE\0\0");
        stub[148..150].copy_from_slice(&240u16.to_le_bytes());
        stub[152..154].copy_from_slice(&0x20Bu16.to_le_bytes());
        stub[184..188].copy_from_slice(&4096u32.to_le_bytes());
        stub[188..192].copy_from_slice(&512u32.to_le_bytes());
        stub[212..216].copy_from_slice(&1024u32.to_le_bytes());
        stub[260..264].copy_from_slice(&16u32.to_le_bytes());
        let (mut uki, last) = open(&stub, &[], Section::Cmdline).expect("opened");
        uki.extend_from_slice(cmdline.as_bytes());
        last.close(uki).expect("closed")
    }

    #[test]
    fn a_machine_whose_keys_hold_a_db_key_starts_on_firmware_enrolling_its_certificate() {
        let keys = tempfile::Builder::new()
            .prefix("atomos-enrolling-")
            .tempdir()
            .expect("a directory of the test's own");
        let der = a_db_key(keys.path());
        let output = Output::new(false);
        let path = keys.path().to_path_buf();
        let carried = crate::testing::tests::wired("", "", Vec::new());
        let enrolled = told(Some(&path), ("gw", &carried), &output).expect("its certificate");
        let store = atomos_qemu::variables::read(&enrolled.firmware().variables).expect("a store");
        for name in ["PK", "KEK"] {
            let listed = &store.find(name, GLOBAL_VARIABLE).expect(name).data;
            assert_eq!(
                &listed[44..],
                der.as_slice(),
                "{name} holds the certificate"
            );
        }
        // db the db certificate, and beside it the run's own, which signs
        // what the test makes and which is not the db key.
        let db = &store.find("db", IMAGE_SECURITY_DATABASE).expect("db").data;
        assert_eq!(&db[44..44 + der.len()], der.as_slice());
        let run = &db[44 + der.len() + 44..];
        assert_eq!(run, enrolled.signer.certificate());
        assert_ne!(run, der.as_slice(), "the run's own key is not the db key");
        assert_eq!(
            store
                .find(
                    "SecureBootEnable",
                    atomos_qemu::variables::SECURE_BOOT_ENABLE_DISABLE
                )
                .expect("SecureBootEnable")
                .data,
            [1]
        );
        // What the test makes for it, signed: a certificate table where
        // there was none; and what is no image, refused saying so.
        let image = an_image();
        let signed_image = enrolled.signed(image.clone()).expect("signed");
        assert!(
            signed_image.len() > image.len(),
            "a signature hangs from it"
        );
        let said = format!(
            "{:#}",
            enrolled.signed(b"MZ".to_vec()).expect_err("no image")
        );
        assert!(
            said.starts_with("signing the image the test made with the run's own key"),
            "{said}"
        );
    }

    #[test]
    fn a_machine_without_a_db_certificate_is_refused_saying_what_to_name() {
        let keys = tempfile::Builder::new()
            .prefix("atomos-enrolling-")
            .tempdir()
            .expect("a directory of the test's own");
        let output = Output::new(false);
        let carried = crate::testing::tests::wired("", "", Vec::new());
        let said = format!(
            "{:#}",
            told(None, ("gw", &carried), &output)
                .err()
                .expect("no keys")
        );
        assert!(
            said.starts_with("gw: every machine is tested under Secure Boot")
                && said.ends_with("name its keys directory with --keys"),
            "{said}"
        );
        let path = keys.path().to_path_buf();
        let said = format!(
            "{:#}",
            told(Some(&path), ("gw", &carried), &output)
                .err()
                .expect("no certificate in them")
        );
        assert!(
            said.starts_with(&format!(
                "gw: no Secure Boot db certificate in {} (secure-boot-db.crt): every machine is \
                 tested under Secure Boot",
                keys.path().display()
            )),
            "{said}"
        );
        // A certificate alone is enough: the key is never read. One that is
        // not one is no firmware's either, said with where.
        std::fs::write(keys.path().join("secure-boot-db.crt"), "not a certificate")
            .expect("written");
        let said = format!(
            "{:#}",
            enrolled(Some(keys.path()), "gw").err().expect("refused")
        );
        assert!(
            said.starts_with(&format!("the db certificate in {}", keys.path().display())),
            "{said}"
        );
    }

    #[test]
    fn an_image_whose_loader_another_key_signed_is_refused_before_it_boots() {
        // A disk image's systemd-boot, which its disk starts it by: the
        // firmware trusts the db certificate of the keys named, and a
        // loader its key did not sign would never start -- said before the
        // boot, rather than as a boot that times out.
        let (ours, theirs) = (
            tempfile::tempdir().expect("a directory"),
            tempfile::tempdir().expect("a directory"),
        );
        a_db_key(ours.path());
        a_db_key(theirs.path());
        let signer = |keys: &Path| {
            let read = |name| std::fs::read_to_string(keys.join(name)).expect("written");
            atomos_engine::secure_boot::Signer::new(
                &read("secure-boot-db.key"),
                &read("secure-boot-db.crt"),
            )
            .expect("a key and its certificate")
        };
        let mut carried = crate::testing::tests::wired("", "", Vec::new());
        let output = Output::new(false);
        let path = ours.path().to_path_buf();
        for (keys, holds) in [(ours.path(), true), (theirs.path(), false)] {
            carried.image.started = Some(atomos_image::read::Started {
                version: "20261213T0900Z".to_owned(),
                name: "atomos_20261213T0900Z.efi".to_owned(),
                loader: signer(keys).sign(an_image()).expect("signed"),
            });
            let told = told(Some(&path), ("gw", &carried), &output);
            assert_eq!(told.is_ok(), holds, "signed with {}", keys.display());
            if let Err(error) = told {
                let said = atomos_journal::said(error.as_ref());
                assert!(
                    said.starts_with(&format!(
                        "gw: its boot loader, systemd-boot, is not one the db key of {} signed",
                        ours.path().display()
                    )),
                    "{said}"
                );
            }
        }
    }
}
