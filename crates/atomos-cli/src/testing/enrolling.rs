// SPDX-License-Identifier: Apache-2.0

//! The firmware every machine of a test starts in (roadmap M0.47, [decision
//! 0062](../../../../docs/decisions/0062-an-ovmf-variable-store-of-our-own.md)):
//! Secure Boot always, enforced (owner, 2026-12-13). Debian's OVMF built for
//! Secure Boot, starting from variables that enrol the machine's db
//! certificate in PK, KEK and db ([`atomos_qemu::variables`]). So the machine
//! starts as it would on hardware that trusts its project's key, and loads
//! the modules its build signed under `module.sig_enforce=1`, OpenZFS's among
//! them. Every project has its keys; a machine whose keys hold no db key is
//! refused before anything is built.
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
use atomos_engine::secure_boot::Signer;
use atomos_output::Output;
use zeroize::Zeroizing;

use super::qemu::Firmware;

/// The firmware that trusts a machine's db certificate, and the key of the
/// run's own it trusts beside it.
pub(crate) struct Enrolled {
    /// The run's own key, which signs what the test makes of an image.
    signer: Signer,
    firmware: Firmware,
    /// The keys directory the key is in, which what is said names.
    keys: PathBuf,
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

/// The db key in `keys`, the machine `display`'s: refused where there is
/// none, saying what makes one.
///
/// # Errors
///
/// No db key in `keys`, or one that is half there or cannot be trusted or
/// read.
pub(crate) fn held(keys: &Path, display: &str) -> Result<(Zeroizing<String>, String)> {
    crate::material::secure_boot(keys)?.ok_or_else(|| {
        anyhow!(
            "{display}: no Secure Boot db key in {}: every machine is tested under Secure Boot, \
             on firmware that trusts its project's key: `secure-boot-db.key` and \
             `secure-boot-db.crt` belong there (Q-137)",
            keys.display()
        )
    })
}

/// What the machine `display`, whose keys are in `keys`, is tested under:
/// the firmware enrolling its db certificate and a key of the run's own,
/// which signs the images the test makes for it.
///
/// # Errors
///
/// No keys directory named, or [`held`]'s; a db key that is not its
/// certificate's; a run's key OpenSSL could not make; or Debian's empty
/// store that cannot be read or enrolled.
pub(crate) fn enrolled(keys: Option<&Path>, display: &str) -> Result<Enrolled> {
    let keys = keys.ok_or_else(|| {
        anyhow!(
            "{display}: every machine is tested under Secure Boot, on firmware that trusts its \
             project's key: name its keys directory with --keys"
        )
    })?;
    let (key, certificate) = held(keys, display)?;
    let project = Signer::new(&key, &certificate)
        .with_context(|| format!("the db key in {}", keys.display()))?;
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
    })
}

/// As [`enrolled`], and said: what the test derives from the keys
/// directory, it says out loud (§6a).
///
/// # Errors
///
/// As [`enrolled`].
pub(crate) fn told(keys: Option<&Path>, display: &str, output: &Output) -> Result<Enrolled> {
    let enrolled = enrolled(keys, display)?;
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

    /// The least of a PE image a stub of systemd's is: its headers, with
    /// room for a section and the certificate table a signature hangs from.
    pub(crate) fn an_image() -> Vec<u8> {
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
        uki.extend_from_slice(b"quiet\0");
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
        let enrolled = told(Some(keys.path()), "gw", &output).expect("a key and its certificate");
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
    fn a_machine_without_a_db_key_is_refused_saying_what_makes_one() {
        let keys = tempfile::Builder::new()
            .prefix("atomos-enrolling-")
            .tempdir()
            .expect("a directory of the test's own");
        let output = Output::new(false);
        let said = format!("{:#}", told(None, "gw", &output).err().expect("no keys"));
        assert!(
            said.starts_with("gw: every machine is tested under Secure Boot")
                && said.ends_with("name its keys directory with --keys"),
            "{said}"
        );
        let said = format!(
            "{:#}",
            told(Some(keys.path()), "gw", &output)
                .err()
                .expect("no key in them")
        );
        assert_eq!(
            said,
            format!(
                "gw: no Secure Boot db key in {}: every machine is tested under Secure Boot, on \
                 firmware that trusts its project's key: `secure-boot-db.key` and \
                 `secure-boot-db.crt` belong there (Q-137)",
                keys.path().display()
            )
        );
        // A key that is not one is no firmware's either, said with where.
        std::fs::set_permissions(keys.path(), std::fs::Permissions::from_mode(0o700))
            .expect("its own");
        let key = keys.path().join("secure-boot-db.key");
        std::fs::write(&key, "not a key").expect("written");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("its own");
        std::fs::write(keys.path().join("secure-boot-db.crt"), "not a certificate")
            .expect("written");
        let said = format!(
            "{:#}",
            enrolled(Some(keys.path()), "gw").err().expect("refused")
        );
        assert!(
            said.starts_with(&format!("the db key in {}", keys.path().display())),
            "{said}"
        );
    }
}
