// SPDX-License-Identifier: Apache-2.0

//! The firmware a test's machine starts in: Debian's OVMF built for Secure
//! Boot, its store enrolled with a key set's certificates by atomos's own
//! writer, and that store changed as a machine's owner may change it.

use std::path::{Path, PathBuf};

use atomos_qemu::verdict::Verdict;
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES};

/// The firmware a machine starts in: Debian's OVMF built for Secure Boot,
/// its variables enrolling a db certificate -- the only firmware a machine
/// here starts in (decision 0063): there is no plain OVMF, and no store
/// that enrols nothing. Made by [`Self::enrolled`], and changed from that by
/// [`Self::changed`] alone: a test of what a machine meets where its owner
/// switched Secure Boot off (decision 0102) starts in the same firmware,
/// enrolling the same keys.
#[derive(Debug, Clone)]
pub struct Firmware {
    /// Its variables, which it writes — so each machine gets a copy.
    pub(super) variables: PathBuf,
    /// What the kernel of a machine started on it says of Secure Boot, as
    /// its variables have it ([`atomos_qemu::variables::Store::secure_boot`]):
    /// read from the store it was made with, never told by a test.
    pub(super) verdict: Verdict,
}

impl Firmware {
    /// Debian's OVMF built for Secure Boot, starting from a store that
    /// enrols `enrolment` -- PK, KEK and db, X.509 certificates in DER of
    /// three keys apart (crypto-policy section 3.6) -- written by atomos's
    /// own writer into `workspace`, as `atomos test` starts a machine with
    /// its key set's certificates (roadmap M0.47, M4.26), so that it
    /// enforces Secure Boot and trusts what a key db allows signs. A PC
    /// whose db trusts a vendor's certificate too, as every PC sold trusts
    /// Microsoft's UEFI CA, which signs the shim another distribution's
    /// image starts from (Ubuntu's, for atomos on Ubuntu: roadmap M15.117),
    /// has it among what db allows.
    ///
    /// The `effect` stage checks for Debian's files and skips with a name
    /// when they are missing, so a test that gets here and finds nothing
    /// says which stage should have stopped it.
    ///
    /// # Panics
    ///
    /// If the firmware or Debian's empty store is absent, naming it and the
    /// stage that should have caught it; or where the store cannot be
    /// enrolled or written.
    #[must_use]
    pub fn enrolled(enrolment: &atomos_qemu::variables::Enrolment<'_>, workspace: &Path) -> Self {
        let blank = std::fs::read(VARIABLES).unwrap_or_else(|why| {
            panic!("{VARIABLES}: {why}; the effect stage checks for it and should have skipped")
        });
        let variables = workspace.join("enrolled.vars.fd");
        let enrolled = atomos_qemu::variables::enrolled(&blank, enrolment)
            .expect("Debian's empty store has room for the certificates");
        let verdict = Verdict::of(
            atomos_qemu::variables::read(&enrolled)
                .expect("the store atomos_qemu enrolled reads back as one")
                .secure_boot(),
        );
        std::fs::write(&variables, enrolled).expect("a writable workspace");
        assert!(
            Path::new(SECURE_FIRMWARE).exists(),
            "{SECURE_FIRMWARE} is missing; the effect stage checks for it and should have skipped"
        );
        Self { variables, verdict }
    }

    /// This firmware with its store changed as `changed` changes it -- a
    /// boot entry of the test's own, Secure Boot no longer enforced, as a
    /// machine's owner may leave it (decision 0102) -- written into
    /// `workspace` as `name`: the store a machine of the test starts from,
    /// this one left as it was.
    ///
    /// # Panics
    ///
    /// Where the store cannot be read, has no room for the change, or cannot
    /// be written.
    #[must_use]
    pub fn changed(
        &self,
        workspace: &Path,
        name: &str,
        changed: impl FnOnce(&mut atomos_qemu::variables::Store),
    ) -> Self {
        let held = std::fs::read(&self.variables).expect("the firmware's variables are readable");
        let mut store = atomos_qemu::variables::read(&held)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        changed(&mut store);
        let variables = workspace.join(name);
        std::fs::write(&variables, store.bytes()).expect("a writable workspace");
        Self {
            variables,
            verdict: Verdict::of(store.secure_boot()),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_qemu::verdict::Verdict;

    use super::Firmware;

    #[test]
    fn the_variable_store_s_vendors_are_the_signature_databases_vendors() {
        // Two crates spell the two vendor GUIDs, each in its own type: the
        // store's writer, and the reader of what a firmware measured. A
        // store written with one and a log read with the other must name
        // the same variables.
        use atomos_image::signature_list;
        use atomos_qemu::variables;
        assert_eq!(
            variables::GLOBAL_VARIABLE.bytes(),
            signature_list::GLOBAL_VARIABLE.bytes()
        );
        assert_eq!(
            variables::IMAGE_SECURITY_DATABASE.bytes(),
            signature_list::IMAGE_SECURITY_DATABASE.bytes()
        );
    }

    /// Stand-ins of three certificates, as far as the store is concerned: a
    /// platform key's, a key exchange key's and db's.
    const THREE_KEYS: atomos_qemu::variables::Enrolment<'static> =
        atomos_qemu::variables::Enrolment {
            pk: b"a platform key's certificate, in DER",
            kek: b"a key exchange key's certificate, in DER",
            db: &[b"a certificate, in DER"],
        };

    #[test]
    fn enrolled_firmware_starts_from_a_store_holding_the_certificates_given() {
        use atomos_qemu::variables::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, read};
        let temporary = tempfile::Builder::new()
            .prefix("atomos-enrolled-")
            .tempdir()
            .expect("a directory of the test's own");
        let firmware = Firmware::enrolled(&THREE_KEYS, temporary.path());
        assert_eq!(
            firmware.variables,
            temporary.path().join("enrolled.vars.fd")
        );
        let store = read(&std::fs::read(&firmware.variables).expect("written")).expect("a store");
        // Each variable ends in its own certificate (crypto-policy section 3.6).
        for (name, vendor, certificate) in [
            ("PK", GLOBAL_VARIABLE, THREE_KEYS.pk),
            ("KEK", GLOBAL_VARIABLE, THREE_KEYS.kek),
            ("db", IMAGE_SECURITY_DATABASE, THREE_KEYS.db[0]),
        ] {
            let variable = store.find(name, vendor).expect(name);
            assert!(variable.data.ends_with(certificate), "{name}");
        }
        // Its kernel is to find Secure Boot enforced (decision 0063).
        assert_eq!(firmware.verdict, Verdict::Enabled);
    }

    #[test]
    fn a_changed_firmware_starts_from_a_store_of_its_own_and_the_enrolled_one_stays() {
        use atomos_qemu::variables::{
            BOOT, GLOBAL_VARIABLE, SECURE_BOOT_ENABLE_DISABLE, SETTING, read,
        };
        let temporary = tempfile::Builder::new()
            .prefix("atomos-changed-")
            .tempdir()
            .expect("a directory of the test's own");
        let enrolled = Firmware::enrolled(&THREE_KEYS, temporary.path());
        let changed = enrolled.changed(temporary.path(), "off.vars.fd", |store| {
            store
                .set(
                    "SecureBootEnable",
                    SECURE_BOOT_ENABLE_DISABLE,
                    SETTING,
                    &[0],
                )
                .expect("room");
            store
                .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
                .expect("room");
        });
        assert_eq!(changed.variables, temporary.path().join("off.vars.fd"));
        // Its kernel is to find Secure Boot off, as its store has it
        // (decision 0102) -- read from the store, not told; and a store
        // changed otherwise still enforces it.
        assert_eq!(changed.verdict, Verdict::Disabled);
        let ordered = enrolled.changed(temporary.path(), "ordered.vars.fd", |store| {
            store
                .set("BootOrder", GLOBAL_VARIABLE, BOOT, &[0, 0])
                .expect("room");
        });
        assert_eq!(ordered.verdict, Verdict::Enabled);
        let store = |firmware: &Firmware| {
            read(&std::fs::read(&firmware.variables).expect("written")).expect("a store")
        };
        let (before, after) = (store(&enrolled), store(&changed));
        let enabled = |store: &atomos_qemu::variables::Store| {
            store
                .find("SecureBootEnable", SECURE_BOOT_ENABLE_DISABLE)
                .map(|variable| variable.data.clone())
        };
        assert_eq!(enabled(&before), Some(vec![1]));
        assert_eq!(enabled(&after), Some(vec![0]));
        assert!(before.find("BootOrder", GLOBAL_VARIABLE).is_none());
        assert_eq!(
            after
                .find("BootOrder", GLOBAL_VARIABLE)
                .map(|order| order.data.clone()),
            Some(vec![0, 0])
        );
    }

    #[test]
    #[should_panic(expected = "not an OVMF variable store")]
    fn a_firmware_whose_variables_are_no_store_is_not_changed_but_said() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-no-store-")
            .tempdir()
            .expect("a directory of the test's own");
        let variables = temporary.path().join("broken.vars.fd");
        std::fs::write(&variables, b"no firmware volume").expect("a writable directory");
        let broken = Firmware {
            variables,
            verdict: Verdict::Enabled,
        };
        let _ = broken.changed(temporary.path(), "off.vars.fd", |_| {});
    }
}
