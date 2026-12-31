// SPDX-License-Identifier: Apache-2.0

//! The firmware every machine of a test starts in (roadmap M0.47, [decision
//! 0062](../../../../docs/decisions/0062-an-ovmf-variable-store-of-our-own.md)):
//! Secure Boot always, enforced (owner, 2026-12-13). atomos's own OVMF,
//! built for Secure Boot and laid by atomos's sysroot
//! ([`atomos_qemu::firmware::Firmware::laid`]), starting from variables that
//! enrol the project's db certificate in PK, KEK and db
//! ([`atomos_qemu::variables`]). So the machine
//! starts as it would on hardware that trusts its project's key, and loads
//! the modules its build signed under `module.sig_enforce=1`, OpenZFS's among
//! them. Every project has its keys, its db key in its keys directory above
//! its machines' own; a machine of a project without one is refused before
//! anything is built. The test reads the db certificate alone, there, never
//! the key, and holds the image's boot loader to it before anything boots.
//!
//! **What the test makes of an image is never signed with the db key**
//! ([the UKI](../../../../docs/output/uki.md)): it carries a daemon that
//! runs what it is asked, and every machine that trusts the db key would
//! start it. It is signed with a key of the run's own instead, made for
//! the machine by a signer beside the run, `atomos __sign --test-run`
//! ([`the_run_s_signer`]), in that process alone and gone with it, whose
//! certificate the firmware's db holds beside the db certificate -- and
//! nothing else anywhere does. The prober, atomos's own, is signed with it too and starts
//! in the same firmware.
//!
//! **And it carries a signed PCR policy of keys of the run's own**
//! ([decision 0065](../../../../docs/decisions/0065-the-signed-pcr-policy.md)),
//! never the machine's: so a machine the test boots seals to its TPM, and
//! opens again, what a machine does -- its SSH host key where no vault
//! keeps it -- across every start of the run, while nothing the test makes
//! opens what the machine sealed to its own key.
//!
//! **A disk installed beside another system starts by a boot entry**
//! (decision 0061): where its ESP's fallback path is another system's,
//! `atomos install --beside` writes an entry naming atomos's systemd-boot
//! into the firmware of the machine the disk is in, first in its boot
//! order. `atomos test` stands for that machine, so the firmware it starts
//! such a disk in carries the same entry ([`with_entry`]), as the disk's
//! reader found it needed ([`atomos_image::read::Image::entry`]).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_engine::signing::Signing;
use atomos_image::load_option::LoadOption;
use atomos_image::signed_data::Vouching;
use atomos_output::Output;

use super::Carried;
use super::qemu::Firmware;

/// The firmware that trusts a machine's project's db certificate, and the
/// key of the run's own it trusts beside it.
pub(crate) struct Enrolled {
    /// The run's own keys, asked of the signer of the run
    /// ([`the_run_s_signer`]): its db key, which signs what the test
    /// makes of an image, and its two PCR policy keys, whose policy what the
    /// test makes of an image carries.
    signing: Signing,
    firmware: Firmware,
    /// The project's keys directory the certificate is in, which what is
    /// said names.
    keys: PathBuf,
    /// The db certificate the firmware enrols.
    project: Vouching,
    /// The certificates, in PEM, a version is admitted by on a machine the
    /// test makes an image for: the project's, then the run's own key's.
    signers: String,
}

impl Enrolled {
    /// The firmware it starts in.
    pub(crate) fn firmware(&self) -> &Firmware {
        &self.firmware
    }

    /// The certificates, in PEM, the image the test makes for a machine
    /// lays over its own list of the keys a version is admitted by
    /// ([`atomos_test_image::fitting::Fitting::Signers`]): the project's,
    /// and the run's own key's, which signs what the test makes -- so that
    /// atomos Setup and the updater of the machine admit a UKI the test
    /// made, as they admit one the project signed (roadmap M8.51).
    pub(crate) fn signers(&self) -> &str {
        &self.signers
    }

    /// It, its firmware carrying `entry` where there is one: the boot entry
    /// a disk installed beside another system starts by ([`with_entry`]).
    fn starting(mut self, entry: Option<&LoadOption>) -> Result<Self, Error> {
        if let Some(entry) = entry {
            let variables = with_entry(self.firmware.variables(), entry)?;
            self.firmware = Firmware::of(&self.firmware.code, variables)?;
        }
        Ok(self)
    }

    /// `uki`, an image the test made, given the run's own PCR policy and
    /// signed with the run's own key: the firmware starts nothing unsigned.
    ///
    /// # Errors
    ///
    /// An image the policy or the signature cannot be put in.
    pub(crate) fn signed(&self, uki: &[u8]) -> Result<Vec<u8>, Error> {
        let given = atomos_engine::deliver::with_policy(uki, &self.signing)
            .context("giving the image the test made the run's own PCR policy")?;
        (self.signing.uki(given)).context("signing the image the test made with the run's own key")
    }
}

/// `variables`, a store the firmware starts with, holding `entry` as the
/// boot entry `atomos install --beside` writes into a machine's firmware
/// (decision 0061): under the first number no entry of the store has, and
/// first in its boot order, every other entry after it as it was.
///
/// # Errors
///
/// A store that cannot be read, has a boot order that is no list of
/// numbers, every number taken, or no room.
pub(super) fn with_entry(variables: &[u8], entry: &LoadOption) -> Result<Vec<u8>, Error> {
    use atomos_image::boot_order;
    use atomos_qemu::variables::{BOOT, GLOBAL_VARIABLE, State};
    use atomos_uefi_identifiers::{Name, Variable};
    let mut store =
        atomos_qemu::variables::read(variables).context("reading the firmware's variables")?;
    let taken: Vec<u16> = store
        .variables()
        .iter()
        .filter(|variable| {
            variable.vendor == GLOBAL_VARIABLE
                && matches!(variable.state, State::Added | State::Replacing)
        })
        .filter_map(|variable| Name::boot_entry_number(&variable.name))
        .collect();
    let number = boot_order::free(&taken).context("every boot entry of the firmware is taken")?;
    let order = match store.find(Variable::BOOT_ORDER.name().as_str(), GLOBAL_VARIABLE) {
        Some(order) => boot_order::read(&order.data).context("the firmware's boot order")?,
        None => Vec::new(),
    };
    let value = entry.bytes().context("the disk's boot entry")?;
    store
        .set(
            Name::boot_entry(number).as_str(),
            GLOBAL_VARIABLE,
            BOOT,
            &value,
        )
        .context("writing the disk's boot entry into the firmware's variables")?;
    let first = boot_order::bytes(&boot_order::with_first(&order, &[number]));
    store
        .set(
            Variable::BOOT_ORDER.name().as_str(),
            GLOBAL_VARIABLE,
            BOOT,
            &first,
        )
        .context("writing the boot order into the firmware's variables")?;
    Ok(store.bytes())
}

/// The signer a machine of a test run is enrolled with: this program again
/// beside the run, `atomos __sign --test-run` (roadmap M15.155,
/// [`crate::signer::beside_a_test_run`]), which makes the run's own keys
/// in its process and answers what they make -- never a signer on a thread
/// of the run's process, which only unit tests ask.
///
/// # Errors
///
/// A signer that could not be started.
pub(crate) fn the_run_s_signer() -> Result<Signing, Error> {
    crate::signer::beside_a_test_run().context("a signer of the run's own")
}

/// What the machine `display`, whose project's keys are in `keys`, is
/// tested under: the firmware enrolling the project's db certificate and a
/// key of the run's own, which `signing`, the signer of the run
/// ([`the_run_s_signer`]), holds and signs the images the test makes for
/// it with.
///
/// # Errors
///
/// No keys directory named, or no db certificate in it; one that is no
/// certificate of a key firmware verifies; a run's key the signer did not
/// answer; atomos's OVMF not laid as its pin; or its empty store that cannot
/// be read or enrolled.
pub(crate) fn enrolled(
    keys: Option<&Path>,
    display: &str,
    signing: Signing,
) -> Result<Enrolled, Error> {
    use crate::material::SECURE_BOOT_CERTIFICATE;
    let keys = keys.ok_or_else(|| {
        anyhow!(
            "{display}: every machine is tested under Secure Boot, on firmware that trusts its \
             project's key: name the keys directory it was built with, \
             atomos.project.keys/<machine>/, with --keys"
        )
    })?;
    // The certificate alone: testing signs nothing with the db key, and
    // never reads it.
    let path = keys.join(SECURE_BOOT_CERTIFICATE);
    let certificate = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "{display}: no Secure Boot db certificate in {} ({SECURE_BOOT_CERTIFICATE}), its \
             project's keys: every machine is tested under Secure Boot, on firmware that trusts \
             its project's key -- for an image, name the keys directory it was built with, \
             atomos.project.keys/<machine>/, above which its project keeps the key",
            keys.display()
        )
    })?;
    let project = Vouching::read_pem(&certificate)
        .with_context(|| format!("the db certificate in {}", keys.display()))?;
    let run = signing.db().context("a key of the run's own")?;
    let laid = atomos_qemu::firmware::Firmware::laid().map_err(unlaid)?;
    let blank = empty_variables(laid.variables())?;
    // The keys directory's first certificate as PK, KEK and db, any other
    // it names in db beside it, and the run's own.
    let beside: Vec<&[u8]> = project
        .others()
        .iter()
        .map(atomos_image::signed_data::Signatory::certificate)
        .chain([run.certificate()])
        .collect();
    let variables =
        atomos_qemu::variables::enrolled(&blank, project.first().certificate(), &beside)
            .context("enrolling the db certificate in OVMF's variables")?;
    let signers = project
        .signatories()
        .map(atomos_image::signed_data::Signatory::pem)
        .chain([run.pem()])
        .collect();
    Ok(Enrolled {
        signing,
        firmware: Firmware::of(laid.code(), variables)?,
        keys: keys.to_owned(),
        project,
        signers,
    })
}

/// `short`, said as what the firmware every machine starts on is short of.
fn unlaid(short: atomos_qemu::firmware::Unlaid) -> Error {
    Error::new(short).context("the firmware every machine starts on")
}

/// OVMF's empty variables, the store at `path`, read.
///
/// # Errors
///
/// The store that cannot be read, said with its path.
fn empty_variables(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path)
        .with_context(|| format!("reading OVMF's empty variables, {}", path.display()))
}

/// As [`enrolled`], for the image `carried`, under the signer of the run it
/// starts ([`the_run_s_signer`]), and said: what the test
/// derives from the keys directory, it says out loud (§6a). The boot loader
/// the image is started by is held to the db certificate before anything
/// boots: firmware that trusts another key would refuse it, which a boot
/// would say only by never starting. A disk installed beside another
/// system starts in firmware carrying the boot entry it needs
/// ([`atomos_image::read::Image::entry`]): `atomos test` stands for the
/// machine whose firmware `atomos install --beside` wrote it into
/// (decision 0061).
///
/// # Errors
///
/// As [`enrolled`] and [`with_entry`]; and a boot loader the db
/// certificate's key did not sign.
pub(super) fn told(
    keys: Option<&Path>,
    (display, carried): (&str, &Carried),
    output: &Output,
) -> Result<Enrolled, Error> {
    told_by(keys, (display, carried), output, the_run_s_signer()?)
}

/// [`told`], the run's keys held by `signing`.
///
/// # Errors
///
/// As [`told`].
fn told_by(
    keys: Option<&Path>,
    (display, carried): (&str, &Carried),
    output: &Output,
    signing: Signing,
) -> Result<Enrolled, Error> {
    let enrolled = enrolled(keys, display, signing)?
        .starting(carried.image.entry.as_ref())
        .context(format!("{display}: the firmware it starts in"))?;
    if let Some(loader) = carried.loader() {
        enrolled.project.vouched(loader).with_context(|| {
            format!(
                "{display}: its boot loader, systemd-boot, is not one the db key of {} signed, \
                 and the firmware that trusts that key would not start it -- name with --keys \
                 the keys directory of the machine the image was built for, \
                 atomos.project.keys/<machine>/ of its project",
                enrolled.keys.display()
            )
        })?;
    }
    output.note(&format!(
        "{display} starts under Secure Boot: on OVMF enrolling the db certificate in {}, every \
         image the test makes for it, and the prober, signed with a key of the run's own",
        enrolled.keys.display()
    ));
    if let Some(entry) = &carried.image.entry {
        output.note(&format!(
            "{display} starts by the boot entry {entry}, first in its firmware's boot order: its \
             disk's fallback path is another system's, and atomos install --beside writes that \
             entry into the firmware of the machine the disk is in"
        ));
    }
    Ok(enrolled)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
pub(crate) mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use atomos_output::Output;
    use atomos_qemu::variables::{GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE};

    use super::{enrolled, told_by};

    /// The signer of a run as a unit test asks it: on a thread of the
    /// test's own ([`crate::signer::of_a_run`]), since the test's program
    /// is no `atomos` to be started again as `atomos __sign`.
    pub(crate) fn a_run_s_signer() -> atomos_engine::signing::Signing {
        crate::signer::of_a_run().expect("the run's signer on a thread")
    }

    /// What the machine `display`, whose project's keys are in `keys`, is
    /// tested under, the run's keys those of [`a_run_s_signer`].
    pub(crate) fn enrolled_on_a_thread(keys: &Path, display: &str) -> super::Enrolled {
        enrolled(Some(keys), display, a_run_s_signer()).expect("enrolled")
    }

    /// Verifies: REQ-BUILD-785. Technique: error guessing (the signer of a
    /// run on a thread of the run's own process, as `atomos test` asked it
    /// before the coordinator's ruling 2 (a) on the enginesigning review).
    /// Oracle: specification. The signer a machine of a test run is
    /// enrolled with is this program started again beside the run, `atomos
    /// __sign --test-run`, and no thread of the run's process: started from
    /// a unit test, whose program is no signer and ends refusing the
    /// arguments, it is left unasked -- where one on a thread would have
    /// answered the run's db certificate.
    #[test]
    fn a_machine_of_a_test_run_is_enrolled_with_a_signer_beside_the_run_never_on_a_thread() {
        use atomos_engine::signing::Error;
        use atomos_signer::protocol::Operation;
        let signing = super::the_run_s_signer().expect("started");
        let asked = signing
            .db()
            .map(drop)
            .expect_err("no signer answers in a unit test");
        assert!(
            matches!(
                asked,
                Error::Unasked {
                    asked: Operation::DbCertificate,
                    ..
                }
            ),
            "{asked:?}"
        );
    }

    /// A db key and its self-signed certificate in `keys`, as a build reads
    /// them: the key PKCS #8 in PEM, the builder's alone; the certificate's
    /// DER beside them.
    pub(crate) fn a_db_key(keys: &Path) -> Vec<u8> {
        use atomos_cryptography::certificate::Issuer;
        use atomos_cryptography::key::{Kind, PrivateKey, RsaBits};
        use atomos_cryptography::policy::keys::KeyKind;
        let key = PrivateKey::made(KeyKind::probe(Kind::Rsa(RsaBits::B2048))).expect("a key");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let now = i64::try_from(now).expect("in range");
        let certificate = atomos_pki::profile::issue(
            &atomos_pki::profile::Profile::SecureBootSigner {
                name: "atomos test db",
            },
            &key.public().expect("its public half"),
            Issuer::Itself(&key),
            now,
            now + 86_400,
        )
        .expect("signed");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the kit gives the test's own key directory its keys mode"
        )]
        std::fs::set_permissions(keys, std::fs::Permissions::from_mode(0o700)).expect("its own");
        let file = keys.join("secure-boot-db.key");
        std::fs::write(&file, key.pem().expect("PKCS #8").expose_secret()).expect("written");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the kit gives the key it just wrote its private mode"
        )]
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("its own");
        std::fs::write(
            keys.join("secure-boot-db.crt"),
            certificate.pem().expect("PEM"),
        )
        .expect("written");
        certificate.der().expect("DER")
    }

    /// The system [`an_image`]'s command line names, and its verity
    /// partition: the two files a build writes beside its UKI.
    pub(crate) fn a_system() -> (Vec<u8>, Vec<u8>) {
        let system = vec![7; 3 * atomos_image::verity::BLOCK];
        let held = atomos_image::verity::write(&system, [1; 32]).expect("held");
        (system, held.partition)
    }

    /// The least of a PE image a stub of systemd's is: its headers, with
    /// room for a section and the certificate table a signature hangs from.
    pub(crate) fn an_image() -> Vec<u8> {
        // Its command line names a system in a slot, as every UKI a build
        // writes does (decision 0063): [`a_system`]'s.
        let held = atomos_image::verity::write(&a_system().0, [1; 32]).expect("held");
        an_image_saying(&format!("quiet {}", held.verity.cmdline()))
    }

    /// The least of a stub of systemd's: a PE32+ file with room for the
    /// section headers, the certificate table a signature hangs from, and
    /// one section, `.sdmagic`, naming systemd 257's stub as Debian's does --
    /// the one release whose measurements a PCR policy is signed for
    /// (decision 0065).
    fn a_stub() -> Vec<u8> {
        const MAGIC: &[u8] = b"#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####";
        // Its headers end where Debian 13's stub's do, at 0x600: room for
        // the section headers of every image's UKI, its profiles' among them.
        let mut pe = vec![0u8; 0x800];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        // x86-64, one section, the optional header's size, an executable.
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        pe[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
        // PE32+, then the alignments and sizes a layout reads.
        pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[0x98 + 8..0x98 + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x98 + 36..0x98 + 40].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x600u32.to_le_bytes());
        // Every data directory, the certificate table among them.
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let entry = 0x98 + 240;
        pe[entry..entry + 8].copy_from_slice(b".sdmagic");
        let loaded = u32::try_from(MAGIC.len()).expect("short");
        pe[entry + 8..entry + 12].copy_from_slice(&loaded.to_le_bytes());
        pe[entry + 12..entry + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[entry + 16..entry + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[entry + 20..entry + 24].copy_from_slice(&0x600u32.to_le_bytes());
        pe[0x600..0x600 + MAGIC.len()].copy_from_slice(MAGIC);
        pe
    }

    /// [`an_image`], its command line `cmdline`: every section an image of
    /// this atomos carries, each a few bytes, and no signed PCR policy, as a
    /// test image has none until the run gives it its own.
    pub(crate) fn an_image_saying(cmdline: &str) -> Vec<u8> {
        an_image_released("ID=atomos\n", cmdline)
    }

    /// [`an_image_saying`] `cmdline`, its `.osrel` `release`: what it says
    /// it is, its version and its declaration among it.
    pub(crate) fn an_image_released(release: &str, cmdline: &str) -> Vec<u8> {
        use atomos_boot_disk::uki::{Payload, Section, open};
        let stub = a_stub();
        let payloads: Vec<Payload<'_>> = [
            (Section::OsRelease, release.as_bytes()),
            (Section::Cmdline, cmdline.as_bytes()),
            (Section::Uname, b"6.12.0"),
            (Section::Claims, b"the claims\n"),
            (Section::Networks, b"the networks\n"),
            (Section::World, b"the world\n"),
            (Section::Breakers, b"the breakers\n"),
            (Section::Linux, b"a kernel"),
        ]
        .into_iter()
        .map(|(section, data)| Payload { section, data })
        .collect();
        let (mut uki, last) = open(&stub, &payloads, Section::Initrd, &[]).expect("opened");
        uki.extend_from_slice(b"an initramfs");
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
        let enrolled = told_by(
            Some(path.as_path()),
            ("gw", &carried),
            &output,
            a_run_s_signer(),
        )
        .expect("its certificate");
        let store = atomos_qemu::variables::read(enrolled.firmware().variables()).expect("a store");
        // Its machines' kernels are held to Secure Boot enforced, as its
        // store has it (decision 0063).
        assert_eq!(
            enrolled.firmware().secure_boot(),
            atomos_qemu::verdict::Verdict::Enabled
        );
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
        assert_eq!(run, enrolled.signing.db().expect("the run's").certificate());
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
        let signed_image = enrolled.signed(&image).expect("signed");
        assert!(
            signed_image.len() > image.len(),
            "a signature hangs from it"
        );
        let said = format!("{:#}", enrolled.signed(b"MZ").expect_err("no image"));
        assert!(
            said.starts_with("giving the image the test made the run's own PCR policy"),
            "{said}"
        );
        // Given the run's own policy, never the machine's: its key's public
        // half, and PCR 11 as the image measures signed with it.
        let policy = atomos_boot_disk::uki::carried(
            &signed_image,
            atomos_boot_disk::uki::Section::PcrPublicKey,
        )
        .expect("a policy key");
        assert_eq!(policy, enrolled.signing.policy().expect("public").pem());
        let given = atomos_engine::deliver::with_policy(&image, &enrolled.signing).expect("given");
        assert_eq!(
            atomos_boot_disk::uki::carried(
                &signed_image,
                atomos_boot_disk::uki::Section::PcrSignature
            )
            .expect("signed"),
            enrolled
                .signing
                .pcr_signature(&given)
                .expect("signed")
                .as_slice()
        );
    }

    #[test]
    fn a_disk_installed_beside_another_system_starts_in_firmware_carrying_its_boot_entry() {
        // Decision 0061: what `atomos install --beside` writes into the
        // firmware of the machine the disk is in, the firmware `atomos test`
        // starts it in carries -- under the first free number, first in the
        // boot order, everything enrolled as it was.
        use atomos_boot_disk::gpt::Guid;
        use atomos_image::load_option::{HardDrive, LoadOption};
        use atomos_qemu::variables::{BOOT, read};
        let keys = tempfile::Builder::new()
            .prefix("atomos-enrolling-")
            .tempdir()
            .expect("a directory of the test's own");
        a_db_key(keys.path());
        let entry = LoadOption::atomos(
            &[],
            HardDrive::of_a_gpt(1, Guid::from_bytes([1; 16]), 2048, 2_097_152),
            atomos_image::load_option::LOADER,
        );
        let mut carried = crate::testing::tests::wired("", "", Vec::new());
        let path = keys.path().to_path_buf();
        let output = Output::new(false);
        let enrolled = told_by(
            Some(path.as_path()),
            ("gw", &carried),
            &output,
            a_run_s_signer(),
        )
        .expect("its certificate");
        assert_eq!(
            read(enrolled.firmware().variables())
                .expect("a store")
                .find("BootOrder", GLOBAL_VARIABLE),
            None,
            "an image that needs no entry"
        );
        carried.image.entry = Some(entry.clone());
        let firmware = told_by(
            Some(path.as_path()),
            ("gw", &carried),
            &output,
            a_run_s_signer(),
        )
        .expect("its certificate")
        .firmware;
        let store = read(firmware.variables()).expect("a store");
        // Its machines are held to what the store with the entry says of
        // Secure Boot, read again from it: enforced, as before.
        assert_eq!(
            firmware.secure_boot(),
            atomos_qemu::verdict::Verdict::of(store.secure_boot())
        );
        assert_eq!(
            firmware.secure_boot(),
            atomos_qemu::verdict::Verdict::Enabled
        );
        let written = store.find("Boot0000", GLOBAL_VARIABLE).expect("the entry");
        assert_eq!(
            (written.attributes, written.data.clone()),
            (BOOT, entry.bytes().expect("small"))
        );
        assert_eq!(
            store
                .find("BootOrder", GLOBAL_VARIABLE)
                .expect("the order")
                .data,
            [0, 0]
        );
        let enrolled_before = read(enrolled.firmware().variables()).expect("a store");
        assert_eq!(
            store.find("PK", GLOBAL_VARIABLE),
            enrolled_before.find("PK", GLOBAL_VARIABLE),
            "enrolled as it was"
        );
        // A second on top: the next number, first, the one before after it.
        let other = LoadOption {
            description: "another".to_owned(),
            ..entry.clone()
        };
        let again = read(&super::with_entry(firmware.variables(), &other).expect("written"))
            .expect("a store");
        assert_eq!(
            again
                .find("Boot0001", GLOBAL_VARIABLE)
                .expect("the entry")
                .data,
            other.bytes().expect("small")
        );
        assert_eq!(
            again
                .find("BootOrder", GLOBAL_VARIABLE)
                .expect("the order")
                .data,
            [1, 0, 0, 0]
        );
        // What is no store, and a boot order that is no list, refused.
        let said = |error: anyhow::Error| atomos_error::said(error.as_ref());
        assert!(
            said(super::with_entry(b"no store", &entry).expect_err("no store"))
                .starts_with("reading the firmware's variables")
        );
        let mut odd = read(firmware.variables()).expect("a store");
        odd.set("BootOrder", GLOBAL_VARIABLE, BOOT, &[1])
            .expect("room");
        assert!(
            said(super::with_entry(&odd.bytes(), &entry).expect_err("odd"))
                .starts_with("the firmware's boot order")
        );
    }

    /// Requirement: a firmware not laid as its pin, and an empty store that
    /// cannot be read, each refuse the machine saying which (the `# Errors`
    /// of `enrolled`). Technique: error guessing, a sysroot and a store
    /// where there is none. Oracle: the words the refusal begins with.
    #[test]
    fn a_firmware_not_laid_and_a_store_unread_are_each_said() {
        let short = atomos_qemu::firmware::Firmware::laid_in(Path::new("/nonexistent"))
            .expect_err("no sysroot there");
        let said = format!("{:#}", super::unlaid(short));
        assert!(
            said.starts_with(
                "the firmware every machine starts on: atomos's OVMF is not laid as its pin"
            ),
            "{said}"
        );
        let said = format!(
            "{:#}",
            super::empty_variables(Path::new("/nonexistent/OVMF_VARS_4M.fd"))
                .expect_err("nothing there")
        );
        assert!(
            said.starts_with("reading OVMF's empty variables, /nonexistent/OVMF_VARS_4M.fd: "),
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
            told_by(None, ("gw", &carried), &output, a_run_s_signer())
                .err()
                .expect("no keys")
        );
        assert!(
            said.starts_with("gw: every machine is tested under Secure Boot")
                && said.ends_with(
                    "name the keys directory it was built with, atomos.project.keys/<machine>/, \
                     with --keys"
                ),
            "{said}"
        );
        let path = keys.path().to_path_buf();
        let said = format!(
            "{:#}",
            told_by(
                Some(path.as_path()),
                ("gw", &carried),
                &output,
                a_run_s_signer()
            )
            .err()
            .expect("no certificate in them")
        );
        assert!(
            said.starts_with(&format!(
                "gw: no Secure Boot db certificate in {} (secure-boot-db.crt), its project's \
                 keys: every machine is tested under Secure Boot",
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
            enrolled(Some(keys.path()), "gw", a_run_s_signer())
                .err()
                .expect("refused")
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
            atomos_build_signer::secure_boot::DbKey::new(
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
                name: "atomos_20261213t0900z.conf".to_owned(),
                loader: signer(keys).sign(an_image()).expect("signed"),
            });
            let told = told_by(
                Some(path.as_path()),
                ("gw", &carried),
                &output,
                a_run_s_signer(),
            );
            assert_eq!(told.is_ok(), holds, "signed with {}", keys.display());
            if let Err(error) = told {
                let said = atomos_error::said(error.as_ref());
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
