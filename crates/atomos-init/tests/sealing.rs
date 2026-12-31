// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a start made, put on the ESP once `systemd-creds`
//! sealed it (decision 0065; the study earlydone, rows D6 and D7; roadmap
//! M4.276): one process that proves what it acts on before it acts -- no
//! sealed key handed on or kept on the ESP, the installation's mark that a
//! key is to be made, a start no version's trial, PCR 12 noughts, the
//! credential there, whole and sealed as atomos seals it -- whose steps, cut
//! after any of them, leave the ESP no sealed key and the mark, or the new
//! key beside its record, and which never puts a key over one the ESP keeps
//! nor seals one where the mark is gone.
//!
//! systemd 257 may count a command of a unit with `PrivatePIDs=yes` as done
//! while it still runs. That cannot be forced from outside its manager, so
//! what is proven here is what the act does where the result it needs is
//! not there yet: the sealing counted done before it wrote.

use std::path::{Path, PathBuf};

use atomos_boot_disk::esp::trial::{Running, Trial};
use atomos_init::host_identity::Record;
use atomos_init::sealing::{
    Failure, Kept, Lost, Places, Step, Unsealable, allowed, keep, proven, swept,
};
use atomos_init_interface::sealed_key::{Refusal, Sealing};
use atomos_testkit::credentials::{NULL, POLICY_KEY, SEALED};
use proptest::prelude::*;

/// The key sealed on the ESP before this start: any bytes, as the act
/// never reads it.
const OLD: &[u8] = b"the sealed key before";

/// PCR 12 as the kernel says it at an atomos boot.
const NOUGHTS: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000\n";

/// PCR 7 as the kernel says it: in capitals, as it writes them.
const PCR_7: &str = "3D458CFE55CC03EA1F443F1562BEEC8DF51C75E14A9FCF9A7234A13F198E7969\n";

/// The storage root key's public area as systemd leaves it: any bytes.
const STORAGE_KEY: &[u8] = b"\x00\x5a\x00\x23\x00\x0b the storage root key";

/// The key a start made, as a record holds it: an Ed25519 key whose point
/// is 0x5c 32 times -- its type, then its blob in base64, as Python's
/// `base64` wrote it when this test was written.
const MADE: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxc";

/// Another key, whose point is 0x0d 32 times.
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0N";

/// The public half Debian's unit writes beside the key it made: its type,
/// its key, and a comment.
fn public_line() -> String {
    format!("{MADE} root@made\n")
}

/// A machine's places in a directory of the test's own: an ESP -- the
/// installation's mark on it where no sealed key is --, the unit's runtime
/// directory, `/etc/ssh`, the PCRs, the storage root key,
/// the policy key and the boot loader's variables.
struct Machine {
    directory: tempfile::TempDir,
    places: Places,
}

impl Machine {
    /// A machine whose ESP keeps `sealed`, where it does; PCR 12 holding
    /// `pcr`; PCR 7 and the storage root key as systemd leaves it; the
    /// image's policy key handed on; the sealing having left `sealed_now`,
    /// where it did; the public half of the key made at this start beside
    /// it; and a boot the boot loader does not count.
    fn new(sealed: Option<&[u8]>, pcr: &[u8], sealed_now: Option<&[u8]>) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-sealing-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = |path: &str| directory.path().join(path);
        let places = Places {
            pcr_12: at("sys/pcr-sha256/12"),
            pcr_7: at("sys/pcr-sha256/7"),
            storage_key: at("run/systemd/tpm2-srk-public-key.tpm2b_public"),
            policy_key: at("run/systemd/tpm2-pcr-public-key.pem"),
            handed: at("run/atomos-init/ssh-host-key.tpm"),
            sealed_now: at("run/atomos-ssh-host-key-seal/host.tpm"),
            sealed: at("efi/EFI/ATOMOS/ssh/host.tpm"),
            record: at("efi/EFI/ATOMOS/ssh/host.rec"),
            mark: at("efi/EFI/ATOMOS/ssh/host.new"),
            public: at("run/atomos-ssh-host-key/ssh_host_ed25519_key.pub"),
            recorded: at("run/atomos-init/ssh-host-key-recorded"),
            root: directory.path().to_owned(),
        };
        let public = public_line();
        for (path, contents) in [
            (&places.pcr_12, Some(pcr)),
            (&places.pcr_7, Some(PCR_7.as_bytes())),
            (&places.storage_key, Some(STORAGE_KEY)),
            (&places.policy_key, Some(POLICY_KEY)),
            (&places.sealed_now, sealed_now),
            (&places.sealed, sealed),
            (&places.mark, sealed.is_none().then_some(&b""[..])),
            (&places.public, Some(public.as_bytes())),
        ] {
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            if let Some(contents) = contents {
                std::fs::write(path, contents).expect("written");
            }
        }
        Self { directory, places }
    }

    /// The machine as a first start's sealing finds it: no sealed key on
    /// the ESP, at an atomos boot, the credential sealed.
    fn first() -> Self {
        Self::new(None, NOUGHTS, Some(SEALED))
    }

    fn read(path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    /// The ESP's sealed key, its record, the public half's presence:
    /// whether the installation's mark is there is [`Machine::marked`]'s.
    fn state(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
        (
            Self::read(&self.places.sealed),
            Self::read(&self.places.record),
            self.places.public.exists(),
        )
    }

    /// Whether the installation's mark is on the ESP.
    fn marked(&self) -> bool {
        std::fs::symlink_metadata(&self.places.mark).is_ok()
    }

    /// What lies in the ESP's directory of the sealed key, by name.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(
            self.places
                .sealed
                .parent()
                .expect("the sealed key's directory"),
        )
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
        names.sort();
        names
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// The boot loader's variable that names the file a start was counted
    /// in, and the ESP's system entries `ukis`, as systemd-boot leaves them.
    fn counted(&self, counted_in: &str, ukis: &[&str]) {
        let images = self.path("efi/loader/entries");
        std::fs::create_dir_all(&images).expect("made");
        for uki in ukis {
            std::fs::write(images.join(uki), b"").expect("written");
        }
        let variables = self.path("sys/firmware/efi/efivars");
        std::fs::create_dir_all(&variables).expect("made");
        let mut variable = vec![6, 0, 0, 0];
        for unit in format!("\\loader\\entries\\{counted_in}")
            .encode_utf16()
            .chain([0])
        {
            variable.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(
            variables.join(atomos_uefi_identifiers::Variable::LOADER_BOOT_COUNT_PATH.file_name()),
            variable,
        )
        .expect("written");
        // The kernel's command line, which a counted boot's state is read
        // with: no atomos Setup's.
        std::fs::create_dir_all(self.path("proc")).expect("made");
        std::fs::write(self.path("proc/cmdline"), "quiet\n").expect("written");
    }
}

/// The record a first start's sealing at `machine` puts beside its key.
fn the_record() -> Record {
    Record {
        key: MADE.to_owned(),
        pcr_7: atomos_hexadecimal::decode_either_case(PCR_7.trim_end())
            .expect("a digest in hexadecimal"),
        storage_key: Some(STORAGE_KEY.to_vec()),
    }
}

#[test]
fn a_key_is_sealed_only_where_pcr_12_holds_noughts_and_otherwise_said() {
    let machine = Machine::first();
    allowed(&machine.places.pcr_12).expect("noughts");
    // Without the line's end the kernel writes, as well.
    std::fs::write(&machine.places.pcr_12, &NOUGHTS[..64]).expect("written");
    allowed(&machine.places.pcr_12).expect("noughts");
    // A boot configured from outside the image, and a PCR that says
    // nothing: neither is noughts.
    for value in [
        "00000000000000000000000000000000000000000000000000000000000000a1",
        "",
    ] {
        std::fs::write(&machine.places.pcr_12, format!("{value}\n")).expect("written");
        let refused = allowed(&machine.places.pcr_12).expect_err("not noughts");
        assert!(
            matches!(&refused, Unsealable::Configured { value: held } if held == value),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "PCR 12 holds {value}, not noughts: this boot configured the kernel from outside \
                 its image, and the SSH host key is not sealed to it (decision 0065), so the \
                 machine offers no SSH; a start without a command line, add-on or credential \
                 from outside its image seals one"
            )
        );
    }
    // No TPM: no PCR to read.
    let refused = allowed(&machine.path("no-such-pcr")).expect_err("no TPM");
    assert!(matches!(refused, Unsealable::NoTpm { .. }), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "this machine has no TPM to seal its SSH host key to: the key made at this start is not \
         sealed, and the machine offers no SSH"
    );
    // The kernel's cause, beside it.
    assert!(
        atomos_error::said(&refused).contains("No such file"),
        "{}",
        atomos_error::said(&refused)
    );
    // A PCR there that cannot be read is no machine without a TPM.
    let directory = machine.path("a-directory");
    std::fs::create_dir(&directory).expect("made");
    let refused = allowed(&directory).expect_err("not read");
    assert!(
        matches!(&refused, Unsealable::Unread { pcr_12, .. } if *pcr_12 == directory),
        "{refused:?}"
    );
    assert!(
        refused.to_string().starts_with(&format!(
            "PCR 12 cannot be read at {}, so the SSH host key made at this start is not sealed, \
             and the machine offers no SSH",
            directory.display()
        )),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_first_key_is_put_in_place_beside_its_record() {
    // Verifies: the key a first start made is put on the ESP with the
    // record of what it is and what it is sealed in. Technique: state
    // transition (no key, a key and its record). Oracle: the record's own
    // reader, and the files byte for byte.
    let machine = Machine::first();
    let kept = keep(&machine.places).expect("kept");
    assert_eq!(
        kept,
        Kept {
            sealed: machine.places.sealed.clone(),
            record: machine.places.record.clone(),
            key: MADE.to_owned(),
            lost: None,
        }
    );
    let (sealed, record, public) = machine.state();
    assert_eq!(sealed.as_deref(), Some(SEALED));
    assert!(!public, "the public half taken away");
    // The record: the public half without its comment, PCR 7 as the kernel
    // says it in lowercase, and the storage root key whole.
    let record = Record::read(&record.expect("recorded")).expect("read");
    assert_eq!(record, the_record());
    // Nothing else is left in the ESP's directory: no file of a name of
    // its own that a replacement put in place, and no installation's mark --
    // no start makes a key on this ESP again.
    assert_eq!(machine.names(), ["host.rec", "host.tpm"]);
    assert!(!machine.marked());
    assert_eq!(
        kept.to_string(),
        format!(
            "the SSH host key made at this start, {}, is sealed at {}, its record beside it at \
             {}",
            MADE,
            machine.places.sealed.display(),
            machine.places.record.display()
        )
    );
    // A storage root key systemd did not leave: recorded as none.
    let without = Machine::first();
    std::fs::remove_file(&without.places.storage_key).expect("removed");
    keep(&without.places).expect("kept");
    let record = Record::read(&without.state().1.expect("recorded")).expect("read");
    assert_eq!(record.storage_key, None);
}

#[test]
fn a_sealed_key_on_the_esp_is_never_replaced_by_a_start() {
    // Verifies: whatever lies at the sealed key's place -- the machine's
    // key, a damaged file, anything -- no start puts its own key over it
    // (roadmap M4.276; D-20261223-0423-2, detect and warn, never repair).
    // Technique: partition over what stands there. Oracle: the files byte
    // for byte, and the refusal said.
    let machine = Machine::new(Some(OLD), NOUGHTS, Some(SEALED));
    let failure = keep(&machine.places).expect_err("kept");
    assert!(
        matches!(&failure, Failure::Kept(path) if *path == machine.places.sealed),
        "{failure:?}"
    );
    assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
    assert_eq!(machine.names(), ["host.tpm"]);
    assert_eq!(
        atomos_error::said(&failure),
        format!(
            "a sealed key is on the ESP at {}: no start replaces it -- one that does not open is \
             said and kept -- and the key made at this start is not sealed",
            machine.places.sealed.display()
        )
    );
    // Whatever stands there is no proof that no key is there.
    let directory = Machine::first();
    std::fs::create_dir(&directory.places.sealed).expect("made");
    assert!(matches!(keep(&directory.places), Err(Failure::Kept(_))));
    assert!(directory.places.sealed.is_dir());
    // Where it cannot be told -- a place below a file, which the kernel
    // refuses to look into -- refused all the same, and said so.
    let first = Machine::first();
    let below_a_file = Places {
        sealed: first.places.public.join("host.tpm"),
        ..first.places.clone()
    };
    let failure = keep(&below_a_file).expect_err("not told");
    assert!(
        matches!(&failure, Failure::KeptUnknown { path, .. } if *path == below_a_file.sealed),
        "{failure:?}"
    );
    assert!(
        failure
            .to_string()
            .starts_with("whether a sealed key is on the ESP cannot be told at"),
        "{}",
        atomos_error::said(&failure)
    );
    // And the steps themselves refuse a key there, whoever wrote it after
    // the act looked, in the order `keep` takes them: the first, the
    // record, refuses, and the record of the key there is left as it was.
    let meanwhile = Machine::first();
    let ready = proven(&meanwhile.places).expect("proven");
    let its_record = Record {
        key: OTHER.to_owned(),
        ..the_record()
    }
    .to_text();
    std::fs::write(&meanwhile.places.sealed, OLD).expect("written meanwhile");
    std::fs::write(&meanwhile.places.record, &its_record).expect("written meanwhile");
    let taken: Vec<_> = Step::ORDER
        .iter()
        .map_while(|step| step.take(&meanwhile.places, &ready).err())
        .take(1)
        .collect();
    assert!(matches!(taken[..], [Failure::Kept(_)]), "{taken:?}");
    assert_eq!(
        meanwhile.state(),
        (Some(OLD.to_vec()), Some(its_record.into_bytes()), true)
    );
    // The put alone refuses one too: the one replacement, which never
    // writes over a file.
    let failure = Step::Put
        .take(&meanwhile.places, &ready)
        .expect_err("a key there");
    assert!(matches!(failure, Failure::Kept(_)), "{failure:?}");
    assert_eq!(
        Machine::read(&meanwhile.places.sealed).as_deref(),
        Some(OLD)
    );
}

#[test]
fn a_record_left_without_its_key_beside_the_mark_is_said_as_a_loss_naming_both_keys() {
    // Verifies: a first start that finds the installation's mark and a
    // record with no sealed key beside it -- a first sealing cut between
    // its record and its key, or a key taken away and the mark put back --
    // seals its key, and says the key the record named, or that it is not
    // known, beside the new one (roadmap M4.276; D-20261227-1526-11, nothing
    // made silently). Technique: partition over the record left (none,
    // another key's, this key's, one that does not read, one whose key is
    // none). Oracle: the keys' lines, and the text said.
    let machine = Machine::first();
    let other = Record {
        key: OTHER.to_owned(),
        ..the_record()
    };
    std::fs::write(&machine.places.record, other.to_text()).expect("written");
    let kept = keep(&machine.places).expect("kept");
    assert_eq!(
        (kept.key.as_str(), &kept.lost),
        (MADE, &Some(Lost::Named(OTHER.to_owned())))
    );
    assert_eq!(
        kept.to_string(),
        format!(
            "the installation's mark and no sealed SSH host key were on the ESP at this start, \
             and the record left at {} names {OTHER}: the key made at this start, {MADE}, is \
             sealed at {}, its record beside it. Where the sealing of the machine's first start \
             was cut before it put the key that record names, that key was never served; where \
             it was not, someone who held the disk took the machine's key away and put the \
             installation's mark back, and a client that knew this machine is shown another \
             identity",
            machine.places.record.display(),
            machine.places.sealed.display()
        )
    );
    // The record replaced by the new key's, and the key put.
    let (sealed, record, _) = machine.state();
    assert_eq!(sealed.as_deref(), Some(SEALED));
    assert_eq!(
        Record::read(&record.expect("recorded")).expect("read"),
        the_record()
    );
    // The record of this very key -- a keep cut after its record, taken
    // again -- is no loss.
    let again = Machine::first();
    std::fs::write(&again.places.record, the_record().to_text()).expect("written");
    assert_eq!(keep(&again.places).expect("kept").lost, None);
    // A record that does not read, or whose key is no key: the loss said
    // all the same, the key it named not known.
    for (left, why) in [
        (
            b"not a record\n".to_vec(),
            "its line 1 is not atomos-ssh-host-key-sealed",
        ),
        (
            Record {
                key: "ssh-ed25519 no-base64!".to_owned(),
                ..the_record()
            }
            .to_text()
            .into_bytes(),
            "its public key is not an SSH key's type and base64",
        ),
    ] {
        let unread = Machine::first();
        std::fs::write(&unread.places.record, &left).expect("written");
        let kept = keep(&unread.places).expect("kept");
        let Some(Lost::Unread(said)) = &kept.lost else {
            panic!("{kept:?}")
        };
        assert!(said.starts_with(why), "{said}");
        assert!(
            kept.to_string().contains(&format!(
                "does not read ({said}), so the key it named is not known: the key made at this \
                 start, {MADE}, is sealed"
            )),
            "{kept}"
        );
    }
}

#[test]
fn a_loss_is_said_with_a_step_that_stopped_after_the_record_left_was_read() {
    // Verifies: where a step stops on a machine whose record lay without
    // its key, the failure names what the record said -- the record may be
    // the new key's by then, and the loss must not go unsaid. Technique:
    // error guessing (the record's place a directory, which reads as no
    // record and refuses the record put over it). Oracle: the failure's
    // variant and its text.
    let machine = Machine::first();
    std::fs::create_dir(&machine.places.record).expect("made");
    let failure = keep(&machine.places).expect_err("refused");
    let Failure::Lost {
        record,
        lost: Lost::Unread(why),
        failure: stopped,
    } = &failure
    else {
        panic!("{failure:?}")
    };
    assert_eq!(*record, machine.places.record);
    assert!(why.starts_with("it could not be read ("), "{why}");
    assert!(
        matches!(**stopped, Failure::NotRecorded { .. }),
        "{stopped:?}"
    );
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "the installation's mark and no sealed SSH host key were on the ESP at this start, \
             and the record left at {} does not read ({why}), so the key it named is not known: \
             the record of the key could not be put at {}",
            machine.places.record.display(),
            machine.places.record.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(Machine::read(&machine.places.sealed), None);
    assert!(machine.marked());
}

#[test]
fn no_key_is_sealed_where_the_installation_s_mark_is_not_on_the_esp() {
    // Verifies: the owner's requirement of 2026-12-30 -- a machine's SSH
    // identity never changes by itself: a key is sealed only where the
    // installation's mark says one is to be made, which no start but the
    // installation's first finds; a machine whose ESP lost its key, its
    // record or both never seals a new one. Technique: partition over the
    // mark (there, gone, not to be told) and the record (none, one). Oracle:
    // the ESP byte for byte, the failure said; the breaker, the mark put
    // back, seals.
    for record in [None, Some(the_record())] {
        let machine = Machine::first();
        std::fs::remove_file(&machine.places.mark).expect("removed");
        if let Some(record) = &record {
            std::fs::write(&machine.places.record, record.to_text()).expect("written");
        }
        let failure = keep(&machine.places).expect_err("no mark");
        assert!(
            matches!(&failure, Failure::Unmarked(path) if *path == machine.places.mark),
            "{failure:?}"
        );
        assert_eq!(
            machine.state(),
            (
                None,
                record.map(|record| record.to_text().into_bytes()),
                true
            )
        );
        assert!(!machine.marked());
        assert_eq!(
            atomos_error::said(&failure),
            format!(
                "the installation's mark that a key is to be made is not at {}: no start but the \
                 installation's first makes a key, and the key made at this start is not sealed",
                machine.places.mark.display()
            )
        );
    }
    // Where it cannot be told -- a place below a file -- refused all the
    // same, and said so.
    let machine = Machine::first();
    let below_a_file = Places {
        mark: machine.places.public.join("host.new"),
        ..machine.places.clone()
    };
    let failure = keep(&below_a_file).expect_err("not told");
    assert!(
        matches!(&failure, Failure::UnmarkedUnknown { path, .. } if *path == below_a_file.mark),
        "{failure:?}"
    );
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "whether the installation's mark that a key is to be made is at {} cannot be told, so \
             the key made at this start is not sealed: ",
            below_a_file.mark.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(machine.state(), (None, None, true));
    // The breaker: with the mark there, the same machine seals its key.
    keep(&machine.places).expect("kept");
    assert_eq!(machine.state().0.as_deref(), Some(SEALED));
}

#[test]
fn the_mark_is_taken_away_once_the_key_is_put_and_said_where_it_cannot_be() {
    // Verifies: once the key is on the ESP the mark goes, so that no later
    // loss of the key reads as a first start; where it cannot be taken away
    // the failure says so and the key stays. Technique: error guessing (the
    // mark's place a directory that holds a file), and a mark already gone.
    // Oracle: the ESP, the failure said.
    let machine = Machine::first();
    let sealed_now = proven(&machine.places).expect("proven");
    Step::Recorded
        .take(&machine.places, &sealed_now)
        .expect("recorded");
    Step::Put.take(&machine.places, &sealed_now).expect("put");
    std::fs::remove_file(&machine.places.mark).expect("removed");
    std::fs::create_dir(&machine.places.mark).expect("made");
    std::fs::write(machine.places.mark.join("x"), b"").expect("written");
    let failure = Step::Made
        .take(&machine.places, &sealed_now)
        .expect_err("refused");
    assert!(matches!(failure, Failure::NotMade { .. }), "{failure:?}");
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "the key is sealed at {}, and the installation's mark at {} could not be taken away: \
             the next start that opens the key takes it away: ",
            machine.places.sealed.display(),
            machine.places.mark.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(machine.state().0.as_deref(), Some(SEALED));
    // A mark already gone is no failure: nothing is taken away.
    let gone = Machine::first();
    let ready = proven(&gone.places).expect("proven");
    std::fs::remove_file(&gone.places.mark).expect("removed");
    assert_eq!(Step::Made.take(&gone.places, &ready).ok(), Some(false));
}

#[test]
fn a_sealing_counted_done_before_it_wrote_leaves_the_esp_as_it_was() {
    // systemd 257 counted `systemd-creds encrypt` done while it still
    // sealed, and started the act: the credential is not there yet. Nothing
    // is recorded, put or taken away, and the cause is said.
    for sealed in [None, Some(OLD)] {
        let machine = Machine::new(sealed, NOUGHTS, None);
        let failure = keep(&machine.places).expect_err("nothing sealed yet");
        assert!(
            matches!(&failure, Failure::NothingSealed(path) if *path == machine.places.sealed_now),
            "{failure:?}"
        );
        assert_eq!(machine.state(), (sealed.map(<[u8]>::to_vec), None, true));
        assert_eq!(
            atomos_error::said(&failure),
            format!(
                "the sealing left no credential at {}: systemd-creds has not finished, or sealed \
                 nothing, and the sealed key stays as it was",
                machine.places.sealed_now.display()
            )
        );
    }
}

#[test]
fn a_key_made_at_a_start_whose_sealed_key_pid_1_handed_on_is_never_sealed_in_its_place() {
    // PID 1 handed the machine's sealed key on: whether it opened or not --
    // another TPM, or an opening systemd 257 counted done before it ended,
    // while Debian's unit made a key -- the key made at this start is that
    // start's alone. Nothing is recorded, put or taken away, and why is
    // said (roadmap M4.278).
    let machine = Machine::first();
    std::fs::create_dir_all(machine.places.handed.parent().expect("a directory")).expect("made");
    std::fs::write(&machine.places.handed, OLD).expect("handed on");
    let failure = keep(&machine.places).expect_err("handed on");
    assert!(
        matches!(&failure, Failure::Handed(path) if *path == machine.places.handed),
        "{failure:?}"
    );
    assert_eq!(machine.state(), (None, None, true));
    assert_eq!(
        atomos_error::said(&failure),
        format!(
            "PID 1 handed the sealed key on at this start ({}): that key is the machine's, \
             opened or not, and stays as it was; the key made at this start is not sealed in its \
             place",
            machine.places.handed.display()
        )
    );
    // Whatever stands there is no proof that nothing was handed on.
    std::fs::remove_file(&machine.places.handed).expect("removed");
    std::fs::create_dir(&machine.places.handed).expect("made");
    assert!(matches!(keep(&machine.places), Err(Failure::Handed(_))));
    // And where it cannot be told, refused all the same, and said so.
    let below_a_file = Places {
        handed: machine.places.public.join("handed"),
        ..machine.places.clone()
    };
    let failure = keep(&below_a_file).expect_err("not told");
    assert!(
        matches!(&failure, Failure::HandedUnknown { path, .. } if *path == below_a_file.handed),
        "{failure:?}"
    );
    assert!(
        failure
            .to_string()
            .starts_with("whether PID 1 handed the sealed key on at this start cannot be told at"),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(machine.state(), (None, None, true));
}

#[test]
fn a_start_on_trial_never_changes_the_machine_s_identity() {
    // Verifies: a version on trial -- whose try may be rolled back -- an
    // atomos Setup start, and a counted start whose state is not known
    // seal nothing; a start not counted, or marked good, does. Technique:
    // partition over the boot loader's states (decision 0067's table).
    // Oracle: the Boot Loader Interface's assessment, as `Trial::of`
    // reads it, and the ESP byte for byte.
    let version = "atomos_20261229t0800z";
    let on_trial = Machine::first();
    on_trial.counted(
        &format!("{version}+2-1.conf"),
        &[&format!("{version}+2-1.conf")],
    );
    let failure = keep(&on_trial.places).expect_err("on trial");
    assert!(
        matches!(
            &failure,
            Failure::Unsettled(Running::Read(Trial::Restarted))
        ),
        "{failure:?}"
    );
    assert_eq!(on_trial.state(), (None, None, true));
    assert_eq!(
        atomos_error::said(&failure),
        "the version is on trial, and such a start changes nothing of what the machine is: the \
         key made at this start is not sealed, and the machine offers no SSH until a start not \
         on trial seals one"
    );
    // On trial with no try left, and counted in a file that names no
    // count: neither may change the machine either.
    let exhausted = Machine::first();
    exhausted.counted(
        &format!("{version}+0-3.conf"),
        &[&format!("{version}+0-3.conf")],
    );
    let countless = Machine::first();
    countless.counted(&format!("{version}.conf"), &[&format!("{version}.conf")]);
    for machine in [&exhausted, &countless] {
        assert!(
            matches!(keep(&machine.places), Err(Failure::Unsettled(_))),
            "{:?}",
            Running::of(&machine.places.root)
        );
        assert_eq!(machine.state(), (None, None, true));
    }
    // Atomos Setup's start: no try of the version's, and no identity made.
    let setup = Machine::first();
    setup.counted(
        &format!("{version}+2-1.conf"),
        &[&format!("{version}+2-1.conf")],
    );
    std::fs::write(
        setup.path("proc/cmdline"),
        format!(
            "quiet {}={}\n",
            atomos_boot_disk::boot::SETUP_PARAMETER.0,
            atomos_boot_disk::boot::SETUP_PARAMETER.1
        ),
    )
    .expect("written");
    assert_eq!(Running::of(&setup.places.root), Running::Setup);
    assert!(matches!(
        keep(&setup.places),
        Err(Failure::Unsettled(Running::Setup))
    ));
    // Marked good since it was counted: settled, and sealed.
    let good = Machine::first();
    good.counted(
        &format!("{version}+2-1.conf"),
        &[&format!("{version}.conf")],
    );
    assert_eq!(Running::of(&good.places.root), Running::Read(Trial::Good));
    keep(&good.places).expect("kept");
    assert_eq!(good.state().0.as_deref(), Some(SEALED));
    // A counted start whose command line the unit is not shown -- the
    // sealing unit's `ProcSubset=pid` -- is no start known not to be
    // Setup's: nothing sealed.
    let hidden = Machine::first();
    hidden.counted(
        &format!("{version}+2-1.conf"),
        &[&format!("{version}.conf")],
    );
    std::fs::remove_file(hidden.path("proc/cmdline")).expect("removed");
    assert!(matches!(
        keep(&hidden.places),
        Err(Failure::Unsettled(Running::Unknown { try_left: true, .. }))
    ));
    assert_eq!(hidden.state(), (None, None, true));
    // The breaker: a start whose trial were taken as settled would seal --
    // the state read is what refuses, and nothing after it.
    assert!(!Running::Read(Trial::Restarted).settled());
    assert!(Running::Read(Trial::Uncounted).settled());
}

#[test]
fn what_a_write_cut_short_left_on_the_esp_is_taken_away_before_the_key_is_put() {
    // FAT has no O_TMPFILE: the replacement writes under a name of its own
    // and renames it, and a cut in between leaves that file. The next act
    // takes it away first, and nothing else of the directory.
    let machine = Machine::first();
    let directory = machine.places.sealed.parent().expect("a directory");
    std::fs::create_dir_all(directory).expect("made");
    let left = directory.join(format!(
        "{}0123456789abcdef",
        atomos_syscall_process::replacement::STAGING_PREFIX
    ));
    std::fs::write(&left, b"half a key").expect("left");
    keep(&machine.places).expect("kept");
    assert!(!left.exists());
    assert_eq!(machine.names(), ["host.rec", "host.tpm"]);
    assert!(matches!(swept(&machine.places), Ok(false)));
    // And what a cut left cannot be looked for where the sealed key's
    // directory is a file: the act stops before it changes anything.
    let unswept = Machine::first();
    let places = Places {
        sealed: unswept.places.public.join("host.tpm"),
        ..unswept.places.clone()
    };
    let failure = swept(&places).expect_err("not swept");
    assert!(
        matches!(&failure, Failure::NotSwept { directory, .. } if *directory == unswept.places.public),
        "{failure:?}"
    );
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "what a sealing cut short left in {} could not be taken away, and the sealed key \
             stays as it was: ",
            unswept.places.public.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
}

#[test]
fn a_credential_pid_1_would_refuse_at_the_next_start_is_never_put_in_place() {
    // What the next start's PID 1 would refuse -- sealed otherwise, to
    // another policy key, with no policy to hold it to, cut short, too
    // large -- would leave the machine without SSH at every start after: the
    // act refuses it first, and nothing is put.
    let cut = &SEALED[..SEALED.len() / 2];
    let large =
        vec![b'A'; usize::try_from(atomos_init_interface::sealed_key::LARGEST).expect("fits") + 4];
    for (credential, policy, refusal) in [
        (NULL, Some(POLICY_KEY), Refusal::Sealed(Sealing::Null)),
        (SEALED, Some(&b"another key"[..]), Refusal::OtherKey),
        (SEALED, None, Refusal::NoPolicy),
        (&large[..], Some(POLICY_KEY), Refusal::Large),
    ] {
        let machine = Machine::new(None, NOUGHTS, Some(credential));
        match policy {
            Some(key) => std::fs::write(&machine.places.policy_key, key).expect("written"),
            None => std::fs::remove_file(&machine.places.policy_key).expect("removed"),
        }
        let failure = keep(&machine.places).expect_err("refused");
        assert!(
            matches!(&failure, Failure::Refused { refusal: found, .. } if *found == refusal),
            "{failure:?}"
        );
        assert_eq!(machine.state(), (None, None, true), "{refusal}");
        assert_eq!(
            atomos_error::said(&failure),
            format!(
                "the credential the sealing left at {} is refused, and the sealed key stays as \
                 it was: {refusal}",
                machine.places.sealed_now.display()
            )
        );
    }
    // Cut short: refused, whatever header it ends in.
    let machine = Machine::new(None, NOUGHTS, Some(cut));
    assert!(matches!(
        keep(&machine.places),
        Err(Failure::Refused { .. })
    ));
    assert_eq!(machine.state(), (None, None, true));
}

#[test]
fn a_boot_configured_from_outside_its_image_keeps_no_key_however_it_was_sealed() {
    // The check before the sealing counted done early, or skipped: the act
    // reads PCR 12 again itself. PCRs are only extended, so noughts now
    // were noughts when the key was sealed.
    let configured = Machine::new(
        None,
        b"00000000000000000000000000000000000000000000000000000000000000ff\n",
        Some(SEALED),
    );
    assert!(matches!(
        keep(&configured.places),
        Err(Failure::Unsealable(Unsealable::Configured { .. }))
    ));
    assert_eq!(configured.state(), (None, None, true));
    let without = Machine::first();
    std::fs::remove_file(&without.places.pcr_12).expect("removed");
    assert!(matches!(
        keep(&without.places),
        Err(Failure::Unsealable(Unsealable::NoTpm { .. }))
    ));
    assert_eq!(without.state(), (None, None, true));
}

#[test]
fn nothing_sealed_is_said_as_that_whatever_pcr_12_holds() {
    // What a sealing counted done before it wrote leaves is the same on a
    // boot configured from outside its image and on one without a TPM: the
    // claim ssh:host_key_sealing_proven asks for that refusal on every
    // machine that seals its key, and the sealing unit's first command has
    // said PCR 12 already. The credential is asked for before PCR 12, and
    // before the ESP: the claim asks a machine that keeps its key.
    let configured = Machine::new(
        Some(OLD),
        b"00000000000000000000000000000000000000000000000000000000000000ff\n",
        None,
    );
    let without = Machine::new(Some(OLD), NOUGHTS, None);
    std::fs::remove_file(&without.places.pcr_12).expect("removed");
    for machine in [&configured, &without] {
        let failure = keep(&machine.places).expect_err("nothing sealed");
        assert!(
            matches!(&failure, Failure::NothingSealed(path) if *path == machine.places.sealed_now),
            "{failure:?}"
        );
        assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
    }
}

#[test]
fn a_record_that_cannot_be_read_keeps_the_key_from_being_sealed() {
    // Verifies: no key is put without its record -- its public half and
    // PCR 7 read, or nothing put, said. Technique: error guessing over each
    // input of the record. Oracle: the ESP untouched.
    for (what, broken) in [
        (
            "public half gone",
            "run/atomos-ssh-host-key/ssh_host_ed25519_key.pub",
        ),
        ("PCR 7 gone", "sys/pcr-sha256/7"),
    ] {
        let machine = Machine::first();
        std::fs::remove_file(machine.path(broken)).expect("removed");
        let failure = keep(&machine.places).expect_err(what);
        assert!(
            matches!(failure, Failure::Unread { .. }),
            "{what}: {failure:?}"
        );
        let said = atomos_error::said(&failure);
        assert!(
            said.contains(
                "could not be read for the record of the key, so the key made at this start is \
                 not sealed"
            ),
            "{said}"
        );
        assert_eq!(machine.state().0, None, "{what}");
    }
    for (what, path, text) in [
        (
            "PCR 7 no digest",
            "sys/pcr-sha256/7",
            "not a digest\n".to_owned(),
        ),
        (
            "no key",
            "run/atomos-ssh-host-key/ssh_host_ed25519_key.pub",
            "ssh-ed25519\n".to_owned(),
        ),
    ] {
        let machine = Machine::first();
        std::fs::write(machine.path(path), text).expect("written");
        let failure = keep(&machine.places).expect_err(what);
        assert!(
            atomos_error::said(&failure).contains(": it holds no "),
            "{what}: {}",
            atomos_error::said(&failure)
        );
        assert_eq!(machine.state().0, None, "{what}");
    }
    // A storage root key there that cannot be read is no key absent.
    let machine = Machine::first();
    std::fs::remove_file(&machine.places.storage_key).expect("removed");
    std::fs::create_dir(&machine.places.storage_key).expect("made");
    assert!(matches!(keep(&machine.places), Err(Failure::Unread { .. })));
    assert_eq!(machine.state().0, None);
}

/// What a cut left of a first start's machine: the ESP's sealed key, its
/// record, whether the public half and the installation's mark are there.
type Left = (Option<Vec<u8>>, Option<Vec<u8>>, bool, bool);

/// What a cut after the first `count` of `order` leaves of a first start's
/// machine: the act's steps taken, as the act takes them, up to the cut.
fn cut(order: &[Step], count: usize) -> Left {
    let machine = Machine::first();
    let proven = proven(&machine.places).expect("proven");
    for step in &order[..count] {
        step.take(&machine.places, &proven).expect("taken");
    }
    let (sealed, record, public) = machine.state();
    (sealed, record, public, machine.marked())
}

/// Whether the state a cut left holds: no sealed key and the
/// installation's mark -- the next start makes one again --, or the new
/// one whole with its record beside it.
fn held(left: &Left) -> Result<(), String> {
    match left {
        (None, _, true, true) => Ok(()),
        (None, _, _, false) => Err(
            "neither a sealed key nor the installation's mark is on the ESP: no start makes the \
             machine's first key"
                .to_owned(),
        ),
        (Some(sealed), Some(record), _, _) if sealed == SEALED => {
            let read = Record::read(record).map_err(|why| format!("its record: {why}"))?;
            (read == the_record())
                .then_some(())
                .ok_or_else(|| "its record is another key's".to_owned())
        }
        (Some(_), None, _, _) => Err("the sealed key is on the ESP without its record".to_owned()),
        (now, _, public, _) => Err(format!(
            "the ESP keeps {now:?}, the public half there: {public}"
        )),
    }
}

#[test]
fn a_cut_after_any_step_leaves_no_key_and_the_mark_or_the_new_key_beside_its_record() {
    // Verifies: wherever the act is cut -- a stop's SIGKILL, a power cut --
    // the ESP keeps no key and the installation's mark, so that the next
    // start makes one again (no key was served before it was sealed), or
    // the new one whole beside its record; the mark goes only once the key
    // is put. Technique: state transition, a cut after each step. Oracle:
    // the record's reader and the files byte for byte.
    let made = Step::ORDER
        .iter()
        .position(|step| *step == Step::Made)
        .expect("a step");
    for count in 0..=Step::ORDER.len() {
        let left = cut(&Step::ORDER, count);
        assert_eq!(held(&left), Ok(()), "cut after {count} steps");
        // The public half goes last: while it is there, the next start
        // that made a key seals again.
        assert_eq!(left.2, count < Step::ORDER.len());
        assert_eq!(left.3, count <= made, "cut after {count} steps");
    }
    // The breakers: the key put before its record -- two commands of a
    // unit that systemd ran out of their order -- leaves a key on the ESP no
    // record says, at the cut between them; the mark taken away before the
    // key is put leaves neither, and the machine never gets its first key.
    let reordered = [Step::Put, Step::Recorded, Step::Made, Step::Marked];
    assert_eq!(
        held(&cut(&reordered, 1)),
        Err("the sealed key is on the ESP without its record".to_owned())
    );
    let unmarked_first = [Step::Recorded, Step::Made, Step::Put, Step::Marked];
    assert_eq!(
        held(&cut(&unmarked_first, 2)),
        Err(
            "neither a sealed key nor the installation's mark is on the ESP: no start makes the \
             machine's first key"
                .to_owned()
        )
    );
}

#[test]
fn a_step_the_file_system_refuses_is_said_and_puts_no_key() {
    // The ESP's directory of the sealed key is gone: the record cannot be
    // put -- said, nothing left behind, the public half there.
    let machine = Machine::first();
    let failure = {
        let places = Places {
            record: machine.path("efi/EFI/ATOMOS/gone/host.rec"),
            ..machine.places.clone()
        };
        keep(&places).expect_err("refused")
    };
    assert!(
        matches!(failure, Failure::NotRecorded { .. }),
        "{failure:?}"
    );
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "the record of the key could not be put at {}, and the key made at this start is \
             not sealed: ",
            machine.path("efi/EFI/ATOMOS/gone/host.rec").display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(machine.state(), (None, None, true));
    // The key's place below a file: the put refused, and said.
    let below = Machine::first();
    let ready = proven(&below.places).expect("proven");
    let places = Places {
        sealed: below.places.public.join("host.tpm"),
        ..below.places.clone()
    };
    let failure = Step::Put.take(&places, &ready).expect_err("refused");
    assert!(matches!(failure, Failure::NotPut { .. }), "{failure:?}");
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "the new key could not be put at {}, and is not sealed: ",
            places.sealed.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    // The public half's place a directory that holds a file: said, the key
    // sealed all the same.
    let marked = Machine::first();
    std::fs::remove_file(&marked.places.public).expect("removed");
    std::fs::create_dir(&marked.places.public).expect("made");
    std::fs::write(marked.places.public.join("x"), b"").expect("written");
    let failure = {
        let ready = Machine::first();
        let proven = proven(&ready.places).expect("proven");
        Step::Marked
            .take(&marked.places, &proven)
            .expect_err("refused")
    };
    assert!(matches!(failure, Failure::NotMarked { .. }), "{failure:?}");
    // A public half already gone is no failure: it is taken away.
    let gone = Machine::first();
    let ready = proven(&gone.places).expect("proven");
    std::fs::remove_file(&gone.places.public).expect("removed");
    assert_eq!(Step::Marked.take(&gone.places, &ready).ok(), Some(false));
}

proptest! {
    // Each case builds a machine of files and cuts its act at a step:
    // sixty-four cover the cut points and the old keys many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Wherever the act is cut, the ESP keeps no key or the new one beside
    /// its record; and whatever bytes a sealed key on the ESP holds, the
    /// act leaves them as they are.
    #[test]
    fn wherever_it_is_cut_no_identity_is_replaced(
        old in proptest::collection::vec(any::<u8>(), 1..64),
        count in 0..=Step::ORDER.len(),
    ) {
        prop_assert_eq!(held(&cut(&Step::ORDER, count)), Ok(()));
        let machine = Machine::new(Some(&old), NOUGHTS, Some(SEALED));
        prop_assert!(matches!(keep(&machine.places), Err(Failure::Kept(_))));
        prop_assert_eq!(machine.state(), (Some(old), None, true));
    }
}
