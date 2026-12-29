// SPDX-License-Identifier: Apache-2.0

//! The SSH host key a start made, put on the ESP once `systemd-creds`
//! sealed it (decision 0065; the study earlydone, rows D6 and D7): one
//! process that proves what it acts on before it acts -- PCR 12 noughts,
//! the credential there, whole and sealed as atomos seals it -- and whose
//! steps, cut after any of them, leave the ESP the old sealed key or the
//! new, never none, and a whole key set aside or nothing.
//!
//! systemd 257 may count a command of a unit with `PrivatePIDs=yes` as done
//! while it still runs. That cannot be forced from outside its manager, so
//! what is proven here is what the act does where the result it needs is
//! not there yet: the sealing counted done before it wrote.

use std::path::{Path, PathBuf};

use atomos_init::sealed_key::{Refusal, Sealing};
use atomos_init::sealing::{Failure, Kept, Places, Step, Unsealable, allowed, keep, proven, swept};
use atomos_testkit::credentials::{NULL, POLICY_KEY, SEALED};
use proptest::prelude::*;

/// The key sealed on the ESP before this start: any bytes, as the act
/// never reads what it sets aside but to copy it.
const OLD: &[u8] = b"the sealed key before";

/// A key set aside at an earlier start.
const EARLIER: &[u8] = b"the first key replaced";

/// PCR 12 as the kernel says it at an atomos boot.
const NOUGHTS: &[u8] = b"0000000000000000000000000000000000000000000000000000000000000000\n";

/// A machine's places in a directory of the test's own: an ESP, the
/// unit's runtime directory, `/etc/ssh`, PCR 12 and the policy key.
struct Machine {
    directory: tempfile::TempDir,
    places: Places,
}

impl Machine {
    /// A machine whose ESP keeps `sealed` and has `replaced` set aside,
    /// where they are; PCR 12 holding `pcr`; the image's policy key handed
    /// on; the sealing having left `sealed_now`, where it did; and the
    /// public half of the key made at this start beside it.
    fn new(
        sealed: Option<&[u8]>,
        replaced: Option<&[u8]>,
        pcr: &[u8],
        sealed_now: Option<&[u8]>,
    ) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-sealing-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = |path: &str| directory.path().join(path);
        let places = Places {
            pcr_12: at("sys/pcr-sha256/12"),
            policy_key: at("run/systemd/tpm2-pcr-public-key.pem"),
            handed: at("run/atomos-init/ssh-host-key.tpm"),
            sealed_now: at("run/atomos-ssh-host-key-seal/host.tpm"),
            sealed: at("efi/EFI/atomos/ssh/host.tpm"),
            replaced: at("efi/EFI/atomos/ssh/host.old"),
            public: at("etc/ssh/ssh_host_ed25519_key.pub"),
        };
        for (path, contents) in [
            (&places.pcr_12, Some(pcr)),
            (&places.policy_key, Some(POLICY_KEY)),
            (&places.sealed_now, sealed_now),
            (&places.sealed, sealed),
            (&places.replaced, replaced),
            (
                &places.public,
                Some(&b"ssh-ed25519 AAAA made at this start\n"[..]),
            ),
        ] {
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            if let Some(contents) = contents {
                std::fs::write(path, contents).expect("written");
            }
        }
        Self { directory, places }
    }

    /// The machine as a sealing finds it that replaces [`OLD`] with nothing
    /// set aside, at an atomos boot.
    fn replacing() -> Self {
        Self::new(Some(OLD), None, NOUGHTS, Some(SEALED))
    }

    fn read(path: &Path) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    /// The ESP's sealed key, the key set aside, the public half's presence.
    fn state(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
        (
            Self::read(&self.places.sealed),
            Self::read(&self.places.replaced),
            self.places.public.exists(),
        )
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
}

#[test]
fn a_key_is_sealed_only_where_pcr_12_holds_noughts_and_otherwise_said() {
    let machine = Machine::replacing();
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
                 its image, and the SSH host key is not sealed to it (decision 0065): it lasts \
                 until the machine stops"
            )
        );
    }
    // No TPM: no PCR to read.
    let refused = allowed(&machine.path("no-such-pcr")).expect_err("no TPM");
    assert!(matches!(refused, Unsealable::NoTpm { .. }), "{refused:?}");
    assert_eq!(
        refused.to_string(),
        "this machine has no TPM to seal its SSH host key to: the key lasts until it stops"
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
            "PCR 12 cannot be read at {}, so the SSH host key is not sealed",
            directory.display()
        )),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn the_new_key_is_put_in_place_and_the_first_it_replaces_set_aside() {
    let machine = Machine::replacing();
    let kept = keep(&machine.places).expect("kept");
    assert_eq!(
        kept,
        Kept {
            sealed: machine.places.sealed.clone(),
            set_aside: Some(machine.places.replaced.clone()),
        }
    );
    assert_eq!(
        machine.state(),
        (Some(SEALED.to_vec()), Some(OLD.to_vec()), false)
    );
    // Nothing else is left in the ESP's directory: no file of a name of
    // its own that a replacement put in place.
    assert_eq!(machine.names(), ["host.old", "host.tpm"]);
    assert_eq!(
        kept.to_string(),
        format!(
            "the SSH host key made at this start is sealed at {}, and the sealed key it \
             replaced is set aside at {}",
            machine.places.sealed.display(),
            machine.places.replaced.display()
        )
    );
}

#[test]
fn a_key_set_aside_before_is_never_written_over() {
    // A later replacement: the first key set aside stays, the sealed key it
    // replaces now goes, so that opens that fail again and again keep the
    // machine's first identity.
    let machine = Machine::new(Some(OLD), Some(EARLIER), NOUGHTS, Some(SEALED));
    let kept = keep(&machine.places).expect("kept");
    assert_eq!(kept.set_aside, None);
    assert_eq!(
        machine.state(),
        (Some(SEALED.to_vec()), Some(EARLIER.to_vec()), false)
    );
    assert_eq!(
        kept.to_string(),
        format!(
            "the SSH host key made at this start is sealed at {}",
            machine.places.sealed.display()
        )
    );
    // A first sealing: nothing to set aside.
    let first = Machine::new(None, None, NOUGHTS, Some(SEALED));
    assert_eq!(keep(&first.places).expect("kept").set_aside, None);
    assert_eq!(first.state(), (Some(SEALED.to_vec()), None, false));
}

#[test]
fn a_sealing_counted_done_before_it_wrote_leaves_the_sealed_key_as_it_was() {
    // systemd 257 counted `systemd-creds encrypt` done while it still
    // sealed, and started the act: the credential is not there yet. Nothing
    // is set aside, put or taken away, and the cause is said.
    let machine = Machine::new(Some(OLD), None, NOUGHTS, None);
    let failure = keep(&machine.places).expect_err("nothing sealed yet");
    assert!(
        matches!(&failure, Failure::NothingSealed(path) if *path == machine.places.sealed_now),
        "{failure:?}"
    );
    assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
    assert_eq!(machine.names(), ["host.tpm"]);
    assert_eq!(
        atomos_error::said(&failure),
        format!(
            "the sealing left no credential at {}: systemd-creds has not finished, or sealed \
             nothing, and the sealed key stays as it was",
            machine.places.sealed_now.display()
        )
    );
}

#[test]
fn a_key_made_at_a_start_whose_sealed_key_pid_1_handed_on_is_never_sealed_in_its_place() {
    // PID 1 handed the machine's sealed key on: whether it opened or not --
    // another TPM, or an opening systemd 257 counted done before it ended,
    // while Debian's unit made a key -- the key made at this start is that
    // start's alone. Nothing is set aside, put or taken away, and why is
    // said (roadmap M4.278).
    let machine = Machine::replacing();
    std::fs::create_dir_all(machine.places.handed.parent().expect("a directory")).expect("made");
    std::fs::write(&machine.places.handed, OLD).expect("handed on");
    let failure = keep(&machine.places).expect_err("handed on");
    assert!(
        matches!(&failure, Failure::Handed(path) if *path == machine.places.handed),
        "{failure:?}"
    );
    assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
    assert_eq!(machine.names(), ["host.tpm"]);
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
    assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
    // And where it cannot be told -- a place below a file, which the
    // kernel refuses to look into -- refused all the same, and said so.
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
    assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
}

#[test]
fn what_a_write_cut_short_left_on_the_esp_is_taken_away_before_the_key_is_put() {
    // FAT has no O_TMPFILE: the replacement writes under a name of its own
    // and renames it, and a cut in between leaves that file. The next act
    // takes it away first, and nothing else of the directory.
    let machine = Machine::replacing();
    let directory = machine.places.sealed.parent().expect("a directory");
    let left = directory.join(format!(
        "{}0123456789abcdef",
        atomos_syscall_process::replacement::STAGING_PREFIX
    ));
    std::fs::write(&left, b"half a key").expect("left");
    keep(&machine.places).expect("kept");
    assert!(!left.exists());
    assert_eq!(machine.names(), ["host.old", "host.tpm"]);
    assert!(matches!(swept(&machine.places), Ok(false)));
}

#[test]
fn a_place_the_kernel_cannot_look_into_is_said_and_changes_nothing() {
    // The sealed key's place, or where it is set aside, below a file: the
    // kernel refuses to look, which is neither a key nor none. The step
    // stops and says so; nothing is set aside, put or taken away.
    let machine = Machine::replacing();
    let ready = proven(&machine.places).expect("proven");
    let below = |name: &str| machine.places.public.join(name);
    for places in [
        Places {
            sealed: below("host.tpm"),
            ..machine.places.clone()
        },
        Places {
            replaced: below("host.old"),
            ..machine.places.clone()
        },
    ] {
        let failure = Step::SetAside
            .take(&places, &ready)
            .expect_err("not looked into");
        assert!(
            matches!(failure, Failure::NotSetAside { .. }),
            "{failure:?}"
        );
    }
    // And what a cut left cannot be looked for where the sealed key's
    // directory is a file: the act stops before it changes anything.
    let unswept = Places {
        sealed: below("host.tpm"),
        ..machine.places.clone()
    };
    let failure = keep(&unswept).expect_err("not swept");
    assert!(
        matches!(&failure, Failure::NotSwept { directory, .. } if *directory == machine.places.public),
        "{failure:?}"
    );
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "what a sealing cut short left in {} could not be taken away, and the sealed key \
             stays as it was: ",
            machine.places.public.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert_eq!(
        machine.state(),
        (Some(OLD.to_vec()), None, true),
        "nothing changed"
    );
}

#[test]
fn a_credential_pid_1_would_refuse_at_the_next_start_is_never_put_in_place() {
    // What the next start's PID 1 would refuse -- sealed otherwise, to
    // another policy key, with no policy to hold it to, cut short, too
    // large -- would leave the machine making a new key there: the act
    // refuses it first, and the sealed key stays.
    let cut = &SEALED[..SEALED.len() / 2];
    let large = vec![b'A'; usize::try_from(atomos_init::sealed_key::LARGEST).expect("fits") + 4];
    for (credential, policy, refusal) in [
        (NULL, Some(POLICY_KEY), Refusal::Sealed(Sealing::Null)),
        (SEALED, Some(&b"another key"[..]), Refusal::OtherKey),
        (SEALED, None, Refusal::NoPolicy),
        (&large[..], Some(POLICY_KEY), Refusal::Large),
    ] {
        let machine = Machine::new(Some(OLD), None, NOUGHTS, Some(credential));
        match policy {
            Some(key) => std::fs::write(&machine.places.policy_key, key).expect("written"),
            None => std::fs::remove_file(&machine.places.policy_key).expect("removed"),
        }
        let failure = keep(&machine.places).expect_err("refused");
        assert!(
            matches!(&failure, Failure::Refused { refusal: found, .. } if *found == refusal),
            "{failure:?}"
        );
        assert_eq!(
            machine.state(),
            (Some(OLD.to_vec()), None, true),
            "{refusal}"
        );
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
    let machine = Machine::new(Some(OLD), None, NOUGHTS, Some(cut));
    assert!(matches!(
        keep(&machine.places),
        Err(Failure::Refused { .. })
    ));
    assert_eq!(machine.state(), (Some(OLD.to_vec()), None, true));
}

#[test]
fn a_boot_configured_from_outside_its_image_keeps_no_key_however_it_was_sealed() {
    // The check before the sealing counted done early, or skipped: the act
    // reads PCR 12 again itself. PCRs are only extended, so noughts now
    // were noughts when the key was sealed.
    let configured = Machine::new(
        Some(OLD),
        None,
        b"00000000000000000000000000000000000000000000000000000000000000ff\n",
        Some(SEALED),
    );
    assert!(matches!(
        keep(&configured.places),
        Err(Failure::Unsealable(Unsealable::Configured { .. }))
    ));
    assert_eq!(configured.state(), (Some(OLD.to_vec()), None, true));
    let without = Machine::replacing();
    std::fs::remove_file(&without.places.pcr_12).expect("removed");
    assert!(matches!(
        keep(&without.places),
        Err(Failure::Unsealable(Unsealable::NoTpm { .. }))
    ));
    assert_eq!(without.state(), (Some(OLD.to_vec()), None, true));
}

#[test]
fn nothing_sealed_is_said_as_that_whatever_pcr_12_holds() {
    // What a sealing counted done before it wrote leaves is the same on a
    // boot configured from outside its image and on one without a TPM: the
    // claim ssh:host_key_sealing_proven asks for that refusal on every
    // machine that seals its key, and the sealing unit's first command has
    // said PCR 12 already. The credential is asked for before PCR 12.
    let configured = Machine::new(
        Some(OLD),
        None,
        b"00000000000000000000000000000000000000000000000000000000000000ff\n",
        None,
    );
    let without = Machine::new(Some(OLD), None, NOUGHTS, None);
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

/// What a cut after the first `count` of `order` leaves of a machine whose
/// ESP keeps `sealed` and has `replaced` set aside: the act's steps taken,
/// as the act takes them, up to the cut.
fn cut(
    sealed: Option<&[u8]>,
    replaced: Option<&[u8]>,
    order: &[Step],
    count: usize,
) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
    let machine = Machine::new(sealed, replaced, NOUGHTS, Some(SEALED));
    let proven = proven(&machine.places).expect("proven");
    for step in &order[..count] {
        step.take(&machine.places, &proven).expect("taken");
    }
    machine.state()
}

/// Whether the state a cut left holds: the sealed key the one before or
/// the new one -- or none, where there was none -- and what is set aside
/// the key set aside before, or the sealed key before, whole.
fn held(
    sealed: Option<&[u8]>,
    replaced: Option<&[u8]>,
    left: &(Option<Vec<u8>>, Option<Vec<u8>>, bool),
) -> Result<(), String> {
    let (now, aside, _) = left;
    let sealed_held = now.as_deref() == Some(SEALED) || now.as_deref() == sealed;
    if !sealed_held {
        return Err(format!(
            "the ESP keeps {now:?}, neither the key before nor the new"
        ));
    }
    let aside_held = match replaced {
        Some(before) => aside.as_deref() == Some(before),
        None => aside.is_none() || aside.as_deref() == sealed,
    };
    if !aside_held {
        return Err(format!("{aside:?} is set aside"));
    }
    // Once the new key is in place, the old is not lost where nothing was
    // set aside before.
    if now.as_deref() == Some(SEALED)
        && replaced.is_none()
        && sealed.is_some()
        && aside.as_deref() != sealed
    {
        return Err("the key before is lost: the new is sealed and it is not set aside".into());
    }
    Ok(())
}

#[test]
fn a_cut_after_any_step_leaves_the_old_key_or_the_new_and_never_loses_the_first() {
    for (sealed, replaced) in [(Some(OLD), None), (Some(OLD), Some(EARLIER)), (None, None)] {
        for count in 0..=Step::ORDER.len() {
            let left = cut(sealed, replaced, &Step::ORDER, count);
            assert_eq!(
                held(sealed, replaced, &left),
                Ok(()),
                "cut after {count} steps of {sealed:?}, {replaced:?}"
            );
            // The public half goes last: while it is there, the next start
            // that made a key seals again.
            assert_eq!(left.2, count < Step::ORDER.len());
        }
    }
    // The breaker: the new key put in place before the old is set aside --
    // two commands of a unit that systemd ran out of their order -- loses
    // the key before at the cut between them.
    let reordered = [Step::Put, Step::SetAside, Step::Marked];
    assert_eq!(
        held(Some(OLD), None, &cut(Some(OLD), None, &reordered, 1)),
        Err("the key before is lost: the new is sealed and it is not set aside".to_owned())
    );
}

#[test]
fn a_step_the_file_system_refuses_is_said_and_leaves_the_sealed_key_as_it_was() {
    // The ESP's directory of the sealed key is gone: nothing to set aside,
    // and the new key cannot be put -- said, nothing left behind.
    let machine = Machine::new(None, None, NOUGHTS, Some(SEALED));
    std::fs::remove_dir(machine.path("efi/EFI/atomos/ssh")).expect("removed");
    let failure = keep(&machine.places).expect_err("refused");
    assert!(matches!(failure, Failure::NotPut { .. }), "{failure:?}");
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "the new key could not be put at {}, and the sealed key there stays as it was: ",
            machine.places.sealed.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert!(machine.places.public.exists());
    // The key set aside is a directory where a file is to be: said, and
    // the sealed key left as it was.
    let aside = Machine::replacing();
    std::fs::create_dir(&aside.places.replaced).expect("made");
    std::fs::write(aside.places.replaced.join("x"), b"").expect("written");
    let ready = proven(&aside.places).expect("proven");
    // Held: something is set aside there already, so the step leaves it.
    assert_eq!(Step::SetAside.take(&aside.places, &ready).ok(), Some(false));
    // A sealed key that cannot be read: a directory in its place.
    let unreadable = Machine::new(None, None, NOUGHTS, Some(SEALED));
    std::fs::create_dir(&unreadable.places.sealed).expect("made");
    let ready = proven(&unreadable.places).expect("proven");
    let failure = Step::SetAside
        .take(&unreadable.places, &ready)
        .expect_err("a directory is no key");
    assert!(
        matches!(failure, Failure::NotSetAside { .. }),
        "{failure:?}"
    );
    assert!(
        atomos_error::said(&failure).starts_with(&format!(
            "the sealed key at {} could not be set aside at {}; it stays as it was, and the new \
             key is not sealed: ",
            unreadable.places.sealed.display(),
            unreadable.places.replaced.display()
        )),
        "{}",
        atomos_error::said(&failure)
    );
    assert!(unreadable.places.sealed.is_dir());
    assert!(!unreadable.places.replaced.exists());
    // The public half's place a directory that holds a file: said, the key
    // sealed all the same.
    let marked = Machine::replacing();
    std::fs::remove_file(&marked.places.public).expect("removed");
    std::fs::create_dir(&marked.places.public).expect("made");
    std::fs::write(marked.places.public.join("x"), b"").expect("written");
    let failure = keep(&marked.places).expect_err("refused");
    assert!(matches!(failure, Failure::NotMarked { .. }), "{failure:?}");
    assert_eq!(
        Machine::read(&marked.places.sealed).as_deref(),
        Some(SEALED)
    );
    // A public half already gone is no failure: it is taken away.
    let gone = Machine::replacing();
    std::fs::remove_file(&gone.places.public).expect("removed");
    let ready = proven(&gone.places).expect("proven");
    assert_eq!(Step::Marked.take(&gone.places, &ready).ok(), Some(false));
}

proptest! {
    // Each case builds a machine of files and cuts its act at every step:
    // sixty-four cover the three states and the cut points many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Whatever the ESP keeps -- a key or none, a key set aside or none --
    /// and wherever the act is cut, the sealed key is the one before or the
    /// new, what is set aside is never written over, and the key before is
    /// never lost once the new is in place.
    #[test]
    fn wherever_it_is_cut_no_sealed_key_is_lost(
        sealed in proptest::option::of(proptest::collection::vec(any::<u8>(), 1..64)),
        replaced in proptest::option::of(proptest::collection::vec(any::<u8>(), 1..64)),
        count in 0..=Step::ORDER.len(),
    ) {
        let left = cut(sealed.as_deref(), replaced.as_deref(), &Step::ORDER, count);
        prop_assert_eq!(held(sealed.as_deref(), replaced.as_deref(), &left), Ok(()));
    }
}
