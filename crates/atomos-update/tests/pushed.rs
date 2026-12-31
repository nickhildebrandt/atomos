// SPDX-License-Identifier: Apache-2.0

//! A version pushed by an administrator (decision 0098), on a machine in
//! the test's directory: the writer of a push, as systemd starts it for a
//! connection, answered by the administrator's side of the protocol
//! ([`atomos_update::push::answered`]) -- the version written, one for
//! another machine or one it cannot carry refused, one the velocity brake
//! holds, a connection cut, each with the verdict the administrator's
//! command reads and the status its unit counts; what the brake counts, as
//! a person and monitoring are shown it; the report a machine says of
//! itself; and the receiver, which admits an
//! administrator's certificate over mutual TLS and carries the connection
//! to the free slot's writer or to the report, and does nothing else.

mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Stdio;

use atomos_boot_disk::disk;
use atomos_cryptography::tls::admission::Asked;
use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_cryptography::tls::{self, Identity, Pin, Pinned, Uninterrupted};
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::run;
use atomos_testkit::timeout::Timeout;
use atomos_update::braked::Clocks;
use atomos_update::machine::Restart;
use atomos_update::manifest::{Declared, Part};
use atomos_update::program::{
    Context, PUSHED_AT, RECEIVER_KEY, REFUSED, REPORTED_AT, run_with, take,
};
use atomos_update::push::{Conversation, Files, OnQuorum, Verdict, answered};
use atomos_update::receive::served as received;
use atomos_update::report::Boot;
use atomos_vault::administrator::PrivateKey;

use common::{Closed, Machine, NEWER, RUNNING, Update, today};

/// The files an administrator's command hands over, by name.
struct Served {
    version: String,
    files: BTreeMap<String, Vec<u8>>,
    /// A part handed over in part, the first bytes from where it is asked
    /// alone -- as many as said -- as a connection cut.
    cut: Option<(Part, usize)>,
    /// Each part asked for, and the byte it was asked from: what the
    /// administrator's side counts.
    asked: std::sync::Arc<std::sync::Mutex<Vec<(Part, u64)>>>,
    /// The administrator's word on the cluster's quorum.
    on_quorum: OnQuorum,
}

impl Files for Served {
    fn version(&self) -> &str {
        &self.version
    }

    fn manifest(&self) -> &[u8] {
        &self.files["manifest"]
    }

    fn part(&self, part: Part, from: u64) -> std::io::Result<Box<dyn std::io::Read>> {
        self.asked.lock().expect("the log").push((part, from));
        let from = usize::try_from(from).expect("small");
        let bytes = self.files[&part.file(&self.version)][from..].to_vec();
        if let Some((cut, after)) = self.cut
            && cut == part
        {
            return Ok(Box::new(Cut(bytes[..after].to_vec(), 0)));
        }
        Ok(Box::new(std::io::Cursor::new(bytes)))
    }

    fn approval(&self, statement: &[u8; 32]) -> Option<Vec<u8>> {
        self.files
            .get(&format!(
                "approval.{}",
                atomos_hexadecimal::encode(statement)
            ))
            .cloned()
    }

    fn on_quorum(&self) -> OnQuorum {
        self.on_quorum
    }
}

/// A file read to `.0`'s end, and then a connection that broke.
struct Cut(Vec<u8>, usize);

impl std::io::Read for Cut {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        if self.1 == self.0.len() {
            return Err(std::io::ErrorKind::ConnectionReset.into());
        }
        let read = bytes.len().min(self.0.len() - self.1);
        bytes[..read].copy_from_slice(&self.0[self.1..self.1 + read]);
        self.1 += read;
        Ok(read)
    }
}

/// The run's context on `machine`, its settings the project's and the
/// machine's names alone.
fn pushed_context(machine: &Machine) -> Context {
    machine.write(
        atomos_update::settings::FILE,
        "project office\nmachine gw\n",
    );
    Context {
        root: machine.root().to_path_buf(),
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: Clocks::read,
        boottime: atomos_update::braked::boottime,
        peak: common::held,
        clock: common::clock(true),
        kernel: common::kernel_agrees,
        tpm: common::NO_TPM,
        trigger: None,
        floor_read: common::as_left,
        manager: atomos_journal::notify::Systemd::default(),
        boot: None,
    }
}

/// `take <slot>` on `machine`, its connection answered with `served`: its
/// status, and the verdict the administrator's side read, or why it read
/// none.
fn pushed(machine: &Machine, slot: &str, served: Served) -> (u8, Result<Verdict, String>) {
    pushed_by(&pushed_context(machine), machine, slot, served)
}

/// The same, run in `context`.
fn pushed_by(
    context: &Context,
    machine: &Machine,
    slot: &str,
    served: Served,
) -> (u8, Result<Verdict, String>) {
    let (writer, administrator) = UnixStream::pair().expect("a pair");
    let answering = std::thread::spawn(move || {
        answered(&mut Conversation::new(administrator), &served)
            .map_err(|error| atomos_error::said(&error))
    });
    let status = take(&machine.updater(), context, slot, writer);
    (status, answering.join().expect("answered"))
}

/// What the update to `version` serves, its manifest signed by `machine`'s
/// administrator.
fn served(machine: &Machine, update: &Update) -> Served {
    Served {
        version: update.manifest.version.clone(),
        files: update.served(machine),
        cut: None,
        on_quorum: OnQuorum::Kept,
        asked: std::sync::Arc::default(),
    }
}

#[test]
fn a_version_pushed_while_an_older_one_chosen_at_the_menu_runs_waits_and_asks_no_restart() {
    // realuse-r10 upd1, as the coordinator's ruling of 2026-12-30 has it:
    // the version that runs was chosen at the boot loader's menu, and a
    // newer one marked good is on the ESP, in the free slot. Oracle: a
    // version written then never goes over the newest version marked good;
    // nothing is written, the push's answer says why it waits, and no
    // reason to start the machine again is left -- it starts the newest
    // version marked good at its next start of any cause (D-20261229-2152-4).
    const GOOD: &str = "20261205t0800z";
    const BETWEEN: &str = "20261203t0800z";
    let machine = Machine::new(None);
    machine.write(
        &format!("efi/loader/entries/atomos_{GOOD}.conf"),
        b"title atomos\n",
    );
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let update = Update::of(NEWER, &machine.key);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(
        verdict,
        Ok(Verdict::Refused {
            said: format!(
                "{NEWER} is not written now: {RUNNING} runs, chosen at the boot loader's menu, \
                 and {GOOD}, newer and marked good, is in the free slot, which a version written \
                 would take away -- the machine starts {GOOD} at its next start, whatever its \
                 cause, and the pass after it writes {NEWER}"
            ),
            held: None,
        })
    );
    // The version marked good itself pushed again, and one older than it:
    // nothing written either, each said as what it is to the version
    // marked good.
    let (status, verdict) = pushed(
        &machine,
        "b",
        served(&machine, &Update::of(GOOD, &machine.key)),
    );
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(
        verdict,
        Ok(Verdict::Refused {
            said: format!(
                "{GOOD} is written already and marked good, and {RUNNING} runs, chosen at the \
                 boot loader's menu: nothing is written while it runs, and the machine starts \
                 {GOOD} at its next start, whatever its cause"
            ),
            held: None,
        })
    );
    let (status, verdict) = pushed(
        &machine,
        "b",
        served(&machine, &Update::of(BETWEEN, &machine.key)),
    );
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(
        verdict,
        Ok(Verdict::Refused {
            said: format!(
                "{BETWEEN} is not written: {RUNNING} runs, chosen at the boot loader's menu, and \
                 {GOOD}, newer than it and marked good, is in the free slot, which a version \
                 written would take away -- the machine starts {GOOD} at its next start, \
                 whatever its cause, and {BETWEEN}, older than {GOOD}, is not written then either"
            ),
            held: None,
        })
    );
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
    assert!(machine.slot_b() == slot_b, "slot B changed");
    for restart in [Restart::Written, Restart::Risked, Restart::Trial] {
        assert!(
            !machine
                .path(atomos_update::machine::RESTART)
                .join(restart.file())
                .exists(),
            "{restart:?} left"
        );
    }
    // The breaker: the newer version marked good taken off the ESP, the
    // state gone -- the version pushed is written over the slot, as it was
    // before the state was judged.
    std::fs::remove_file(machine.path(&format!("efi/loader/entries/atomos_{GOOD}.conf")))
        .expect("taken away");
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 0, "{verdict:?}");
}

#[test]
fn a_version_pushed_while_an_entry_under_another_version_s_name_was_started_is_not_written() {
    // The coordinator's ruling of 2026-12-30 20:45 on the review's finding
    // 5 (b): the boot loader started an entry under a later version's name
    // than the one that runs, which it would start before any version
    // written. Oracle: nothing written, the answer names the entry and its
    // next step; breaker: started under its own name, the push writes.
    const FORGED: &str = "20991231t0000z";
    let machine = Machine::new(None);
    let selected = |entry: &str| {
        let mut variable = vec![7, 0, 0, 0];
        for unit in entry.encode_utf16().chain([0]) {
            variable.extend_from_slice(&unit.to_le_bytes());
        }
        machine.write(
            &format!(
                "{}/{}",
                atomos_uefi_variables::EFIVARS.trim_start_matches('/'),
                atomos_uefi_identifiers::Variable::LOADER_ENTRY_SELECTED.file_name()
            ),
            variable,
        );
    };
    machine.write(
        &format!("efi/loader/entries/atomos_{FORGED}.conf"),
        b"title atomos\n",
    );
    selected(&format!("atomos_{FORGED}.conf"));
    let (esp, slot_b) = (machine.esp_hashed(), machine.slot_b());
    let update = Update::of(NEWER, &machine.key);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, REFUSED, "{verdict:?}");
    let Ok(Verdict::Refused { said, .. }) = &verdict else {
        panic!("refused: {verdict:?}");
    };
    assert!(
        said.contains(&format!(
            "the boot loader started atomos_{FORGED}.conf, the name of {FORGED}, and the version \
             that runs is {RUNNING}"
        )) && said.contains("take the file of that name off the ESP"),
        "{said}"
    );
    assert_eq!(machine.esp_hashed(), esp, "the ESP changed");
    assert!(machine.slot_b() == slot_b, "slot B changed");
    // The breaker: started under its own name, and the forged entry gone.
    std::fs::remove_file(machine.path(&format!("efi/loader/entries/atomos_{FORGED}.conf")))
        .expect("taken away");
    selected(&format!("atomos_{RUNNING}.conf"));
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 0, "{verdict:?}");
}

#[test]
fn a_machine_below_its_floor_says_so_in_its_answer_to_a_push() {
    // The TPM records a version of a later day marked good than the one
    // that runs: started from the menu, or from an ESP changed. Oracle:
    // item 3 of the brief pinheld -- the answer says so, whatever it is.
    let machine = Machine::new(None);
    let proven = atomos_update::floor::day_of("20261205t0800z").expect("a day");
    machine.proven(common::Left::Record(atomos_version_floor::count(
        proven.number(),
    )));
    let update = Update::of(NEWER, &machine.key);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 0, "{verdict:?}");
    let Ok(Verdict::Written {
        version,
        held: Some(held),
    }) = verdict
    else {
        panic!("written, and the floor said: {verdict:?}");
    };
    assert_eq!(version, NEWER);
    assert!(
        held.starts_with(&format!(
            "{RUNNING} runs, and this machine's TPM records 2026-12-05 as the day of the last \
             version this machine ran and marked good"
        )),
        "{held}"
    );
    // Refused, it says so too: a version older than the one that runs.
    let older = Update::of("20261130t0800z", &machine.key);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &older));
    assert_eq!(status, REFUSED, "{verdict:?}");
    // The state beside the verdict, as on a version written, for `atomos
    // publish` to raise as its warning (the review of 2026-12-30, finding
    // 3); the refusal's own words unchanged.
    let Ok(Verdict::Refused { said, held }) = verdict else {
        panic!("refused: {verdict:?}");
    };
    assert!(!said.contains("this machine's TPM records"), "{said}");
    assert!(
        held.as_deref().is_some_and(
            |held| held.starts_with(&format!("{RUNNING} runs, and this machine's TPM records"))
        ),
        "{held:?}"
    );
}

#[test]
fn a_pushed_version_is_written_into_the_free_slot_and_the_verdict_said() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    // A UKI of a version no slot holds that the ESP will not let go of:
    // said, and left.
    let held = format!("efi/{}/kept", disk::boot_image("20261001t0800z"));
    let kept = machine.path(&held);
    machine.write(&held, b"");
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 0);
    assert_eq!(
        verdict,
        Ok(Verdict::Written {
            version: NEWER.to_owned(),
            held: None,
        })
    );
    let (system, verity) = machine.slot_b();
    assert_eq!(&system[..update.system.len()], update.system.as_slice());
    assert_eq!(&verity[..update.verity.len()], update.verity.as_slice());
    assert!(kept.is_file(), "taken away");
    // The reason the machine starts again into it left for the restart,
    // with the version and the deadline its manifest signs (M9.63).
    let reason = machine
        .path(atomos_update::machine::RESTART)
        .join(Restart::Written.file());
    let left = format!("version {NEWER}\ndeadline none\n");
    assert_eq!(
        std::fs::read_to_string(&reason).expect("a reason left"),
        left
    );
    // Pushed again, once written and never started since -- the restart
    // into it not made: nothing written, and the machine started again into
    // it, as after the write (decision 0067, roadmap M5.244) -- its reason
    // left again, and the fallback's beside it left alone: a push takes the
    // reasons away only as it first changes the free slot (decision 0067,
    // amended 2026-12-26).
    machine.write(
        &format!(
            "{}/{}",
            atomos_update::machine::RESTART,
            Restart::Trial.file()
        ),
        b"left\n",
    );
    let slot_b = machine.slot_b();
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 0);
    assert_eq!(
        verdict,
        Ok(Verdict::Written {
            version: NEWER.to_owned(),
            held: None,
        })
    );
    assert_eq!(
        std::fs::read_to_string(&reason).expect("a reason left"),
        left
    );
    assert!(machine.slot_b() == slot_b, "slot B written again");
    assert_eq!(
        machine.updater().restarts().expect("listed"),
        [Restart::Written, Restart::Trial]
    );
}

#[test]
fn a_server_of_a_cluster_asks_the_administrator_s_word_on_its_quorum_once_it_wrote() {
    // Requirement: roadmap M5.244 -- a restart of a server of a cluster is
    // admitted by its quorum unless the administrator risks it by a named
    // option. Technique: equivalence partitioning over the machine (of a
    // cluster, of none) and the word (kept, risked). Oracle: the reason
    // left, which the admission reads, and the files the writer asked for.
    for (cluster, word, reason) in [
        (false, OnQuorum::Risked, Restart::Written),
        (true, OnQuorum::Kept, Restart::Written),
        (true, OnQuorum::Risked, Restart::Risked),
    ] {
        let machine = Machine::new(None);
        let context = pushed_context(&machine);
        if cluster {
            machine.write(
                atomos_update::settings::FILE,
                "project office\nmachine gw\ncluster lab\n",
            );
        }
        let update = Update::of(NEWER, &machine.key);
        let (status, verdict) = pushed_by(
            &context,
            &machine,
            "b",
            Served {
                on_quorum: word,
                ..served(&machine, &update)
            },
        );
        assert_eq!(status, 0, "{verdict:?}");
        assert_eq!(
            machine.updater().restarts().expect("listed"),
            [reason],
            "{cluster} {word:?}"
        );
    }
}

/// Requirement: decision 0067 as amended 2026-12-29 -- a push takes the
/// reasons to start the machine again away only as it first changes the
/// free slot, so that a push refused leaves the version written before it
/// and its restart alone, and one that changed the slot leaves none of it.
/// Technique: equivalence partitioning over the refusals before the first
/// change -- the velocity brake, nothing newer, a connection cut before a
/// byte is written -- and a cut after it. Oracle: the ruling, and the
/// reason's own words.
#[test]
fn a_refused_push_leaves_a_version_written_before_and_its_restart_alone() {
    let machine = Machine::new(None);
    machine.sensed("6f1c2e0a9b4d4c7e8a352d0b9e7f41c6", Some(5 * 60 * 60 * 1000));
    let running =
        atomos_update::manifest::Declared::administrators(common::administrators(&machine.key));
    machine.trusts(&running);
    let mut first = Update::of(NEWER, &machine.key);
    first.manifest.declared = running.clone();
    let (status, verdict) = pushed(&machine, "b", served(&machine, &first));
    assert_eq!(status, 0, "{verdict:?}");
    let reason = machine
        .path(atomos_update::machine::RESTART)
        .join(Restart::Written.file());
    let left = format!("version {NEWER}\ndeadline none\n");
    let kept = || std::fs::read_to_string(&reason).ok();
    assert_eq!(kept().as_deref(), Some(left.as_str()));
    // Blocked by the velocity brake: a later version that admits a second
    // administrator, no approval handed over.
    let mut braked = Update::of("20261214t1200z", &machine.key);
    braked.manifest.declared = running;
    braked
        .manifest
        .declared
        .administrators
        .push(atomos_vault::administrator::Administrator {
            name: "anna".to_owned(),
            key: PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        });
    let (status, verdict) = pushed(&machine, "b", served(&machine, &braked));
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(kept().as_deref(), Some(left.as_str()), "the brake");
    // Nothing newer: the version that runs.
    let (status, verdict) = pushed(
        &machine,
        "b",
        served(&machine, &Update::of(RUNNING, &machine.key)),
    );
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(kept().as_deref(), Some(left.as_str()), "nothing newer");
    // A connection cut before a byte is written: the administrator's side
    // gone before the manifest.
    let (writer, administrator) = UnixStream::pair().expect("a pair");
    drop(administrator);
    assert_eq!(
        take(&machine.updater(), &pushed_context(&machine), "b", writer),
        REFUSED
    );
    assert_eq!(
        kept().as_deref(),
        Some(left.as_str()),
        "a cut before the write"
    );
    // A cut once the free slot changed: the version written before is
    // overwritten, and its reason gone with it.
    let mut later = Update::of("20261214t1200z", &machine.key);
    later.manifest.declared = first.manifest.declared.clone();
    let cut = Served {
        cut: Some((Part::System, 100)),
        ..served(&machine, &later)
    };
    let (status, verdict) = pushed(&machine, "b", cut);
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(kept(), None, "a cut once the slot changed");
}

/// Requirement: decision 0098 as amended 2026-12-23 -- a version written
/// whose reason to start the machine again cannot be left is no success:
/// the machine would not start into it, which the administrator's command
/// is told, and the unit fails. Technique: fault injection -- the units'
/// runtime directory gone. Oracle: decision 0098, and the verdict's own
/// words.
#[test]
fn a_version_written_whose_reason_to_restart_cannot_be_left_fails_and_says_so() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    // Its directory there, and no file to be made in it.
    let restart_mode = |mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the directory this test's machine made, closed to provoke"
        )]
        std::fs::set_permissions(
            machine.path(atomos_update::machine::RESTART),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    restart_mode(0o500);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    restart_mode(0o755);
    assert_eq!(status, 1);
    let Ok(Verdict::Failed { said, .. }) = &verdict else {
        panic!("{verdict:?}");
    };
    assert!(
        said.starts_with(&format!(
            "{NEWER} is written and in place, and the machine is not started again into it -- \
             writing "
        )) && said.ends_with(&format!("so it starts {NEWER} at its next start alone")),
        "{said}"
    );
    let (system, _) = machine.slot_b();
    assert_eq!(&system[..update.system.len()], update.system.as_slice());
}

/// Requirement: decisions 0067 and 0098 as amended 2026-12-26 -- a push
/// changes the free slot only once the reasons earlier runs left are taken
/// away; where they cannot be, it changes nothing and fails, so that no
/// reason of a version it overwrote starts the machine again. Technique:
/// fault injection -- the units' runtime directory gone. Oracle: decision
/// 0067, and the verdict's own words.
#[test]
fn a_push_whose_earlier_reasons_to_restart_cannot_be_taken_away_writes_nothing_and_fails() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    std::fs::remove_dir(machine.path(atomos_update::machine::RESTART)).expect("taken away");
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 1);
    let Ok(Verdict::Failed { said, .. }) = &verdict else {
        panic!("{verdict:?}");
    };
    assert!(
        said.starts_with(
            "a reason to start the machine again an earlier run left is not taken away, so \
             this push changes nothing and fails: "
        ),
        "{said}"
    );
    let (system, _) = machine.slot_b();
    assert_ne!(&system[..update.system.len()], update.system.as_slice());
}

#[test]
fn a_push_the_velocity_brake_holds_is_refused_and_nothing_is_written() {
    // A version that admits a second administrator to a machine of one:
    // it wants the recovery key's approval, and none is handed over.
    let machine = Machine::new(None);
    machine.sensed("6f1c2e0a9b4d4c7e8a352d0b9e7f41c6", Some(5 * 60 * 60 * 1000));
    let running =
        atomos_update::manifest::Declared::administrators(common::administrators(&machine.key));
    machine.trusts(&running);
    let mut declared = running;
    declared
        .administrators
        .push(atomos_vault::administrator::Administrator {
            name: "anna".to_owned(),
            key: PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        });
    let update = Update::of(NEWER, &machine.key).declaring(declared);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Refused { said, .. })
            if said.contains("the velocity brake holds it until an approval names its acts")),
        "{verdict:?}"
    );
    let (system, _) = machine.slot_b();
    assert_ne!(&system[..update.system.len()], update.system.as_slice());
}

/// Verifies: REQ-UPDATE-280. Technique: scenario through the writer's
/// program, its ledger and its slots. Oracle: the coordinator's R10-1.
#[test]
fn a_push_following_an_older_read_is_refused_uncounted_naming_the_publication_taken_since() {
    // The coordinator's R10-1: two publications begun from one read --
    // the machine took none -- and the first taken: the machine's report
    // names it, and the second, which follows none, is refused at the
    // writer, naming who published what, nothing of it counted or
    // written; read again, it follows the first and is taken.
    let machine = Machine::new(None);
    let first = Update::of(NEWER, &machine.key);
    let later = "20261214t1200z";
    let second = Update::of(later, &machine.key);
    let read_before = served(&machine, &second);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &first));
    assert_eq!(status, 0, "{verdict:?}");
    let (_, report, _) = reported(&pushed_context(&machine));
    let taken = report.published.expect("the publication taken");
    assert_eq!((taken.by.as_str(), taken.version.as_str()), ("nick", NEWER));
    let acts = machine.ledger().entries().len();
    let (status, verdict) = pushed(&machine, "b", read_before);
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Refused { said, .. })
            if said.starts_with(&format!(
                "{later} was signed following no publication, and nick published \
                 {NEWER} at "
            )) && said.contains(&format!("which gw took last ({})", atomos_hexadecimal::encode(taken.statement)))),
        "{verdict:?}"
    );
    assert_eq!(machine.ledger().entries().len(), acts, "nothing counted");
    let (system, _) = machine.slot_b();
    assert_eq!(&system[..first.system.len()], first.system.as_slice());
    let (status, verdict) = pushed(&machine, "b", served(&machine, &second));
    assert_eq!(status, 0, "{verdict:?}");
    let (_, report, _) = reported(&pushed_context(&machine));
    assert_eq!(
        report.published.map(|published| published.version),
        Some(later.to_owned())
    );
}

/// The update to `version` a project pushes to a machine whose administrator
/// is nick: its manifest's minimum and recommended memory `memory`.
fn needing(machine: &Machine, version: &str, memory: u64) -> Update {
    let mut update = Update::of(version, &machine.key);
    update.manifest.requirements.minimum.memory = memory;
    update.manifest.requirements.recommended.memory = memory;
    update
}

/// Requirement: decision 0099, amended 2026-12-23 -- a version that needs
/// more of the machine than its hardware has is refused before anything of
/// it is written; a machine whose hardware was not recorded, or whose
/// record does not read, is held to nothing it has: a version that needs
/// anything of it is refused, and one that needs nothing written; a record
/// that lacks what the version needs is the machine as read, and the
/// version refused. Technique: partition over the record (as read, absent,
/// unread, misread) and the version's needs (within it, beyond it, none).
/// Oracle: decision 0099, and the verdict the administrator's command reads.
#[test]
fn a_version_this_machine_cannot_carry_is_refused_before_anything_is_written() {
    let record = format!(
        "{}/{}",
        atomos_hardware::inventory::RECORDED.trim_start_matches('/'),
        atomos_hardware::inventory::RECORD
    );
    let written = Ok(Verdict::Written {
        version: NEWER.to_owned(),
        held: None,
    });
    // The machine's four gibibytes are short of the version's 64: refused,
    // and the version that runs stays.
    let machine = Machine::new(None);
    let before = machine.slot_b();
    let (status, verdict) = pushed(
        &machine,
        "b",
        served(&machine, &needing(&machine, NEWER, 64 << 30)),
    );
    assert_eq!(status, REFUSED);
    assert!(
        matches!(&verdict, Ok(Verdict::Refused { said, .. }) if said.contains("needs more than this machine has")),
        "{verdict:?}"
    );
    assert_eq!(machine.slot_b(), before);
    assert!(
        !machine
            .path(&format!("efi/{}", disk::boot_image(NEWER)))
            .exists()
    );
    // Not recorded, or a record that does not read: held to nothing it has
    // (decision 0099, amended 2026-12-23) -- a version that needs anything
    // of it refused, and one that needs nothing written, said at the
    // highest priority.
    for unread in [None, Some("memory x\n")] {
        let machine = Machine::new(None);
        std::fs::remove_file(machine.path(&record)).expect("taken away");
        if let Some(text) = unread {
            machine.write(&record, text);
        }
        let fits = Update::of(NEWER, &machine.key);
        let (status, verdict) = pushed(&machine, "b", served(&machine, &fits));
        assert_eq!(status, REFUSED, "{unread:?}: {verdict:?}");
        // The version that needs nothing of the machine, the machine
        // unread: written.
        let machine = Machine::new(None);
        std::fs::remove_file(machine.path(&record)).expect("taken away");
        if let Some(text) = unread {
            machine.write(&record, text);
        }
        let mut modest = Update::of(NEWER, &machine.key);
        modest.manifest.requirements = atomos_hardware::requirements::Requirements::default();
        assert_eq!(
            pushed(&machine, "b", served(&machine, &modest)),
            (0, written.clone()),
            "{unread:?}"
        );
    }
    // Recorded without the TPM the version needs: held to the machine as it
    // was read, and refused.
    let machine = Machine::new(None);
    let mut misread = common::HARDWARE.clone();
    misread
        .capabilities
        .remove(&atomos_hardware::capability::Capability::Tpm2);
    machine.hardware(&misread);
    let fits = Update::of(NEWER, &machine.key);
    let (status, verdict) = pushed(&machine, "b", served(&machine, &fits));
    assert_eq!(status, REFUSED, "read without a TPM: {verdict:?}");
    // Recorded again, it carries the one that fits: written.
    let machine = Machine::new(None);
    let fits = Update::of(NEWER, &machine.key);
    assert_eq!(pushed(&machine, "b", served(&machine, &fits)), (0, written));
}

/// What `atomos-update` says on its standard output on `machine`, started
/// with `arguments` as a person or the brake's unit starts it:
/// its status, and what it said.
fn shown(machine: &Machine, arguments: &[&str]) -> (u8, String) {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    let mut output = Vec::new();
    let status = run_with(
        arguments,
        &pushed_context(machine),
        &mut &b""[..],
        &mut output,
    );
    (status, String::from_utf8(output).expect("text"))
}

/// A reading's two calls, `Describe` and `List` with `more`, as
/// `atomos-node` sends them.
fn reading_calls() -> Vec<u8> {
    let mut calls = Vec::new();
    for method in [atomos_metrics::wire::DESCRIBE, atomos_metrics::wire::LIST] {
        let mut call = atomos_varlink::message::Call::new(method, atomos_json::Map::new());
        call.more = true;
        calls.extend(call.json());
        calls.push(0);
    }
    calls
}

/// `brake metrics` as its socket's instance runs it on `machine`: a
/// reading's two calls answered over the connection it is handed -- read
/// back by the one reader `atomos-node` reads every provider with -- the
/// clock anchored; a connection that carries what is no call, its reader's
/// doing, ended with 0, and one the provider cannot write to with 1
/// (CONTRIBUTING §6).
fn brake_metrics_published(machine: &Machine) {
    let calls = reading_calls();
    let arguments = ["atomos-update", "brake", "metrics"].map(OsString::from);
    let mut answers = Vec::new();
    assert_eq!(
        run_with(
            arguments.clone(),
            &pushed_context(machine),
            &mut &calls[..],
            &mut answers
        ),
        0
    );
    let read = atomos_metrics::record::read(atomos_brake::metrics::INTERFACE, &answers)
        .expect("a reading");
    let anchored = read
        .families
        .iter()
        .find(|family| {
            family.name().as_str() == format!("{}.ClockAnchored", atomos_brake::metrics::INTERFACE)
        })
        .expect("the clock's family");
    let atomos_metrics::Points::Gauge(values) = anchored.points() else {
        panic!("a gauge: {anchored:?}");
    };
    assert_eq!(
        values.values().copied().collect::<Vec<_>>(),
        [atomos_metrics::Number::from(true)]
    );
    // A connection that carries what is no call: ended, 0.
    assert_eq!(
        run_with(
            arguments.clone(),
            &pushed_context(machine),
            &mut &b"nothing\0"[..],
            &mut Vec::new()
        ),
        0
    );
    // Over a real connection, the reader's doing, 0: a reader that asked
    // and hung up before the answer, and one that hung up in the middle of
    // a call.
    for sent in [&calls[..], &calls[..calls.len() / 2]] {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs.write_all(sent).expect("sent");
        drop(theirs);
        let mut input = BufReader::new(ours.try_clone().expect("cloned"));
        assert_eq!(
            run_with(
                arguments.clone(),
                &pushed_context(machine),
                &mut input,
                &mut &ours
            ),
            0
        );
    }
    // A stream the provider cannot write to, a file opened to read: its
    // own fault, 1.
    let mut unwritable = std::fs::File::open("/dev/null").expect("opened");
    assert_eq!(
        run_with(
            arguments,
            &pushed_context(machine),
            &mut &calls[..],
            &mut unwritable
        ),
        1
    );
}

/// `brake metrics` where the ledger at `ledger` does not read: a reading
/// answered as an error, `io.systemd.System`, which atomos-node says once
/// -- the ledger left as it is.
fn brake_metrics_refused(machine: &Machine, ledger: &std::path::Path) {
    let mut answers = Vec::new();
    assert_eq!(
        run_with(
            ["atomos-update", "brake", "metrics"].map(OsString::from),
            &pushed_context(machine),
            &mut &reading_calls()[..],
            &mut answers
        ),
        0
    );
    let answered = String::from_utf8_lossy(&answers);
    assert!(
        answered.contains(atomos_metrics::serving::SYSTEM),
        "{answered}"
    );
    assert_eq!(std::fs::read(ledger).expect("left"), b"not a checkpoint\n");
}

/// The approval of the publish of `version`, `update`, whose manifest's
/// SHA-256 is `statement`, by nick, on a machine running what `running`
/// declares: every act it makes there named, signed with `key`.
fn approval_of(
    running: &Declared,
    (statement, version, update): ([u8; 32], &str, &Update),
    key: &PrivateKey,
) -> Vec<u8> {
    let acts = atomos_update::braked::acts(
        running,
        &atomos_update::braked::Publish {
            statement,
            signer: "nick",
            version,
            follows: None,
            declared: &update.manifest.declared,
        },
        &[],
    );
    atomos_brake::approval::Approval {
        project: "office".to_owned(),
        because: "a second administrator".to_owned(),
        statements: vec![atomos_brake::approval::Statement {
            digest: statement,
            actor: "nick".to_owned(),
            acts: acts.iter().map(atomos_brake::approval::Named::of).collect(),
        }],
    }
    .signed(key)
    .expect("signed")
    .text()
    .into_bytes()
}

/// The rest of the test after it, on `machine`, where the push of the
/// manifest whose SHA-256 is `statement` is held: `brake` shows it, alerts
/// first, with how it is released; `brake metrics` answers the ledger's
/// families over `io.systemd.Metrics`, the boot and the TPM's clock read;
/// `brake anchor`, which reaches no TPM here, fails and leaves the anchor
/// unknown rather than the reading before; and where its output goes away,
/// `brake` fails. A person's view and monitoring's ask the time service
/// whether the clock is set, its first answer; the anchor asks nothing of
/// the clocks (D-20261224-1329-4).
fn shown_alerts_first_and_exposed(machine: &Machine, statement: [u8; 32]) {
    common::asked_within();
    let (status, text) = shown(machine, &["brake"]);
    assert_eq!(status, 0);
    assert_eq!(common::asked_within(), [std::time::Duration::ZERO]);
    assert!(
        text.contains(&format!(
            "`atomos approve {}`",
            atomos_hexadecimal::encode(statement)
        )),
        "{text}"
    );
    assert!(
        text.find("ALERT") < text.find("publications: at most"),
        "{text}"
    );
    machine.sensed("6f1c2e0a9b4d4c7e8a352d0b9e7f41c6", Some(60_000));
    brake_metrics_published(machine);
    // The metrics' unit reaches no socket at all, the time service's
    // neither: never asked, the wall clock taken as not set -- answered
    // all the same where the service would not answer, as it never can
    // there.
    assert_eq!(common::asked_within(), []);
    let unanswered = Context {
        clock: common::clock_unsaid,
        ..pushed_context(machine)
    };
    let mut answers = Vec::new();
    assert_eq!(
        run_with(
            ["atomos-update", "brake", "metrics"].map(OsString::from),
            &unanswered,
            &mut &reading_calls()[..],
            &mut answers
        ),
        0
    );
    atomos_metrics::record::read(atomos_brake::metrics::INTERFACE, &answers).expect("a reading");
    assert_eq!(common::asked_within(), []);
    // `brake anchor` asks the TPM itself: with none reached, it fails, says
    // nothing on its output, and leaves the anchor unknown for the pass --
    // what an earlier run left taken away -- asking nothing of the clock.
    machine.anchor(7);
    assert_eq!(shown(machine, &["brake", "anchor"]), (1, String::new()));
    assert_eq!(common::asked_within(), []);
    let anchor = machine.path(atomos_brake::clock::ANCHOR.trim_start_matches('/'));
    assert!(!anchor.join(atomos_update::kept::ANCHOR_READING).exists());
    assert!(anchor.join(atomos_update::kept::ANCHOR_FAILED).exists());
    let arguments = ["atomos-update", "brake"].map(OsString::from);
    assert_eq!(
        run_with(
            arguments,
            &pushed_context(machine),
            &mut &b""[..],
            &mut Closed
        ),
        1
    );
    // The boot's clock unread: nothing counted by it is shown.
    let unclocked = Context {
        clocks: |_| Err(atomos_syscall_process::Errno::INVAL),
        ..pushed_context(machine)
    };
    let mut text = Vec::new();
    assert_eq!(
        run_with(
            ["atomos-update", "brake"].map(OsString::from),
            &unclocked,
            &mut &b""[..],
            &mut text
        ),
        1
    );
    assert_eq!(text, b"");
}

/// Requirement: decision 0097 -- a push the velocity brake passes is
/// written, counted; one that wants a consent is refused at every push
/// until an approval gives it, as nothing is wrong with the machine, and
/// one the brake cannot judge fails the writer's unit; `brake` shows the
/// ledger, alerts first, `brake metrics` exposes it, and `brake anchor`
/// leaves the anchor unknown where it reaches no TPM. Technique:
/// state transition over a publish's verdicts across pushes, with the
/// ledger and the limits each unread once. Oracle: decision 0097, and the
/// verdicts and statuses of decision 0098.
#[test]
fn the_velocity_brake_s_verdicts_are_said_and_exit_as_the_writer_s_unit_expects() {
    let machine = Machine::new(None);
    let recovery = PrivateKey::generate().expect("a key");
    let running = Declared {
        recovery: Some(recovery.public().expect("public")),
        ..Declared::administrators(common::administrators(&machine.key))
    };
    machine.trusts(&running);
    let declaring = |version: &str, more: bool| {
        let mut declared = running.clone();
        if more {
            let mut added = common::administrators(&recovery);
            added[0].name = "anna".to_owned();
            declared.administrators.extend(added);
        }
        Update::of(version, &machine.key).declaring(declared)
    };
    // One publication: written. No boot nor TPM sensed: said, and counted
    // all the same.
    let (status, verdict) = pushed(&machine, "b", served(&machine, &declaring(NEWER, false)));
    assert_eq!(status, 0, "{verdict:?}");
    // A second administrator, by the one there is: refused at every push,
    // and an approval that does not hold said, releasing nothing.
    let later = "20261213t1300z";
    let adding = declaring(later, true);
    let read = signed(&adding, &machine);
    let approved = |(files, statement): &(BTreeMap<String, Vec<u8>>, [u8; 32]),
                    key: Option<&PrivateKey>| {
        let mut files = files.clone();
        if let Some(key) = key {
            files.insert(
                format!("approval.{}", atomos_hexadecimal::encode(statement)),
                approval_of(&running, (*statement, later, &adding), key),
            );
        }
        Served {
            version: later.to_owned(),
            files,
            cut: None,
            on_quorum: OnQuorum::Kept,
            asked: std::sync::Arc::default(),
        }
    };
    let held = |served| {
        let (status, verdict) = pushed(&machine, "b", served);
        assert_eq!(status, REFUSED, "{verdict:?}");
        assert!(
            matches!(&verdict, Ok(Verdict::Refused { said, .. })
                if said.contains("the velocity brake holds it until an approval names its acts")),
            "{verdict:?}"
        );
    };
    held(approved(&read, None));
    held(approved(&read, Some(&machine.key)));
    shown_alerts_first_and_exposed(&machine, read.1);
    // The failed pass took the reading away; the next start's reads the
    // TPM's counter at 7 again.
    machine.anchor(7);
    // A ledger that does not read: shown as such and left as it is by a
    // reader; begun anew by the writer, said at the highest priority, and
    // every act held -- released by the recovery key.
    let spoilt = machine.ledger_spoilt();
    assert_eq!(shown(&machine, &["brake"]).0, 1, "unread, shown");
    assert_eq!(std::fs::read(&spoilt).expect("left"), b"not a checkpoint\n");
    brake_metrics_refused(&machine, &spoilt);
    // Signed from a read before: it follows a publication the ledger begun
    // anew holds no more (REQ-UPDATE-280).
    refused_as_begun_anew(&machine, approved(&read, Some(&recovery)));
    let read = signed(&adding, &machine);
    held(approved(&read, Some(&machine.key)));
    assert_eq!(
        pushed(&machine, "b", approved(&read, Some(&recovery))),
        (
            0,
            Ok(Verdict::Written {
                version: later.to_owned(),
                held: None,
            })
        ),
        "released"
    );
    // Kept anchored one count above the counter the TPM holds.
    let (status, text) = shown(&machine, &["brake"]);
    assert_eq!(status, 0);
    assert!(text.contains(", anchored at 8 in the TPM.\n"), "{text}");
    // Limits the image carries that do not read: nothing shown.
    machine.write(
        atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
        "nothing\n",
    );
    assert_eq!(shown(&machine, &["brake"]).0, 1, "unread limits");
    machine.ledger_taken_away();
    std::fs::write(machine.esp().join(atomos_update::ledger::LOG), "a file")
        .expect("a file in its place");
    assert_eq!(shown(&machine, &["brake"]).0, 1, "unread ledger");
    // Nor judged by the writer: the brake could not judge, a fault of the
    // machine's.
    machine.write(
        atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
        atomos_brake::limits::Limits::default()
            .text()
            .expect("the defaults are written"),
    );
    let (status, verdict) = pushed(
        &machine,
        "b",
        served(&machine, &declaring("20261213t1400z", false)),
    );
    assert_eq!(status, 1, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Failed { said, .. }) if said.contains("the velocity brake could not judge")),
        "{verdict:?}"
    );
}

/// The files `update` serves `machine`, signed following what it took
/// last, read now, and the statement an approval names, which changes
/// with it.
fn signed(update: &Update, machine: &Machine) -> (BTreeMap<String, Vec<u8>>, [u8; 32]) {
    let files = update.served(machine);
    let statement = atomos_cryptography::digest::content(&files["manifest"]);
    (files, statement)
}

/// `served` pushed to `machine` signed from a read before its velocity
/// brake's ledger was begun anew: refused, said so, and nothing counted.
fn refused_as_begun_anew(machine: &Machine, served: Served) {
    let (status, verdict) = pushed(machine, "b", served);
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Refused { said, .. })
            if said.contains("gw holds no publication now: its velocity brake's ledger was begun anew")),
        "{verdict:?}"
    );
    assert_eq!(machine.published(), None, "nothing counted");
}

/// Verifies: REQ-UPDATE-103. Technique: decision table over the round's
/// outcomes. Oracle: the coordinator's ruling of 2026-12-23 and the exit
/// statuses the keeper's unit is written for.
///
/// Decision 0160 -- `brake keep <days>`, as its timer starts it: days outside
/// what a project may set refused (2); a ledger with nothing past its period
/// kept as it is (0); one whose entries a wall clock NTS did not set calls old
/// kept whole and warned of (4); one past its period by authenticated time
/// taken away whole tile by whole tile under the minimum signed, what the
/// brake needs carried (0); a ledger that does not read put aside and begun
/// anew (1); an ESP that fails, said (1); clocks that do not read, said (1);
/// and on a machine whose clock nothing can set, a ledger kept whole, said
/// (0) -- with no minimum read, as the keeper's unit shows it none.
#[test]
fn the_brake_s_keeper_keeps_the_ledger_for_its_period_and_exits_as_its_unit_expects() {
    let machine = Machine::new(None);
    // The keeper reads no minimum, which its unit does not show it.
    std::fs::remove_dir_all(machine.path(atomos_version_floor::DIRECTORY.trim_start_matches('/')))
        .expect("the minimum's directory taken away");
    for days in ["0", "3651", "ninety"] {
        assert_eq!(shown(&machine, &["brake", "keep", days]).0, 2, "{days}");
    }
    // An entry by a wall clock NTS never set, as old as the epoch -- the
    // installed machine's: kept.
    machine.ledger_holding(RUNNING);
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 4);
    // The same where nothing can set the clock: kept whole, said, and the
    // round succeeds.
    assert_eq!(shown(&machine, &["brake", "keep", "90", "unsettable"]).0, 0);
    assert_eq!(machine.ledger().from(), 0);
    assert_eq!(machine.ledger().length(), 1);
    // Two hundred days old by a wall clock NTS set, then and now: the
    // tile closed, the block still waiting carried, everything below
    // taken away.
    machine.ledger_taken_away();
    let now = atomos_update::braked::Clocks::read(true).expect("the clocks");
    let then = atomos_brake::clock::Reading {
        wall: now.wall - 200 * 86_400_000,
        synchronised: true,
        boot: None,
        tpm: None,
    };
    // None kept yet: nothing to take away.
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 0);
    let (mut ledger, _, mut held) =
        atomos_update::ledger::written(&machine.esp(), then).expect("a ledger");
    ledger
        .append(
            then,
            atomos_brake::ledger::Record::Act(atomos_brake::ledger::Acted {
                class: atomos_brake::class::Class::Publications,
                actor: "nick".to_owned(),
                weight: 1,
                objects: vec![RUNNING.to_owned()],
                statement: [1; 32],
                outcome: atomos_brake::ledger::Outcome::Blocked(
                    atomos_brake::ledger::Block::Consent,
                ),
            }),
        )
        .expect("appended");
    held.keep(&ledger, None).expect("kept");
    drop(held);
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 0);
    let kept = machine.ledger();
    assert_eq!(kept.from(), atomos_update::ledger::TILE);
    assert_eq!(
        kept.decided(&[1; 32], atomos_brake::class::Class::Publications),
        Some(&atomos_brake::ledger::Outcome::Blocked(
            atomos_brake::ledger::Block::Consent
        ))
    );
    // A log that does not read: put aside, begun anew, said.
    machine.ledger_spoilt();
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 1);
    assert!(
        machine
            .esp()
            .join(atomos_update::ledger::aside(b"not a checkpoint\n"))
            .join("checkpoint")
            .is_file()
    );
    // An ESP that fails where the log is: said, nothing put aside.
    machine.ledger_taken_away();
    std::fs::write(machine.esp().join(atomos_update::ledger::LOG), "a file")
        .expect("a file in its place");
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 1);
    std::fs::remove_file(machine.esp().join(atomos_update::ledger::LOG)).expect("taken away");
    // Clocks that do not read: nothing kept.
    let unclocked = Context {
        clocks: |_| Err(atomos_syscall_process::Errno::INVAL),
        ..pushed_context(&machine)
    };
    let arguments = ["atomos-update", "brake", "keep", "90"].map(OsString::from);
    assert_eq!(
        run_with(arguments, &unclocked, &mut &b""[..], &mut Vec::new()),
        1
    );
    // The boot and the TPM read by the clock unit: kept, nothing to warn
    // of.
    machine.sensed("6f1c2e0a9b4d4c7e8a352d0b9e7f41c6", Some(60_000));
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 0);
    // A file where the ESP's directory of atomos is: the lock is not
    // taken, nothing kept.
    let atomos = machine.esp().join("EFI/ATOMOS");
    std::fs::remove_dir_all(&atomos).expect("taken away");
    std::fs::write(&atomos, "a file").expect("a file in its place");
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 1);
    assert!(atomos.is_file());
}

/// Verifies: REQ-UPDATE-103 as amended 2026-12-31. Technique: fault
/// injection -- a time service that says the clock is synchronised where
/// the kernel's flag is set, or where the kernel will not say. Oracle:
/// decision 0078 as amended 2026-12-31 (the coordinator's rulings on
/// clockjudge: a check is not weakened by a tidy-up) -- what is taken away
/// is gone for good, so the service's word is believed only with the
/// kernel's flag beside it: nothing of the ledger taken away or moved, 1,
/// both answers said, and nothing added by a push refused by the same
/// clock, round after round; and with the two agreeing, the same ledger
/// kept.
#[test]
fn the_brake_s_keeper_takes_nothing_away_where_the_kernel_does_not_believe_the_service() {
    let machine = Machine::new(None);
    std::fs::remove_dir_all(machine.path(atomos_version_floor::DIRECTORY.trim_start_matches('/')))
        .expect("the minimum's directory taken away");
    // The machine's ledger taken away and begun by a round with nothing to
    // take away, as the keeper's own test begins it.
    machine.ledger_taken_away();
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 0);
    // An entry two hundred days old by a wall clock NTS set, then and now.
    let now = atomos_update::braked::Clocks::read(true).expect("the clocks");
    let then = atomos_brake::clock::Reading {
        wall: now.wall - 200 * 86_400_000,
        synchronised: true,
        boot: None,
        tpm: None,
    };
    let (mut ledger, _, mut held) =
        atomos_update::ledger::written(&machine.esp(), then).expect("a ledger");
    ledger
        .append(
            then,
            atomos_brake::ledger::Record::Act(atomos_brake::ledger::Acted {
                class: atomos_brake::class::Class::Publications,
                actor: "nick".to_owned(),
                weight: 1,
                objects: vec![RUNNING.to_owned()],
                statement: [1; 32],
                outcome: atomos_brake::ledger::Outcome::Blocked(
                    atomos_brake::ledger::Block::Consent,
                ),
            }),
        )
        .expect("appended");
    held.keep(&ledger, None).expect("kept");
    drop(held);
    let before = (machine.ledger().from(), machine.ledger().length());
    let unsynchronised: fn() -> Result<bool, atomos_syscall_process::Errno> = || Ok(false);
    let unread: fn() -> Result<bool, atomos_syscall_process::Errno> =
        || Err(atomos_syscall_process::Errno::PERM);
    let arguments = ["atomos-update", "brake", "keep", "90"].map(OsString::from);
    let update = Update::of(NEWER, &machine.key);
    for kernel in [unsynchronised, unread] {
        let lying = Context {
            kernel,
            ..pushed_context(&machine)
        };
        // Round after round, and a push between: the keeper takes nothing
        // away, and the writer, refusing before the brake's pass, appends
        // nothing -- so a clock that never agrees grows the ledger not at
        // all, and its one bound, the ESP's room, is never come nearer.
        for _ in 0..3 {
            assert_eq!(
                run_with(arguments.clone(), &lying, &mut &b""[..], &mut Vec::new()),
                1
            );
            let (status, _) = pushed_by(&lying, &machine, "b", served(&machine, &update));
            assert_eq!(status, REFUSED);
            assert_eq!(
                (machine.ledger().from(), machine.ledger().length()),
                before,
                "nothing taken away, moved or added"
            );
        }
    }
    // The service and the kernel agreeing: the entry past its days taken
    // away.
    assert_eq!(shown(&machine, &["brake", "keep", "90"]).0, 0);
    assert_eq!(machine.ledger().from(), atomos_update::ledger::TILE);
}

#[test]
fn nothing_is_judged_by_a_clock_not_set_and_the_clock_is_asked_as_each_push_arrives() {
    // Decision 0098, D-20261224-1329-4: the time service does not say the
    // clock is set as the push arrives -- asked once, its first answer,
    // the push waits for no clock -- and it is refused before anything of
    // it is asked or judged, nothing written; or it would not say at all,
    // and the writer fails, said at an alert's priority, as a push refused
    // for a service out of reach and nobody told would be no update.
    // Technique: state transition, the clock unset, unsaid, then set on one
    // machine, in virtual time. Oracle: the verdict, its status (3 a
    // refusal its unit counts a success, 1 a failure), the span each push
    // gave the service, and the slot's bytes.
    let machine = Machine::new(None);
    let unset = Context {
        clock: common::clock(false),
        ..pushed_context(&machine)
    };
    let unsaid = Context {
        clock: common::clock_unsaid,
        ..pushed_context(&machine)
    };
    let before = machine.slot_b();
    let update = Update::of(NEWER, &machine.key);
    common::asked_within();
    let (status, verdict) = pushed_by(&unset, &machine, "b", served(&machine, &update));
    assert_eq!(status, REFUSED);
    assert_eq!(
        verdict.expect("a verdict"),
        Verdict::Refused {
            said: atomos_update::program::UNSET_CLOCK.to_owned(),
            held: None,
        }
    );
    assert_eq!(common::asked_within(), [std::time::Duration::ZERO]);
    assert_eq!(machine.slot_b(), before);
    let (status, verdict) = pushed_by(&unsaid, &machine, "b", served(&machine, &update));
    assert_eq!(status, 1, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Failed { said, .. }) if said.ends_with(
            "the time service gave no answer within 10 s: whether the clock is set is not \
             known, so nothing is judged and nothing is written"
        )),
        "{verdict:?}"
    );
    assert_eq!(common::asked_within(), [std::time::Duration::ZERO]);
    assert_eq!(machine.slot_b(), before);
    // Set, but the boot's clock, which the velocity brake counts by, does
    // not read: nothing is judged, and nothing written.
    let unclocked = Context {
        clocks: |_| Err(atomos_syscall_process::Errno::INVAL),
        ..pushed_context(&machine)
    };
    let (status, verdict) = pushed_by(&unclocked, &machine, "b", served(&machine, &update));
    assert_eq!(status, 1, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Failed { said, .. }) if said.contains("reading the boot's clock")),
        "{verdict:?}"
    );
    assert_eq!(machine.slot_b(), before);
    // Said set by a service that lies -- the firmware's clock set back, the
    // kernel's flag still marking it unsynchronised, which only the
    // steerer clears -- or with the flag unread: a version older than one
    // taken could be written by such a clock, so the push is refused,
    // both answers named, nothing written (decision 0078 as amended
    // 2026-12-31, the coordinator's ruling on clockjudge).
    let unsynchronised: fn() -> Result<bool, atomos_syscall_process::Errno> = || Ok(false);
    let unread: fn() -> Result<bool, atomos_syscall_process::Errno> =
        || Err(atomos_syscall_process::Errno::PERM);
    for (kernel, said) in [
        (
            unsynchronised,
            "the time service says the clock is synchronised, but the kernel marks it \
             unsynchronised",
        ),
        (
            unread,
            "the time service says the clock is synchronised, but the kernel would not say how \
             it marks the clock",
        ),
    ] {
        let lying = Context {
            kernel,
            ..pushed_context(&machine)
        };
        let (status, verdict) = pushed_by(&lying, &machine, "b", served(&machine, &update));
        assert_eq!(status, REFUSED, "{verdict:?}");
        assert!(
            matches!(&verdict, Ok(Verdict::Refused { said: refused, .. })
            if refused.starts_with(said)
                && refused.ends_with(
                    "the clock is not believed, so nothing is judged and nothing is written"
                )),
            "{verdict:?}"
        );
        assert_eq!(machine.slot_b(), before);
    }
    // Set, by a clock the time service stepped a year past the day the
    // program began on: judged by the day the clock gave once the service
    // said so, by which the manifest's thirty days are long past -- refused,
    // nothing written, where the day the program began on would take it.
    let stepped = Context {
        clock: |context, _| {
            Ok(atomos_update::floor::Clock::Synchronised(
                context.today.days_later(365),
            ))
        },
        ..pushed_context(&machine)
    };
    let (status, verdict) = pushed_by(&stepped, &machine, "b", served(&machine, &update));
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert!(
        matches!(verdict, Ok(Verdict::Refused { .. })),
        "{verdict:?}"
    );
    assert_eq!(machine.slot_b(), before);
    // Set since -- hours after the boot, as the time service's first
    // answers came late: the next push is judged by today's word, and
    // written.
    let (status, verdict) = pushed(&machine, "b", served(&machine, &update));
    assert_eq!(status, 0, "{verdict:?}");
    assert_eq!(
        verdict,
        Ok(Verdict::Written {
            version: NEWER.to_owned(),
            held: None,
        })
    );
}

#[test]
fn a_version_for_another_machine_or_into_the_running_slot_is_refused() {
    let machine = Machine::new(None);
    let before = machine.slot_b();
    let mut theirs = Update::of(NEWER, &machine.key);
    theirs.manifest.machine = "nas".to_owned();
    let (status, verdict) = pushed(&machine, "b", served(&machine, &theirs));
    assert_eq!(status, REFUSED);
    let Ok(Verdict::Refused { said, .. }) = verdict else {
        panic!("refused: {verdict:?}");
    };
    assert!(
        said.contains("the manifest is for the machine nas of the project office, and this is gw"),
        "{said}"
    );
    // Nothing of it written.
    assert_eq!(machine.slot_b(), before);
    // The slot the machine runs from, and no slot at all.
    let update = Update::of(NEWER, &machine.key);
    let (status, verdict) = pushed(&machine, "a", served(&machine, &update));
    assert_eq!(status, REFUSED);
    assert!(
        matches!(&verdict, Ok(Verdict::Refused { said, .. }) if said.contains("runs from")),
        "{verdict:?}"
    );
    let (status, verdict) = pushed(&machine, "c", served(&machine, &update));
    assert_eq!(status, 1);
    assert!(
        matches!(&verdict, Ok(Verdict::Failed { said, .. }) if said.contains("which is no slot")),
        "{verdict:?}"
    );
}

/// Verifies: REQ-UPDATE-218, REQ-UPDATE-220. Technique: fault-injection, scenario. Oracle: specification.
///
/// A push cut while the system is written leaves what was written of it, and
/// the next push of the same system asks for the rest alone, the whole held to
/// the manifest; nothing in the free slot starts meanwhile. The fault: a
/// connection reset after 100 bytes of the system. Judged by: the parts the
/// administrator's side was asked for and from where, the slot's bytes, the
/// ESP's note, and the program's own lines.
#[test]
fn a_push_cut_short_keeps_what_it_wrote_and_the_next_asks_for_the_rest_alone() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let cut = Served {
        cut: Some((Part::System, 100)),
        ..served(&machine, &update)
    };
    let (status, verdict) = pushed(&machine, "b", cut);
    // The machine is not at fault: no failed unit, and nothing in the free
    // slot that starts -- its verity partition, a slot's top block,
    // cleared.
    assert_eq!(status, REFUSED);
    assert!(verdict.is_err(), "{verdict:?}");
    assert!(
        !machine
            .path(&format!("efi/{}", disk::boot_image(NEWER)))
            .exists()
    );
    let (system, verity) = machine.slot_b();
    assert_eq!(system[..100], update.system[..100]);
    assert!(verity.iter().take(1 << 20).all(|byte| *byte == 0));
    let note = machine.path(&format!("efi/{}", atomos_update::esp::PREFIX));
    let noted = atomos_update::prefix::Prefix::read(&std::fs::read(&note).expect("noted"))
        .expect("a note that reads");
    assert_eq!(noted.written.bytes, 100);
    assert_eq!(
        noted.written.sha256,
        atomos_cryptography::digest::content(&update.system[..100])
    );
    // Pushed again by the administrator, who is there: the system asked
    // for from byte 100, written, the note taken away.
    let again = served(&machine, &update);
    let asked = std::sync::Arc::clone(&again.asked);
    let (status, verdict) = pushed(&machine, "b", again);
    assert_eq!(status, 0, "{verdict:?}");
    // The UKI first, admitted before anything is written (roadmap M8.51),
    // then the system from byte 100.
    assert_eq!(
        *asked.lock().expect("the log"),
        [(Part::Uki, 0), (Part::System, 100), (Part::Verity, 0)]
    );
    let (system, _) = machine.slot_b();
    assert_eq!(&system[..update.system.len()], update.system.as_slice());
    assert!(!note.exists());
}

/// Verifies: REQ-UPDATE-221. Technique: fault-injection. Oracle: specification.
///
/// A push that takes a beginning up and whose connection is cut before a byte
/// of the rest comes is the way failing, not the machine: refused, as the same
/// cut is on a pass that took nothing up -- no failed unit -- the slot cleared,
/// the note taken away and the version not noted. The fault: a connection reset
/// before the first byte past the beginning. Judged by: the writer's exit
/// status, the slot, and the ESP.
#[test]
fn a_push_that_takes_up_a_beginning_and_is_cut_at_once_is_refused_not_failed() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let cut = Served {
        cut: Some((Part::System, 100)),
        ..served(&machine, &update)
    };
    let (status, _) = pushed(&machine, "b", cut);
    assert_eq!(status, REFUSED);
    let cut_at_once = Served {
        cut: Some((Part::System, 0)),
        ..served(&machine, &update)
    };
    let asked = std::sync::Arc::clone(&cut_at_once.asked);
    let (status, verdict) = pushed(&machine, "b", cut_at_once);
    assert_eq!(status, REFUSED, "{verdict:?}");
    assert_eq!(
        asked.lock().expect("the log")[..2],
        [(Part::Uki, 0), (Part::System, 100)]
    );
    let (system, verity) = machine.slot_b();
    assert!(system.iter().take(1 << 20).all(|byte| *byte == 0));
    assert!(verity.iter().take(1 << 20).all(|byte| *byte == 0));
    for left in [atomos_update::esp::PREFIX, atomos_update::esp::REFUSED] {
        assert!(!machine.path(&format!("efi/{left}")).exists(), "{left}");
    }
}

/// Verifies: REQ-UPDATE-221. Technique: fault-injection. Oracle: specification.
///
/// A part taken up whose rest the source hands over changed, under the same
/// name, is refused and never stitched: the slot cleared, the version not noted
/// as one whose bytes were not the manifest's, as which half was is not known,
/// and the next push of the file as signed writes it whole. The fault: the
/// system's bytes past the cut changed between two pushes. Judged by: the
/// verdict's words, the slot's first mebibyte, the ESP, and where the third
/// push is asked from.
#[test]
fn a_changed_rest_under_the_same_name_is_refused_and_never_stitched() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let cut = Served {
        cut: Some((Part::System, 100)),
        ..served(&machine, &update)
    };
    let (status, _) = pushed(&machine, "b", cut);
    assert_eq!(status, REFUSED);
    let mut changed = served(&machine, &update);
    let file = Part::System.file(NEWER);
    let system = changed.files.get_mut(&file).expect("the system");
    system[5_000] ^= 1;
    // Refused for its cause alone: the whole the rest made hashes to the
    // changed bytes' SHA-256, where the manifest says the system's as it
    // was signed -- the bytes on both sides hashed here.
    let refusal = atomos_update::written::Error::Resumed {
        part: "system",
        from: 100,
        source: Box::new(atomos_update::written::Error::Unheld(
            atomos_update::esp::Unheld::Hash {
                part: "system",
                came: atomos_hexadecimal::encode(atomos_cryptography::digest::content(system)),
                said: atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    &update.system,
                )),
            },
        )),
    };
    let (status, verdict) = pushed(&machine, "b", changed);
    assert_eq!(status, 1, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Failed { said, .. }) if *said == atomos_error::said(&refusal)),
        "{verdict:?}"
    );
    let (system, verity) = machine.slot_b();
    assert!(system.iter().take(1 << 20).all(|byte| *byte == 0));
    assert!(verity.iter().take(1 << 20).all(|byte| *byte == 0));
    assert!(
        !machine
            .path(&format!("efi/{}", atomos_update::esp::PREFIX))
            .exists()
    );
    assert!(
        !machine
            .path(&format!("efi/{}", atomos_update::esp::REFUSED))
            .exists()
    );
    // The file as signed, pushed again: asked for from its start, written.
    let again = served(&machine, &update);
    let asked = std::sync::Arc::clone(&again.asked);
    let (status, verdict) = pushed(&machine, "b", again);
    assert_eq!(status, 0, "{verdict:?}");
    assert_eq!(
        asked.lock().expect("the log")[..2],
        [(Part::Uki, 0), (Part::System, 0)]
    );
}

/// Verifies: REQ-UPDATE-220. Technique: fault-injection. Oracle: specification.
///
/// A note of a system's beginning that does not read takes nothing up: the push
/// writes the system from its start, and the note is taken away. The fault: a
/// note in a form no writer writes. Judged by: where the administrator's side
/// was asked the system from, and the ESP.
#[test]
fn a_note_that_does_not_read_takes_nothing_up() {
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    machine.write(
        &format!("efi/{}", atomos_update::esp::PREFIX),
        "atomos-update-prefix\nslot b\n",
    );
    let served = served(&machine, &update);
    let asked = std::sync::Arc::clone(&served.asked);
    let (status, verdict) = pushed(&machine, "b", served);
    assert_eq!(status, 0, "{verdict:?}");
    assert_eq!(
        asked.lock().expect("the log")[..2],
        [(Part::Uki, 0), (Part::System, 0)]
    );
    assert!(
        !machine
            .path(&format!("efi/{}", atomos_update::esp::PREFIX))
            .exists()
    );
}

#[test]
fn the_machine_reports_the_version_its_image_says_and_where_it_is_in_its_life() {
    let machine = Machine::new(None);
    let context = pushed_context(&machine);
    let (status, report, _) = reported(&context);
    assert_eq!(status, 0);
    assert_eq!(
        (
            report.project.as_str(),
            report.machine.as_str(),
            report.version.as_str()
        ),
        ("office", "gw", RUNNING)
    );
    assert_eq!(report.boot, Boot::Good);
    assert!(report.minimum.is_some(), "{report:?}");
    assert!(report.settled_on(RUNNING));
    // On trial: its system entry still counting its boots.
    let listed =
        |name: &str| machine.path(&format!("efi/{}/{name}", atomos_image::entries::ENTRIES));
    let running = listed(&format!("atomos_{RUNNING}.conf"));
    let counted = listed(&format!("atomos_{RUNNING}+2-1.conf"));
    moved(
        Name::path(&running),
        Name::path(&counted),
        Existing::Refused,
    )
    .expect("counted");
    let (_, report, _) = reported(&context);
    assert_eq!(report.boot, Boot::OnTrial);
    assert!(!report.settled_on(RUNNING));
    // The version is the one its image says, whatever its entry on the
    // ESP is named or `/etc/os-release` says: the system entry that started
    // it renamed to a newer version's name.
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&counted),
        atomos_syscall_process::replacement::Name::path(&listed(&format!("atomos_{NEWER}.conf"))),
        atomos_syscall_process::replacement::Existing::Refused,
    )
    .expect("renamed");
    machine.write("etc/os-release", format!("IMAGE_VERSION={NEWER}\n"));
    let (_, report, said) = reported(&context);
    assert_eq!(report.version, RUNNING, "{said}");
    assert!(said.contains(&format!("\nversion {RUNNING}\n")), "{said}");
    // An image that says a later version: reported as it.
    machine.says(&format!("IMAGE_VERSION={NEWER}\n"));
    let (_, report, _) = reported(&context);
    assert_eq!(report.version, NEWER);
    // An image that says none: no report, and the unit failed.
    machine.says("NAME=atomos\n");
    let mut output = Vec::new();
    let status = run_with(
        ["atomos-update", "report"].map(OsString::from),
        &context,
        &mut &b""[..],
        &mut output,
    );
    assert_eq!((status, output.len()), (1, 0));
    machine.says(&format!("IMAGE_VERSION={RUNNING}\n"));
    // A real connection whose reader hung up before the report was said,
    // its doing: it ends well (CONTRIBUTING §6) -- written straight, and
    // through the line-buffered writer standard output is.
    for buffered in [false, true] {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        drop(theirs);
        let status = if buffered {
            reported_onto(&context, &mut std::io::LineWriter::new(ours))
        } else {
            reported_onto(&context, &mut &ours)
        };
        assert_eq!(status, 0, "buffered: {buffered}");
    }
    // A descriptor the reporter cannot write to, opened only to read: its
    // own fault, it fails -- written straight, and held back whole in a
    // buffer until the report's own flush, whose failure is read, never
    // left to the exit.
    for buffered in [false, true] {
        let unwritable = std::fs::File::open("/dev/null").expect("opened");
        let status = if buffered {
            reported_onto(
                &context,
                &mut std::io::BufWriter::with_capacity(1 << 16, unwritable),
            )
        } else {
            reported_onto(&context, &mut &unwritable)
        };
        assert_eq!(status, 1, "buffered: {buffered}");
    }
    // A machine whose settings are not there says nothing, and fails.
    std::fs::remove_file(machine.path(atomos_update::settings::FILE)).expect("removed");
    let mut output = Vec::new();
    let status = run_with(
        ["atomos-update", "report"].map(OsString::from),
        &context,
        &mut &b""[..],
        &mut output,
    );
    assert_eq!((status, output.len()), (1, 0));
}

/// The status of `atomos-update report` in `context`, its report written
/// onto `output`.
fn reported_onto(context: &Context, output: &mut dyn std::io::Write) -> u8 {
    run_with(
        ["atomos-update", "report"].map(OsString::from),
        context,
        &mut &b""[..],
        output,
    )
}

/// What `atomos-update report` says in `context`: its status, the report
/// read, and what it said.
fn reported(context: &Context) -> (u8, atomos_update::report::Report, String) {
    let mut output = Vec::new();
    let status = run_with(
        ["atomos-update", "report"].map(OsString::from),
        context,
        &mut &b""[..],
        &mut output,
    );
    let said = String::from_utf8_lossy(&output).into_owned();
    let report = atomos_update::report::read(&output).unwrap_or_else(|why| panic!("{why}: {said}"));
    (status, report, said)
}

#[test]
fn the_machine_reports_its_version_where_its_minimum_is_unread() {
    let machine = Machine::new(None);
    let context = pushed_context(&machine);
    // A TPM that refused the floor's unit: the
    // report is said all the same, its minimum unread -- what the
    // administrator is shown before the writer names the cause -- and the
    // version its image says, which hangs on no minimum.
    let directory = atomos_version_floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_version_floor::FAILED);
    machine.write(&failed, "TPM2_NV_Read: 0x9a2, an authorization failure\n");
    let (status, unread, said) = reported(&context);
    assert_eq!(status, 0);
    assert_eq!(unread.minimum, None, "{unread:?}");
    // Followed by what holds the machine back where anything does: a
    // version of 2026-12-01 past its days by the clock the test reads.
    assert!(
        said.contains(
            "\nminimum unread\nadmission none\nrejoin none\npublished none\npending none\n"
        ),
        "{said}"
    );
    assert!(unread.settled_on(RUNNING), "{unread:?}");
    std::fs::remove_file(machine.path(&failed)).expect("removed");
    // And a TPM whose floor's unit has not run yet -- nothing it reads
    // there at all: the report as well, its minimum unread.
    std::fs::remove_dir_all(machine.path(directory)).expect("taken away");
    let (status, unfloored, _) = reported(&context);
    assert_eq!(status, 0);
    assert!(
        unfloored.minimum.is_none() && unfloored.settled_on(RUNNING),
        "{unfloored:?}"
    );
    // An ESP whose list of refused versions is not read -- a directory
    // where the file is: the report as well, and a held line that says so,
    // never no held line, which would read as nothing holding it back.
    let refused = format!("efi/{}", atomos_update::esp::REFUSED);
    std::fs::create_dir_all(machine.path(&refused)).expect("a directory");
    let (status, unread, said) = reported(&context);
    assert_eq!(status, 0, "{said}");
    assert!(
        unread
            .held
            .iter()
            .any(|held| held
                .starts_with("what holds this machine back from its updates is not read: ")),
        "{said}"
    );
    std::fs::remove_dir(machine.path(&refused)).expect("taken away");
    let (_, read, said) = reported(&context);
    assert!(
        read.held.iter().all(|held| !held.contains("is not read")),
        "{said}"
    );
}

/// The receiver of a machine, as the project made it: where the keyring
/// gave it its key, and the pin an administrator's command holds it to.
struct Receiving {
    credentials: tempfile::TempDir,
    pin: Pin,
}

impl Receiving {
    fn new() -> Self {
        let (key, public) = Identity::generated().expect("a key");
        let credentials = tempfile::tempdir().expect("a directory");
        std::fs::write(credentials.path().join(RECEIVER_KEY), key.expose_secret()).expect("given");
        Self {
            credentials,
            pin: Pin::read(&public).expect("a pin"),
        }
    }

    /// The credentials directory the receiver's key is among.
    fn credentials(&self) -> PathBuf {
        self.credentials.path().to_path_buf()
    }
}

/// Seconds since 1970, now.
fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range")
}

/// A connection from an administrator's command to the receiver of
/// `machine`, made with a certificate `issuer` issued as `administrator`
/// for `principal` and held to `pin`, and `then` done over it: the
/// receiver's status, and what `then` made of the connection or why it
/// was not made.
fn received_from<T: Send + 'static>(
    machine: &Machine,
    receiving: &Receiving,
    (issuer, administrator, principal): (&PrivateKey, &str, &str),
    pin: &Pin,
    then: impl FnOnce(tls::Stream<Uninterrupted<UnixStream>>) -> T,
) -> (u8, Result<T, tls::Error>) {
    // The connection systemd hands the receiver, and the administrator's
    // end of it.
    let (accepted, administrators) = UnixStream::pair().expect("a pair");
    let updater = machine.updater();
    let credentials = receiving.credentials();
    let receiver = std::thread::spawn(move || {
        let stream = Uninterrupted::new(accepted, Timeout::Answer.duration());
        received(
            &updater,
            &credentials,
            (stream, "an administrator's address"),
            Checked::Not(Unchecked::TestAuthority),
        )
    });
    let credential = atomos_vault::administrator::admission::issued(
        issuer,
        &Asked {
            administrator,
            principal,
            from: now() - 300,
            until: now() + 600,
        },
    )
    .expect("issued");
    let stream = Uninterrupted::new(administrators, Timeout::Answer.duration());
    let made = Pinned::new(pin, &credential, Checked::Not(Unchecked::TestAuthority))
        .expect("a client")
        .connect("gw", stream)
        .map(then);
    (receiver.join().expect("the receiver"), made)
}

/// The free slot's writer, as systemd starts it for a connection on its
/// socket: `take b` on `machine`, its status.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn writer_of_b(machine: &Machine) -> std::thread::JoinHandle<u8> {
    let socket = machine.path(&format!("{PUSHED_AT}b"));
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    let listener = UnixListener::bind(&socket).expect("bound");
    let context = pushed_context(machine);
    let updater = machine.updater();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("relayed");
        take(&updater, &context, "b", stream)
    })
}

#[test]
fn a_version_pushed_through_the_receiver_is_written_and_its_verdict_said() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    let update = Update::of(NEWER, &machine.key);
    let writer = writer_of_b(&machine);
    let files = served(&machine, &update);
    let (status, verdict) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "update:gw"),
        &receiving.pin,
        move |stream| {
            answered(&mut Conversation::new(stream), &files)
                .map_err(|error| atomos_error::said(&error))
        },
    );
    assert_eq!(writer.join().expect("the writer"), 0);
    assert_eq!(status, 0);
    assert_eq!(
        verdict.expect("connected"),
        Ok(Verdict::Written {
            version: NEWER.to_owned(),
            held: None,
        })
    );
    let (system, verity) = machine.slot_b();
    assert_eq!(&system[..update.system.len()], update.system.as_slice());
    assert_eq!(&verity[..update.verity.len()], update.verity.as_slice());
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn the_receiver_carries_the_report_back_whole() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    let socket = machine.path(REPORTED_AT);
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    let listener = UnixListener::bind(&socket).expect("bound");
    let context = pushed_context(&machine);
    let reporting = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("reached");
        run_with(
            ["atomos-update", "report"].map(OsString::from),
            &context,
            &mut &b""[..],
            &mut stream,
        )
    });
    let (status, said) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "report:gw"),
        &receiving.pin,
        |mut stream| {
            let mut said = Vec::new();
            stream.read_to_end(&mut said).map(|_| said)
        },
    );
    assert_eq!(reporting.join().expect("the report"), 0);
    assert_eq!(status, 0);
    let said = said.expect("connected").expect("read");
    let report = atomos_update::report::read(&said).expect("a report");
    assert_eq!(
        (report.machine.as_str(), report.version.as_str()),
        ("gw", RUNNING)
    );
}

/// The lock of the one publication of `machine`, taken as another
/// receiver takes it for `administrator`.
fn under_way_for(machine: &Machine, administrator: &str) -> atomos_update::receive::Alone {
    atomos_update::receive::alone(&machine.updater(), administrator)
        .expect("asked")
        .expect("taken")
}

/// What the lock's file of `machine` holds.
fn publication_named(machine: &Machine) -> String {
    std::fs::read_to_string(machine.path(atomos_update::machine::PUBLICATION)).expect("read")
}

/// Verifies: REQ-UPDATE-229. Technique: state-transition. Oracle:
/// specification.
///
/// While one administrator's publication is under way, a second
/// administrator's report and push, once admitted, are refused at once --
/// no report's service and no writer is reached, none listens here -- each
/// told who began the one under way and that they may ask again; once it
/// ended, the lock is free and its file empty; a holder that has not
/// written its name yet is named another administrator.
#[test]
fn a_second_publication_while_one_is_under_way_is_refused_at_once_with_who_began_it() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    let refusal = Verdict::Refused {
        said: atomos_update::receive::under_way("gw", Some("ada")),
        held: None,
    };
    let held = under_way_for(&machine, "ada");
    assert_eq!(publication_named(&machine), "ada\n");
    let (status, said) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "report:gw"),
        &receiving.pin,
        |mut stream| {
            let mut said = String::new();
            stream.read_to_string(&mut said).map(|_| said)
        },
    );
    assert_eq!(status, 0);
    assert_eq!(said.expect("connected").expect("read"), refusal.line());
    let update = Update::of(NEWER, &machine.key);
    let files = served(&machine, &update);
    let (status, verdict) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "update:gw"),
        &receiving.pin,
        move |stream| {
            answered(&mut Conversation::new(stream), &files)
                .map_err(|error| atomos_error::said(&error))
        },
    );
    assert_eq!(status, 0);
    assert_eq!(verdict.expect("connected"), Ok(refusal));
    // Ended: let go, its name emptied, taken again by the next.
    drop(held);
    assert_eq!(publication_named(&machine), "");
    let again = under_way_for(&machine, "nick");
    assert_eq!(publication_named(&machine), "nick\n");
    drop(again);
    // Held by one that wrote no name yet.
    let file = atomos_syscall_process::locked::opened(
        &machine.path(atomos_update::machine::PUBLICATION),
        false,
    )
    .expect("opened");
    let nameless = atomos_syscall_process::locked::Locked::try_exclusive(file).expect("taken");
    assert_eq!(
        atomos_update::receive::alone(&machine.updater(), "nick")
            .expect("asked")
            .map(|_| ())
            .map_err(|began| atomos_update::receive::under_way("gw", began.as_deref())),
        Err(
            "a publication another administrator began is under way on gw, which takes one at \
             a time: ask again once it has ended"
                .to_owned()
        )
    );
    drop(nameless);
}

/// Verifies: REQ-UPDATE-229. Technique: fault-injection. Oracle:
/// specification.
///
/// The lock's directory missing -- its unit makes it -- is a fault of the
/// machine's, said with the file, for a report as for a push: nothing is
/// carried without the lock.
#[test]
fn a_receiver_whose_lock_of_a_publication_cannot_be_taken_fails() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    let file = machine.path(atomos_update::machine::PUBLICATION);
    std::fs::remove_dir(file.parent().expect("its directory")).expect("taken away");
    for principal in ["report:gw", "update:gw"] {
        let (status, _) = received_from(
            &machine,
            &receiving,
            (&machine.key, "nick", principal),
            &receiving.pin,
            tls::Stream::close,
        );
        assert_eq!(status, 1, "{principal}");
    }
    let unlocked = atomos_update::receive::alone(&machine.updater(), "nick")
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        unlocked,
        Err(format!(
            "the lock of a publication, {}: {}",
            file.display(),
            std::io::Error::from_raw_os_error(2)
        ))
    );
}

#[test]
fn a_stranger_another_machine_s_certificate_and_an_impostor_are_refused_before_any_byte_is_read() {
    // No writer listens and no report: a receiver that read a byte of the
    // connection's, or reached for either, would fail, 1.
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    let stranger = PrivateKey::generate().expect("a key");
    for (issuer, administrator, principal) in [
        // A key the image does not list, under an administrator's name.
        (&stranger, "nick", "update:gw"),
        // The administrator's own key, for another machine.
        (&machine.key, "nick", "update:nas"),
        // And for a right a machine grants no one.
        (&machine.key, "nick", "shell:gw"),
    ] {
        let (status, made) = received_from(
            &machine,
            &receiving,
            (issuer, administrator, principal),
            &receiving.pin,
            |mut stream| stream.read_to_end(&mut Vec::new()),
        );
        assert_eq!(status, 0, "{principal}");
        // In TLS 1.3 the client's side of the handshake ends before the
        // receiver judged its certificate: the refusal is the alert its
        // first read meets.
        assert!(matches!(made, Err(_) | Ok(Err(_))), "{principal}: {made:?}");
    }
    // A receiver whose key is not the one the project made for the
    // machine: the administrator's command goes no further.
    let impostor = Receiving::new();
    let (status, made) = received_from(
        &machine,
        &impostor,
        (&machine.key, "nick", "update:gw"),
        &receiving.pin,
        tls::Stream::close,
    );
    assert_eq!(status, 0);
    assert!(matches!(made, Err(tls::Error::Impostor { .. })), "{made:?}");
}

#[test]
fn a_connection_that_says_nothing_is_refused_before_anything_of_the_machine_s_is_read() {
    // A machine at fault in every way -- no settings, no key: a receiver
    // that read either for a connection that said nothing would fail, 1.
    let machine = Machine::new(None);
    std::fs::remove_file(machine.path(atomos_update::settings::FILE)).expect("removed");
    let updater = machine.updater();
    let key = PathBuf::from("/nonexistent");
    // Gone without a word.
    let (accepted, client) = UnixStream::pair().expect("a pair");
    drop(client);
    let stream = Uninterrupted::new(accepted, Timeout::Answer.duration());
    assert_eq!(
        received(
            &updater,
            &key,
            (stream, "a scanner"),
            Checked::Not(Unchecked::TestAuthority)
        ),
        0
    );
    // Held, and silent past the handshake's deadline, which has come.
    let (accepted, client) = UnixStream::pair().expect("a pair");
    let mut stream = Uninterrupted::new(accepted, Timeout::Answer.duration());
    stream.set_deadline(Some(std::time::Instant::now()));
    assert_eq!(
        received(
            &updater,
            &key,
            (stream, "a stranger"),
            Checked::Not(Unchecked::TestAuthority)
        ),
        0
    );
    drop(client);
}

#[test]
fn a_receiver_whose_machine_is_at_fault_fails() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    let push = |receiving: &Receiving| {
        received_from(
            &machine,
            receiving,
            (&machine.key, "nick", "update:gw"),
            &receiving.pin,
            tls::Stream::close,
        )
        .0
    };
    // Admitted, and no writer listens on the free slot's socket.
    assert_eq!(push(&receiving), 1);
    // Its key not given.
    std::fs::remove_file(receiving.credentials().join(RECEIVER_KEY)).expect("taken away");
    assert_eq!(push(&receiving), 1);
    // A machine that runs from no slot: none is free.
    let receiving = Receiving::new();
    machine.runs_from(&[]);
    assert_eq!(push(&receiving), 1);
    // Its settings not there.
    std::fs::remove_file(machine.path(atomos_update::settings::FILE)).expect("removed");
    assert_eq!(push(&receiving), 1);
}

/// State transition at the connection's end (decision 0261, amended
/// 2026-12-23): a receiver that fails ends the connection without TLS's
/// closure, so that the administrator reads what it said as cut short --
/// never as a whole report, or as a push that ended -- and one that did
/// its work closes it as TLS closes one (the report read whole above).
#[test]
fn a_receiver_at_fault_ends_the_connection_without_the_closure() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    for principal in ["report:gw", "update:gw"] {
        // No report's service and no writer listens: the machine is at
        // fault.
        let (status, read) = received_from(
            &machine,
            &receiving,
            (&machine.key, "nick", principal),
            &receiving.pin,
            |mut stream| {
                let mut said = Vec::new();
                stream.read_to_end(&mut said).map_err(|error| error.kind())
            },
        );
        assert_eq!(status, 1, "{principal}");
        assert_eq!(
            read.expect("connected"),
            Err(std::io::ErrorKind::UnexpectedEof),
            "{principal}"
        );
    }
}

#[test]
fn the_receiver_is_started_by_its_unit_alone() {
    let machine = Machine::new(None);
    let status = run_with(
        ["atomos-update", "receive"].map(OsString::from),
        &pushed_context(&machine),
        &mut &b""[..],
        &mut Vec::new(),
    );
    assert_eq!(status, 1);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn started_by_systemd_the_program_takes_its_connection_from_its_standard_input() {
    let program = env!("CARGO_BIN_EXE_atomos-update");
    // As the receiver, its connection its standard input and its key among
    // its credentials: on this machine, which is no atomos machine, the
    // settings it reads first are not there, and it fails.
    let receiving = Receiving::new();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
    let mut client =
        TcpStream::connect(listener.local_addr().expect("an address")).expect("connected");
    // The first byte of a hello: what it reads before anything of the
    // machine's.
    client.write_all(&[22]).expect("said");
    let (accepted, _) = listener.accept().expect("accepted");
    let mut child = atomos_testkit::run::command(program)
        .arg("receive")
        .env("CREDENTIALS_DIRECTORY", receiving.credentials.path())
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(accepted)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("started");
    assert!(
        run::ended(&child, Timeout::Answer).expect("its end waited for"),
        "the receiver did not end"
    );
    let status = child.wait().expect("its status");
    drop(client);
    assert_eq!(status.code(), Some(1));
    // As a push's writer, its connection its standard input: asked to
    // write into `c`, which no machine has, it writes nothing -- the
    // verdict a failure, said on the connection.
    let (writer, administrator) = UnixStream::pair().expect("a pair");
    let child = atomos_testkit::run::command(program)
        .args(["take", "c"])
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(writer)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("started");
    // Its end first, and what it said read after it: its verdict is a line,
    // which the connection holds for the reading, and a writer that does
    // not end fails the test rather than a read that waits for it.
    assert!(
        run::ended(&child, Timeout::Answer).expect("its end waited for"),
        "the writer did not end"
    );
    let mut said = String::new();
    BufReader::new(administrator)
        .read_to_string(&mut said)
        .expect("read");
    let status = child.wait_with_output().expect("ended").status.code();
    assert_eq!(status, Some(1));
    // The verdict's line quotes what the writer said (`Verdict::line`):
    // read back as its reader reads it.
    assert!(
        matches!(
            Verdict::read(&said),
            Some(Verdict::Failed { said: words, .. })
                if words == "asked to write into \"c\", which is no slot"
        ),
        "{said}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_connection_that_ends_before_the_report_or_the_verdict_is_no_fault_of_the_machine_s() {
    let machine = Machine::new(None);
    let receiving = Receiving::new();
    // The administrator gone before the report reached them: said, and the
    // unit not failed.
    let socket = machine.path(REPORTED_AT);
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    let listener = UnixListener::bind(&socket).expect("bound");
    let (gone, went) = std::sync::mpsc::channel::<()>();
    let reporting = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("reached");
        went.recv().expect("the administrator went");
        std::io::Write::write_all(&mut stream, b"atomos-report\n").expect("said");
    });
    let (status, made) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "report:gw"),
        &receiving.pin,
        move |tls| {
            drop(tls);
            gone.send(()).expect("told");
        },
    );
    reporting.join().expect("the report");
    assert!(made.is_ok(), "{made:?}");
    assert_eq!(status, 0);
    std::fs::remove_file(&socket).expect("the report's socket taken away");
    // And no report's service at all: the machine's fault.
    let (status, _) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "report:gw"),
        &receiving.pin,
        |mut tls| tls.read_to_end(&mut Vec::new()),
    );
    assert_eq!(status, 1);
    // A writer that ends before its verdict: the push said ended, and the
    // unit not failed.
    let socket = machine.path(&format!("{PUSHED_AT}b"));
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    let listener = UnixListener::bind(&socket).expect("bound");
    let writer = std::thread::spawn(move || drop(listener.accept().expect("relayed")));
    let (status, made) = received_from(
        &machine,
        &receiving,
        (&machine.key, "nick", "update:gw"),
        &receiving.pin,
        |mut tls| tls.read_to_end(&mut Vec::new()),
    );
    writer.join().expect("the writer");
    assert!(made.is_ok(), "{made:?}");
    assert_eq!(status, 0);
}

#[test]
fn a_push_the_machine_cannot_write_is_its_fault_and_said_failed() {
    // The free slot's partition gone: nothing the administrator can mend,
    // and the unit failed.
    let machine = Machine::new(None);
    std::fs::remove_file(machine.path("dev/vda4")).expect("slot B taken away");
    let (status, verdict) = pushed(
        &machine,
        "b",
        served(&machine, &Update::of(NEWER, &machine.key)),
    );
    assert_eq!(status, 1, "{verdict:?}");
    assert!(
        matches!(&verdict, Ok(Verdict::Failed { .. })),
        "{verdict:?}"
    );
}
