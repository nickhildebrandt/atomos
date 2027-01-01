// SPDX-License-Identifier: Apache-2.0

//! atomos's NV indices held to a software TPM (`swtpm`): each defined as
//! atomos Setup defines it, used as its program uses it, and an index
//! another program defined at its handle refused for what it is -- never
//! read, counted, written or taken away (decision 0094; roadmap M18.4).
//!
//! Oracles, run in a group of their own by the mechanism stage: each needs
//! `swtpm` and `tpm2-tools`, which give the TPM its storage parent, its
//! owner's authorization and an index of another program's.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use atomos_cryptography::tpm::{self as binding, Device, NvWriter, Step, Tpm, Trial};
use atomos_cryptography::tpm_policy::Pcr;
use atomos_cryptography::tpm_policy::nv::{Counter, NvIndex, Record};
use atomos_ledger::anchor::{Asked, BEGUN, Reading};
use atomos_monotonic::{Clock, Moved, Now};
use atomos_syscall_process::Errno;
use atomos_testkit::tpm::{
    Emulator, Interposed, TPM_CC_GET_CAPABILITY, TPM_CC_NV_INCREMENT, TPM_CC_NV_READ,
    TPM_CC_NV_READ_PUBLIC, TPM_CC_NV_WRITE, TPM_CC_PCR_EXTEND, TPM_CC_START_AUTH_SESSION,
    TPM_RC_FAILURE, TPM_RC_NV_RATE, TPM_RC_RETRY, TPM_RC_TESTING,
};
use atomos_tpm::Error;
use atomos_tpm::anchor::{Anchor, Holder as _, OnDevice, Unanchored, Unheld};
use atomos_tpm::nv::{self, Held};
use atomos_tpm::parent::{self, StorageParent};

/// A TPM of the test's own in `directory`, its storage parent kept as
/// systemd keeps one and PCR 7 measured as a firmware measures it.
fn machine(directory: &Path) -> Emulator {
    let tpm = Emulator::started(directory);
    tpm.with_parent("ecc256:aes128cfb", directory);
    tpm.extend(7, b"secure boot, with the project's db");
    tpm
}

/// The TPM of `emulator` opened as a program opens it, with its parent.
fn opened(emulator: &Emulator) -> (Tpm, StorageParent) {
    let mut tpm = Tpm::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("the TPM answers");
    let parent = parent::take(&mut tpm).expect("a parent");
    (tpm, parent)
}

/// The TPM of `emulator` behind a stand-in that refuses what the test
/// names, opened as a program opens it, with its parent.
fn behind_a_stand_in(emulator: &Emulator) -> (Interposed, Tpm, StorageParent) {
    let interposed = Interposed::before(emulator);
    let mut tpm = Tpm::open(Device::Emulator {
        port: interposed.port(),
    })
    .expect("the TPM answers");
    let parent = parent::take(&mut tpm).expect("a parent");
    (interposed, tpm, parent)
}

/// The command `answered` says the TPM refused -- not that it was busy,
/// nor anything else -- and the TPM's words.
fn refusal_of<T: std::fmt::Debug>(answered: Result<T, binding::Error>) -> (&'static str, String) {
    match answered {
        Err(binding::Error::Refused { command, answer }) => (command, answer),
        other => panic!("no refusal: {other:?}"),
    }
}

/// The proven record's write policy on this TPM: `TPM2_PolicyPCR` over
/// PCR 7 as it is now.
fn pcr7_policy(tpm: &mut Tpm) -> [u8; 32] {
    let value = tpm.pcrs(&[7]).expect("PCR 7")[0];
    nv::proven_policy(&value)
}

/// A clock that only its pauses move, and that keeps each of them: what a
/// wait of Setup's provisioning took, never a while of the test's own
/// (§5d rule 45).
#[derive(Debug, Default)]
struct Paused {
    /// The clock the pauses move.
    moved: Moved,
    /// Each pause, in its order.
    pauses: RefCell<Vec<Duration>>,
}

impl Now for Paused {
    fn now(&self) -> Instant {
        self.moved.now()
    }

    fn monotonic(&self) -> Result<Duration, Errno> {
        self.moved.monotonic()
    }

    fn boot(&self) -> Result<Duration, Errno> {
        self.moved.boot()
    }
}

impl Clock for Paused {
    fn pause(&self, pause: Duration) {
        self.pauses.borrow_mut().push(pause);
        self.moved.pause(pause);
    }
}

/// The write policy `index` is defined with on `tpm`.
fn policy_of(tpm: &mut Tpm, index: NvIndex) -> Vec<u8> {
    if index.policed() {
        pcr7_policy(tpm).to_vec()
    } else {
        Vec::new()
    }
}

/// Verifies: REQ-TPM-22. Technique: scenario. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn each_index_is_defined_as_setup_defines_it_and_used_as_its_program_uses_it() {
    let directory = atomos_testkit::shallow::directory("tpm-nv").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    for index in NvIndex::ALL.into_iter().chain(NvIndex::SEAT) {
        let policy = policy_of(&mut tpm, index);
        assert_eq!(
            nv::held(&mut tpm, &parent, index, &policy).expect("read"),
            Held::Absent,
            "{index}"
        );
        nv::define(&mut tpm, &parent, index, &policy).expect("defined");
        assert_eq!(
            nv::held(&mut tpm, &parent, index, &policy).expect("read"),
            Held::Unwritten,
            "{index}"
        );
        // Defined again: left as it is.
        nv::define(&mut tpm, &parent, index, &policy).expect("left");
        // What tpm2-tools reads of it is the public area atomos defines.
        let public = emulator.asked("tpm2_nvreadpublic", &[&format!("{:#x}", index.handle())]);
        let said = String::from_utf8_lossy(&public.stdout);
        assert!(
            said.contains(&format!("value: {:#x}", index.attributes())),
            "{index}: {said}"
        );
        assert!(
            said.to_ascii_lowercase()
                .contains(&atomos_hexadecimal::encode(index.name(&policy, false))),
            "{index}: {said}"
        );
    }
    // The counters, counted: the first count above every count any counter
    // of the TPM had, then one at a time.
    for counter in [
        Counter::Minimum,
        Counter::LedgerAnchor,
        Counter::MemberAnchor,
    ] {
        nv::increment(&mut tpm, &parent, counter).expect("counted");
        let Held::Written(first) = nv::held(&mut tpm, &parent, counter.index(), &[]).expect("read")
        else {
            panic!("{counter:?} counted reads as written");
        };
        nv::increment(&mut tpm, &parent, counter).expect("counted again");
        assert_eq!(
            nv::held(&mut tpm, &parent, counter.index(), &[]).expect("read"),
            Held::Written(first + 1),
            "{counter:?}"
        );
    }
    // The anchors' begins and the time vouched for, each by its own
    // authorization.
    for (record, count) in [
        (Record::AnchorBegun, 41),
        (Record::Vouched, 1_798_502_400),
        (Record::MemberBegun, 7),
    ] {
        nv::write(&mut tpm, &parent, record, &[], &NvWriter::Own, count).expect("written");
        assert_eq!(
            nv::held(&mut tpm, &parent, record.index(), &[]).expect("read"),
            Held::Written(count),
            "{record:?}"
        );
    }
    // The proven record, by its policy over PCR 7 alone.
    let policy = pcr7_policy(&mut tpm);
    let pcr7 = [Step::Pcrs(vec![7])];
    nv::write(
        &mut tpm,
        &parent,
        Record::Proven,
        &policy,
        &NvWriter::Policy(&pcr7),
        360,
    )
    .expect("written");
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(360)
    );
    // Its own authorization writes it not: TPMA_NV_AUTHWRITE is not set.
    assert!(matches!(
        nv::write(
            &mut tpm,
            &parent,
            Record::Proven,
            &policy,
            &NvWriter::Own,
            1
        ),
        Err(Error::Tpm(binding::Error::Refused {
            command: "TPM2_NV_Write",
            ..
        }))
    ));
}

/// Verifies: REQ-TPM-22. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_index_another_program_defined_at_a_handle_of_atomos_s_is_refused_and_left() {
    let directory = atomos_testkit::shallow::directory("tpm-nv").expect("a directory");
    let emulator = machine(directory.path());
    // Another program's ordinary index at the minimum's handle: of the
    // counter's size, written by its owner, which may write it lower.
    let handle = format!("{:#x}", NvIndex::Minimum.handle());
    emulator.tool(
        "tpm2_nvdefine",
        &[
            &handle,
            "-C",
            "o",
            "-s",
            "8",
            "-a",
            "ownerwrite|ownerread|authread|authwrite",
        ],
    );
    let (mut tpm, parent) = opened(&emulator);
    let foreign = |result: Result<(), Error>| {
        assert!(
            matches!(
                result,
                Err(Error::Foreign {
                    index: NvIndex::Minimum,
                    ..
                })
            ),
            "{result:?}"
        );
    };
    assert!(matches!(
        nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]),
        Err(Error::Foreign {
            index: NvIndex::Minimum,
            ..
        })
    ));
    foreign(nv::increment(&mut tpm, &parent, Counter::Minimum));
    foreign(nv::define(&mut tpm, &parent, NvIndex::Minimum, &[]));
    // Left as it was: still there, of its own attributes.
    let said = emulator.asked("tpm2_nvreadpublic", &[&handle]);
    assert!(
        String::from_utf8_lossy(&said.stdout).contains("ownerwrite"),
        "{said:?}"
    );
    // The proven record under another policy -- defined while PCR 7 held
    // another value -- is no record of this Secure Boot state: unbound,
    // read as no record and left as it is, never Foreign's refusal.
    let before = pcr7_policy(&mut tpm);
    nv::define(&mut tpm, &parent, NvIndex::Proven, &before).expect("defined");
    emulator.extend(7, b"another authority in db");
    let now = pcr7_policy(&mut tpm);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &now).expect("read"),
        Held::Unbound
    );
    // And the mechanism, asked of an index by a Name it does not have,
    // refuses before the TPM is asked to act.
    assert!(matches!(
        tpm.nv_increment(
            parent.handle(),
            NvIndex::Minimum,
            &NvIndex::Minimum.name(&[], false)
        ),
        Err(binding::Error::Renamed { handle, .. }) if handle == NvIndex::Minimum.handle()
    ));
}

/// Verifies: REQ-TPM-22. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_missing_index_is_said_and_never_defined_by_its_use() {
    let directory = atomos_testkit::shallow::directory("tpm-nv").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    assert!(matches!(
        nv::increment(&mut tpm, &parent, Counter::LedgerAnchor),
        Err(Error::Missing(NvIndex::LedgerAnchor))
    ));
    assert!(matches!(
        nv::write(
            &mut tpm,
            &parent,
            Record::AnchorBegun,
            &[],
            &NvWriter::Own,
            7
        ),
        Err(Error::Missing(NvIndex::AnchorBegun))
    ));
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::LedgerAnchor, &[]).expect("read"),
        Held::Absent,
        "nothing defined it"
    );
}

/// Verifies: REQ-TPM-22. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_index_is_defined_only_by_the_owner_s_authorization() {
    let directory = atomos_testkit::shallow::directory("tpm-nv").expect("a directory");
    let emulator = machine(directory.path());
    emulator.tool("tpm2_changeauth", &["-c", "o", "escrowed-by-setup"]);
    let (mut tpm, parent) = opened(&emulator);
    // Without it: refused by the TPM (TPM_RC_BAD_AUTH), whose it is said,
    // nothing defined.
    match nv::define(&mut tpm, &parent, NvIndex::Minimum, &[]) {
        Err(Error::Tpm(binding::Error::Refused {
            command: "TPM2_NV_DefineSpace",
            answer,
        })) => assert!(
            answer.starts_with("authorization failure without DA implications")
                && answer.ends_with(
                    ": the owner hierarchy's authorization is not the one given -- another \
                     system set one"
                ),
            "{answer}"
        ),
        other => panic!("defined without the owner's authorization: {other:?}"),
    }
    // Setup's one call says the same and lays nothing.
    let laid = nv::lay(
        Device::Emulator {
            port: emulator.port(),
        },
        3,
        &Paused::default(),
    );
    assert!(
        matches!(
            &laid,
            Err(Error::Tpm(binding::Error::Refused { command: "TPM2_NV_DefineSpace", answer }))
                if answer.contains("the owner hierarchy's authorization is not the one given")
        ),
        "{laid:?}"
    );
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Absent
    );
    // And so does its call for a seat of the sites' agreement group.
    let seat = nv::seat(Device::Emulator {
        port: emulator.port(),
    });
    assert!(
        matches!(
            &seat,
            Err(Error::Tpm(binding::Error::Refused {
                command: "TPM2_NV_DefineSpace",
                ..
            }))
        ),
        "{seat:?}"
    );
    // With it: defined, and counted by its own empty authorization.
    tpm.owner(b"escrowed-by-setup").expect("given");
    nv::define(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("defined");
    nv::increment(&mut tpm, &parent, Counter::Minimum).expect("counted");
    assert!(matches!(
        nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Written(count) if count >= 1
    ));
}

/// Verifies: REQ-TPM-22. Technique: differential. Oracle: the TPM's own
/// trial session through the same step.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_record_s_write_policy_worked_out_here_is_the_tpm_s_own() {
    let directory = atomos_testkit::shallow::directory("tpm-nv").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    assert_eq!(
        tpm.trial(
            parent.handle(),
            &[Trial::Pcrs(BTreeMap::from([(Pcr::SECURE_BOOT, pcr_7)]))]
        )
        .expect("a trial"),
        nv::proven_policy(&pcr_7),
        "PolicyPCR over PCR 7"
    );
}

/// Verifies: REQ-TPM-22. Technique: state-transition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn setup_provisions_every_index_once_and_the_record_is_written_where_pcr_7_holds() {
    let directory = atomos_testkit::shallow::directory("tpm-nv").expect("a directory");
    let emulator = machine(directory.path());
    emulator.tool("tpm2_changeauth", &["-c", "o", "escrowed-by-setup"]);
    let (mut tpm, parent) = opened(&emulator);
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    tpm.owner(b"escrowed-by-setup").expect("given");
    // Setup's act, twice: the second leaves everything as the first did.
    let first =
        nv::provision(&mut tpm, &parent, 360, &pcr_7, &Paused::default()).expect("provisioned");
    assert!(first.minimum >= 360, "{first:?}");
    assert_eq!(first.proven, 360);
    let again = nv::provision(&mut tpm, &parent, 360, &pcr_7, &Paused::default()).expect("again");
    assert_eq!(again, first);
    let policy = nv::proven_policy(&pcr_7);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(360)
    );
    // The anchor and its begin's record defined, and left for the brake;
    // the record of the time vouched for, left for the time service's
    // steerer, which writes it once the clock is set.
    for index in [
        NvIndex::LedgerAnchor,
        NvIndex::AnchorBegun,
        NvIndex::Vouched,
    ] {
        assert_eq!(
            nv::held(&mut tpm, &parent, index, &[]).expect("read"),
            Held::Unwritten,
            "{index}"
        );
    }
    // A plain machine keeps no index of the sites' agreement group's: its
    // two are defined on a machine that holds a seat alone, and left
    // unwritten there (simpler-r55 E1).
    for index in NvIndex::SEAT {
        assert_eq!(
            nv::held(&mut tpm, &parent, index, &[]).expect("read"),
            Held::Absent,
            "{index}"
        );
    }
    nv::seated(&mut tpm, &parent).expect("seated");
    nv::seated(&mut tpm, &parent).expect("seated again, left as it was");
    for index in NvIndex::SEAT {
        assert_eq!(
            nv::held(&mut tpm, &parent, index, &[]).expect("read"),
            Held::Unwritten,
            "{index}"
        );
    }
    // With PCR 7 atomos's, and without the owner's authorization: written.
    tpm.owner(b"").expect("forgotten");
    nv::proven_written(&mut tpm, &parent, &pcr_7, 361).expect("the machine writes it");
    // Another authority in PCR 7, a boot atomos's Secure Boot did not make:
    // the write refused by the TPM, said as PCR 7 changed, and the index
    // -- of atomos's shape under the policy of another PCR 7 -- read as
    // unbound, nothing taken away, nothing undefined without the owner.
    emulator.extend(7, b"another authority in db");
    let now = tpm.pcrs(&[7]).expect("PCR 7")[0];
    assert_eq!(
        nv::proven_written(&mut tpm, &parent, &pcr_7, 1),
        Err(Error::SecureBootChanged {
            index: NvIndex::Proven,
            held: atomos_hexadecimal::encode(pcr_7),
            now: atomos_hexadecimal::encode(now),
        })
    );
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &nv::proven_policy(&now)).expect("read"),
        Held::Unbound
    );
    assert!(
        tpm.nv_undefine(
            parent.handle(),
            NvIndex::Proven,
            &NvIndex::Proven.name(&policy, true)
        )
        .is_err(),
        "no undefine without the owner's authorization"
    );
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(361)
    );
}

/// Verifies: REQ-TPM-22. Technique: boundary -- a handle of no NV index or
/// of atomos's own asked by number, a write longer than any NV buffer, an
/// authorization longer than a digest, and a counter raised where none is
/// defined. Oracle: specification: the binding refuses each for what it is
/// before it asks the TPM, and a raise says the counter missing rather than
/// defining it.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn what_no_tpm_takes_is_refused_before_it_is_asked() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-bounds").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    assert!(matches!(
        tpm.nv_makers(0x8100_0001),
        Err(binding::Error::Unfit(_))
    ));
    // An index of the owner's range is atomos's, named by its `NvIndex`
    // alone: refused by number before the TPM is asked.
    assert!(matches!(
        tpm.nv_makers(NvIndex::Minimum.handle()),
        Err(binding::Error::Unfit(said)) if said.contains("by their NvIndex alone")
    ));
    let index = NvIndex::AnchorBegun;
    assert!(matches!(
        tpm.nv_write(
            parent.handle(),
            index,
            &index.name(&[], false),
            &[0; 4096],
            &NvWriter::Own
        ),
        Err(binding::Error::Unfit(_))
    ));
    assert!(matches!(tpm.owner(&[0; 65]), Err(binding::Error::Unfit(_))));
    assert!(matches!(
        nv::raised(&mut tpm, &parent, Counter::Minimum, 3),
        Err(Error::Missing(NvIndex::Minimum))
    ));
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Absent
    );
}

/// Verifies: REQ-TPM-22. Technique: partition -- each state an index is
/// read in. Oracle: specification: only a written index has a count.
#[test]
fn only_a_written_index_has_a_count() {
    assert_eq!(Held::Written(7).written(), Some(7));
    for held in [Held::Absent, Held::Unwritten, Held::Unbound] {
        assert_eq!(held.written(), None, "{held:?}");
    }
}

/// Verifies: REQ-TPM-22. Technique: fault-injection -- each NV command
/// refused: by the TPM itself, a read of an index never written
/// (`TPM_RC_NV_UNINITIALIZED`) and a counter's increment of an ordinary
/// index (`TPM_RC_ATTRIBUTES`); by a stand-in in failure mode
/// (`TPM_RC_FAILURE`), the public area's read as the stack takes the
/// index's handle, and as the index is then read. Oracle: specification
/// (TPM 2.0 Part 3, `TPM2_NV_Read`, `TPM2_NV_Increment`,
/// `TPM2_NV_ReadPublic`): each refusal is said by the command's name, and
/// the TPM answers again as it did once it no longer refuses.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn each_nv_command_the_tpm_refuses_is_said_refused_by_its_name() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-refused").expect("a directory");
    let emulator = machine(directory.path());
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    let said = format!("{interposed:?}");
    assert!(said.contains(&interposed.port().to_string()), "{said}");
    let (minimum, begun) = (NvIndex::Minimum, NvIndex::AnchorBegun);
    nv::define(&mut tpm, &parent, minimum, &[]).expect("defined");
    nv::define(&mut tpm, &parent, begun, &[]).expect("defined");
    let (command, answer) =
        refusal_of(tpm.nv_count(parent.handle(), minimum, &minimum.name(&[], false)));
    assert_eq!(command, "TPM2_NV_Read");
    assert!(answer.contains("used before being initialized"), "{answer}");
    let (command, answer) =
        refusal_of(tpm.nv_increment(parent.handle(), begun, &begun.name(&[], false)));
    assert_eq!(command, "TPM2_NV_Increment");
    assert!(answer.contains("inconsistent attributes"), "{answer}");
    for refused in [1, 2] {
        let _forgotten = interposed.asked(TPM_CC_NV_READ_PUBLIC);
        let mut read = 0;
        interposed.answering(move |code| {
            read += usize::from(code == TPM_CC_NV_READ_PUBLIC);
            (code == TPM_CC_NV_READ_PUBLIC && read == refused).then_some(TPM_RC_FAILURE)
        });
        let (command, answer) = refusal_of(tpm.nv_found(minimum));
        assert_eq!(command, "TPM2_NV_ReadPublic", "read {refused} refused");
        assert!(answer.contains("TPM failure"), "{answer}");
        assert_eq!(interposed.asked(TPM_CC_NV_READ_PUBLIC), refused);
    }
    interposed.answering(|_| None);
    let found = tpm.nv_found(minimum).expect("read").expect("found");
    assert_eq!(found.name, minimum.name(&[], false));
}

/// Verifies: REQ-TPM-22. Technique: fault-injection -- a counter's
/// increment answered `TPM_RC_NV_RATE`, which the TPM stack hands on at
/// once, and `TPM_RC_RETRY` and `TPM_RC_TESTING` each time, more often
/// than the stack sends a command again; then `TPM_RC_RETRY` twice, fewer.
/// Oracle: specification (TPM 2.0 Part 2, `TPM_RC`, warnings; TCG ESAPI,
/// a command sent again on `TPM_RC_RETRY` and `TPM_RC_TESTING`): a TPM that
/// cannot count for now is said busy, never refused, and the count it
/// takes in the end counted once.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_counter_the_tpm_cannot_count_for_now_is_said_busy() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-busy").expect("a directory");
    let emulator = machine(directory.path());
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    let minimum = NvIndex::Minimum;
    nv::define(&mut tpm, &parent, minimum, &[]).expect("defined");
    nv::increment(&mut tpm, &parent, Counter::Minimum).expect("counted");
    let Held::Written(first) = nv::held(&mut tpm, &parent, minimum, &[]).expect("read") else {
        panic!("the minimum counted")
    };
    for busy in [TPM_RC_NV_RATE, TPM_RC_RETRY, TPM_RC_TESTING] {
        interposed.answering(move |code| (code == TPM_CC_NV_INCREMENT).then_some(busy));
        let _forgotten = interposed.asked(TPM_CC_NV_INCREMENT);
        match nv::increment(&mut tpm, &parent, Counter::Minimum) {
            Err(Error::Tpm(binding::Error::Busy { command, answer })) => {
                assert_eq!(command, "TPM2_NV_Increment");
                assert_ne!(answer, "");
            }
            other => panic!("{busy:#x}: {other:?}"),
        }
        let sent = interposed.asked(TPM_CC_NV_INCREMENT);
        if busy == TPM_RC_NV_RATE {
            assert_eq!(sent, 1, "NV_RATE is handed on at once");
        } else {
            assert!(sent > 1, "{busy:#x} sent again: {sent}");
        }
    }
    let mut refusals = 2_u8;
    interposed.answering(move |code| {
        let refused = code == TPM_CC_NV_INCREMENT && refusals > 0;
        refusals -= u8::from(refused);
        refused.then_some(TPM_RC_RETRY)
    });
    nv::increment(&mut tpm, &parent, Counter::Minimum).expect("counted the third time asked");
    assert_eq!(interposed.asked(TPM_CC_NV_INCREMENT), 3);
    assert_eq!(
        nv::held(&mut tpm, &parent, minimum, &[]).expect("read"),
        Held::Written(first + 1)
    );
    // A write under the record's policy is busy as a counter is, not a
    // policy that does not hold.
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    let policy = nv::proven_policy(&pcr_7);
    nv::define(&mut tpm, &parent, NvIndex::Proven, &policy).expect("defined");
    interposed.answering(|code| (code == TPM_CC_NV_WRITE).then_some(TPM_RC_NV_RATE));
    match nv::proven_written(&mut tpm, &parent, &pcr_7, first) {
        Err(Error::Tpm(binding::Error::Busy { command, .. })) => {
            assert_eq!(command, "TPM2_NV_Write");
        }
        other => panic!("a busy write: {other:?}"),
    }
    interposed.answering(|_| None);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Unwritten
    );
}

/// Verifies: REQ-TPM-22. Technique: scenario -- the minimum, counted once,
/// raised by 3 days and then by 30, behind a stand-in that counts what is
/// sent. Oracle: specification: each day is one `TPM2_NV_Increment`, read
/// before it and read once more at the end, the count stops at the day
/// asked, and the sessions a raise starts are as many for 30 days as for
/// 3: the days are counted in one (measurement 0522).
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_raise_counts_every_day_in_one_session_and_stops_at_the_day_asked() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-raise").expect("a directory");
    let emulator = machine(directory.path());
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    nv::define(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("defined");
    nv::increment(&mut tpm, &parent, Counter::Minimum).expect("counted");
    let Held::Written(first) = nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("read")
    else {
        panic!("the minimum counted")
    };
    let codes = [
        TPM_CC_NV_INCREMENT,
        TPM_CC_NV_READ,
        TPM_CC_START_AUTH_SESSION,
    ];
    let mut target = first;
    let mut sessions = Vec::new();
    for days in [3_u64, 30] {
        target += days;
        let _forgotten = interposed.asked_each(codes);
        assert_eq!(
            nv::raised(&mut tpm, &parent, Counter::Minimum, target).expect("raised"),
            target
        );
        let [increments, reads, started] = interposed.asked_each(codes);
        let days = usize::try_from(days).expect("a few days");
        assert_eq!(increments, days, "one count a day");
        // The read that finds the count short, one before each count after
        // it, and the one that finds it there.
        assert_eq!(reads, days + 2, "{days} days");
        sessions.push(started);
    }
    assert_eq!(
        sessions[0], sessions[1],
        "as many sessions for 30 days as for 3"
    );
    // A raise to a day it holds already counts nothing.
    let _forgotten = interposed.asked_each(codes);
    assert_eq!(
        nv::raised(&mut tpm, &parent, Counter::Minimum, target - 1).expect("raised"),
        target
    );
    assert_eq!(interposed.asked(TPM_CC_NV_INCREMENT), 0);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Written(target)
    );
}

/// Verifies: REQ-TPM-23. Technique: fault-injection -- Setup's act with
/// every other count of the minimum answered `TPM_RC_NV_RATE`. Oracle:
/// specification (TPM 2.0 Part 2, `TPM_RC_NV_RATE` and
/// `TPM_PT_NV_WRITE_RECOVERY`): each busy answer is waited out by the time
/// the TPM itself names, the act asked again from where it stood, and
/// every index laid as without the waits, the minimum counted once to the
/// installed day.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn setup_waits_out_a_tpm_that_limits_its_nv_writes_by_the_time_it_names() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-rate").expect("a directory");
    let emulator = machine(directory.path());
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    let recovery = tpm.nv_write_recovery().expect("asked").unwrap_or_default();
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    let refused = Arc::new(AtomicUsize::new(0));
    let refusing = Arc::clone(&refused);
    let mut counts = 0_usize;
    interposed.answering(move |code| {
        if code != TPM_CC_NV_INCREMENT {
            return None;
        }
        counts += 1;
        let busy = counts % 2 == 1;
        refusing.fetch_add(usize::from(busy), Ordering::SeqCst);
        busy.then_some(TPM_RC_NV_RATE)
    });
    let clock = Paused::default();
    let _forgotten = interposed.asked(TPM_CC_GET_CAPABILITY);
    let laid = nv::provision(&mut tpm, &parent, 5, &pcr_7, &clock).expect("laid");
    interposed.answering(|_| None);
    let refused = refused.load(Ordering::SeqCst);
    assert!(refused >= 1, "a count refused first: {refused}");
    // Each refused count asked again once, the time asked of the TPM
    // before each wait, and waited.
    assert_eq!(
        interposed.asked_each([TPM_CC_NV_INCREMENT, TPM_CC_GET_CAPABILITY]),
        [2 * refused, refused]
    );
    assert_eq!(*clock.pauses.borrow(), vec![recovery; refused]);
    assert_eq!(laid.proven, 5);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Minimum, &[]).expect("read"),
        Held::Written(laid.minimum)
    );
    assert!(laid.minimum >= 5, "{laid:?}");
    let policy = nv::proven_policy(&pcr_7);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(5)
    );
}

/// Verifies: REQ-TPM-23. Technique: fault-injection -- Setup's act with
/// every count of the minimum answered `TPM_RC_NV_RATE`, and with the
/// record's write answered so. Oracle: specification: a TPM busy again,
/// after the time it named, with nothing written since its last wait is
/// said busy -- the wait bounded by the act's progress, one wait each.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_tpm_busy_again_with_nothing_written_since_its_wait_is_said_busy() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-rate-bound").expect("a directory");
    let emulator = machine(directory.path());
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    for (command, named) in [
        (TPM_CC_NV_INCREMENT, "TPM2_NV_Increment"),
        (TPM_CC_NV_WRITE, "TPM2_NV_Write"),
    ] {
        interposed.answering(move |code| (code == command).then_some(TPM_RC_NV_RATE));
        let _forgotten = interposed.asked(command);
        let clock = Paused::default();
        match nv::provision(&mut tpm, &parent, 5, &pcr_7, &clock) {
            Err(Error::Tpm(binding::Error::Busy { command, .. })) => {
                assert_eq!(command, named);
            }
            other => panic!("{named}: {other:?}"),
        }
        assert_eq!(clock.pauses.borrow().len(), 1, "{named}: waited once");
        assert_eq!(interposed.asked(command), 2, "{named}: asked again once");
        interposed.answering(|_| None);
        // Counted to the day before the record's write is asked.
        nv::raised(&mut tpm, &parent, Counter::Minimum, 5).expect("counted");
    }
    // Every index defined on the way, the record never written.
    let policy = nv::proven_policy(&pcr_7);
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Unwritten
    );
}

/// Verifies: REQ-TPM-23. Technique: fault-injection -- the first count of
/// the minimum answered `TPM_RC_NV_RATE`, and then the read of how far the
/// act came (`TPM2_NV_ReadPublic`), or of the time the TPM names before
/// another write (`TPM2_GetCapability`), refused (`TPM_RC_FAILURE`); and
/// the read of the TPM's permanent attributes refused so. Oracle:
/// specification: where what the act came to or the time does not read,
/// the TPM's busy answer is what is said -- no wait, not the later
/// refusal -- and a refused read of the attributes is said refused by its
/// command's name.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_tpm_busy_whose_progress_or_time_does_not_read_is_said_busy() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-rate-unread").expect("a directory");
    let emulator = machine(directory.path());
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    for unread in [TPM_CC_NV_READ_PUBLIC, TPM_CC_GET_CAPABILITY] {
        let mut busy = false;
        interposed.answering(move |code| {
            if code == TPM_CC_NV_INCREMENT && !busy {
                busy = true;
                return Some(TPM_RC_NV_RATE);
            }
            (busy && code == unread).then_some(TPM_RC_FAILURE)
        });
        let clock = Paused::default();
        match nv::provision(&mut tpm, &parent, 5, &pcr_7, &clock) {
            Err(Error::Tpm(binding::Error::Busy { command, .. })) => {
                assert_eq!(command, "TPM2_NV_Increment", "{unread:#x}");
            }
            other => panic!("{unread:#x}: {other:?}"),
        }
        assert!(clock.pauses.borrow().is_empty(), "{unread:#x}: no wait");
        interposed.answering(|_| None);
    }
    interposed.answering(|code| (code == TPM_CC_GET_CAPABILITY).then_some(TPM_RC_FAILURE));
    let (command, answer) = refusal_of(tpm.owner_authorization_set());
    assert_eq!(command, "TPM2_GetCapability");
    assert!(answer.contains("TPM failure"), "{answer}");
    interposed.answering(|_| None);
    assert!(!tpm.owner_authorization_set().expect("read"));
}

/// `TPM_CC_PolicyPCR` (TPM 2.0 Part 2, §6.5.2).
const TPM_CC_POLICY_PCR: u32 = 0x0000_017f;

/// `TPM_RC_POLICY_FAIL`: a policy check failed (TPM 2.0 Part 2, §6.6.3).
const TPM_RC_POLICY_FAIL: u32 = 0x0000_009d;

/// How many PCRs the stand-in in `interposed` extended itself so far, each
/// extension held to the TPM's answer: done (`TPM_RC_SUCCESS`).
fn extended_beside(interposed: &Interposed) -> usize {
    let extended = interposed.heard(TPM_CC_PCR_EXTEND);
    for answer in &extended {
        assert_eq!(answer.get(6..10), Some(&[0, 0, 0, 0][..]), "{answer:?}");
    }
    extended.len()
}

/// The record defined on a TPM of its own in `directory`, behind a
/// stand-in, under the policy of PCR 7 as it is: the stand-in, the TPM, its
/// parent, and PCR 7.
fn with_the_record(directory: &Path) -> (Emulator, Interposed, Tpm, StorageParent, [u8; 32]) {
    let emulator = machine(directory);
    let (interposed, mut tpm, parent) = behind_a_stand_in(&emulator);
    let pcr_7 = tpm.pcrs(&[7]).expect("PCR 7")[0];
    nv::define(
        &mut tpm,
        &parent,
        NvIndex::Proven,
        &nv::proven_policy(&pcr_7),
    )
    .expect("defined");
    (emulator, interposed, tpm, parent, pcr_7)
}

/// Verifies: REQ-TPM-22, REQ-TPM-6. Technique: fault-injection -- PCR 10
/// extended between the policy's step and the record's write, as the
/// kernel measures a module it loads at the first start (IMA): before the
/// first write, then before every write. Oracle: specification (TPM 2.0
/// Part 1, §19.7.11 and Part 3, `TPM2_PolicyPCR`: a PCR extended while a
/// policy session holds a PCR's step fails the session's command,
/// `TPM_RC_PCR_CHANGED`): the write is asked again in a new session, each
/// walked through the policy anew, and written in the second; measured
/// into at every attempt, it is refused after the 30 a signature is asked
/// in, said with that count and the command, and nothing is written.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_record_s_write_a_pcr_measured_beside_fails_is_asked_again_in_a_new_session() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-measured").expect("a directory");
    let (_emulator, interposed, mut tpm, parent, pcr_7) = with_the_record(directory.path());
    let policy = nv::proven_policy(&pcr_7);
    let pcr_10 = tpm.pcrs(&[10]).expect("PCR 10")[0];
    let mut first = true;
    interposed.measuring(move |code| {
        (code == TPM_CC_NV_WRITE && std::mem::take(&mut first)).then_some(10)
    });
    let _forgotten = interposed.asked(TPM_CC_NV_WRITE);
    nv::proven_written(&mut tpm, &parent, &pcr_7, 5).expect("written in the next session");
    assert_eq!(
        interposed.asked_each([TPM_CC_NV_WRITE, TPM_CC_POLICY_PCR]),
        [2, 2]
    );
    assert_eq!(extended_beside(&interposed), 1);
    assert_ne!(tpm.pcrs(&[10]).expect("PCR 10")[0], pcr_10, "measured");
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(5)
    );
    // Measured into during every session: refused after the bound.
    interposed.measuring(|code| (code == TPM_CC_NV_WRITE).then_some(10));
    let refused = nv::proven_written(&mut tpm, &parent, &pcr_7, 6);
    interposed.measuring(|_| None);
    assert_eq!(
        interposed.asked_each([TPM_CC_NV_WRITE, TPM_CC_POLICY_PCR]),
        [30, 30]
    );
    assert_eq!(extended_beside(&interposed), 31);
    assert_eq!(
        refused,
        Err(Error::Tpm(binding::Error::PcrsChanged("TPM2_NV_Write", 30)))
    );
    assert_eq!(
        refused.map_err(|error| error.to_string()),
        Err(
            "a PCR was measured during each of 30 attempts at TPM2_NV_Write, each in a session \
             of its own; the TPM was too busy to ask"
                .to_owned()
        )
    );
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Written(5),
        "nothing written"
    );
}

/// Verifies: REQ-TPM-22. Technique: fault-injection -- PCR 7 extended
/// between the policy's step and the record's write, as a Secure Boot
/// state changed under it; and the write refused by the TPM's policy check
/// with PCR 7 as it was. Oracle: specification (TPM 2.0 Part 3,
/// `TPM2_PolicyPCR`, and `TPM_RC_POLICY_FAIL` where a session's digest is
/// not the index's policy): the session started anew reads PCR 7 again,
/// and the record's policy, PCR 7 at the value it was defined with,
/// refuses the write -- never made under the new value, and said as PCR 7
/// changed with both values; a refusal while PCR 7 holds as read is the
/// TPM's, said as it is.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_pcr_7_measured_during_the_record_s_write_is_refused_and_never_followed() {
    let directory = atomos_testkit::shallow::directory("tpm-nv-pcr-7").expect("a directory");
    let (_emulator, interposed, mut tpm, parent, pcr_7) = with_the_record(directory.path());
    let policy = nv::proven_policy(&pcr_7);
    // The TPM's own refusal of the write, PCR 7 as it was read: said as
    // the TPM's.
    interposed.answering(|code| (code == TPM_CC_NV_WRITE).then_some(TPM_RC_POLICY_FAIL));
    match nv::proven_written(&mut tpm, &parent, &pcr_7, 5) {
        Err(Error::Tpm(binding::Error::PolicyRefused(said))) => {
            assert!(said.starts_with("TPM2_NV_Write: "), "{said}");
        }
        other => panic!("the TPM's refusal: {other:?}"),
    }
    interposed.answering(|_| None);
    let _forgotten = interposed.asked(TPM_CC_NV_WRITE);
    let mut first = true;
    interposed.measuring(move |code| {
        (code == TPM_CC_NV_WRITE && std::mem::take(&mut first)).then_some(7)
    });
    let refused = nv::proven_written(&mut tpm, &parent, &pcr_7, 5);
    let now = tpm.pcrs(&[7]).expect("PCR 7")[0];
    assert_ne!(now, pcr_7, "measured");
    assert_eq!(
        refused,
        Err(Error::SecureBootChanged {
            index: NvIndex::Proven,
            held: atomos_hexadecimal::encode(pcr_7),
            now: atomos_hexadecimal::encode(now),
        })
    );
    // Asked twice: the first session failed by the measurement, the
    // second, which read PCR 7 anew, refused by the record's policy.
    assert_eq!(
        interposed.asked_each([TPM_CC_NV_WRITE, TPM_CC_POLICY_PCR]),
        [2, 2]
    );
    assert_eq!(extended_beside(&interposed), 1);
    match tpm.nv_write(
        parent.handle(),
        NvIndex::Proven,
        &NvIndex::Proven.name(&policy, false),
        &5_u64.to_be_bytes(),
        &NvWriter::Policy(&nv::proven_by_the_machine()),
    ) {
        Err(binding::Error::PolicyRefused(said)) => {
            assert!(said.starts_with("TPM2_NV_Write: "), "{said}");
        }
        other => panic!("the policy refused: {other:?}"),
    }
    assert_eq!(interposed.asked(TPM_CC_NV_WRITE), 1, "one session, refused");
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::Proven, &policy).expect("read"),
        Held::Unwritten
    );
}

/// Verifies: REQ-BOOT-251, REQ-TPM-22. Requirement: decision 0304 §3 and
/// 0097 as amended -- the machine record's anchor held by the one holder
/// of every anchor: never counted it reads as undefined; begun, the count
/// read recorded beside it; a begin cut before its record is filled at the
/// next reading; raised to the count asked only over a written record; a
/// missing record said by its index. Technique: scenario. Oracle:
/// [`atomos_ledger::anchor::counter`] on the TPM's own answers.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_machine_record_s_anchor_is_held_as_the_ledger_s_by_the_one_holder() {
    use atomos_ledger::anchor::{Asked, Reading};
    use atomos_tpm::anchor::{self, Anchor, Unanchored};
    let directory = atomos_testkit::shallow::directory("tpm-anchor").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    let record = Anchor::MACHINE_RECORD;
    // Neither defined: the counter is said missing.
    assert!(matches!(
        anchor::read(&mut tpm, &parent, record),
        Err(Error::Missing(NvIndex::RecordAnchor))
    ));
    nv::define(&mut tpm, &parent, NvIndex::RecordAnchor, &[]).expect("defined");
    assert_eq!(
        anchor::read(&mut tpm, &parent, record).expect("read"),
        Reading::Undefined
    );
    // A raise asked with no record of the begin: refused, nothing counted.
    let refused = anchor::asked(&mut tpm, &parent, record, Asked::Raise(5))
        .expect_err("no record of the begin");
    assert!(matches!(refused, Unanchored::Unbegun(anchor) if anchor == record));
    assert_eq!(
        refused.to_string(),
        format!(
            "a raise of {} was asked, and {} holds no count: the counter is raised only over the \
             record of its begin",
            NvIndex::RecordAnchor,
            NvIndex::RecordBegun
        )
    );
    // A begin cut before its record: the counter counted, the record not
    // there -- said missing --, then defined and filled at the next read.
    nv::increment(&mut tpm, &parent, Counter::RecordAnchor).expect("counted");
    assert!(matches!(
        anchor::read(&mut tpm, &parent, record),
        Err(Error::Missing(NvIndex::RecordBegun))
    ));
    nv::define(&mut tpm, &parent, NvIndex::RecordBegun, &[]).expect("defined");
    let Reading::Begun(first) = anchor::read(&mut tpm, &parent, record).expect("read") else {
        panic!("a counter under a filled record reads as begun");
    };
    assert_eq!(
        nv::held(&mut tpm, &parent, NvIndex::RecordBegun, &[]).expect("read"),
        Held::Written(first)
    );
    // Raised over it, one count; nothing asked moves nothing.
    anchor::asked(&mut tpm, &parent, record, Asked::Raise(first + 1)).expect("raised");
    anchor::asked(&mut tpm, &parent, record, Asked::Nothing).expect("nothing");
    assert_eq!(
        anchor::read(&mut tpm, &parent, record).expect("read"),
        Reading::Counted(first + 1)
    );
    // The ledger's pair is another: still undefined here.
    assert!(matches!(
        anchor::read(&mut tpm, &parent, Anchor::LEDGER),
        Err(Error::Missing(NvIndex::LedgerAnchor))
    ));
    // Begun again over a record written before: the record takes the
    // count the begin reads, whatever it held.
    let directory = atomos_testkit::shallow::directory("tpm-anchor-begin").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    for index in [NvIndex::RecordAnchor, NvIndex::RecordBegun] {
        nv::define(&mut tpm, &parent, index, &[]).expect("defined");
    }
    nv::write(
        &mut tpm,
        &parent,
        Record::RecordBegun,
        &[],
        &NvWriter::Own,
        3,
    )
    .expect("written");
    anchor::asked(&mut tpm, &parent, record, Asked::Begin).expect("begun");
    let Held::Written(count) =
        nv::held(&mut tpm, &parent, NvIndex::RecordAnchor, &[]).expect("read")
    else {
        panic!("a begun counter reads as written");
    };
    assert_eq!(
        anchor::read(&mut tpm, &parent, record).expect("read"),
        Reading::Begun(count)
    );
}

/// An ESP's partition in memory, which refuses every write where `broken`,
/// and answers one without taking it while `deaf`.
struct Partition {
    bytes: RefCell<Vec<u8>>,
    broken: bool,
    deaf: std::cell::Cell<bool>,
}

impl atomos_fat::medium::Source for Partition {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        let from = usize::try_from(at).map_err(std::io::Error::other)?;
        let held = self.bytes.borrow();
        let span = held
            .get(from..from + bytes.len())
            .ok_or(std::io::ErrorKind::UnexpectedEof)?;
        bytes.copy_from_slice(span);
        Ok(())
    }
}

impl atomos_fat::medium::Medium for Partition {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        if self.broken {
            return Err(std::io::Error::other("the disk refuses"));
        }
        if self.deaf.get() {
            return Ok(());
        }
        let from = usize::try_from(at).map_err(std::io::Error::other)?;
        self.bytes.borrow_mut()[from..from + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        Ok(())
    }
}

/// The length of the ESPs of the writer's test: both rooms and 32
/// mebibytes between.
const ESP_LENGTH: u64 = 40 << 20;

/// The boot set's ESPs of the writer's test, `count` of them, each an empty
/// FAT volume that leaves the record's rooms, as atomos lays every ESP.
fn esps(count: u8, broken: bool) -> Vec<atomos_tpm::record::Esp<Partition>> {
    use atomos_fat::write::{self, Format, Layout};
    let layout = Layout {
        hidden: 2_048,
        sectors: u32::try_from(ESP_LENGTH / 512).expect("a u32"),
        sector: atomos_fat::boot::Sector::Bytes512,
    };
    let format = Format {
        kind: None,
        cluster: None,
        ..Format::ESP
    };
    let laid = write::write(&[], layout, &format)
        .expect("a volume")
        .laid()
        .expect("in memory");
    (1..=count)
        .map(|number| atomos_tpm::record::Esp {
            name: format!("/dev/vd{number}1"),
            medium: Partition {
                bytes: RefCell::new(laid.clone()),
                broken,
                deaf: std::cell::Cell::new(false),
            },
            partition: [number; 16],
            length: ESP_LENGTH,
        })
        .collect()
}

/// The newest copy that counts on `esp` after the vault opens, as a reader
/// chooses it: its generation and its record.
fn counting(
    esp: &atomos_tpm::record::Esp<Partition>,
    key: &atomos_vault::RecordKey,
    reading: atomos_ledger::anchor::Reading,
) -> Option<(u64, atomos_machine_record::record::Record)> {
    use atomos_machine_record::copy::Parsed;
    use atomos_machine_record::region::Region;
    let held = esp.medium.bytes.borrow();
    let copies: Vec<_> = Region::BOTH
        .into_iter()
        .filter_map(|region| {
            let range = region.within(esp.length).ok()?;
            let room =
                &held[usize::try_from(range.start).ok()?..usize::try_from(range.end).ok()?];
            let parsed = Parsed::read(room, esp.partition).ok()?;
            let checksum = atomos_cryptography::digest::content(parsed.message());
            parsed.checked(checksum).ok()
        })
        .collect();
    atomos_machine_record::chosen::trusted(
        &copies,
        |copy| key.holds(copy.message(), copy.tag()).expect("checked"),
        |anchored| atomos_ledger::anchor::behind(anchored, reading),
    )
    .map(|copy| (copy.header().generation, copy.record().clone()))
}

/// Verifies: REQ-BOOT-251, REQ-BOOT-250. Requirement: decision 0304 §3 --
/// the installation begins the record on every ESP and its counter; each
/// write after it changes the newest copy that counts, writes the copy that
/// does not count, else the older, and raises the counter one count; a copy
/// put back from before counts no more; a write that does not begin the
/// record anew refuses where none counts; a write no ESP takes moves no
/// counter. Technique: scenario. Oracle: specification, the reader's own
/// choice (`chosen::trusted` over `anchor::behind`) on the TPM's answers.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_record_is_written_on_every_esp_and_its_counter_follows_each_write() {
    use atomos_ledger::anchor::Reading;
    use atomos_machine_record::entry::{Entry, File};
    use atomos_machine_record::region::Region;
    use atomos_tpm::anchor::{self, Anchor};
    use atomos_tpm::record::{Unwritten, written};
    let directory = atomos_testkit::shallow::directory("tpm-record").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    for index in [NvIndex::RecordAnchor, NvIndex::RecordBegun] {
        nv::define(&mut tpm, &parent, index, &[]).expect("defined");
    }
    let unlock = atomos_vault::UnlockKey::unsealed(&[7; 32]).expect("a key");
    let key = atomos_vault::RecordKey::of(&unlock).expect("derived");
    let boot_set = esps(2, false);
    let seal = |record: &mut atomos_machine_record::record::Record| {
        record.put(Entry::File(File::VaultSeal, b"sealed".to_vec()))
    };
    // The installation's write: begun anew, on both ESPs, the counter begun.
    let first = written((&mut tpm, &parent), &key, &boot_set, true, seal).expect("written");
    assert_eq!((first.generation, first.anchored), (1, Some(0)));
    assert!(
        first
            .esps
            .iter()
            .all(|(_, esp)| matches!(esp, Ok(Region::Reserved)))
    );
    let Reading::Begun(begun) =
        anchor::read(&mut tpm, &parent, Anchor::MACHINE_RECORD).expect("read")
    else {
        panic!("begun by the installation's write");
    };
    let setup: Vec<Vec<u8>> = boot_set
        .iter()
        .map(|esp| esp.medium.bytes.borrow().clone())
        .collect();
    // The next write: what counts changed, into copy B, the counter raised.
    let second = written((&mut tpm, &parent), &key, &boot_set, false, |record| {
        record.put(Entry::File(
            File::MachineId,
            b"0123456789abcdef0123456789abcdef\n".to_vec(),
        ))
    })
    .expect("written");
    assert_eq!((second.generation, second.anchored), (2, Some(begun + 1)));
    assert!(
        second
            .esps
            .iter()
            .all(|(_, esp)| matches!(esp, Ok(Region::Tail)))
    );
    let reading = anchor::read(&mut tpm, &parent, Anchor::MACHINE_RECORD).expect("read");
    assert_eq!(reading, Reading::Counted(begun + 1));
    for esp in &boot_set {
        let (generation, record) = counting(esp, &key, reading).expect("a copy counts");
        assert_eq!(generation, 2);
        assert_eq!(record.file(File::VaultSeal), Some(&b"sealed"[..]));
        assert!(record.file(File::MachineId).is_some());
    }
    // And the one after it: into the older, copy A.
    let third = written((&mut tpm, &parent), &key, &boot_set, false, |_| Ok(())).expect("written");
    assert!(
        third
            .esps
            .iter()
            .all(|(_, esp)| matches!(esp, Ok(Region::Reserved)))
    );
    let reading = anchor::read(&mut tpm, &parent, Anchor::MACHINE_RECORD).expect("read");
    // The installation's copies put back on the first ESP: behind, none
    // counts there, and the second's newest is the third write's.
    *boot_set[0].medium.bytes.borrow_mut() = setup[0].clone();
    assert!(counting(&boot_set[0], &key, reading).is_none());
    assert_eq!(
        counting(&boot_set[1], &key, reading).map(|(generation, _)| generation),
        Some(3)
    );
    // The second ESP's put back as well: none counts on any ESP, and a
    // write that does not begin the record anew refuses.
    *boot_set[1].medium.bytes.borrow_mut() = setup[1].clone();
    assert!(matches!(
        written((&mut tpm, &parent), &key, &boot_set, false, |_| Ok(())),
        Err(Unwritten::NoneCounts)
    ));
    // A boot set whose disks refuse every write: the counter is left.
    let broken = esps(2, true);
    let refused = written((&mut tpm, &parent), &key, &broken, true, seal).expect_err("nowhere");
    assert!(
        matches!(refused, Unwritten::Nowhere(2)),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        anchor::read(&mut tpm, &parent, Anchor::MACHINE_RECORD).expect("read"),
        reading
    );
    assert_eq!(
        refused.to_string(),
        "none of the 2 ESPs took its copy of the machine record: the record's counter is left as \
         it was"
    );
}

/// Verifies: REQ-BOOT-251. Technique: partition (each refusal of a write
/// of the machine record, and of one ESP's copy). Oracle: specification
/// (each says what stopped and what was left as it was).
#[test]
fn every_refusal_of_a_write_of_the_machine_record_is_said() {
    use atomos_machine_record::region::Small;
    use atomos_tpm::record::{Untaken, Unwritten};
    for (refusal, said) in [
        (
            Unwritten::NoneCounts,
            "no copy of the machine record counts on any ESP, and only the installation begins it \
             anew: nothing is written",
        ),
        (
            Unwritten::Last,
            "the machine record's generation is at its last: nothing is written",
        ),
        (
            Unwritten::Untagged("refused".to_owned()),
            "the machine record's tag could not be made: refused",
        ),
        (
            Unwritten::Behind(atomos_ledger::anchor::Behind),
            "the machine record's newest copy that counts: the log is behind its anchor's counter -- put back, cut, or the \
             TPM cleared -- and is anchored again only by a pass that begins it anew",
        ),
    ] {
        assert_eq!(atomos_error::said(&refusal), said);
    }
    // A cause is said once, by its source.
    let missing = atomos_error::said(&Unwritten::Tpm(Error::Missing(NvIndex::RecordAnchor)));
    assert!(
        missing.starts_with("the record's counter could not be read from the TPM: "),
        "{missing}"
    );
    let unmoved = Unwritten::Unanchored(atomos_tpm::anchor::Unanchored::Tpm(Error::Missing(
        NvIndex::RecordBegun,
    )));
    assert!(
        atomos_error::said(&unmoved).starts_with(
            "the record's counter in the TPM was not moved after the copies were written: "
        ),
        "{}",
        atomos_error::said(&unmoved)
    );
    for (untaken, said) in [
        (
            Untaken::Small(Small { bytes: 7, least: 9 }),
            "an ESP of 7 bytes holds no machine record: its two copies and their volume take more \
             than 9 bytes",
        ),
        (
            Untaken::Changed,
            "what it holds after the write is not the copy written",
        ),
        (
            Untaken::Disk(std::io::ErrorKind::UnexpectedEof.into()),
            "it could not be written or read back: unexpected end of file",
        ),
    ] {
        assert_eq!(atomos_error::said(&untaken), said);
    }
}

/// Verifies: REQ-BOOT-251. Requirement: decision 0304 §3 -- a copy is read
/// back before the counter moves, and an ESP whose disk answers a write
/// without taking it is said, while the counter follows the ESP that took
/// its copy. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_disk_that_does_not_take_its_copy_is_said_and_the_others_count() {
    use atomos_machine_record::entry::{Entry, File};
    use atomos_tpm::record::{Untaken, written};
    let directory = atomos_testkit::shallow::directory("tpm-record-deaf").expect("a directory");
    let emulator = machine(directory.path());
    let (mut tpm, parent) = opened(&emulator);
    for index in [NvIndex::RecordAnchor, NvIndex::RecordBegun] {
        nv::define(&mut tpm, &parent, index, &[]).expect("defined");
    }
    let unlock = atomos_vault::UnlockKey::unsealed(&[7; 32]).expect("a key");
    let key = atomos_vault::RecordKey::of(&unlock).expect("derived");
    let seal = |record: &mut atomos_machine_record::record::Record| {
        record.put(Entry::File(File::VaultSeal, b"sealed".to_vec()))
    };
    // A disk that answers a write without taking it: what it holds after
    // is not the copy written -- none where its room was empty, the copy
    // before where it held one --, and the counter follows the ESP that
    // took its copy.
    let boot_set = esps(2, false);
    written((&mut tpm, &parent), &key, &boot_set, true, seal).expect("written");
    boot_set[1].medium.deaf.set(true);
    for _ in 0..2 {
        let deaf =
            written((&mut tpm, &parent), &key, &boot_set, false, |_| Ok(())).expect("written");
        assert!(deaf.esps[0].1.is_ok());
        assert!(
            matches!(deaf.esps[1], (ref name, Err(Untaken::Changed)) if name == "/dev/vd21"),
            "{:?}",
            deaf.esps
        );
    }
    assert!(format!("{:?}", boot_set[1]).starts_with("Esp { name: \"/dev/vd21\""));
}

/// Verifies: REQ-CLUSTER-322, REQ-TPM-22. Requirement: decision 0081 as
/// amended 2026-12-31 -- the sites' agreement member's two indices laid by
/// the one call Setup's stand-in makes on a seat's machine, unwritten; the
/// anchor on the TPM's device as a program holds it ([`OnDevice`]), read
/// and asked through the one holder. Technique: scenario. Oracle: the TPM's own
/// answers.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_seat_s_indices_are_laid_by_one_call_and_its_anchor_held_as_a_program_holds_it() {
    use atomos_ledger::anchor::{Asked, Reading};
    use atomos_tpm::anchor::{Anchor, Holder as _, OnDevice};
    let directory = atomos_testkit::shallow::directory("tpm-seat").expect("a directory");
    let emulator = machine(directory.path());
    let device = Device::Emulator {
        port: emulator.port(),
    };
    nv::seat(device).expect("the seat's indices");
    let (mut tpm, parent) = opened(&emulator);
    for index in NvIndex::SEAT {
        assert_eq!(
            nv::held(&mut tpm, &parent, index, &[]).expect("read"),
            Held::Unwritten,
            "{index}"
        );
    }
    drop(tpm);
    // Laid again: atomos's two left as they are.
    nv::seat(device).expect("left as they are");
    let mut holder = OnDevice {
        device,
        anchor: Anchor::MEMBER,
    };
    assert_eq!(holder.read().expect("read"), Reading::Undefined);
    holder.asked(Asked::Begin).expect("begun");
    assert!(matches!(holder.read().expect("read"), Reading::Begun(_)));
}

/// Verifies: REQ-VAULT-363. Technique: scenario. Oracle: observation, the
/// TPM's own index read back.
///
/// Each store's anchor -- the device vault's, the persons' records' --
/// held as its writer holds it, through [`OnDevice`] on a TPM of the
/// test's own: missing before the one lay, and the store refused; laid
/// never counted; begun by the store's making before its first copy, raised
/// past each copy to the count it carries; the first copy put back behind
/// it, and refused -- the record of the begin written over to the counter's
/// count among it.
/// The count read back from the counter's own index.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn each_store_s_anchor_is_begun_by_its_making_raised_by_each_copy_and_holds_a_copy_put_back() {
    let directory = atomos_testkit::shallow::directory("tpm-stores").expect("a directory");
    let emulator = machine(directory.path());
    let device = Device::Emulator {
        port: emulator.port(),
    };
    for store in [Anchor::DEVICE_VAULT, Anchor::PERSONS] {
        let mut unlaid = OnDevice {
            device,
            anchor: store,
        };
        assert!(matches!(
            atomos_tpm::anchor::taken(&mut unlaid, Some(BEGUN)),
            Err(Unheld::Unanchored(_))
        ));
    }
    nv::lay(device, 1, &Moved::default()).expect("laid");
    for store in [Anchor::DEVICE_VAULT, Anchor::PERSONS] {
        let mut holder = OnDevice {
            device,
            anchor: store,
        };
        assert_eq!(holder.read().expect("read"), Reading::Undefined);
        // The making begins the counter before its first copy, which
        // records one above the begin.
        let first = atomos_tpm::anchor::next(&mut holder, None, None).expect("the making");
        let Reading::Begun(begun) = first.reading else {
            panic!("begun by the making: {first:?}");
        };
        assert_eq!(first.count, begun + 1);
        assert_ne!(first.count, BEGUN);
        atomos_tpm::anchor::raised(&mut holder, first).expect("raised");
        let second =
            atomos_tpm::anchor::next(&mut holder, Some(first.count), None).expect("a copy");
        assert_eq!(second.count, begun + 2);
        atomos_tpm::anchor::raised(&mut holder, second).expect("raised");
        assert_eq!(holder.read().expect("read"), Reading::Counted(begun + 2));
        let (mut tpm, parent) = opened(&emulator);
        assert_eq!(
            nv::held(&mut tpm, &parent, store.counter.index(), &[])
                .expect("held")
                .written(),
            Some(begun + 2)
        );
        // The first copy put back, and the record of the begin written to
        // the counter's count by its own empty authorization, as anyone who
        // reaches the TPM can: behind all the same.
        nv::write(
            &mut tpm,
            &parent,
            store.begun,
            &[],
            &NvWriter::Own,
            begun + 2,
        )
        .expect("the record written over");
        drop(tpm);
        assert_eq!(holder.read().expect("read"), Reading::Begun(begun + 2));
        assert!(matches!(
            atomos_tpm::anchor::taken(&mut holder, Some(first.count)),
            Err(Unheld::Behind { .. })
        ));
    }
    // The ledger's anchor, laid beside them: asked nothing, nothing is
    // done; a raise before any begin is refused; a begin cut off before its
    // record is recorded by the next read.
    let mut ledger = OnDevice {
        device,
        anchor: Anchor::LEDGER,
    };
    ledger.asked(Asked::Nothing).expect("nothing asked");
    let (mut tpm, parent) = opened(&emulator);
    atomos_tpm::anchor::asked(&mut tpm, &parent, Anchor::LEDGER, Asked::Nothing)
        .expect("nothing asked");
    let refused = atomos_tpm::anchor::asked(&mut tpm, &parent, Anchor::LEDGER, Asked::Raise(5));
    assert!(matches!(refused, Err(Unanchored::Unbegun(_))));
    atomos_tpm::anchor::begun(&mut tpm, &parent, Anchor::LEDGER).expect("counted");
    drop(tpm);
    assert!(matches!(ledger.read().expect("read"), Reading::Begun(_)));
    let (mut tpm, parent) = opened(&emulator);
    let mut written = |index| {
        nv::held(&mut tpm, &parent, index, &[])
            .expect("held")
            .written()
    };
    let counted = written(Anchor::LEDGER.counter.index());
    assert!(counted.is_some());
    assert_eq!(written(Anchor::LEDGER.begun.index()), counted);
}

/// Verifies: REQ-TPM-22, REQ-VAULT-363. Requirement: decision 0094 as
/// amended 2026-12-31 and the coordinator's answer (d) to
/// 03-ledgergeneration -- the first start of an installation lays the
/// indices once, by the one lay; a first-start mark laid again beside a
/// store that holds a record lays nothing over what the TPM holds, and
/// where the TPM was cleared lays the indices anew and never begins the
/// store's anchor: the store is refused. Technique: state transition --
/// laid, a store made and copied, laid again, the TPM cleared and laid
/// again, a begin's record taken away. Oracle: the TPM's own reading of
/// each index, and the store's holder.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_first_start_lays_once_and_a_mark_laid_again_beside_a_store_refuses_it() {
    let directory = atomos_testkit::shallow::directory("tpm-first").expect("a directory");
    let emulator = machine(directory.path());
    let device = Device::Emulator {
        port: emulator.port(),
    };
    let first = nv::first_start(device, 5, &Moved::default()).expect("laid");
    assert!(
        matches!(first, nv::FirstStart::Laid { provisioned, finished: false } if provisioned.minimum >= 5),
        "{first:?}"
    );
    // A store made, and copied once: anchored at its second count.
    let mut holder = OnDevice {
        device,
        anchor: Anchor::PERSONS,
    };
    let made = atomos_tpm::anchor::next(&mut holder, None, None).expect("the making");
    atomos_tpm::anchor::raised(&mut holder, made).expect("begun");
    let copy = atomos_tpm::anchor::next(&mut holder, Some(made.count), None).expect("a copy");
    atomos_tpm::anchor::raised(&mut holder, copy).expect("raised");
    // The mark laid again: nothing laid over what the TPM holds, and the
    // store taken as it was.
    assert_eq!(
        nv::first_start(device, 9, &Moved::default()).expect("asked"),
        nv::FirstStart::Found(NvIndex::ALL[0])
    );
    assert_eq!(
        atomos_tpm::anchor::taken(&mut holder, Some(copy.count)).expect("taken"),
        Reading::Counted(copy.count)
    );
    // The TPM cleared, its storage parent made again, and the mark laid
    // again: the indices laid anew, the store's anchor never begun by it,
    // and the store refused.
    emulator.tool("tpm2_clear", &[]);
    emulator.with_parent("ecc256:aes128cfb", directory.path());
    let again = nv::first_start(device, 5, &Moved::default()).expect("laid anew");
    assert!(
        matches!(
            again,
            nv::FirstStart::Laid {
                finished: false,
                ..
            }
        ),
        "{again:?}"
    );
    assert_eq!(holder.read().expect("read"), Reading::Undefined);
    for refused in [
        atomos_tpm::anchor::taken(&mut holder, Some(copy.count)).map(|_| ()),
        atomos_tpm::anchor::next(&mut holder, Some(copy.count), None).map(|_| ()),
    ] {
        assert!(
            matches!(
                refused,
                Err(Unheld::Behind {
                    reading: Reading::Undefined,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
    assert_eq!(holder.read().expect("read"), Reading::Undefined);
    // A counter begun whose record of the begin was taken away: no reading,
    // the record missing.
    let mut vault = OnDevice {
        device,
        anchor: Anchor::DEVICE_VAULT,
    };
    vault.asked(Asked::Begin).expect("begun");
    let record = format!("{:#x}", Anchor::DEVICE_VAULT.begun.index().handle());
    emulator.tool("tpm2_nvundefine", &[&record, "-C", "o"]);
    assert!(
        matches!(vault.read(), Err(Error::Missing(index)) if index == Anchor::DEVICE_VAULT.begun.index()),
        "{:?}",
        vault.read()
    );
}

/// Verifies: REQ-VAULT-363. Requirement: the coordinator's ruling 2 on
/// review2 of 03-ledgergeneration, decision 1 (2027-01-01) -- a new
/// installation on the same TPM, whose first start finds the earlier
/// installation's anchors, lays nothing over them, and each store it makes
/// anew is behind its anchor's counter and refused by the name its holder
/// gives a store behind, until installing renews the anchors under the
/// TPM's owner authorization (REQ-VAULT-374, 06-tpmownerauth, which turns
/// this test). Technique: scenario -- an installation laid, its device
/// vault and persons' records made and written, a second installation's
/// first start and its makings. Oracle: the TPM's own reading of each
/// anchor, and the stores' holder.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_new_installation_over_the_anchors_of_one_before_is_refused_as_behind() {
    let directory = atomos_testkit::shallow::directory("tpm-anew").expect("a directory");
    let emulator = machine(directory.path());
    let device = Device::Emulator {
        port: emulator.port(),
    };
    let first = nv::first_start(device, 5, &Moved::default()).expect("laid");
    assert!(
        matches!(
            first,
            nv::FirstStart::Laid {
                finished: false,
                ..
            }
        ),
        "{first:?}"
    );
    // The earlier installation: each store made and written once.
    let mut counted = Vec::new();
    for anchor in [Anchor::DEVICE_VAULT, Anchor::PERSONS] {
        let mut holder = OnDevice { device, anchor };
        let made = atomos_tpm::anchor::next(&mut holder, None, None).expect("the making");
        atomos_tpm::anchor::raised(&mut holder, made).expect("begun");
        let copy = atomos_tpm::anchor::next(&mut holder, Some(made.count), None).expect("a copy");
        atomos_tpm::anchor::raised(&mut holder, copy).expect("raised");
        counted.push((anchor, copy.count));
    }
    // The new installation's first start: the anchors found, nothing laid
    // over them.
    assert_eq!(
        nv::first_start(device, 5, &Moved::default()).expect("asked"),
        nv::FirstStart::Found(NvIndex::ALL[0])
    );
    // Each store it makes anew, with no count of its own: behind the
    // counter the earlier installation counted, refused, and nothing
    // begun or raised by it.
    for (anchor, count) in counted {
        let mut holder = OnDevice { device, anchor };
        let made = atomos_tpm::anchor::next(&mut holder, None, None);
        assert!(
            matches!(
                made,
                Err(Unheld::Behind {
                    anchored: None,
                    reading: Reading::Counted(reading),
                }) if reading == count
            ),
            "{made:?}"
        );
        assert_eq!(holder.read().expect("read"), Reading::Counted(count));
    }
}

/// Verifies: REQ-TPM-22. Requirement: decision 0094 as amended 2026-12-31
/// -- a first start that finds every index of atomos's there finishes a
/// lay cut off after its definitions, the record of the proven version
/// unwritten under this start's PCR 7, and lays nothing where that record
/// is another program's. Technique: partition -- a TPM whose indices a
/// cut-off lay defined, and one whose proven record another program
/// defined; fault-injection -- the proven record's reading refused as the
/// lay is judged cut off. Oracle: the TPM's own reading of each index.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_first_start_finishes_a_lay_cut_off_and_lays_nothing_over_another_program_s_index() {
    // Every index there, the proven record another program's: no lay of
    // atomos's cut off, an installation's indices found.
    let foreign = atomos_testkit::shallow::directory("tpm-first").expect("a directory");
    let other = machine(foreign.path());
    let (mut tpm, parent) = opened(&other);
    for index in NvIndex::ALL {
        if index == NvIndex::Proven {
            let handle = format!("{:#x}", index.handle());
            other.tool(
                "tpm2_nvdefine",
                &[
                    &handle,
                    "-C",
                    "o",
                    "-s",
                    "8",
                    "-a",
                    "ownerwrite|ownerread|authread|authwrite",
                ],
            );
        } else {
            let policy = policy_of(&mut tpm, index);
            nv::define(&mut tpm, &parent, index, &policy).expect("defined");
        }
    }
    drop(tpm);
    assert_eq!(
        nv::first_start(
            Device::Emulator { port: other.port() },
            5,
            &Moved::default(),
        )
        .expect("asked"),
        nv::FirstStart::Found(NvIndex::ALL[0])
    );
    // A lay cut off after its definitions, the record never written: the
    // next first start finishes it.
    let cut = atomos_testkit::shallow::directory("tpm-first").expect("a directory");
    let cut_off = machine(cut.path());
    let (mut tpm, parent) = opened(&cut_off);
    for index in NvIndex::ALL {
        let policy = policy_of(&mut tpm, index);
        nv::define(&mut tpm, &parent, index, &policy).expect("defined");
    }
    drop(tpm);
    // The proven record's reading refused as the lay is judged cut off:
    // the TPM's refusal, and nothing laid.
    let interposed = Interposed::before(&cut_off);
    let stand_in = Device::Emulator {
        port: interposed.port(),
    };
    let mut tpm = Tpm::open(stand_in).expect("the TPM answers");
    tpm.nv_found(NvIndex::Minimum)
        .expect("read")
        .expect("found");
    drop(tpm);
    let each = interposed.asked(TPM_CC_NV_READ_PUBLIC);
    let mut read = 0;
    interposed.answering(move |code| {
        read += usize::from(code == TPM_CC_NV_READ_PUBLIC);
        (code == TPM_CC_NV_READ_PUBLIC && read == each * NvIndex::ALL.len() + 1)
            .then_some(TPM_RC_FAILURE)
    });
    let refused = nv::first_start(stand_in, 5, &Moved::default());
    assert!(
        matches!(
            refused,
            Err(Error::Tpm(binding::Error::Refused {
                command: "TPM2_NV_ReadPublic",
                ..
            }))
        ),
        "{refused:?}"
    );
    drop(interposed);
    let finished = nv::first_start(
        Device::Emulator {
            port: cut_off.port(),
        },
        5,
        &Moved::default(),
    )
    .expect("finished");
    assert!(
        matches!(finished, nv::FirstStart::Laid { provisioned, finished: true } if provisioned.proven == 5),
        "{finished:?}"
    );
}
