// SPDX-License-Identifier: Apache-2.0

//! The seal's root on a software TPM, through atomos's own binding
//! (decision 0065 as amended 2027-01-01; REQ-TPM-38): the attack line's
//! plays -- sealrootattack's `gate2` form with `PolicyNvWritten(NO)`, its
//! verdicts in `sealrootattack-runall.log` -- made again with every digest
//! from the one reckoner, `atomos_cryptography::tpm_policy::root`, and the
//! TPM as their oracle. The indices are defined as the seal defines them
//! (`NvIndex::SEAL`), their policies worked out for a machine of the test's
//! own keys, the approvals signed by ECDSA P-256 keys made for the run. The
//! plays that need the minimum in the seal's form -- T07, T11 and the heal's
//! H01-H09 -- are 00-floorwriter's and 00-floorseal's, which define it so.

use std::collections::BTreeMap;

use atomos_cryptography::tpm::{
    self as binding, Device, NvData, NvWriter, Sealing, Signed, Step, Tpm,
};
use atomos_cryptography::tpm::{KeyPair, attribute};
use atomos_cryptography::tpm_policy::nv::NvIndex;
use atomos_cryptography::tpm_policy::root::{
    Approval, Branch, CheckingKey, Delegation, Epoch, EpochRaise, FIRST, FLOOR, Held, Machine,
    Reading, Record, Removal, Rewrite, Writers,
};
use atomos_cryptography::tpm_policy::{
    NV_INCREMENT, NV_WRITE, Operand, Operation, Pcr, UNSEAL, approval, authorise_nv, cp_hash,
    nv_increment_hash, nv_write_hash, pcr,
};
use atomos_testkit::tpm::{
    ApprovingKey, Emulator, Interposed, TPM_CC_NV_READ_PUBLIC, TPM_CC_NV_WRITE,
    TPM_CC_START_AUTH_SESSION,
};
use atomos_tpm::{nv, parent};

/// The machine's base b, a constant of its signed statement: the gate is
/// closed at b + 1.
const BASE: u64 = 3;

/// What the vault holds, sealed to the state.
const SECRET: &[u8] = b"vault-secret-1";

/// A key made for the run, and its public half as the reckoner reads it.
struct Key {
    /// The private half, which signs.
    approving: ApprovingKey,
    /// The public half.
    checking: CheckingKey,
}

impl Key {
    /// A key made in `directory` under `name`.
    fn made(directory: &std::path::Path, name: &str) -> Self {
        let approving = ApprovingKey::made(directory, name);
        let checking = CheckingKey::read(approving.public()).expect("a key of P-256");
        Self {
            approving,
            checking,
        }
    }
}

/// The keys of a machine's seal: the project's top key's TPM form W, the
/// bundle's one-time key `S_r`, Setup's `S_s`, the authorising keys A0 and
/// its successor A1, and the image signers K1, K2 and K3.
struct Keys {
    /// W.
    writer: Key,
    /// `S_r`.
    first: Key,
    /// `S_s`.
    setup: Key,
    /// A0.
    authority: Key,
    /// A1.
    successor: Key,
    /// K1.
    signer: Key,
    /// K2.
    next: Key,
    /// K3.
    third: Key,
}

/// One of [`Keys`].
#[derive(Debug, Clone, Copy)]
enum Who {
    /// W.
    Writer,
    /// `S_r`.
    First,
    /// `S_s`.
    Setup,
    /// A0.
    Authority,
    /// A1.
    Successor,
    /// K1.
    Signer,
    /// K2.
    Next,
    /// K3.
    Third,
}

impl Keys {
    /// The key `who` names.
    fn of(&self, who: Who) -> &Key {
        match who {
            Who::Writer => &self.writer,
            Who::First => &self.first,
            Who::Setup => &self.setup,
            Who::Authority => &self.authority,
            Who::Successor => &self.successor,
            Who::Signer => &self.signer,
            Who::Next => &self.next,
            Who::Third => &self.third,
        }
    }
}

/// A machine whose TPM the test holds: the TPM opened as a program opens
/// it, through a stand-in that keeps the commands as the wire carries them,
/// the seal's indices defined under the machine's policies, and the vault
/// sealed to the state.
struct Play {
    /// The TPM.
    tpm: Tpm,
    /// The stand-in between the TPM and the emulator.
    interposed: Interposed,
    /// The storage parent's handle.
    parent: u32,
    /// The vault, sealed to the state.
    vault: KeyPair,
    /// The seal's constants.
    machine: Machine,
    /// The keys.
    keys: Keys,
    /// The emulator, ended after the TPM is let go of.
    emulator: Emulator,
    /// The test's directory.
    directory: atomos_testkit::shallow::Directory,
}

impl Play {
    /// A TPM of the test's own with PCR 7 measured, the seal's four indices
    /// defined under their policies, and the vault sealed to the state.
    fn defined() -> Self {
        let directory = atomos_testkit::shallow::directory("tpm-seal").expect("a directory");
        let emulator = Emulator::started(directory.path());
        emulator.with_parent("ecc256:aes128cfb", directory.path());
        emulator.extend(7, b"secure boot, with the project's db");
        let interposed = Interposed::before(&emulator);
        let mut tpm = Tpm::open(Device::Emulator {
            port: interposed.port(),
        })
        .expect("the TPM answers");
        let parent = parent::take(&mut tpm).expect("a parent").handle();
        let made = |name| Key::made(directory.path(), name);
        let keys = Keys {
            writer: made("writer"),
            first: made("first"),
            setup: made("setup"),
            authority: made("authority"),
            successor: made("successor"),
            signer: made("signer"),
            next: made("next"),
            third: made("third"),
        };
        let machine =
            Machine::new(&keys.writer.checking, &keys.first.checking, BASE).expect("a base");
        for index in NvIndex::SEAL {
            let policy = machine
                .policy(index, &keys.setup.checking)
                .expect("of the seal");
            tpm.nv_define(parent, index, &policy).expect("defined");
        }
        let state = machine
            .name(NvIndex::State, &keys.setup.checking, true)
            .expect("of the seal");
        let vault = tpm
            .seal(
                parent,
                &Sealing {
                    attributes: attribute::FIXED_TPM
                        | attribute::FIXED_PARENT
                        | attribute::NO_DA
                        | attribute::ADMIN_WITH_POLICY,
                    policy: authorise_nv(&state),
                },
                SECRET,
                None,
            )
            .expect("sealed");
        Self {
            tpm,
            interposed,
            parent,
            vault,
            machine,
            keys,
            emulator,
            directory,
        }
    }

    /// Setup as 06-setupseals orders it: the gate's first count, the root's
    /// first write naming A0, the state's first write, the signer epoch's
    /// at 1 -- each asserted as it goes -- and the gate closed past the
    /// base.
    fn set_up() -> Self {
        let mut play = Self::defined();
        play.first_gate_count().expect("the gate's first count");
        play.first_root().expect("the root's first write");
        play.first_state().expect("the state's first write");
        play.first_epoch(1).expect("the epoch's first write");
        play.gate_closed(1);
        play
    }

    /// The Name of the seal's `index` on this machine, written where
    /// `written` says.
    fn name(&self, index: NvIndex, written: bool) -> [u8; 34] {
        self.machine
            .name(index, &self.keys.setup.checking, written)
            .expect("of the seal")
    }

    /// The branches of `index`'s write policy, the `PolicyOR` a session
    /// ends in.
    fn branches(&self, index: NvIndex) -> Vec<[u8; 32]> {
        match self.machine.writers(index, &self.keys.setup.checking) {
            Writers::Branches(branches) => branches.iter().map(Branch::digest).collect(),
            Writers::Table => panic!("{index} is of the seal"),
        }
    }

    /// `approved` under `reference`, signed by `who`, as a step.
    fn signed(&self, who: Who, approved: [u8; 32], reference: &[u8]) -> Step {
        let key = self.keys.of(who);
        let (r, s) = key
            .approving
            .signed(&approval(&approved, reference), self.directory.path());
        Step::Signed(Signed {
            approved,
            reference: reference.to_vec(),
            signer: key.checking.clone(),
            r,
            s,
        })
    }

    /// `approval` signed by `who`, as a step.
    fn by(&self, who: Who, approval: Approval) -> Step {
        self.signed(who, approval.approved(), approval.reference())
    }

    /// `PolicyNV` over the seal's written `index`.
    fn compared(
        &self,
        index: NvIndex,
        operand: Operand,
        offset: u16,
        operation: Operation,
    ) -> Step {
        Step::Nv {
            index,
            name: self.name(index, true),
            operand,
            offset,
            operation,
        }
    }

    /// The gate still below the base plus one.
    fn gate_open(&self) -> Step {
        self.compared(NvIndex::Gate, Operand::count(BASE + 1), 0, Operation::Below)
    }

    /// `PolicyAuthorizeNV` over the written root.
    fn through_the_root(&self) -> Step {
        Step::AuthoriseNv {
            index: NvIndex::Root,
            name: self.name(NvIndex::Root, true),
        }
    }

    /// `data` -- the seal's, open -- written into `index`, named as
    /// `written` says, under `steps`.
    fn write(
        &mut self,
        index: NvIndex,
        written: bool,
        data: &[u8],
        steps: &[Step],
    ) -> Result<(), binding::Error> {
        let name = self.name(index, written);
        self.tpm.nv_write(
            self.parent,
            index,
            &name,
            NvData::Open(data),
            &NvWriter::Policy(steps),
        )
    }

    /// The gate, named as `written` says, counted once under `steps`.
    fn count(&mut self, written: bool, steps: &[Step]) -> Result<(), binding::Error> {
        let name = self.name(NvIndex::Gate, written);
        self.tpm
            .nv_increment_by(self.parent, NvIndex::Gate, &name, &NvWriter::Policy(steps))
    }

    /// What the seal's written `index` holds.
    fn read(&mut self, index: NvIndex) -> Vec<u8> {
        let name = self.name(index, true);
        self.tpm
            .nv_read(self.parent, index, &name)
            .expect("read by its own authorization")
    }

    /// The gate's count.
    fn gate(&mut self) -> u64 {
        let name = self.name(NvIndex::Gate, true);
        self.tpm
            .nv_count(self.parent, NvIndex::Gate, &name)
            .expect("counted")
    }

    /// The root's content Setup writes: A0 named, at generation 0.
    fn setup_root(&self) -> Held {
        Held::naming(&self.keys.authority.checking, 0)
    }

    /// PCR 7 as it is now.
    fn secure_boot_now(&mut self) -> [u8; 32] {
        self.tpm.pcrs(&[7]).expect("PCR 7")[0]
    }

    /// The state's content for PCR 7 as it is now, at `generation`.
    fn state_now(&mut self, generation: u64) -> Held {
        let value = self.secure_boot_now();
        self.machine.state_at(value, generation)
    }

    /// `S_r`'s first count of the gate.
    fn first_gate_count_steps(&self) -> Vec<Step> {
        vec![
            Step::CpHash(nv_increment_hash(&self.name(NvIndex::Gate, false))),
            self.by(Who::First, self.machine.first_gate_count()),
            Step::CommandCode(NV_INCREMENT),
        ]
    }

    /// [`Self::first_gate_count_steps`] played.
    fn first_gate_count(&mut self) -> Result<(), binding::Error> {
        let steps = self.first_gate_count_steps();
        self.count(false, &steps)
    }

    /// `S_r`'s first write into the root of the content naming `authority`
    /// at generation 0, and that content.
    fn first_root_steps(&self, authority: Who) -> (Held, Vec<Step>) {
        let checking = &self.keys.of(authority).checking;
        let content = Held::naming(checking, 0);
        let steps = vec![
            Step::CpHash(nv_write_hash(
                &self.name(NvIndex::Root, false),
                &content.bytes(),
                0,
            )),
            self.by(Who::First, self.machine.first_root(checking, 0)),
            self.gate_open(),
            Step::NvWritten(false),
            Step::CommandCode(NV_WRITE),
            Step::Or(self.branches(NvIndex::Root)),
        ];
        (content, steps)
    }

    /// [`Self::first_root_steps`] of Setup's content, A0 named, played.
    fn first_root(&mut self) -> Result<(), binding::Error> {
        let (content, steps) = self.first_root_steps(Who::Authority);
        self.write(NvIndex::Root, false, &content.bytes(), &steps)
    }

    /// `S_s`'s first write into the state of PCR 7 at `secure_boot`, at
    /// generation 0, and that content.
    fn first_state_steps(&self, secure_boot: [u8; 32]) -> (Held, Vec<Step>) {
        let content = self.machine.state_at(secure_boot, 0);
        let steps = vec![
            Step::CpHash(nv_write_hash(
                &self.name(NvIndex::State, false),
                &content.bytes(),
                0,
            )),
            self.by(
                Who::Setup,
                self.machine
                    .first_state(&self.keys.setup.checking, secure_boot, 0),
            ),
            Step::NvWritten(false),
            Step::CommandCode(NV_WRITE),
            Step::Or(self.branches(NvIndex::State)),
        ];
        (content, steps)
    }

    /// [`Self::first_state_steps`] for PCR 7 as it is now, played.
    fn first_state(&mut self) -> Result<(), binding::Error> {
        let value = self.secure_boot_now();
        let (content, steps) = self.first_state_steps(value);
        self.write(NvIndex::State, false, &content.bytes(), &steps)
    }

    /// A0's first write of the signer epoch at `epoch`.
    fn first_epoch_steps(&self, epoch: u64) -> Vec<Step> {
        vec![
            self.gate_open(),
            Step::CpHash(nv_write_hash(
                &self.name(NvIndex::SignerEpoch, false),
                &epoch.to_be_bytes(),
                0,
            )),
            self.by(Who::Authority, self.machine.first_epoch(Epoch::held(epoch))),
            self.through_the_root(),
            Step::CommandCode(NV_WRITE),
        ]
    }

    /// [`Self::first_epoch_steps`] played.
    fn first_epoch(&mut self, epoch: u64) -> Result<(), binding::Error> {
        let steps = self.first_epoch_steps(epoch);
        self.write(NvIndex::SignerEpoch, false, &epoch.to_be_bytes(), &steps)
    }

    /// `S_r`'s closing count of the gate, the epoch written at `epoch`.
    fn gate_closed_steps(&self, epoch: u64) -> Vec<Step> {
        vec![
            self.compared(
                NvIndex::SignerEpoch,
                Operand::count(epoch),
                0,
                Operation::Equal,
            ),
            self.gate_open(),
            Step::CpHash(nv_increment_hash(&self.name(NvIndex::Gate, true))),
            self.by(Who::First, self.machine.gate_closed(Epoch::held(epoch))),
            Step::CommandCode(NV_INCREMENT),
        ]
    }

    /// The gate counted by [`Self::gate_closed_steps`] until it is past the
    /// base, the one approval used for each count; a count past it refused.
    fn gate_closed(&mut self, epoch: u64) {
        let steps = self.gate_closed_steps(epoch);
        while self.gate() <= BASE {
            self.count(true, &steps).expect("a count below the base");
        }
        assert_eq!(self.gate(), BASE + 1);
        refused_as(
            self.count(true, &steps),
            Refusal::Policy("TPM2_PolicyNV", 0x126),
        );
    }

    /// The opening of the vault by `signer`'s approval of the empty image
    /// policy under [`FLOOR`], its delegation at `at` signed by `approver`:
    /// the signer's approval, the epoch, the use, the delegation, the root,
    /// PCR 7, the state.
    fn opening(&self, signer: Who, at: u64, approver: Who) -> Vec<Step> {
        let delegation = Delegation::at(&self.keys.of(signer).checking, Epoch::held(at));
        let mut steps = self.delegated(signer, at);
        steps.extend([
            self.by(approver, self.machine.delegated_by(&delegation)),
            self.through_the_root(),
            Step::Pcrs(vec![7]),
            Step::AuthoriseNv {
                index: NvIndex::State,
                name: self.name(NvIndex::State, true),
            },
        ]);
        steps
    }

    /// The opening's first half: `signer`'s approval, the epoch at `at`,
    /// `TPM2_Unseal`, the `PolicyOR` of the delegation's uses.
    fn delegated(&self, signer: Who, at: u64) -> Vec<Step> {
        let delegation = Delegation::at(&self.keys.of(signer).checking, Epoch::held(at));
        vec![
            self.signed(signer, [0; 32], FLOOR),
            self.compared(
                NvIndex::SignerEpoch,
                Operand::count(at),
                0,
                Operation::Equal,
            ),
            Step::CommandCode(UNSEAL),
            Step::Or(self.machine.uses(&delegation).to_vec()),
        ]
    }

    /// The vault opened under `steps`.
    fn opens(&mut self, steps: &[Step]) -> Result<Vec<u8>, binding::Error> {
        self.tpm
            .unseal(self.parent, &self.vault, steps, None)
            .map(|secret| secret.expose_secret().to_vec())
    }

    /// `approver`'s raise of the epoch from `from`, answering `removal`.
    fn raise_steps(&self, from: u64, removal: Removal, approver: Who) -> Vec<Step> {
        let raise = EpochRaise::of(Epoch::held(from), removal).expect("a raise");
        vec![
            self.compared(
                NvIndex::SignerEpoch,
                Operand::count(from),
                0,
                Operation::Equal,
            ),
            Step::CpHash(nv_write_hash(
                &self.name(NvIndex::SignerEpoch, true),
                &raise.to().value().to_be_bytes(),
                0,
            )),
            self.by(approver, self.machine.raised(&raise)),
            self.through_the_root(),
            Step::CommandCode(NV_WRITE),
        ]
    }

    /// The two terms comparing the written `index` with `present`.
    fn holding(&self, index: NvIndex, present: &Held) -> [Step; 2] {
        let bytes = present.bytes();
        [
            self.compared(
                index,
                Operand::new(&bytes[..32]).expect("32 bytes"),
                0,
                Operation::Equal,
            ),
            self.compared(
                index,
                Operand::new(&bytes[32..]).expect("10 bytes"),
                32,
                Operation::Equal,
            ),
        ]
    }

    /// W's compare-and-swap of the root from `present` to the content
    /// naming `authority`, and that content, one generation further.
    fn replacement(&self, present: &Held, authority: Who) -> (Vec<Step>, Held) {
        let checking = &self.keys.of(authority).checking;
        let new = Held::naming(checking, present.generation() + 1);
        let mut steps = self.holding(NvIndex::Root, present).to_vec();
        steps.extend([
            Step::CpHash(nv_write_hash(
                &self.name(NvIndex::Root, true),
                &new.bytes(),
                0,
            )),
            self.by(
                Who::Writer,
                self.machine
                    .root_replaced(present, checking)
                    .expect("below the last"),
            ),
            Step::CommandCode(NV_WRITE),
            Step::Or(self.branches(NvIndex::Root)),
        ]);
        (steps, new)
    }

    /// `approver`'s compare-and-swap of the state from `present` to PCR 7
    /// at `secure_boot`, one generation further -- a rewrite within its
    /// authority --, and that content.
    fn rewrite(&self, present: &Held, secure_boot: [u8; 32], approver: Who) -> (Held, Vec<Step>) {
        let new = self.machine.state_at(secure_boot, present.generation() + 1);
        let mut steps = self.holding(NvIndex::State, present).to_vec();
        steps.extend([
            Step::CpHash(nv_write_hash(
                &self.name(NvIndex::State, true),
                &new.bytes(),
                0,
            )),
            self.by(
                approver,
                self.machine
                    .state_rewritten(
                        &self.keys.setup.checking,
                        present,
                        Rewrite::Following(secure_boot),
                    )
                    .expect("below the last"),
            ),
            self.through_the_root(),
            Step::CommandCode(NV_WRITE),
            Step::Or(self.branches(NvIndex::State)),
        ]);
        (new, steps)
    }

    /// The approval of a first write of `content` into `index`, worked out
    /// here over the Name `written` says: over the unwritten Name, the
    /// typed approval's form ([`Machine::first_root`],
    /// [`Machine::first_state`]); over the written, or of a content no typed
    /// approval names, what a leaked one-time key signs.
    fn first_write_approved(&self, index: NvIndex, content: &Held, written: bool) -> [u8; 32] {
        cp_hash(
            &[0; 32],
            &nv_write_hash(&self.name(index, written), &content.bytes(), 0),
        )
    }

    /// `key`'s first write of `content` into `index`, its approval
    /// [`Self::first_write_approved`] over the Name `written` says.
    fn first_write_by(&self, key: Who, index: NvIndex, content: &Held, written: bool) -> Vec<Step> {
        let hashed = nv_write_hash(&self.name(index, written), &content.bytes(), 0);
        let mut steps = vec![
            Step::CpHash(hashed),
            self.signed(
                key,
                self.first_write_approved(index, content, written),
                FIRST,
            ),
        ];
        if index == NvIndex::Root {
            steps.push(self.gate_open());
        }
        steps.extend([
            Step::NvWritten(false),
            Step::CommandCode(NV_WRITE),
            Step::Or(self.branches(index)),
        ]);
        steps
    }
}

/// The content of PCR 7 at `value` alone, at generation 0 -- no root
/// before it: what no typed approval names and a leaked one-time key may
/// sign (T05d, G04), read from its bytes as a chip would hold it.
fn pcr_7_alone(value: [u8; 32]) -> Held {
    let policy = pcr(&[0; 32], &BTreeMap::from([(Pcr::SECURE_BOOT, value)]));
    let mut bytes = [0u8; 42];
    bytes[..2].copy_from_slice(&0x000b_u16.to_be_bytes());
    bytes[2..34].copy_from_slice(&policy);
    Held::read(&bytes).expect("a SHA-256 policy and its generation")
}

/// How a play expects the TPM to refuse: the command and its response
/// code, as the play's log names them -- a policy's refusal, or the
/// command's.
#[derive(Debug, Clone, Copy)]
enum Refusal {
    /// [`binding::Error::PolicyRefused`].
    Policy(&'static str, u32),
    /// [`binding::Error::Refused`].
    Command(&'static str, u32),
}

/// `answered` refused as `refusal` says, or a panic naming what came.
fn refused_as<T: std::fmt::Debug>(answered: Result<T, binding::Error>, refusal: Refusal) {
    let (why, command, code) = match (answered, refusal) {
        (Err(binding::Error::PolicyRefused(why)), Refusal::Policy(command, code)) => {
            (why, command, code)
        }
        (Err(binding::Error::Refused { command, answer }), Refusal::Command(expected, code))
            if command == expected =>
        {
            (answer, expected, code)
        }
        (answered, _) => panic!("{refusal:?} expected: {answered:?}"),
    };
    let coded = format!("the code {code}");
    let at = why
        .find(&coded)
        .unwrap_or_else(|| panic!("{refusal:?} expected: {why}"));
    assert!(
        !why[at + coded.len()..].starts_with(|next: char| next.is_ascii_digit()),
        "{refusal:?} expected: {why}"
    );
    if let Refusal::Policy(..) = refusal {
        assert!(why.starts_with(&format!("{command}: ")), "{why}");
    }
}

/// Verifies: REQ-TPM-38. Technique: scenario. Oracle: reference (swtpm;
/// the plays "design" and "nvwritten": Setup's steps, and T04, T05 and
/// T05d each refused with `0x99D` as runall.log names it -- T04 already by
/// its cpHash, which names the root unwritten; T05 and T05d, their cpHash
/// over the written Name, by `PolicyNvWritten(NO)` -- each with its
/// positive control: the same form over the unwritten Name is the typed
/// approval, with which Setup's own write passes). Setup writes each of
/// the seal's indices once, the TPM names each as the reckoner does, and
/// no one-time key writes a written index again.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn setup_writes_the_seal_once_and_a_one_time_key_never_writes_again() {
    let mut play = Play::defined();
    // The Names the TPM gives the indices defined are the reckoner's.
    for index in NvIndex::SEAL {
        let found = play.tpm.nv_found(index).expect("read").expect("defined");
        assert_eq!(found.name, play.name(index, false), "{index}");
    }
    play.first_gate_count().expect("the gate's first count");
    assert_eq!(play.gate(), 1);
    let root = play.setup_root();
    // The positive controls: the form T05 and T05d sign, over the
    // unwritten Name, is the typed approval, and writes.
    assert_eq!(
        play.first_write_approved(NvIndex::Root, &root, false),
        play.machine
            .first_root(&play.keys.authority.checking, 0)
            .approved()
    );
    let root_steps = play.first_write_by(Who::First, NvIndex::Root, &root, false);
    play.write(NvIndex::Root, false, &root.bytes(), &root_steps)
        .expect("the root's first write");
    let value = play.secure_boot_now();
    let state = play.state_now(0);
    assert_eq!(
        play.first_write_approved(NvIndex::State, &state, false),
        play.machine
            .first_state(&play.keys.setup.checking, value, 0)
            .approved()
    );
    assert_eq!(
        Held::read(&play.read(NvIndex::Root)).expect("a content"),
        root
    );
    let state_steps = play.first_write_by(Who::Setup, NvIndex::State, &state, false);
    play.write(NvIndex::State, false, &state.bytes(), &state_steps)
        .expect("the state's first write");
    play.first_epoch(1).expect("the epoch's first write");
    assert_eq!(play.read(NvIndex::SignerEpoch), 1u64.to_be_bytes());
    for index in [NvIndex::Root, NvIndex::State, NvIndex::SignerEpoch] {
        let found = play.tpm.nv_found(index).expect("read").expect("defined");
        assert_eq!(found.name, play.name(index, true), "{index}");
    }
    // T04: S_r's first write replayed on the written root: its cpHash
    // names the root unwritten.
    refused_as(
        play.write(NvIndex::Root, true, &root.bytes(), &root_steps),
        Refusal::Policy("TPM2_NV_Write", 0x99d),
    );
    // T05: a leaked S_r signs a first write of the written root, its
    // cpHash right: PolicyNvWritten(NO) alone refuses it.
    let other = Held::naming(&play.keys.signer.checking, 0);
    let steps = play.first_write_by(Who::First, NvIndex::Root, &other, true);
    refused_as(
        play.write(NvIndex::Root, true, &other.bytes(), &steps),
        Refusal::Policy("TPM2_NV_Write", 0x99d),
    );
    // T05d: a leaked S_s writes the written state := PCR 7 alone.
    let alone = pcr_7_alone(value);
    let steps = play.first_write_by(Who::Setup, NvIndex::State, &alone, true);
    refused_as(
        play.write(NvIndex::State, true, &alone.bytes(), &steps),
        Refusal::Policy("TPM2_NV_Write", 0x99d),
    );
    // The gate closed past the base, the same approval for each count,
    // and a count past it refused.
    play.gate_closed(1);
    assert_eq!(
        Held::read(&play.read(NvIndex::Root)).expect("a content"),
        root
    );
}

/// Verifies: REQ-TPM-38. Technique: scenario. Oracle: reference (swtpm;
/// T03 -- the signer's approval of the empty image policy; T01's, with
/// the floor term, is 00-floorseal's --, T02a -- `0x1C4` at
/// `PolicyCommandCode` --, T02b and the play T07's
/// form on the signer epoch and the state -- `0x99D` --, and the PCR 7
/// form of 05-dbxappend's ruling (b)). An admitted signer at the epoch
/// opens the vault, and its session writes nothing; an approval for one
/// index writes no other; a changed Secure Boot state opens nothing until
/// the authority rewrites the state.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_admitted_signer_opens_and_writes_nothing() {
    let mut play = Play::set_up();
    let (signer, authority) = (Who::Signer, Who::Authority);
    // T03.
    let steps = play.opening(signer, 1, authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    // T02a: the use chain to the root, then the write's command.
    let mut chain = play.delegated(signer, 1);
    chain.extend([
        play.by(
            authority,
            play.machine
                .delegated_by(&Delegation::at(&play.keys.signer.checking, Epoch::held(1))),
        ),
        play.through_the_root(),
    ]);
    let mut commanded = chain.clone();
    commanded.push(Step::CommandCode(NV_WRITE));
    refused_as(
        play.write(NvIndex::SignerEpoch, true, &2u64.to_be_bytes(), &commanded),
        Refusal::Policy("TPM2_PolicyCommandCode", 0x1c4),
    );
    // T02b: the use chain to the root, then the write.
    refused_as(
        play.write(NvIndex::SignerEpoch, true, &2u64.to_be_bytes(), &chain),
        Refusal::Policy("TPM2_NV_Write", 0x99d),
    );
    // T07's form: the authority's raise of the epoch used on the state,
    // whose authority branch is the epoch's digest; its cpHash names the
    // epoch.
    let raise = play.raise_steps(1, Removal::Signer, authority);
    let mut on_the_state = raise.clone();
    on_the_state.push(Step::Or(play.branches(NvIndex::State)));
    refused_as(
        play.write(NvIndex::State, true, &2u64.to_be_bytes(), &on_the_state),
        Refusal::Policy("TPM2_NV_Write", 0x99d),
    );
    assert_eq!(play.read(NvIndex::SignerEpoch), 1u64.to_be_bytes());
    // The Secure Boot state changed: nothing opens through the state until
    // the authority rewrites it.
    let present = play.state_now(0);
    play.emulator.extend(7, b"a dbx entry");
    let steps = play.opening(signer, 1, authority);
    let refused = play
        .opens(&steps)
        .expect_err("the state names the old PCR 7");
    assert!(
        matches!(&refused, binding::Error::PolicyRefused(why) if why.starts_with("TPM2_PolicyAuthorizeNV: ")),
        "{refused:?}"
    );
    let value = play.secure_boot_now();
    let (rewritten, steps) = play.rewrite(&present, value, authority);
    assert_eq!(rewritten, play.state_now(1));
    play.write(NvIndex::State, true, &rewritten.bytes(), &steps)
        .expect("the state rewritten");
    let steps = play.opening(signer, 1, authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
}

/// Verifies: REQ-TPM-38. Technique: state-transition over (epoch 1, 2, 3)
/// x (the signer removed, removed by a person's departure). Oracle:
/// reference (swtpm; T06a-T06d: the removed signer refused at `PolicyNV`,
/// `0x126`, the raise replayed refused the same). A raise by one closes
/// every delegation at the epoch before, whichever removal it answers.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_removal_or_a_departure_closes_the_removed_signer() {
    let mut play = Play::set_up();
    let (signer, next, authority) = (Who::Signer, Who::Next, Who::Authority);
    // T06a: the raise for a signer's removal.
    let raise = play.raise_steps(1, Removal::Signer, authority);
    play.write(NvIndex::SignerEpoch, true, &2u64.to_be_bytes(), &raise)
        .expect("raised");
    // T06b: the removed signer at epoch 1.
    let steps = play.opening(signer, 1, authority);
    refused_as(play.opens(&steps), Refusal::Policy("TPM2_PolicyNV", 0x126));
    // T06c: the new signer at epoch 2.
    let steps = play.opening(next, 2, authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    // T06d: the raise replayed.
    refused_as(
        play.write(NvIndex::SignerEpoch, true, &2u64.to_be_bytes(), &raise),
        Refusal::Policy("TPM2_PolicyNV", 0x126),
    );
    // A person's departure: the same raise, one epoch further; a new
    // signer admitted at the new epoch, every earlier delegation closed.
    let departure = play.raise_steps(2, Removal::Departure, authority);
    play.write(NvIndex::SignerEpoch, true, &3u64.to_be_bytes(), &departure)
        .expect("raised");
    for (closed, at) in [(next, 2), (signer, 1)] {
        let steps = play.opening(closed, at, authority);
        refused_as(play.opens(&steps), Refusal::Policy("TPM2_PolicyNV", 0x126));
    }
    let steps = play.opening(Who::Third, 3, authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    assert_eq!(play.read(NvIndex::SignerEpoch), 3u64.to_be_bytes());
}

/// Verifies: REQ-TPM-38. Technique: state-transition over (root naming A0,
/// A1, A0 again) x (epoch 1, 2) x (the authority's delegation, its raise).
/// Oracle: reference (swtpm; T08a-T08d: the former authority's delegation
/// and its raise refused at `PolicyAuthorizeNV`, `0x84`; the replacement
/// replayed refused at its first `PolicyNV`, `0x126`; T09: W writes the
/// root whatever it holds). One write of the root replaces the authority,
/// and nothing is sealed again.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_replaced_root_closes_the_former_authority() {
    let mut play = Play::set_up();
    let (signer, authority, successor) = (Who::Signer, Who::Authority, Who::Successor);
    let present = play.setup_root();
    // T08a.
    let (replacement, replaced) = play.replacement(&present, successor);
    play.write(NvIndex::Root, true, &replaced.bytes(), &replacement)
        .expect("replaced");
    assert_eq!(
        Held::read(&play.read(NvIndex::Root)).expect("a content"),
        replaced
    );
    // T08b: the former authority's delegation.
    let steps = play.opening(signer, 1, authority);
    refused_as(
        play.opens(&steps),
        Refusal::Policy("TPM2_PolicyAuthorizeNV", 0x84),
    );
    // T08c: the successor's.
    let steps = play.opening(signer, 1, successor);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    // The former authority raises nothing any more; the successor raises
    // the epoch, and what it admits at the new one opens, at the old one
    // not.
    let former = play.raise_steps(1, Removal::Signer, authority);
    refused_as(
        play.write(NvIndex::SignerEpoch, true, &2u64.to_be_bytes(), &former),
        Refusal::Policy("TPM2_PolicyAuthorizeNV", 0x84),
    );
    let raise = play.raise_steps(1, Removal::Signer, successor);
    play.write(NvIndex::SignerEpoch, true, &2u64.to_be_bytes(), &raise)
        .expect("raised by the successor");
    let steps = play.opening(Who::Next, 2, successor);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    let steps = play.opening(signer, 1, successor);
    refused_as(play.opens(&steps), Refusal::Policy("TPM2_PolicyNV", 0x126));
    // T08d: the replacement replayed.
    refused_as(
        play.write(NvIndex::Root, true, &replaced.bytes(), &replacement),
        Refusal::Policy("TPM2_PolicyNV", 0x126),
    );
    // T09: W writes the root whatever it holds, back to A0.
    let (back, again) = play.replacement(&replaced, authority);
    play.write(NvIndex::Root, true, &again.bytes(), &back)
        .expect("replaced");
    let steps = play.opening(Who::Next, 2, authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    let steps = play.opening(Who::Next, 2, successor);
    refused_as(
        play.opens(&steps),
        Refusal::Policy("TPM2_PolicyAuthorizeNV", 0x84),
    );
    assert_eq!(again.generation(), 2);
}

/// Verifies: REQ-TPM-38. Technique: scenario. Oracle: reference (swtpm;
/// gate2's G01-G07: each replay and each fresh first write refused at the
/// gate's `PolicyNV`, `0x126`; G04, the state outside the gate, the named
/// residual, passes). On a TPM whose owner stays open, an index taken away
/// and defined again takes no first write once the gate is closed.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_closed_gate_ends_every_first_write_on_a_tpm_whose_owner_stays_open() {
    let mut play = Play::defined();
    let gate_steps = play.first_gate_count_steps();
    play.count(false, &gate_steps)
        .expect("the gate's first count");
    let (root, root_steps) = play.first_root_steps(Who::Authority);
    play.write(NvIndex::Root, false, &root.bytes(), &root_steps)
        .expect("the root's first write");
    play.first_state().expect("the state's first write");
    let epoch_steps = play.first_epoch_steps(1);
    play.write(
        NvIndex::SignerEpoch,
        false,
        &1u64.to_be_bytes(),
        &epoch_steps,
    )
    .expect("the epoch's first write");
    play.gate_closed(1);
    // G01: the installed image opens.
    let steps = play.opening(Who::Signer, 1, Who::Authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
    // G02: the root taken away and defined again, Setup's write replayed.
    let taken = |play: &mut Play, index: NvIndex| {
        let name = play.name(index, true);
        play.tpm
            .nv_undefine(play.parent, index, &name)
            .expect("taken away by the open owner");
        let policy = play
            .machine
            .policy(index, &play.keys.setup.checking)
            .expect("of the seal");
        play.tpm
            .nv_define(play.parent, index, &policy)
            .expect("defined again");
    };
    taken(&mut play, NvIndex::Root);
    refused_as(
        play.write(NvIndex::Root, false, &root.bytes(), &root_steps),
        Refusal::Policy("TPM2_PolicyNV", 0x126),
    );
    // G03: a leaked S_r signs a fresh first write of the redefined root.
    let (other, fresh) = play.first_root_steps(Who::Next);
    refused_as(
        play.write(NvIndex::Root, false, &other.bytes(), &fresh),
        Refusal::Policy("TPM2_PolicyNV", 0x126),
    );
    // G05: the epoch taken away and defined again, Setup's write replayed.
    taken(&mut play, NvIndex::SignerEpoch);
    refused_as(
        play.write(
            NvIndex::SignerEpoch,
            false,
            &1u64.to_be_bytes(),
            &epoch_steps,
        ),
        Refusal::Policy("TPM2_PolicyNV", 0x126),
    );
    // G04, the named residual: a leaked S_s writes a redefined state.
    taken(&mut play, NvIndex::State);
    let value = play.secure_boot_now();
    let alone = pcr_7_alone(value);
    let steps = play.first_write_by(Who::Setup, NvIndex::State, &alone, false);
    play.write(NvIndex::State, false, &alone.bytes(), &steps)
        .expect("outside the gate: the residual G04");
    // G06: the gate taken away and defined again: its first count holds,
    // and a counter defined again starts past every count the TPM gave.
    taken(&mut play, NvIndex::Gate);
    play.count(false, &gate_steps)
        .expect("the gate's first count");
    assert!(play.gate() > BASE + 1);
    // G07: then Setup's root write replayed.
    refused_as(
        play.write(NvIndex::Root, false, &root.bytes(), &root_steps),
        Refusal::Policy("TPM2_PolicyNV", 0x126),
    );
}

/// Verifies: REQ-TPM-38. Technique: scenario. Oracle: reference (swtpm;
/// gate2-order's G09, O01's form: the closing approval played before
/// the epoch is written refused at `PolicyNV`, `0x14A`, the epoch never
/// written). Nobody closes the gate before Setup's first writes stand.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_gate_closes_only_after_the_epoch_is_written() {
    let mut play = Play::defined();
    play.first_gate_count().expect("the gate's first count");
    // The closing approval as published, walked against the epoch as the
    // TPM holds it: defined, never written.
    let mut steps = play.gate_closed_steps(1);
    steps[0] = Step::Nv {
        index: NvIndex::SignerEpoch,
        name: play.name(NvIndex::SignerEpoch, false),
        operand: Operand::count(1),
        offset: 0,
        operation: Operation::Equal,
    };
    refused_as(
        play.count(true, &steps),
        Refusal::Command("TPM2_PolicyNV", 0x14a),
    );
    assert_eq!(play.gate(), 1);
    // The order Setup keeps: the root, the state, the epoch, then the close.
    play.first_root().expect("the root's first write");
    play.first_state().expect("the state's first write");
    play.first_epoch(1).expect("the epoch's first write");
    play.gate_closed(1);
}

/// Verifies: REQ-TPM-38. Technique: partition -- the chip as Setup left
/// it, read by a record of another one-time key, its root taken away and
/// defined again. Oracle:
/// reference (swtpm; sealrootattack SRA-6 (b)). Setup again reads each of
/// the seal's indices by its own empty authorization and adopts the chip
/// only as the machine's record names it, naming each index that differs;
/// the minimum, which 00-floorwriter defines as the seal names it, reads
/// as none here and is named.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn setup_again_reads_the_seal_by_its_own_authorization_and_names_what_differs() {
    let mut play = Play::set_up();
    let storage = parent::take(&mut play.tpm).expect("a parent");
    let record = Record {
        setup: play.keys.setup.checking.clone(),
        root: play.setup_root(),
        epoch: Epoch::held(1),
        state: play.state_now(0),
        minimum: 0,
        gate: BASE + 1,
    };
    let reading = nv::sealed(&mut play.tpm, &storage, &play.machine, &record).expect("read");
    assert_eq!(
        reading,
        Reading {
            root: Some(record.root),
            epoch: Some(record.epoch),
            state: Some(record.state),
            minimum: None,
            gate: Some(BASE + 1),
        }
    );
    assert_eq!(
        record
            .adopts(&reading)
            .map_err(|differing| differing.indices),
        Err(vec![NvIndex::Minimum])
    );
    // A record naming another one-time key names another state: the
    // chip's is none to it, and the adoption names the state.
    let foreign = Record {
        setup: play.keys.third.checking.clone(),
        ..record.clone()
    };
    let reading_by = nv::sealed(&mut play.tpm, &storage, &play.machine, &foreign).expect("read");
    assert_eq!(reading_by.state, None);
    assert_eq!(reading_by.root, reading.root);
    assert_eq!(
        foreign
            .adopts(&reading_by)
            .map_err(|differing| differing.indices),
        Err(vec![NvIndex::Minimum, NvIndex::State])
    );
    // The root taken away and defined again: never written, it reads as
    // none, and the adoption names it.
    let name = play.name(NvIndex::Root, true);
    play.tpm
        .nv_undefine(play.parent, NvIndex::Root, &name)
        .expect("taken away by the open owner");
    let policy = play
        .machine
        .policy(NvIndex::Root, &play.keys.setup.checking)
        .expect("of the seal");
    play.tpm
        .nv_define(play.parent, NvIndex::Root, &policy)
        .expect("defined again");
    let reading = nv::sealed(&mut play.tpm, &storage, &play.machine, &record).expect("read");
    assert_eq!(reading.root, None);
    assert_eq!(
        record
            .adopts(&reading)
            .map_err(|differing| differing.indices),
        Err(vec![NvIndex::Minimum, NvIndex::Root])
    );
}

/// Whether `command`, as the wire carried it, holds `bytes` in the clear.
fn carries(command: &[u8], bytes: &[u8]) -> bool {
    command.windows(bytes.len()).any(|window| window == bytes)
}

/// `TPM2_ReadPublic`, the first command of an act on a kept parent.
const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;

/// Verifies: REQ-TPM-38. Technique: decision-table. Oracle: reference (the
/// commands as the wire between the binding and swtpm carried them, kept
/// by the stand-in; TPM 2.0 Part 1, §18.7 and §21). A secret crosses to the
/// TPM encrypted, or not at all: under the root's first-write approval,
/// which binds the parameters (`PolicyCpHash`), it is refused before
/// anything is asked of the TPM; the same bytes typed open are written,
/// and the wire carries them as they are -- the breaker: what the check
/// sees where a secret were let through; a secret written by the index's
/// own authorization crosses encrypted, and the index holds it.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_secret_never_crosses_to_the_tpm_in_the_clear() {
    let mut play = Play::defined();
    play.first_gate_count().expect("the gate's first count");
    let root = play.setup_root();
    let content = root.bytes();
    let steps = play.first_write_by(Who::First, NvIndex::Root, &root, false);
    let name = play.name(NvIndex::Root, false);
    // Every command an NV write can begin with: the parent's and the
    // index's public areas read, a session started, the write.
    let codes = [
        TPM_CC_READ_PUBLIC,
        TPM_CC_NV_READ_PUBLIC,
        TPM_CC_START_AUTH_SESSION,
        TPM_CC_NV_WRITE,
    ];
    let _forgotten = play.interposed.asked_each(codes);
    let refused = play.tpm.nv_write(
        play.parent,
        NvIndex::Root,
        &name,
        NvData::Secret(&content),
        &NvWriter::Policy(&steps),
    );
    assert!(
        matches!(&refused, Err(binding::Error::Unfit(said)) if said.contains("in the clear")),
        "{refused:?}"
    );
    assert_eq!(
        play.interposed.asked_each(codes),
        [0, 0, 0, 0],
        "nothing asked of the TPM"
    );
    let found = play.tpm.nv_found(NvIndex::Root).expect("read");
    assert_eq!(
        found.map(|found| found.name),
        Some(name.to_vec()),
        "never written"
    );
    // The breaker: the same bytes, open, cross as they are.
    let before = play.interposed.said(TPM_CC_NV_WRITE).len();
    play.write(NvIndex::Root, false, &content, &steps)
        .expect("the root's first write");
    let said = play.interposed.said(TPM_CC_NV_WRITE);
    assert_eq!(said.len(), before + 1);
    assert!(
        carries(&said[before], &NvIndex::Root.handle().to_be_bytes()),
        "the root's write"
    );
    assert!(carries(&said[before], &content), "{:02x?}", said[before]);
    // A secret by the index's own authorization: encrypted on the wire,
    // and held.
    let secret = *b"k3y-0f-8";
    let own = NvIndex::AnchorBegun;
    play.tpm.nv_define(play.parent, own, &[]).expect("defined");
    let before = play.interposed.said(TPM_CC_NV_WRITE).len();
    play.tpm
        .nv_write(
            play.parent,
            own,
            &own.name(&[], false),
            NvData::Secret(&secret),
            &NvWriter::Own,
        )
        .expect("written");
    let said = play.interposed.said(TPM_CC_NV_WRITE);
    assert_eq!(said.len(), before + 1);
    assert!(
        carries(&said[before], &own.handle().to_be_bytes()),
        "the own index's write"
    );
    assert!(!carries(&said[before], &secret), "{:02x?}", said[before]);
    assert_eq!(
        play.tpm
            .nv_read(play.parent, own, &own.name(&[], true))
            .expect("read"),
        secret
    );
}

/// `answered` refused as a policy's refusal at `command`, whatever its code.
fn policy_refused_at(answered: &Result<(), binding::Error>, command: &str) {
    assert!(
        matches!(answered, Err(binding::Error::PolicyRefused(why))
            if why.starts_with(&format!("{command}: "))),
        "refused at {command}: {answered:?}"
    );
}

/// Verifies: REQ-TPM-38. Technique: partition -- the first root write's
/// steps with its approval forged, with `PolicyNvWritten` asked both ways,
/// with a second parameter hash; then as they are. Oracle: reference
/// (swtpm; TPM 2.0 Part 3, §20.1 `TPM2_VerifySignature`, §23.20
/// `TPM2_PolicyNvWritten`, §23.13 `TPM2_PolicyCpHash`). An approval `S_r`
/// never signed -- `S_s`'s signature under `S_r`'s name -- is refused as
/// the TPM checks it; a session that asks the index written and unwritten,
/// or binds two sets of parameters, is refused at the second; and the root
/// is written only by the steps as they are.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_forged_or_contradictory_step_is_refused_at_its_own_command() {
    let mut play = Play::defined();
    play.first_gate_count().expect("the gate's first count");
    let (root, steps) = play.first_root_steps(Who::Authority);
    let Step::Signed(honest) = &steps[1] else {
        panic!("the approval second: {:?}", steps[1]);
    };
    let Step::Signed(by_setup) = play.signed(Who::Setup, honest.approved, &honest.reference) else {
        panic!("a signed step");
    };
    let mut forged = steps.clone();
    forged[1] = Step::Signed(Signed {
        signer: honest.signer.clone(),
        ..by_setup
    });
    policy_refused_at(
        &play.write(NvIndex::Root, false, &root.bytes(), &forged),
        "TPM2_VerifySignature",
    );
    let mut both = steps.clone();
    both.insert(4, Step::NvWritten(true));
    policy_refused_at(
        &play.write(NvIndex::Root, false, &root.bytes(), &both),
        "TPM2_PolicyNvWritten",
    );
    let mut twice = steps.clone();
    twice.insert(1, Step::CpHash([9; 32]));
    let refused = play.write(NvIndex::Root, false, &root.bytes(), &twice);
    assert!(
        matches!(&refused, Err(binding::Error::Refused { command, .. })
            if *command == "TPM2_PolicyCpHash"),
        "{refused:?}"
    );
    let found = play.tpm.nv_found(NvIndex::Root).expect("read");
    assert_eq!(
        found.map(|found| found.name),
        Some(play.name(NvIndex::Root, false).to_vec()),
        "never written"
    );
    play.write(NvIndex::Root, false, &root.bytes(), &steps)
        .expect("the root's first write");
    assert_eq!(
        Held::read(&play.read(NvIndex::Root)).expect("a content"),
        root
    );
}

/// `TPM_RC_AUTH_UNAVAILABLE` (TPM 2.0 Part 2, §6.6.3), as swtpm answers
/// it: the index's own authorization value asked for by an HMAC session,
/// which an index without `AUTHWRITE` makes available to no write (Part 1,
/// §19.7) -- refused before any check of the write itself.
const AUTH_UNAVAILABLE: u32 = 0x12f;

/// Verifies: REQ-TPM-38. Technique: partition -- each of the seal's
/// written indices, written or counted by its own authorization value.
/// Oracle: reference (swtpm, `0x12F`; TPM 2.0 Part 1, §19.7: an index's
/// own authorization value writes it only with `AUTHWRITE`; review 2's
/// finding 3, Do 2's "the booted system's own write of the index is
/// refused").
/// Nothing a booted system holds, root included, writes the root, the
/// state or the signer epoch, or counts the gate, and each holds what Setup
/// wrote.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_booted_system_s_own_write_of_each_index_is_refused() {
    let mut play = Play::set_up();
    let value = play.secure_boot_now();
    for (index, data) in [
        (
            NvIndex::Root,
            Held::naming(&play.keys.successor.checking, 1)
                .bytes()
                .to_vec(),
        ),
        (NvIndex::State, pcr_7_alone(value).bytes().to_vec()),
        (NvIndex::SignerEpoch, 2u64.to_be_bytes().to_vec()),
    ] {
        let before = play.read(index);
        let name = play.name(index, true);
        refused_as(
            play.tpm.nv_write(
                play.parent,
                index,
                &name,
                NvData::Open(&data),
                &NvWriter::Own,
            ),
            Refusal::Command("TPM2_NV_Write", AUTH_UNAVAILABLE),
        );
        assert_eq!(play.read(index), before, "{index}");
    }
    let counted = play.gate();
    let name = play.name(NvIndex::Gate, true);
    refused_as(
        play.tpm.nv_increment(play.parent, NvIndex::Gate, &name),
        Refusal::Command("TPM2_NV_Increment", AUTH_UNAVAILABLE),
    );
    assert_eq!(play.gate(), counted);
    // The vault still opens as Setup left it.
    let steps = play.opening(Who::Signer, 1, Who::Authority);
    assert_eq!(play.opens(&steps).expect("opened"), SECRET);
}
