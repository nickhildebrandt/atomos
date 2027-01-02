// SPDX-License-Identifier: Apache-2.0

//! The seal's root held to TPM 2.0 Part 3 without a TPM: known answers
//! worked out apart, the class of the one-time branches, the acts as a
//! chip's two immediate checks take them, and properties. The plays on a
//! TPM through atomos's own binding are `atomos-tpm`'s `tests/seal.rs`.

use std::collections::BTreeMap;

use proptest::prelude::*;

use super::super::nv::{NvIndex, attribute};
use super::super::{
    NV_INCREMENT, NV_WRITE, Operand, Operation, Pcr, SIGN, UNSEAL, authorise, authorise_nv,
    command_code, cp_hash, nv, nv_write_hash, nv_written, or, pcr,
};
use super::{
    AREA, AUTHORITY, Branch, CheckingKey, Delegation, Differing, Epoch, EpochRaise, Error, FIRST,
    FLOOR, GATE, Held, MINIMUM, Machine, Reading, Record, Removal, Rewrite, Use, WRITER, Writers,
    authorised_by,
};
use crate::public_key::{Curve, ecc_subject_public_key_info};

/// Five points of NIST P-256, each `openssl ecparam -name prime256v1
/// -genkey` once, their private halves thrown away: x, then y.
const POINTS: [&str; 5] = [
    "e98fdd8b273e45bccabba3ffeb924f6c172ba1abef7f4dc16e2a3f61007330cd\
     8d894870101941ff0f1a63551b9ce4aa98c672dc93e639d048bf89ea4c40a185",
    "a5ca807a62337ca199227c00519323b04670f5f2b95f75ff618394bcc9373397\
     a99d1cbe6e1ac5fdf5c8157f7763895ebbd8282a98ec5686f0e6b0282c749ec0",
    "79e3294df92a1ce8053c7b6baf77a7efdd9cfdbe9f214038e11c5115f1172fdb\
     ed02f6bd5c0f23d1c22ac2a00abc4c56545ced4ce99eee3cf84f036ad28657cd",
    "1b1cae028520fe6c4aa236439f29b2c00d03b16e32a8c8d212a2845131b32817\
     7ea1645c5ed093e281fad0179a784661cc5acf1be37e5b290d83aee7e115aef6",
    "11b81407c2f26c1cbb5143dc84d4c81b66a7dd9563750c9bf135c24e8c439b0e\
     990202663cedd74d5d8cf3eeb094a0de63388dca31ea29f1782874ce585ba636",
];

/// The key of the `n`th of [`POINTS`], read as its public half is handed.
fn key(n: usize) -> CheckingKey {
    let point: [u8; 64] = atomos_hexadecimal::decode(POINTS[n]).expect("a point");
    let (x, y) = point.split_at(32);
    let public = ecc_subject_public_key_info(Curve::P256, x, y).expect("on P-256");
    CheckingKey::read(&public).expect("a key of P-256")
}

/// The project's top key's TPM form, W.
fn writer() -> CheckingKey {
    key(0)
}

/// The bundle's one-time key, `S_r`.
fn first() -> CheckingKey {
    key(1)
}

/// Setup's one-time key, `S_s`.
fn setup() -> CheckingKey {
    key(2)
}

/// An image signer, K.
fn signer() -> CheckingKey {
    key(3)
}

/// A machine's authorising key, A(m).
fn authority() -> CheckingKey {
    key(4)
}

/// The machine of the known answers: W, `S_r`, the base 3.
fn machine() -> Machine {
    Machine::new(&writer(), &first(), 3).expect("a base below the last")
}

/// `digest` in hexadecimal.
fn hex(digest: impl AsRef<[u8]>) -> String {
    atomos_hexadecimal::encode(digest)
}

/// The Name of the seal's `index` on [`machine`], written where `written`
/// says.
fn named(index: NvIndex, written: bool) -> [u8; 34] {
    machine()
        .name(index, &setup(), written)
        .expect("one of the seal's")
}

/// Verifies: REQ-TPM-38. Technique: known answer. Oracle: specification
/// (TPM 2.0 Part 2, §12.2.4 `TPMT_PUBLIC` and §12.2.3.6 `TPMS_ECC_PARMS`,
/// Part 1, §16), worked out by a script of its own -- Python's hashlib
/// over the fields written out -- not by this code: ECC, SHA-256,
/// `decrypt|sign|userWithAuth`, no policy, no symmetric algorithm, no
/// scheme, P-256, no key derivation, the point.
#[test]
fn a_checking_key_is_named_by_its_public_area_as_the_tpm_loads_it() {
    let key = writer();
    let area = key.public_area();
    assert_eq!(area.len(), usize::from(AREA));
    assert_eq!(area.len(), 86);
    // As TPM2_LoadExternal takes it: a TPM2B_PUBLIC.
    assert_eq!(key.loaded(), [[0x00, 0x56].as_slice(), &area].concat());
    assert_eq!(
        area[..22],
        [
            0x00, 0x23, 0x00, 0x0b, 0x00, 0x06, 0x00, 0x40, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10,
            0x00, 0x03, 0x00, 0x10, 0x00, 0x20, 0xe9, 0x8f
        ]
    );
    assert_eq!(
        hex(key.name()),
        "000bc1540b3a32aed6d6c7f2fa1afe2170157be8a1439a7f70510b7d8d3501db2873"
    );
    assert_ne!(key.name(), first().name());
}

/// Verifies: REQ-TPM-38. Technique: boundary -- a point whose x begins with
/// a nought byte. Oracle: specification (TPM 2.0 Part 2, §11.2.5.2: each
/// coordinate a `TPM2B` of the curve's size; the point once
/// `openssl ecparam -name prime256v1 -genkey`, its private half thrown
/// away), its Name worked out by a script of its own.
#[test]
fn a_coordinate_keeps_its_leading_nought_in_the_key_s_name() {
    let point: [u8; 64] = atomos_hexadecimal::decode(
        "0056f4406c14d020d9bc6871faedbacd4baffcf22daed45df3d653a1eea01c91\
         19ff5286aee3a2dccdebe4d085d653b1ae53e758bba2fad2b6b68577c302970c",
    )
    .expect("a point");
    let (x, y) = point.split_at(32);
    let key = CheckingKey::read(&ecc_subject_public_key_info(Curve::P256, x, y).expect("on P-256"))
        .expect("a key of P-256");
    let area = key.public_area();
    assert_eq!(area.len(), 86);
    assert_eq!(area[18..21], [0x00, 0x20, 0x00]);
    assert_eq!(area[20..52], *x);
    assert_eq!(
        hex(key.name()),
        "000bcec69a9be2ab855fdf3619a0739f7e42e7b01a37f1776e749ded486cf5aba7ed"
    );
}

/// Verifies: REQ-TPM-38. Technique: error guessing. Oracle: specification
/// (the TPM checks an approval of the root by ECDSA over P-256 alone:
/// sealrootdesign §3.1).
#[test]
fn a_key_of_another_curve_or_no_key_is_refused() {
    let p384 = ecc_subject_public_key_info(
        Curve::P384,
        &atomos_hexadecimal::decode::<[u8; 48]>(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
             5502f25dbf55296c3a545e3872760ab7",
        )
        .expect("x"),
        &atomos_hexadecimal::decode::<[u8; 48]>(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
             0a60b1ce1d7e819d7a431d7c90ea0e5f",
        )
        .expect("y"),
    )
    .expect("P-384's generator");
    for public in [p384.as_slice(), b"", b"no key"] {
        assert_eq!(CheckingKey::read(public), Err(Error::Key));
    }
    assert_eq!(
        atomos_error::said(&Error::Key),
        "the key is no NIST P-256 public key: the TPM checks an approval of the seal's root by \
         ECDSA on P-256 alone"
    );
}

/// Verifies: REQ-TPM-38. Technique: known answer. Oracle: specification
/// (sealrootdesign §3.2 with sealrootattack §4: the root's branches, W's
/// and `S_r`'s gated first write; the state's, the authority's and `S_s`'s
/// ungated; the minimum's, the authority's count and `S_r`'s gated first;
/// the plays laid the same on swtpm and held each Name to
/// `TPM2_NV_ReadPublic`'s, runall.log "Root reported Name equals
/// computed"), worked out by a script of its own.
#[test]
fn the_seal_s_policies_and_names_are_the_known_answers_worked_out_apart() {
    let machine = machine();
    let setup = setup();
    let policy = |index| hex(machine.policy(index, &setup).expect("of the seal"));
    assert_eq!(
        policy(NvIndex::Root),
        "0ee51c868e0b391993c9d7eb716baac0ba44210bfd2c0f35b0108fa589b948a6"
    );
    assert_eq!(
        hex(named(NvIndex::Root, true)),
        "000bf3910c08116f3bc4ee044b4bc200d7a2c8bf631aa894d52025798a12554f8884"
    );
    assert_eq!(
        policy(NvIndex::State),
        "e2a2b5963d531caa73601fb24fcecdf4ba1ae020b56bf10d45c2dad2f519374c"
    );
    assert_eq!(
        policy(NvIndex::Minimum),
        "171b223ce1aa570fda159583953b33f6c8ff77cc41e429b2c4001d1034ee2d43"
    );
    assert_eq!(
        hex(machine.secure_boot([7; 32])),
        "63a71611276b5714b2574873d1434308a5af3dfdc29db18cf1435f360e9774ce"
    );
    for (index, written, name) in [
        (
            NvIndex::Gate,
            true,
            "000b00c476deb6db2f0d04cce1891dda84a80149618a0a4bc5a8959a1aca51cff555",
        ),
        (
            NvIndex::SignerEpoch,
            true,
            "000bfc46efad4b4bfe29bb4a03b92d5d116a14eaf231a197333dff326e15b0f4feb0",
        ),
        (
            NvIndex::State,
            true,
            "000b1e42abf3ac3cabbc0c612f43538827ac24727f5d64f8e37757bdbc6d526c0ce8",
        ),
        // The minimum as the seal defines it: a counter under its policy.
        (
            NvIndex::Minimum,
            true,
            "000b4808484f40aa2c4921564a4eeadeb14137b7740a9cb93f0bdd7654cc0ab8b3d3",
        ),
        (
            NvIndex::Minimum,
            false,
            "000b2f54fb55ec1dc5f019dfaa725a11645d7eebf5534790b24c601996e805365255",
        ),
    ] {
        assert_eq!(hex(named(index, written)), name, "{index}");
    }
    // The indices of 00-floorwriter's table have none here.
    for index in [NvIndex::Proven, NvIndex::LedgerAnchor, NvIndex::Vouched] {
        assert_eq!(machine.policy(index, &setup), None, "{index}");
        assert_eq!(machine.name(index, &setup, true), None, "{index}");
    }
}

/// Verifies: REQ-TPM-38. Technique: partition -- the minimum, and every
/// other index of the seal's, unwritten and written. Oracle:
/// specification (sealrootdesign §3.2 and 00-floorwriter's table: the
/// seal's minimum is a counter counted under its policy alone, as the gate
/// is; `atomos_tpm` defines it today counted by its own authorization
/// value, which names another index).
#[test]
fn the_seal_names_the_minimum_as_it_defines_it_a_counter_under_its_policy() {
    assert_eq!(MINIMUM, NvIndex::Gate.attributes());
    assert_ne!(MINIMUM, NvIndex::Minimum.attributes());
    let machine = machine();
    let setup = setup();
    for written in [false, true] {
        let policy = machine
            .policy(NvIndex::Minimum, &setup)
            .expect("of the seal");
        let mut public = NvIndex::Minimum.public(&policy, written);
        assert_ne!(named(NvIndex::Minimum, written), public.name());
        public.attributes = if written {
            MINIMUM | attribute::WRITTEN
        } else {
            MINIMUM
        };
        assert_eq!(named(NvIndex::Minimum, written), public.name());
        for index in NvIndex::SEAL {
            let policy = machine.policy(index, &setup).expect("of the seal");
            assert_eq!(
                named(index, written),
                index.name(&policy, written),
                "{index}"
            );
        }
    }
}

/// Verifies: REQ-TPM-38. Technique: known answer. Oracle: specification
/// (sealrootdesign §3.4, §3.5 and sealrootattack SRA-4: each approval ends
/// in `PolicyCpHash` of its one command; a delegation is the `PolicyOR`
/// of its two uses; a raise compares the epoch first; the gate closes
/// only once the epoch is written), worked out by a script of its own.
#[test]
fn the_approvals_are_the_known_answers_worked_out_apart() {
    let machine = machine();
    let delegation = machine.delegated_by(&Delegation::at(&signer(), Epoch::held(2)));
    assert_eq!(
        hex(delegation.approved()),
        "3e7867f890a2afdff7275b8cffaaf9a2e25f08a2e1fce27cda975fb01ed14a16"
    );
    assert_eq!(delegation.reference(), AUTHORITY);
    let raise = EpochRaise::of(Epoch::held(1), Removal::Signer).expect("a raise");
    assert_eq!(
        hex(machine.raised(&raise).approved()),
        "4d64e9b2771e69c2a07d39a455b1c5086b0a5ff656daa8f71cf6ad720e9ef9a6"
    );
    let first_root = machine.first_root(&authority(), 0);
    assert_eq!(
        hex(first_root.approved()),
        "776c859bc31f490c78bdf96165a45fc47439a3c6f6d86eec451430bf93bd9451"
    );
    assert_eq!(first_root.reference(), FIRST);
    let closed = machine.gate_closed(Epoch::held(1));
    assert_eq!(
        hex(closed.approved()),
        "2b9e86a1cf37bf86eea69686516a5cc94b4f2d8091d85b411d83d11703d247b1"
    );
    assert_eq!(closed.reference(), GATE);
    let setup = setup();
    let present = Held::naming(&authority(), 7);
    let replaced = machine
        .root_replaced(&present, &signer())
        .expect("below the last");
    for (approval, reference, answer) in [
        (
            machine.first_gate_count(),
            GATE,
            "4b77aa3d79b221e70fa1e243b0b056bf8b19b3155dcc0cc1a02db7d60d45cc14",
        ),
        (
            machine.first_minimum_count(),
            FIRST,
            "906d28307dc585a711cee180dbe6bb6adc4a486ec0008ca3b1aceeef0eddacb5",
        ),
        (
            machine.first_epoch(Epoch::held(1)),
            AUTHORITY,
            "17643562aa36b126c0dc5178d2281c384dbbf88bb75039010e3e53b840a4cf68",
        ),
        (
            machine.first_state(&setup, [7; 32], 0),
            FIRST,
            "8ef418012eeee83859218d61505753cc3b32c4e7b82fe483ba66e4addac02b0b",
        ),
        (
            replaced,
            WRITER,
            "52db9fc987fe32a6de3d25014e77a3df190b1c3fd94e1da8c3a7eeb90767378a",
        ),
        (
            machine
                .state_rewritten(&setup, &present, Rewrite::Following([7; 32]))
                .expect("below the last"),
            AUTHORITY,
            "e62980b9662abadbb4d7eb2a2dc8b81b7f6dfbdaf2c598fb8aa037a8fb46d285",
        ),
        (
            machine
                .state_rewritten(
                    &setup,
                    &present,
                    Rewrite::Replaced {
                        secure_boot: [7; 32],
                        generation: 12,
                    },
                )
                .expect("above the one held"),
            AUTHORITY,
            "de3f5eb4b1d471f0d7cb990c7dfdedfda5761f401c0c79222575e3cc703fb8ed",
        ),
        (
            machine
                .epoch_rewritten(Epoch::held(5), Epoch::held(9))
                .expect("above the one held"),
            AUTHORITY,
            "4d6a37df07d4eb07b41b1d0201bb8adbc6dff6afd22fe37d8c7f28d74a79c0d6",
        ),
    ] {
        assert_eq!(
            (hex(approval.approved()), approval.reference()),
            (answer.to_owned(), reference)
        );
    }
    // What the key signs is the approval's aHash.
    assert_eq!(
        closed.signed(),
        super::super::approval(&closed.approved(), GATE)
    );
}

/// Verifies: REQ-TPM-38. Technique: partition -- every index of
/// `NvIndex::ALL`, `NvIndex::SEAL` and `NvIndex::SEAT`. Oracle:
/// specification (sealrootattack SRA-1 and SRA-4, the class test of
/// 00-sealroot item 10): which branches each index has, each beginning
/// with a signature; every one-time branch built over
/// `PolicyNvWritten(NO)`, the root's and the minimum's over the gate too,
/// the state's not.
#[test]
fn every_one_time_branch_holds_for_the_first_write_alone_and_the_root_s_and_the_minimum_s_within_the_gate()
 {
    let machine = machine();
    let setup = setup();
    let gate = named(NvIndex::Gate, true);
    let root = named(NvIndex::Root, true);
    let bound = Operand::count(4);
    // The branch a one-time key's first write takes, as the TPM walks it:
    // its approval, the gate where there is one, not yet written, the
    // command.
    let walked = |key: &CheckingKey, gated: bool, command| {
        let approved = authorise(&key.name(), FIRST);
        let within = if gated {
            nv(&approved, &gate, &bound, 0, Operation::Below)
        } else {
            approved
        };
        command_code(&nv_written(&within, false), command)
    };
    for index in NvIndex::ALL
        .into_iter()
        .chain(NvIndex::SEAL)
        .chain(NvIndex::SEAT)
    {
        let expected = match index {
            NvIndex::Root => Some(vec![
                command_code(&authorise(&writer().name(), WRITER), NV_WRITE),
                walked(&first(), true, NV_WRITE),
            ]),
            NvIndex::Minimum => Some(vec![
                command_code(&authorise_nv(&root), NV_INCREMENT),
                walked(&first(), true, NV_INCREMENT),
            ]),
            NvIndex::State => Some(vec![
                command_code(&authorise_nv(&root), NV_WRITE),
                walked(&setup, false, NV_WRITE),
            ]),
            NvIndex::SignerEpoch => Some(vec![command_code(&authorise_nv(&root), NV_WRITE)]),
            NvIndex::Gate => Some(vec![command_code(
                &authorise(&first().name(), GATE),
                NV_INCREMENT,
            )]),
            _ => None,
        };
        let writers = machine.writers(index, &setup);
        match (&writers, expected) {
            (Writers::Branches(branches), Some(expected)) => {
                let digests: Vec<[u8; 32]> = branches.iter().map(Branch::digest).collect();
                assert_eq!(digests, expected, "{index}");
                for branch in branches {
                    if let Branch::First(first) = branch {
                        assert_eq!(
                            first.gated(),
                            matches!(index, NvIndex::Root | NvIndex::Minimum),
                            "{index}"
                        );
                        assert_eq!(
                            first.command(),
                            if index.counter() {
                                NV_INCREMENT
                            } else {
                                NV_WRITE
                            },
                            "{index}"
                        );
                    }
                }
            }
            (Writers::Table, None) => {}
            (writers, expected) => panic!("{index}: {writers:?}, where {expected:?}"),
        }
    }
    // The seal's are each written under a policy, and none by a state.
    for index in NvIndex::SEAL {
        assert!(index.policed(), "{index}");
    }
}

/// Verifies: REQ-TPM-38. Technique: partition. Oracle: specification
/// (sealrootattack SRA-7: the compare-and-swap is two `PolicyNV` terms of
/// at most 32 bytes, the whole content compared; sealrootdesign §3.5).
#[test]
fn a_compare_and_swap_compares_the_whole_content_in_two_terms_and_writes_it_once() {
    let machine = machine();
    let setup = setup();
    let root = named(NvIndex::Root, true);
    let present = Held::naming(&authority(), 7);
    let new = Held::naming(&signer(), 8);
    let bytes = present.bytes();
    let compared = |index: &[u8; 34]| {
        nv(
            &nv(
                &[0; 32],
                index,
                &Operand::new(&bytes[..32]).expect("32 bytes"),
                0,
                Operation::Equal,
            ),
            index,
            &Operand::new(&bytes[32..]).expect("10 bytes"),
            32,
            Operation::Equal,
        )
    };
    let replaced = machine
        .root_replaced(&present, &signer())
        .expect("below the last");
    assert_eq!(
        replaced.approved(),
        cp_hash(&compared(&root), &nv_write_hash(&root, &new.bytes(), 0))
    );
    assert_eq!(replaced.reference(), WRITER);
    // The state's, by the authority, the same form over the state's Name:
    // PCR 7 at the value through the root, one generation further.
    let state = named(NvIndex::State, true);
    let following = machine.state_at([7; 32], 8);
    let rewritten = machine
        .state_rewritten(&setup, &present, Rewrite::Following([7; 32]))
        .expect("below the last");
    assert_eq!(
        rewritten.approved(),
        cp_hash(
            &compared(&state),
            &nv_write_hash(&state, &following.bytes(), 0)
        )
    );
    assert_eq!(rewritten.reference(), AUTHORITY);
    // Another present content -- its generation alone -- is another
    // approval: a spent one never holds over a content that recurs.
    let recurring = Held::naming(&authority(), 6);
    assert_ne!(
        machine
            .root_replaced(&recurring, &signer())
            .expect("below the last"),
        replaced
    );
    // After a root replacement the new authority chooses the state's
    // generation above the one held: the same form, the content as it is
    // chosen.
    let chosen = machine.state_at([7; 32], 12);
    let replacing = Rewrite::Replaced {
        secure_boot: [7; 32],
        generation: 12,
    };
    assert_eq!(
        machine
            .state_rewritten(&setup, &present, replacing)
            .expect("above the one held")
            .approved(),
        cp_hash(
            &compared(&state),
            &nv_write_hash(&state, &chosen.bytes(), 0)
        )
    );
    // Nothing is written past the last generation: no following content,
    // and no chosen one above it.
    let last = Held::naming(&authority(), u64::MAX);
    assert_eq!(
        machine.root_replaced(&last, &signer()),
        Err(Error::Generation)
    );
    assert_eq!(
        machine.state_rewritten(&setup, &last, Rewrite::Following([7; 32])),
        Err(Error::Generation)
    );
    assert_eq!(
        machine.state_rewritten(&setup, &last, replacing),
        Err(Error::Recurring {
            present: u64::MAX,
            chosen: 12
        })
    );
}

/// Verifies: REQ-TPM-38. Technique: boundary -- the generation chosen
/// below, at and above the one the state holds, the last held. Oracle:
/// specification (sealrootattack SRA-8: no content recurs; review 2's
/// finding 1: a former authority's approval replays once the root is
/// written back to it, T09).
#[test]
fn a_replacing_rewrite_of_the_state_is_refused_at_or_below_the_generation_held() {
    let machine = machine();
    let setup = setup();
    let replacing = |present: u64, generation| {
        machine.state_rewritten(
            &setup,
            &machine.state_at([1; 32], present),
            Rewrite::Replaced {
                secure_boot: [1; 32],
                generation,
            },
        )
    };
    for (present, chosen) in [(7, 0), (7, 6), (7, 7), (u64::MAX, u64::MAX)] {
        assert_eq!(
            replacing(present, chosen),
            Err(Error::Recurring { present, chosen }),
            "{present} to {chosen}"
        );
    }
    let state = named(NvIndex::State, true);
    for (present, chosen) in [(7, 8), (0, u64::MAX), (u64::MAX - 1, u64::MAX)] {
        assert_eq!(
            replacing(present, chosen)
                .expect("above the one held")
                .approved(),
            cp_hash(
                &machine
                    .state_at([1; 32], present)
                    .compared(&[0; 32], &state),
                &nv_write_hash(&state, &machine.state_at([1; 32], chosen).bytes(), 0)
            ),
            "{present} to {chosen}"
        );
    }
    assert_eq!(
        atomos_error::said(&Error::Recurring {
            present: 7,
            chosen: 5
        }),
        "the state's generation chosen, 5, is not above the one held, 7: a content at or below \
         it could recur, and a former authority's approval replay"
    );
}

/// Verifies: REQ-TPM-38. Technique: partition -- each way a content to be
/// written is made. Oracle: specification (sealrootdesign §3.2: the root
/// holds `PolicyAuthorize` by an authorising key, the state the root then
/// PCR 7; review 2's finding 2) -- the compiler refusing any other policy is
/// `Held`'s `compile_fail` example.
#[test]
fn a_content_to_be_written_holds_the_root_s_or_the_state_s_policy_and_no_other() {
    let machine = machine();
    let setup = setup();
    let named_root = Held::naming(&authority(), 3);
    assert_eq!(
        (named_root.policy(), named_root.generation()),
        (authorise(&authority().name(), AUTHORITY), 3)
    );
    let state = machine.state_at([7; 32], 4);
    assert_eq!(
        (state.policy(), state.generation()),
        (
            pcr(
                &authorise_nv(&named(NvIndex::Root, true)),
                &BTreeMap::from([(Pcr::SECURE_BOOT, [7; 32])])
            ),
            4
        )
    );
    // Every approval writes one of the two, whatever it is handed.
    let root = named(NvIndex::Root, true);
    assert_eq!(
        machine.first_root(&authority(), 3).approved(),
        cp_hash(
            &[0; 32],
            &nv_write_hash(&named(NvIndex::Root, false), &named_root.bytes(), 0)
        )
    );
    assert_eq!(
        machine
            .root_replaced(&named_root, &signer())
            .expect("below the last")
            .approved(),
        cp_hash(
            &named_root.compared(&[0; 32], &root),
            &nv_write_hash(&root, &Held::naming(&signer(), 4).bytes(), 0)
        )
    );
    assert_eq!(
        machine.first_state(&setup, [7; 32], 4).approved(),
        cp_hash(
            &[0; 32],
            &nv_write_hash(&named(NvIndex::State, false), &state.bytes(), 0)
        )
    );
}

/// Verifies: REQ-TPM-38. Technique: boundary. Oracle: specification
/// (sealrootattack SRA-8: one generation further within an authority, a
/// chosen one at a first write; nothing past the last).
#[test]
fn a_content_is_chosen_at_a_first_write_and_one_generation_further_at_every_other() {
    let held = Held::chosen([9; 32], 41);
    let next = held.following([8; 32]).expect("below the last");
    assert_eq!((next.policy(), next.generation()), ([8; 32], 42));
    assert_eq!(
        Held::chosen([9; 32], u64::MAX).following([8; 32]),
        Err(Error::Generation)
    );
    // A first write chooses its generation: the lowest too.
    assert_eq!(Held::naming(&authority(), 0).generation(), 0);
    assert_eq!(
        atomos_error::said(&Error::Generation),
        "the generation is at its last value: no write is counted past it, so that no content \
         recurs"
    );
}

/// Verifies: REQ-TPM-38. Technique: error guessing -- the root or the
/// state truncated, overlong, empty, of another hash. Oracle:
/// specification (TPM 2.0 Part 2, §10.3.2 `TPMT_HA`; Part 3, §23.22:
/// `TPM_RC_HASH` for another algorithm).
#[test]
fn a_content_is_read_only_as_a_sha_256_policy_and_its_generation() {
    let held = Held::chosen([0x5a; 32], 0x0102_0304_0506_0708);
    let bytes = held.bytes();
    assert_eq!(bytes[..2], [0x00, 0x0b]);
    assert_eq!(bytes[34..], [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(Held::read(&bytes), Ok(held));
    for length in [0, 34, 41, 43] {
        let mut wrong = bytes.to_vec();
        wrong.resize(length, 0);
        assert_eq!(Held::read(&wrong), Err(Error::Held { length }));
    }
    let mut sha384 = bytes;
    sha384[..2].copy_from_slice(&[0x00, 0x0c]);
    assert_eq!(
        Held::read(&sha384),
        Err(Error::Algorithm { algorithm: 0x000c })
    );
    assert_eq!(
        atomos_error::said(&Error::Held { length: 41 }),
        "41 bytes, where the seal's root and state hold 42 -- a SHA-256 policy and its generation"
    );
    assert_eq!(
        atomos_error::said(&Error::Algorithm { algorithm: 0x000c }),
        "a policy of the hash 0x000c, where the seal's root and state hold SHA-256's"
    );
}

/// Verifies: REQ-TPM-38. Technique: boundary. Oracle: specification
/// (sealrootdesign §3.2: a raise is exactly e to e+1; realuse-r13-1 (2): a
/// person's departure raises it as a signer's removal does, one raise).
#[test]
fn a_raise_is_one_epoch_further_whatever_removal_it_answers() {
    let machine = machine();
    for from in [0, 1, u64::MAX - 1] {
        let signer = EpochRaise::of(Epoch::held(from), Removal::Signer).expect("a raise");
        let departure = EpochRaise::of(Epoch::held(from), Removal::Departure).expect("a raise");
        assert_eq!(signer.from(), Epoch::held(from));
        assert_eq!(signer.to().value(), from + 1);
        assert_eq!(
            (signer.removal(), departure.removal()),
            (Removal::Signer, Removal::Departure)
        );
        // One raise: the same approval, the cause recorded beside it.
        assert_eq!(machine.raised(&signer), machine.raised(&departure));
    }
    assert_eq!(
        EpochRaise::of(Epoch::held(u64::MAX), Removal::Departure),
        Err(Error::Epoch)
    );
    assert_eq!(
        atomos_error::said(&Error::Epoch),
        "the signer epoch is at its last value: no raise follows it"
    );
}

/// Verifies: REQ-TPM-38. Technique: boundary -- the epoch chosen below,
/// at and one above the one held, and the last. Oracle: specification
/// (sealrootdesign §3.5 step 4 with T09: W may write the root back to a
/// former authority, whose delegations at an epoch the chip holds again
/// would open; so a new authority's first write only raises the epoch, by
/// as much as it chooses).
///
/// The scenario the review named: A0 admits K1 at 1, K1's reader leaves
/// and the epoch is raised to 2; A1's first write choosing 1 again is
/// refused, so a root written back to A0 leaves K1 closed.
#[test]
fn a_new_authority_s_first_write_only_raises_the_signer_epoch() {
    let machine = machine();
    for (present, chosen) in [(2, 1), (2, 2), (5, 0), (u64::MAX, u64::MAX)] {
        assert_eq!(
            machine.epoch_rewritten(Epoch::held(present), Epoch::held(chosen)),
            Err(Error::Lowered { present, chosen }),
            "{present} to {chosen}"
        );
    }
    for (present, chosen) in [(2, 3), (0, u64::MAX), (u64::MAX - 1, u64::MAX)] {
        assert_eq!(
            machine
                .epoch_rewritten(Epoch::held(present), Epoch::held(chosen))
                .map(|approval| approval.reference()),
            Ok(AUTHORITY),
            "{present} to {chosen}"
        );
    }
    // One above is the raise's own write, approved alike.
    let raise = EpochRaise::of(Epoch::held(2), Removal::Departure).expect("a raise");
    assert_eq!(
        machine.epoch_rewritten(Epoch::held(2), Epoch::held(3)),
        Ok(machine.raised(&raise))
    );
    assert_eq!(
        atomos_error::said(&Error::Lowered {
            present: 2,
            chosen: 1
        }),
        "the signer epoch chosen, 1, is not above the one held, 2: a value at or below it would \
         reopen a former authority's delegations"
    );
}

/// Verifies: REQ-TPM-38. Technique: boundary. Oracle: specification (the
/// gate closes at the base plus one: SRA-4).
#[test]
fn a_base_at_its_last_count_is_refused() {
    assert_eq!(
        Machine::new(&writer(), &first(), u64::MAX),
        Err(Error::Base)
    );
    assert!(Machine::new(&writer(), &first(), u64::MAX - 1).is_ok());
    assert_eq!(
        atomos_error::said(&Error::Base),
        "a base at its last value, past which the gate of Setup's first writes cannot close"
    );
}

/// Verifies: REQ-TPM-38. Technique: partition. Oracle: specification (the
/// use pin, sealrootdesign §3.3 step 5: an image signer is admitted to
/// open and to sign, never to write; the delegation binds the epoch by
/// `PolicyNV`, after K's approval under `atomos-floor`).
#[test]
fn a_delegation_admits_opening_and_signing_at_its_epoch_and_no_write() {
    let machine = machine();
    let delegation = Delegation::at(&signer(), Epoch::held(5));
    assert_eq!(delegation.epoch(), Epoch::held(5));
    let bound = nv(
        &authorise(&signer().name(), FLOOR),
        &named(NvIndex::SignerEpoch, true),
        &Operand::count(5),
        0,
        Operation::Equal,
    );
    assert_eq!(
        machine.uses(&delegation),
        [command_code(&bound, UNSEAL), command_code(&bound, SIGN)]
    );
    assert_eq!(Use::ALL.map(Use::command), [UNSEAL, SIGN]);
    assert_eq!(
        machine.delegated_by(&delegation).approved(),
        or(&machine.uses(&delegation))
    );
}

/// A chip as it takes a session and a write (TPM 2.0 Part 3, §23.9,
/// §23.16 and §23.22): what the root and the signer epoch hold, and the
/// digest it reaches walking each assertion -- worked out here from what
/// the chip holds, then set against the approval the code makes.
#[derive(Debug, Clone, Copy)]
struct Chip {
    /// What the root holds.
    root: Held,
    /// What the signer epoch holds.
    epoch: u64,
}

impl Chip {
    /// Whether a session opens that walks `signer`'s approval under
    /// [`FLOOR`], `PolicyNV` over the epoch the chip holds, the command,
    /// the `PolicyOR` of both uses; then `approver`'s `PolicyAuthorize` of
    /// the delegation of `signer` at `at`, which passes where the session's
    /// digest is what the approver signed; then `PolicyAuthorizeNV` over
    /// the root, which passes where the digest then is the root's policy.
    fn opens(
        self,
        machine: &Machine,
        signer: &CheckingKey,
        at: Epoch,
        approver: &CheckingKey,
    ) -> bool {
        let held = nv(
            &authorise(&signer.name(), FLOOR),
            &named(NvIndex::SignerEpoch, true),
            &Operand::count(self.epoch),
            0,
            Operation::Equal,
        );
        let walked = or(&[command_code(&held, UNSEAL), command_code(&held, SIGN)]);
        let approval = machine.delegated_by(&Delegation::at(signer, at));
        walked == approval.approved()
            && authorise(&approver.name(), approval.reference()) == self.root.policy()
    }

    /// `raise` applied, where its compare holds: the written epoch the
    /// TPM reaches walking `PolicyNV(EQ, what it holds)` and the write of
    /// the next is the approval's digest.
    fn raised(&mut self, machine: &Machine, raise: &EpochRaise) {
        let epoch = named(NvIndex::SignerEpoch, true);
        let walked = cp_hash(
            &nv(
                &[0; 32],
                &epoch,
                &Operand::count(self.epoch),
                0,
                Operation::Equal,
            ),
            &nv_write_hash(&epoch, &(self.epoch + 1).to_be_bytes(), 0),
        );
        if walked == machine.raised(raise).approved() {
            self.epoch += 1;
        }
    }

    /// W's compare-and-swap made over `present` to the root naming
    /// `authority`, applied where the chip walks its digest: the root
    /// holding what it holds, whole, and the write of the new content one
    /// generation further.
    fn replaced(&mut self, machine: &Machine, present: &Held, authority: &CheckingKey) {
        let root = named(NvIndex::Root, true);
        let bytes = self.root.bytes();
        let next = Held::naming(authority, self.root.generation() + 1);
        let walked = cp_hash(
            &nv(
                &nv(
                    &[0; 32],
                    &root,
                    &Operand::new(&bytes[..32]).expect("32 bytes"),
                    0,
                    Operation::Equal,
                ),
                &root,
                &Operand::new(&bytes[32..]).expect("10 bytes"),
                32,
                Operation::Equal,
            ),
            &nv_write_hash(&root, &next.bytes(), 0),
        );
        if machine
            .root_replaced(present, authority)
            .is_ok_and(|approval| approval.approved() == walked)
        {
            self.root = next;
        }
    }
}

/// Verifies: REQ-TPM-38. Technique: state transition over
/// (root naming A1, A2) x (epoch n, n+1) x (the signer admitted, removed,
/// removed by a person's departure), with its breaker: the raise left out,
/// the old signer still opens. Oracle: specification (decision 0057:
/// "leaving rotates what the leaver could read"; decision 0379 as amended
/// 2027-01-01; TPM 2.0 Part 3, §23.9, §23.16 and §23.22, as [`Chip`]
/// walks them) -- a model of the chip's checks; the same plays on swtpm
/// through atomos's binding are `atomos-tpm`'s `tests/seal.rs`.
#[test]
fn a_removal_or_a_departure_closes_the_old_signer_and_a_replaced_root_closes_the_old_authority() {
    let machine = machine();
    let (first_authority, second_authority) = (authority(), key(0));
    let (old, new) = (signer(), key(1));
    let first_root = Held::naming(&first_authority, 0);
    let (one, two) = (Epoch::held(1), Epoch::held(2));
    // A removal played on a chip at epoch 1 under the first authority, its
    // raise applied where `raising` says.
    let removed = |removal, raising: bool| {
        let mut chip = Chip {
            root: first_root,
            epoch: 1,
        };
        assert!(chip.opens(&machine, &old, one, &first_authority));
        let raise = EpochRaise::of(one, removal).expect("a raise");
        assert!(
            !chip.opens(&machine, &new, raise.to(), &first_authority),
            "not before the raise"
        );
        if raising {
            chip.raised(&machine, &raise);
        }
        chip
    };
    for removal in [Removal::Signer, Removal::Departure] {
        let mut chip = removed(removal, true);
        assert_eq!(chip.epoch, 2);
        assert!(
            !chip.opens(&machine, &old, one, &first_authority),
            "{removal:?}"
        );
        assert!(
            chip.opens(&machine, &new, two, &first_authority),
            "{removal:?}"
        );
        // The raise replayed holds no more: the epoch stays.
        chip.raised(&machine, &EpochRaise::of(one, removal).expect("a raise"));
        assert_eq!(chip.epoch, 2);
        // What the second authority signs opens nothing while the root
        // names the first.
        assert!(!chip.opens(&machine, &new, two, &second_authority));
        // The root replaced: every delegation the old authority signed
        // closes, the new one's at the epoch held opens, and at no other.
        chip.replaced(&machine, &first_root, &second_authority);
        assert_eq!(chip.root, Held::naming(&second_authority, 1));
        assert!(!chip.opens(&machine, &new, two, &first_authority));
        assert!(chip.opens(&machine, &new, two, &second_authority));
        assert!(!chip.opens(&machine, &new, one, &second_authority));
        assert!(!chip.opens(&machine, &old, one, &second_authority));
        // The replacement replayed holds no more.
        chip.replaced(&machine, &first_root, &first_authority);
        assert_eq!(chip.root, Held::naming(&second_authority, 1));
    }
    // Breaker: the raise left out, the old signer still opens and the new
    // one does not -- the raise, and nothing else, closes the old signer.
    for removal in [Removal::Signer, Removal::Departure] {
        let chip = removed(removal, false);
        assert_eq!(chip.epoch, 1);
        assert!(
            chip.opens(&machine, &old, one, &first_authority),
            "{removal:?}"
        );
        assert!(
            !chip.opens(&machine, &new, two, &first_authority),
            "{removal:?}"
        );
    }
}

/// Verifies: REQ-TPM-38. Technique: partition. Oracle: specification (every
/// approval names its index by `PolicyCpHash` of the index's Name: an
/// approval for one index never authorises another's write, and a first
/// write names the unwritten Name, which its write changes).
#[test]
fn every_approval_names_its_index_and_a_first_write_the_index_unwritten() {
    let machine = machine();
    let setup = setup();
    let content = Held::naming(&authority(), 0);
    let firsts = [
        machine.first_root(&authority(), 0).approved(),
        machine.first_state(&setup, [7; 32], 0).approved(),
        machine.first_epoch(Epoch::held(1)).approved(),
        machine.first_gate_count().approved(),
        machine.first_minimum_count().approved(),
    ];
    for (at, one) in firsts.iter().enumerate() {
        for other in &firsts[at + 1..] {
            assert_ne!(one, other);
        }
    }
    // The root's first write names the root unwritten; once written, the
    // same content is another command.
    let unwritten = named(NvIndex::Root, false);
    assert_eq!(
        machine.first_root(&authority(), 0).approved(),
        cp_hash(&[0; 32], &nv_write_hash(&unwritten, &content.bytes(), 0))
    );
    assert_ne!(unwritten, named(NvIndex::Root, true));
    // The epoch's first write names the gate still open.
    let open = nv(
        &[0; 32],
        &named(NvIndex::Gate, true),
        &Operand::count(4),
        0,
        Operation::Below,
    );
    assert_eq!(
        machine.first_epoch(Epoch::held(1)).approved(),
        cp_hash(
            &open,
            &nv_write_hash(&named(NvIndex::SignerEpoch, false), &1u64.to_be_bytes(), 0)
        )
    );
    assert_eq!(machine.first_epoch(Epoch::held(1)).reference(), AUTHORITY);
}

/// Verifies: REQ-TPM-38. Technique: partition -- each index as recorded,
/// above, below, not there; several at once. Oracle: specification
/// (sealrootattack SRA-6 (b): the root, the epoch and the state equal to
/// the record's, the minimum and the gate at or above it; an adoption
/// refused names each index that differs).
#[test]
fn setup_again_adopts_a_chip_only_as_its_record_names_it_and_names_what_differs() {
    let record = Record {
        setup: setup(),
        root: Held::chosen([1; 32], 3),
        epoch: Epoch::held(4),
        state: Held::chosen([2; 32], 5),
        minimum: 100,
        gate: 7,
    };
    let intact = Reading {
        root: Some(record.root),
        epoch: Some(record.epoch),
        state: Some(record.state),
        minimum: Some(100),
        gate: Some(7),
    };
    assert_eq!(record.adopts(&intact), Ok(()));
    // A counter only goes up: counted further since the record, adopted.
    let counted = Reading {
        minimum: Some(130),
        gate: Some(9),
        ..intact
    };
    assert_eq!(record.adopts(&counted), Ok(()));
    let refused = |reading: Reading| {
        record
            .adopts(&reading)
            .map_err(|differing| differing.indices)
    };
    for (reading, index) in [
        (
            Reading {
                root: Some(Held::chosen([1; 32], 4)),
                ..intact
            },
            NvIndex::Root,
        ),
        (
            Reading {
                epoch: Some(Epoch::held(3)),
                ..intact
            },
            NvIndex::SignerEpoch,
        ),
        (
            Reading {
                state: None,
                ..intact
            },
            NvIndex::State,
        ),
        (
            Reading {
                minimum: Some(99),
                ..intact
            },
            NvIndex::Minimum,
        ),
        (
            Reading {
                gate: None,
                ..intact
            },
            NvIndex::Gate,
        ),
    ] {
        assert_eq!(refused(reading), Err(vec![index]), "{index}");
    }
    let nothing = Reading {
        root: None,
        epoch: None,
        state: None,
        minimum: None,
        gate: None,
    };
    let every = record.adopts(&nothing).expect_err("refused");
    assert_eq!(
        every.indices,
        [
            NvIndex::Minimum,
            NvIndex::State,
            NvIndex::Root,
            NvIndex::SignerEpoch,
            NvIndex::Gate
        ]
    );
    assert_eq!(
        atomos_error::said(&Differing {
            indices: vec![NvIndex::Root]
        }),
        "the seal's root, 0x01a70007: not as the machine's record names it, so the chip's seal is \
         not adopted"
    );
    assert!(
        atomos_error::said(&every).starts_with(
            "the minimum version's counter, 0x01a70001; the seal's state, 0x01a70006; "
        )
    );
    assert!(atomos_error::said(&every).contains("names them"));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-TPM-38. Technique: property. Oracle: relation. A
    /// machine of another writer, one-time key or base is another root:
    /// its Names, and so every approval and delegation naming them,
    /// differ -- a digest worked out for one root never satisfies
    /// another's.
    #[test]
    fn a_policy_worked_out_for_one_root_never_holds_for_another(
        writers in (0usize..5, 0usize..5),
        firsts in (0usize..5, 0usize..5),
        bases in (0u64..1_000, 0u64..1_000),
        epoch in 0u64..1_000,
    ) {
        let one = Machine::new(&key(writers.0), &key(firsts.0), bases.0).expect("a base");
        let other = Machine::new(&key(writers.1), &key(firsts.1), bases.1).expect("a base");
        let same = writers.0 == writers.1 && firsts.0 == firsts.1 && bases.0 == bases.1;
        let delegation = Delegation::at(&signer(), Epoch::held(epoch));
        prop_assert_eq!(
            one.name(NvIndex::Root, &setup(), true) == other.name(NvIndex::Root, &setup(), true),
            same
        );
        prop_assert_eq!(
            one.delegated_by(&delegation) == other.delegated_by(&delegation),
            same
        );
        prop_assert_eq!(one.secure_boot([7; 32]) == other.secure_boot([7; 32]), same);
    }

    /// Verifies: REQ-TPM-38. Technique: property. Oracle: relation. A
    /// delegation, a raise and a root's content hold at their own value
    /// alone: another epoch, another authorising key or another generation
    /// is another digest.
    #[test]
    fn an_approval_holds_at_its_own_epoch_key_and_content_alone(
        epochs in (0u64..u64::MAX, 0u64..u64::MAX),
        keys in (0usize..5, 0usize..5),
        generations in (any::<u64>(), any::<u64>()),
    ) {
        let machine = machine();
        let at = |epoch| machine.delegated_by(&Delegation::at(&signer(), Epoch::held(epoch)));
        prop_assert_eq!(at(epochs.0) == at(epochs.1), epochs.0 == epochs.1);
        let raise = |epoch| {
            machine.raised(&EpochRaise::of(Epoch::held(epoch), Removal::Signer).expect("a raise"))
        };
        prop_assert_eq!(raise(epochs.0) == raise(epochs.1), epochs.0 == epochs.1);
        prop_assert_eq!(
            authorised_by(&key(keys.0)) == authorised_by(&key(keys.1)),
            keys.0 == keys.1
        );
        let held = |generation| Held::chosen([1; 32], generation).bytes();
        prop_assert_eq!(held(generations.0) == held(generations.1), generations.0 == generations.1);
        prop_assert_eq!(Held::read(&held(generations.0)), Ok(Held::chosen([1; 32], generations.0)));
    }
}
