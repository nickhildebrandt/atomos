// SPDX-License-Identifier: Apache-2.0

//! The binding asked of a software TPM, `swtpm` -- libtpms, the TCG's
//! reference code --, through atomos's own transmission interface, and on
//! the wire between them through a stand-in that keeps what it hands on:
//! each entry point's answer held to TPM 2.0 Part 3's equations (TCG TPM
//! 2.0 Library 1.83, worked out beside the TPM, not read from it), every
//! refusal by the response code Part 3 names, and what a session encrypts
//! absent from what the wire carried.

use atomos_cryptography::digest::{self, Standard};
use atomos_testkit::tpm::{Emulator, Interposed};
use atomos_tss2::{
    Auth, Capability, Context, Entity, Hierarchy, NvPublic, Object, Parameters, Public, Scheme,
    SessionKind, Signature, Transmission, response, session,
};

/// `TPM_ALG_SHA256`.
const SHA256: u16 = 0x000b;

/// The owner's storage parent as the TCG's Provisioning Guidance makes it,
/// a marshalled `TPM2B_PUBLIC`: ECC P-256, `fixedTPM`, `fixedParent`,
/// `sensitiveDataOrigin`, `userWithAuth`, `noDA`, `restricted` and
/// `decrypt`, AES-128 in CFB mode, its point left to the TPM.
const STORAGE: [u8; 28] = [
    0x00, 0x1a, 0x00, 0x23, 0x00, 0x0b, 0x00, 0x03, 0x04, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80,
    0x00, 0x43, 0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
];

/// `TPMA_OBJECT`'s `fixedTPM` and `fixedParent`.
const FIXED: u32 = 0x0000_0012;
/// `TPMA_OBJECT`'s `sensitiveDataOrigin`.
const SENSITIVE_DATA_ORIGIN: u32 = 0x0000_0020;
/// `TPMA_OBJECT`'s `userWithAuth`.
const USER_WITH_AUTH: u32 = 0x0000_0040;
/// `TPMA_OBJECT`'s `sign`.
const SIGN: u32 = 0x0004_0000;

/// `TPMA_NV`'s `AUTHWRITE`, `POLICYWRITE` and `AUTHREAD`, and the index
/// type `TPM_NT_COUNTER` in its bits 4 to 7 (TPM 2.0 Part 2, section 13.4).
mod nv {
    pub(crate) const AUTHWRITE: u32 = 0x0000_0004;
    pub(crate) const POLICYWRITE: u32 = 0x0000_0008;
    pub(crate) const COUNTER: u32 = 0x0000_0010;
    pub(crate) const AUTHREAD: u32 = 0x0004_0000;
}

/// `TPM_EO`, the comparisons of `TPM2_PolicyNV` (TPM 2.0 Part 2, section
/// 6.8).
mod operation {
    pub(crate) const EQ: u16 = 0x0000;
    pub(crate) const UNSIGNED_LT: u16 = 0x0005;
    pub(crate) const UNSIGNED_GE: u16 = 0x0007;
    pub(crate) const BITCLEAR: u16 = 0x000b;
}

/// The command codes the tests name (TPM 2.0 Part 2, section 6.5.2).
mod code {
    pub(crate) const CREATE: u32 = 0x0000_0153;
    pub(crate) const UNSEAL: u32 = 0x0000_015e;
    pub(crate) const NV_INCREMENT: u32 = 0x0000_0134;
    pub(crate) const POLICY_SIGNED: u32 = 0x0000_0160;
    pub(crate) const POLICY_NV: u32 = 0x0000_0149;
    pub(crate) const POLICY_AUTHORIZE: u32 = 0x0000_016a;
    pub(crate) const GET_CAPABILITY: u32 = 0x0000_017a;
}

/// A TPM started afresh in a directory of its own, and the directory.
fn started(topic: &str) -> (atomos_testkit::shallow::Directory, Emulator) {
    let directory = atomos_testkit::shallow::directory(topic).expect("a directory");
    let emulator = Emulator::started(directory.path());
    (directory, emulator)
}

/// A context on the TPM serving at `port` of the loopback address.
fn opened(port: u16) -> Context {
    Context::open(&Transmission::Swtpm {
        host: "127.0.0.1".to_owned(),
        port,
    })
    .unwrap_or_else(|why| panic!("the TPM answers: {}", atomos_error::said(&why)))
}

/// The bytes of `hex`.
fn bytes(hex: &str) -> Vec<u8> {
    atomos_hexadecimal::decode(hex).expect("hexadecimal")
}

/// SHA-256 of the concatenation of `parts`: a policy digest's step.
fn hashed(parts: &[&[u8]]) -> Vec<u8> {
    digest::standard(Standard::TpmPolicy, &parts.concat()).to_vec()
}

/// The owner's storage parent made.
fn storage(context: &Context) -> Object<'_> {
    context
        .create_primary(
            Entity::Hierarchy(Hierarchy::Owner),
            &[Auth::Password],
            &STORAGE,
        )
        .expect("the storage parent made")
        .0
}

/// A trial session of SHA-256.
fn trial(context: &Context) -> Object<'_> {
    context
        .start_auth_session(None, None, SessionKind::Trial, false, SHA256)
        .expect("a trial session")
}

/// A policy session of SHA-256, neither salted nor bound.
fn policy(context: &Context) -> Object<'_> {
    context
        .start_auth_session(None, None, SessionKind::Policy, false, SHA256)
        .expect("a policy session")
}

/// A sealed data object's template: `data`, under `policy` alone where it
/// names one, else under its value as well.
fn sealed(policy: &[u8]) -> Vec<u8> {
    Public {
        name_algorithm: SHA256,
        attributes: FIXED | if policy.is_empty() { USER_WITH_AUTH } else { 0 },
        policy: policy.to_vec(),
        parameters: Parameters::KeyedHash {
            scheme: Scheme::NULL,
            unique: Vec::new(),
        },
    }
    .marshal()
    .expect("a template")
}

/// An unrestricted signing key's template of `parameters`.
fn signing(parameters: Parameters) -> Vec<u8> {
    Public {
        name_algorithm: SHA256,
        attributes: FIXED | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | SIGN,
        policy: Vec::new(),
        parameters,
    }
    .marshal()
    .expect("a template")
}

/// The response code of `answered`'s failure.
fn refused<T>(answered: Result<T, atomos_tss2::Error>) -> Option<u32> {
    answered.err().and_then(|why| why.response())
}

/// Verifies: REQ-TPM-2, TS-3, TS-4. Technique: partition -- each policy
/// command the moment and the policies of atomos's are built of, alone in a
/// trial session. Oracle: specification -- TPM 2.0 Part 3, sections 23.7
/// (`PolicyPCR`), 23.16 (`PolicyAuthorize`), 23.18 (`PolicyAuthValue`),
/// 23.11 (`PolicyCommandCode`), 23.6 (`PolicyOR`) and 23.20
/// (`PolicyNvWritten`, eq. (39), which 00-sealroot's one-time branches
/// carry), their digests worked out by SHA-256 outside the TPM.
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn each_policy_command_s_digest_is_part_3_s_known_answer() {
    let (_directory, emulator) = started("tss2-policies");
    let context = opened(emulator.port());
    let digest_of = |walk: &dyn Fn(&Object<'_>)| {
        let session = trial(&context);
        walk(&session);
        context.policy_get_digest(&session).expect("its digest")
    };
    // PolicyPCR over PCR 7 of SHA-256, its PCRs' digest 0x11 thirty-two
    // times: H(0^32 || TPM_CC_PolicyPCR || the selection || the digest).
    assert_eq!(
        digest_of(&|session| {
            context
                .policy_pcr(session, &[0x11; 32], SHA256, &[7])
                .expect("PolicyPCR");
        }),
        bytes("6d2df7d11b6ddd234734cd3a32486323c4f1d225adc75d441c550cddf078d5e9")
    );
    // PolicyAuthorize of a key whose name is SHA-256's identifier and 0x22
    // thirty-two times, its reference 0x44 eight times, no ticket in a
    // trial: H(H(0^32 || TPM_CC_PolicyAuthorize || name) || reference).
    let name = [&SHA256.to_be_bytes()[..], &[0x22; 32]].concat();
    assert_eq!(
        digest_of(&|session| {
            context
                .policy_authorize(session, &[0x33; 32], &[0x44; 8], &name, None)
                .expect("PolicyAuthorize");
        }),
        bytes("4a7efac17069a1adfbe5faa94b66ada9da540e047b73ebe2163752348948386d")
    );
    let value = bytes("8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e");
    assert_eq!(
        digest_of(&|session| context.policy_auth_value(session).expect("PolicyAuthValue")),
        value
    );
    let unseal = bytes("e613137076524bde487533865884e9732ebee3aacb095d94a6de492ec06c46fa");
    assert_eq!(
        digest_of(&|session| {
            context
                .policy_command_code(session, code::UNSEAL)
                .expect("PolicyCommandCode");
        }),
        unseal
    );
    assert_eq!(
        digest_of(&|session| {
            context
                .policy_or(session, &[value.as_slice(), unseal.as_slice()])
                .expect("PolicyOR");
        }),
        bytes("a0a333af4a6491143962f580ceccd7bb9d0a470874e934180e78a9b1c2d12d61")
    );
    // PolicyNvWritten of NO and of YES: H(0^32 || TPM_CC_PolicyNvWritten ||
    // writtenSet), writtenSet one byte.
    for (written, digest) in [
        (
            false,
            "3c326323670e28ad37bd57f63b4cc34d26ab205ef22f275c58d47fab2485466e",
        ),
        (
            true,
            "f7887d158ae8d38be0ac5319f37a9e07618bf54885453c7a54ddb0c6a6193beb",
        ),
    ] {
        assert_eq!(
            digest_of(&|session| {
                context
                    .policy_nv_written(session, written)
                    .expect("PolicyNvWritten");
            }),
            bytes(digest),
            "{written}"
        );
    }
    // A selection beyond PCR 23 is refused before the TPM is asked.
    assert!(matches!(
        context.policy_pcr(&trial(&context), &[0; 32], SHA256, &[24]),
        Err(atomos_tss2::Error::Unfit { .. })
    ));
}

/// A sealed data object under `PolicyAuthValue` holding `secret`, made
/// under `parent` with the value `value`, and loaded.
fn valued<'c>(
    context: &'c Context,
    parent: &Object<'_>,
    secret: &[u8],
    value: &[u8],
) -> Object<'c> {
    let value_policy = {
        let session = trial(context);
        context
            .policy_auth_value(&session)
            .expect("PolicyAuthValue");
        context.policy_get_digest(&session).expect("its digest")
    };
    let (private, public) = context
        .create(
            parent,
            &[Auth::Password],
            &sealed(&value_policy),
            secret,
            value,
        )
        .expect("the object made");
    context
        .load(parent, &[Auth::Password], &private, &public)
        .expect("loaded")
}

/// What `object` holds, opened in a policy session under
/// `PolicyAuthValue` with the value `value` set for it.
fn opened_with(
    context: &Context,
    object: &Object<'_>,
    value: &[u8],
) -> Result<atomos_secret::Bytes, atomos_tss2::Error> {
    context
        .tr_set_auth(Entity::Object(object), value)
        .expect("the value set");
    let session = policy(context);
    context
        .policy_auth_value(&session)
        .expect("PolicyAuthValue");
    context.unseal(object, &[Auth::Session(&session)])
}

/// The TPM's count of authorization failures (`TPM_PT_LOCKOUT_COUNTER`,
/// TPM 2.0 Part 2, section 6.13: `PT_VAR + 14`).
fn failures(context: &Context) -> u32 {
    const LOCKOUT_COUNTER: u32 = 0x0000_020e;
    let (Capability::Properties(properties), _) = context
        .get_capability(&[], 6, LOCKOUT_COUNTER, 1)
        .expect("the properties")
    else {
        panic!("the properties answered as another capability");
    };
    match properties.as_slice() {
        [(LOCKOUT_COUNTER, count)] => *count,
        other => panic!("no lockout counter: {other:?}"),
    }
}

/// Verifies: TS-3, TS-5. Technique: partition -- an object under
/// `PolicyAuthValue` opened with its value and refused with another, as
/// 39-personkeys' wrap of a person's key is (its policy's
/// `PolicyAuthValue`). Oracle: specification -- TPM 2.0 Part 3, section
/// 23.18: the session's HMAC is keyed by the object's value
/// (`TPM_RC_AUTH_FAIL` for another).
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn an_object_under_policy_auth_value_opens_with_its_value_and_with_no_other() {
    let (_directory, emulator) = started("tss2-auth-value");
    let context = opened(emulator.port());
    let parent = storage(&context);
    let object = valued(&context, &parent, b"a person's key", b"its value");
    let opened = opened_with(&context, &object, b"its value").expect("opened with its value");
    assert_eq!(opened.expose_secret(), b"a person's key");
    assert_eq!(
        refused(opened_with(&context, &object, b"another")),
        Some(response::AUTH_FAIL)
    );
    assert_eq!(
        refused(opened_with(&context, &object, b"")),
        Some(response::AUTH_FAIL)
    );
}

/// Verifies: TS-2, TS-3. Technique: partition -- a failure counted, the
/// count reset under the lockout's value, and the lockout's and the owner's
/// values changed, as 06-tpmownerauth closes the owner's hierarchy
/// (`TPM2_HierarchyChangeAuth`) and names the lockout's acts
/// (`TPM2_DictionaryAttackLockReset`). Oracle: specification -- TPM 2.0
/// Part 1, section 19.8.6 (each failure counted once) and Part 3, sections
/// 25.2 (`DictionaryAttackLockReset`: the count to zero) and 24.8
/// (`HierarchyChangeAuth`: the old value refused, `TPM_RC_BAD_AUTH` for a
/// hierarchy the dictionary-attack protection does not count).
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn a_failure_is_counted_until_the_lockout_resets_it_and_a_changed_value_holds() {
    let (_directory, emulator) = started("tss2-lockout");
    let context = opened(emulator.port());
    let parent = storage(&context);
    let object = valued(&context, &parent, b"a key", b"its value");
    assert_eq!(failures(&context), 0);
    assert_eq!(
        refused(opened_with(&context, &object, b"another")),
        Some(response::AUTH_FAIL)
    );
    assert_eq!(failures(&context), 1);
    // The lockout hierarchy's value changed, and the reset asked under it --
    // never under a wrong one, which locks the lockout hierarchy itself out
    // for its recovery time (06-tpmownerauth's oracle: 0x98E, then 0x921).
    let lockout = Entity::Hierarchy(Hierarchy::Lockout);
    context
        .hierarchy_change_auth(lockout, &[Auth::Password], b"lockout")
        .expect("the lockout value changed");
    context
        .tr_set_auth(lockout, b"lockout")
        .expect("the value set");
    context
        .dictionary_attack_lock_reset(&[Auth::Password])
        .expect("the count reset");
    assert_eq!(failures(&context), 0);
    // The owner's value changed as the lockout's: the ESAPI keeps the new
    // value for the hierarchy, and the old one is refused.
    let owner = Entity::Hierarchy(Hierarchy::Owner);
    context
        .hierarchy_change_auth(owner, &[Auth::Password], b"owner")
        .expect("the owner's value changed");
    context.tr_set_auth(owner, b"").expect("the old value set");
    assert_eq!(
        refused(context.create_primary(owner, &[Auth::Password], &STORAGE)),
        Some(response::BAD_AUTH)
    );
    context.tr_set_auth(owner, b"owner").expect("the value set");
    assert!(
        context
            .create_primary(owner, &[Auth::Password], &STORAGE)
            .is_ok()
    );
}

/// Verifies: TS-3, TS-4, TS-6. Technique: partition -- ECDSA P-256 and
/// RSASSA-SHA256, each over the session's `nonceTPM`, as 00-floorseal's
/// root branch weighs the recovery key's signature (`PolicySigned`); a
/// signature over another session's nonce refused. Oracle: specification -- TPM 2.0 Part
/// 3, section 23.3: `aHash` is `H(nonceTPM || expiration || cpHashA ||
/// policyRef)`, and the digest `H(H(0^32 || TPM_CC_PolicySigned ||
/// authObject.name) || policyRef)`.
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn policy_signed_takes_ecdsa_and_rsassa_over_the_session_s_nonce_and_refuses_another() {
    let (_directory, emulator) = started("tss2-signed");
    let context = opened(emulator.port());
    let parent = storage(&context);
    let ecdsa = Scheme {
        algorithm: 0x0018,
        hash: SHA256,
    };
    let rsassa = Scheme {
        algorithm: 0x0014,
        hash: SHA256,
    };
    let keys = [
        (
            signing(Parameters::Ecc {
                scheme: ecdsa,
                curve: 0x0003,
                x: Vec::new(),
                y: Vec::new(),
            }),
            ecdsa,
        ),
        (
            signing(Parameters::Rsa {
                scheme: rsassa,
                bits: 2048,
                exponent: 0,
                modulus: Vec::new(),
            }),
            rsassa,
        ),
    ];
    let reference = b"atomos policy";
    let expiration = 0_i32;
    for (template, scheme) in keys {
        let (private, public) = context
            .create(&parent, &[Auth::Password], &template, &[], &[])
            .expect("the signing key made");
        let key = context
            .load(&parent, &[Auth::Password], &private, &public)
            .expect("loaded");
        let name = context.tr_get_name(&key).expect("its name");
        let session = policy(&context);
        let nonce = context.trsess_get_nonce_tpm(&session).expect("its nonce");
        assert_eq!(nonce.len(), 32, "{scheme:?}");
        let a_hash = hashed(&[&nonce, &expiration.to_be_bytes(), &[], reference]);
        let signature = context
            .sign(&key, &[Auth::Password], &a_hash, scheme)
            .expect("aHash signed");
        assert!(
            matches!(
                (&signature, scheme.algorithm),
                (Signature::Ecdsa { .. }, 0x0018) | (Signature::Rsassa(_), 0x0014)
            ),
            "{signature:?}"
        );
        context
            .policy_signed(
                &key,
                &session,
                &nonce,
                &[],
                reference,
                expiration,
                &signature,
            )
            .expect("PolicySigned");
        assert_eq!(
            context.policy_get_digest(&session).expect("its digest"),
            hashed(&[
                &hashed(&[&[0; 32], &code::POLICY_SIGNED.to_be_bytes(), &name]),
                reference
            ]),
            "{scheme:?}"
        );
        let other = policy(&context);
        let another = context.trsess_get_nonce_tpm(&other).expect("its nonce");
        assert_ne!(another, nonce);
        assert_eq!(
            refused(context.policy_signed(
                &key,
                &other,
                &another,
                &[],
                reference,
                expiration,
                &signature
            )),
            Some(response::SIGNATURE),
            "{scheme:?}"
        );
    }
}

/// Verifies: TS-3, TS-4, TS-5. Technique: partition -- an ECDSA P-256
/// key outside the TPM, loaded as its public area alone into the owner's
/// hierarchy (`TPM2_LoadExternal`), whose signature over an approved
/// policy the TPM checks (`TPM2_VerifySignature`) and `TPM2_PolicyAuthorize`
/// takes the ticket of -- every key 00-sealroot names is ECDSA P-256 over
/// SHA-256 --; a signature over another policy refused. Oracle:
/// specification -- TPM 2.0 Part 3, section 23.16: `aHash` is
/// `H(approvedPolicy || policyRef)` (eq. (34)), and the session's digest
/// `H(H(0^32 || TPM_CC_PolicyAuthorize || keySign.name) || policyRef)`.
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn an_ecdsa_p_256_key_outside_the_tpm_authorises_a_policy_it_signed_and_no_other() {
    let (_directory, emulator) = started("tss2-external");
    let context = opened(emulator.port());
    let parent = storage(&context);
    let ecdsa = Scheme {
        algorithm: 0x0018,
        hash: SHA256,
    };
    // The signer: a key the TPM makes and signs with, standing in for one
    // outside it; the TPM is handed its point alone.
    let template = signing(Parameters::Ecc {
        scheme: ecdsa,
        curve: 0x0003,
        x: Vec::new(),
        y: Vec::new(),
    });
    let (private, public) = context
        .create(&parent, &[Auth::Password], &template, &[], &[])
        .expect("the signer made");
    let signer = context
        .load(&parent, &[Auth::Password], &private, &public)
        .expect("loaded");
    let Parameters::Ecc { x, y, .. } = Public::unmarshal(&public).expect("its area").parameters
    else {
        panic!("an ECC key's area");
    };
    let outside = Public {
        name_algorithm: SHA256,
        attributes: USER_WITH_AUTH | SIGN,
        policy: Vec::new(),
        parameters: Parameters::Ecc {
            scheme: ecdsa,
            curve: 0x0003,
            x,
            y,
        },
    }
    .marshal()
    .expect("its public area");
    let external = context
        .load_external(&outside, Entity::Hierarchy(Hierarchy::Owner))
        .expect("loaded as a public area alone");
    let name = context.tr_get_name(&external).expect("its name");
    let approved = {
        let session = trial(&context);
        context
            .policy_auth_value(&session)
            .expect("PolicyAuthValue");
        context.policy_get_digest(&session).expect("its digest")
    };
    let reference = b"atomos approval";
    let a_hash = hashed(&[&approved, reference]);
    let signature = context
        .sign(&signer, &[Auth::Password], &a_hash, ecdsa)
        .expect("aHash signed");
    assert!(
        matches!(signature, Signature::Ecdsa { .. }),
        "{signature:?}"
    );
    let ticket = context
        .verify_signature(&external, &a_hash, &signature)
        .expect("the signature checked");
    let session = policy(&context);
    context
        .policy_auth_value(&session)
        .expect("PolicyAuthValue");
    context
        .policy_authorize(&session, &approved, reference, &name, Some(&ticket))
        .expect("PolicyAuthorize");
    assert_eq!(
        context.policy_get_digest(&session).expect("its digest"),
        hashed(&[
            &hashed(&[&[0; 32], &code::POLICY_AUTHORIZE.to_be_bytes(), &name]),
            reference
        ])
    );
    // A signature over another policy is no signature of this one.
    let other = hashed(&[&[0x55; 32], reference]);
    assert_eq!(
        refused(context.verify_signature(&external, &other, &signature)),
        Some(response::SIGNATURE)
    );
}

/// An NV index's public area: `index`, its name taken in SHA-256,
/// `attributes`, `policy`, eight bytes of data.
fn nv_area(index: u32, attributes: u32, policy: &[u8]) -> Vec<u8> {
    NvPublic {
        index,
        name_algorithm: SHA256,
        attributes,
        policy: policy.to_vec(),
        size: 8,
    }
    .marshal()
    .expect("an NV area")
}

/// The digest of a policy that allows `TPM2_NV_Increment` alone.
fn incrementing(context: &Context) -> Vec<u8> {
    let session = trial(context);
    context
        .policy_command_code(&session, code::NV_INCREMENT)
        .expect("PolicyCommandCode");
    context.policy_get_digest(&session).expect("its digest")
}

/// Verifies: TS-3, TS-4, TS-5. Technique: partition -- an index written,
/// and each comparison of `TPM2_PolicyNV` 00-floorseal's branches make of
/// an index (`EQ`, `UNSIGNED_GE`, `UNSIGNED_LT`, `BITCLEAR`) holding and
/// failing on it. Oracle: specification -- TPM 2.0 Part 3, section 23.9
/// (`PolicyNV`: `H(0^32 || TPM_CC_PolicyNV || H(operandB || offset ||
/// operation) || nvIndex.name)`, `TPM_RC_POLICY` where it fails).
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn policy_nv_compares_an_index_as_part_3_says() {
    let (_directory, emulator) = started("tss2-policy-nv");
    let context = opened(emulator.port());
    let owner = Entity::Hierarchy(Hierarchy::Owner);
    let index = context
        .nv_define_space(
            owner,
            &[Auth::Password],
            &[],
            &nv_area(0x0150_0101, nv::AUTHWRITE | nv::AUTHREAD, &[]),
        )
        .expect("the index defined");
    context
        .nv_write(
            Entity::Object(&index),
            &index,
            &[Auth::Password],
            &5_u64.to_be_bytes(),
            0,
        )
        .expect("written");
    let (_, name) = context.nv_read_public(&index).expect("its public area");
    let compared = |operand: u64, operation: u16| {
        let session = policy(&context);
        context
            .policy_nv(
                Entity::Object(&index),
                &index,
                &session,
                &[Auth::Password],
                &operand.to_be_bytes(),
                0,
                operation,
            )
            .map(|()| context.policy_get_digest(&session).expect("its digest"))
    };
    for (operand, operation, holds) in [
        (5, operation::EQ, true),
        (4, operation::EQ, false),
        (5, operation::UNSIGNED_GE, true),
        (6, operation::UNSIGNED_GE, false),
        (6, operation::UNSIGNED_LT, true),
        (5, operation::UNSIGNED_LT, false),
        (0b1010, operation::BITCLEAR, true),
        (0b0100, operation::BITCLEAR, false),
    ] {
        let answered = compared(operand, operation);
        if holds {
            let arguments = hashed(&[
                &operand.to_be_bytes(),
                &0_u16.to_be_bytes(),
                &operation.to_be_bytes(),
            ]);
            assert_eq!(
                answered.expect("the comparison holds"),
                hashed(&[&[0; 32], &code::POLICY_NV.to_be_bytes(), &arguments, &name]),
                "{operand} {operation}"
            );
        } else {
            assert_eq!(
                refused(answered),
                Some(response::POLICY),
                "{operand} {operation}"
            );
        }
    }
    context
        .nv_undefine_space(owner, index, &[Auth::Password])
        .expect("the index undefined");
}

/// Verifies: TS-3, TS-4. Technique: partition -- a counter incremented in
/// a policy session that allows `TPM2_NV_Increment` alone, as 00-floorseal
/// writes the floor's counter under its policy, and refused in one
/// without it. Oracle: specification -- TPM 2.0 Part 3, sections 31.7
/// (`NV_Increment`) and 23.11 (`PolicyCommandCode`).
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn a_counter_is_incremented_in_a_policy_session_and_without_its_policy_never() {
    let (_directory, emulator) = started("tss2-counter");
    let context = opened(emulator.port());
    let owner = Entity::Hierarchy(Hierarchy::Owner);
    let increment = incrementing(&context);
    let counter = context
        .nv_define_space(
            owner,
            &[Auth::Password],
            &[],
            &nv_area(
                0x0150_0102,
                nv::COUNTER | nv::POLICYWRITE | nv::AUTHREAD,
                &increment,
            ),
        )
        .expect("the counter defined");
    for _ in 0..2 {
        let session = policy(&context);
        context
            .policy_command_code(&session, code::NV_INCREMENT)
            .expect("PolicyCommandCode");
        context
            .nv_increment(
                Entity::Object(&counter),
                &counter,
                &[Auth::Session(&session)],
            )
            .expect("incremented in the policy session");
    }
    let first = context
        .nv_read(Entity::Object(&counter), &counter, &[Auth::Password], 8, 0)
        .expect("read");
    let session = policy(&context);
    assert!(
        context
            .nv_increment(
                Entity::Object(&counter),
                &counter,
                &[Auth::Session(&session)]
            )
            .is_err(),
        "a session without its policy increments nothing"
    );
    assert_eq!(
        context
            .nv_read(Entity::Object(&counter), &counter, &[Auth::Password], 8, 0)
            .expect("read"),
        first
    );
}

/// The persistent handle the owner's storage parent is kept at for
/// atomos's sealing, as Setup keeps one (TPM 2.0 Part 2, section 7.5).
const KEPT: u32 = 0x8100_0001;

/// What the wire carried, through `interposed`, of `secret` sealed and
/// opened as atomos seals and opens one -- `atomos_cryptography::tpm`'s
/// `Tpm::seal` and `Tpm::unseal`, under the storage parent kept at
/// [`KEPT`] and PCR 7's policy --: the command `TPM2_Create` carried and
/// the answer to `TPM2_Unseal`.
fn carried_by_atomos(interposed: &Interposed, secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use atomos_cryptography::tpm::{Device, Sealing, Step, Tpm};
    let pcr_7 = {
        let context = opened(interposed.port());
        let parent = storage(&context);
        context
            .evict_control(
                Entity::Hierarchy(Hierarchy::Owner),
                &parent,
                &[Auth::Password],
                KEPT,
            )
            .expect("the parent kept");
        let session = trial(&context);
        context
            .policy_pcr(&session, &[], SHA256, &[7])
            .expect("PolicyPCR");
        context.policy_get_digest(&session).expect("its digest")
    };
    let mut tpm = Tpm::open(Device::Emulator {
        port: interposed.port(),
    })
    .expect("the TPM answers");
    let sealing = Sealing {
        attributes: FIXED,
        policy: pcr_7.try_into().expect("a SHA-256 digest"),
    };
    let pair = tpm.seal(KEPT, &sealing, secret, None).expect("sealed");
    let opened = tpm
        .unseal(KEPT, &pair, &[Step::Pcrs(vec![7])], None)
        .expect("unsealed");
    assert_eq!(opened.expose_secret(), secret);
    last_carried(interposed)
}

/// The last `TPM2_Create` `interposed` carried, and the last answer to
/// `TPM2_Unseal`.
fn last_carried(interposed: &Interposed) -> (Vec<u8>, Vec<u8>) {
    (
        interposed
            .said(code::CREATE)
            .pop()
            .expect("TPM2_Create carried"),
        interposed
            .heard(code::UNSEAL)
            .pop()
            .expect("TPM2_Unseal answered"),
    )
}

/// The breaker's: what the wire carried, through `interposed`, of `secret`
/// sealed and opened through the binding in the password session, which
/// encrypts nothing.
fn carried_in_the_clear(interposed: &Interposed, secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let context = opened(interposed.port());
    let parent = storage(&context);
    let (private, public) = context
        .create(&parent, &[Auth::Password], &sealed(&[]), secret, &[])
        .expect("sealed");
    let object = context
        .load(&parent, &[Auth::Password], &private, &public)
        .expect("loaded");
    let opened = context
        .unseal(&object, &[Auth::Password])
        .expect("unsealed");
    assert_eq!(opened.expose_secret(), secret);
    last_carried(interposed)
}

/// Verifies: REQ-TPM-6, TS-3, TS-4. Technique: fault-injection --
/// norms-r4-7 (a): what a bus between the processor and the TPM shows of
/// `TPM2_Create` carrying a key K and `TPM2_Unseal`'s answer with it, as
/// atomos seals and opens K (`Tpm::seal`, `Tpm::unseal`: a session salted
/// by the storage parent, `decrypt` and `encrypt`); the breaker, the
/// password session, shows K in both. Oracle: specification -- TPM 2.0
/// Part 1, section 21: a session's `decrypt` encrypts a command's first
/// parameter, its `encrypt` a response's.
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn atomos_s_sealing_keeps_k_off_the_wire_in_create_and_unseal_and_a_password_session_shows_it() {
    let (_directory, emulator) = started("tss2-wire");
    let interposed = Interposed::before(&emulator);
    let secret = b"K: the vault's key, 32 bytes!!!!";
    let shows = |bytes: &[u8]| bytes.windows(secret.len()).any(|window| window == secret);
    let (created, unsealed) = carried_by_atomos(&interposed, secret);
    assert!(!shows(&created), "K crossed in TPM2_Create: {created:02x?}");
    assert!(
        !shows(&unsealed),
        "K crossed in TPM2_Unseal: {unsealed:02x?}"
    );
    let (created, unsealed) = carried_in_the_clear(&interposed, secret);
    assert!(shows(&created), "the breaker's TPM2_Create shows K");
    assert!(shows(&unsealed), "the breaker's TPM2_Unseal shows K");
}

/// Verifies: TS-3. Technique: fault-injection -- a breaker that leaks
/// handles. Oracle: specification -- TPM 2.0 Part 3, section 12.2: a TPM
/// holds few transient objects (libtpms: three) and answers
/// `TPM_RC_OBJECT_MEMORY` when they are taken.
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn a_dropped_object_is_flushed_and_forgotten_ones_fill_the_tpm() {
    /// `TPM_RC_OBJECT_MEMORY`.
    const OBJECT_MEMORY: u32 = 0x902;
    let (_directory, emulator) = started("tss2-leak");
    let context = opened(emulator.port());
    let parent = storage(&context);
    let (private, public) = context
        .create(&parent, &[Auth::Password], &sealed(&[]), b"leak", &[])
        .expect("sealed");
    let load = || context.load(&parent, &[Auth::Password], &private, &public);
    for _ in 0..16 {
        drop(load().expect("loaded, as each before it was flushed"));
    }
    let mut leaked = 0;
    let refusal = loop {
        match load() {
            Ok(object) => {
                std::mem::forget(object);
                leaked += 1;
                assert!(leaked < 64, "the TPM took {leaked} objects never flushed");
            }
            Err(why) => break why,
        }
    };
    assert!(leaked >= 1, "no object was leaked");
    assert_eq!(refusal.response(), Some(OBJECT_MEMORY));
}

/// Verifies: TS-5, TS-6. Technique: partition -- the clock read twice, the
/// commands and the permanent properties asked, the latter in an audit
/// session whose digest is signed. Oracle: specification -- TPM 2.0 Part 3,
/// section 29.1 (`ReadClock`'s clock never runs back), section 30.2
/// (`GetCapability`), and Part 1, section 19.6.13: the session's audit
/// digest `H(0^32 || cpHash || rpHash)`, `cpHash` and `rpHash` worked out from
/// the bytes the wire carried.
#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn the_clock_runs_on_and_capabilities_read_and_their_audit_is_part_1_s_digest() {
    /// `TPM_CAP_COMMANDS`, `TPM_CAP_TPM_PROPERTIES`, `TPM_PT_PERMANENT`.
    const COMMANDS: u32 = 0x0000_0002;
    const PROPERTIES: u32 = 0x0000_0006;
    const PERMANENT: u32 = 0x0000_0200;
    let (_directory, emulator) = started("tss2-clock");
    let interposed = Interposed::before(&emulator);
    let context = opened(interposed.port());
    let first = context.read_clock().expect("ReadClock");
    let second = context.read_clock().expect("ReadClock");
    assert!(second.clock >= first.clock, "{first:?} {second:?}");
    assert!(second.time >= first.time, "{first:?} {second:?}");
    assert!(second.safe, "{second:?}");
    assert_eq!(second.reset_count, first.reset_count);
    let (commands, _) = context
        .get_capability(&[], COMMANDS, 0x0000_011f, 256)
        .expect("the commands");
    let Capability::Commands(commands) = commands else {
        panic!("not the commands: {commands:?}");
    };
    assert!(
        commands
            .iter()
            .any(|attributes| attributes & 0xffff == code::UNSEAL),
        "{commands:x?}"
    );
    let parent = storage(&context);
    let audit = context
        .start_auth_session(Some(&parent), None, SessionKind::Hmac, false, SHA256)
        .expect("an audit session");
    let audited = session::AUDIT | session::CONTINUE;
    context
        .trsess_set_attributes(&audit, audited, audited)
        .expect("its attributes set");
    let (permanent, _) = context
        .get_capability(&[Auth::Session(&audit)], PROPERTIES, PERMANENT, 1)
        .expect("the permanent properties");
    let Capability::Properties(properties) = permanent else {
        panic!("not the properties: {permanent:?}");
    };
    assert_eq!(properties.first().map(|(tag, _)| *tag), Some(PERMANENT));
    let ecdsa = Scheme {
        algorithm: 0x0018,
        hash: SHA256,
    };
    let (private, public) = context
        .create(
            &parent,
            &[Auth::Password],
            &signing(Parameters::Ecc {
                scheme: ecdsa,
                curve: 0x0003,
                x: Vec::new(),
                y: Vec::new(),
            }),
            &[],
            &[],
        )
        .expect("the signing key made");
    let signer = context
        .load(&parent, &[Auth::Password], &private, &public)
        .expect("loaded");
    let attested = context
        .get_session_audit_digest(&signer, &audit, &[Auth::Password, Auth::Password], b"fresh")
        .expect("the audit digest signed");
    let command = interposed
        .said(code::GET_CAPABILITY)
        .pop()
        .expect("carried");
    let answer = interposed
        .heard(code::GET_CAPABILITY)
        .pop()
        .expect("answered");
    let wide = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 4)
            .map(|four| u32::from_be_bytes(four.try_into().expect("four")))
            .and_then(|size| usize::try_from(size).ok())
            .expect("a size")
    };
    // The command: its header, the authorization area's size and the
    // area, then its parameters. The answer: its header, the parameters'
    // size and the parameters.
    let parameters = command
        .get(14 + wide(&command, 10)..)
        .expect("the command's parameters");
    let answered = answer
        .get(14..14 + wide(&answer, 10))
        .expect("the answer's parameters");
    let capability = code::GET_CAPABILITY.to_be_bytes();
    let cp_hash = hashed(&[&capability, parameters]);
    let rp_hash = hashed(&[&0_u32.to_be_bytes(), &capability, answered]);
    let expected = hashed(&[&[0; 32], &cp_hash, &rp_hash]);
    // TPMS_ATTEST ends with TPMS_SESSION_AUDIT_INFO, whose digest is last.
    assert!(
        attested.attested.ends_with(&expected),
        "{:02x?} does not end with {expected:02x?}",
        attested.attested
    );
}
