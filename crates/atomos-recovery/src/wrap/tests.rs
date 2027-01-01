// SPDX-License-Identifier: Apache-2.0

//! The one wrap to a recovery key: a key wrapped to a code's recovery key
//! opens by that code for that scope and use, for every kind, and by no
//! other code, kind, scope or use (coretech-r4's breakers).

use atomos_cryptography::hpke::Wrapped;
use atomos_secret::Key;

use super::{Recipient, Unwrapped, Wrapping};
use crate::code::{Code, Scope};
use crate::kind::{Kind, PersonalRecoveryCode, ProjectRecoveryKey, ReleaseRoot};

/// The scope `name`.
fn scope(name: &str) -> Scope {
    Scope::named(name).expect("a scope")
}

/// The key of `byte`s.
fn key(byte: u8) -> Key {
    Key::new(Box::new([byte; 32]))
}

/// A code of the kind `K`, drawn.
fn drawn<K: Kind>() -> Code<K> {
    Code::generated().expect("randomness")
}

/// A key wrapped to a new code of the kind `K` opens by it, and not by
/// another code of the kind, another scope or another use.
fn round<K: Kind>() {
    let code = drawn::<K>();
    let recipient = code.recipient(&scope("ada")).expect("derived");
    let wrapped = recipient.wrap(b"collection 1", &key(5)).expect("wrapped");
    let opened = code
        .unwrap(&scope("ada"), b"collection 1", &wrapped)
        .expect("opened");
    assert_eq!(opened.expose_secret(), &[5; 32]);
    let refused = [
        drawn::<K>().unwrap(&scope("ada"), b"collection 1", &wrapped),
        code.unwrap(&scope("grace"), b"collection 1", &wrapped),
        code.unwrap(&scope("ada"), b"collection 2", &wrapped),
    ];
    for refused in refused {
        assert!(
            matches!(refused, Err(Unwrapped::Unopened { kind }) if kind == K::NAME),
            "{refused:?}"
        );
    }
}

/// Verifies: REQ-SECRETS-95. Technique: partition (each kind; another code,
/// scope, purpose). Oracle: specification.
#[test]
fn a_key_wrapped_to_a_code_of_every_kind_opens_by_it_for_its_scope_and_use_alone() {
    round::<PersonalRecoveryCode>();
    round::<ProjectRecoveryKey>();
    round::<ReleaseRoot>();
}

/// Verifies: REQ-SECRETS-95. Technique: partition (each other kind).
/// Oracle: specification.
#[test]
fn a_code_of_another_kind_opens_nothing_wrapped_to_a_kind_it_is_not() {
    // The same secret as another kind: the kind is in the seed's label and
    // in the wrap's `info`, so the wrap is another's.
    let person = drawn::<PersonalRecoveryCode>();
    let wrapped = person
        .recipient(&scope("ada"))
        .expect("derived")
        .wrap(b"collection 1", &key(5))
        .expect("wrapped");
    let project: Code<ProjectRecoveryKey> = person.as_kind();
    let refused = project.unwrap(&scope("ada"), b"collection 1", &wrapped);
    assert!(
        matches!(
            refused,
            Err(Unwrapped::Unopened { kind }) if kind == ProjectRecoveryKey::NAME
        ),
        "{refused:?}"
    );
}

#[test]
fn a_kept_recipient_reads_again_and_is_verified_by_its_code() {
    let code = drawn::<PersonalRecoveryCode>();
    let recipient = code.recipient(&scope("ada")).expect("derived");
    let kept: Recipient<PersonalRecoveryCode> =
        Recipient::read(scope("ada"), recipient.bytes()).expect("read");
    assert_eq!(kept.bytes(), recipient.bytes());
    assert_eq!(kept.scope(), &scope("ada"));
    let public: Box<[u8; atomos_cryptography::hpke::PUBLIC_KEY]> =
        Box::new(kept.bytes().try_into().expect("its length"));
    code.verify::<Wrapping>(&scope("ada"), &public)
        .expect("the code makes it");
    assert!(
        drawn::<PersonalRecoveryCode>()
            .verify::<Wrapping>(&scope("ada"), &public)
            .is_err()
    );
    // What it wraps, the code opens.
    let wrapped = kept.wrap(b"collection 1", &key(6)).expect("wrapped");
    let read = Wrapped::read(wrapped.bytes()).expect("its one form");
    let opened = code
        .unwrap(&scope("ada"), b"collection 1", &read)
        .expect("opened");
    assert_eq!(opened.expose_secret(), &[6; 32]);
    assert!(Recipient::<PersonalRecoveryCode>::read(scope("ada"), &[0; 12]).is_err());
}

#[test]
fn a_recipient_prints_its_kind_and_scope_alone() {
    let recipient = drawn::<ReleaseRoot>()
        .recipient(&scope("atomos 1.0"))
        .expect("derived");
    let printed = format!("{recipient:?}");
    assert!(printed.starts_with("Recipient { kind: "), "{printed}");
    assert!(printed.contains("\"atomos 1.0\""), "{printed}");
    assert!(printed.ends_with(".. }"), "{printed}");
    let cloned = recipient.clone();
    assert_eq!(cloned.bytes(), recipient.bytes());
}
