// SPDX-License-Identifier: Apache-2.0

//! The engine as its callers use it, through its public interface alone: a
//! code made by its ceremony, written down from its presentation, typed
//! back, verified against the public half its record holds, used and
//! recorded in its kind's ledger, and replaced by its kind's authority.

use std::time::Duration;

use atomos_recovery::{
    Act, Ceremony, Construction, Event, KeyName, KindName, Language, Ledger, Outcome,
    PersonalRecoveryCode, Presentation, PreviousCode, ProjectRecoveryKey, Refusal, Scope, State,
    Unrooted, Unverified, read,
};
use atomos_secret::Key;

/// The test's key construction: the seed's first sixteen bytes stand for a
/// public half, as an Ed25519 key's is made of its seed.
struct Halved;

atomos_error::error! {
    /// The construction never refuses.
    #[error("never")]
    #[derive(Debug)]
    struct Never;
}

impl Construction for Halved {
    const KEY: KeyName = KeyName::SshEd25519;
    type Public = [u8; 16];
    type Error = Never;
    fn public(seed: &Key) -> Result<[u8; 16], Never> {
        let mut half = [0u8; 16];
        half.copy_from_slice(&seed.expose_secret()[..16]);
        Ok(half)
    }
}

/// A ledger of one kind, keeping the events it is given.
struct Kept<K: atomos_recovery::Kind>(Vec<Event<K>>);

impl<K: atomos_recovery::Kind> Ledger<K> for Kept<K> {
    fn rooted(&self) -> bool {
        self.0.iter().any(|event| event.act() == Act::Made)
    }

    fn record(&mut self, event: Event<K>) {
        self.0.push(event);
    }
}

/// A new code of the kind `K` for `scope`, carried through its ceremony
/// with every word typed back: what its paper says, and the public half the
/// record then holds.
fn made<K: atomos_recovery::Kind>(
    language: Language,
    scope: &Scope,
    ledger: &mut Kept<K>,
) -> (String, [u8; 16]) {
    let first = Unrooted::of(ledger).expect("no code of the kind yet");
    let mut ceremony = Ceremony::<K>::begin(&first, language).expect("randomness");
    ceremony.show(Duration::ZERO);
    let paper = ceremony
        .presentation(K::SHOWN[0], &scope.to_string())
        .expect("shown where the kind is")
        .rows_text()
        .expose_secret()
        .to_owned();
    let State::Confirming { asked } = ceremony
        .written(Duration::from_secs(20))
        .expect("drawn")
        .clone()
    else {
        panic!("confirming");
    };
    let words: Vec<&str> = paper
        .split_whitespace()
        .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
        .collect();
    let typed: Vec<&str> = asked.iter().map(|position| words[position - 1]).collect();
    let Outcome::Confirmed(confirmed) = ceremony.confirm(&typed.join(" "), Duration::from_secs(40))
    else {
        panic!("typed from the paper");
    };
    ledger.record(confirmed.event());
    let (committed, event) = confirmed.commit();
    ledger.record(event);
    let seed = committed.code().seed(scope, Halved::KEY).expect("derived");
    (paper, Halved::public(&seed).expect("a key"))
}

#[test]
fn the_project_s_key_is_made_written_typed_back_verified_and_its_use_recorded() {
    let office = Scope::named("office").expect("a name");
    let mut ledger = Kept::<ProjectRecoveryKey>(Vec::new());
    let (paper, public) = made(Language::English, &office, &mut ledger);
    // Typed back from the paper, as a person types it, in capitals.
    let reading = read::<ProjectRecoveryKey>(&paper.to_uppercase(), None).expect("reads");
    assert_eq!(reading.detected(), Some("this looks like an English code"));
    let verified = reading
        .verified::<Halved>(&office, &public)
        .expect("the project's");
    ledger.record(verified.used());
    let acts: Vec<Act> = ledger.0.iter().map(Event::act).collect();
    assert_eq!(acts, [Act::Confirmed, Act::Made, Act::Used]);
    assert!(
        ledger
            .0
            .iter()
            .all(|event| event.kind() == KindName::ProjectRecoveryKey)
    );
    // The same paper opens no other project.
    let home = Scope::named("home").expect("a name");
    let other = read::<ProjectRecoveryKey>(&paper, Some(Language::English))
        .expect("reads")
        .verified::<Halved>(&home, &public);
    assert!(matches!(other, Err(Unverified::Other { .. })));
}

#[test]
fn a_person_s_code_is_refused_where_the_project_s_key_is_asked_for() {
    let anna = Scope::named("anna").expect("a name");
    let mut ledger = Kept::<PersonalRecoveryCode>(Vec::new());
    let (paper, public) = made(Language::German, &anna, &mut ledger);
    assert_eq!(
        read::<ProjectRecoveryKey>(&paper, None).err(),
        Some(Refusal::OtherKind {
            expected: KindName::ProjectRecoveryKey,
            found: KindName::PersonalRecoveryCode
        })
    );
    // As what it is, with one word miscopied, it is read, corrected and
    // named -- and replaced by itself alone.
    let mut words: Vec<&str> = paper
        .split_whitespace()
        .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
        .collect();
    let at = 25;
    words[at] = if words[at] == "abbau" {
        "abbild"
    } else {
        "abbau"
    };
    let reading = read::<PersonalRecoveryCode>(&words.join(" "), None).expect("corrected");
    let correction = reading.corrected().expect("one word").to_string();
    assert!(
        correction.starts_with("word 26 is probably '"),
        "{correction}"
    );
    let verified = reading.verified::<Halved>(&anna, &public).expect("anna's");
    // Her record holds a code now: none is begun anew without the old one.
    assert!(Unrooted::of(&ledger).is_none());
    let mut ceremony =
        Ceremony::<PersonalRecoveryCode>::replace(&PreviousCode::of(verified), Language::German)
            .expect("randomness");
    assert!(matches!(
        ceremony.show(Duration::ZERO),
        State::Shown { seen: true }
    ));
}

#[test]
fn the_blank_sheet_holds_the_layout_and_nothing_of_a_code() {
    let sheet = Presentation::blank_sheet::<ProjectRecoveryKey>("office", Language::English)
        .expect("the project's key has its blank sheet");
    let text = sheet.text();
    assert!(
        text.expose_secret()
            .starts_with("PROJECT RECOVERY KEY: opens office's machines and backups\n")
    );
    assert!(
        text.expose_secret()
            .lines()
            .skip(2)
            .take(9)
            .all(|line| line.split_whitespace().all(|token| token
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'_')))
    );
}
