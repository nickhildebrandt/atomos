// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: the server's store in memory, which a test
//! may change as an adversary would; the person's devices and a roster of
//! them; the person's recovery code, read from its words; and a note, the
//! content of the tests' collections.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::rc::Rc;

use atomos_collection::batch::RecordKind;
use atomos_collection::id::{CollectionId, DeviceId, Head, RecordId};
use atomos_collection::roster::{Act, Device, Roster};
use atomos_collection::suite::Suite;
use atomos_collection::{Author, Collection, Content, Reached, Synchronised};
use atomos_cryptography::hpke::PrivateKey;
use atomos_cryptography::signature::SigningKey;
use atomos_ledger::store::{Created, HEAD, Store, Swapped};
use atomos_recovery::{PersonalRecoveryCode, Reading, Recipient, Scope, read};
use atomos_secret::{Buffer, Key};

/// What the server keeps: every key's bytes, the head among them.
pub(crate) type Kept = BTreeMap<String, Vec<u8>>;

/// The server's store, shared by every device that opens it, and changed
/// by a test as an adversary would.
#[derive(Debug, Clone, Default)]
pub(crate) struct Server(pub(crate) Rc<RefCell<Kept>>);

impl Server {
    /// What it keeps now.
    pub(crate) fn kept(&self) -> Kept {
        self.0.borrow().clone()
    }

    /// What it keeps replaced by `kept`.
    pub(crate) fn restore(&self, kept: Kept) {
        *self.0.borrow_mut() = kept;
    }
}

impl Store for Server {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, io::Error> {
        Ok(self.0.borrow().get(key).cloned())
    }

    fn create(&self, key: &str, bytes: &[u8]) -> Result<Created, io::Error> {
        let mut kept = self.0.borrow_mut();
        Ok(match kept.get(key) {
            None => {
                kept.insert(key.to_owned(), bytes.to_vec());
                Created::Written
            }
            Some(found) if found == bytes => Created::Present,
            Some(found) => Created::Collided(found.clone()),
        })
    }

    fn remove(&self, key: &str) -> Result<(), io::Error> {
        self.0.borrow_mut().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, io::Error> {
        let below = format!("{prefix}/");
        let mut names: Vec<String> = self
            .0
            .borrow()
            .keys()
            .filter_map(|key| key.strip_prefix(&below))
            .map(|rest| rest.split('/').next().unwrap_or(rest).to_owned())
            .collect();
        names.dedup();
        Ok(names)
    }

    fn head(&self) -> Result<Option<Vec<u8>>, io::Error> {
        self.read(HEAD)
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> Result<Swapped, io::Error> {
        let mut kept = self.0.borrow_mut();
        let found = kept.get(HEAD).cloned();
        if found.as_deref() != expected {
            return Ok(Swapped::Stale(found));
        }
        kept.insert(HEAD.to_owned(), head.to_vec());
        Ok(Swapped::Moved)
    }
}

/// A note: the tests' collections' content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note(pub(crate) Vec<u8>);

atomos_error::error! {
    /// A note's bytes that are no note: none are.
    #[error("never")]
    #[derive(Debug)]
    pub(crate) struct Never;
}

impl Content for Note {
    type Malformed = Never;

    fn kind(&self) -> RecordKind {
        RecordKind(7)
    }

    fn write(&self, into: &mut Buffer) {
        into.extend_from_slice(&self.0);
    }

    fn read(_: RecordKind, bytes: &[u8]) -> Result<Self, Never> {
        Ok(Self(bytes.to_vec()))
    }
}

/// A device of the person's: its identifier, the seed of its signing key
/// and the material of its key pair, each from one byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Party(pub(crate) u8);

impl Party {
    /// Its identifier.
    pub(crate) fn id(self) -> DeviceId {
        DeviceId::of([self.0; 16])
    }

    /// The seed of its signing key.
    pub(crate) fn seed(self) -> Key {
        Key::new(Box::new([self.0; 32]))
    }

    /// Its key pair.
    pub(crate) fn holder(self) -> PrivateKey {
        PrivateKey::derive(&atomos_secret::bytes(&[self.0 ^ 0x80; 32])).expect("a key pair")
    }

    /// As the roster knows it.
    pub(crate) fn device(self) -> Device {
        Device {
            id: self.id(),
            signing: SigningKey::from_seed(&self.seed()).expect("a key").public(),
            encryption: self.holder().public_key().clone(),
            suite: Suite::HpkeMlkem1024P384,
        }
    }

    /// As a collection is opened on it.
    pub(crate) fn author(self) -> Author {
        Author::new(self.id(), self.seed(), self.holder())
    }
}

/// A roster of fixed devices: those it names, those a key is wrapped to,
/// what each may do, and the person's recovery key.
pub(crate) struct Fixed {
    pub(crate) devices: Vec<Device>,
    pub(crate) recipients: Vec<DeviceId>,
    pub(crate) denied: Vec<(DeviceId, Act)>,
    pub(crate) recovery: Recipient<PersonalRecoveryCode>,
    pub(crate) head: Head,
}

impl Fixed {
    /// A roster of `parties`, every one a recipient and allowed every act,
    /// its recovery key `recovery`'s.
    pub(crate) fn of(parties: &[Party], recovery: Recipient<PersonalRecoveryCode>) -> Self {
        Self {
            devices: parties.iter().map(|party| party.device()).collect(),
            recipients: parties.iter().map(|party| party.id()).collect(),
            denied: Vec::new(),
            recovery,
            head: Head::EMPTY,
        }
    }
}

impl Roster for Fixed {
    fn head(&self) -> Head {
        self.head
    }

    fn devices(&self) -> &[Device] {
        &self.devices
    }

    fn recipients(&self) -> Vec<DeviceId> {
        self.recipients.clone()
    }

    fn admits(&self, device: &DeviceId, act: Act, _: &Head) -> bool {
        !self.denied.contains(&(*device, act))
    }

    fn recovery(&self) -> &Recipient<PersonalRecoveryCode> {
        &self.recovery
    }
}

/// The scope of the tests' recovery code.
pub(crate) fn scope() -> Scope {
    Scope::named("ada").expect("a scope")
}

/// The words of the person's recovery code the tests open their
/// collections with: the code of the 32 bytes 0x11, its check words made by
/// an independent computation of the format (Python, from the format's
/// description, which gives atomos-recovery's own known answer too).
const WORDS: &str = "canal mass dust captain baby mass dust captain baby mass dust captain baby \
                     mass dust captain baby mass dust captain baby mass dust captain height \
                     sport remove";

/// Another code of the person's kind, of the 32 bytes 0x22, made the same
/// way: one that opens nothing of the tests'.
const OTHER_WORDS: &str = "cancel baby mass dust captain baby mass dust captain baby mass dust \
                           captain baby mass dust captain baby mass dust captain baby mass \
                           dust describe income case";

/// The person's recovery code, read from its words as a recovering device
/// reads it.
pub(crate) fn code() -> Reading<PersonalRecoveryCode> {
    read::<PersonalRecoveryCode>(WORDS, None).expect("the words of a code")
}

/// Another recovery code of the person's kind.
pub(crate) fn another_code() -> Reading<PersonalRecoveryCode> {
    read::<PersonalRecoveryCode>(OTHER_WORDS, None).expect("the words of a code")
}

/// A recovery key no test opens: the public half of a key pair of its own.
pub(crate) fn recovery() -> Recipient<PersonalRecoveryCode> {
    let pair = PrivateKey::derive(&atomos_secret::bytes(&[0x55; 32])).expect("a key pair");
    Recipient::read(scope(), pair.public_key().bytes()).expect("a recipient")
}

/// The record of `byte`s.
pub(crate) fn record(byte: u8) -> RecordId {
    RecordId::of([byte; 16])
}

/// The tests' collection.
pub(crate) fn notes() -> CollectionId {
    CollectionId::of([0xc0; 16])
}

/// The collection on `server`, opened on `party` among `roster`, against
/// `pinned` where the device holds a checkpoint.
pub(crate) fn opened<R: Reached>(
    server: &Server,
    party: Party,
    roster: &Fixed,
    pinned: Option<&str>,
) -> Result<Collection<Server, Note, R>, atomos_collection::Unopened> {
    Collection::open(server.clone(), notes(), party.author(), roster, pinned)
}

/// The synchronised collection on `server`, opened on `party`, which it
/// must open.
pub(crate) fn synchronised(
    server: &Server,
    party: Party,
    roster: &Fixed,
) -> Collection<Server, Note, Synchronised> {
    opened::<Synchronised>(server, party, roster, None).expect("opened")
}
