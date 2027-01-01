// SPDX-License-Identifier: Apache-2.0

//! A person's end-to-end collection (decision 0316 points 3 and 4,
//! passwordmanagerdesign §4.2-§4.4 with personalsecrets' changes; roadmap
//! M22.270): what the person's devices write, sealed so that the server
//! that keeps it -- Identity -- orders it and reads nothing, generic over
//! the collection's content and without input or output. The passwords'
//! collections (23-credentialmerge) and the settings' (24-settingssyncmodel)
//! are both written on it; the person's roster, which says whose devices
//! write it, is 23-credentialroster's, read here through one trait
//! ([`roster::Roster`]).
//!
//! - **One log of atomos-ledger** (decision 0307): each collection one log,
//!   each entry one device's [`batch`] -- its records, removals, keys and
//!   pruning statements under one signature of RFC 10073's composite --,
//!   its order, rollback and forks the ledger's checkpoints and proofs, its
//!   pruning the ledger's ([`Collection`]).
//! - **Each record sealed under a key used once** ([`record`]):
//!   AES-256-GCM under a key HKDF-SHA-384 derives from the collection's
//!   key with a salt drawn inside the seal, bound to its collection,
//!   record, generation, kind, author and place, and padded to steps of
//!   512 bytes.
//! - **The collection's key, one for each generation** ([`key`]): wrapped
//!   by the one HPKE wrap to every device the roster names, each wrap
//!   naming its recipient's [`suite`] from a closed list, and to the
//!   person's recovery key through atomos-recovery's one wrap, with the
//!   key's commitment over the wraps.
//! - **The reseal** ([`Collection::reseal`]): every record that stands
//!   sealed anew under a new generation, and a pruning statement for what
//!   went before, in one append.
//! - **Local collections** ([`Local`]): the same form, kept off every
//!   transport by their type.
//!
//! No service keeps a collection with this crate before Identity's keeping
//! (M6.33, 24-identitycredentials: the append lock an argument of
//! `atomos_ledger::Log::among`) and the roster (M22.270's
//! 23-credentialroster: a pruning only with a removal, a removed device's
//! key signing no accepted head, the view after its author's removal) are
//! in.
//!
//! A collection begun on a device, a record written and read back, and what
//! the server is offered of it holding nothing of the record in the clear:
//!
//! ```
//! use atomos_collection::batch::RecordKind;
//! use atomos_collection::id::{CollectionId, DeviceId, Head, RecordId};
//! use atomos_collection::roster::{Act, Device, Roster};
//! use atomos_collection::suite::Suite;
//! use atomos_collection::{Author, Change, Collection, Content, Synchronised};
//! use atomos_cryptography::hpke::PrivateKey;
//! use atomos_cryptography::signature::SigningKey;
//! use atomos_ledger::store::{Created, HEAD, Store, Swapped};
//! use atomos_recovery::{PersonalRecoveryCode, Recipient};
//! use atomos_secret::{Buffer, Key};
//!
//! /// A note, the content of this collection's records.
//! struct Note(String);
//!
//! impl Content for Note {
//!     type Malformed = std::str::Utf8Error;
//!     fn kind(&self) -> RecordKind {
//!         RecordKind(1)
//!     }
//!     fn write(&self, into: &mut Buffer) {
//!         into.extend_from_slice(self.0.as_bytes());
//!     }
//!     fn read(_: RecordKind, bytes: &[u8]) -> Result<Self, Self::Malformed> {
//!         Ok(Self(std::str::from_utf8(bytes)?.to_owned()))
//!     }
//! }
//!
//! /// The server's store, kept in memory here.
//! #[derive(Default)]
//! struct Server(std::cell::RefCell<std::collections::BTreeMap<String, Vec<u8>>>);
//!
//! impl Store for Server {
//!     fn read(&self, key: &str) -> Result<Option<Vec<u8>>, std::io::Error> {
//!         Ok(self.0.borrow().get(key).cloned())
//!     }
//!     fn create(&self, key: &str, bytes: &[u8]) -> Result<Created, std::io::Error> {
//!         let mut kept = self.0.borrow_mut();
//!         Ok(match kept.get(key) {
//!             None => {
//!                 kept.insert(key.to_owned(), bytes.to_vec());
//!                 Created::Written
//!             }
//!             Some(found) if found == bytes => Created::Present,
//!             Some(found) => Created::Collided(found.clone()),
//!         })
//!     }
//!     fn remove(&self, key: &str) -> Result<(), std::io::Error> {
//!         self.0.borrow_mut().remove(key);
//!         Ok(())
//!     }
//!     fn list(&self, prefix: &str) -> Result<Vec<String>, std::io::Error> {
//!         let below = format!("{prefix}/");
//!         let mut names: Vec<String> = self.0.borrow().keys()
//!             .filter_map(|key| key.strip_prefix(&below))
//!             .map(|rest| rest.split('/').next().unwrap_or(rest).to_owned())
//!             .collect();
//!         names.dedup();
//!         Ok(names)
//!     }
//!     fn head(&self) -> Result<Option<Vec<u8>>, std::io::Error> {
//!         self.read(HEAD)
//!     }
//!     fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> Result<Swapped, std::io::Error> {
//!         let mut kept = self.0.borrow_mut();
//!         let found = kept.get(HEAD).cloned();
//!         if found.as_deref() != expected {
//!             return Ok(Swapped::Stale(found));
//!         }
//!         kept.insert(HEAD.to_owned(), head.to_vec());
//!         Ok(Swapped::Moved)
//!     }
//! }
//!
//! /// A roster of one device, which may do everything.
//! struct One(Vec<Device>, Recipient<PersonalRecoveryCode>);
//!
//! impl Roster for One {
//!     fn head(&self) -> Head {
//!         Head::EMPTY
//!     }
//!     fn devices(&self) -> &[Device] {
//!         &self.0
//!     }
//!     fn recipients(&self) -> Vec<DeviceId> {
//!         self.0.iter().map(|device| device.id).collect()
//!     }
//!     fn admits(&self, _: &DeviceId, _: Act, _: &Head) -> bool {
//!         true
//!     }
//!     fn recovery(&self) -> &Recipient<PersonalRecoveryCode> {
//!         &self.1
//!     }
//! }
//!
//! let seed = Key::new(Box::new([7; 32]));
//! let holder = PrivateKey::derive(&atomos_secret::bytes(&[8; 32]))?;
//! let id = DeviceId::drawn()?;
//! let device = Device {
//!     id,
//!     signing: SigningKey::from_seed(&seed)?.public(),
//!     encryption: holder.public_key().clone(),
//!     suite: Suite::HpkeMlkem1024P384,
//! };
//! let recovery = PrivateKey::derive(&atomos_secret::bytes(&[9; 32]))?;
//! let scope = atomos_recovery::Scope::named("ada")?;
//! let roster = One(vec![device], Recipient::read(scope, recovery.public_key().bytes())?);
//!
//! let store = Server::default();
//! let notes = CollectionId::drawn()?;
//! let mut collection: Collection<_, Note, Synchronised> =
//!     Collection::open(store, notes, Author::new(id, seed, holder), &roster, None)?;
//! collection.begin(&roster)?;
//! let record = RecordId::drawn()?;
//! let note = Note("the door code is 4711".to_owned());
//! collection.write(&roster, &[Change::Put { record, content: &note }])?;
//! assert_eq!(collection.read(record)?.0, "the door code is 4711");
//!
//! let offered = collection.offered(0)?;
//! assert_eq!(offered.batches.len(), 2);
//! let kept = offered.batches.concat();
//! assert!(!kept.windows(13).any(|bytes| bytes == b"the door code"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A [`Local`] collection offers nothing to a transport: it has no such
//! function.
//!
//! ```compile_fail,E0599
//! fn offer<S, C>(local: &atomos_collection::Collection<S, C, atomos_collection::Local>)
//! where
//!     S: atomos_ledger::store::Store,
//!     C: atomos_collection::Content,
//! {
//!     let _ = local.offered(0);
//! }
//! ```

#![forbid(unsafe_code)]

pub mod batch;
mod collection;
pub mod id;
pub mod key;
pub mod record;
pub mod roster;
pub mod suite;

pub use collection::{
    Author, Change, Collection, Content, Live, Local, Offer, Passed, Reached, Refused, Skipped,
    State, Synchronised, Unopened, Unread, Unwritten,
};
