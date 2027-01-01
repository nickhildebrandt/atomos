// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-OBSERVE-397. Technique: fuzz, property. Oracle: specification.
//!
//! A log of the one engine read whole from a store anything may have
//! written (decision 0307; roadmap M18.6, the fuzzed import): a copy of a
//! log handed over -- a replica beside the project's file, a log fetched
//! from a server or restored from a medium -- opened by a reader and held
//! to its head, its every entry handed out and proven. The store is a log
//! the engine wrote and then changed by the input, file by file: a file's
//! bytes replaced, a byte of one flipped, one taken away, or one added
//! under any name, the head among them. What is checked:
//!
//! - nothing panics;
//! - under the key that signed the log, the head read is the one it
//!   signed, and every entry handed out -- all of them, or the one asked
//!   for -- is the entry written there: no change of the store makes the
//!   reader hand out another;
//! - held to no key, every entry handed out makes, with those before it,
//!   the tree whose size and root the head names, as RFC 9162's `MTH`
//!   (written here) computes it, and the one asked for alone is the same
//!   entry;
//! - `Reader::verify` and `Reader::entries` agree: the log holds whole
//!   for both or for neither;
//! - a store the input leaves as the engine wrote it -- the first byte
//!   alone -- reads whole: the head, every entry from the signed minimum
//!   on, the one asked for, and the tiles wholly below the minimum counted
//!   pruned.
//!
//! The input's first byte says, by its lowest bit, whether the reader
//! holds the log to its key or to none, by its next whether the log is
//! whole or pruned at its signed minimum, and by the rest which entry is
//! asked for alone. Each change after it is a byte of its kind, modulo
//! four -- 0 replaced, 1 flipped, 2 taken away, 3 added --, a byte naming
//! the file among the store's, in the order of their names, the head
//! last, and then what the kind takes: a length and that many bytes; an
//! offset of two bytes and the byte it is flipped by; nothing; or a name's
//! length, the name, a length and that many bytes.
//!
//! Checksums: the head's signature, the reader behind it called directly,
//! `unsigned`. The tiles' hashes are the tree the reader holds the store
//! to, and what is checked here.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::rc::Rc;

use atomos_ledger::checkpoint::Checkpoint;
use atomos_ledger::hash::{self, Hash};
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::{Log, Reader, Verified};
use atomos_ledger::store::{Created, HEAD, Store, Swapped};
use atomos_secret::Key;

/// The name and origin of the log.
const ORIGIN: &str = "fuzzed.invalid/log";

/// The entries the log is written with.
const ENTRIES: u64 = 300;

/// The minimum the pruned log is pruned at: its first tile below it.
const PRUNED: u64 = 260;

/// A log's store in memory: its files by name, and its head, shared by
/// every clone, so that the writer's store is read after the writer.
#[derive(Debug, Clone, Default)]
struct Memory {
    files: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
    head: Rc<RefCell<Option<Vec<u8>>>>,
}

impl Store for Memory {
    fn read(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.files.borrow().get(key).cloned())
    }

    fn create(&self, key: &str, bytes: &[u8]) -> io::Result<Created> {
        let mut files = self.files.borrow_mut();
        Ok(match files.get(key) {
            Some(found) if found == bytes => Created::Present,
            Some(found) => Created::Collided(found.clone()),
            None => {
                files.insert(key.to_owned(), bytes.to_vec());
                Created::Written
            }
        })
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        self.files.borrow_mut().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str) -> io::Result<Vec<String>> {
        let below = format!("{prefix}/");
        let names: BTreeSet<String> = self
            .files
            .borrow()
            .keys()
            .filter_map(|key| key.strip_prefix(&below))
            .filter_map(|rest| rest.split('/').next())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(names.into_iter().collect())
    }

    fn head(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.head.borrow().clone())
    }

    fn swap(&self, expected: Option<&[u8]>, head: &[u8]) -> io::Result<Swapped> {
        let mut held = self.head.borrow_mut();
        if held.as_deref() != expected {
            return Ok(Swapped::Stale(held.clone()));
        }
        *held = Some(head.to_vec());
        Ok(Swapped::Moved)
    }
}

/// A log the engine wrote: its files, its head, and what it signed.
struct Written {
    files: BTreeMap<String, Vec<u8>>,
    head: Vec<u8>,
    checkpoint: Checkpoint,
}

/// The two logs, whole and pruned, their entries, and the key they are
/// held to.
struct Logs {
    whole: Written,
    pruned: Written,
    entries: Vec<Vec<u8>>,
    verifier: Verifier,
}

/// Entry `number`: its number and a tail of its own length, so that the
/// bundles hold entries of different lengths.
fn entry(number: u64) -> Vec<u8> {
    let mut entry = format!("entry {number} ").into_bytes();
    entry.resize(
        entry.len() + usize::try_from(number % 7).expect("small"),
        b'x',
    );
    entry
}

/// The log written in three appends, pruned at [`PRUNED`] where `pruned`.
fn written(signer: Composite, entries: &[Vec<u8>], pruned: bool) -> Written {
    let store = Memory::default();
    let mut log = Log::open(store.clone(), signer, ORIGIN).expect("a log");
    for batch in entries.chunks(100) {
        let batch: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
        log.append(&batch, None).expect("appended");
    }
    if pruned {
        log.prune(PRUNED).expect("pruned");
    }
    let checkpoint = log.reader().checkpoint().clone();
    drop(log);
    let files = store.files.borrow().clone();
    let head = store.head.borrow().clone().expect("a head");
    Written {
        files,
        head,
        checkpoint,
    }
}

/// The logs, made once in the process that runs the inputs.
fn prepare() -> Logs {
    let key = |seed| Composite::new(ORIGIN, &Key::new(Box::new([seed; 32]))).expect("a key");
    let entries: Vec<Vec<u8>> = (0..ENTRIES).map(entry).collect();
    let verifier = Verifier::of(&key(7)).expect("its verifier");
    Logs {
        whole: written(key(7), &entries, false),
        pruned: written(key(7), &entries, true),
        entries,
        verifier,
    }
}

/// `MTH(D[n])` of RFC 9162 section 2.1.1 over leaves' hashes.
fn mth(leaves: &[Hash]) -> Hash {
    match leaves {
        [] => hash::EMPTY,
        [leaf] => *leaf,
        _ => {
            let k = 1 << (leaves.len() - 1).ilog2();
            hash::node(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// The input's bytes, taken one field at a time.
struct Taken<'a>(&'a [u8]);

impl<'a> Taken<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (taken, rest) = self.0.split_at(count.min(self.0.len()));
        self.0 = rest;
        taken
    }
}

/// `written`'s store changed as the input says.
fn changed(written: &Written, mut taken: Taken<'_>) -> Memory {
    let mut files = written.files.clone();
    let mut head = Some(written.head.clone());
    while let Some(kind) = taken.byte() {
        if kind % 4 == 3 {
            let length = usize::from(taken.byte().unwrap_or(0));
            let name = String::from_utf8_lossy(taken.bytes(length)).into_owned();
            let length = usize::from(taken.byte().unwrap_or(0));
            files.insert(name, taken.bytes(length).to_vec());
            continue;
        }
        let names: Vec<String> = files.keys().cloned().chain([HEAD.to_owned()]).collect();
        let name = names[usize::from(taken.byte().unwrap_or(0)) % names.len()].clone();
        let mut file = if name == HEAD {
            head.take()
        } else {
            files.remove(&name)
        };
        match kind % 4 {
            0 => {
                let length = usize::from(taken.byte().unwrap_or(0));
                file = Some(taken.bytes(length).to_vec());
            }
            1 => {
                let offset = usize::from(u16::from_be_bytes([
                    taken.byte().unwrap_or(0),
                    taken.byte().unwrap_or(0),
                ]));
                let by = taken.byte().unwrap_or(1).max(1);
                if let Some(bytes) = file.as_mut().filter(|bytes| !bytes.is_empty()) {
                    let at = offset % bytes.len();
                    bytes[at] ^= by;
                }
            }
            _ => file = None,
        }
        if name == HEAD {
            head = file;
        } else if let Some(bytes) = file {
            files.insert(name, bytes);
        }
    }
    Memory {
        files: Rc::new(RefCell::new(files)),
        head: Rc::new(RefCell::new(head)),
    }
}

/// One run: the log the first byte names, changed by the rest, read.
fn exercise(logs: &Logs, data: &[u8]) {
    let mut taken = Taken(data);
    let mode = taken.byte().unwrap_or(0);
    // A store no byte of the input changed reads whole, signed or not.
    let untouched = taken.0.is_empty();
    let written = if mode & 2 == 0 {
        &logs.whole
    } else {
        &logs.pruned
    };
    let store = changed(written, taken);
    if mode & 1 == 0 {
        let reader = Reader::open(store, ORIGIN, std::slice::from_ref(&logs.verifier));
        assert!(!untouched || reader.is_ok(), "{reader:?}");
        let Ok(reader) = reader else {
            return;
        };
        assert_eq!(reader.checkpoint(), &written.checkpoint);
        let from = written.checkpoint.pruned.unwrap_or(0);
        let all = reader.entries(from);
        assert!(!untouched || all.is_ok(), "{all:?}");
        if let Ok(all) = &all {
            assert_eq!(
                all.as_slice(),
                &logs.entries[usize::try_from(from).expect("small")..]
            );
        }
        let verified = reader.verify();
        assert_eq!(verified.is_ok(), all.is_ok());
        if untouched {
            let pruned = from / 256 * 256;
            assert_eq!(
                verified.ok(),
                Some(Verified {
                    entries: ENTRIES - pruned,
                    pruned,
                })
            );
        }
        let asked = from + u64::from(mode >> 2) * (ENTRIES - from) / 64;
        let one = reader.entry(asked);
        assert!(!untouched || one.is_ok(), "{one:?}");
        if let Ok(one) = one {
            assert_eq!(one, logs.entries[usize::try_from(asked).expect("small")]);
        }
    } else {
        let reader = Reader::unsigned(store);
        assert!(!untouched || reader.is_ok(), "{reader:?}");
        let Ok(reader) = reader else {
            return;
        };
        let head = reader.checkpoint().clone();
        assert!(!untouched || head == written.checkpoint, "{head:?}");
        let from = head.pruned.unwrap_or(0);
        let all = reader.entries(from);
        let verified = reader.verify();
        assert_eq!(verified.is_ok(), all.is_ok());
        assert!(!untouched || all.is_ok(), "{all:?}");
        let Ok(all) = all else {
            return;
        };
        assert_eq!(u64::try_from(all.len()).ok(), head.size.checked_sub(from));
        if from == 0 {
            let leaves: Vec<Hash> = all.iter().map(Vec::as_slice).map(hash::leaf).collect();
            assert_eq!(mth(&leaves), head.root);
        }
        if untouched {
            assert_eq!(
                all.as_slice(),
                &logs.entries[usize::try_from(from).expect("small")..]
            );
            let pruned = from / 256 * 256;
            assert_eq!(
                verified.ok(),
                Some(Verified {
                    entries: ENTRIES - pruned,
                    pruned,
                })
            );
        }
        let asked = u64::from(mode >> 2);
        let within = usize::try_from(asked)
            .ok()
            .filter(|index| *index < all.len());
        let one = from.checked_add(asked).map(|index| reader.entry(index));
        assert!(
            !untouched || within.is_none() || matches!(one, Some(Ok(_))),
            "{one:?}"
        );
        if let (Some(Ok(one)), Some(index)) = (one, within) {
            assert_eq!(one, all[index]);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the logs
/// written once before the first.
fn main() {
    atomos_fuzz::run_with(prepare, exercise);
}
