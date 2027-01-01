// SPDX-License-Identifier: Apache-2.0

//! The machine record as its readers and writers meet it (decision 0304
//! §3): its copies tagged and checksummed by the cryptography library, its
//! generations anchored by the one anti-rollback protocol of atomos,
//! `atomos_ledger::anchor`, and the boot set's ESPs written one after the
//! other with a cut possible between any two steps.
//!
//! **The model** (state transition, exhaustive to a bound): one to three
//! ESPs of two copies each, and the record's counter in the TPM beside the
//! record of its begin (decision 0094 as amended 2026-12-29), each TPM
//! command taking effect whole as a counter that is not orderly does. A
//! write is the writer's protocol, step by step, in the order
//! `write::steps` gives and with the guard `write::raised` holds a raise
//! to -- the writer's own functions --: the counter read; the
//! newest copy that counts ([`chosen::trusted`]) and the anchor
//! `anchor::kept` gives over it; then on each ESP the copy that does not
//! count, else the older ([`chosen::written`]), written and read back --
//! one step, which a cut may leave torn --; and only then the counter
//! begun or raised as `anchor::asked` says, the begin's count and its
//! record two steps. A cut may come after any step; from every state a cut
//! leaves, a complete write follows. The oracle is the definition: the
//! newest tagged copy whose anchor the protocol does not read as behind.

use atomos_ledger::anchor::{self, First, Reading};
use atomos_lookup::Members;
use atomos_machine_record::chosen;
use atomos_machine_record::copy::{Checked, Header, Message, Parsed, Unread};
use atomos_machine_record::entry::File;
use atomos_machine_record::entry::{
    BootEntry, Count, Entry, Intended, Selection, Setting, Unknown,
};
use atomos_machine_record::record::Record;
use atomos_machine_record::region::Region;
use atomos_machine_record::write::{self, Step};

/// The record's key in these tests: HKDF-SHA256 of a stand-in unlock key
/// under the vault's label, as `atomos_vault::RecordKey` derives it.
fn record_key(unlock: u8) -> atomos_cryptography::mac::Key {
    let mut key = [0; 32];
    atomos_cryptography::derive::subkey(&[unlock; 32], b"atomos machine record", &mut key)
        .expect("derived");
    atomos_cryptography::mac::Key::new(&atomos_secret::SecretBox::new(Box::new(key)))
        .expect("a key")
}

/// The copy of `record` under `header`, checksummed by SHA-256 and tagged
/// under `key`, in a region of a copy's room.
fn sealed_region(header: &Header, record: &Record, key: &atomos_cryptography::mac::Key) -> Vec<u8> {
    let message = Message::of(header, record).expect("fits");
    let checksum = atomos_cryptography::digest::content(message.bytes());
    let tag = key.sign::<32>(message.bytes()).expect("tagged");
    let mut region = message.sealed(checksum, tag);
    region.resize(64 << 10, 0);
    region
}

/// The copy `region` holds of the ESP `partition`, its checksum computed by
/// the reader's SHA-256.
fn read_back(region: &[u8], partition: [u8; 16]) -> Result<Checked, Unread> {
    let parsed = Parsed::read(region, partition)?;
    parsed.checked(atomos_cryptography::digest::content(parsed.message()))
}

/// Whether `copy`'s tag holds under `key`.
fn tag_holds(copy: &Checked, key: &atomos_cryptography::mac::Key) -> bool {
    key.verify::<32>(copy.message(), copy.tag())
        .expect("verified")
}

/// A record holding a seal, the machine's ID and an entry of a later kind.
fn machine(seal: &[u8]) -> Record {
    let mut record = Record::new();
    for entry in [
        Entry::File(File::VaultSeal, seal.to_vec()),
        Entry::File(File::VaultMaster, [seal, b"-master"].concat()),
        Entry::File(
            File::MachineId,
            b"0123456789abcdef0123456789abcdef\n".to_vec(),
        ),
    ] {
        record.put(entry).expect("put");
    }
    record
}

/// Verifies: REQ-BOOT-250. Technique: partition (a changed byte, a copy
/// swapped between ESPs, another device's key). Oracle: RFC 2104 (the
/// cryptography library's HMAC-SHA-256).
#[test]
fn a_forged_or_moved_copy_does_not_count_after_the_vault_opens() {
    let key = record_key(7);
    let (first, second) = ([1; 16], [2; 16]);
    let header = Header {
        partition: first,
        generation: 4,
        anchored: Some(9),
    };
    let region = sealed_region(&header, &machine(b"seal"), &key);
    let copy = read_back(&region, first).expect("a copy");
    assert!(tag_holds(&copy, &key));
    assert!(!tag_holds(&copy, &record_key(8)));
    // A changed byte of the body, the checksum written again by the
    // forger, who holds no key: the checksum holds, the tag does not.
    let parsed = Parsed::read(&region, first).expect("parsed");
    let mut forged = parsed.message().to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    let mut forged_region = forged.clone();
    forged_region.extend_from_slice(&atomos_cryptography::digest::content(&forged));
    forged_region.extend_from_slice(copy.tag());
    let forged = read_back(&forged_region, first).expect("its checksum holds");
    assert!(!tag_holds(&forged, &key));
    // The copy laid on another ESP is not that ESP's; with its GUID and
    // checksum written again, its tag does not hold.
    assert_eq!(
        read_back(&region, second),
        Err(Unread::Elsewhere { partition: first })
    );
    let mut moved = parsed.message().to_vec();
    moved[16..32].copy_from_slice(&second);
    let mut moved_region = moved.clone();
    moved_region.extend_from_slice(&atomos_cryptography::digest::content(&moved));
    moved_region.extend_from_slice(copy.tag());
    let moved = read_back(&moved_region, second).expect("its checksum holds");
    assert!(!tag_holds(&moved, &key));
    let copies = [forged, moved];
    assert_eq!(
        chosen::trusted(&copies, |copy| tag_holds(copy, &key), |_| false),
        None
    );
}

/// Verifies: REQ-BOOT-250. Technique: partition. Oracle: specification (a
/// replayed generation below the anchor is behind, by
/// `atomos_ledger::anchor::behind`).
#[test]
fn a_copy_put_back_from_below_the_anchor_is_refused() {
    let key = record_key(7);
    let esp = [1; 16];
    let copy = |generation, anchored| {
        read_back(
            &sealed_region(
                &Header {
                    partition: esp,
                    generation,
                    anchored: Some(anchored),
                },
                &machine(b"seal"),
                &key,
            ),
            esp,
        )
        .expect("a copy")
    };
    // Generation 5 was raised to 12; generation 4, anchored 11, is put
    // back on both regions.
    let copies = [copy(4, 11), copy(4, 11), copy(5, 12)];
    let reading = Reading::Counted(12);
    let counts = chosen::trusted(
        &copies,
        |copy| tag_holds(copy, &key),
        |anchored| anchor::behind(anchored, reading),
    );
    assert_eq!(counts.map(|copy| copy.header().generation), Some(5));
    let replayed = &copies[..2];
    assert_eq!(
        chosen::trusted(
            replayed,
            |copy| tag_holds(copy, &key),
            |anchored| anchor::behind(anchored, reading)
        ),
        None
    );
}

/// Verifies: REQ-BOOT-249. Technique: partition. Oracle: specification
/// (decision 0304 §3: the TPM is the authority -- the candidate that
/// unseals wins).
#[test]
fn a_forged_newer_copy_with_a_garbage_seal_does_not_keep_the_vault_shut() {
    let key = record_key(7);
    let esp = [1; 16];
    let good = sealed_region(
        &Header {
            partition: esp,
            generation: 3,
            anchored: Some(4),
        },
        &machine(b"the seal the TPM opens"),
        &key,
    );
    // A forger writes a newer copy of garbage, its checksum computed: no
    // key is needed for that, nor for the reader before the vault.
    let forged = sealed_region(
        &Header {
            partition: esp,
            generation: 99,
            anchored: Some(98),
        },
        &machine(b"garbage"),
        &record_key(66),
    );
    let copies: Vec<Checked> = [forged, good]
        .iter()
        .map(|region| read_back(region, esp).expect("its checksum holds"))
        .collect();
    let candidates = chosen::vaults(&copies);
    assert_eq!(candidates.len(), 2, "distinct sets: a trace of tampering");
    assert_eq!(candidates[0].seal, b"garbage");
    // The unit that opens tries them in turn until the TPM unseals one.
    let unseals = |seal: &[u8]| seal == b"the seal the TPM opens";
    let opened = candidates.iter().find(|vault| unseals(&vault.seal));
    assert_eq!(
        opened.and_then(|vault| vault.master.as_deref()),
        Some(&b"the seal the TPM opens-master"[..])
    );
    // After the vault opens, only the good copy counts.
    assert_eq!(
        chosen::trusted(&copies, |copy| tag_holds(copy, &key), |_| false)
            .map(|copy| copy.header().generation),
        Some(3)
    );
    // Before it, the newest copy whose checksum holds is the forged one:
    // what is projected from it -- a selection -- is no secret.
    assert_eq!(
        chosen::newest(&copies).map(|copy| copy.header().generation),
        Some(99)
    );
}

/// An entry of any kind, bounded.
fn any_entry() -> impl proptest::strategy::Strategy<Value = Entry> {
    use proptest::prelude::{Just, Strategy, any, prop_oneof};
    let text = "[a-zA-Z0-9/_+.-]{0,40}";
    prop_oneof![
        (
            0..File::ALL.len(),
            proptest::collection::vec(any::<u8>(), 0..33)
        )
            .prop_map(|(at, bytes)| Entry::File(File::ALL[at], bytes)),
        (
            // Three names deep, so that none lies in another's directory;
            // each one the FAT writers write.
            "([A-Za-z0-9_+-]([A-Za-z0-9_+.-]{0,10}[A-Za-z0-9_+-])?/){2}[A-Za-z0-9_+-]([A-Za-z0-9_+.-]{0,10}[A-Za-z0-9_+-])?",
            any::<u64>(),
            any::<[u8; 32]>(),
            proptest::option::of((any::<u32>(), any::<u32>())),
        )
            .prop_map(|(path, size, sha256, count)| Entry::Intended(Intended {
                path,
                size,
                sha256,
                count: count.map_or(Count::Uncounted, |(left, done)| Count::Counted {
                    left,
                    done
                }),
            })),
        (
            any::<u16>(),
            any::<u16>(),
            proptest::collection::vec(any::<u8>(), 0..64)
        )
            .prop_map(|(number, position, option)| Entry::Boot(BootEntry {
                number,
                position,
                option
            })),
        (
            prop_oneof![Just(Setting::Keyboard), Just(Setting::TimeZone)],
            text,
            text,
            any::<u64>(),
            text
        )
            .prop_map(
                |(setting, value, actor, time, client)| Entry::Selected(Selection {
                    setting,
                    value,
                    actor,
                    time,
                    client
                })
            ),
        (
            0x9000_u16..0x9010,
            proptest::collection::vec(any::<u8>(), 0..64)
        )
            .prop_map(|(kind, bytes)| Entry::Unknown(Unknown { kind, bytes })),
    ]
}

/// The record a copy of `entries` read back holds: `entries` put one after
/// the other, a later of one taking an earlier's place.
fn put_all(entries: &[Entry]) -> Record {
    let mut record = Record::new();
    for entry in entries {
        record.put(entry.clone()).expect("bounded");
    }
    record
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BOOT-248, REQ-BOOT-252, REQ-BOOT-253. Technique:
    /// property. Oracle: specification (a copy reads back as the record
    /// and head it was written with).
    #[test]
    fn any_record_reads_back_from_its_copy_as_it_was_written(
        entries in proptest::collection::vec(any_entry(), 0..24),
        generation in proptest::prelude::any::<u64>(),
        anchored in proptest::option::of(proptest::prelude::any::<u64>()),
    ) {
        let record = put_all(&entries);
        let header = Header { partition: [5; 16], generation, anchored };
        let key = record_key(1);
        let copy = read_back(&sealed_region(&header, &record, &key), [5; 16]).expect("a copy");
        proptest::prop_assert_eq!(copy.header(), header);
        proptest::prop_assert_eq!(copy.record(), &record);
        proptest::prop_assert!(tag_holds(&copy, &key));
    }

    /// Verifies: REQ-BOOT-252. Technique: property. Oracle: specification
    /// (any entry of a kind not known passes a write unchanged).
    #[test]
    fn any_entry_of_a_kind_not_known_passes_a_write_unchanged(
        entries in proptest::collection::vec(any_entry(), 0..24),
        changed in proptest::collection::vec(any_entry(), 0..6),
    ) {
        let key = record_key(1);
        let header = Header { partition: [5; 16], generation: 1, anchored: None };
        let read = read_back(&sealed_region(&header, &put_all(&entries), &key), [5; 16])
            .expect("a copy");
        let unknown: Vec<Unknown> = read.record().unknown().cloned().collect();
        // A writer that knows none of them puts what it changes, and
        // writes the record again.
        let mut record = read.record().clone();
        for entry in changed.into_iter().filter(|entry| !matches!(entry, Entry::Unknown(_))) {
            record.put(entry).expect("bounded");
        }
        let again = read_back(&sealed_region(&header, &record, &key), [5; 16]).expect("a copy");
        let kept: Vec<Unknown> = again.record().unknown().cloned().collect();
        proptest::prop_assert_eq!(kept, unknown);
    }

    /// Verifies: REQ-BOOT-248. Technique: property (hostile regions).
    /// Oracle: specification (a region yields a copy only where its head,
    /// its bounds and its checksum hold).
    #[test]
    fn any_region_is_read_within_its_bounds_or_refused(
        bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        magic in proptest::prelude::any::<bool>(),
    ) {
        let mut region = bytes;
        if magic && region.len() >= 32 {
            region[..16].copy_from_slice(&atomos_machine_record::copy::MAGIC);
            region[16..32].copy_from_slice(&[5; 16]);
        }
        if let Ok(parsed) = Parsed::read(&region, [5; 16]) {
            proptest::prop_assert!(parsed.message().len() + 64 <= region.len());
            let _ = parsed.checked(atomos_cryptography::digest::content(parsed.message()));
        }
    }
}

/// A copy a write writes: its generation and its anchor, tagged under the
/// machine's key.
type Written = (u64, Option<u64>);

/// One copy as the model holds it: none where it is torn, wiped or never
/// written.
type ModelCopy = Option<Written>;

/// A write planned: its copy and its steps.
type Plan = (Written, Vec<Step>);

/// The copy `copy` as a reader holds it: its head, an empty record.
fn as_read((generation, anchored): Written) -> Checked {
    let header = Header {
        partition: [9; 16],
        generation,
        anchored,
    };
    let message = Message::of(&header, &Record::new()).expect("fits");
    let checksum = atomos_cryptography::digest::content(message.bytes());
    let region = message.sealed(checksum, [0; 32]);
    read_back(&region, [9; 16]).expect("a copy")
}

/// The model's state: each ESP's copies A and B, the counter and the
/// record of its begin.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct World {
    /// Each ESP's two copies.
    esps: Vec<[ModelCopy; 2]>,
    /// The counter's count; none while never counted.
    counter: Option<u64>,
    /// The record beside it.
    first: First,
}

/// The count a TPM gives a counter counted for the first time: above every
/// count it ever had.
const FIRST_COUNT: u64 = 1000;

impl World {
    /// The counter as the TPM answers a read.
    fn reading(&self) -> Reading {
        self.counter.map_or(Reading::Undefined, |count| {
            anchor::counter(count, self.first)
        })
    }

    /// The newest of `copies` that counts, as a reader after the vault
    /// chooses: `chosen::trusted` over the anchor's verdict.
    fn trusted(&self, copies: &[ModelCopy]) -> Option<Written> {
        let read: Vec<Checked> = copies.iter().flatten().copied().map(as_read).collect();
        let reading = self.reading();
        chosen::trusted(
            &read,
            |_| true,
            |anchored| anchor::behind(anchored, reading),
        )
        .map(|copy| (copy.header().generation, copy.header().anchored))
    }

    /// Every copy on every ESP.
    fn copies(&self) -> Vec<ModelCopy> {
        self.esps.iter().flatten().copied().collect()
    }

    /// The newest copy that counts on any ESP.
    fn newest(&self) -> Option<Written> {
        self.trusted(&self.copies())
    }

    /// The newest generation that counts on ESP `esp`.
    fn newest_on(&self, esp: usize) -> Option<u64> {
        self.trusted(&self.esps[esp])
            .map(|(generation, _)| generation)
    }

    /// Whether `copy` would count, put back anywhere.
    fn counts(&self, copy: Written) -> bool {
        self.trusted(&[Some(copy)]).is_some()
    }
}

/// The steps of a write from `world`, a pass that begins the record anew
/// where `anew`, and the copy it writes, as the writer plans one
/// (`write::steps` over the protocol's verdicts). None where the protocol
/// refuses -- a record behind its counter not begun anew -- or a
/// generation is past the last.
fn plan(world: &World, anew: bool) -> Option<Plan> {
    let reading = world.reading();
    let unfilled = world.counter.is_some() && world.first == First::Unwritten;
    let newest = world.newest();
    let anchored = anchor::kept(
        newest.and_then(|(_, anchored)| anchored),
        Some(reading),
        anew,
    )
    .ok()?;
    let read: Vec<Checked> = world.copies().into_iter().flatten().map(as_read).collect();
    let generation = chosen::generation(&read, |_| true)?;
    let asked = match anchor::asked(anchored, Some(reading)) {
        anchor::Asked::Nothing => write::Asked::Nothing,
        anchor::Asked::Begin => write::Asked::Begin,
        anchor::Asked::Raise(count) => write::Asked::Raise(count),
    };
    let steps = write::steps(world.esps.len(), unfilled, asked);
    Some(((generation, anchored), steps))
}

/// `world` after `step` of a write of `copy`, the copy written torn where
/// `torn`.
fn stepped(world: &World, copy: Written, step: Step, torn: bool) -> World {
    let mut next = world.clone();
    match step {
        Step::Fill => {
            if next.first == First::Unwritten {
                next.first = next.counter.map_or(First::Unwritten, First::Holds);
            }
        }
        Step::Copy { esp } => {
            let [a, b] = next.esps[esp];
            let counts = |copy: ModelCopy| world.trusted(&[copy]).map(|(generation, _)| generation);
            let region = chosen::written(counts(a), counts(b));
            let at = usize::from(region == Region::Tail);
            next.esps[esp][at] = if torn { None } else { Some(copy) };
        }
        Step::Begin => next.counter = Some(FIRST_COUNT),
        Step::Recorded => next.first = next.counter.map_or(First::Unwritten, First::Holds),
        Step::Raise(count) => {
            let recorded = matches!(next.first, First::Holds(_));
            if let Some(counter) = next.counter
                && write::raised(recorded, counter, count)
            {
                next.counter = Some(count);
            }
        }
    }
    next
}

/// `world` after a whole write, every step done.
fn written_whole(world: &World, anew: bool) -> Option<(World, Written)> {
    let (copy, steps) = plan(world, anew)?;
    let world = steps
        .into_iter()
        .fold(world.clone(), |at, step| stepped(&at, copy, step, false));
    Some((world, copy))
}

/// A state of the exploration: the world, the write under way and its
/// steps left, how many writes began, and every copy a finished write
/// wrote.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Run {
    /// The ESPs and the TPM.
    world: World,
    /// The write under way: its copy and its steps left.
    pending: Option<Plan>,
    /// How many writes began.
    writes: usize,
    /// Every copy a finished write wrote, and the last one's generation.
    finished: (Vec<Written>, Option<u64>),
}

/// The writes an exploration begins: Setup's and three more.
const WRITES: usize = 4;

/// Verifies: REQ-BOOT-251, REQ-BOOT-250. Technique: state transition,
/// exhaustive to a bound (breadth-first over one to three ESPs, four
/// writes, a cut after any step of any of them -- the copy under way torn
/// or whole -- and a new write after every cut). Oracle: specification
/// (decision 0304 §3: a copy counts where it is tagged and its anchor is
/// not behind; the newest that counts; `atomos_ledger::anchor` for the
/// counter).
#[test]
fn every_cut_of_every_write_leaves_each_esp_a_copy_that_counts_and_the_next_write_agrees() {
    let mut states = 0;
    for esps in 1..=3 {
        let start = Run {
            world: World {
                esps: vec![[None, None]; esps],
                counter: None,
                first: First::Unwritten,
            },
            pending: None,
            writes: 0,
            finished: (Vec::new(), None),
        };
        // Asked, never walked: std's table, by the states' own equality.
        let mut seen = Members::new();
        let mut queue = std::collections::VecDeque::from([start]);
        while let Some(run) = queue.pop_front() {
            if !seen.insert(run.clone()) {
                continue;
            }
            states += 1;
            let (old, last) = &run.finished;
            // Once a write finished, every ESP holds a copy that counts,
            // and the newest that counts is no older than it.
            if let Some(last) = last {
                for esp in 0..esps {
                    assert!(run.world.newest_on(esp).is_some(), "ESP {esp} in {run:?}");
                }
                let newest = run.world.newest().map(|(generation, _)| generation);
                assert!(newest >= Some(*last), "{run:?}");
            }
            match &run.pending {
                None => {
                    // From here a whole write makes every ESP agree on its
                    // copy, and every copy a finished write wrote is behind.
                    let (next, copy) = written_whole(&run.world, run.writes == 0).expect("a write");
                    for esp in 0..esps {
                        assert_eq!(next.newest_on(esp), Some(copy.0), "ESP {esp} after {run:?}");
                    }
                    for old in old {
                        assert!(!next.counts(*old), "{old:?} counts after {run:?}");
                    }
                    if run.writes < WRITES {
                        let (copy, steps) =
                            plan(&run.world, run.writes == 0).expect("a write planned");
                        queue.push_back(Run {
                            pending: Some((copy, steps)),
                            writes: run.writes + 1,
                            ..run.clone()
                        });
                    }
                }
                Some((copy, steps)) => {
                    let (step, rest) = steps.split_first().expect("a step left");
                    let mut finished = run.finished.clone();
                    let pending = if rest.is_empty() {
                        finished.0.push(*copy);
                        finished.1 = Some(copy.0);
                        None
                    } else {
                        Some((*copy, rest.to_vec()))
                    };
                    queue.push_back(Run {
                        world: stepped(&run.world, *copy, *step, false),
                        pending,
                        writes: run.writes,
                        finished,
                    });
                    // A cut: before this step, or in it, a copy left torn.
                    queue.push_back(Run {
                        pending: None,
                        ..run.clone()
                    });
                    if matches!(step, Step::Copy { .. }) {
                        queue.push_back(Run {
                            world: stepped(&run.world, *copy, *step, true),
                            pending: None,
                            ..run.clone()
                        });
                    }
                }
            }
        }
    }
    // One ESP alone reaches some hundreds of states; three, thousands.
    assert!(states > 1000, "{states} states");
}

/// Verifies: REQ-BOOT-251. Technique: state transition. Oracle:
/// specification (the begin's record is written before any raise, as the
/// brake's holder writes it; the security review of 0097, finding 3).
#[test]
fn a_begin_cut_before_its_record_leaves_setup_s_copy_behind_after_the_next_write() {
    let empty = World {
        esps: vec![[None, None]],
        counter: None,
        first: First::Unwritten,
    };
    let (setup, steps) = plan(&empty, true).expect("Setup's write");
    assert_eq!(steps, [Step::Copy { esp: 0 }, Step::Begin, Step::Recorded]);
    // Cut after the counter was counted, before its record was written.
    let cut = steps[..2]
        .iter()
        .fold(empty, |at, step| stepped(&at, setup, *step, false));
    assert_eq!(cut.reading(), Reading::Begun(FIRST_COUNT));
    let (_, steps) = plan(&cut, false).expect("the next write");
    assert_eq!(steps.first(), Some(&Step::Fill));
    let (next, _) = written_whole(&cut, false).expect("the next write");
    assert_eq!(next.reading(), Reading::Counted(FIRST_COUNT + 1));
    assert!(!next.counts(setup), "Setup's copy put back counts");
}
