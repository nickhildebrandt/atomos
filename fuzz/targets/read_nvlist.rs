// SPDX-License-Identifier: Apache-2.0

//! A name-value list in its packed form, as OpenZFS's libnvpair packs it in
//! XDR and `atomos-zfs-model` reads every answer of ZFS's libraries (§7:
//! every parser boundary; decision 0054): the one reader between C and
//! atomos, so the boundary the binding's safety rests on.
//!
//! Structure-aware: the first byte chooses. Odd, the rest is bytes read as
//! they are, and what reads is written again as the bytes it came from --
//! the same stream, at most noughts after it, which libnvpair leaves. Even,
//! the rest drives a list built of every kind but the double -- lists in
//! lists among them -- which is written, read back as itself, and then
//! written with one byte the input chooses changed, which reads or is
//! refused and never panics. Each list read is handed to the readers of a
//! pool's state and its history, and of its snapshots', bookmarks', holds',
//! grants' and resume tokens' answers, which take what ZFS answers.

use atomos_zfs_model::nvlist::{NvList, Value, read};

/// The deepest list the builder nests: below the reader's limit, which the
/// raw half reaches.
const DEEPEST: u8 = 4;

/// The input, taken a byte at a time; noughts once it ends.
struct Bytes<'a> {
    data: &'a [u8],
}

impl Bytes<'_> {
    fn byte(&mut self) -> u8 {
        let Some((&first, rest)) = self.data.split_first() else {
            return 0;
        };
        self.data = rest;
        first
    }

    fn word(&mut self) -> u64 {
        (0..8).fold(0, |word, _| word << 8 | u64::from(self.byte()))
    }

    fn text(&mut self) -> String {
        let length = usize::from(self.byte() % 8);
        (0..length)
            .map(|_| char::from(b'a' + self.byte() % 26))
            .collect()
    }

    fn count(&mut self) -> usize {
        usize::from(self.byte() % 4)
    }
}

/// A list the input builds, `depth` lists deep.
fn built(bytes: &mut Bytes<'_>, depth: u8) -> NvList {
    let mut list = NvList::new();
    for _ in 0..bytes.count() + usize::from(depth == 0) {
        let name = format!("n{}", bytes.byte() % 16);
        let value = match bytes.byte() % 26 {
            0 => Value::Boolean,
            1 => Value::BooleanValue(bytes.byte() % 2 == 1),
            2 => Value::Byte(bytes.byte()),
            3 => Value::Int8(bytes.byte().cast_signed()),
            4 => Value::Uint8(bytes.byte()),
            5 => Value::Int16(i16::from_be_bytes([bytes.byte(), bytes.byte()])),
            6 => Value::Uint16(u16::from_be_bytes([bytes.byte(), bytes.byte()])),
            7 => Value::Int32(i32::from_be_bytes(std::array::from_fn(|_| bytes.byte()))),
            8 => Value::Uint32(u32::from_be_bytes(std::array::from_fn(|_| bytes.byte()))),
            9 => Value::Int64(bytes.word().cast_signed()),
            10 => Value::Uint64(bytes.word()),
            11 => Value::Hrtime(bytes.word().cast_signed()),
            12 => Value::String(bytes.text()),
            13 => Value::BooleanArray((0..bytes.count()).map(|_| bytes.byte() % 2 == 1).collect()),
            14 => Value::ByteArray((0..bytes.count()).map(|_| bytes.byte()).collect()),
            15 => Value::Int8Array(
                (0..bytes.count())
                    .map(|_| bytes.byte().cast_signed())
                    .collect(),
            ),
            16 => Value::Uint8Array((0..bytes.count()).map(|_| bytes.byte()).collect()),
            17 => Value::Int16Array(
                (0..bytes.count())
                    .map(|_| i16::from(bytes.byte().cast_signed()))
                    .collect(),
            ),
            18 => Value::Uint16Array(
                (0..bytes.count())
                    .map(|_| u16::from(bytes.byte()))
                    .collect(),
            ),
            19 => Value::Int32Array(
                (0..bytes.count())
                    .map(|_| i32::from(bytes.byte().cast_signed()))
                    .collect(),
            ),
            20 => Value::Uint32Array(
                (0..bytes.count())
                    .map(|_| u32::from(bytes.byte()))
                    .collect(),
            ),
            21 => Value::Int64Array(
                (0..bytes.count())
                    .map(|_| bytes.word().cast_signed())
                    .collect(),
            ),
            22 => Value::Uint64Array((0..bytes.count()).map(|_| bytes.word()).collect()),
            23 => Value::StringArray((0..bytes.count()).map(|_| bytes.text()).collect()),
            24 if depth < DEEPEST => Value::NvList(built(bytes, depth + 1)),
            25 if depth < DEEPEST => Value::NvListArray(
                (0..bytes.count())
                    .map(|_| built(bytes, depth + 1))
                    .collect(),
            ),
            _ => Value::Uint64(u64::from(depth)),
        };
        list = list.with(&name, value);
    }
    list
}

/// What reads of `stream` written again: the stream itself, at most
/// noughts after it.
fn rewritten(stream: &[u8], list: &NvList) {
    let again = list.encoded().expect("a list read is written again");
    assert!(again.len() <= stream.len(), "written longer than read");
    assert_eq!(again.as_slice(), &stream[..again.len()]);
    assert!(stream[again.len()..].iter().all(|byte| *byte == 0));
}

/// The list handed to the readers of ZFS's answers, which never panic.
fn answered(list: &NvList) {
    let _ = atomos_zfs_model::state::read(list);
    let _ = atomos_zfs_model::history::records(list);
    let _ = atomos_zfs_model::bookmarks::read(list);
    let _ = atomos_zfs_model::holds::read(list);
    let _ = atomos_zfs_model::delegation::read(list);
    let _ = atomos_zfs_model::answer::failures(list);
    let _ = atomos_zfs_model::resume::read(list);
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 1 {
        if let Ok(list) = read(rest) {
            rewritten(rest, &list);
            answered(&list);
        }
        return;
    }
    let mut bytes = Bytes { data: rest };
    let list = built(&mut bytes, 0);
    let stream = list
        .encoded()
        .expect("a list built of short names is written");
    assert_eq!(read(&stream).as_ref(), Ok(&list), "read back as written");
    answered(&list);
    let mut changed = stream;
    let place = usize::from(bytes.byte()) << 8 | usize::from(bytes.byte());
    let at = place % changed.len();
    changed[at] ^= bytes.byte() | 1;
    if let Ok(list) = read(&changed) {
        rewritten(&changed, &list);
        answered(&list);
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_nvlist: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
