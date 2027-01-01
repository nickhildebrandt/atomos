// SPDX-License-Identifier: Apache-2.0

//! What ZFS's libraries answer about snapshots, bookmarks, holds,
//! permissions and a cut-short send, as `atomos-zfs-model` reads it (§7:
//! every parser boundary; roadmap M19.49 slice 3): the lists of
//! `lzc_get_bookmarks()`, `lzc_get_holds()`, `zfs_get_fsacl()` and
//! `zfs_get_user_props()`, the failures a call of libzfs_core names, the
//! list libzfs makes of a resume token -- with the remainder a copy asks
//! of it, written as the words its sender reads -- and the token's header,
//! which atomos checks before libzfs reads a byte of it.
//!
//! Structure-aware: the first byte chooses the reader, and the rest builds
//! an answer of the shape that reader takes, each part kept or, where the
//! input says, missing or of another kind. A built answer reads exactly as
//! it was built where nothing was spoiled, and is refused where something
//! was. The last choice reads the rest as a packed list and hands it to
//! every reader, which reads or refuses it and never panics.
//!
//! Read, the bookmarks come oldest first and the holds by tag, atomos's
//! permission words as permissions and the rest as foreign, and the user
//! properties by name with their values; a header is read as its parts
//! within 4096 characters and a list of at most 16384 bytes, any text
//! read or refused within them. The answers are the kernel's, which cross
//! the binding, and a resume token is the copy's own kernel's, which no
//! other machine reads (D-20261231-0818-4). Its seeds are one answer of
//! each, a token's header built and as text, and a packed list.
//!
//! Checksums: none: the lists are packed in XDR and hold no checksum, and
//! a resume token's header names its payload's Fletcher-4 checksum, which
//! atomos reads as a number and leaves to libzfs to check.

use atomos_zfs_model::nvlist::{self, NvList, Value};
use atomos_zfs_model::{answer, bookmarks, delegation, holds, resume};

/// The words a grant's list holds: atomos's own, then ones it never
/// grants, which are read as foreign.
const WORDS: [&str; 14] = [
    "bookmark",
    "create",
    "destroy",
    "hold",
    "mount",
    "receive:append",
    "release",
    "send:encrypted",
    "snapshot",
    "userprop",
    "receive",
    "send",
    "promote",
    "load-key",
];

/// How many of [`WORDS`] atomos names.
const OWN: usize = 10;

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

    fn count(&mut self) -> usize {
        usize::from(self.byte() % 6)
    }

    /// Whether the input spoils this part: one time in sixteen.
    fn spoiled(&mut self) -> bool {
        self.byte() % 16 == 0
    }
}

/// A number as ZFS answers a property: `{value: <u64>}`; spoiled, missing
/// its value or holding it as another kind.
fn property(bytes: &mut Bytes<'_>, number: u64, spoiled: bool) -> Value {
    let inner = if !spoiled {
        NvList::new().with(answer::VALUE, Value::Uint64(number))
    } else if bytes.byte() % 2 == 0 {
        NvList::new()
    } else {
        NvList::new().with(answer::VALUE, Value::Int64(number.cast_signed()))
    };
    Value::NvList(inner)
}

/// `lzc_get_bookmarks()`'s answer: read sorted as built, or refused where
/// a bookmark was spoiled.
fn bookmarked(bytes: &mut Bytes<'_>) {
    let mut list = NvList::new();
    let mut built = Vec::new();
    let mut spoiled = false;
    for index in 0..bytes.count() {
        let short = format!("b{index}");
        let (guid, createtxg, creation) = (bytes.word(), u64::from(bytes.byte()), bytes.word());
        if bytes.spoiled() {
            spoiled = true;
            let value = match bytes.byte() % 3 {
                0 => Value::Uint64(guid),
                1 => Value::NvList(
                    NvList::new()
                        .with(bookmarks::GUID, property(bytes, guid, false))
                        .with(bookmarks::CREATETXG, property(bytes, createtxg, true))
                        .with(bookmarks::CREATION, property(bytes, creation, false)),
                ),
                _ => Value::NvList(
                    NvList::new()
                        .with(bookmarks::GUID, property(bytes, guid, false))
                        .with(bookmarks::CREATION, property(bytes, creation, false)),
                ),
            };
            list = list.with(&short, value);
            continue;
        }
        list = list.with(
            &short,
            Value::NvList(
                NvList::new()
                    .with(bookmarks::GUID, property(bytes, guid, false))
                    .with(bookmarks::CREATETXG, property(bytes, createtxg, false))
                    .with(bookmarks::CREATION, property(bytes, creation, false)),
            ),
        );
        built.push(bookmarks::Marked {
            short,
            guid,
            createtxg,
            creation,
        });
    }
    let read = bookmarks::read(&list);
    if spoiled {
        assert!(read.is_err(), "a spoiled bookmark is refused");
        return;
    }
    built.sort_by(|a, b| (a.createtxg, &a.short).cmp(&(b.createtxg, &b.short)));
    assert_eq!(read, Ok(built), "bookmarks read as built, oldest first");
}

/// `lzc_get_holds()`'s answer: read by tag as built, or refused where a
/// time is of another kind.
fn held(bytes: &mut Bytes<'_>) {
    let mut list = NvList::new();
    let mut built = Vec::new();
    let mut spoiled = false;
    for index in 0..bytes.count() {
        let tag = format!("atomos-{index}");
        let since = bytes.word();
        if bytes.spoiled() {
            spoiled = true;
            list = list.with(&tag, Value::Int64(since.cast_signed()));
            continue;
        }
        list = list.with(&tag, Value::Uint64(since));
        built.push(holds::Hold { tag, since });
    }
    let read = holds::read(&list);
    if spoiled {
        assert!(read.is_err(), "a hold whose time is no number is refused");
        return;
    }
    assert_eq!(read, Ok(built), "holds read by tag as built");
}

/// `zfs_get_fsacl()`'s answer: each grant read with atomos's words as its
/// permissions and the rest as foreign, or refused where a dataset's or a
/// key's pair is no list.
fn granted(bytes: &mut Bytes<'_>) {
    let mut answer = NvList::new();
    let mut built = Vec::new();
    let mut spoiled = false;
    for dataset in 0..bytes.count() {
        let on = format!("pool/d{dataset}");
        if bytes.spoiled() {
            spoiled = true;
            answer = answer.with(&on, Value::Boolean);
            continue;
        }
        let mut keys = NvList::new();
        for key in 0..bytes.count() {
            let name = match bytes.byte() % 4 {
                0 => format!("ul${key}"),
                1 => format!("gd${key}"),
                2 => "el$".to_owned(),
                _ => format!("c{key}"),
            };
            if keys.get(&name).is_some() {
                continue;
            }
            if bytes.spoiled() {
                spoiled = true;
                keys = keys.with(&name, Value::Uint64(0));
                continue;
            }
            let mut words = NvList::new();
            let mut own = Vec::new();
            let mut foreign = Vec::new();
            for _ in 0..bytes.count() {
                let index = usize::from(bytes.byte()) % WORDS.len();
                let word = WORDS[index];
                if words.get(word).is_some() {
                    continue;
                }
                words = words.with(word, Value::Boolean);
                if index < OWN {
                    own.push(word);
                } else {
                    foreign.push(word.to_owned());
                }
            }
            keys = keys.with(&name, Value::NvList(words));
            built.push((on.clone(), name, own, foreign));
        }
        answer = answer.with(&on, Value::NvList(keys));
    }
    let read = delegation::read(&answer);
    if spoiled {
        assert!(read.is_err(), "a pair that is no list is refused");
        return;
    }
    let Ok(read) = read else {
        panic!("an answer of lists is read");
    };
    assert_eq!(read.len(), built.len(), "one grant for each key");
    for (grant, (on, _, own, foreign)) in read.iter().zip(&built) {
        assert_eq!(&grant.on, on);
        let words: Vec<&str> = grant.permissions.iter().map(|p| p.word()).collect();
        let mut expected = own.clone();
        expected.sort_unstable();
        let mut said = words.clone();
        said.sort_unstable();
        assert_eq!(said, expected, "atomos's words read as permissions");
        assert_eq!(&grant.foreign, foreign, "the rest read as foreign");
    }
}

/// The failures a call of libzfs_core names: each read with its error
/// number, or refused where one is of another kind.
fn failed(bytes: &mut Bytes<'_>) {
    let mut list = NvList::new();
    let mut built = Vec::new();
    let mut spoiled = false;
    for index in 0..bytes.count() {
        let name = format!("pool/d@s{index}");
        let code = i32::from_be_bytes(std::array::from_fn(|_| bytes.byte()));
        if bytes.spoiled() {
            spoiled = true;
            list = list.with(&name, Value::Uint32(code.cast_unsigned()));
            continue;
        }
        list = list.with(&name, Value::Int32(code));
        built.push(answer::Failure { name, code });
    }
    let read = answer::failures(&list);
    if spoiled {
        assert!(
            read.is_err(),
            "a failure that is no error number is refused"
        );
        return;
    }
    assert_eq!(read, Ok(built), "failures read as built");
}

/// The list libzfs makes of a resume token: read as built, or refused
/// where a part it needs is missing or of another kind.
fn resumed(bytes: &mut Bytes<'_>) {
    let to_name = format!("pool/d@s{}", bytes.byte());
    let numbers = [
        ("toguid", bytes.word()),
        ("object", bytes.word()),
        ("offset", bytes.word()),
        ("bytes", bytes.word()),
    ];
    let from_guid = (bytes.byte() % 2 == 1).then(|| bytes.word());
    let raw = bytes.byte() % 2 == 1;
    let redacted = bytes.byte() % 8 == 0;
    let mut spoiled = false;
    let mut list = NvList::new();
    match bytes.byte() % 24 {
        0 => spoiled = true,
        1 => {
            spoiled = true;
            list = list.with("toname", Value::Uint64(0));
        }
        _ => list = list.with("toname", Value::String(to_name.clone())),
    }
    for (name, number) in numbers {
        match bytes.byte() % 24 {
            0 => spoiled = true,
            1 => {
                spoiled = true;
                list = list.with(name, Value::String(String::new()));
            }
            _ => list = list.with(name, Value::Uint64(number)),
        }
    }
    if let Some(guid) = from_guid {
        if bytes.spoiled() {
            spoiled = true;
            list = list.with("fromguid", Value::Boolean);
        } else {
            list = list.with("fromguid", Value::Uint64(guid));
        }
    }
    if raw {
        list = list.with("rawok", Value::Boolean);
    }
    if redacted {
        list = list.with("redact_snaps", Value::Uint64Array(Vec::new()));
    }
    let read = resume::read(&list);
    if spoiled {
        assert!(read.is_err(), "a token's list missing a part is refused");
        return;
    }
    let built = resume::Token {
        to_name,
        to_guid: numbers[0].1,
        from_guid,
        object: numbers[1].1,
        offset: numbers[2].1,
        bytes: numbers[3].1,
        raw,
        redacted,
    };
    assert_eq!(read, Ok(built.clone()), "a token's list read as built");
    let asked = resume::Remainder::of(&built);
    let askable = raw && !redacted && built.to_guid != 0 && from_guid != Some(0);
    assert_eq!(
        asked.is_ok(),
        askable,
        "a remainder asked of a raw send alone"
    );
    if let Ok(remainder) = asked {
        let words = remainder.to_string();
        assert_eq!(words.parse(), Ok(remainder), "a remainder read as written");
    }
}

/// A token's header: one built of its four parts read as built where it
/// is within the limits, refused where it is not; any text read or
/// refused within them.
fn headed(bytes: &mut Bytes<'_>) {
    if bytes.byte() % 4 == 0 {
        let text = String::from_utf8_lossy(bytes.data).into_owned();
        if let Ok(header) = resume::header(&text) {
            assert!(text.len() <= resume::MOST_TOKEN);
            assert!(header.length <= resume::MOST_LIST);
        }
        return;
    }
    let version = match bytes.byte() % 8 {
        0 => u32::from(bytes.byte()),
        _ => resume::VERSION,
    };
    let checksum = bytes.word();
    let length = match bytes.byte() % 8 {
        0 => bytes.word(),
        _ => bytes.word() % (resume::MOST_LIST + 1),
    };
    let payload_bytes = usize::from(bytes.byte()) << 4 | usize::from(bytes.byte() % 16);
    let odd = bytes.byte() % 8 == 0;
    let mut payload = "ab".repeat(payload_bytes.max(1));
    if odd {
        payload.pop();
    }
    let token = format!("{version}-{checksum:x}-{length:x}-{payload}");
    let read = resume::header(&token);
    let expected = if token.len() > resume::MOST_TOKEN {
        Err(resume::Malformed::Long(token.len()))
    } else if odd {
        Err(resume::Malformed::Shape)
    } else if version != resume::VERSION {
        Err(resume::Malformed::Version(version))
    } else if length > resume::MOST_LIST {
        Err(resume::Malformed::List(length))
    } else {
        Ok(resume::Header { checksum, length })
    };
    assert_eq!(read, expected, "a header read by its parts");
}

/// `zfs_get_user_props()`'s answer: each property read with its value,
/// sorted by name, or refused where one is no list, or its value missing
/// or no string.
fn propertied(bytes: &mut Bytes<'_>) {
    let mut list = NvList::new();
    let mut built = Vec::new();
    let mut spoiled = false;
    for index in 0..bytes.count() {
        let name = format!("atomos:p{}", 9 - index);
        let value = format!("{}", bytes.word());
        let source = Value::String("pool/d".to_owned());
        if bytes.spoiled() {
            spoiled = true;
            let property = match bytes.byte() % 3 {
                0 => Value::String(value),
                1 => Value::NvList(NvList::new().with("source", source)),
                _ => Value::NvList(NvList::new().with(answer::VALUE, Value::Uint64(0))),
            };
            list = list.with(&name, property);
            continue;
        }
        let property = NvList::new()
            .with(answer::VALUE, Value::String(value.clone()))
            .with("source", source);
        list = list.with(&name, Value::NvList(property));
        built.push((name, value));
    }
    let read = answer::user_properties(&list);
    if spoiled {
        assert!(read.is_err(), "a spoiled property is refused");
        return;
    }
    built.sort();
    assert_eq!(read, Ok(built), "user properties read by name as built");
}

/// Any list, handed to every reader: each reads or refuses it.
fn any(data: &[u8]) {
    let Ok(list) = nvlist::read(data) else {
        return;
    };
    let _ = bookmarks::read(&list);
    let _ = holds::read(&list);
    let _ = delegation::read(&list);
    let _ = answer::failures(&list);
    let _ = resume::read(&list);
    let _ = answer::user_properties(&list);
    let _ = answer::received(&list);
}

/// One run.
fn exercise(data: &[u8]) {
    let Some((&choice, rest)) = data.split_first() else {
        return;
    };
    let mut bytes = Bytes { data: rest };
    match choice % 8 {
        0 => bookmarked(&mut bytes),
        1 => held(&mut bytes),
        2 => granted(&mut bytes),
        3 => failed(&mut bytes),
        4 => resumed(&mut bytes),
        5 => headed(&mut bytes),
        7 => propertied(&mut bytes),
        _ => any(rest),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
