// SPDX-License-Identifier: Apache-2.0

//! A whole project file: written as the specification lays it out and as
//! the same bytes each time, read back as itself, and every refusal of a
//! hostile or broken file -- each limit, each name, each picture -- by its
//! name (the breakers of the reader's claims).

mod common;

use std::borrow::Cow;
use std::io::{Cursor, Read as _};
use std::path::PathBuf;

use atomos_archive::zip::{Header, Method, Writer};
use atomos_archive_read::zip;
use atomos_openraster::limits::Limits;
use atomos_openraster::stack::{Node, Properties};
use atomos_openraster::{Error, Loaded, Notice, Project, read, write};

use crate::common::{LIMITS, grey, loaded, padded, padded_project, picture, project, written};

/// `bytes` read under `limits`, or the test fails with why.
fn loaded_with<'a>(bytes: &'a [u8], limits: &Limits) -> Loaded<'a> {
    read(bytes, limits).unwrap_or_else(|error| panic!("read: {}", atomos_error::said(&error)))
}

/// The refusal of `bytes` under `limits`, said whole.
fn refusal_with(bytes: &[u8], limits: &Limits) -> String {
    atomos_error::said(&read(bytes, limits).expect_err("refused"))
}

/// The refusal of `bytes` under [`LIMITS`].
fn refusal(bytes: &[u8]) -> String {
    refusal_with(bytes, &LIMITS)
}

/// The line and the column, from one, of the first start tag of the XML
/// `text` that `picked` takes, asked of each with how many start tags came
/// before it and how deep it is, the root at one: what a refusal of that
/// element names, counted here from the text alone.
fn tag_place(text: &[u8], picked: impl Fn(usize, usize) -> bool) -> (usize, usize) {
    let text = std::str::from_utf8(text).expect("UTF-8");
    let (mut count, mut depth) = (0, 0);
    let mut at = 0;
    while let Some(found) = text[at..].find('<') {
        at += found;
        let rest = &text[at + 1..];
        if rest.starts_with(|first: char| first.is_ascii_alphabetic()) {
            depth += 1;
            if picked(count, depth) {
                let before = &text[..at];
                let line = before.matches('\n').count() + 1;
                let start = before.rfind('\n').map_or(0, |newline| newline + 1);
                return (line, before[start..].chars().count() + 1);
            }
            count += 1;
            let end = rest.find('>').expect("the tag's end");
            if rest[..end].ends_with('/') {
                depth -= 1;
            }
        } else if rest.starts_with('/') {
            depth -= 1;
        }
        at += 1;
    }
    panic!("no such tag");
}

/// An archive of `entries`, each its name, its bytes and whether it is
/// deflated, in that order, with no times.
fn archive(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    archive_of(entries.iter().map(|(name, bytes, deflated)| {
        (
            Header {
                mtime: None,
                method: if *deflated {
                    Method::Deflated
                } else {
                    Method::Stored
                },
                ..Header::file(name)
            },
            *bytes,
        )
    }))
}

/// An archive of `entries`, each its header and its bytes, in that order.
fn archive_of<'h>(entries: impl IntoIterator<Item = (Header<'h>, &'h [u8])>) -> Vec<u8> {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    for (header, bytes) in entries {
        writer
            .put(&header, &mut &bytes[..], bytes.len() as u64)
            .expect("an entry");
    }
    writer.finish().expect("finished").into_inner()
}

/// The data of the entry `name` of the project file `bytes`.
fn entry(bytes: &[u8], name: &str) -> Vec<u8> {
    entries(bytes)
        .into_iter()
        .find(|entry| entry.0 == name)
        .expect("the entry")
        .1
}

/// The entries of the archive `bytes`: each name, its data and whether it
/// is deflated.
fn entries(bytes: &[u8]) -> Vec<(String, Vec<u8>, bool)> {
    let listed = zip::read(
        &mut Cursor::new(bytes),
        &atomos_archive_read::limits::Limits::default(),
    )
    .expect("an archive");
    listed
        .entries
        .iter()
        .map(|entry| {
            let mut data = Vec::new();
            entry
                .data(&mut Cursor::new(bytes))
                .expect("its data")
                .read_to_end(&mut data)
                .expect("read");
            (entry.name.clone(), data, entry.method == Method::Deflated)
        })
        .collect()
}

/// The project file `bytes` with the entry `name`'s data `data` -- or
/// without the entry, where `data` is none -- every other as it was.
fn replaced(bytes: &[u8], name: &str, data: Option<&[u8]>) -> Vec<u8> {
    let mut entries = entries(bytes);
    if let Some(data) = data {
        let found = entries
            .iter_mut()
            .find(|entry| entry.0 == name)
            .expect("the entry");
        found.1 = data.to_vec();
    } else {
        entries.retain(|entry| entry.0 != name);
    }
    let listed: Vec<(&str, &[u8], bool)> = entries
        .iter()
        .map(|(name, data, deflated)| (name.as_str(), &data[..], *deflated))
        .collect();
    archive(&listed)
}

/// The project file `bytes` with its stack's text `from` made `to`.
fn restacked(bytes: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(entry(bytes, "stack.xml")).expect("UTF-8");
    assert!(text.contains(from), "{from} in {text}");
    replaced(
        bytes,
        "stack.xml",
        Some(text.replacen(from, to, 1).as_bytes()),
    )
}

/// The smallest project: an empty stack.
fn empty() -> Project<'static> {
    Project {
        stack: atomos_openraster::stack::Stack {
            width: 1,
            height: 1,
            resolution: None,
            nodes: vec![],
        },
        merged: Cow::Owned(picture(1, 1, |_, _| [0; 4])),
        thumbnail: Cow::Owned(picture(1, 1, |_, _| [0; 4])),
    }
}

#[test]
fn the_sample_project_reads_back_as_itself_and_is_the_same_bytes_each_time() {
    let project = project();
    let bytes = written(&project);
    assert_eq!(written(&project), bytes);
    let read = loaded(&bytes);
    assert_eq!(read.project, project);
    assert_eq!(read.notices, []);
    // What is stored is borrowed from the file, not copied.
    let Node::Layer(caption) = &read.project.stack.nodes[0] else {
        panic!("a layer first")
    };
    assert!(matches!(caption.content.pixels, Cow::Borrowed(_)));
}

#[test]
fn the_sample_project_is_written_as_its_golden_bytes() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/project/project.ora");
    atomos_testkit::golden::held(path, written(&project()));
}

#[test]
fn the_file_is_laid_out_as_the_specification_and_shared_mime_info_ask() {
    let bytes = written(&project());
    // The mimetype, first and stored, with no extra field: its name at
    // byte 30 and its data at 38, where shared-mime-info's magic looks.
    assert_eq!(&bytes[30..38], b"mimetype");
    assert_eq!(&bytes[38..54], b"image/openraster");
    let names: Vec<(String, bool)> = entries(&bytes)
        .into_iter()
        .map(|(name, _, deflated)| (name, deflated))
        .collect();
    let expected = [
        ("mimetype", false),
        ("stack.xml", true),
        ("mergedimage.png", false),
        ("Thumbnails/thumbnail.png", false),
        ("data/1.png", false),
        ("data/1.svg", true),
        ("data/2.png", false),
        ("data/2.original.jpg", false),
        ("data/2.mask.png", false),
        ("data/3.png", false),
        ("data/4.png", false),
    ];
    let expected: Vec<(String, bool)> = expected
        .iter()
        .map(|(name, deflated)| ((*name).to_owned(), *deflated))
        .collect();
    assert_eq!(names, expected);
    let listed = zip::read(
        &mut Cursor::new(&bytes),
        &atomos_archive_read::limits::Limits::default(),
    )
    .expect("an archive");
    assert!(listed.entries.iter().all(|entry| entry.mtime.is_none()));
}

#[test]
fn an_empty_project_is_written_and_read() {
    let bytes = written(&empty());
    assert_eq!(loaded(&bytes).project, empty());
}

#[test]
fn a_mimetype_that_is_not_first_stored_and_exact_is_refused() {
    let refused = "the project's first entry is no stored `mimetype` that says image/openraster";
    let merged = picture(1, 1, |_, _| [0; 4]);
    let stack = b"<image version=\"0.0.6\" w=\"1\" h=\"1\"><stack/></image>";
    let with = |mimetype: Option<(&[u8], bool)>, first: bool| {
        let mut list: Vec<(&str, &[u8], bool)> = vec![
            ("stack.xml", stack, true),
            ("mergedimage.png", &merged, false),
        ];
        if let Some((data, deflated)) = mimetype {
            if first {
                list.insert(0, ("mimetype", data, deflated));
            } else {
                list.push(("mimetype", data, deflated));
            }
        }
        list.push(("Thumbnails/thumbnail.png", &merged, false));
        archive(&list)
    };
    assert_eq!(refusal(&with(None, true)), refused);
    assert_eq!(
        refusal(&with(Some((b"image/openraster", false)), false)),
        refused
    );
    assert_eq!(
        refusal(&with(Some((b"image/openraster", true)), true)),
        refused
    );
    assert_eq!(
        refusal(&with(Some((b"image/openraster\n", false)), true)),
        refused
    );
    assert_eq!(refusal(&archive(&[])), refused);
    // A link named `mimetype`, its target the right words, is no file.
    let linked = archive_of([
        (
            Header {
                mtime: None,
                ..Header::symlink("mimetype")
            },
            &b"image/openraster"[..],
        ),
        (Header::file("stack.xml"), &stack[..]),
        (Header::file("mergedimage.png"), &merged),
        (Header::file("Thumbnails/thumbnail.png"), &merged),
    ]);
    assert_eq!(refusal(&linked), refused);
    assert_eq!(
        loaded(&with(Some((b"image/openraster", false)), true))
            .project
            .stack
            .nodes
            .len(),
        0
    );
    // An archive the ZIP reader refuses is said so, with its cause.
    assert!(refusal(b"not a zip").starts_with(
        "the project's archive is refused: the ZIP archive has no end of central directory"
    ));
}

#[test]
fn a_name_that_leads_out_of_the_archive_or_is_not_in_it_is_refused() {
    let bytes = written(&project());
    for name in ["../1.png", "/data/1.png", "data//1.png", "data\\1.png"] {
        let changed = restacked(&bytes, "src=\"data/1.png\"", &format!("src=\"{name}\""));
        assert_eq!(
            refusal(&changed),
            format!("the project refers to {name:?}, which is no name of a file inside it")
        );
    }
    let missing = restacked(&bytes, "src=\"data/1.png\"", "src=\"data/9.png\"");
    assert_eq!(
        refusal(&missing),
        "the project refers to `data/9.png`, which it does not hold"
    );
    let shared = restacked(&bytes, "src=\"data/3.png\"", "src=\"data/4.png\"");
    assert_eq!(
        refusal(&shared),
        "the project refers to `data/4.png` twice, and each of its files has one place"
    );
    let long = restacked(
        &bytes,
        "src=\"data/1.png\"",
        &format!("src=\"data/{}.png\"", "a".repeat(300)),
    );
    assert_eq!(
        refusal(&long),
        format!(
            "the project refers to `data/{}`, which it does not hold",
            "a".repeat(95)
        )
    );
    let mut list = entries(&bytes);
    list.retain(|entry| entry.0 != "data/3.png");
    let linked = archive_of(
        list.iter()
            .map(|(name, data, deflated)| {
                (
                    Header {
                        mtime: None,
                        method: if *deflated {
                            Method::Deflated
                        } else {
                            Method::Stored
                        },
                        ..Header::file(name)
                    },
                    &data[..],
                )
            })
            .chain([(
                Header {
                    mtime: None,
                    ..Header::symlink("data/3.png")
                },
                &b"/etc/passwd"[..],
            )]),
    );
    assert_eq!(
        refusal(&linked),
        "the project's entry `data/3.png` is a directory or a link, and no file"
    );
    for name in [
        "stack.xml",
        "mergedimage.png",
        "Thumbnails/thumbnail.png",
        "data/2.mask.png",
        "data/1.svg",
        "data/2.original.jpg",
    ] {
        assert_eq!(
            refusal(&replaced(&bytes, name, None)),
            format!("the project refers to `{name}`, which it does not hold")
        );
    }
}

#[test]
fn an_entry_compressed_by_another_method_is_refused() {
    let bytes = written(&project());
    let listed = zip::read(
        &mut Cursor::new(&bytes),
        &atomos_archive_read::limits::Limits::default(),
    )
    .expect("an archive");
    let entry = listed
        .entries
        .iter()
        .find(|entry| entry.name == "data/3.png")
        .expect("the hidden layer");
    // The method's code, 12 (bzip2), in its local header and its record.
    let mut changed = bytes.clone();
    let local = usize::try_from(entry.local).expect("an offset");
    changed[local + 8] = 12;
    let record = changed
        .windows(4)
        .enumerate()
        .filter(|(_, window)| window == b"PK\x01\x02")
        .map(|(at, _)| at)
        .find(|at| changed[at + 46..].starts_with(b"data/3.png"))
        .expect("its record");
    changed[record + 10] = 12;
    assert_eq!(
        refusal(&changed),
        "the project's entry `data/3.png` is compressed by another method than stored or deflated"
    );
}

#[test]
fn an_entry_that_says_it_expands_past_deflates_ratio_is_refused() {
    let mut deflated = entries(&written(&project()));
    deflated
        .iter_mut()
        .find(|entry| entry.0 == "data/1.png")
        .expect("the caption's picture")
        .2 = true;
    let listed: Vec<(&str, &[u8], bool)> = deflated
        .iter()
        .map(|(name, data, deflated)| (name.as_str(), &data[..], *deflated))
        .collect();
    let bytes = archive(&listed);
    let entry = zip::read(
        &mut Cursor::new(&bytes),
        &atomos_archive_read::limits::Limits::default(),
    )
    .expect("an archive")
    .entries
    .into_iter()
    .find(|entry| entry.name == "data/1.png")
    .expect("the caption's picture");
    // The size it says, in its local header and its record: deflate's
    // ratio times what it stores, and one byte past.
    let said = |size: u64| {
        let size = u32::try_from(size).expect("a size").to_le_bytes();
        let mut changed = bytes.clone();
        let local = usize::try_from(entry.local).expect("an offset");
        changed[local + 22..local + 26].copy_from_slice(&size);
        let record = changed
            .windows(4)
            .enumerate()
            .filter(|(_, window)| window == b"PK\x01\x02")
            .map(|(at, _)| at)
            .find(|at| changed[at + 46..].starts_with(b"data/1.png"))
            .expect("its record");
        changed[record + 24..record + 28].copy_from_slice(&size);
        refusal(&changed)
    };
    let ratio = atomos_archive_read::limits::DEFLATE_RATIO;
    assert_eq!(
        said(entry.compressed * ratio + 1),
        format!(
            "the project's archive is refused: the ZIP archive's entry `data/1.png` expands by more than {ratio} times what it stores"
        )
    );
    assert!(
        !said(entry.compressed * ratio).contains("times what it stores"),
        "at the ratio, an entry is read"
    );
}

#[test]
fn each_bound_of_the_reader_is_held_and_named() {
    let bytes = written(&project());
    let with = |change: &dyn Fn(&mut Limits)| {
        let mut limits = LIMITS;
        change(&mut limits);
        refusal_with(&bytes, &limits)
    };
    assert_eq!(
        with(&|limits| limits.layers = 4),
        "the project's layer stack is refused: the layer stack holds more than the 4 layers and groups it may"
    );
    assert_eq!(
        loaded_with(
            &bytes,
            &Limits {
                layers: 5,
                ..LIMITS
            }
        )
        .notices
        .len(),
        0
    );
    // Refused at the first element three deep.
    let (line, column) = tag_place(&entry(&bytes, "stack.xml"), |_, depth| depth == 3);
    assert_eq!(
        with(&|limits| limits.depth = 2),
        format!(
            "the project's layer stack is refused: line {line}, column {column}: the document \
             nests its elements deeper than the 2 levels it may"
        )
    );
    let wide = replaced(&bytes, "data/3.png", Some(&picture(65, 1, |_, _| [0; 4])));
    assert_eq!(
        refusal_with(&wide, &Limits { side: 64, ..LIMITS }),
        "the project's picture `data/3.png` is 65 by 1 pixels, and a side may have 64 at the most"
    );
    // What reading the sample holds, each charged to the one figure before
    // it is held: its file; its two deflated documents, the stack and the
    // caption's drawing, expanded; and its pictures decoded, 4 x (32 x 16 +
    // 64 x 48 x 2 + 8 x 8 + 64 x 48 x 3) bytes, the mask a picture too. The
    // stored pictures are borrowed from the file, and charge nothing more.
    let length = bytes.len() as u64;
    let listed = entries(&bytes);
    let expanded = |name: &str| {
        listed
            .iter()
            .find(|entry| entry.0 == name)
            .map(|entry| entry.1.len() as u64)
            .expect("the entry")
    };
    let stack = expanded("stack.xml");
    assert_eq!(
        listed
            .iter()
            .filter(|entry| entry.2)
            .map(|entry| entry.0.as_str())
            .collect::<Vec<_>>(),
        ["stack.xml", "data/1.svg"]
    );
    let decoded = 4 * (32 * 16 + 64 * 48 + 64 * 48 + 8 * 8 + 64 * 48 + 64 * 48 + 64 * 48);
    let all = length + stack + expanded("data/1.svg") + decoded;
    assert_eq!(loaded_with(&bytes, &Limits::new(all)).notices.len(), 0);
    // The thumbnail's pixels are the last charge.
    let thumbnail = 4 * 64 * 48;
    assert_eq!(
        refusal_with(&bytes, &Limits::new(all - 1)),
        format!(
            "the project's entry `Thumbnails/thumbnail.png` is more than its reading may still \
             hold, its pixels decoded: {thumbnail} bytes asked of a budget of {}, where {} are \
             left",
            all - 1,
            thumbnail - 1
        )
    );
    // The file is the first.
    assert_eq!(
        refusal_with(&bytes, &Limits::new(length - 1)),
        format!(
            "the project's file is more than its reading may hold: {length} bytes asked of a \
             budget of {}, where {} are left",
            length - 1,
            length - 1
        )
    );
    // The stack, deflated, is the second: charged before it is expanded.
    let sizes: u64 = listed.iter().map(|entry| entry.1.len() as u64).sum();
    assert!(
        sizes < length + stack,
        "the archive says it holds no more than the figure"
    );
    assert_eq!(
        refusal_with(&bytes, &Limits::new(length + stack - 1)),
        format!(
            "the project's entry `stack.xml` is more than its reading may still hold, its data \
             expanded: {stack} bytes asked of a budget of {}, where {} are left",
            length + stack - 1,
            stack - 1
        )
    );
    assert!(with(&|limits| limits.entries = 10).starts_with(
        "the project's archive is refused: the ZIP archive holds more than the 10 entries"
    ));
}

/// Verifies: REQ-FORMAT-316, REQ-FORMAT-71. Technique: boundary. Oracle:
/// specification.
///
/// The file of codequality-r19's finding h3-1 at the bound itself: every
/// picture -- two layers, the composite, the thumbnail -- a deflated PNG of
/// one pixel carrying zeros beside its header. One byte past the most
/// atomos reads a picture of its header to, the first picture read is
/// refused by name before a byte past its header is expanded, as one of
/// two gibibytes is -- the
/// finding's file of 8.3 MB; at it, the file is read. What it expands to
/// is charged to the one figure and refused at the entry that would pass
/// it; the archive's own bounds are that figure; and an original, a file
/// of any format, is charged as a picture is.
#[test]
fn a_picture_past_what_its_header_can_need_is_refused_by_name_before_it_is_expanded() {
    // Its image data a scanline of a filter byte and a grey byte, taken
    // twice over, the allowance chosen for deflating it, and the 16 MiB
    // allowance beside it.
    let most: u64 = 2 * (1 + 1) + (16 << 20);
    let (_, base) = padded(0);
    let at = u32::try_from(most - base).expect("a padding");
    let bomb = |padding| {
        padded_project(
            &[(padding, true), (padding, true)],
            (padding, true),
            (padding, true),
        )
    };
    assert_eq!(
        refusal(&bomb(at + 1)),
        format!(
            "the project's picture `data/1.png` is {} bytes, where a picture of its header may \
             be {most} at the most",
            most + 1
        )
    );
    let bound = bomb(at);
    assert_eq!(loaded(&bound).project.merged.len() as u64, most);
    // Charged in the order it is read: the file, the stack expanded, then
    // each picture's pixel, four bytes decoded, and its expansion; the
    // thumbnail's last.
    let length = bound.len() as u64;
    let stack = entry(&bound, "stack.xml").len() as u64;
    let all = length + stack + 4 * (4 + most);
    assert_eq!(loaded_with(&bound, &Limits::new(all)).notices.len(), 0);
    assert_eq!(
        refusal_with(&bound, &Limits::new(all - 1)),
        format!(
            "the project's entry `Thumbnails/thumbnail.png` is more than its reading may still \
             hold, its data expanded: {most} bytes asked of a budget of {}, where {} are left",
            all - 1,
            most - 1
        )
    );
    // What the archive says it holds, held to the figure before any of it
    // is read: every entry together, and each.
    assert_eq!(
        refusal_with(&bound, &Limits::new(2 * most)),
        format!(
            "the project's archive is refused: the ZIP archive's entries are larger together \
             than the {} bytes they may be",
            2 * most
        )
    );
    assert_eq!(
        refusal_with(&bound, &Limits::new(most - 1)),
        format!(
            "the project's archive is refused: the ZIP archive's entry `mergedimage.png` is \
             larger than the {} bytes it may be",
            most - 1
        )
    );
    // The sample's original, four MiB deflated: charged after the file,
    // the stack, the caption's pixels and drawing and the photo's pixels.
    let sample = written(&project());
    let original = vec![0; 4 << 20];
    let rebuilt: Vec<(String, Vec<u8>, bool)> = entries(&sample)
        .into_iter()
        .map(|(name, data, deflated)| {
            if name == "data/2.original.jpg" {
                (name, original.clone(), true)
            } else {
                (name, data, deflated)
            }
        })
        .collect();
    let heavy = archive(
        &rebuilt
            .iter()
            .map(|(name, data, deflated)| (name.as_str(), data.as_slice(), *deflated))
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        loaded(&heavy).notices.len(),
        0,
        "read where the figure holds it"
    );
    let before = heavy.len() as u64
        + entry(&heavy, "stack.xml").len() as u64
        + 4 * 32 * 16
        + entry(&heavy, "data/1.svg").len() as u64
        + 4 * 64 * 48;
    let short = before + (4 << 20) - 1;
    assert_eq!(
        refusal_with(&heavy, &Limits::new(short)),
        format!(
            "the project's entry `data/2.original.jpg` is more than its reading may still hold, \
             its data expanded: {} bytes asked of a budget of {short}, where {} are left",
            4 << 20,
            (4 << 20) - 1
        )
    );
}

#[test]
fn each_bound_of_the_documents_is_held_and_named() {
    let bytes = written(&project());
    let with = |change: &dyn Fn(&mut Limits)| {
        let mut limits = LIMITS;
        change(&mut limits);
        refusal_with(&bytes, &limits)
    };
    let stack_size = entry(&bytes, "stack.xml").len();
    assert_eq!(
        with(&|limits| limits.document_bytes = stack_size - 1),
        format!(
            "the project's document `stack.xml` is larger than the {} bytes it may be",
            stack_size - 1
        )
    );
    let both = stack_size + entry(&bytes, "data/1.svg").len();
    assert_eq!(
        with(&|limits| limits.documents_bytes = both - 1),
        format!(
            "the project's documents are larger together than the {} bytes they may be",
            both - 1
        )
    );
    assert_eq!(
        loaded_with(
            &bytes,
            &Limits {
                documents_bytes: both,
                ..LIMITS
            }
        )
        .notices
        .len(),
        0
    );
    // The caption's drawing holds a text of a line and a path of five
    // segments: eight to spend.
    assert_eq!(
        with(&|limits| limits.figures = 7),
        "the project's drawing `data/1.svg` is refused: the drawing brings the figures, path segments and lines of text read past the 7 they may be"
    );
    assert_eq!(
        loaded_with(
            &bytes,
            &Limits {
                figures: 8,
                ..LIMITS
            }
        )
        .notices
        .len(),
        0
    );
    let large = replaced(&bytes, "data/1.svg", Some(&vec![b' '; (8 << 20) + 1]));
    assert_eq!(
        refusal(&large),
        "the project's document `data/1.svg` is larger than the 8388608 bytes it may be"
    );
    // A stack holds a few elements of other programs a layer, and no more.
    let crowded = restacked(
        &bytes,
        "<stack ",
        &format!("{}<stack ", "<filter/>".repeat(20)),
    );
    // Refused at the 23rd element, the first past the bound.
    let (line, column) = tag_place(&entry(&crowded, "stack.xml"), |before, _| before == 22);
    assert_eq!(
        refusal_with(
            &crowded,
            &Limits {
                layers: 5,
                ..LIMITS
            }
        ),
        format!(
            "the project's layer stack is refused: line {line}, column {column}: the document \
             holds more than the 22 elements it may"
        )
    );
}

#[test]
fn a_repainted_layer_is_read_as_its_pixels_alone_and_said() {
    let bytes = written(&project());
    let repainted = replaced(
        &bytes,
        "data/2.png",
        Some(&picture(64, 48, |_, _| [9, 9, 9, 255])),
    );
    let read = loaded(&repainted);
    let Node::Group(group) = &read.project.stack.nodes[1] else {
        panic!("a group second")
    };
    let Node::Layer(photo) = &group.nodes[0] else {
        panic!("the photo first")
    };
    assert_eq!(photo.content.editable, None);
    // Its original and its mask are referred to, and not read: one
    // notice for one cause.
    assert_eq!(
        read.notices,
        [Notice::Repainted {
            name: "Photo".to_owned()
        }]
    );
    // A repainted layer's stale names refuse nothing: here its mask names
    // the hidden layer's pixels, which are read as they are, and its own
    // mask is now referred to by nothing.
    let stale = restacked(
        &repainted,
        "atomos:mask=\"data/2.mask.png\"",
        "atomos:mask=\"data/3.png\"",
    );
    assert_eq!(
        loaded(&stale).notices,
        [
            Notice::Repainted {
                name: "Photo".to_owned()
            },
            Notice::Unreferenced { entries: 1 }
        ]
    );
    // Attributes of atomos without their digest are no edits of atomos's.
    let undigested = restacked(&bytes, "atomos:rendered-sha256=", "atomos:ignored-sha256=");
    assert_eq!(
        loaded(&undigested).notices[0],
        Notice::Repainted {
            name: "Caption".to_owned()
        }
    );
}

#[test]
fn what_another_program_writes_beside_the_stack_is_passed_over_and_said() {
    let bytes = written(&project());
    let mut list = entries(&bytes);
    list.push(("data/strokemap.dat".to_owned(), b"x".to_vec(), false));
    let listed: Vec<(&str, &[u8], bool)> = list
        .iter()
        .map(|(name, data, deflated)| (name.as_str(), &data[..], *deflated))
        .collect();
    let mut with_directory = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    for (name, data, deflated) in &listed {
        let header = Header {
            mtime: None,
            method: if *deflated {
                Method::Deflated
            } else {
                Method::Stored
            },
            ..Header::file(name)
        };
        with_directory
            .put(&header, &mut &data[..], data.len() as u64)
            .expect("an entry");
    }
    with_directory
        .put(&Header::directory("data/"), &mut &b""[..], 0)
        .expect("a directory");
    let extended = with_directory.finish().expect("finished").into_inner();
    assert_eq!(
        loaded(&extended).notices,
        [Notice::Unreferenced { entries: 1 }]
    );
    let foreign = restacked(
        &bytes,
        "<image ",
        "<image xmlns:mypaint=\"http://mypaint.org/ns/openraster\" mypaint:eotf=\"2.2\" ",
    );
    assert_eq!(loaded(&foreign).notices, [Notice::Attributes { count: 1 }]);
}

#[test]
fn a_picture_that_is_not_what_its_place_requires_is_refused() {
    let bytes = written(&project());
    let thumbnail = |picture: Vec<u8>| {
        refusal(&replaced(
            &bytes,
            "Thumbnails/thumbnail.png",
            Some(&picture),
        ))
    };
    let not_a_thumbnail = "the project's picture `Thumbnails/thumbnail.png` is the thumbnail, and is not 8-bit, not interlaced and at most 256 pixels a side";
    assert_eq!(thumbnail(picture(257, 1, |_, _| [0; 4])), not_a_thumbnail);
    assert_eq!(thumbnail(picture(1, 257, |_, _| [0; 4])), not_a_thumbnail);
    assert_eq!(thumbnail(deep(1, 1)), not_a_thumbnail);
    assert_eq!(thumbnail(interlaced()), not_a_thumbnail);
    // Judged by its header before the rest is read: a header alone, which
    // has no end, is refused as no thumbnail.
    let mut header = picture(257, 1, |_, _| [0; 4]);
    header.truncate(8 + 12 + 13);
    assert_eq!(thumbnail(header), not_a_thumbnail);
    assert_eq!(
        loaded(&replaced(
            &bytes,
            "Thumbnails/thumbnail.png",
            Some(&picture(256, 256, |_, _| [0; 4]))
        ))
        .notices
        .len(),
        0
    );
    let mask = |picture: Vec<u8>| refusal(&replaced(&bytes, "data/2.mask.png", Some(&picture)));
    assert_eq!(
        mask(picture(64, 48, |_, _| [0; 4])),
        "the project's picture `data/2.mask.png` is a mask, and is no 8-bit grey"
    );
    assert_eq!(
        mask(grey(64, 47, |_, _| 0)),
        "the project's picture `data/2.mask.png` is a mask, and is not the size of its layer"
    );
    assert_eq!(
        mask(grey(63, 48, |_, _| 0)),
        "the project's picture `data/2.mask.png` is a mask, and is not the size of its layer"
    );
    // The signature alone ends before its first chunk; a chunk begun and
    // not finished is cut short.
    assert_eq!(
        refusal(&replaced(&bytes, "data/3.png", Some(b"\x89PNG\r\n\x1a\n"))),
        "the project's picture `data/3.png` is refused: has no end"
    );
    assert_eq!(
        refusal(&replaced(
            &bytes,
            "data/3.png",
            Some(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR")
        )),
        "the project's picture `data/3.png` is refused: is cut short in the chunk at byte 8"
    );
    assert_eq!(
        refusal(&replaced(&bytes, "mergedimage.png", Some(b"GIF89a"))),
        "the project's picture `mergedimage.png` is refused: is no PNG: it does not begin with PNG's signature"
    );
    let original = restacked(
        &bytes,
        "atomos:original=\"data/2.original.jpg\"",
        "atomos:original=\"data/2_original\"",
    );
    assert_eq!(
        refusal(&original),
        "the project's picture `data/2_original` has no extension of one to eight lower-case letters and digits to say its format"
    );
    let drawing = replaced(&bytes, "data/1.svg", Some(b"<svg/>"));
    assert_eq!(
        refusal(&drawing),
        "the project's drawing `data/1.svg` is refused: the drawing's root is no SVG `<svg>`"
    );
    let svg = String::from_utf8(entry(&bytes, "data/1.svg")).expect("UTF-8");
    let resized = svg.replacen("width=\"32\"", "width=\"31\"", 1).replacen(
        "viewBox=\"0 0 32 16\"",
        "viewBox=\"0 0 31 16\"",
        1,
    );
    assert_eq!(
        refusal(&replaced(&bytes, "data/1.svg", Some(resized.as_bytes()))),
        "the project's drawing `data/1.svg` is not the size of its layer"
    );
}

/// The editable part of the sample's photo.
fn photo<'p>(project: &'p mut Project<'static>) -> &'p mut atomos_openraster::Editable<'static> {
    let Node::Group(group) = &mut project.stack.nodes[1] else {
        panic!("a group second")
    };
    let Node::Layer(photo) = &mut group.nodes[0] else {
        panic!("the photo first")
    };
    photo.content.editable.as_mut().expect("editable")
}

/// A PNG of 16-bit samples.
fn deep(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Sixteen);
    let mut writer = encoder.write_header().expect("a header");
    writer
        .write_image_data(&vec![
            0;
            usize::try_from(width * height * 8).expect("a size")
        ])
        .expect("the pixels");
    writer.finish().expect("the end");
    out
}

/// An interlaced PNG of a pixel: the `png` crate's encoder writes none, so
/// its header's interlace byte is set and the header framed again.
fn interlaced() -> Vec<u8> {
    let mut bytes = picture(1, 1, |_, _| [0; 4]);
    bytes[28] = 1;
    let header = atomos_png::framed(*b"IHDR", &bytes[16..29]).expect("a header");
    bytes[8..33].copy_from_slice(&header);
    bytes
}

#[test]
fn what_the_reader_would_refuse_is_not_written() {
    let refused_with = |project: &Project<'_>, limits: &Limits| {
        atomos_error::said(&write(project, limits).expect_err("refused"))
    };
    let refused = |project: &Project<'_>| refused_with(project, &LIMITS);
    let reopened = "the project written would not be opened again: ";
    let mut broken = empty();
    broken.merged = Cow::Borrowed(b"no picture");
    assert_eq!(
        refused(&broken),
        format!(
            "{reopened}the project's picture `mergedimage.png` is refused: is no PNG: it does not begin with PNG's signature"
        )
    );
    let mut large = empty();
    large.thumbnail = Cow::Owned(picture(300, 1, |_, _| [0; 4]));
    assert!(refused(&large).ends_with(
        "is the thumbnail, and is not 8-bit, not interlaced and at most 256 pixels a side"
    ));
    let mut wide = empty();
    wide.merged = Cow::Owned(grey(65_536, 1, |_, _| 0));
    assert_eq!(
        refused(&wide),
        format!(
            "{reopened}the project's picture `mergedimage.png` is 65536 by 1 pixels, and a side may have 65535 at the most"
        )
    );
    assert_eq!(
        refused_with(
            &project(),
            &Limits {
                layers: 4,
                ..LIMITS
            }
        ),
        format!(
            "{reopened}the project's layer stack is refused: the layer stack holds more than the 4 layers and groups it may"
        )
    );
    let unwritten = write(&broken, &LIMITS).expect_err("refused");
    assert!(
        matches!(&unwritten, Error::Unreadable(cause) if matches!(**cause, Error::Png { .. })),
        "{}",
        atomos_error::said(&unwritten)
    );
    // A name another program wrote with bare apostrophes, read whole and
    // escaped six bytes each when written: the layer stack outgrows what a
    // reader opens, which the fuzz target `read_openraster` takes as a
    // refusal by design (a case too slow to be its seed).
    let mut quoted = project();
    if let Node::Layer(caption) = &mut quoted.stack.nodes[0] {
        caption.properties.name = "'".repeat(1_400_000);
    }
    let outgrown = write(&quoted, &LIMITS).expect_err("refused");
    assert!(
        matches!(&outgrown, Error::Unreadable(cause)
            if matches!(&**cause, Error::Document { name, limit: 8_388_608 } if name == "stack.xml")),
        "{}",
        atomos_error::said(&outgrown)
    );
}

#[test]
fn a_layer_the_reader_would_refuse_is_not_written() {
    let refused =
        |project: &Project<'_>| atomos_error::said(&write(project, &LIMITS).expect_err("refused"));
    let reopened = "the project written would not be opened again: ";
    let layered = |change: &dyn Fn(&mut Project<'static>)| {
        let mut project = project();
        change(&mut project);
        refused(&project)
    };
    assert_eq!(
        layered(&|project| {
            if let Node::Layer(caption) = &mut project.stack.nodes[0] {
                caption.content.pixels = Cow::Borrowed(b"");
            }
        }),
        format!(
            "{reopened}the project's picture `data/1.png` is refused: is no PNG: it does not begin with PNG's signature"
        )
    );
    assert_eq!(
        layered(&|project| photo(project).mask = Some(Cow::Owned(grey(1, 1, |_, _| 0)))),
        format!(
            "{reopened}the project's picture `data/2.mask.png` is a mask, and is not the size of its layer"
        )
    );
    assert_eq!(
        layered(&|project| photo(project).mask = Some(Cow::Borrowed(b""))),
        format!(
            "{reopened}the project's picture `data/2.mask.png` is refused: is no PNG: it does not begin with PNG's signature"
        )
    );
    assert_eq!(
        layered(&|project| {
            if let Some(drawing) = &mut photo(project).drawing {
                drawing.width = 1.0;
            } else {
                photo(project).drawing = Some(atomos_openraster::svg::Drawing {
                    width: 1.0,
                    height: 48.0,
                    figures: vec![],
                });
            }
        }),
        format!("{reopened}the project's drawing `data/2.svg` is not the size of its layer")
    );
    assert_eq!(
        layered(&|project| {
            if let Some(original) = &mut photo(project).original {
                original.extension = "JPG".to_owned();
            }
        }),
        format!(
            "{reopened}the project's picture `data/2.original.JPG` has no extension of one to eight lower-case letters and digits to say its format"
        )
    );
    assert_eq!(
        layered(
            &|project| photo(project).drawing = Some(atomos_openraster::svg::Drawing {
                width: -1.0,
                height: 1.0,
                figures: vec![]
            })
        ),
        "the project could not be written: the drawing has a size that is no number from 0 to ten million"
    );
    assert_eq!(
        layered(&|project| {
            if let Node::Layer(caption) = &mut project.stack.nodes[0] {
                caption.properties = Properties {
                    opacity: 2.0,
                    ..common::named("Over")
                };
            }
        }),
        "the project could not be written: Over has an opacity out of 0 to 1"
    );
}
