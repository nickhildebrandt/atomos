// SPDX-License-Identifier: Apache-2.0

//! The manual's pictures of the atomos Desktop and its apps (decision 0087,
//! amended 2026-12-22; CONTRIBUTING §8a): each is a reference picture a
//! test holds a window or a screen to -- a window test's golden picture, or
//! a QEMU test's screen -- named in `manual/pictures.yaml` with its alt text
//! and its caption, and shown where a page names it on a line of its own,
//! `{{#picture <id>}}`.
//!
//! - **One picture, one file.** The build reads the reference picture
//!   itself, where the test keeps it, and writes it into the manual; the
//!   manual holds no copy that could fall behind. A change that blesses a
//!   picture anew (`ATOMOS_BLESS=1`) changes the manual's in the same
//!   commit, and a test's picture is all a page can show: a source that is
//!   no test's reference picture is refused, and so no mock-up reaches the
//!   manual.
//! - **Its words read against it.** `manual/pictures.lock` holds, for each
//!   picture, the SHA-256 of the pixels its alt text and caption were last
//!   read against, and of its source's bytes then, as `cargo xtask manual
//!   update` writes it (`atomos_manual_pictures`, the one reading of the list
//!   and the lock). A picture whose pixels changed since fails the build,
//!   naming it, until its words are read against it again and pinned: a
//!   window that changed while the words describing it did not is the
//!   drift this rule stops. The repository's rule C-PICTURES-1 holds the
//!   source's bytes to their pin at every commit, before this build runs.
//! - **The same bytes from the same pixels.** Each picture is decoded to
//!   its pixels and written as PNG by the one encoder of atomos's own
//!   pictures (`atomos_png::picture::encoded`, decision 0251): its rows
//!   filtered six ways, each compressed by zlib at its best and the
//!   smallest kept, no chunk but the picture's own -- so no time, no name
//!   and no gamma of the
//!   machine that blessed it is shipped, and two builds are the same to the
//!   byte, which `check` holds.
//! - **Accessible.** A picture is a `<figure>`, its alt text on the image
//!   and its caption under it, at the size the test drew it, its width and
//!   height given so that the page does not move as it loads (WCAG 2.2,
//!   success criteria 1.1.1 and 2.4.6), its alt text one line of 155
//!   characters at most that never opens by calling itself a picture.
//!   Every picture loads with its page, so that a page printed holds them
//!   all. PNG alone: a WebP beside it, as the
//!   site offers, would reach mdBook's page of every page unrewritten, and
//!   double what every copy of the manual ships.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use atomos_manual_pictures::Pin;

use super::directives;

pub(super) use atomos_manual_pictures::Entry;

/// The list of the pictures, beneath the manual's directory.
pub(super) const LIST: &str = "pictures.yaml";

/// The pins of their words, beneath the manual's directory.
pub(super) const LOCK: &str = "pictures.lock";

/// Where the build writes them, beneath the manual it builds.
pub(super) const BUILT: &str = "pictures";

/// The class of the figure a picture is drawn into.
pub(super) const FIGURE: &str = "<figure class=\"picture\"";

/// The directory, within a crate, of the reference pictures its tests
/// hold what they draw to (§5d rule 32).
const GOLDEN: &str = "tests/golden";

/// The most characters an alt text has: what a screen reader reads at
/// once, and Google's style, which the manual's prose follows, asks.
const ALT_LENGTH: usize = 155;

/// The domain of a picture's pin, the framed digest
/// (`atomos_cryptography::digest::framed`) of its width, its height and its
/// pixels: the kind of name it is.
const DOMAIN: &str = "atomos manual picture";

/// The words an alt text never opens with, in lower case: a screen reader
/// says that it is an image already (Google's style, `AltText`).
const SELF_NAMED: [&str; 5] = [
    "image of",
    "screenshot of",
    "picture of",
    "photo of",
    "graphic of",
];

/// The endings of a reference picture: a window's, PNG; a screen's, as a
/// QEMU test holds it, a binary PPM compressed by gzip.
const ENDINGS: [&str; 2] = [".png", crate::pictures::SCREEN];

/// A picture made: its entry, its size, its PNG file and the SHA-256 of
/// its pixels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Picture {
    /// As `pictures.yaml` names it.
    pub(super) entry: Entry,
    /// Its width.
    pub(super) width: u32,
    /// Its height.
    pub(super) height: u32,
    /// Its file, as the manual ships it.
    pub(super) png: Vec<u8>,
    /// The framed SHA-256 ([`DOMAIN`]) of its width, its height and its
    /// pixels, in hexadecimal: what its words are pinned to.
    pub(super) digest: String,
    /// The SHA-256 of its source's bytes, in hexadecimal
    /// ([`atomos_manual_pictures::source`]): pinned beside its pixels.
    pub(super) source: String,
}

/// Every picture of the manual in `root`, made from the workspace
/// `workspace`, by its id; and every fault found, each a line naming the
/// file and the picture -- among them a picture whose pixels are not the
/// ones its words were pinned to, unless `pinning`.
pub(super) fn made(
    root: &Path,
    workspace: &Path,
    pinning: bool,
) -> (BTreeMap<String, Picture>, Vec<String>) {
    let mut faults = Vec::new();
    let entries = match listed(root) {
        Ok(entries) => entries,
        Err(fault) => return (BTreeMap::new(), vec![fault]),
    };
    let mut named = BTreeSet::new();
    let mut sound = Vec::new();
    for entry in entries {
        let found = entry_faults(&entry);
        if !found.is_empty() {
            faults.extend(found);
        } else if named.insert(entry.id.clone()) {
            sound.push(entry);
        } else {
            faults.push(format!(
                "{LIST}: it names the picture {} twice; a picture is named once",
                entry.id
            ));
        }
    }
    // Each picture made on a core of its own: its six compressions at
    // zlib's best are a quarter of a second in the task's debug build
    // (measurement 0181). The scope joins the threads, and panics on as
    // one of them did.
    let next = AtomicUsize::new(0);
    let made: Vec<OnceLock<Result<Picture, String>>> =
        sound.iter().map(|_| OnceLock::new()).collect();
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|scope| {
        for _ in 0..threads.min(sound.len()) {
            scope.spawn(|| {
                // Ordering: Relaxed -- enough for a counter that hands each
                // thread an index no other takes: the read-modify-write gives
                // no index twice, and it publishes no data; the pictures
                // reach the caller through their slots and the scope's join.
                let mut at = next.fetch_add(1, Ordering::Relaxed);
                while let (Some(entry), Some(slot)) = (sound.get(at), made.get(at)) {
                    let _ = slot.set(picture(workspace, entry.clone()));
                    // Ordering: Relaxed -- as the first index taken above.
                    at = next.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let mut pictures = BTreeMap::new();
    for result in made.into_iter().filter_map(OnceLock::into_inner) {
        match result {
            Ok(picture) => {
                pictures.insert(picture.entry.id.clone(), picture);
            }
            Err(fault) => faults.push(fault),
        }
    }
    if !pinning {
        faults.extend(match std::fs::read_to_string(root.join(LOCK)) {
            Ok(text) => match atomos_manual_pictures::pins(&text) {
                Ok(pinned) => unpinned(&pictures, &pinned),
                Err(why) => vec![why.to_string()],
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                unpinned(&pictures, &BTreeMap::new())
            }
            Err(error) => vec![format!(
                "{LOCK} could not be read: {}",
                atomos_error::said(&error)
            )],
        });
    }
    (pictures, faults)
}

/// The pictures `pictures.yaml` in `root` names, in its order: none where
/// there is no such file; or why it does not read.
pub(super) fn listed(root: &Path) -> Result<Vec<Entry>, String> {
    match std::fs::read_to_string(root.join(LIST)) {
        Ok(text) => atomos_manual_pictures::listed(&text)
            .map_err(|error| format!("{LIST} does not read: {}", atomos_error::said(&error))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(format!(
            "{LIST} could not be read: {}",
            atomos_error::said(&error)
        )),
    }
}

/// What is wrong with how `entry` is written, a line each: an id that is
/// no file's name, a source that is no test's reference picture, and words
/// that are missing or say the same twice.
fn entry_faults(entry: &Entry) -> Vec<String> {
    let id = &entry.id;
    let mut faults = Vec::new();
    if id.is_empty()
        || id.starts_with('-')
        || id.ends_with('-')
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        faults.push(format!(
            "{LIST}: `{id}` is no picture's id: lower-case letters, digits and hyphens, a letter \
             or a digit at each end"
        ));
    }
    if !golden(&entry.source) {
        faults.push(format!(
            "{LIST}: the picture {id} is `{}`, and a picture of the manual is a test's reference \
             picture: a crate's {GOLDEN}/<topic>/<name>.png, flat or in its place \
             (crates/[<place>/]<crate>/{GOLDEN}/...), or .ppm.gz for a QEMU test's screen",
            entry.source
        ));
    }
    for (field, words) in [("alt", &entry.alt), ("caption", &entry.caption)] {
        if words.trim().is_empty() {
            faults.push(format!(
                "{LIST}: the picture {id} has no {field}; a picture has its alt text and its \
                 caption"
            ));
        }
    }
    for (field, words) in [("alt", &entry.alt), ("caption", &entry.caption)] {
        if words.chars().any(char::is_control) {
            faults.push(format!(
                "{LIST}: the picture {id}'s {field} breaks a line or holds a control \
                 character; it is one line of text"
            ));
        }
    }
    let alt = entry.alt.trim();
    if alt.chars().count() > ALT_LENGTH {
        faults.push(format!(
            "{LIST}: the picture {id}'s alt is {} characters long; an alt text is {ALT_LENGTH} \
             at most, and the caption says the rest",
            alt.chars().count()
        ));
    }
    let opening = alt
        .to_lowercase()
        .trim_start_matches("a ")
        .trim_start_matches("an ")
        .to_owned();
    if SELF_NAMED.iter().any(|named| opening.starts_with(named)) {
        faults.push(format!(
            "{LIST}: the picture {id}'s alt opens by calling it a picture, which a screen \
             reader says already; it says what the picture shows"
        ));
    }
    if alt.contains(['[', ']']) {
        faults.push(format!(
            "{LIST}: the picture {id}'s alt holds a square bracket, which would end the image \
             Vale reads it in; say it without"
        ));
    }
    if !alt.is_empty() && alt == entry.caption.trim() {
        faults.push(format!(
            "{LIST}: the picture {id}'s caption is its alt text; the alt text says what it \
             shows, the caption what to notice in it"
        ));
    }
    faults
}

/// Whether `source` names a test's reference picture: a crate's -- flat,
/// `crates/<folder>`, or in its place, `crates/<place>/<folder>`, as the
/// domain table reads it ([`atomos_conformance::domains::in_crate`]) --
/// beneath its [`GOLDEN`] directory and a topic's, a window's or a
/// screen's.
fn golden(source: &str) -> bool {
    let sound = |part: &str| !part.is_empty() && !part.starts_with('.');
    atomos_conformance::domains::in_crate(source)
        .filter(|krate| sound(krate.folder))
        .and_then(|krate| krate.within.strip_prefix(&format!("{GOLDEN}/")))
        .is_some_and(|within| {
            matches!(
                within.split('/').collect::<Vec<_>>().as_slice(),
                [topic, name]
                    if sound(topic)
                        && sound(name)
                        && ENDINGS.iter().any(|ending| name.len() > ending.len() && name.ends_with(ending))
            )
        })
}

/// The picture `entry` names, made from the workspace `workspace`; or why
/// it cannot be.
fn picture(workspace: &Path, entry: Entry) -> Result<Picture, String> {
    let bytes = std::fs::read(workspace.join(&entry.source)).map_err(|error| {
        format!(
            "{LIST}: the picture {} is {}, which could not be read: {}",
            entry.id,
            entry.source,
            atomos_error::said(&error)
        )
    })?;
    let (pixels, png) = crate::pictures::read(&entry.source, &bytes)
        .and_then(|pixels| crate::pictures::encoded(&pixels).map(|png| (pixels, png)))
        .map_err(|why| {
            format!(
                "{LIST}: the picture {} is {}, and {why}",
                entry.id, entry.source
            )
        })?;
    // Named by its parts (CONTRIBUTING.md §13): two pictures of the same
    // pixels in rows of another width are two pictures.
    let digest = atomos_cryptography::digest::framed(
        DOMAIN,
        &[
            &pixels.width.to_be_bytes(),
            &pixels.height.to_be_bytes(),
            &pixels.rgba,
        ],
    );
    Ok(Picture {
        width: pixels.width,
        height: pixels.height,
        png,
        digest: atomos_hexadecimal::encode(digest),
        source: atomos_manual_pictures::source(&bytes),
        entry,
    })
}

/// Every picture of `pictures` whose words are not pinned to its pixels as
/// they are, and every pin of `pinned` of no picture, a line each.
fn unpinned(pictures: &BTreeMap<String, Picture>, pinned: &BTreeMap<String, Pin>) -> Vec<String> {
    let mut faults = Vec::new();
    for (id, picture) in pictures {
        let source = &picture.entry.source;
        match pinned.get(id) {
            Some(pin) if pin.pixels == picture.digest => {}
            Some(_) => faults.push(format!(
                "{LIST}: the picture {id}, {source}, changed since its alt text and caption were \
                 read against it: look at it, mend what its words no longer say, then run `cargo \
                 xtask manual update`"
            )),
            None => faults.push(format!(
                "{LIST}: the picture {id}'s words were never read against it: look at {source}, \
                 then run `cargo xtask manual update`"
            )),
        }
    }
    for id in pinned.keys().filter(|id| !pictures.contains_key(*id)) {
        faults.push(format!(
            "{LOCK} pins {id}, which {LIST} does not name: run `cargo xtask manual update`"
        ));
    }
    faults
}

/// `pictures.lock` as `cargo xtask manual update` writes it: every picture of
/// `pictures`, by its id, with the SHA-256 of its pixels and of its
/// source's bytes ([`atomos_manual_pictures::lock`]).
pub(super) fn lock(pictures: &BTreeMap<String, Picture>) -> String {
    atomos_manual_pictures::lock(
        &pictures
            .iter()
            .map(|(id, picture)| {
                (
                    id.clone(),
                    Pin {
                        pixels: picture.digest.clone(),
                        source: picture.source.clone(),
                    },
                )
            })
            .collect(),
    )
}

/// `text` escaped for HTML, within an element or an attribute's quotes.
fn escaped(text: &str) -> String {
    text.trim()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The figure of `picture` on the page at `page`, a path beneath `src/`:
/// its file named from there.
fn figure(page: &Path, picture: &Picture) -> String {
    let up = "../".repeat(page.components().count().saturating_sub(1));
    format!(
        "{FIGURE}><img src=\"{up}{BUILT}/{}.png\" width=\"{}\" height=\"{}\" alt=\"{}\">\
         <figcaption>{}</figcaption></figure>\n",
        picture.entry.id,
        picture.width,
        picture.height,
        escaped(&picture.entry.alt),
        escaped(&picture.entry.caption)
    )
}

/// The page `content`, at `page` beneath `src/`, with each line
/// `{{#picture <id>}}` made the figure of its picture, each id put into
/// `used`; and every id that is no picture of `pictures`, or that the page
/// names twice (`directives::replaced`).
pub(super) fn inline(
    page: &Path,
    content: &str,
    pictures: &BTreeMap<String, Picture>,
    used: &mut BTreeSet<String>,
) -> (String, Vec<String>) {
    directives::replaced(
        &page.display().to_string(),
        content,
        "picture",
        used,
        |id| {
            pictures
                .get(id)
                .map(|picture| figure(page, picture))
                .ok_or_else(|| vec![format!("{id} is no picture {LIST} names")])
        },
    )
}

/// Every picture of `pictures` that no page shows, a line each.
pub(super) fn unshown(
    pictures: &BTreeMap<String, Picture>,
    used: &BTreeSet<String>,
) -> Vec<String> {
    pictures
        .keys()
        .filter(|id| !used.contains(*id))
        .map(|id| {
            format!(
                "{LIST}: no page shows the picture {id}; a picture is named for the page that \
                 shows it, or it goes"
            )
        })
        .collect()
}

/// Every picture's words, `entries` as `pictures.yaml` lists them, as a
/// page Vale reads: its alt text on an image, which Vale reads as alt text,
/// and its caption as a paragraph.
pub(super) fn worded(entries: &[Entry]) -> String {
    let mut page = String::from("# Pictures\n");
    for entry in entries {
        let _ = write!(
            page,
            "\n![{}]({}.png)\n\n{}\n",
            entry.alt.trim(),
            entry.id,
            entry.caption.trim()
        );
    }
    page
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::Write as _;
    use std::path::Path;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use proptest::prelude::{prop_assert, proptest};

    use super::{
        Entry, LIST, LOCK, Pin, entry_faults, escaped, figure, golden, inline, listed, lock, made,
        unpinned, unshown, worded,
    };
    use crate::pictures::{Pixels, decoded, encoded};

    /// The window of a test's own: two pixels by one, red and half-clear
    /// green.
    pub(crate) fn window() -> Pixels {
        Pixels {
            width: 2,
            height: 1,
            rgba: vec![255, 0, 0, 255, 0, 255, 0, 128],
        }
    }

    /// The framed SHA-256 of [`window`]'s width, height and pixels.
    const WINDOW: &str = "8fd3d7b735e51fac0ded69796ff0ecb34ff8b34beb0afa3b4935e05958e5535e";

    /// A workspace of a test's own: its manual's `pictures.yaml` of
    /// `listed`, the window at `crates/app/tests/golden/main/window.png`, and
    /// a screen of one grey pixel at `.../desktop/arranged.ppm.gz`.
    pub(crate) fn workspace(listed: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let put = |path: &str, bytes: &[u8]| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, bytes).expect("written");
        };
        put("manual/pictures.yaml", listed.as_bytes());
        put(
            "crates/app/tests/golden/main/window.png",
            &encoded(&window()).expect("a PNG"),
        );
        let mut screen = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
        screen
            .write_all(b"P6\n1 1\n255\n\x80\x80\x80")
            .expect("in memory");
        put(
            "crates/atomos-cli/tests/golden/desktop/arranged.ppm.gz",
            &screen.finish().expect("in memory"),
        );
        directory
    }

    /// `pictures.yaml` of the window and the screen.
    pub(crate) const LISTED: &str = "pictures:\n\
        \x20 - id: app-main\n\
        \x20   source: crates/app/tests/golden/main/window.png\n\
        \x20   alt: \"The app's window: a red pixel & a <green> one\"\n\
        \x20   caption: \"The window \\\"as it opens\\\".\"\n\
        \x20 - id: desktop\n\
        \x20   source: crates/atomos-cli/tests/golden/desktop/arranged.ppm.gz\n\
        \x20   alt: \"One grey pixel\"\n\
        \x20   caption: \"The desktop, as a VM shows it.\"\n";

    /// An entry of `id` and `source`, its words its own.
    fn entry(id: &str, source: &str) -> Entry {
        Entry {
            id: id.to_owned(),
            source: source.to_owned(),
            alt: "What it shows".to_owned(),
            caption: "What to notice.".to_owned(),
        }
    }

    #[test]
    fn each_picture_is_its_tests_reference_picture_written_again_with_its_size_and_pin() {
        let directory = workspace(LISTED);
        let (root, space) = (directory.path().join("manual"), directory.path());
        let (pictures, faults) = made(&root, space, true);
        assert!(faults.is_empty(), "{faults:?}");
        let main = &pictures["app-main"];
        assert_eq!((main.width, main.height), (2, 1));
        assert_eq!(decoded(&main.png), Ok(window()), "the same pixels, whole");
        assert_eq!(main.digest, WINDOW);
        let screen = &pictures["desktop"];
        assert_eq!(
            decoded(&screen.png).map(|pixels| pixels.rgba),
            Ok(vec![128, 128, 128, 255]),
            "a screen read from its PPM"
        );
        assert_eq!(
            made(&root, space, true),
            (pictures.clone(), faults),
            "the same bytes from the same pixels"
        );
        // Pinned, the pictures are sound; a picture changed is named.
        std::fs::write(root.join(LOCK), lock(&pictures)).expect("pinned");
        assert_eq!(made(&root, space, false).1, Vec::<String>::new());
        let mut other = window();
        other.rgba[0] = 254;
        std::fs::write(
            space.join("crates/app/tests/golden/main/window.png"),
            encoded(&other).expect("a PNG"),
        )
        .expect("blessed anew");
        assert_eq!(
            made(&root, space, false).1,
            [format!(
                "{LIST}: the picture app-main, crates/app/tests/golden/main/window.png, changed \
                 since its alt text and caption were read against it: look at it, mend what its \
                 words no longer say, then run `cargo xtask manual update`"
            )]
        );
        assert!(
            made(&root, space, true).1.is_empty(),
            "pinning reads it all the same"
        );
    }

    #[test]
    fn a_picture_unpinned_a_pin_of_no_picture_and_a_lock_that_does_not_read_are_named() {
        let directory = workspace(LISTED);
        let (root, space) = (directory.path().join("manual"), directory.path());
        let (pictures, _) = made(&root, space, true);
        let pin = |pixels: String| Pin {
            pixels,
            source: "0".repeat(64),
        };
        let mut pinned = BTreeMap::from([("gone".to_owned(), pin("0".repeat(64)))]);
        pinned.insert(
            "desktop".to_owned(),
            pin(pictures["desktop"].digest.clone()),
        );
        assert_eq!(
            unpinned(&pictures, &pinned),
            [
                format!(
                    "{LIST}: the picture app-main's words were never read against it: look at \
                     crates/app/tests/golden/main/window.png, then run `cargo xtask manual update`"
                ),
                format!(
                    "{LOCK} pins gone, which {LIST} does not name: run `cargo xtask manual update`"
                ),
            ]
        );
        // No lock at all: every picture unpinned.
        assert_eq!(made(&root, space, false).1.len(), 2);
        std::fs::write(root.join(LOCK), "# pins\n\napp-main 1234\n").expect("written");
        assert_eq!(
            made(&root, space, false).1,
            [format!(
                "manual/{LOCK}, line 3, is not a picture's id, the SHA-256 of its pixels and the \
                 SHA-256 of its source: \"app-main 1234\""
            )]
        );
        std::fs::remove_file(root.join(LOCK)).expect("removed");
        std::fs::create_dir(root.join(LOCK)).expect("a directory in its place");
        assert!(made(&root, space, false).1[0].starts_with(&format!("{LOCK} could not be read: ")));
    }

    #[test]
    fn the_lock_reads_back_what_pin_wrote_each_picture_s_pixels_and_source() {
        let directory = workspace(LISTED);
        let (pictures, _) = made(&directory.path().join("manual"), directory.path(), true);
        let written = lock(&pictures);
        assert!(written.starts_with("# The pictures of the manual"));
        let read = atomos_manual_pictures::pins(&written).expect("read");
        assert_eq!(read.len(), 2);
        assert_eq!(read["app-main"].pixels, WINDOW);
        let source = std::fs::read(
            directory
                .path()
                .join("crates/app/tests/golden/main/window.png"),
        )
        .expect("the source");
        assert_eq!(
            read["app-main"].source,
            atomos_manual_pictures::source(&source)
        );
    }

    #[test]
    fn a_list_that_does_not_read_and_one_that_is_not_there_are_told_apart() {
        let directory = workspace("pictures:\n  - id: a\n    colour: red\n");
        let root = directory.path().join("manual");
        let (pictures, faults) = made(&root, directory.path(), false);
        assert!(pictures.is_empty());
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert!(
            faults[0].starts_with(&format!("{LIST} does not read: ")),
            "{faults:?}"
        );
        std::fs::remove_file(root.join(LIST)).expect("removed");
        assert_eq!(
            made(&root, directory.path(), false),
            (BTreeMap::new(), Vec::new()),
            "a manual without pictures"
        );
        std::fs::create_dir(root.join(LIST)).expect("a directory in its place");
        assert!(
            made(&root, directory.path(), false).1[0]
                .starts_with(&format!("{LIST} could not be read: "))
        );
    }

    #[test]
    fn a_picture_named_twice_ill_worded_missing_or_no_picture_at_all_is_named() {
        let directory = workspace(
            "pictures:\n\
             \x20 - id: a\n    source: crates/app/tests/golden/main/window.png\n    alt: A\n    caption: B.\n\
             \x20 - id: a\n    source: crates/app/tests/golden/main/window.png\n    alt: A\n    caption: B.\n\
             \x20 - id: b\n    source: crates/app/tests/golden/main/gone.png\n    alt: A\n    caption: B.\n\
             \x20 - id: c\n    source: crates/app/tests/golden/main/text.png\n    alt: A\n    caption: B.\n\
             \x20 - id: d\n    source: crates/app/tests/golden/main/window.png\n    alt: A.\n    caption: A.\n",
        );
        std::fs::write(
            directory
                .path()
                .join("crates/app/tests/golden/main/text.png"),
            "not a picture",
        )
        .expect("written");
        let (pictures, faults) = made(&directory.path().join("manual"), directory.path(), true);
        // An entry's own faults first, in the list's order, then those of
        // the pictures made: the ill-worded one is not made.
        assert_eq!(pictures.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(faults.len(), 4, "{faults:?}");
        assert_eq!(
            faults[0],
            format!("{LIST}: it names the picture a twice; a picture is named once")
        );
        assert_eq!(
            faults[1],
            format!(
                "{LIST}: the picture d's caption is its alt text; the alt text says what it \
                 shows, the caption what to notice in it"
            )
        );
        assert!(
            faults[2].starts_with(&format!(
                "{LIST}: the picture b is crates/app/tests/golden/main/gone.png, which could not \
                 be read: "
            )),
            "{faults:?}"
        );
        assert_eq!(
            faults[3],
            format!(
                "{LIST}: the picture c is crates/app/tests/golden/main/text.png, and it is no \
                 PNG: it does not begin with PNG's signature"
            )
        );
    }

    #[test]
    fn an_entry_with_a_bad_id_no_golden_source_or_words_missing_or_twice_is_named() {
        assert_eq!(
            entry_faults(&entry("calculator-basic", "crates/a/tests/golden/b/c.png")),
            Vec::<String>::new()
        );
        let faults = entry_faults(&Entry {
            alt: " ".to_owned(),
            caption: String::new(),
            ..entry("-Bad id", "docs/window.png")
        });
        assert_eq!(
            faults,
            [
                format!(
                    "{LIST}: `-Bad id` is no picture's id: lower-case letters, digits and \
                     hyphens, a letter or a digit at each end"
                ),
                format!(
                    "{LIST}: the picture -Bad id is `docs/window.png`, and a picture of the \
                     manual is a test's reference picture: a crate's \
                     tests/golden/<topic>/<name>.png, flat or in its place \
                     (crates/[<place>/]<crate>/tests/golden/...), or .ppm.gz for a QEMU test's \
                     screen"
                ),
                format!(
                    "{LIST}: the picture -Bad id has no alt; a picture has its alt text and its \
                     caption"
                ),
                format!(
                    "{LIST}: the picture -Bad id has no caption; a picture has its alt text and \
                     its caption"
                ),
            ]
        );
        for id in ["", "a-", "ab_c"] {
            assert_eq!(
                entry_faults(&entry(id, "crates/a/tests/golden/b/c.png")).len(),
                1,
                "{id}"
            );
        }
        let twice = Entry {
            caption: "Same.".to_owned(),
            alt: " Same. ".to_owned(),
            ..entry("a", "crates/a/tests/golden/b/c.png")
        };
        assert_eq!(
            entry_faults(&twice),
            [format!(
                "{LIST}: the picture a's caption is its alt text; the alt text says what it \
                 shows, the caption what to notice in it"
            )]
        );
    }

    #[test]
    fn an_alt_text_is_one_short_line_that_says_what_it_shows_without_brackets() {
        let alt = |alt: &str| {
            entry_faults(&Entry {
                alt: alt.to_owned(),
                ..entry("a", "crates/a/tests/golden/b/c.png")
            })
        };
        assert_eq!(alt(&"x".repeat(155)), Vec::<String>::new());
        assert_eq!(alt("A picture frame on the wall"), Vec::<String>::new());
        assert_eq!(
            alt(&"x".repeat(156)),
            [format!(
                "{LIST}: the picture a's alt is 156 characters long; an alt text is 155 at most, \
                 and the caption says the rest"
            )]
        );
        for opening in ["Screenshot of the app", "An image of it", "a Picture of x"] {
            assert_eq!(
                alt(opening),
                [format!(
                    "{LIST}: the picture a's alt opens by calling it a picture, which a screen \
                     reader says already; it says what the picture shows"
                )],
                "{opening}"
            );
        }
        assert_eq!(
            alt("The list [empty]"),
            [format!(
                "{LIST}: the picture a's alt holds a square bracket, which would end the image \
                 Vale reads it in; say it without"
            )]
        );
        let broken = entry_faults(&Entry {
            alt: "Two\nlines".to_owned(),
            caption: "A\ttab.".to_owned(),
            ..entry("a", "crates/a/tests/golden/b/c.png")
        });
        assert_eq!(
            broken,
            ["alt", "caption"].map(|field| format!(
                "{LIST}: the picture a's {field} breaks a line or holds a control character; it \
                 is one line of text"
            ))
        );
    }

    #[test]
    fn a_golden_is_a_crates_reference_picture_of_a_topic_and_nothing_beside_it() {
        for sound in [
            "crates/atomos-calculator/tests/golden/basic/window.png",
            "crates/atomos-cli/tests/golden/desktop/arranged.ppm.gz",
            // In its place, as the move lays a crate: in a domain, and in a
            // component.
            "crates/cli/atomos-cli/tests/golden/desktop/arranged.ppm.gz",
            "crates/desktop/apps/calculator/atomos-calculator/tests/golden/basic/window.png",
        ] {
            assert!(golden(sound), "{sound}");
        }
        for refused in [
            "crates/a/tests/golden/b/c.txt",
            "crates/a/tests/golden/b/.png",
            "crates/a/tests/golden/c.png",
            "crates/a/tests/fixtures/b/c.png",
            "crates/a/tests/golden/../c.png",
            "crates/../tests/golden/b/c.png",
            "/crates/a/tests/golden/b/c.png",
            "site/pictures/desktop.png",
            "crates/a/tests/golden/b/c/d.png",
            "crates/a/b/c/d/e/tests/golden/b/c.png",
            "crates/a//tests/golden/b/c.png",
            "crates/foundation/tests/golden/b/c.png",
            "crates/atomos-cli/tests/fixtures/tests/golden/a/b.png",
            "crates/foundation/atomos-cli/tests/fixtures/tests/golden/a/b.png",
        ] {
            assert!(!golden(refused), "{refused}");
        }
    }

    #[test]
    fn a_figure_names_its_file_from_its_page_with_its_size_and_its_words_escaped() {
        let directory = workspace(LISTED);
        let (pictures, _) = made(&directory.path().join("manual"), directory.path(), true);
        let shown = figure(Path::new("desktop/calculator.md"), &pictures["app-main"]);
        assert_eq!(
            shown,
            "<figure class=\"picture\"><img src=\"../pictures/app-main.png\" width=\"2\" \
             height=\"1\" alt=\"The app's window: a red pixel &amp; a &lt;green&gt; one\">\
             <figcaption>The window &quot;as it opens&quot;.</figcaption></figure>\n"
        );
        assert!(
            figure(Path::new("index.md"), &pictures["app-main"])
                .contains("src=\"pictures/app-main.png\""),
            "from the manual's root"
        );
    }

    #[test]
    fn a_page_shows_each_picture_it_names_and_names_one_it_has_not() {
        let directory = workspace(LISTED);
        let (pictures, _) = made(&directory.path().join("manual"), directory.path(), true);
        let mut used = BTreeSet::new();
        let (page, faults) = inline(
            Path::new("desktop/app.md"),
            "# App\n\n{{#picture app-main}}\n\n{{#picture absent}}\n",
            &pictures,
            &mut used,
        );
        assert!(
            page.starts_with("# App\n\n<figure class=\"picture\">"),
            "{page}"
        );
        assert!(!page.contains("{{#"), "{page}");
        assert_eq!(
            faults,
            [format!("desktop/app.md: absent is no picture {LIST} names")]
        );
        assert_eq!(
            unshown(&pictures, &used),
            [format!(
                "{LIST}: no page shows the picture desktop; a picture is named for the page that \
                 shows it, or it goes"
            )]
        );
    }

    #[test]
    fn every_pictures_words_are_a_page_vale_reads() {
        let directory = workspace(LISTED);
        let entries = listed(&directory.path().join("manual")).expect("listed");
        assert_eq!(
            worded(&entries),
            "# Pictures\n\n\
             ![The app's window: a red pixel & a <green> one](app-main.png)\n\n\
             The window \"as it opens\".\n\n\
             ![One grey pixel](desktop.png)\n\nThe desktop, as a VM shows it.\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn escaped_words_hold_no_markup(words in ".*") {
            let said = escaped(&words);
            prop_assert!(!said.contains(['<', '>', '"']));
            prop_assert!(!said.replace("&amp;", "").replace("&lt;", "").replace("&gt;", "")
                .replace("&quot;", "").contains('&'));
        }
    }
}
