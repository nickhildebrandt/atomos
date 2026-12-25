// SPDX-License-Identifier: Apache-2.0

//! Each icon theme's cache, `icon-theme.cache`, made as
//! `gtk-update-icon-cache` makes it once every icon of the image is laid
//! (roadmap M15.102): which icons each directory of the theme holds, and in
//! which formats, so that GTK finds an icon without reading a directory.
//!
//! GTK takes a theme's cache in place of its directories wherever the cache
//! is no older than the theme's directory, and every file of an image has
//! the same time: so a theme's cache must name every icon the image lays
//! into it, the atomos Desktop's own among them, or GTK draws its missing
//! image in their place. It is made here, after the desktop is laid, from
//! the finished tree -- not by Debian's trigger, which runs as the packages
//! are installed and before the desktop is.
//!
//! **What it is made from.** A theme is a directory of `/usr/share/icons`
//! -- not a link to one -- that holds an `index.theme`. Its icons are the
//! files of its directories at any depth -- a link followed, as GTK follows
//! it -- whose names end `.png`, `.svg`, `.xpm` or `.icon`, each by its name
//! without that suffix; a file in the theme's own directory is none, as GTK
//! ignores it. A theme with no icon gets no cache, as
//! `gtk-update-icon-cache` writes none.
//!
//! **The file.** GTK's icon cache, version 1.0 (`gtk/gtkiconcache.c`,
//! `tools/updateiconcache.c`), big-endian: a header; a hash table of the
//! icons' names -- GTK's `icon_name_hash` over a signed `char`, as many
//! buckets as GLib's `g_spaced_primes_closest` gives a third of the icons
//! -- each icon with its images, one per directory: the directory's index
//! and the formats there; then the directories, by their paths in the
//! theme, in the order GTK's scan first finds an icon in each, its names
//! sorted. Only the index: no image's pixels, as `gtk-update-icon-cache`
//! writes by default.

use std::collections::BTreeMap;

use atomos_modulekit::rootfs::{Content, Rootfs};

use super::Error;
use super::view::{Is, View};

/// Where the icon themes are.
pub(crate) const THEMES: &str = "/usr/share/icons";

/// A theme's description, without which it is no theme to cache.
const INDEX: &str = "index.theme";

/// What a theme's cache is named, in its directory.
pub(crate) const CACHE: &str = "icon-theme.cache";

/// How deep a theme's directories may be: deeper is a loop of links.
const DEPTH: usize = 16;

/// The format's version.
const MAJOR: u16 = 1;
/// See [`MAJOR`].
const MINOR: u16 = 0;

/// GLib's table of primes for a hash table's size.
const PRIMES: [u32; 34] = [
    11, 19, 37, 73, 109, 163, 251, 367, 557, 823, 1_237, 1_861, 2_777, 4_177, 6_247, 9_371, 14_057,
    21_089, 31_627, 47_431, 71_143, 106_721, 160_073, 240_101, 360_163, 540_217, 810_343,
    1_215_497, 1_823_231, 2_734_867, 4_102_283, 6_153_409, 9_230_113, 13_845_163,
];

/// What `offset` says where nothing is: an empty bucket, a chain's end.
const NOTHING: u32 = 0xffff_ffff;

/// The formats of an icon, as the cache's flags say them.
const XPM: u16 = 1;
/// See [`XPM`].
const SVG: u16 = 2;
/// See [`XPM`].
const PNG: u16 = 4;
/// A `.icon` file beside an image: its display name and attachment points.
const ICON_FILE: u16 = 8;

/// The themes of `tree`: each directory of [`THEMES`] that holds its
/// description, by its path. The description is found as GTK's tool and
/// Debian's trigger find it, through any link on the way.
pub(crate) fn themes(tree: &Rootfs) -> Vec<String> {
    let inside = format!("{}/", &THEMES[1..]);
    tree.entries()
        .range(inside.clone()..)
        .take_while(|(key, _)| key.starts_with(&inside))
        .filter(|(key, entry)| {
            !key[inside.len()..].contains('/') && matches!(entry.content, Content::Directory)
        })
        .map(|(key, _)| format!("/{key}"))
        .filter(|theme| {
            let index = format!("{theme}/{INDEX}");
            View::of(tree, std::slice::from_ref(&index), &[]).is(&index) == Is::File
        })
        .collect()
}

/// What the cache of the theme at `theme` is made from: its description,
/// and each of its directories at any depth.
///
/// # Errors
///
/// [`Error::Icons`] for directories deeper than a theme's can be.
pub(crate) fn view<'a>(tree: &'a Rootfs, theme: &str) -> Result<View<'a>, Error> {
    let mut directories = vec![theme.to_owned()];
    let mut next = vec![theme.to_owned()];
    for _ in 0..=DEPTH {
        let view = View::of(tree, &[], &next);
        let mut found = Vec::new();
        for directory in &next {
            let Some(key) = view.directory(directory) else {
                continue;
            };
            for (name, _) in view.children(&key) {
                let path = format!("{directory}/{name}");
                if view.is(&path) == Is::Directory {
                    found.push(path);
                }
            }
        }
        if found.is_empty() {
            return Ok(View::of(tree, &[format!("{theme}/{INDEX}")], &directories));
        }
        directories.extend(found.iter().cloned());
        next = found;
    }
    Err(Error::Icons {
        theme: theme.to_owned(),
        why: "its directories are deeper than 16, a loop of links",
    })
}

/// An icon's image in one directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Image {
    /// The directory's index in the cache's list.
    directory: u16,
    /// Its formats there.
    flags: u16,
}

/// What GTK's scan finds in the theme at `theme`: the directories with an
/// icon, in the order it finds them, and each icon's images.
type Scanned = (Vec<String>, BTreeMap<Vec<u8>, Vec<Image>>);

/// The directory `relative` of the theme at `theme` scanned as GTK's
/// `scan_directory` scans it, its names in their bytes' order, into
/// `scanned`.
fn scan(
    view: &View<'_>,
    theme: &str,
    relative: Option<&str>,
    depth: usize,
    scanned: &mut Scanned,
) -> Result<(), Error> {
    if depth > DEPTH {
        return Err(Error::Icons {
            theme: theme.to_owned(),
            why: "its directories are deeper than 16, a loop of links",
        });
    }
    let path = relative.map_or_else(
        || theme.to_owned(),
        |relative| format!("{theme}/{relative}"),
    );
    let Some(key) = view.directory(&path) else {
        return Ok(());
    };
    let mut here: BTreeMap<Vec<u8>, u16> = BTreeMap::new();
    let mut index = None;
    for (name, _) in view.children(&key) {
        let child = format!("{path}/{name}");
        match view.is(&child) {
            Is::Directory => {
                let deeper = relative
                    .map_or_else(|| name.to_owned(), |relative| format!("{relative}/{name}"));
                scan(view, theme, Some(&deeper), depth + 1, scanned)?;
                continue;
            }
            Is::File => {}
            Is::Nothing => continue,
        }
        let Some(relative) = relative else {
            continue;
        };
        let (stem, flag) = match name.rsplit_once('.') {
            Some((stem, "png")) => (stem, PNG),
            Some((stem, "svg")) => (stem, SVG),
            Some((stem, "xpm")) => (stem, XPM),
            Some((stem, "icon")) => (stem, ICON_FILE),
            _ => continue,
        };
        if index.is_none() {
            let (directories, _) = scanned;
            let next = indexed(directories.len(), theme)?;
            directories.push(relative.to_owned());
            index = Some(next);
        }
        *here.entry(stem.as_bytes().to_vec()).or_default() |= flag;
    }
    if let Some(directory) = index {
        let (_, icons) = scanned;
        // A `.icon` file without an image beside it is no icon.
        for (name, flags) in here.into_iter().filter(|(_, flags)| *flags != ICON_FILE) {
            icons
                .entry(name)
                .or_default()
                .push(Image { directory, flags });
        }
    }
    Ok(())
}

/// The index in the cache's list of the directory found after `count`
/// others in the theme at `theme`.
///
/// # Errors
///
/// [`Error::Icons`] past the 65536 directories a 16-bit index can name.
fn indexed(count: usize, theme: &str) -> Result<u16, Error> {
    u16::try_from(count).map_err(|_| Error::Icons {
        theme: theme.to_owned(),
        why: "it has more directories than the cache can index",
    })
}

/// GTK's `icon_name_hash`: over the name's bytes as a signed `char`.
fn hashed(name: &[u8]) -> u32 {
    let signed = |byte: u8| i32::from(byte.cast_signed()).cast_unsigned();
    let Some((first, rest)) = name.split_first() else {
        return 0;
    };
    rest.iter().fold(signed(*first), |hash, byte| {
        (hash << 5).wrapping_sub(hash).wrapping_add(signed(*byte))
    })
}

/// GLib's `g_spaced_primes_closest`: the first prime of its table past
/// `number`, or its last.
fn buckets(number: u32) -> u32 {
    PRIMES
        .into_iter()
        .find(|prime| *prime > number)
        .unwrap_or(PRIMES[PRIMES.len() - 1])
}

/// The cache of the theme at `theme`, made from `view` alone, or `None`
/// where the theme has no icon.
///
/// # Errors
///
/// [`Error::Icons`] for directories deeper than a theme's can be or more of
/// them than the cache can index, and [`Error::Oversized`] for a cache past
/// what its offsets can say.
pub(crate) fn made(view: &View<'_>, theme: &str) -> Result<Option<Vec<u8>>, Error> {
    let mut scanned: Scanned = (Vec::new(), BTreeMap::new());
    scan(view, theme, None, 0, &mut scanned)?;
    let (directories, icons) = scanned;
    if icons.is_empty() {
        return Ok(None);
    }
    written(&directories, &icons)
        .map(Some)
        .ok_or(Error::Oversized {
            what: "an icon theme's cache",
        })
}

/// A string as the cache writes one: its bytes, a NUL, and NULs to the
/// next multiple of four.
fn padded(into: &mut Vec<u8>, string: &[u8]) {
    into.extend(string);
    into.push(0);
    while into.len() % 4 != 0 {
        into.push(0);
    }
}

/// The cache's bytes, or `None` past what a 32-bit offset says.
fn written(directories: &[String], icons: &BTreeMap<Vec<u8>, Vec<Image>>) -> Option<Vec<u8>> {
    let size = buckets(u32::try_from(icons.len()).ok()? / 3);
    let mut chains: Vec<Vec<(&[u8], &[Image])>> = vec![Vec::new(); usize::try_from(size).ok()?];
    for (name, images) in icons {
        let bucket = usize::try_from(hashed(name) % size).ok()?;
        chains[bucket].push((name, images));
    }
    let offset = |file: &Vec<u8>| u32::try_from(file.len()).ok();
    let mut file = Vec::new();
    file.extend(MAJOR.to_be_bytes());
    file.extend(MINOR.to_be_bytes());
    // The hash table's offset, then the directories' -- written once known.
    file.extend(12_u32.to_be_bytes());
    file.extend([0_u8; 4]);
    file.extend(size.to_be_bytes());
    let table = file.len();
    file.resize(table + chains.len() * 4, 0);
    for (bucket, chain) in chains.iter().enumerate() {
        let mut previous: Option<usize> = None;
        for (name, images) in chain {
            let node = file.len();
            let at = offset(&file)?;
            match previous {
                None => file[table + bucket * 4..table + bucket * 4 + 4]
                    .copy_from_slice(&at.to_be_bytes()),
                Some(previous) => file[previous..previous + 4].copy_from_slice(&at.to_be_bytes()),
            }
            // The chain's next, the name's offset and the images'.
            file.extend(NOTHING.to_be_bytes());
            file.extend([0_u8; 8]);
            let name_at = offset(&file)?;
            padded(&mut file, name);
            let images_at = offset(&file)?;
            file.extend(u32::try_from(images.len()).ok()?.to_be_bytes());
            for image in *images {
                file.extend(image.directory.to_be_bytes());
                file.extend(image.flags.to_be_bytes());
                // No image data.
                file.extend(0_u32.to_be_bytes());
            }
            file[node + 4..node + 8].copy_from_slice(&name_at.to_be_bytes());
            file[node + 8..node + 12].copy_from_slice(&images_at.to_be_bytes());
            previous = Some(node);
        }
        if previous.is_none() {
            file[table + bucket * 4..table + bucket * 4 + 4]
                .copy_from_slice(&NOTHING.to_be_bytes());
        }
    }
    let list = offset(&file)?;
    file[8..12].copy_from_slice(&list.to_be_bytes());
    file.extend(u32::try_from(directories.len()).ok()?.to_be_bytes());
    let names = file.len();
    file.resize(names + directories.len() * 4, 0);
    for (index, directory) in directories.iter().enumerate() {
        let at = offset(&file)?;
        file[names + index * 4..names + index * 4 + 4].copy_from_slice(&at.to_be_bytes());
        padded(&mut file, directory.as_bytes());
    }
    Some(file)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use atomos_modulekit::rootfs::Rootfs;

    use super::{CACHE, DEPTH, buckets, hashed, indexed, made, scan, themes, view};

    /// A cache read as GTK reads it: each directory, and each icon found
    /// by its name through the hash table, with its images' directories
    /// and flags.
    pub(crate) struct Read {
        /// The directories, in the cache's order.
        pub(crate) directories: Vec<String>,
        /// The icons, by name, each with its images.
        pub(crate) icons: Vec<(String, Vec<(String, u16)>)>,
    }

    /// `cache` read as GTK's `gtkiconcache.c` reads it, every icon looked up
    /// by its name's hash.
    pub(crate) fn read(cache: &[u8]) -> Read {
        let half = |at: usize| u16::from_be_bytes(cache[at..at + 2].try_into().expect("two"));
        let word = |at: u32| {
            let at = usize::try_from(at).expect("an offset");
            assert_eq!(at % 4, 0, "aligned");
            u32::from_be_bytes(cache[at..at + 4].try_into().expect("four"))
        };
        let string = |at: u32| {
            let at = usize::try_from(at).expect("an offset");
            let end = cache[at..]
                .iter()
                .position(|byte| *byte == 0)
                .expect("ended");
            String::from_utf8(cache[at..at + end].to_vec()).expect("UTF-8")
        };
        assert_eq!((half(0), half(2)), (1, 0));
        let table = word(4);
        let list = word(8);
        let directories: Vec<String> = (0..word(list))
            .map(|index| string(word(list + 4 + index * 4)))
            .collect();
        let size = word(table);
        let mut icons = Vec::new();
        for bucket in 0..size {
            let mut node = word(table + 4 + bucket * 4);
            while node != 0xffff_ffff {
                let name = string(word(node + 4));
                assert_eq!(hashed(name.as_bytes()) % size, bucket, "{name}");
                let images = word(node + 8);
                let found = (0..word(images))
                    .map(|index| {
                        let at = usize::try_from(images + 4 + index * 8).expect("an offset");
                        let directory = usize::from(half(at));
                        assert_eq!(word(images + 8 + index * 8), 0, "no image data");
                        (directories[directory].clone(), half(at + 2))
                    })
                    .collect();
                icons.push((name, found));
                node = word(node);
            }
        }
        icons.sort();
        Read { directories, icons }
    }

    /// A theme as the packages and the desktop lay one: a description, a
    /// scalable and a sized directory of icons -- one in two formats -- a
    /// link to an icon of another directory, a link to nothing, an icon in
    /// the old XPM format, a file in the theme's own directory, a `.icon`
    /// file alone and a file of another kind.
    pub(crate) fn tree() -> Rootfs {
        let mut tree = Rootfs::new();
        let write = |tree: &mut Rootfs, path: &str| {
            tree.write(path, b"icon", 0o644).expect("written");
        };
        let theme = "/usr/share/icons/hicolor";
        write(&mut tree, &format!("{theme}/index.theme"));
        write(
            &mut tree,
            &format!("{theme}/48x48/apps/de.ts13.atomos.Files.png"),
        );
        write(
            &mut tree,
            &format!("{theme}/48x48/apps/de.ts13.atomos.Files.svg"),
        );
        write(
            &mut tree,
            &format!("{theme}/scalable/apps/de.ts13.atomos.Files.svg"),
        );
        write(
            &mut tree,
            &format!("{theme}/scalable/apps/de.ts13.atomos.Clocks.svg"),
        );
        write(&mut tree, &format!("{theme}/48x48/apps/legacy.xpm"));
        write(&mut tree, &format!("{theme}/scalable/apps/notes.txt"));
        write(&mut tree, &format!("{theme}/scalable/apps/lonely.icon"));
        write(&mut tree, &format!("{theme}/top.png"));
        tree.link(
            &format!("{theme}/48x48/apps/de.ts13.atomos.Clocks.png"),
            "../../scalable/apps/de.ts13.atomos.Clocks.svg",
        )
        .expect("linked");
        tree.link(&format!("{theme}/scalable/apps/gone.svg"), "removed.svg")
            .expect("linked");
        // A theme by another name, and a directory without a description.
        tree.link("/usr/share/icons/default", "hicolor")
            .expect("linked");
        write(&mut tree, "/usr/share/icons/cursors/left_ptr.png");
        tree
    }

    /// Verifies: REQ-BUILD-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_theme_s_cache_names_every_icon_of_each_directory_and_its_formats() {
        let tree = tree();
        assert_eq!(themes(&tree), ["/usr/share/icons/hicolor"]);
        let theme = "/usr/share/icons/hicolor";
        let cache = made(&view(&tree, theme).expect("viewed"), theme)
            .expect("made")
            .expect("written");
        let read = read(&cache);
        assert_eq!(read.directories, ["48x48/apps", "scalable/apps"]);
        let sized = || "48x48/apps".to_owned();
        let scalable = || "scalable/apps".to_owned();
        assert_eq!(
            read.icons,
            [
                (
                    "de.ts13.atomos.Clocks".to_owned(),
                    vec![(sized(), 4), (scalable(), 2)]
                ),
                (
                    "de.ts13.atomos.Files".to_owned(),
                    vec![(sized(), 6), (scalable(), 2)]
                ),
                ("legacy".to_owned(), vec![(sized(), 1)]),
            ]
        );
        assert_eq!(CACHE, "icon-theme.cache");
    }

    /// Verifies: REQ-BUILD-8, REQ-BUILD-10. Technique: metamorphic. Oracle: relation.
    #[test]
    fn an_icon_laid_later_is_in_the_cache_made_after_it_and_elsewhere_changes_nothing() {
        let theme = "/usr/share/icons/hicolor";
        let mut tree = tree();
        let before = made(&view(&tree, theme).expect("viewed"), theme).expect("made");
        tree.write(
            "/usr/share/icons/Adwaita/index.theme",
            b"[Icon Theme]\n",
            0o644,
        )
        .expect("written");
        assert_eq!(
            made(&view(&tree, theme).expect("viewed"), theme).expect("made"),
            before
        );
        tree.write(
            &format!("{theme}/scalable/apps/de.ts13.atomos.Maps.svg"),
            b"i",
            0o644,
        )
        .expect("written");
        let after = made(&view(&tree, theme).expect("viewed"), theme)
            .expect("made")
            .expect("written");
        assert!(
            read(&after)
                .icons
                .iter()
                .any(|(name, _)| name == "de.ts13.atomos.Maps")
        );
    }

    /// Verifies: REQ-BUILD-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_theme_without_an_icon_has_no_cache_and_a_loop_of_links_is_refused() {
        let mut tree = Rootfs::new();
        tree.write("/usr/share/icons/empty/index.theme", b"", 0o644)
            .expect("written");
        let empty = "/usr/share/icons/empty";
        assert_eq!(
            made(&view(&tree, empty).expect("viewed"), empty).expect("made"),
            None
        );
        tree.link("/usr/share/icons/empty/again", ".")
            .expect("linked");
        let said = atomos_error::said(&view(&tree, empty).expect_err("refused"));
        assert!(
            said.contains("/usr/share/icons/empty") && said.contains("loop"),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-8. Technique: partition. Oracle: specification.
    #[test]
    fn a_theme_whose_description_is_a_link_is_a_theme_and_one_to_nothing_is_not() {
        let mut tree = tree();
        for (theme, target) in [
            ("/usr/share/icons/linked", "../hicolor/index.theme"),
            ("/usr/share/icons/broken", "../nowhere/index.theme"),
        ] {
            tree.write(&format!("{theme}/scalable/apps/a.svg"), b"i", 0o644)
                .expect("written");
            tree.link(&format!("{theme}/index.theme"), target)
                .expect("linked");
        }
        assert_eq!(
            themes(&tree),
            ["/usr/share/icons/hicolor", "/usr/share/icons/linked"]
        );
    }

    /// Verifies: REQ-BUILD-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_theme_not_laid_has_no_cache_and_bounds_are_held_at_their_edge() {
        let tree = tree();
        let missing = "/usr/share/icons/missing";
        let viewed = view(&tree, missing).expect("viewed");
        assert_eq!(made(&viewed, missing).expect("made"), None);
        // A scan past the depth a view holds, as a loop of links would lead
        // one, is refused naming the theme; one at it is not.
        let theme = "/usr/share/icons/hicolor";
        let viewed = view(&tree, theme).expect("viewed");
        let mut scanned = (Vec::new(), BTreeMap::new());
        let said = atomos_error::said(
            &scan(&viewed, theme, Some("48x48"), DEPTH + 1, &mut scanned).expect_err("refused"),
        );
        assert!(
            said.contains(theme) && said.contains("deeper than 16"),
            "{said}"
        );
        scan(&viewed, theme, Some("48x48/apps"), DEPTH, &mut scanned).expect("scanned");
        assert_eq!(scanned.0, ["48x48/apps"]);
        // The last directory a 16-bit index names, and the first past it.
        assert_eq!(indexed(65_535, theme).expect("indexed"), u16::MAX);
        let said = atomos_error::said(&indexed(65_536, theme).expect_err("refused"));
        assert!(
            said.contains("more directories than the cache can index"),
            "{said}"
        );
    }

    /// Verifies: REQ-BUILD-8. Technique: partition. Oracle: specification.
    #[test]
    fn names_hash_as_gtk_hashes_them_and_tables_are_glib_s_sizes() {
        // GTK's `icon_name_hash` of "a" and "ab", and of a byte past ASCII,
        // a negative `char`.
        assert_eq!(hashed(b"a"), 97);
        assert_eq!(hashed(b"ab"), 97 * 31 + 98);
        assert_eq!(hashed(b"\xe9"), 0xffff_ffe9);
        assert_eq!(hashed(b""), 0);
        assert_eq!(
            (buckets(0), buckets(11), buckets(13_845_163)),
            (11, 19, 13_845_163)
        );
    }

    /// The tree `from` of this machine copied to `to`, every link as a link,
    /// leaving out `left_out` by its name.
    fn copied(from: &std::path::Path, to: &std::path::Path, left_out: &str) {
        std::fs::create_dir_all(to).expect("made");
        for entry in std::fs::read_dir(from).expect("read") {
            let entry = entry.expect("an entry");
            if entry.file_name() == left_out {
                continue;
            }
            let (source, target) = (entry.path(), to.join(entry.file_name()));
            let kind = entry.file_type().expect("a kind");
            if kind.is_symlink() {
                let link = std::fs::read_link(&source).expect("a link");
                std::os::unix::fs::symlink(link, target).expect("linked");
            } else if kind.is_dir() {
                copied(&source, &target, left_out);
            } else {
                std::fs::copy(&source, &target).expect("copied");
            }
        }
    }

    /// `read`, each icon's images and the directories in the order of their
    /// names: what a cache says, apart from the order it says it in.
    fn sorted(mut read: Read) -> Read {
        read.directories.sort();
        for (_, images) in &mut read.icons {
            images.sort();
        }
        read
    }

    /// Verifies: REQ-BUILD-8. Technique: differential. Oracle: reference.
    #[test]
    #[ignore = "an oracle: needs gtk4-update-icon-cache, and the mechanism stage runs it"]
    fn gtk_holds_the_cache_valid_and_makes_one_naming_the_same_icons() {
        // This machine's hicolor theme, with the forms the scan's rules
        // name laid into it, the cache it carries left out.
        let root = tempfile::tempdir().expect("a directory");
        let ours_at = root.path().join("usr/share/icons/hicolor");
        copied(
            std::path::Path::new("/usr/share/icons/hicolor"),
            &ours_at,
            CACHE,
        );
        let fixture = tempfile::tempdir().expect("a directory");
        for (path, entry) in tree().entries() {
            let Some(relative) = path.strip_prefix("usr/share/icons/hicolor/") else {
                continue;
            };
            let at = ours_at.join(relative);
            match &entry.content {
                atomos_modulekit::rootfs::Content::File(bytes) if relative != "index.theme" => {
                    std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
                    std::fs::write(&at, bytes).expect("written");
                }
                atomos_modulekit::rootfs::Content::Symlink(link) => {
                    std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
                    std::os::unix::fs::symlink(link, &at).expect("linked");
                }
                _ => {}
            }
        }
        let theirs_at = fixture.path().join("hicolor");
        copied(&ours_at, &theirs_at, CACHE);

        let tree = super::super::tests::rooted(root.path());
        let theme = "/usr/share/icons/hicolor";
        let ours = made(&view(&tree, theme).expect("viewed"), theme)
            .expect("made")
            .expect("written");
        std::fs::write(ours_at.join(CACHE), &ours).expect("written");
        let gtk = |arguments: &[&str], theme: &std::path::Path| {
            let ran = atomos_testkit::run::Run::new("gtk4-update-icon-cache")
                .args(arguments)
                .args([theme])
                .output()
                .expect("gtk4-update-icon-cache runs");
            assert!(
                ran.status.success(),
                "{arguments:?}: {}{}",
                String::from_utf8_lossy(&ran.stdout),
                String::from_utf8_lossy(&ran.stderr)
            );
        };
        gtk(&["--validate"], &ours_at);
        gtk(&["--force", "--quiet"], &theirs_at);
        let theirs = std::fs::read(theirs_at.join(CACHE)).expect("written");
        let (ours, theirs) = (sorted(read(&ours)), sorted(read(&theirs)));
        assert!(
            ours.icons
                .iter()
                .any(|(name, _)| name == "de.ts13.atomos.Clocks"),
            "{:?}",
            ours.icons
        );
        assert_eq!(ours.directories, theirs.directories);
        assert_eq!(ours.icons, theirs.icons);
    }
}
