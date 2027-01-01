// SPDX-License-Identifier: Apache-2.0

//! The font index, [`atomos_font_index::PATH`] (decision 0393 point 9,
//! roadmap M22.477): every face the image carries under `/usr/share/fonts`,
//! read by `atomos-font`, the one reader of TrueType and OpenType, and
//! written by `atomos-font-index`, so that a program of atomos's draws text
//! without fontconfig, its configuration or its cache, and without a scan
//! of the fonts at its start (D-20261224-1356: caches shipped ready).
//!
//! **What it is made from.** The font files beneath `/usr/share/fonts` --
//! `.ttf`, `.otf`, `.ttc` and `.otc`, by their names' ends in any case --
//! found as the kernel finds them, eight directories deep at most, and the
//! fallback chains of [`atomos_font_index::order`], the one table of the
//! faces' order, which the image's fontconfig file is written from too,
//! each naming the families the image carries. A face is held at the path
//! that names it in the tree; two names of one file, a link and its
//! target, are two paths, as fontconfig lists them. A link is followed
//! only where it leads to a file or a directory beneath `/usr/share/fonts`:
//! a program confined to that directory, as the PDF engine's helper is
//! (decision 0254 section 4), could open no face beyond it. Each file is
//! read where it lies in the tree, one at a time, and only its faces' facts
//! are kept. A file the reader cannot read, or whose face breaks a rule of
//! the index, stops the build, naming it: the image carries no face that no
//! program of ours could draw from, unsaid.
//!
//! **The same faces, the same index.** The index is a function of the
//! files' paths and bytes alone: nothing of the build machine, its clock
//! or its locale enters it.

use atomos_font_index::{Face, Index};
use atomos_modulekit::rootfs::Rootfs;

use super::Error;
use super::view::{Is, View};

/// Where the faces are.
pub(crate) const FONTS: &str = "/usr/share/fonts";

/// How deep the walk goes below [`FONTS`]: Debian's packages lay faces
/// three deep (`truetype/noto/NotoSans-Regular.ttf`).
const MOST_DEPTH: usize = 8;

/// The ends of a font file's name.
const EXTENSIONS: [&str; 4] = ["ttf", "otf", "ttc", "otc"];

/// The faces of the font files beneath [`FONTS`] in `tree`, each file read
/// where it lies.
///
/// # Errors
///
/// [`Error::Links`] where a path goes round the tree's links, and
/// [`Error::Font`], naming the file, where a file is no font the reader
/// reads or a face of it breaks a rule of the index.
pub(crate) fn faces(tree: &Rootfs) -> Result<Vec<Face>, Error> {
    let fonts = FONTS.trim_start_matches('/');
    let within = |key: &str| {
        key.strip_prefix(fonts)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let mut faces = Vec::new();
    let mut left = vec![(FONTS.to_owned(), 0)];
    while let Some((directory, depth)) = left.pop() {
        let view = View::of(tree, &[], std::slice::from_ref(&directory))?;
        let Some(key) = view.directory(&directory).filter(|key| within(key)) else {
            continue;
        };
        for (name, _) in view.children(&key) {
            let path = format!("{directory}/{name}");
            match (view.is(&path), view.file(&path)) {
                (Is::Directory, _) if depth < MOST_DEPTH => left.push((path, depth + 1)),
                (Is::File, Some((key, bytes))) if is_font_file(name) && within(&key) => {
                    let read = atomos_font::facts::faces(&path, bytes)
                        .map_err(|why| Error::Font { path, why })?;
                    faces.extend(read);
                }
                _ => {}
            }
        }
    }
    Ok(faces)
}

/// Whether `name` ends as a font file's does.
fn is_font_file(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(_, extension)| {
        EXTENSIONS
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

/// The index of `faces` with the chains of the one table of the faces'
/// order; `None` where there is no face, and an image without faces
/// carries no index.
///
/// # Errors
///
/// [`Error::FontIndex`] where the faces together break a rule of the
/// index: more faces than it holds.
pub(crate) fn made(faces: Vec<Face>) -> Result<Option<Vec<u8>>, Error> {
    if faces.is_empty() {
        return Ok(None);
    }
    let carried: Vec<&str> = faces.iter().map(|face| face.family.as_str()).collect();
    let chains = atomos_font_index::order::chains(&carried);
    let index = Index::new(faces, chains).map_err(Error::FontIndex)?;
    Ok(Some(atomos_font_index::write(&index)))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Owner, Rootfs};

    use super::{faces, made};
    use crate::image_caches::Error;

    /// Liberation Sans's file, as the documents' faces carry it.
    fn sans() -> Vec<u8> {
        atomos_font::Face::SansRegular.program().to_vec()
    }

    /// The paths of the faces of `tree`, in order.
    fn found(tree: &Rootfs) -> Vec<String> {
        let mut found: Vec<String> = faces(tree)
            .expect("read")
            .into_iter()
            .map(|face| face.path)
            .collect();
        found.sort();
        found
    }

    /// Verifies: REQ-FONTINDEX-1. Technique: partition. Oracle:
    /// specification (the faces fontconfig would list: font files beneath
    /// `/usr/share/fonts` by their names' ends, links followed, eight deep;
    /// decision 0254 section 4: nothing a link leads to beyond the
    /// directory, which its helper cannot open).
    #[test]
    fn the_faces_are_the_font_files_beneath_the_fonts_directory() {
        let mut tree = Rootfs::new();
        for path in [
            "/usr/share/fonts/b/B.TTF",
            "/usr/share/fonts/1/2/3/4/5/6/7/8/deep.ttf",
            "/usr/share/other.ttf",
            "/opt/fonts/O.ttf",
        ] {
            tree.write(path, &sans(), 0o644).expect("written");
        }
        tree.write("/usr/share/fonts/README", b"no font", 0o644)
            .expect("written");
        tree.write(
            "/usr/share/fonts/1/2/3/4/5/6/7/8/9/deeper.ttf",
            b"nine deep, never read",
            0o644,
        )
        .expect("written");
        tree.directory("/usr/share/fonts/empty", 0o755, Owner::ROOT)
            .expect("made");
        for (link, target) in [
            ("/usr/share/fonts/linked.ttf", "b/B.TTF"),
            ("/usr/share/fonts/again", "b"),
            ("/usr/share/fonts/nowhere.ttf", "gone.ttf"),
            ("/usr/share/fonts/outside.ttf", "../other.ttf"),
            ("/usr/share/fonts/elsewhere", "/opt/fonts"),
        ] {
            tree.link(link, target).expect("linked");
        }
        assert_eq!(
            found(&tree),
            [
                "/usr/share/fonts/1/2/3/4/5/6/7/8/deep.ttf",
                "/usr/share/fonts/again/B.TTF",
                "/usr/share/fonts/b/B.TTF",
                "/usr/share/fonts/linked.ttf",
            ]
        );
        assert_eq!(found(&Rootfs::new()), Vec::<String>::new());
    }

    /// Verifies: REQ-FONTINDEX-1, REQ-FONTINDEX-2. Technique: scenario.
    /// Oracle: relation (the same files give the same bytes, in any order
    /// they are laid in).
    #[test]
    fn the_same_faces_give_the_same_index_and_no_face_gives_none() {
        let laid = |paths: &[&str]| {
            let mut tree = Rootfs::new();
            for path in paths {
                tree.write(path, &sans(), 0o644).expect("written");
            }
            made(faces(&tree).expect("read")).expect("made")
        };
        let one = laid(&["/usr/share/fonts/x/S.ttf", "/usr/share/fonts/a/S.ttf"]);
        let other = laid(&["/usr/share/fonts/a/S.ttf", "/usr/share/fonts/x/S.ttf"]);
        assert_eq!(one, other);
        let bytes = one.expect("an index");
        let index = atomos_font_index::read(&bytes).expect("an index");
        let paths: Vec<&str> = index
            .faces()
            .iter()
            .map(atomos_font_index::FaceView::path)
            .collect();
        assert_eq!(
            paths,
            ["/usr/share/fonts/a/S.ttf", "/usr/share/fonts/x/S.ttf"]
        );
        assert_eq!(made(Vec::new()).expect("made"), None);
    }

    /// Verifies: REQ-FONTINDEX-8. Technique: partition. Oracle:
    /// specification (a file the one reader refuses stops the build, by
    /// its path).
    #[test]
    fn a_font_file_that_does_not_read_stops_the_build_naming_it() {
        let mut tree = Rootfs::new();
        tree.write("/usr/share/fonts/a.ttf", &sans(), 0o644)
            .expect("written");
        tree.write("/usr/share/fonts/broken.ttf", b"no font", 0o644)
            .expect("written");
        let Err(Error::Font { path, why }) = faces(&tree) else {
            panic!("a file that does not read is refused");
        };
        assert_eq!(path, "/usr/share/fonts/broken.ttf");
        assert!(
            matches!(why, atomos_font::Malformed::NoFont { .. }),
            "{why:?}"
        );
        let said = atomos_error::said(&Error::Font { path, why });
        assert!(
            said.starts_with(
                "/usr/share/fonts/broken.ttf, a font file of the image, cannot be indexed: the \
                 bytes are no TrueType or OpenType font: "
            ),
            "{said}"
        );
    }
}
