// SPDX-License-Identifier: Apache-2.0

//! The icon pack drawn from a theme's release and the applications' icons
//! of a workspace of the tests' own; a release taken in from a tarball the
//! tests write; and a symbolic icon read as GTK draws it.

use std::path::Path;

use atomos_archive::tar::{Format, Header, Writer};
use atomos_icon_pack::{FillRule, Icon, Point, Role, Segment};
use atomos_output::Output;

use super::{
    Error, LEFT_OUT_HEAD, RECORD, Record, THEME, listed, pack, resolved, sha256, symbolic, update,
    write,
};

/// A symbolic icon of one square, its class `class`.
fn square(class: &str) -> String {
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16"><rect class="{class}" x="2" y="2" width="12" height="12" fill="#2e3436"/></svg>"##
    )
}

/// A full-colour icon of one red square over the whole design.
const RED: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="#ff0000"/></svg>"##;

/// A tarball's members: each a name and its contents, or the target of a
/// link.
pub(crate) type Members = Vec<(String, Result<Vec<u8>, &'static str>)>;

/// The release the tests take in: two symbolic icons, a link to one, the
/// licence; and, not taken, a full-colour icon as an SVG and as a picture,
/// a symbolic icon's variants for right to left by either name GNOME gives
/// them (D-20261227-2016), a file of another directory and one beside the
/// release's directory.
pub(crate) fn members() -> Members {
    let base = "adwaita-icon-theme-1.0";
    vec![
        ("ChangeLog".to_owned(), Ok(b"beside".to_vec())),
        (format!("{base}/COPYING"), Ok(b"the licence".to_vec())),
        (format!("{base}/COPYING_LGPL"), Ok(b"the LGPL".to_vec())),
        (
            format!("{base}/Adwaita/symbolic/places/folder-symbolic.svg"),
            Ok(square("").into_bytes()),
        ),
        (
            format!("{base}/Adwaita/symbolic/places/folder-drag-accept-symbolic.svg"),
            Err("folder-symbolic.svg"),
        ),
        (
            format!("{base}/Adwaita/symbolic/status/alarm-symbolic.svg"),
            Ok(square("").into_bytes()),
        ),
        (
            format!("{base}/Adwaita/symbolic/actions/go-next-rtl-symbolic.svg"),
            Ok(square("").into_bytes()),
        ),
        (
            format!("{base}/Adwaita/symbolic/actions/go-next-symbolic-rtl.svg"),
            Err("go-next-rtl-symbolic.svg"),
        ),
        (
            format!("{base}/Adwaita/scalable/places/folder.svg"),
            Ok(RED.as_bytes().to_vec()),
        ),
        (
            format!("{base}/Adwaita/16x16/places/folder.png"),
            Ok(b"a picture".to_vec()),
        ),
        (
            format!("{base}/src/cursors/left_ptr.png"),
            Ok(b"a picture".to_vec()),
        ),
    ]
}

/// `members` as a tarball, xz-compressed.
fn tarball(members: &Members) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), Format::Ustar);
    for (name, member) in members {
        match member {
            Ok(contents) => {
                let size = u64::try_from(contents.len()).expect("small");
                writer
                    .put(
                        &Header::file(name.as_bytes(), size),
                        &mut contents.as_slice(),
                    )
                    .expect("put");
            }
            Err(target) => {
                writer
                    .put(
                        &Header::symlink(name.as_bytes(), target.as_bytes()),
                        &mut [].as_slice(),
                    )
                    .expect("put");
            }
        }
    }
    let tar = writer.finish().expect("written");
    atomos_archive_encoder::compressed(atomos_archive_methods::Xz::preset(6), &tar)
        .expect("compressed")
}

/// A download that serves `tarball` as release 1.0 at GNOME's address, and
/// nothing else.
fn serving(
    tarball: Vec<u8>,
) -> impl Fn(&str, u64) -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> + Sync {
    move |url: &str, _: u64| {
        if url
            == "https://download.gnome.org/sources/adwaita-icon-theme/1/adwaita-icon-theme-1.0.tar.xz"
        {
            Ok(tarball.clone())
        } else {
            Err(crate::oracles::tests::refused(url))
        }
    }
}

/// Release 1.0 as `members` says it, taken into the workspace at `root`.
pub(crate) fn taken_in(root: &Path, members: &Members) -> Result<(), Error> {
    let tarball = tarball(members);
    let digest = sha256(&tarball);
    update(
        root,
        ("1.0", &digest),
        &serving(tarball),
        &Output::new(false),
    )
}

/// `contents` written to `path` beneath `root`.
fn put(root: &Path, path: &str, contents: &str) {
    write(&root.join(path), contents.as_bytes()).expect("written");
}

/// A workspace of the tests' own: the release taken in, and applications
/// with icons of their own.
fn workspace() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    taken_in(root, &members()).expect("taken in");
    put(
        root,
        "crates/atomos-a/data/icons/hicolor/scalable/apps/org.example.A.svg",
        RED,
    );
    put(
        root,
        "crates/atomos-a/data/resources/icons/scalable/actions/a-warning-symbolic.svg",
        &square("warning"),
    );
    put(root, "crates/atomos-a/data/icons/README", "no icon");
    // The same icon in a second application; one the theme holds, as the
    // theme draws it; and one it holds drawn otherwise, left to the theme.
    put(
        root,
        "crates/atomos-b/data/icons/a-warning-symbolic.svg",
        &square("warning"),
    );
    put(
        root,
        "crates/atomos-b/data/icons/folder-symbolic.svg",
        &square(""),
    );
    put(
        root,
        "crates/atomos-b/data/icons/alarm-symbolic.svg",
        &square("error"),
    );
    // An SVG outside an icons directory is none of the icons.
    put(
        root,
        "crates/atomos-b/data/pictures/not-an-icon.svg",
        "no SVG",
    );
    // A crate of no data.
    put(root, "crates/atomos-c/src/lib.rs", "");
    directory
}

#[test]
fn a_release_is_taken_in_and_held_to_its_record() {
    let directory = workspace();
    let theme = directory.path().join(THEME);
    let record = Record::read(&theme).expect("a record");
    assert_eq!(record.release.0, "adwaita-icon-theme-1.0.tar.xz");
    assert_eq!(
        record.files.keys().collect::<Vec<_>>(),
        [
            "Adwaita/symbolic/places/folder-symbolic.svg",
            "Adwaita/symbolic/status/alarm-symbolic.svg",
            "COPYING",
            "COPYING_LGPL"
        ]
    );
    assert_eq!(
        record
            .links
            .get("Adwaita/symbolic/places/folder-drag-accept-symbolic.svg"),
        Some(&"folder-symbolic.svg".to_owned())
    );
    let text = std::fs::read_to_string(theme.join(RECORD)).expect("read");
    assert_eq!(text, record.text());
    assert!(text.contains(
        "@generated by `cargo xtask icons update --release <RELEASE> --sha256 <SHA256>`"
    ));
    record.held(&theme).expect("every file is the release's");
}

#[test]
fn a_release_taken_in_again_leaves_nothing_of_the_one_before() {
    let directory = workspace();
    let root = directory.path();
    let stale = root
        .join(THEME)
        .join("Adwaita/symbolic/places/gone-symbolic.svg");
    std::fs::write(&stale, square("")).expect("written");
    let mut fewer = members();
    fewer.retain(|(name, _)| !name.contains("/alarm-symbolic"));
    taken_in(root, &fewer).expect("taken in");
    assert!(!stale.exists());
    assert!(
        !root
            .join(THEME)
            .join("Adwaita/symbolic/status/alarm-symbolic.svg")
            .exists()
    );
    let theme = root.join(THEME);
    Record::read(&theme)
        .expect("a record")
        .held(&theme)
        .expect("held");
}

#[test]
fn a_release_not_as_published_is_refused_and_nothing_is_written() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let wrong = update(
        root,
        ("1.0", &"0".repeat(64)),
        &serving(tarball(&members())),
        &Output::new(false),
    )
    .expect_err("refused");
    assert!(
        matches!(wrong, Error::Release { .. }),
        "{}",
        atomos_error::said(&wrong)
    );
    assert!(
        atomos_error::said(&wrong).contains("is not the release"),
        "{}",
        atomos_error::said(&wrong)
    );
    let unfetched = update(
        root,
        ("2.0", &"0".repeat(64)),
        &serving(tarball(&members())),
        &Output::new(false),
    )
    .expect_err("refused");
    assert!(
        matches!(unfetched, Error::Unfetched { .. }),
        "{}",
        atomos_error::said(&unfetched)
    );
    assert!(!root.join(THEME).exists());
}

#[test]
fn a_tarball_without_icons_or_not_xz_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let empty = taken_in(
        root,
        &vec![(
            "adwaita-icon-theme-1.0/COPYING".to_owned(),
            Ok(b"x".to_vec()),
        )],
    )
    .expect_err("refused");
    assert!(
        matches!(empty, Error::Empty(_)),
        "{}",
        atomos_error::said(&empty)
    );
    let plain = b"not xz".to_vec();
    let refused = update(
        root,
        ("1.0", &sha256(&plain)),
        &serving(plain),
        &Output::new(false),
    )
    .expect_err("refused");
    assert!(
        matches!(refused, Error::Unpacked { .. }),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_file_of_the_theme_changed_added_or_gone_is_refused() {
    let directory = workspace();
    let root = directory.path();
    let theme = root.join(THEME);
    let icon = theme.join("Adwaita/symbolic/places/folder-symbolic.svg");
    let kept = std::fs::read(&icon).expect("read");
    std::fs::write(&icon, square("success")).expect("written");
    let changed = pack(root).expect_err("refused");
    assert!(
        matches!(changed, Error::Digest { .. }),
        "{}",
        atomos_error::said(&changed)
    );
    assert!(
        atomos_error::said(&changed).contains("cargo xtask icons update"),
        "{}",
        atomos_error::said(&changed)
    );
    std::fs::write(&icon, &kept).expect("written");
    let extra = theme.join("Adwaita/symbolic/places/extra-symbolic.svg");
    std::fs::write(&extra, square("")).expect("written");
    let added = pack(root).expect_err("refused");
    assert!(
        atomos_error::said(&added).contains("is no file of the release"),
        "{}",
        atomos_error::said(&added)
    );
    std::fs::remove_file(&extra).expect("removed");
    std::fs::remove_file(&icon).expect("removed");
    let gone = pack(root).expect_err("refused");
    assert!(
        atomos_error::said(&gone).contains("is not there"),
        "{}",
        atomos_error::said(&gone)
    );
}

#[test]
fn a_link_to_no_file_of_the_release_is_refused() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let mut members = members();
    members.push((
        "adwaita-icon-theme-1.0/Adwaita/symbolic/places/elsewhere-symbolic.svg".to_owned(),
        Err("../../../../outside.svg"),
    ));
    taken_in(root, &members).expect("taken in");
    let refused = pack(root).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("is a link to no file of the release"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_record_out_of_its_form_is_refused_by_its_line() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let theme = directory.path();
    for (text, line) in [
        ("# a comment\nrelease\tx.tar.xz\tdigest\nwhat\n", 3),
        ("# only a comment\n", 1),
        ("file\tCOPYING\tdigest\n", 1),
    ] {
        std::fs::write(theme.join(RECORD), text).expect("written");
        let refused = Record::read(theme).expect_err("refused");
        assert!(
            matches!(refused, Error::Record { line: found } if found == line),
            "{}",
            atomos_error::said(&refused)
        );
    }
    std::fs::write(theme.join(RECORD), [0xff, 0xfe]).expect("written");
    assert!(matches!(
        Record::read(theme),
        Err(Error::Record { line: 1 })
    ));
    std::fs::remove_file(theme.join(RECORD)).expect("removed");
    let missing = Record::read(theme).expect_err("refused");
    assert!(
        atomos_error::said(&missing).starts_with("reading "),
        "{}",
        atomos_error::said(&missing)
    );
}

#[test]
fn a_directory_that_cannot_be_listed_or_written_is_said() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let unlisted = listed(&file).expect_err("refused");
    assert!(
        atomos_error::said(&unlisted).starts_with("listing "),
        "{}",
        atomos_error::said(&unlisted)
    );
    let unwritten = write(&file.join("beneath"), b"").expect_err("refused");
    assert!(
        atomos_error::said(&unwritten).starts_with("writing "),
        "{}",
        atomos_error::said(&unwritten)
    );
}

#[test]
fn a_link_s_target_is_found_from_its_own_directory() {
    assert_eq!(
        resolved("Adwaita/scalable/status", "../places/folder.svg"),
        "Adwaita/scalable/places/folder.svg"
    );
    assert_eq!(resolved("a/b", "./c//d"), "a/b/c/d");
}

#[test]
fn the_pack_holds_the_theme_s_and_the_applications_symbolic_icons() {
    let directory = workspace();
    let root = directory.path();
    let (bytes, left_out) = pack(root).expect("a pack");
    let read = atomos_icon_pack::read(&bytes).expect("the pack");
    // The full-colour icons, the theme's and the application's, are no
    // part of it.
    assert_eq!(
        read.names().collect::<Vec<_>>(),
        [
            "a-warning-symbolic",
            "alarm-symbolic",
            "folder-drag-accept-symbolic",
            "folder-symbolic"
        ]
    );
    let owned = read.owned().expect("its icons");
    // The theme's alarm-symbolic, not the application's of the same name.
    let Icon::Symbolic(alarm) = &owned.icons["alarm-symbolic"] else {
        panic!("a symbolic icon");
    };
    assert_eq!(alarm.layers[0].role, Role::Foreground);
    assert_eq!(
        owned.icons["folder-drag-accept-symbolic"],
        owned.icons["folder-symbolic"]
    );
    let Icon::Symbolic(warning) = &owned.icons["a-warning-symbolic"] else {
        panic!("a symbolic icon");
    };
    assert_eq!(warning.layers[0].role, Role::Warning);
    assert_eq!(String::from_utf8(left_out).expect("text"), LEFT_OUT_HEAD);
}

#[test]
fn a_group_off_the_canvas_is_said_in_the_list_beside_the_pack() {
    let directory = workspace();
    let root = directory.path();
    put(
        root,
        "crates/atomos-a/data/icons/off-symbolic.svg",
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">
<g transform="translate(-100 0)"><rect width="4" height="4"/></g><rect width="4" height="4"/></svg>"#,
    );
    let (_, left_out) = pack(root).expect("a pack");
    assert_eq!(
        String::from_utf8(left_out).expect("text"),
        format!("{LEFT_OUT_HEAD}crates/atomos-a/data/icons/off-symbolic.svg\tline 2, column 1\n")
    );
}

#[test]
fn a_member_of_the_tarball_that_leaves_its_directory_is_refused_and_nothing_written() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let root = directory.path();
    let mut members = members();
    members.push((
        "adwaita-icon-theme-1.0/Adwaita/symbolic/../../../../escaped.svg".to_owned(),
        Ok(square("").into_bytes()),
    ));
    let refused = taken_in(root, &members).expect_err("refused");
    assert!(
        matches!(&refused, Error::Outside { path, .. } if path == "Adwaita/symbolic/../../../../escaped.svg"),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("leaves the release's directory"),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(!root.join(THEME).exists());
    assert!(!root.join("escaped.svg").exists());
}

#[test]
fn an_application_s_icon_the_theme_draws_otherwise_is_refused_unless_left_to_it() {
    let directory = workspace();
    let root = directory.path();
    put(
        root,
        "crates/atomos-b/data/icons/folder-symbolic.svg",
        &square("error"),
    );
    let refused = pack(root).expect_err("refused");
    assert!(
        matches!(refused, Error::Shadowed { .. }),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("LEFT_TO_THE_THEME"),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn every_icon_that_cannot_be_drawn_is_said_at_once() {
    let directory = workspace();
    let root = directory.path();
    put(
        root,
        "crates/atomos-a/data/icons/broken-symbolic.svg",
        "no SVG",
    );
    put(
        root,
        "crates/atomos-a/data/icons/pattern-symbolic.svg",
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><pattern id="p" width="2" height="2"><rect width="1" height="1"/></pattern><rect width="16" height="16"/></svg>"#,
    );
    // A full-colour icon of an application is no part of the pack, and is
    // not read.
    put(root, "crates/atomos-a/data/icons/broken.svg", "no SVG");
    let refused = pack(root).expect_err("refused");
    let Error::Refused(each) = &refused else {
        panic!("{}", atomos_error::said(&refused));
    };
    assert_eq!(each.len(), 2, "{}", atomos_error::said(&refused));
    assert!(
        atomos_error::said(&refused).starts_with("2 icon(s) cannot be drawn:\n- "),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn two_applications_drawing_one_name_differently_are_refused() {
    let directory = workspace();
    let root = directory.path();
    put(
        root,
        "crates/atomos-b/data/icons/a-warning-symbolic.svg",
        &square("error"),
    );
    let refused = pack(root).expect_err("refused");
    assert!(
        matches!(refused, Error::Twice { .. }),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("drawn differently"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// The outlines of `svg`, or why it was refused.
fn outlines(svg: &str) -> Result<symbolic::Outlines, Error> {
    symbolic::outlines(svg.as_bytes(), Path::new("test.svg"))
}

/// A symbolic icon of 16 pixels, its view box the same, holding `body`.
fn icon(body: &str) -> String {
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16">{body}</svg>"#
    )
}

/// The layers of the icon holding `body`.
fn layers(body: &str) -> Vec<atomos_icon_pack::Layer> {
    outlines(&icon(body))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .icon
        .layers
}

/// Why `svg` is refused, as said.
fn refusal(svg: &str) -> String {
    let refused = outlines(svg).expect_err("refused");
    assert!(
        matches!(
            &refused,
            Error::Undrawable {
                kind: "a symbolic",
                ..
            }
        ),
        "{}",
        atomos_error::said(&refused)
    );
    atomos_error::said(&refused)
}

/// `x` and `y`, in design pixels, as a point of the pack.
fn at(x: i32, y: i32) -> Point {
    Point {
        x: x * 1024,
        y: y * 1024,
    }
}

#[test]
fn a_rectangle_is_a_layer_of_its_outline_in_units_of_a_pixel() {
    let drawn = outlines(&square("")).expect("drawn");
    assert_eq!(drawn.left_out, Vec::<String>::new());
    assert_eq!((drawn.icon.width, drawn.icon.height), (16, 16));
    let [layer] = drawn.icon.layers.as_slice() else {
        panic!("one layer");
    };
    assert_eq!(
        (layer.role, layer.alpha, layer.fill_rule),
        (Role::Foreground, 255, FillRule::NonZero)
    );
    assert_eq!(
        layer.segments,
        [
            Segment::Move(at(2, 2)),
            Segment::Line(at(14, 2)),
            Segment::Line(at(14, 14)),
            Segment::Line(at(2, 14)),
            Segment::Close,
        ]
    );
}

#[test]
fn each_shape_s_outline_is_drawn_as_gtk_fills_it() {
    let [path, quad, arc, circle, ellipse, rounded] = layers(
        r#"<path d="M1 1 L3 1 L3 3 Z"/><path d="M1 1 Q2 2 3 1 Z"/><path d="M1 8 A2 2 0 0 0 5 8 Z"/>
<circle cx="8" cy="8" r="2"/><ellipse cx="8" cy="8" rx="2" ry="1"/><rect width="4" height="4" rx="1"/>"#,
    )
    .try_into()
    .expect("six layers");
    assert_eq!(
        path.segments,
        [
            Segment::Move(at(1, 1)),
            Segment::Line(at(3, 1)),
            Segment::Line(at(3, 3)),
            Segment::Close
        ]
    );
    assert_eq!(quad.segments[1], Segment::Quad(at(2, 2), at(3, 1)));
    // An arc, a circle, an ellipse and a rounded corner are cubic curves.
    for layer in [&arc, &circle, &ellipse, &rounded] {
        assert!(
            layer
                .segments
                .iter()
                .any(|segment| matches!(segment, Segment::Cubic(..))),
            "{layer:?}"
        );
    }
    assert_eq!(circle.segments[0], Segment::Move(at(10, 8)));
    assert_eq!(ellipse.segments[0], Segment::Move(at(10, 8)));
    assert_eq!(rounded.segments[0], Segment::Move(at(0, 1)));
}

#[test]
fn a_rectangle_s_corner_is_one_radius_given_either_way_and_bounded_by_its_side() {
    let by = |radii: &str| layers(&format!(r#"<rect width="4" height="2" {radii}/>"#));
    assert_eq!(by(r#"rx="1""#), by(r#"ry="1""#));
    assert_eq!(by(r#"rx="1""#), by(r#"rx="1" ry="1""#));
    // Each radius is at most half its side: 5 is 2 across and 1 down.
    assert!(
        refusal(&icon(r#"<rect width="4" height="2" rx="5"/>"#)).contains("a corner of two radii")
    );
    assert_eq!(by(r#"rx="1" ry="5""#), by(r#"rx="1""#));
    assert!(
        refusal(&icon(r#"<rect width="4" height="4" rx="1" ry="2"/>"#))
            .contains("`rect` at line 1, column 84: a corner of two radii")
    );
}

#[test]
fn a_shape_that_draws_nothing_is_no_layer() {
    assert_eq!(
        layers(
            r#"<path d=" "/><path/><rect width="0" height="4"/><rect width="4" height="0"/>
<circle r="0"/><ellipse rx="0" ry="1"/><ellipse rx="1" ry="0"/>
<rect width="4" height="4" x="20"/><rect width="4" height="4" opacity="0"/>
<rect width="4" height="4" display="none"/><rect width="4" height="4" visibility="hidden"/>
<g visibility="collapse"><rect width="4" height="4"/></g><g display="none"><rect width="4" height="4"/></g>
<ellipse rx="2" ry="2" fill="none"/>"#
        ),
        []
    );
}

#[test]
fn a_class_gives_a_shape_its_role_and_a_fill_of_its_own_does_not_matter() {
    let roles = layers(
        r##"<rect class="success" width="4" height="4" fill="none"/><path class=" warning " d="M0 0 H4 V4 Z" fill="url(#g)"/>
<circle class="error" r="2" cx="8" cy="8" fill="#ff0000"/><ellipse rx="2" ry="2" cx="8" cy="8" fill="#000"/>"##,
    )
    .iter()
    .map(|layer| layer.role)
    .collect::<Vec<_>>();
    assert_eq!(
        roles,
        [Role::Success, Role::Warning, Role::Error, Role::Foreground]
    );
    assert!(
        refusal(&icon(r#"<rect class="accent" width="4" height="4"/>"#))
            .contains("its class `accent`")
    );
    assert!(
        refusal(&icon(
            r#"<rect class="error warning" width="4" height="4"/>"#
        ))
        .contains("classes of two roles")
    );
    assert!(
        refusal(&icon(r#"<ellipse fill="url(#g)" rx="2" ry="2"/>"#))
            .contains("a fill of a gradient")
    );
    // A group's fill is inherited: an ellipse within one of no fill is not
    // drawn, one within one filled again is.
    assert_eq!(
        layers(r#"<g fill="none"><ellipse rx="2" ry="2"/><g fill="currentColor"><ellipse rx="2" ry="2"/></g></g>"#).len(),
        1
    );
}

#[test]
fn opacities_multiply_into_the_layer_s_alpha() {
    let alphas = layers(
        r#"<rect width="4" height="4" fill-opacity="0.5"/>
<g opacity="50%"><rect width="4" height="4" opacity="0.5" style="fill-opacity: 0.4"/></g>
<g fill-opacity="0.2"><rect width="4" height="4"/></g><rect width="4" height="4" opacity="2"/>"#,
    )
    .iter()
    .map(|layer| layer.alpha)
    .collect::<Vec<_>>();
    assert_eq!(alphas, [128, 26, 51, 255]);
    assert!(
        refusal(&icon(r#"<rect width="4" height="4" opacity="half"/>"#))
            .contains("its opacity `half`")
    );
    assert!(
        refusal(&icon(r#"<rect width="4" height="4" fill-opacity="x%"/>"#))
            .contains("its fill-opacity `x%`")
    );
}

#[test]
fn a_group_s_opacity_over_shapes_that_overlap_is_refused() {
    assert_eq!(
        layers(
            r#"<g opacity="0.5"><rect width="4" height="4"/><rect x="8" width="4" height="4"/></g>"#
        )
        .len(),
        2
    );
    assert!(
        refusal(&icon(
            r#"<g opacity="0.5"><rect width="4" height="4"/><g><rect x="2" width="4" height="4"/></g></g>"#
        ))
        .contains("an opacity over shapes that overlap")
    );
    // At full opacity, shapes overlap freely.
    assert_eq!(
        layers(
            r#"<g opacity="1"><rect width="4" height="4"/><rect x="2" width="4" height="4"/></g>"#
        )
        .len(),
        2
    );
}

#[test]
fn a_fill_rule_is_inherited_and_the_last_given_wins() {
    let rules = layers(
        r#"<g fill-rule="evenodd"><rect width="4" height="4"/><rect width="4" height="4" fill-rule="inherit"/>
<rect width="4" height="4" fill-rule="nonzero"/></g><rect width="4" height="4" fill-rule="nonzero" style="fill-rule:evenodd"/>"#,
    )
    .iter()
    .map(|layer| layer.fill_rule)
    .collect::<Vec<_>>();
    assert_eq!(
        rules,
        [
            FillRule::EvenOdd,
            FillRule::EvenOdd,
            FillRule::NonZero,
            FillRule::EvenOdd
        ]
    );
    assert!(
        refusal(&icon(r#"<rect width="4" height="4" fill-rule="odd"/>"#))
            .contains("its fill-rule `odd`")
    );
}

#[test]
fn visibility_and_display_are_read_at_every_value_svg_gives_them() {
    assert_eq!(
        layers(
            r#"<g visibility="hidden"><rect width="4" height="4" visibility="visible"/><rect width="4" height="4" visibility="inherit"/></g>
<rect width="4" height="4" display="inline"/><rect width="4" height="4" display="inherit"/><rect width="4" height="4" display="block"/>"#
        )
        .len(),
        4
    );
    assert!(
        refusal(&icon(r#"<rect width="4" height="4" visibility="shown"/>"#))
            .contains("its visibility `shown`")
    );
}

#[test]
fn every_transform_function_is_read_the_first_outermost() {
    let first = |transform: &str| {
        layers(&format!(
            r#"<rect width="1" height="1" transform="{transform}"/>"#
        ))[0]
            .segments[0]
    };
    assert_eq!(first("translate(2)"), Segment::Move(at(2, 0)));
    assert_eq!(first("translate(2, 3)"), Segment::Move(at(2, 3)));
    assert_eq!(first("matrix(1 0 0 1 4 5)"), Segment::Move(at(4, 5)));
    assert_eq!(
        first("translate(1 1) scale(2)"),
        first("scale(2,2) translate(0.5 0.5)")
    );
    assert_eq!(first("rotate(90, 4, 4)"), Segment::Move(at(8, 0)));
    assert_eq!(first("translate(4 0),rotate(90)"), Segment::Move(at(4, 0)));
    assert_eq!(first(" "), Segment::Move(at(0, 0)));
    for wrong in [
        "skewX(10)",
        "translate(1",
        "translate",
        "scale(a)",
        "rotate(1 2)",
    ] {
        assert!(
            refusal(&icon(&format!(
                r#"<rect width="1" height="1" transform="{wrong}"/>"#
            )))
            .contains(&format!("its transform `{wrong}`")),
            "{wrong}"
        );
    }
    // A group's transform is drawn by too, and a wrong one refused.
    assert_eq!(
        layers(r#"<g transform="translate(3 3)"><rect width="1" height="1"/></g>"#)[0].segments[0],
        Segment::Move(at(3, 3))
    );
    assert!(
        refusal(&icon(
            r#"<g transform="skewY(1)"><rect width="1" height="1"/></g>"#
        ))
        .contains("its transform `skewY(1)`")
    );
}

#[test]
fn the_size_and_view_box_draw_the_design_into_whole_pixels() {
    let svg = |attributes: &str| {
        format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" {attributes}><rect x="1" y="1" width="2" height="2"/></svg>"#
        )
    };
    let drawn = |attributes: &str| outlines(&svg(attributes)).expect("drawn").icon;
    let doubled = drawn(r#"width="32px" height="32" viewBox="0 0 16 16""#);
    assert_eq!((doubled.width, doubled.height), (32, 32));
    assert_eq!(doubled.layers[0].segments[0], Segment::Move(at(2, 2)));
    let moved = drawn(r#"viewBox="1,1,16,8""#);
    assert_eq!((moved.width, moved.height), (16, 8));
    assert_eq!(moved.layers[0].segments[0], Segment::Move(at(0, 0)));
    let plain = drawn(r#"width="16" height="16""#);
    assert_eq!(plain.layers[0].segments[0], Segment::Move(at(1, 1)));
    // A legacy side of 16.007 pixels is drawn into 16, a little smaller.
    let legacy = drawn(r#"width="16" height="16.007""#);
    assert_eq!((legacy.width, legacy.height), (16, 16));
    assert_eq!(
        legacy.layers[0].segments[2],
        Segment::Line(Point { x: 3072, y: 3071 })
    );
    assert_eq!(drawn(r#"width="0.2" height="0.2""#).width, 1);
    // A view box of another shape than the size is scaled alike both ways
    // to fit, and centred: SVG's default `xMidYMid meet`.
    let centred = drawn(r#"width="16" height="16" viewBox="0 0 16 8""#);
    assert_eq!(centred.layers[0].segments[0], Segment::Move(at(1, 5)));
    let wide = drawn(r#"width="16" height="16" viewBox="0 0 8 16""#);
    assert_eq!(wide.layers[0].segments[0], Segment::Move(at(5, 1)));
    for (attributes, why) in [
        (r#"width="16""#, "it gives no size"),
        (r#"width="0" height="16""#, "it gives no size"),
        (r#"viewBox="0 0 16""#, "its viewBox `0 0 16` is no box"),
        (r#"viewBox="0 0 0 16""#, "its viewBox `0 0 0 16` is no box"),
        (r#"viewBox="0 0 a 16""#, "`a` is no number"),
        (r#"width="1em" height="16""#, "its width `1em`"),
        (
            r#"width="2000" height="16""#,
            "its width is past the pack's bound",
        ),
        (
            r#"width="16" height="2000""#,
            "its height is past the pack's bound",
        ),
    ] {
        assert!(refusal(&svg(attributes)).contains(why), "{attributes}");
    }
    assert!(
        refusal(&svg(r#"width="16""#)).starts_with(
            "test.svg cannot be drawn as a symbolic icon: `svg` at line 1, column 1: "
        )
    );
}

#[test]
fn a_file_that_is_no_svg_is_refused() {
    assert!(refusal("no SVG").starts_with("test.svg cannot be drawn as a symbolic icon: "));
    assert!(
        refusal(r#"<svg width="16" height="16"/>"#)
            .contains("its root element is `svg`, not SVG's `svg`")
    );
    assert!(
        refusal(r#"<html xmlns="http://www.w3.org/2000/svg"/>"#)
            .contains("its root element is `html`")
    );
}

#[test]
fn a_group_wholly_off_the_canvas_is_left_out_by_its_place_with_all_it_refers_to() {
    let drawn = outlines(&icon(
        r#"
<g transform="translate(-40 0)" clip-path="url(#c)" style="mask:url(#m)"><image width="8" height="8" href="a.png"/><rect width="4" height="4" filter="url(#f)"/></g>
<g><image x="100" width="8" height="8"/></g>
<g><g transform="translate(0 40)"><path d="M0 0 H4 V4 Z"/></g><circle r="1" cx="-5" cy="40"/></g>
<rect width="4" height="4"/>"#,
    ))
    .expect("drawn");
    assert_eq!(
        drawn.left_out,
        ["line 2, column 1", "line 3, column 1", "line 4, column 1"]
    );
    assert_eq!(drawn.icon.layers.len(), 1);
}

#[test]
fn what_lies_within_the_design_may_refer_to_no_definition() {
    for (body, why) in [
        (
            r#"<g clip-path="url(#c)"><rect width="4" height="4"/></g>"#,
            "its clip-path `url(#c)`",
        ),
        (
            r#"<rect width="4" height="4" style="mask: url(#m)"/>"#,
            "its mask `url(#m)`",
        ),
        (
            r#"<rect width="4" height="4" filter="url(#f)"/>"#,
            "its filter `url(#f)`",
        ),
        (
            r##"<rect width="4" height="4" href="#other"/>"##,
            "its attribute or property `href`",
        ),
        // A group holding no shape is read as any other.
        (
            r#"<g><image width="4" height="4" href="a.png"/></g>"#,
            "`image` at line 1, column 87: an element this reader does not read",
        ),
        (
            r"<g><text>A</text></g>",
            "`text` at line 1, column 87: an element this reader does not read",
        ),
        (
            r#"<path xmlns="" d="M0 0 H4 V4 Z"/>"#,
            "`path` at line 1, column 84: an element this reader does not read",
        ),
    ] {
        assert!(refusal(&icon(body)).contains(why), "{body}");
    }
    // At rest, each draws nothing alone.
    assert_eq!(
        layers(r#"<g clip-path="none" mask="none" filter="none"><rect width="4" height="4" stroke="none" style="mix-blend-mode:normal;marker:none"/></g>"#).len(),
        1
    );
}

#[test]
fn a_stroke_is_passed_over_only_where_its_width_beside_it_is_nought() {
    // A stroke of width nought paints nothing (SVG 2's `stroke-width`), as
    // the System Settings' audio-subwoofer-symbolic gives one: the shape
    // is its fill alone. A stroke of a width, or of a width given on
    // another element, is refused.
    let unstroked = layers(
        r#"<rect width="4" height="4" style="fill:#2e3436;stroke:#99c1f1;stroke-width:0;stroke-linecap:round"/>"#,
    );
    assert_eq!(
        unstroked,
        layers(r#"<rect width="4" height="4" style="fill:#2e3436"/>"#)
    );
    for body in [
        r#"<rect width="4" height="4" style="stroke:#99c1f1;stroke-width:0.5"/>"#,
        r#"<rect width="4" height="4" style="stroke-width:0;stroke:#99c1f1;stroke-width:1"/>"#,
        r##"<g style="stroke-width:0"><rect width="4" height="4" stroke="#99c1f1"/></g>"##,
    ] {
        assert!(
            refusal(&icon(body)).contains("its stroke `#99c1f1`"),
            "{body}"
        );
    }
}

#[test]
fn definitions_silent_elements_and_the_editors_own_are_passed_over() {
    let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd" width="16" height="16">
<title>an icon</title><desc>of a test</desc><metadata/><sodipodi:namedview inkscape:zoom="1"/>
<defs><linearGradient id="g"/></defs><clipPath id="c"><rect width="1" height="1"/></clipPath><mask id="m"/><filter id="f"/><radialGradient id="r"/>
<g inkscape:label="a layer" id="g1"><rect inkscape:connector-curvature="0" width="4" height="4" style="font-size:12px;;stroke-width:2;color:#000"/></g></svg>"#;
    let drawn = outlines(svg).expect("drawn");
    assert_eq!(drawn.icon.layers.len(), 1);
    assert_eq!(drawn.left_out, Vec::<String>::new());
}

#[test]
fn a_presentation_this_reader_does_not_read_is_refused_by_its_place() {
    for (body, why) in [
        (
            "<rect width=\"4\" height=\"4\"\n stroke=\"#000\"/>",
            "`rect` at line 1, column 84: its stroke `#000`",
        ),
        (
            r#"<rect width="4" height="4" pathLength="2"/>"#,
            "its attribute or property `pathLength`",
        ),
        (
            r#"<rect width="4" height="4" style="fill"/>"#,
            "its style `fill` is no declaration",
        ),
        (
            r#"<g style="mix-blend-mode:multiply"><rect width="4" height="4"/></g>"#,
            "`g` at line 1, column 84: its mix-blend-mode `multiply`",
        ),
        (r#"<rect width="4px" height="4" x="a"/>"#, "its x `a`"),
        (r#"<path d="M0 0 X"/>"#, "its path data: "),
        // What a group holds is said by its own place, measured or drawn.
        (
            r#"<g><image width="a" height="4"/></g>"#,
            "`image` at line 1, column 87: its width `a`",
        ),
        (
            r#"<g><rect width="a" height="4"/></g>"#,
            "`rect` at line 1, column 87: its width `a`",
        ),
        (
            r#"<g><g transform="skewX(1)"/></g>"#,
            "`g` at line 1, column 87: its transform `skewX(1)`",
        ),
    ] {
        assert!(
            refusal(&icon(body)).contains(why),
            "{body}: {}",
            refusal(&icon(body))
        );
    }
}

#[test]
fn a_coordinate_past_the_pack_s_bound_is_refused() {
    assert!(
        refusal(&icon(r#"<path d="M0 0 L2000 0 L2000 4 Z"/>"#))
            .contains("`path` at line 1, column 84: a coordinate past the pack's bound")
    );
}
