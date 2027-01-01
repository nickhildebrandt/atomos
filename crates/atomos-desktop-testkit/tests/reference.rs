// SPDX-License-Identifier: Apache-2.0

//! The look's references recorded on a display of their own, drawn as the
//! person's session draws at scale two in the dark style: a picture and a
//! tree held to their goldens are recorded instead of judged, each with
//! its layout, the session's settings and faces in force; the same view
//! recorded twice is the same bytes; a picture drawn elsewhere and a tree
//! of a widget in no window are recorded as they are; the focus walk
//! leaves the window as it found it; and a run in several variants records
//! each, the GPU class drawn by GTK's own choice of renderer.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use adw::prelude::*;
use atomos_desktop_kit::label::{self, Label};
use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_desktop_testkit::reference::{self, Capture, Variant};
use atomos_desktop_testkit::{accessibility, picture};
use atomos_testkit::timeout::Timeout;

/// The record this target's tests write, made afresh by the harness's
/// process before the tests run.
const RECORD: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/reference-record");

/// The root the session's faces are read under: a gate's machine has
/// `fonts-dejavu-core` and not `fonts-cantarell`, so every face's place
/// holds a `DejaVu` face -- what is tested is that the session's faces are
/// found where Debian installs them, not the face itself.
const FACES: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/reference-faces");

/// The variant this target draws in.
const VARIANT: &str = "software-2x-dark";

/// The name of this target's run, which each view's layout says.
const RUN: &str = "reference-target";

/// The variable that makes this target take its record and variants from
/// the environment, as every window target does, rather than name its
/// own: in the run of several variants a test starts.
const FROM_ENVIRONMENT: &str = "ATOMOS_DESKTOP_TEST_REFERENCE_FROM_ENVIRONMENT";

/// The variable that tells a test binary it is the harness's child: the
/// run a test starts is a harness's own.
const CHILD: &str = "ATOMOS_DESKTOP_TEST_CHILD";

/// The record the run of several variants writes.
const SEVERAL: &str = concat!(env!("CARGO_TARGET_TMPDIR"), "/reference-several");

/// The variants that run draws in: the software class in the light style,
/// and the GPU class in the dark.
const SEVERAL_VARIANTS: [&str; 2] = ["software-1x-light", "gpu-1x-dark"];

/// The renderers GTK chooses for a surface where GL or Vulkan draws, on a
/// GPU or on Mesa's software rasteriser.
const CHOSEN_RENDERERS: [&str; 3] = ["GskGLRenderer", "GskNglRenderer", "GskVulkanRenderer"];

/// Whether `layout`'s line `key` names a renderer GTK chose.
fn renderer_chosen(layout: &str, key: &str) -> bool {
    CHOSEN_RENDERERS
        .iter()
        .any(|renderer| layout_line(layout, key) == format!("{key}\t{renderer}"))
}

fn main() -> ExitCode {
    let tests = vec![
        Test::new(
            "the_session_s_display_draws_as_the_variant_says",
            session_drawn,
        ),
        Test::new(
            "a_compared_picture_is_recorded_with_its_layout_and_focus_order",
            picture_recorded,
        ),
        Test::new("a_held_tree_is_recorded_with_its_picture", tree_recorded),
        Test::new(
            "a_view_recorded_twice_is_the_same_bytes_and_a_changed_one_shows_its_change",
            deterministic,
        ),
        Test::new(
            "the_focus_walk_leaves_the_focus_the_text_and_its_selection_as_they_were",
            walk_undisturbed,
        ),
        Test::new(
            "a_picture_drawn_elsewhere_is_recorded_as_it_is",
            drawn_elsewhere,
        ),
        Test::new("a_reference_outside_a_crate_s_goldens_is_refused", unplaced),
        Test::new(
            "a_tree_read_from_a_widget_in_no_window_is_recorded_with_why_it_has_no_picture",
            rootless,
        ),
        Test::new("a_lone_window_is_recorded", lone),
        Test::new(
            "each_view_is_laid_out_as_it_was_drawn_or_read",
            out_of_order,
        ),
        Test::new(
            "a_stack_page_and_a_scrolled_text_are_laid_out_and_left_as_they_were",
            stacked,
        ),
        Test::new(
            "a_run_in_several_variants_records_each_side_by_side",
            several,
        ),
    ];
    let variant = Variant::named(VARIANT).unwrap_or_else(|| panic!("no variant {VARIANT}"));
    // In the outermost harness's own process alone: its child is told the
    // faces' root, and so is each run of several variants a test starts,
    // which must not lay out again what the others draw with.
    let listing = std::env::args().any(|argument| argument == "--list");
    if !listing && std::env::var_os(reference::FACES_ROOT).is_none() {
        prepared();
    }
    let harness = Harness::new(tests);
    if std::env::var_os(FROM_ENVIRONMENT).is_some() {
        harness
    } else {
        harness.references(
            Capture {
                directory: PathBuf::from(RECORD),
                variant,
                run: RUN.to_owned(),
            },
            FACES,
        )
    }
    .run()
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Panics with what an error says, whatever was asked for.
#[expect(
    clippy::needless_pass_by_value,
    reason = "`unwrap_or_else` hands the error over by value"
)]
fn said<T>(error: std::io::Error) -> T {
    panic!("{}", atomos_error::said(&error))
}

/// The record made empty and the faces' root laid out, in the harness's
/// own process: each of the session's faces a link to a `DejaVu` face.
fn prepared() {
    for directory in [RECORD, FACES] {
        if Path::new(directory).exists() {
            std::fs::remove_dir_all(directory).unwrap_or_else(said);
        }
    }
    for face in reference::SESSION_FACES {
        let place = Path::new(FACES).join(face);
        let directory = place
            .parent()
            .unwrap_or_else(|| panic!("{face} has a directory"));
        std::fs::create_dir_all(directory).unwrap_or_else(said);
        let name = place
            .file_name()
            .unwrap_or_else(|| panic!("{face} has a name"));
        let source = if name.to_string_lossy().starts_with("DejaVu") {
            Path::new("/").join(face)
        } else {
            PathBuf::from("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")
        };
        std::os::unix::fs::symlink(source, place).unwrap_or_else(said);
    }
}

/// A golden of this target's, which none of its tests writes or reads.
fn unwritten_golden(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/reference")
        .join(file)
}

/// Where `record` holds the view of `file` in `variant`.
fn view_in(record: &str, variant: &str, file: &str) -> PathBuf {
    Path::new(record)
        .join(variant)
        .join("atomos-desktop-testkit/reference")
        .join(file)
}

/// Where this target's record holds the view of `file`.
fn view(file: &str) -> PathBuf {
    view_in(RECORD, VARIANT, file)
}

/// A file of the record, read.
fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// A file of the record, read as text.
fn recorded_text(path: &Path) -> String {
    String::from_utf8(read(path)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The width and height of the record's picture at `path`, as its PNG's
/// header says them, read by the one reader of a PNG's framing (decision
/// 0251): no decoder runs on it.
fn picture_size(path: &Path) -> (u32, u32) {
    let png = read(path);
    let header = atomos_png::read(&png)
        .and_then(|mut chunks| chunks.next().transpose())
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
        .filter(|chunk| &chunk.kind == b"IHDR")
        .unwrap_or_else(|| panic!("{}: no header first", path.display()));
    let number = |at: usize| {
        header
            .data
            .get(at..at + 4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map_or_else(
                || panic!("{}: a header cut short", path.display()),
                u32::from_be_bytes,
            )
    };
    (number(0), number(4))
}

/// The line of a layout that begins with `key` and a tab.
fn layout_line<'a>(layout: &'a str, key: &str) -> &'a str {
    layout
        .lines()
        .find(|line| line.split('\t').next() == Some(key))
        .unwrap_or_else(|| panic!("no {key} line: {layout}"))
}

/// A window of a heading, a button and an entry, presented and drawn.
fn form(heading: &str) -> gtk::Window {
    let (window, _) = form_with_entry(heading);
    window
}

/// [`form`], and its entry.
fn form_with_entry(heading: &str) -> (gtk::Window, gtk::Entry) {
    let column = gtk::Box::new(gtk::Orientation::Vertical, 6);
    let title = gtk::Label::new(Some(heading));
    title.add_css_class("heading");
    let button = gtk::Button::new();
    // Untranslated: the record reads no catalogue.
    label::set_button(&button, Label::new("Open"), |message| {
        message.identifier.to_owned()
    });
    button.add_css_class("suggested-action");
    let entry = gtk::Entry::new();
    column.append(&title);
    column.append(&button);
    column.append(&entry);
    let window = gtk::Window::builder()
        .child(&column)
        .default_width(200)
        .default_height(120)
        .decorated(false)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (window, entry)
}

/// The picture of `window`.
fn drawn(window: &gtk::Window) -> gtk::gdk::Texture {
    picture::rendered(window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn session_drawn() {
    // GTK's settings from the schemas, not its own; the faces the
    // session's, under Debian's rules.
    assert_eq!(std::env::var_os("GDK_DEBUG"), Some("no-portals".into()));
    // GTK's own choice of renderer, as the session leaves it to, on Mesa's
    // software rasteriser for the software class.
    assert_eq!(std::env::var_os("GSK_RENDERER"), None);
    assert_eq!(std::env::var_os("LIBGL_ALWAYS_SOFTWARE"), Some("1".into()));
    // The variant's appearance, as a person's settings say it.
    assert!(adw::StyleManager::default().is_dark());
    assert_eq!(
        gtk::gio::Settings::new("org.gnome.desktop.interface").string("color-scheme"),
        "prefer-dark"
    );
    let fonts = std::env::var_os("FONTCONFIG_FILE").unwrap_or_else(|| panic!("no fonts"));
    let fonts = recorded_text(Path::new(&fonts));
    assert!(fonts.contains(&format!(
        "<dir>{FACES}/usr/share/fonts/opentype/cantarell</dir>"
    )));
    assert!(fonts.contains("<include>/etc/fonts/conf.d</include>"));
    let window = form("Scale");
    assert_eq!(window.scale_factor(), 2);
    let texture = drawn(&window);
    assert_eq!(
        (texture.width(), texture.height()),
        (window.width() * 2, window.height() * 2),
        "drawn in device pixels"
    );
    window.destroy();
}

fn picture_recorded() {
    let window = form("Atomos");
    picture::compare(&drawn(&window), &unwritten_golden("window.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.destroy();
    let directory = view("window.png");
    let (width, height) = picture_size(&directory.join("picture.png"));
    assert_eq!(width % 2, 0, "drawn at scale two");
    let layout = recorded_text(&directory.join("layout.tsv"));
    let lines: Vec<&str> = layout.lines().collect();
    // Headed by the run that recorded it.
    assert_eq!(lines[0], format!("run\t{RUN}"), "{layout}");
    assert!(lines[1].starts_with("gtk\t4."), "{layout}");
    assert!(lines[2].starts_with("libadwaita\t1."), "{layout}");
    assert_eq!(
        layout_line(&layout, "picture"),
        format!("picture\t{width}\t{height}")
    );
    assert!(renderer_chosen(&layout, "renderer"), "{layout}");
    assert!(renderer_chosen(&layout, "window renderer"), "{layout}");
    // The render nodes held, each with its GPU's driver, or none.
    assert!(
        layout_line(&layout, "render nodes").len() > "render nodes\t".len(),
        "{layout}"
    );
    assert_eq!(layout_line(&layout, "scale"), "scale\t2");
    // The monitor, the display's 1280 by 1024 at scale two.
    assert!(
        layout_line(&layout, "monitor").starts_with("monitor\t1280x1024\t"),
        "{layout}"
    );
    assert!(
        layout_line(&layout, "monitor").ends_with("\tscale 2"),
        "{layout}"
    );
    // The text's settings, GTK's from the desktop's schemas.
    assert!(
        layout_line(&layout, "font").contains("\thinting "),
        "{layout}"
    );
    assert_eq!(
        layout_line(&layout, "style"),
        "style\tdark true\taccent Blue\thigh-contrast false"
    );
    assert!(
        layout_line(&layout, "minimum").starts_with("minimum\t"),
        "{layout}"
    );
    // The focus walks the button, then the entry's text: two steps, each
    // a node of the layout's.
    let focus: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| line.starts_with("focus\t"))
        .collect();
    assert_eq!(focus.len(), 2, "{layout}");
    assert!(
        focus[0].starts_with("focus\t0\t") && focus[0].ends_with("\tGtkButton"),
        "{layout}"
    );
    assert!(
        focus[1].starts_with("focus\t1\t") && focus[1].ends_with("\tGtkText"),
        "{layout}"
    );
    let button = lines
        .iter()
        .find(|line| line.contains("\tGtkButton\t"))
        .unwrap_or_else(|| panic!("no button: {layout}"));
    let fields: Vec<&str> = button.split('\t').collect();
    // node, index, depth, role, type, id, classes, f, x, y, width, height,
    // focusable, text.
    assert_eq!(fields[3], "Button");
    assert!(
        fields[6]
            .split('.')
            .any(|class| class == "suggested-action"),
        "{button}"
    );
    assert_eq!(fields[7], "f");
    let width: f32 = fields[10]
        .parse()
        .unwrap_or_else(|error| panic!("{}: {button}", atomos_error::said(&error)));
    assert!(width > 0.0, "{button}");
    assert_eq!(fields[12], "focusable");
    assert_eq!(fields[13], "\"Open\"");
    session_recorded();
    libadwaita_recorded();
}

/// The session's faces and rules the process drew with, as the record says
/// them: its faces alone, not the rejection of the others.
fn session_recorded() {
    let session = recorded_text(&Path::new(RECORD).join(VARIANT).join("session.tsv"));
    assert_eq!(
        session
            .lines()
            .filter(|line| line.starts_with("face\t"))
            .count(),
        reference::SESSION_FACES.len(),
        "{session}"
    );
    assert!(
        session.contains(&format!(
            "face\t{FACES}/usr/share/fonts/opentype/cantarell/Cantarell-VF.otf\t"
        )),
        "{session}"
    );
    assert!(
        session.lines().any(|line| line.starts_with("rule\t")),
        "{session}"
    );
}

/// libadwaita's stylesheets in the record, the rules of its classes in
/// them, and its accent colours.
fn libadwaita_recorded() {
    let sheets = Path::new(RECORD).join(format!(
        "libadwaita-{}.{}.{}",
        adw::major_version(),
        adw::minor_version(),
        adw::micro_version()
    ));
    for sheet in reference::STYLESHEETS {
        let name = sheet.rsplit('/').next().unwrap_or(sheet);
        assert!(recorded_text(&sheets.join(name)).contains('{'), "{name}");
    }
    let classes = recorded_text(&sheets.join("classes.tsv"));
    for class in reference::STYLE_CLASSES {
        assert!(
            classes
                .lines()
                .any(|line| line.split('\t').nth(1) == Some(class)),
            "no rule of .{class}"
        );
    }
    // Its accent colours, as it computes them: blue first, as GNOME's.
    let accents = recorded_text(&sheets.join("accents.tsv"));
    assert_eq!(accents.lines().count(), 10, "{accents}");
    assert!(
        accents
            .lines()
            .nth(1)
            .is_some_and(|line| line.starts_with("Blue\trgb(")),
        "{accents}"
    );
}

fn tree_recorded() {
    let window = form("Tree");
    let tree = accessibility::tree(&window);
    // A test may hold another text than the tree it read, as a test that
    // writes a directory's place as a word does.
    let held = tree.replace("Tree", "Held");
    accessibility::compare(&held, &unwritten_golden("tree.txt"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.destroy();
    let directory = view("tree.txt");
    assert_eq!(read(&directory.join("tree.txt")), held.as_bytes());
    let (width, _) = picture_size(&directory.join("picture.png"));
    assert_eq!(width % 2, 0, "drawn at scale two");
    let layout = recorded_text(&directory.join("layout.tsv"));
    assert!(layout.contains("\t\"Tree\""), "{layout}");
}

/// Two pictures drawn before either is compared, two trees read before
/// either is held, the windows closed first: each view laid out as it was
/// drawn or read.
fn out_of_order() {
    let first = form("First");
    let second = form("Second");
    // More trees read than a capture keeps: the oldest are let go.
    let mut trees: Vec<String> = (0..17).map(|_| accessibility::tree(&second)).collect();
    trees.dedup();
    assert_eq!(trees.len(), 1, "the same tree each time");
    let (first_drawn, second_drawn) = (drawn(&first), drawn(&second));
    let first_tree = accessibility::tree(&first);
    let second_tree = accessibility::tree(&second);
    first.destroy();
    second.destroy();
    for (texture, file) in [(&first_drawn, "first.png"), (&second_drawn, "second.png")] {
        picture::compare(texture, &unwritten_golden(file))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    for (tree, file) in [(&first_tree, "first.txt"), (&second_tree, "second.txt")] {
        accessibility::compare(tree, &unwritten_golden(file))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    for (file, heading) in [
        ("first.png", "First"),
        ("second.png", "Second"),
        ("first.txt", "First"),
        ("second.txt", "Second"),
    ] {
        let layout = recorded_text(&view(file).join("layout.tsv"));
        assert!(
            layout.contains(&format!("\t\"{heading}\"")),
            "{file}: {layout}"
        );
        assert!(renderer_chosen(&layout, "renderer"), "{file}: {layout}");
    }
}

/// A window with a stack, whose page is an accessible of no widget, and a
/// scrolled text, whose place the focus walk puts back. The stack is made
/// from an interface definition, as an app's is made in its template: code
/// names no stack's type (`ci/owners.tsv`, rulebook R20.8).
fn stacked() {
    let stack = gtk::Builder::from_string(
        "<interface><object class=\"GtkStack\" id=\"stack\"><child>\
         <object class=\"GtkStackPage\"><property name=\"name\">page</property>\
         <property name=\"child\"><object class=\"GtkLabel\">\
         <property name=\"label\">Paged</property></object></property>\
         </object></child></object></interface>",
    )
    .object::<gtk::Widget>("stack")
    .unwrap_or_else(|| panic!("no stack"));
    let lines = gtk::TextView::new();
    lines.buffer().set_text(&"line\n".repeat(80));
    let scrolled = gtk::ScrolledWindow::builder()
        .child(&lines)
        .min_content_height(60)
        .build();
    let column = gtk::Box::new(gtk::Orientation::Vertical, 6);
    column.append(&stack);
    column.append(&scrolled);
    let window = gtk::Window::builder()
        .child(&column)
        .default_width(200)
        .default_height(200)
        .build();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let adjustment = scrolled.vadjustment();
    adjustment.set_value(adjustment.upper());
    let scrolled_to = adjustment.value();
    assert!(scrolled_to > 0.0, "the text is scrolled");
    picture::compare(&drawn(&window), &unwritten_golden("stacked.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        (adjustment.value() - scrolled_to).abs() < f64::EPSILON,
        "the walk put the place back"
    );
    window.destroy();
    let layout = recorded_text(&view("stacked.png").join("layout.tsv"));
    assert!(
        layout
            .lines()
            .any(|line| line.contains("\tGtkStackPage\t") && line.contains("\ti-parent\t")),
        "{layout}"
    );
    assert!(layout.contains("\tGtkTextView\t"), "{layout}");
}

fn deterministic() {
    let record = |heading: &str, file: &str| {
        let window = form(heading);
        picture::compare(&drawn(&window), &unwritten_golden(file))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        window.destroy();
        let directory = view(file);
        (
            read(&directory.join("picture.png")),
            recorded_text(&directory.join("layout.tsv")),
        )
    };
    let first = record("Same", "once.png");
    let again = record("Same", "twice.png");
    assert!(first == again, "the same view recorded twice differs");
    assert!(first.1.contains("\t\"Same\""), "{}", first.1);
    // A changed view is recorded as it changed.
    let changed = record("Sane", "changed.png");
    assert!(changed.1.contains("\t\"Sane\""), "{}", changed.1);
}

fn walk_undisturbed() {
    let (window, entry) = form_with_entry("Walk");
    entry.set_text("12");
    entry.grab_focus();
    entry.select_region(-1, -1);
    entry.set_position(1);
    let focused = GtkWindowExt::focus(&window);
    picture::compare(&drawn(&window), &unwritten_golden("walk.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(GtkWindowExt::focus(&window), focused);
    assert_eq!(entry.text(), "12");
    assert_eq!(entry.selection_bounds(), None);
    assert_eq!(entry.position(), 1);
    window.destroy();
}

fn drawn_elsewhere() {
    let bytes = gtk::glib::Bytes::from_owned(vec![0_u8, 128, 255, 255]);
    let texture = gtk::gdk::MemoryTexture::new(1, 1, gtk::gdk::MemoryFormat::R8g8b8a8, &bytes, 4);
    picture::compare(texture.upcast_ref(), &unwritten_golden("screen.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let directory = view("screen.png");
    assert_eq!(
        read(&directory.join("picture.png")),
        texture.save_to_png_bytes().to_vec()
    );
    let layout = recorded_text(&directory.join("layout.tsv"));
    assert_eq!(layout_line(&layout, "picture"), "picture\t1\t1");
    assert_eq!(
        layout_line(&layout, "source"),
        "source\tno widget of a window the harness drew"
    );
}

fn unplaced() {
    let window = form("Nowhere");
    let refused = picture::compare(&drawn(&window), Path::new("/nowhere/window.png"));
    window.destroy();
    assert!(
        matches!(
            refused,
            Err(picture::Error::Reference(reference::Error::Unplaced(ref path))) if path == Path::new("/nowhere/window.png")
        ),
        "{refused:?}"
    );
}

fn rootless() {
    let label = gtk::Label::new(Some("alone"));
    let tree = accessibility::tree(&label);
    accessibility::compare(&tree, &unwritten_golden("rootless.txt"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let directory = view("rootless.txt");
    assert_eq!(read(&directory.join("tree.txt")), tree.as_bytes());
    let layout = recorded_text(&directory.join("layout.tsv"));
    assert!(
        layout_line(&layout, "picture").starts_with("picture\tnone\tthe widget drew nothing"),
        "{layout}"
    );
    assert_eq!(
        layout_line(&layout, "source"),
        "source\tno widget of a window the harness drew"
    );
}

fn lone() {
    let window = form("Alone");
    picture::compare(&drawn(&window), &unwritten_golden("lone.png"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    window.destroy();
    // Recorded in the record and variant this process is told of.
    let (Ok(record), Ok(variant)) = (
        std::env::var(reference::DIRECTORY),
        std::env::var(reference::VARIANT),
    ) else {
        panic!("no record or no variant told");
    };
    let layout = recorded_text(&view_in(&record, &variant, "lone.png").join("layout.tsv"));
    assert!(layout.contains("\t\"Alone\""), "{layout}");
}

/// This target run as a harness of its own in `variants`, its one lone
/// test, with the faces under `faces`: whether it succeeded, and what it
/// wrote.
fn run_in_several(variants: &str, faces: &str) -> (bool, String) {
    if Path::new(SEVERAL).exists() {
        std::fs::remove_dir_all(SEVERAL).unwrap_or_else(said);
    }
    let binary = std::env::current_exe().unwrap_or_else(said);
    // The kit's directory, not CARGO_TARGET_TMPDIR (§5d rule 31), whose
    // path is short wherever it lies: the displays' sockets are bound by
    // path under it.
    let temporary = atomos_testkit::shallow::directory("several").unwrap_or_else(said);
    // A harness's own run, not this child's: it starts a display for each
    // variant.
    let output = atomos_testkit::run::Run::new(&binary)
        .args(["--exact", "a_lone_window_is_recorded"])
        .env_remove(CHILD)
        .env("TMPDIR", temporary.path())
        .env(FROM_ENVIRONMENT, "1")
        .env(reference::DIRECTORY, SEVERAL)
        .env(reference::VARIANT, variants)
        .env(reference::RUN, "several")
        .env(reference::FACES_ROOT, faces)
        .timeout(Timeout::Scenario)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), written)
}

fn several() {
    // Where a variant's display cannot start -- no faces to draw with --
    // the run fails, naming each variant that did.
    let several = SEVERAL_VARIANTS.join(",");
    // A variant named wrongly among them is said as the references' error,
    // before any display starts.
    let (succeeded, written) = run_in_several(&format!("{several},pastel"), FACES);
    assert!(!succeeded, "{written}");
    assert!(
        written.contains("the look's references cannot be recorded as asked"),
        "{written}"
    );
    assert!(
        written.contains("\"pastel\", which is no variant"),
        "{written}"
    );
    let (succeeded, written) =
        run_in_several(&several, concat!(env!("CARGO_TARGET_TMPDIR"), "/no-faces"));
    assert!(!succeeded, "{written}");
    for variant in SEVERAL_VARIANTS {
        assert!(written.contains(&format!("variant {variant}")), "{written}");
    }
    let (succeeded, written) = run_in_several(&several, FACES);
    assert!(succeeded, "{written}");
    let [light, gpu] = SEVERAL_VARIANTS
        .map(|variant| recorded_text(&view_in(SEVERAL, variant, "lone.png").join("layout.tsv")));
    // Each variant drawn as itself, by the renderer GTK chose.
    assert!(renderer_chosen(&light, "renderer"), "{light}");
    assert_eq!(
        layout_line(&light, "style"),
        "style\tdark false\taccent Blue\thigh-contrast false"
    );
    assert!(renderer_chosen(&gpu, "renderer"), "{gpu}");
    assert_eq!(
        layout_line(&gpu, "style"),
        "style\tdark true\taccent Blue\thigh-contrast false"
    );
}
