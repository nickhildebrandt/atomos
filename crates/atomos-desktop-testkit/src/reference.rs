// SPDX-License-Identifier: Apache-2.0

//! The look's references: every view the window tests reach, recorded as
//! GTK draws it where a person sees it, while GTK is still what draws
//! (roadmap M22.463, the owner's first point: the look stays; measurement
//! 0425).
//!
//! A run of the window targets with [`DIRECTORY`] naming a directory and
//! [`VARIANT`] one of [`Variant::ALL`] -- or several, separated by commas,
//! each run side by side ([`several`]) -- judges no picture and no tree:
//! each comparison a test asks for -- [`crate::picture::compare`] and
//! [`crate::accessibility::compare`] -- records its view instead, as the
//! [`Capture`] lays it out under `<directory>/<variant>/<crate>/<golden>/`:
//!
//! - `picture.png`, the widget drawn at the display's scale by the
//!   renderer GTK chooses for the surface, as the session leaves the choice
//!   to it (the desktop rulebook's R20.1) -- on Mesa's software rasteriser
//!   for the software class, as every app of a machine without a GPU draws
//!   (Q-655), on the machine's GPU for the GPU class -- or a picture a test
//!   took otherwise (a compositor's screen), as it is, in each variant a
//!   target outside the harness is run in;
//! - `layout.tsv`, what drew it: the run, the versions, the renderer that
//!   drew the picture and the window's, the render nodes held, the monitor,
//!   GTK's text settings and libadwaita's style in force; the window's
//!   smallest size, the order the keyboard's Tab walks its focus through,
//!   and each shown accessible's role, type, style classes and bounds -- a
//!   widget's in floating point as GTK computes them relative to the
//!   widget drawn (`gtk_widget_compute_bounds`), another accessible's in
//!   the whole pixels it reports relative to its parent;
//! - `tree.txt`, the accessibility tree a test held to its golden, where
//!   it held one.
//!
//! The display runs as the person's session draws ([`Profile::Session`]):
//! the image's faces with Debian's own font rules; GTK's settings from the
//! desktop's schemas' defaults rather than GTK's built-in ones -- read
//! through GSettings, where the session's GTK reads them through the
//! Settings portal, which serves the same defaults where the person has set
//! no value; GTK's own choice of renderer; the variant's scale; and its
//! colour scheme set as a person sets it ([`appearance`]). Each variant's directory holds the session's facts
//! the process drew with (`session.tsv`), and the directory libadwaita's
//! own stylesheets, read from its resources, with the rules of each style
//! class the apps use ([`STYLE_CLASSES`]) and the accent colours it
//! computes (`accents.tsv`).
//!
//! What the window tests reach is the set of their goldens: [`judged`]
//! holds a record to it, every view of every variant, and counts both.
//! Each run names itself ([`RUN`]), and each view's layout says the run
//! that recorded it: the judge counts only the views of the run it is
//! told of, and a view an earlier run left in the directory keeps the
//! record from being whole.
//!
//! Every target of the desktop's crates is run so, the harness's own
//! targets apart, whose tests compare pictures that differ on purpose:
//!
//! ```text
//! ATOMOS_REFERENCES=<directory> \
//! ATOMOS_REFERENCE_RUN=<a name of this run's own> \
//! ATOMOS_REFERENCE_VARIANT=software-1x-light,software-1x-dark,... \
//! ATOMOS_REFERENCE_FACES=<root the image's font packages are unpacked in> \
//! cargo test --locked --no-fail-fast -p <each crate that tests with the harness> --tests
//! ```

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io;
use std::path::{Component, Path, PathBuf};

use atomos_display_scale::Scale;
use gtk::prelude::*;
use gtk::{gdk, gio, glib, gsk};

/// The variable that names the directory a run records its views in.
pub const DIRECTORY: &str = "ATOMOS_REFERENCES";

/// The variable that names the run's [`Variant`], or several separated by
/// commas.
pub const VARIANT: &str = "ATOMOS_REFERENCE_VARIANT";

/// The variable that names the run that records: a name of its own, which
/// each view's layout says, so that the judge counts the views this run
/// recorded and no earlier run's ([`judged`]).
pub const RUN: &str = "ATOMOS_REFERENCE_RUN";

/// The variable that names the root the image's faces are read under:
/// `/` where the machine has the image's font packages installed, or a
/// directory they were unpacked into.
pub const FACES_ROOT: &str = "ATOMOS_REFERENCE_FACES";

/// The faces the desktop images ship, each below the root it is read
/// under: `fonts-cantarell` 0.303.1-4's one variable face and
/// `fonts-dejavu-core` 2.37-8's four, the font packages
/// `atomos_modules::desktop::PACKAGES` names, as Debian installs them.
pub const SESSION_FACES: [&str; 5] = [
    "usr/share/fonts/opentype/cantarell/Cantarell-VF.otf",
    "usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
    "usr/share/fonts/truetype/dejavu/DejaVuSerif-Bold.ttf",
];

/// The rules of the machine's fontconfig the session reads: Debian's own,
/// which `fontconfig-config` and the font packages link there, as in the
/// image.
pub const FONT_RULES: &str = "/etc/fonts/conf.d";

/// The directory of the machine's settings schemas, whose vendors'
/// overrides (`*.gschema.override`) change the defaults GTK reads.
pub const SCHEMAS: &str = "/usr/share/glib-2.0/schemas";

/// libadwaita's stylesheets, as its resources name them: `base.css`, with
/// the named colours of `defaults-light.css` or `defaults-dark.css`. Its
/// high-contrast sheet is not among them: atomos has no high contrast
/// (Nick, 2026-12-26 16:38).
pub const STYLESHEETS: [&str; 3] = [
    "/org/gnome/Adwaita/styles/base.css",
    "/org/gnome/Adwaita/styles/defaults-light.css",
    "/org/gnome/Adwaita/styles/defaults-dark.css",
];

/// The style classes of libadwaita's the apps use (the UI library's
/// inventory, §1.2, and its requirement 57), whose rules the record
/// extracts: `dimmed` beside `dim-label`, which libadwaita 1.7 keeps as its
/// older name.
pub const STYLE_CLASSES: [&str; 19] = [
    "flat",
    "suggested-action",
    "destructive-action",
    "circular",
    "pill",
    "card",
    "boxed-list",
    "osd",
    "numeric",
    "dim-label",
    "dimmed",
    "heading",
    "caption",
    "title-1",
    "title-2",
    "title-3",
    "title-4",
    "navigation-sidebar",
    "accent",
];

/// The accent colours of libadwaita 1.7, in its order.
const ACCENTS: [adw::AccentColor; 9] = [
    adw::AccentColor::Blue,
    adw::AccentColor::Teal,
    adw::AccentColor::Green,
    adw::AccentColor::Yellow,
    adw::AccentColor::Orange,
    adw::AccentColor::Red,
    adw::AccentColor::Pink,
    adw::AccentColor::Purple,
    adw::AccentColor::Slate,
];

/// The most widgets the focus walk visits before it says the walk had no
/// end.
const FOCUS_BOUND: usize = 4096;

/// The renderer GTK draws with on the processor, which a record of the GPU
/// class refuses.
const CAIRO: &str = "GskCairoRenderer";

/// What draws: the class of machine whose look is recorded. GTK chooses
/// its renderer for the surface in both, as the session leaves it to
/// (R20.1): its GL renderer where GL draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renderer {
    /// A machine without a GPU: GL on Mesa's software rasteriser
    /// (llvmpipe), as each app of every QEMU machine draws (Q-655).
    Software,
    /// A machine with a GPU: GL on the GPU's own driver.
    Gpu,
}

/// Scale 2, two device pixels a logical pixel each way: with `Scale::ONE`,
/// a scale the look's references are recorded at, in the desktop's one type
/// of a scale (`atomos_display_scale::Scale`, decision 0341).
pub const TWO: Scale = match Scale::from_120ths(240) {
    Some(scale) => scale,
    None => panic!("240 120ths is a scale"),
};

/// The person's appearance: a colour scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// The light colour scheme.
    Light,
    /// The dark colour scheme.
    Dark,
}

impl Style {
    /// Its name in a variant's.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// The colour scheme a person who chose it has in
    /// `org.gnome.desktop.interface`'s `color-scheme`: the desktop's
    /// default, which is light, or dark.
    #[must_use]
    pub const fn colour_scheme(self) -> &'static str {
        match self {
            Self::Light => "default",
            Self::Dark => "prefer-dark",
        }
    }
}

/// What a run records: a renderer's class, a scale and a style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Variant {
    /// The renderer.
    pub renderer: Renderer,
    /// The scale.
    pub scale: Scale,
    /// The style.
    pub style: Style,
}

impl Variant {
    /// Every variant: each class at both scales in each style.
    pub const ALL: [Self; 8] = {
        let renderers = [Renderer::Software, Renderer::Gpu];
        let scales = [Scale::ONE, TWO];
        let styles = [Style::Light, Style::Dark];
        let mut all = [Self {
            renderer: Renderer::Software,
            scale: Scale::ONE,
            style: Style::Light,
        }; 8];
        let mut index = 0;
        while index < 8 {
            all[index] = Self {
                renderer: renderers[index / 4],
                scale: scales[index / 2 % 2],
                style: styles[index % 2],
            };
            index += 1;
        }
        all
    };

    /// Its name, `<class>-<scale>x-<style>`: `software-1x-light`.
    #[must_use]
    pub fn name(self) -> String {
        let class = match self.renderer {
            Renderer::Software => "software",
            Renderer::Gpu => "gpu",
        };
        format!("{class}-{}x-{}", self.scale.integer(), self.style.word())
    }

    /// The variant `name` names, if one does.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|variant| variant.name() == name)
    }
}

/// How the display draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Profile {
    /// As a test draws: one family, unhinted, GTK's built-in settings,
    /// Cairo, at scale one (the display's own).
    Tests,
    /// As the person's session draws, in a variant, its faces read under
    /// a root.
    Session {
        /// The variant.
        variant: Variant,
        /// The root of [`SESSION_FACES`].
        faces: PathBuf,
    },
}

atomos_error::error! {
    /// What went wrong recording.
    #[derive(Debug)]
    pub enum Error {
        /// [`VARIANT`] names no variant.
        #[error(
            "{VARIANT} names {0:?}, which is no variant: software or gpu, 1x or 2x, light or dark, as software-1x-light"
        )]
        Unnamed(String),
        /// [`DIRECTORY`] is set and [`VARIANT`] or [`RUN`] is not, or several
        /// variants are named without a directory.
        #[error("{DIRECTORY}, {VARIANT} and {RUN} are asked for together, and one is missing")]
        Unvaried,
        /// A widget's picture was drawn in a process [`VARIANT`] names several
        /// variants for: only a target outside the harness is run so, and the
        /// harness draws each variant in a process of its own.
        #[error(
            "a widget's picture was drawn where {VARIANT} names several variants: run the target under the harness, which draws each variant in a process of its own"
        )]
        Undivided,
        /// A face of the image's is not under the root it is read under.
        #[error(
            "the image's face {0} is missing: install its package, or name the root it was unpacked into in {FACES_ROOT}", .0.display()
        )]
        Face(PathBuf),
        /// The machine has no fontconfig rules where Debian keeps them.
        #[error("the machine has no font rules at {FONT_RULES}: install fontconfig-config")]
        Rules,
        /// A reference's path is not below a crate's `tests/golden`.
        #[error("{0} is no golden of a crate's tests/golden: its view has no name", .0.display())]
        Unplaced(PathBuf),
        /// A view was drawn by GTK's Cairo renderer, which draws no app of the
        /// session (R20.1).
        #[error(
            "the view of {0} was drawn by {CAIRO}, which draws no app of the session: GTK found no GL to draw with", .0.display()
        )]
        Cairo(PathBuf),
        /// A schema of the desktop's settings is not installed.
        #[error("the desktop's schema {0} is not installed: install gsettings-desktop-schemas")]
        Schema(&'static str),
        /// A setting could not be set.
        #[error("{0} could not be set")]
        Unset(&'static str, #[source] glib::BoolError),
        /// A file of the record could not be written.
        #[error("{0} could not be written", .0.display())]
        Unwritten(PathBuf, #[source] io::Error),
        /// A stylesheet is not among libadwaita's resources.
        #[error("libadwaita's resources hold no {0}")]
        Stylesheet(&'static str, #[source] glib::Error),
        /// A file or directory could not be read.
        #[error("{0} could not be read", .0.display())]
        Unread(PathBuf, #[source] io::Error),
    }
}

/// Where a run records, and in which variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// The directory of the record.
    pub directory: PathBuf,
    /// The variant.
    pub variant: Variant,
    /// The run's name ([`RUN`]).
    pub run: String,
}

impl Capture {
    /// The capture this process's environment asks for, if it asks for
    /// one: [`DIRECTORY`], a single [`VARIANT`] and the [`RUN`].
    ///
    /// # Errors
    ///
    /// When [`VARIANT`] names no variant, or one of the three is missing.
    pub fn asked() -> Result<Option<Self>, Error> {
        asked_of(
            std::env::var_os(DIRECTORY).filter(|directory| !directory.is_empty()),
            std::env::var(VARIANT).ok(),
            run(),
        )
    }

    /// The directory of the variant's views.
    #[must_use]
    pub fn views(&self) -> PathBuf {
        self.directory.join(self.variant.name())
    }

    /// Records the view `reference` names: `drawn`, the picture of
    /// `widget` where the harness drew it, and `tree` where a tree was
    /// held; the view's directory made afresh, so that no file of an
    /// earlier recording stays beside them, and its layout headed by the
    /// run's name.
    ///
    /// # Errors
    ///
    /// When the reference names no view, the view was drawn by GTK's Cairo
    /// renderer, or a file cannot be written.
    pub fn view(&self, seen: &Seen<'_>, reference: &Path) -> Result<PathBuf, Error> {
        let name = view_name(reference).ok_or_else(|| Error::Unplaced(reference.to_owned()))?;
        let directory = self.views().join(&name);
        let layout = seen.layout.map_or_else(|| laid_out(seen), str::to_owned);
        if layout
            .lines()
            .any(|line| line == format!("renderer\t{CAIRO}"))
        {
            return Err(Error::Cairo(reference.to_owned()));
        }
        if directory.exists() {
            std::fs::remove_dir_all(&directory).map_err(unwritten(&directory))?;
        }
        if let Some(drawn) = seen.drawn {
            written(&directory.join("picture.png"), &drawn.save_to_png_bytes())?;
        }
        if let Some(tree) = seen.tree {
            written(&directory.join("tree.txt"), tree.as_bytes())?;
        }
        let layout = format!("run\t{}\n{layout}", self.run);
        written(&directory.join("layout.tsv"), layout.as_bytes())?;
        // The session's facts are those of a process the harness drew a
        // widget in, never those of a target outside it that took a screen.
        if (seen.widget.is_some() || seen.layout.is_some()) && !WRITTEN.get() {
            self.stylesheets()?;
            written_once(&self.views().join("session.tsv"), session().as_bytes())?;
            WRITTEN.set(true);
        }
        Ok(directory)
    }

    /// Writes libadwaita's stylesheets into the record, and the rules of
    /// each of [`STYLE_CLASSES`] in them.
    ///
    /// # Errors
    ///
    /// When a stylesheet is not among the resources, or cannot be written.
    pub fn stylesheets(&self) -> Result<(), Error> {
        let directory = self.directory.join(format!(
            "libadwaita-{}.{}.{}",
            adw::major_version(),
            adw::minor_version(),
            adw::micro_version()
        ));
        let mut classes = String::from("# sheet\tclass\trule\n");
        for sheet in STYLESHEETS {
            let flags = gio::ResourceLookupFlags::NONE;
            let bytes = gio::resources_lookup_data(sheet, flags).map_err(unlisted(sheet))?;
            let name = sheet.rsplit('/').next().unwrap_or(sheet);
            written_once(&directory.join(name), &bytes)?;
            let text = String::from_utf8_lossy(&bytes);
            let rules = rules(&text);
            for class in STYLE_CLASSES {
                for rule in rules.iter().filter(|rule| names_class(rule, class)) {
                    let _ = writeln!(classes, "{name}\t{class}\t{}", one_line(rule));
                }
            }
        }
        written_once(&directory.join("classes.tsv"), classes.as_bytes())?;
        written_once(&directory.join("accents.tsv"), accents().as_bytes())
    }
}

/// The accent colours a person may choose, as libadwaita computes them
/// rather than reads them from a stylesheet: each one's background colour
/// and its standalone colour on light and on dark, in CSS's notation.
fn accents() -> String {
    let mut accents =
        String::from("# accent\tbackground\tstandalone on light\tstandalone on dark\n");
    for accent in ACCENTS {
        let _ = writeln!(
            accents,
            "{accent:?}\t{}\t{}\t{}",
            accent.to_rgba(),
            accent.to_standalone_rgba(false),
            accent.to_standalone_rgba(true)
        );
    }
    accents
}

/// What a comparison saw: the widget the harness drew or read the tree
/// from, where it did, the picture, where one was drawn, the tree, where
/// one was held, and the layout as it was when the picture was drawn.
#[derive(Debug, Clone, Copy)]
pub struct Seen<'a> {
    /// The widget.
    pub widget: Option<&'a gtk::Widget>,
    /// The picture.
    pub drawn: Option<&'a gdk::Texture>,
    /// The tree.
    pub tree: Option<&'a str>,
    /// Why no picture was drawn of the widget, where none was.
    pub undrawn: Option<&'a str>,
    /// The layout laid out as the picture was drawn: a test may draw
    /// several pictures before it compares one, or close the window first.
    pub layout: Option<&'a str>,
    /// The type of the renderer that drew the picture, where the harness
    /// drew it: not always the window's (`crate::picture::renderer`).
    pub renderer: Option<&'a str>,
}

/// A picture the harness drew in a capture, of what, and the layout as it
/// was then.
struct Drawing {
    /// The picture, held by the test until it compares it.
    texture: glib::WeakRef<gdk::Texture>,
    /// The widget drawn.
    widget: glib::WeakRef<gtk::Widget>,
    /// Its layout as it was drawn.
    layout: String,
}

/// A tree the harness read in a capture, and the picture of its widget
/// drawn as it was read, or why none was.
struct Telling {
    /// The tree as it was read.
    tree: String,
    /// The widget it was read from.
    widget: glib::WeakRef<gtk::Widget>,
    /// The widget's picture, or why none was drawn.
    drawn: Result<gdk::Texture, String>,
}

/// The most trees a capture keeps to find the one a comparison holds:
/// a test compares a tree soon after it reads it.
const TELLINGS: usize = 16;

thread_local! {
    /// The pictures drawn in a capture whose test still holds them.
    static DRAWN: RefCell<Vec<Drawing>> = const { RefCell::new(Vec::new()) };
    /// The trees read in a capture, the latest last.
    static TOLD: RefCell<Vec<Telling>> = const { RefCell::new(Vec::new()) };
    /// Whether this process has written libadwaita's stylesheets and the
    /// session's facts: once a process, as they are no view's.
    static WRITTEN: Cell<bool> = const { Cell::new(false) };
}

/// Whether the environment asks for a record.
fn capturing() -> bool {
    std::env::var_os(DIRECTORY).is_some_and(|directory| !directory.is_empty())
}

/// Notes, in a capture, that `texture` is the picture of `widget` (in
/// [`crate::picture::rendered`]) that `renderer` drew, and its layout as it
/// is now.
pub(crate) fn drawn(widget: &gtk::Widget, texture: &gdk::Texture, renderer: &gsk::Renderer) {
    if !capturing() {
        return;
    }
    let layout = laid_out(&Seen {
        widget: Some(widget),
        drawn: Some(texture),
        tree: None,
        undrawn: None,
        layout: None,
        renderer: Some(renderer.type_().name()),
    });
    DRAWN.with_borrow_mut(|drawn| {
        drawn.retain(|drawing| drawing.texture.upgrade().is_some());
        drawn.push(Drawing {
            texture: texture.downgrade(),
            widget: widget.downgrade(),
            layout,
        });
    });
}

/// Notes, in a capture, that `tree` was read from `root` (in
/// [`crate::accessibility::tree`]), and draws its widget as it is now.
pub(crate) fn told(root: &gtk::Accessible, tree: &str) {
    let Some(widget) = root.downcast_ref::<gtk::Widget>().filter(|_| capturing()) else {
        return;
    };
    let drawn = crate::picture::rendered(widget).map_err(|error| atomos_error::said(&error));
    TOLD.with_borrow_mut(|told| {
        if told.len() == TELLINGS {
            told.remove(0);
        }
        told.push(Telling {
            tree: tree.to_owned(),
            widget: widget.downgrade(),
            drawn,
        });
    });
}

/// The widget `texture` was drawn of in this capture, where it still
/// lives, and its layout then.
fn drawing_of(texture: &gdk::Texture) -> Option<(Option<gtk::Widget>, String)> {
    DRAWN.with_borrow(|drawn| {
        drawn
            .iter()
            .rev()
            .find(|drawing| drawing.texture.upgrade().as_ref() == Some(texture))
            .map(|drawing| (drawing.widget.upgrade(), drawing.layout.clone()))
    })
}

/// Records the view of a picture compared with `reference`, where the
/// environment asks for a record: `drawn`, of the widget the harness drew
/// it of, with its layout as it was drawn, or as it is where the harness
/// did not draw it -- a compositor's screen a test read back
/// ([`picture_captures`]). Whether it was recorded, and so is not judged.
///
/// # Errors
///
/// When the capture is asked for wrongly, or the view cannot be recorded.
pub(crate) fn picture(drawn: &gdk::Texture, reference: &Path) -> Result<bool, Error> {
    let drawing = drawing_of(drawn);
    let directory = std::env::var_os(DIRECTORY).filter(|directory| !directory.is_empty());
    let variant = std::env::var(VARIANT).ok();
    let captures = picture_captures(directory, variant, run(), drawing.is_some())?;
    let seen = Seen {
        widget: drawing.as_ref().and_then(|(widget, _)| widget.as_ref()),
        drawn: Some(drawn),
        tree: None,
        undrawn: None,
        layout: drawing.as_ref().map(|(_, layout)| layout.as_str()),
        renderer: None,
    };
    for capture in &captures {
        capture.view(&seen, reference)?;
    }
    Ok(!captures.is_empty())
}

/// The captures a picture is recorded in: the one the environment asks
/// for, or -- a picture no widget of the harness drew, which no variant
/// changes, taken by a target outside the harness, whose run names every
/// variant at once -- each variant named.
///
/// # Errors
///
/// When the capture is asked for wrongly: several variants named for a
/// widget's picture among them.
fn picture_captures(
    directory: Option<std::ffi::OsString>,
    variant: Option<String>,
    run: Option<String>,
    of_widget: bool,
) -> Result<Vec<Capture>, Error> {
    match (several_of(directory.is_some(), variant.clone())?, directory) {
        (Some(_), Some(_)) if of_widget => Err(Error::Undivided),
        (Some(variants), Some(directory)) => {
            let directory = PathBuf::from(directory);
            let run = run.ok_or(Error::Unvaried)?;
            Ok(variants
                .into_iter()
                .map(|variant| Capture {
                    directory: directory.clone(),
                    variant,
                    run: run.clone(),
                })
                .collect())
        }
        (_, directory) => Ok(asked_of(directory, variant, run)?.into_iter().collect()),
    }
}

/// Records the view of a tree held to `golden`: the tree, and the picture
/// of the widget it was read from as it was read, or why none could be
/// drawn. The tree read is the latest whose text is the one held, or the
/// latest of all where a test changed the text it holds (a directory's
/// place written as a word).
///
/// # Errors
///
/// When the view cannot be recorded.
pub(crate) fn tree(capture: &Capture, tree: &str, golden: &Path) -> Result<(), Error> {
    let telling = TOLD.with_borrow(|told| {
        told.iter()
            .rev()
            .find(|telling| telling.tree == tree)
            .or_else(|| told.last())
            .map(|telling| (telling.widget.upgrade(), telling.drawn.clone()))
    });
    let (widget, drawn) = telling.unwrap_or((None, Err(NO_TREE.to_owned())));
    let layout = drawn.as_ref().ok().and_then(drawing_of);
    let seen = Seen {
        widget: widget.as_ref(),
        drawn: drawn.as_ref().ok(),
        tree: Some(tree),
        undrawn: drawn.as_ref().err().map(String::as_str),
        layout: layout.as_ref().map(|(_, layout)| layout.as_str()),
        renderer: None,
    };
    capture.view(&seen, golden).map(drop)
}

/// Why a tree's view has no picture where no tree of a widget was read.
const NO_TREE: &str = "no tree of a widget was read";

/// The schema of the desktop's interface settings, whose colour scheme a
/// person chooses.
const INTERFACE: &str = "org.gnome.desktop.interface";

/// Sets the appearance the capture this process's environment asks for
/// as a person's settings say it -- the colour scheme, which libadwaita
/// follows -- where one is asked for: before libadwaita starts, and again
/// before each test, so that a test that changed or reset it leaves the
/// next one in the variant's.
///
/// # Errors
///
/// When the capture is asked for wrongly, the schema is not installed, or
/// the setting cannot be set.
pub fn appearance() -> Result<(), Error> {
    match Capture::asked()? {
        Some(capture) => appear(capture.variant.style),
        None => Ok(()),
    }
}

/// Sets `style`'s colour scheme in the desktop's settings.
fn appear(style: Style) -> Result<(), Error> {
    gio::SettingsSchemaSource::default()
        .and_then(|source| source.lookup(INTERFACE, true))
        .ok_or(Error::Schema(INTERFACE))?;
    gio::Settings::new(INTERFACE)
        .set_string("color-scheme", style.colour_scheme())
        .map_err(unset("color-scheme"))
}

/// The run's name the environment gives ([`RUN`]), where it gives one.
fn run() -> Option<String> {
    std::env::var(RUN).ok().filter(|run| !run.is_empty())
}

/// The capture asked for by a record's directory, a variant's name and the
/// run's.
fn asked_of(
    directory: Option<std::ffi::OsString>,
    variant: Option<String>,
    run: Option<String>,
) -> Result<Option<Capture>, Error> {
    let Some(directory) = directory else {
        return Ok(None);
    };
    let name = variant.ok_or(Error::Unvaried)?;
    let run = run.ok_or(Error::Unvaried)?;
    let variant = Variant::named(&name).ok_or(Error::Unnamed(name))?;
    Ok(Some(Capture {
        directory: PathBuf::from(directory),
        variant,
        run,
    }))
}

/// The variants a run's environment names in [`VARIANT`] where it names
/// more than one, separated by commas, beside a [`DIRECTORY`]: a run of
/// every target in each, side by side.
///
/// # Errors
///
/// When a name names no variant, or several are named without a
/// directory.
pub fn several() -> Result<Option<Vec<Variant>>, Error> {
    several_of(
        std::env::var_os(DIRECTORY).is_some_and(|directory| !directory.is_empty()),
        std::env::var(VARIANT).ok(),
    )
}

/// The variants `names` names, where it names more than one, and a
/// directory is named beside them.
fn several_of(directory: bool, names: Option<String>) -> Result<Option<Vec<Variant>>, Error> {
    let Some(names) = names.filter(|names| names.contains(',')) else {
        return Ok(None);
    };
    if !directory {
        return Err(Error::Unvaried);
    }
    names
        .split(',')
        .map(|name| Variant::named(name).ok_or_else(|| Error::Unnamed(name.to_owned())))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The session's profile the environment asks for, read in the harness's
/// own process: its variant, and the root of its faces, `/` unless
/// [`FACES_ROOT`] names another.
///
/// # Errors
///
/// When the capture is asked for wrongly, or the root of the faces cannot
/// be made whole.
pub fn profile() -> Result<Profile, Error> {
    let Some(capture) = Capture::asked()? else {
        return Ok(Profile::Tests);
    };
    let root = std::env::var_os(FACES_ROOT)
        .filter(|root| !root.is_empty())
        .map_or_else(|| PathBuf::from("/"), PathBuf::from);
    // A root named relative to the harness's directory is made whole:
    // fontconfig matches the faces' paths it accepts against the whole
    // paths it reads, and would accept none.
    let faces = std::path::absolute(&root).map_err(unread(&root))?;
    Ok(Profile::Session {
        variant: capture.variant,
        faces,
    })
}

/// Writes `bytes` to `path`, its directory made first.
fn written(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    made_beneath(path)?;
    std::fs::write(path, bytes).map_err(unwritten(path))
}

/// Makes the directory `path` is to be written in.
fn made_beneath(path: &Path) -> Result<(), Error> {
    path.parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .map_err(unwritten(path))
}

/// The error of a file or directory of the record that cannot be written.
fn unwritten(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |error| Error::Unwritten(path.to_owned(), error)
}

/// The error of a file or directory that cannot be read.
fn unread(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |error| Error::Unread(path.to_owned(), error)
}

/// The error of a stylesheet libadwaita's resources do not hold.
fn unlisted(sheet: &'static str) -> impl FnOnce(glib::Error) -> Error {
    move |error| Error::Stylesheet(sheet, error)
}

/// The error of a setting that cannot be set.
fn unset(key: &'static str) -> impl FnOnce(glib::BoolError) -> Error {
    move |error| Error::Unset(key, error)
}

/// Writes `bytes` to `path` where no process of the run has: a file every
/// target's process would write the same, the first one's kept, so that
/// none is ever read half written by another.
fn written_once(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    made_beneath(path)?;
    match std::fs::File::create_new(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        created => {
            let mut file = created.map_err(unwritten(path))?;
            io::Write::write_all(&mut file, bytes).map_err(unwritten(path))
        }
    }
}

/// The name of the view a golden holds, `<crate>/<path below its
/// tests/golden>`, or none where the path is not below a crate's
/// `tests/golden`.
#[must_use]
pub fn view_name(reference: &Path) -> Option<PathBuf> {
    let parts: Vec<Component<'_>> = reference.components().collect();
    let at = parts.windows(2).rposition(|pair| {
        pair[0] == Component::Normal("tests".as_ref())
            && pair[1] == Component::Normal("golden".as_ref())
    })?;
    let Component::Normal(package) = *parts.get(at.checked_sub(1)?)? else {
        return None;
    };
    let below: PathBuf = parts[at + 2..].iter().collect();
    if below.as_os_str().is_empty() || below.components().any(|part| part == Component::ParentDir) {
        return None;
    }
    Some(Path::new(package).join(below))
}

/// The facts of the session a process drew with, the same for each of its
/// views: the faces with their sizes, the font rules, the vendors'
/// overrides of the settings' defaults.
fn session() -> String {
    let mut facts = String::new();
    let fonts = std::env::var_os("FONTCONFIG_FILE")
        .and_then(|file| std::fs::read_to_string(file).ok())
        .unwrap_or_default();
    for line in fonts.lines().filter(|line| line.contains("<glob>")) {
        for face in line
            .split("<glob>")
            .skip(1)
            .filter_map(|glob| glob.split('<').next())
            // A face is a path: the rejection of every other face, `*`,
            // is none.
            .filter(|glob| glob.starts_with('/'))
        {
            let size = std::fs::metadata(face).map_or(0, |metadata| metadata.len());
            let _ = writeln!(facts, "face\t{face}\t{size}");
        }
    }
    for (kind, directory, ending) in [
        ("rule", FONT_RULES, ".conf"),
        ("override", SCHEMAS, ".override"),
    ] {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(ending))
            .collect();
        names.sort();
        for name in names {
            let _ = writeln!(facts, "{kind}\t{name}");
        }
    }
    facts
}

/// The layout of what a comparison saw: a header of what drew it and, for
/// a widget the harness drew, the window's smallest size, the focus walk's
/// order, and a line for each shown accessible under the widget; for a
/// picture of no widget, its source.
fn laid_out(seen: &Seen<'_>) -> String {
    let mut layout = String::new();
    // A compositor's screen may be taken where GTK never started.
    if gtk::is_initialized_main_thread() {
        let _ = writeln!(
            layout,
            "gtk\t{}.{}.{}",
            gtk::major_version(),
            gtk::minor_version(),
            gtk::micro_version()
        );
        let _ = writeln!(
            layout,
            "libadwaita\t{}.{}.{}",
            adw::major_version(),
            adw::minor_version(),
            adw::micro_version()
        );
    }
    let window = seen
        .widget
        .and_then(gtk::Widget::root)
        .and_then(|root| root.downcast::<gtk::Window>().ok());
    match (seen.drawn, seen.undrawn) {
        (Some(drawn), _) => {
            let _ = writeln!(layout, "picture\t{}\t{}", drawn.width(), drawn.height());
        }
        (None, said) => {
            let _ = writeln!(layout, "picture\tnone\t{}", said.unwrap_or_default());
        }
    }
    let (Some(widget), Some(window)) = (seen.widget, window) else {
        let _ = writeln!(layout, "source\tno widget of a window the harness drew");
        return layout;
    };
    let drawing = window.renderer().map(|renderer| renderer.type_().name());
    let nodes = render_nodes(Path::new(DESCRIPTORS), Path::new(DEVICES));
    layout.push_str(&renderers(seen.renderer, drawing, &nodes));
    let _ = writeln!(layout, "scale\t{}", widget.scale_factor());
    // The monitor GTK draws for: its size in pixels and in millimetres,
    // from which GTK's automatic font rendering takes the resolution.
    let monitor = window
        .surface()
        .and_then(|surface| widget.display().monitor_at_surface(&surface))
        .map_or("none".to_owned(), |monitor| {
            let geometry = monitor.geometry();
            format!(
                "{}x{}\t{}x{} mm\tscale {}",
                geometry.width(),
                geometry.height(),
                monitor.width_mm(),
                monitor.height_mm(),
                monitor.scale()
            )
        });
    let _ = writeln!(layout, "monitor\t{monitor}");
    // What GTK draws text by, as its settings say for the display.
    let settings = gtk::Settings::for_display(&widget.display());
    let _ = writeln!(
        layout,
        "font\t{}\t{:?}\thinting {}\t{}\tantialias {}\t{}\tdpi {}\tmetrics {}",
        settings.gtk_font_name().unwrap_or_default(),
        settings.gtk_font_rendering(),
        settings.gtk_xft_hinting(),
        settings.gtk_xft_hintstyle().unwrap_or_default(),
        settings.gtk_xft_antialias(),
        settings.gtk_xft_rgba().unwrap_or_default(),
        settings.gtk_xft_dpi(),
        settings.is_gtk_hint_font_metrics()
    );
    // High contrast is no variant of atomos's look (Nick, 2026-12-26
    // 16:38): it is said so that a view its own test drew in high contrast
    // can be recognised.
    let styles = adw::StyleManager::default();
    let _ = writeln!(
        layout,
        "style\tdark {}\taccent {:?}\thigh-contrast {}",
        styles.is_dark(),
        styles.accent_color(),
        styles.is_high_contrast()
    );
    let (minimum_width, ..) = window.measure(gtk::Orientation::Horizontal, -1);
    let (minimum_height, ..) = window.measure(gtk::Orientation::Vertical, minimum_width);
    let _ = writeln!(layout, "minimum\t{minimum_width}\t{minimum_height}");
    let mut nodes: Vec<gtk::Accessible> = Vec::new();
    let mut lines = String::new();
    crate::accessibility::walk(widget.upcast_ref(), 0, &mut |accessible, depth| {
        let _ = writeln!(
            lines,
            "node\t{}\t{depth}\t{}",
            nodes.len(),
            node(accessible, widget)
        );
        nodes.push(accessible.clone());
    });
    for (step, focused) in focus_walk(&window).iter().enumerate() {
        let index = nodes
            .iter()
            .position(|node| node == focused.upcast_ref::<gtk::Accessible>())
            .map_or_else(|| "outside".to_owned(), |index| index.to_string());
        let _ = writeln!(layout, "focus\t{step}\t{index}\t{}", focused.type_().name());
    }
    layout.push_str(&lines);
    layout
}

/// The lines of what drew a picture: the renderer that drew it, the
/// renderer that draws its window, which is not always the same, and the
/// render nodes this process holds open (`none` for either renderer the
/// harness does not know).
fn renderers(drawer: Option<&str>, window: Option<&str>, nodes: &str) -> String {
    format!(
        "renderer\t{}\nwindow renderer\t{}\nrender nodes\t{nodes}\n",
        drawer.unwrap_or("none"),
        window.unwrap_or("none")
    )
}

/// Where a process's open files are named, each a link to what it opened.
const DESCRIPTORS: &str = "/proc/self/fd";

/// Where the kernel names its render nodes and the GPUs they belong to.
const DEVICES: &str = "/sys/class/drm";

/// Where the kernel's render nodes lie.
const RENDER_NODES: &str = "/dev/dri";

/// The render nodes the files under `descriptors` hold open, each with the
/// kernel driver of its GPU as `devices` names it, `unknown` where it names
/// none -- or `none`. The fact that tells a GPU's picture from a processor's
/// where GTK's renderer for a GPU draws: Mesa holds a node of the GPU it
/// draws on, and none where it draws in the processor (llvmpipe) for want
/// of one. GTK tells no program its GL renderer's name, and reading it
/// from GL takes code this crate forbids (`unsafe`).
fn render_nodes(descriptors: &Path, devices: &Path) -> String {
    let nodes: BTreeSet<String> = std::fs::read_dir(descriptors)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| std::fs::read_link(entry.path()).ok())
        .filter_map(|target| {
            let node = target.strip_prefix(RENDER_NODES).ok()?;
            let driver = std::fs::read_link(devices.join(node).join("device/driver")).ok();
            let driver = driver.as_deref().and_then(Path::file_name);
            let driver = driver.map_or(Cow::Borrowed("unknown"), OsStr::to_string_lossy);
            Some(format!("{} {driver}", node.display()))
        })
        .collect();
    if nodes.is_empty() {
        return "none".to_owned();
    }
    nodes.into_iter().collect::<Vec<_>>().join(", ")
}

/// An accessible's line: role, type, the widget's name in its interface
/// definition and its style classes, its bounds (`f`, a widget's in
/// floating point relative to `origin`; `i-parent`, another accessible's
/// whole pixels relative to its parent; `-` where GTK has none), whether it
/// takes the focus, and the text it shows.
fn node(accessible: &gtk::Accessible, origin: &gtk::Widget) -> String {
    let mut line = format!(
        "{:?}\t{}",
        accessible.accessible_role(),
        accessible.type_().name()
    );
    if let Some(widget) = accessible.downcast_ref::<gtk::Widget>() {
        let id = widget.buildable_id().map_or_else(String::new, String::from);
        let classes: Vec<String> = widget
            .css_classes()
            .iter()
            .map(ToString::to_string)
            .collect();
        let bounds = widget
            .compute_bounds(origin)
            .map_or("-\t-\t-\t-\t-".to_owned(), |bounds| {
                format!(
                    "f\t{}\t{}\t{}\t{}",
                    bounds.x(),
                    bounds.y(),
                    bounds.width(),
                    bounds.height()
                )
            });
        let focusable = if widget.is_focusable() && widget.can_focus() {
            "focusable"
        } else {
            "-"
        };
        let _ = write!(line, "\t{id}\t{}\t{bounds}\t{focusable}", classes.join("."));
        if let Some(text) = crate::accessibility::text_of(widget) {
            let _ = write!(line, "\t\"{}\"", text.escape_default());
        }
    } else {
        let bounds = accessible
            .bounds()
            .map_or("-\t-\t-\t-\t-".to_owned(), |(x, y, width, height)| {
                format!("i-parent\t{x}\t{y}\t{width}\t{height}")
            });
        let _ = write!(line, "\t\t\t{bounds}\t-");
    }
    line
}

/// The widgets the keyboard's Tab walks the focus through in `window`,
/// from the first, once round. What the walk would change is held still
/// and put back: an entry selects its text on the focus only where GTK's
/// setting says so, which is off during the walk; every scrolled view's
/// position is put back, as are the focus and whether it is shown.
fn focus_walk(window: &gtk::Window) -> Vec<gtk::Widget> {
    let settings = gtk::prelude::WidgetExt::settings(window);
    let selecting = settings.is_gtk_entry_select_on_focus();
    settings.set_gtk_entry_select_on_focus(false);
    let scrolled = positions(window.upcast_ref());
    let (before, shown) = (
        GtkWindowExt::focus(window),
        window.property::<bool>("focus-visible"),
    );
    GtkWindowExt::set_focus(window, None::<&gtk::Widget>);
    let mut walked: Vec<gtk::Widget> = Vec::new();
    while walked.len() < FOCUS_BOUND && window.child_focus(gtk::DirectionType::TabForward) {
        match GtkWindowExt::focus(window) {
            Some(focused) if !walked.contains(&focused) => walked.push(focused),
            _ => break,
        }
    }
    GtkWindowExt::set_focus(window, before.as_ref());
    window.set_focus_visible(shown);
    for (adjustment, value) in scrolled {
        adjustment.set_value(value);
    }
    settings.set_gtk_entry_select_on_focus(selecting);
    walked
}

/// Every scrolled view's adjustments under `widget`, each with its value.
fn positions(widget: &gtk::Widget) -> Vec<(gtk::Adjustment, f64)> {
    let mut found = Vec::new();
    if let Some(scrollable) = widget.dynamic_cast_ref::<gtk::Scrollable>() {
        for adjustment in [scrollable.hadjustment(), scrollable.vadjustment()]
            .into_iter()
            .flatten()
        {
            let value = adjustment.value();
            found.push((adjustment, value));
        }
    }
    let mut child = widget.first_child();
    while let Some(current) = child {
        found.extend(positions(&current));
        child = current.next_sibling();
    }
    found
}

/// The top-level rules of a stylesheet, each whole from its selector to
/// its closing brace, an at-rule's block with what it holds; comments
/// left out, and braces inside strings and comments not counted.
#[must_use]
pub fn rules(sheet: &str) -> Vec<String> {
    let mut rules = Vec::new();
    let mut current = String::new();
    let mut depth = 0_usize;
    let mut characters = sheet.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '/' if characters.peek() == Some(&'*') => {
                characters.next();
                let mut last = '\0';
                for inside in characters.by_ref() {
                    if last == '*' && inside == '/' {
                        break;
                    }
                    last = inside;
                }
            }
            '"' | '\'' => {
                current.push(character);
                let mut escaped = false;
                for inside in characters.by_ref() {
                    current.push(inside);
                    if escaped {
                        escaped = false;
                    } else if inside == '\\' {
                        escaped = true;
                    } else if inside == character {
                        break;
                    }
                }
            }
            '{' => {
                depth += 1;
                current.push(character);
            }
            '}' => {
                current.push(character);
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    rules.push(current.trim().to_owned());
                    current.clear();
                }
            }
            ';' if depth == 0 => {
                // A statement at-rule, `@import ...;`, is a rule of its own.
                current.push(character);
                rules.push(current.trim().to_owned());
                current.clear();
            }
            _ => current.push(character),
        }
    }
    rules.retain(|rule| !rule.is_empty());
    rules
}

/// Whether a rule's selector names the style class `class` as a whole
/// class -- `.flat`, not `.flatter` -- or, for an at-rule's block, a
/// selector of a rule inside it; what a declaration holds (`url(x.flat)`)
/// is no selector.
#[must_use]
pub fn names_class(rule: &str, class: &str) -> bool {
    selectors(rule)
        .iter()
        .any(|selector| selector_names_class(selector, class))
}

/// The selectors of a rule: the text before its block, or, for an
/// at-rule with a block, those of the rules inside it.
fn selectors(rule: &str) -> Vec<String> {
    let Some(open) = rule.find('{') else {
        return Vec::new();
    };
    if rule.starts_with('@') {
        let inside = rule[open + 1..]
            .strip_suffix('}')
            .unwrap_or(&rule[open + 1..]);
        rules(inside)
            .iter()
            .flat_map(|inner| selectors(inner))
            .collect()
    } else {
        vec![rule[..open].to_owned()]
    }
}

/// Whether `selector` names `class` as a whole class, outside a negation:
/// `button:not(.flat)` selects what is not flat, and is no rule of it.
fn selector_names_class(selector: &str, class: &str) -> bool {
    let selector = &unnegated(selector);
    let wanted = format!(".{class}");
    selector.match_indices(&wanted).any(|(at, _)| {
        !selector[at + wanted.len()..]
            .chars()
            .next()
            .is_some_and(|next| next.is_ascii_alphanumeric() || next == '-' || next == '_')
    })
}

/// `selector` without its negations, each `:not(...)` taken out whole with
/// the parentheses inside it.
fn unnegated(selector: &str) -> String {
    let mut kept = String::new();
    let mut rest = selector;
    while let Some(at) = rest.find(":not(") {
        kept.push_str(&rest[..at]);
        let mut depth = 0_usize;
        let mut end = rest.len();
        for (offset, character) in rest[at..].char_indices() {
            match character {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = at + offset + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &rest[end..];
    }
    kept.push_str(rest);
    kept
}

/// A rule on one line: its whitespace runs, line ends among them, as one
/// space.
fn one_line(rule: &str) -> String {
    rule.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The views the window tests reach: every golden picture and tree of
/// every crate under `crates` that the harness tests -- a crate that
/// depends on it, not the harness's own -- each named as
/// [`view_name`] names it.
///
/// # Errors
///
/// When a directory cannot be read.
pub fn reached(crates: &Path) -> Result<BTreeSet<PathBuf>, Error> {
    let mut views = BTreeSet::new();
    for entry in listed(crates)? {
        let manifest = entry.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&manifest).map_err(unread(&manifest))?;
        let tested = text
            .lines()
            .any(|line| line.trim_start().starts_with("atomos-desktop-testkit"));
        let golden = entry.join("tests/golden");
        if tested && golden.is_dir() {
            goldens(&golden, &mut views)?;
        }
    }
    Ok(views)
}

/// The entries of `directory`, sorted.
fn listed(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut entries = std::fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()
        })
        .map_err(unread(directory))?;
    entries.sort();
    Ok(entries)
}

/// Adds every picture (`.png`) and tree (`.txt`) under `directory` to
/// `views`.
fn goldens(directory: &Path, views: &mut BTreeSet<PathBuf>) -> Result<(), Error> {
    for path in listed(directory)? {
        if path.is_dir() {
            goldens(&path, views)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "png" || extension == "txt")
        {
            views.extend(view_name(&path));
        }
    }
    Ok(())
}

/// The views a variant's directory of a record holds: each directory with
/// a `layout.tsv`, named below the variant's -- those the run `run`
/// recorded, and those an earlier run left.
///
/// # Errors
///
/// When a directory or a layout cannot be read.
pub fn recorded(views: &Path, run: &str) -> Result<Recorded, Error> {
    let mut found = Recorded::default();
    let heading = format!("run\t{run}");
    let mut pending = vec![views.to_owned()];
    while let Some(directory) = pending.pop() {
        for path in listed(&directory)? {
            if path.is_dir() {
                let layout = path.join("layout.tsv");
                if layout.is_file() {
                    let read = std::fs::read_to_string(&layout).map_err(unread(&layout))?;
                    let name = path.strip_prefix(views).unwrap_or(&path).to_owned();
                    let this = read.lines().next() == Some(heading.as_str());
                    if this {
                        &mut found.this
                    } else {
                        &mut found.earlier
                    }
                    .insert(name);
                }
                pending.push(path);
            }
        }
    }
    Ok(found)
}

/// The views a variant's directory holds, by the run that recorded them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recorded {
    /// The views the run judged recorded.
    pub this: BTreeSet<PathBuf>,
    /// The views an earlier run recorded and this one did not again.
    pub earlier: BTreeSet<PathBuf>,
}

/// A variant's record held to the views the window tests reach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The variant.
    pub variant: Variant,
    /// How many views the window tests reach.
    pub reached: usize,
    /// How many views the record holds.
    pub recorded: usize,
    /// The views reached and not recorded.
    pub lacking: Vec<PathBuf>,
    /// The views recorded that no golden names.
    pub unreached: Vec<PathBuf>,
    /// The views an earlier run left, which this run did not record.
    pub earlier: Vec<PathBuf>,
}

impl Judgement {
    /// Whether the run's record holds every view reached, and no other,
    /// and no earlier run's view stands among them.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.lacking.is_empty()
            && self.unreached.is_empty()
            && self.earlier.is_empty()
            && self.reached == self.recorded
    }
}

/// Holds each variant of `variants` the run `run` recorded in `record` to
/// the views of the crates under `crates`.
///
/// # Errors
///
/// When a directory or a layout cannot be read.
pub fn judged(
    record: &Path,
    crates: &Path,
    variants: &[Variant],
    run: &str,
) -> Result<Vec<Judgement>, Error> {
    let reached = reached(crates)?;
    variants
        .iter()
        .map(|&variant| {
            let views = record.join(variant.name());
            let recorded = if views.is_dir() {
                recorded(&views, run)?
            } else {
                Recorded::default()
            };
            Ok(Judgement {
                variant,
                reached: reached.len(),
                recorded: recorded.this.len(),
                lacking: reached.difference(&recorded.this).cloned().collect(),
                unreached: recorded.this.difference(&reached).cloned().collect(),
                earlier: recorded.earlier.into_iter().collect(),
            })
        })
        .collect()
}

/// The fontconfig configuration of the session's profile: Debian's rules
/// ([`FONT_RULES`]), the image's faces under `root` and no other, and
/// fontconfig's cache in `cache`.
///
/// # Errors
///
/// When a face of [`SESSION_FACES`] is not under `root`, or the machine
/// has no font rules.
pub fn session_fonts(root: &Path, cache: &Path) -> Result<String, Error> {
    session_fonts_under(root, cache, Path::new(FONT_RULES))
}

/// [`session_fonts`] with the rules at `rules`.
fn session_fonts_under(root: &Path, cache: &Path, rules: &Path) -> Result<String, Error> {
    if !rules.is_dir() {
        return Err(Error::Rules);
    }
    let mut directories = BTreeSet::new();
    let mut accepted = String::new();
    for face in SESSION_FACES {
        let path = root.join(face);
        if !path.is_file() {
            return Err(Error::Face(path));
        }
        directories.extend(path.parent().map(Path::to_owned));
        let _ = write!(accepted, "<glob>{}</glob>", path.display());
    }
    let mut dirs = String::new();
    for directory in directories {
        let _ = writeln!(dirs, "  <dir>{}</dir>", directory.display());
    }
    Ok(format!(
        r#"<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
{dirs}  <cachedir>{cache}</cachedir>
  <include>{rules}</include>
  <selectfont>
    <rejectfont><glob>*</glob></rejectfont>
    <acceptfont>{accepted}</acceptfont>
  </selectfont>
</fontconfig>
"#,
        cache = cache.display(),
        rules = rules.display()
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use gtk::{gio, glib};
    use proptest::prelude::*;

    use super::{
        Capture, Error, Renderer, SESSION_FACES, Scale, Seen, Style, TWO, Variant, asked_of,
        judged, laid_out, names_class, one_line, picture_captures, reached, render_nodes,
        renderers, rules, session_fonts, session_fonts_under, several_of, unlisted, unnegated,
        unset, view_name, written,
    };

    #[test]
    fn every_variant_has_a_name_of_its_own_that_names_it_again() {
        let names: BTreeSet<String> = Variant::ALL.iter().map(|variant| variant.name()).collect();
        assert_eq!(names.len(), 8);
        for variant in Variant::ALL {
            assert_eq!(Variant::named(&variant.name()), Some(variant));
        }
        assert_eq!(
            Variant::ALL[0].name(),
            "software-1x-light",
            "the first is the software class at scale one, light"
        );
        assert_eq!(Variant::ALL[7].name(), "gpu-2x-dark");
        assert_eq!(Variant::named("software-3x-light"), None);
        // atomos has no high contrast (Nick, 2026-12-26 16:38).
        assert_eq!(Variant::named("software-1x-high-contrast"), None);
    }

    #[test]
    fn a_style_is_the_scheme_a_person_chooses() {
        assert_eq!(
            [Style::Light, Style::Dark].map(Style::colour_scheme),
            ["default", "prefer-dark"]
        );
    }

    #[test]
    fn a_capture_is_asked_by_a_record_and_a_variant() {
        let run = || Some("r1".to_owned());
        assert_eq!(
            asked_of(None, Some("software-1x-dark".into()), run()).ok(),
            Some(None)
        );
        let asked = asked_of(Some("/r".into()), Some("software-2x-dark".into()), run())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            asked,
            Some(Capture {
                directory: PathBuf::from("/r"),
                variant: Variant {
                    renderer: Renderer::Software,
                    scale: TWO,
                    style: Style::Dark
                },
                run: "r1".to_owned(),
            })
        );
        assert_eq!(
            asked.map(|capture| capture.views()),
            Some(PathBuf::from("/r/software-2x-dark"))
        );
        assert!(matches!(
            asked_of(Some("/r".into()), None, run()),
            Err(Error::Unvaried)
        ));
        // A record asked for by no run's name: its views could not be told
        // from an earlier run's.
        assert!(matches!(
            asked_of(Some("/r".into()), Some("software-2x-dark".into()), None),
            Err(Error::Unvaried)
        ));
        assert!(matches!(
            asked_of(Some("/r".into()), Some("pastel".into()), run()),
            Err(Error::Unnamed(name)) if name == "pastel"
        ));
    }

    #[test]
    fn several_variants_are_named_by_commas() {
        assert_eq!(several_of(true, None).ok(), Some(None));
        assert_eq!(
            several_of(true, Some("gpu-1x-dark".into())).ok(),
            Some(None)
        );
        // Several without a directory to record in are no run of the
        // references.
        assert!(matches!(
            several_of(false, Some("software-1x-light,gpu-2x-dark".into())),
            Err(Error::Unvaried)
        ));
        assert_eq!(
            several_of(true, Some("software-1x-light,gpu-2x-dark".into())).ok(),
            Some(Some(vec![
                Variant::ALL[0],
                Variant {
                    renderer: Renderer::Gpu,
                    scale: TWO,
                    style: Style::Dark
                }
            ]))
        );
        assert!(matches!(
            several_of(true, Some("software-1x-light,".into())),
            Err(Error::Unnamed(name)) if name.is_empty()
        ));
    }

    #[test]
    fn a_view_taken_where_gtk_never_started_is_laid_out_by_its_source_alone() {
        let seen = Seen {
            widget: None,
            drawn: None,
            tree: None,
            undrawn: Some("no picture"),
            layout: None,
            renderer: None,
        };
        assert_eq!(
            laid_out(&seen),
            "picture\tnone\tno picture\nsource\tno widget of a window the harness drew\n"
        );
    }

    #[test]
    fn what_cannot_be_written_set_or_found_is_said_by_its_name() {
        let record =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let file = record.path().join("file");
        std::fs::write(&file, "").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // A file stands where the directory would be made.
        let beneath = file.join("view").join("layout.tsv");
        assert!(matches!(
            written(&beneath, b""),
            Err(Error::Unwritten(path, _)) if path == beneath
        ));
        assert!(matches!(
            unlisted("/x.css")(glib::Error::new(gio::ResourceError::NotFound, "none")),
            Error::Stylesheet("/x.css", _)
        ));
        assert!(matches!(
            unset("color-scheme")(glib::BoolError::new("refused", file!(), "test", line!())),
            Error::Unset("color-scheme", _)
        ));
    }

    #[test]
    fn a_view_recorded_again_leaves_nothing_of_the_first() {
        let record =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let capture = Capture {
            directory: record.path().to_owned(),
            variant: Variant::ALL[0],
            run: "r1".to_owned(),
        };
        let golden = Path::new("/w/kit/tests/golden/main/window.png");
        let seen = Seen {
            widget: None,
            drawn: None,
            tree: None,
            undrawn: Some("not drawn"),
            layout: None,
            renderer: None,
        };
        let directory = capture
            .view(&seen, golden)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        std::fs::write(directory.join("tree.txt"), "earlier")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let again = capture
            .view(&seen, golden)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(again, directory);
        assert!(!directory.join("tree.txt").exists());
        // Its layout headed by the run that recorded it.
        let layout = std::fs::read_to_string(directory.join("layout.tsv"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            layout.starts_with("run\tr1\npicture\tnone\tnot drawn\n"),
            "{layout}"
        );
    }

    #[test]
    fn a_picture_names_the_renderer_that_drew_it_beside_its_window_s() {
        assert_eq!(
            renderers(Some("GskCairoRenderer"), Some("GskGLRenderer"), "none"),
            "renderer\tGskCairoRenderer\nwindow renderer\tGskGLRenderer\nrender nodes\tnone\n"
        );
        assert_eq!(
            renderers(None, None, "renderD128 i915"),
            "renderer\tnone\nwindow renderer\tnone\nrender nodes\trenderD128 i915\n"
        );
    }

    #[test]
    fn the_render_nodes_held_open_are_named_with_their_gpu_s_driver() {
        #[expect(
            clippy::needless_pass_by_value,
            reason = "`unwrap_or_else` hands the error over by value"
        )]
        fn said<T>(error: std::io::Error) -> T {
            panic!("{}", atomos_error::said(&error))
        }
        let root = tempfile::tempdir().unwrap_or_else(said);
        let descriptors = root.path().join("fd");
        let devices = root.path().join("drm");
        std::fs::create_dir_all(devices.join("renderD128/device")).unwrap_or_else(said);
        std::fs::create_dir_all(&descriptors).unwrap_or_else(said);
        // None held, or none to be read: none.
        assert_eq!(render_nodes(&descriptors, &devices), "none");
        assert_eq!(render_nodes(&root.path().join("gone"), &devices), "none");
        let link = |target: &str, name: &str| {
            std::os::unix::fs::symlink(target, descriptors.join(name)).unwrap_or_else(said);
        };
        std::os::unix::fs::symlink(
            "../../../bus/pci/drivers/i915",
            devices.join("renderD128/device/driver"),
        )
        .unwrap_or_else(said);
        link("/dev/null", "0");
        link("/dev/dri/renderD128", "3");
        link("/dev/dri/renderD128", "4");
        link("/dev/dri/card1", "5");
        // A file that is no link is no open file.
        std::fs::write(descriptors.join("6"), "").unwrap_or_else(said);
        assert_eq!(
            render_nodes(&descriptors, &devices),
            "card1 unknown, renderD128 i915"
        );
    }

    #[test]
    fn a_view_drawn_by_cairo_is_refused_in_either_class() {
        let record =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let golden = Path::new("/w/kit/tests/golden/main/window.png");
        let seen = Seen {
            widget: None,
            drawn: None,
            tree: None,
            undrawn: None,
            layout: Some("renderer\tGskCairoRenderer\n"),
            renderer: None,
        };
        // A machine without a GPU draws its apps with GL as well: on Mesa's
        // software rasteriser.
        for renderer in [Renderer::Software, Renderer::Gpu] {
            let variant = Variant {
                renderer,
                scale: Scale::ONE,
                style: Style::Light,
            };
            let capture = Capture {
                directory: record.path().to_owned(),
                variant,
                run: "r1".to_owned(),
            };
            assert!(matches!(
                capture.view(&seen, golden),
                Err(Error::Cairo(path)) if path == golden
            ));
            assert!(!record.path().join(variant.name()).exists());
        }
    }

    #[test]
    fn a_screen_is_recorded_in_each_variant_named_and_a_widget_s_picture_in_one() {
        let both = || Some("software-1x-light,gpu-2x-dark".to_owned());
        let record = || Some(std::ffi::OsString::from("/r"));
        let run = || Some("r1".to_owned());
        let captured = |variant: Variant| Capture {
            directory: PathBuf::from("/r"),
            variant,
            run: "r1".to_owned(),
        };
        let dark = Variant {
            renderer: Renderer::Gpu,
            scale: TWO,
            style: Style::Dark,
        };
        // A screen no variant changes, taken outside the harness.
        assert_eq!(
            picture_captures(record(), both(), run(), false).ok(),
            Some(vec![captured(Variant::ALL[0]), captured(dark)])
        );
        assert!(matches!(
            picture_captures(record(), both(), None, false),
            Err(Error::Unvaried)
        ));
        // A widget's picture is drawn in one variant alone.
        assert!(matches!(
            picture_captures(record(), both(), run(), true),
            Err(Error::Undivided)
        ));
        assert_eq!(
            picture_captures(record(), Some("gpu-2x-dark".into()), run(), true).ok(),
            Some(vec![captured(dark)])
        );
        assert_eq!(
            picture_captures(record(), Some("gpu-2x-dark".into()), run(), false).ok(),
            Some(vec![captured(dark)])
        );
        // No record asked for, nothing recorded.
        assert_eq!(
            picture_captures(None, None, None, false).ok(),
            Some(Vec::new())
        );
        assert!(matches!(
            picture_captures(None, both(), run(), false),
            Err(Error::Unvaried)
        ));
    }

    #[test]
    fn a_view_is_named_by_its_crate_and_its_path_below_the_goldens() {
        assert_eq!(
            view_name(Path::new(
                "/w/crates/atomos-calculator/tests/golden/basic/window.png"
            )),
            Some(PathBuf::from("atomos-calculator/basic/window.png"))
        );
        assert_eq!(
            view_name(Path::new("atomos-files/tests/golden/tree.txt")),
            Some(PathBuf::from("atomos-files/tree.txt"))
        );
        for unplaced in [
            "/w/crates/atomos-files/tests/window.png",
            "tests/golden/window.png",
            "/tests/golden/window.png",
            "/w/x/tests/golden",
            "/w/x/tests/golden/../y.png",
        ] {
            assert_eq!(view_name(Path::new(unplaced)), None, "{unplaced}");
        }
    }

    #[test]
    fn a_stylesheet_is_cut_into_its_rules() {
        let sheet = "/* a { } */\n@import url(\"x{.css\");\n.flat { color: red; }\n\
                     button.flat:hover, .flatter { content: \"}\"; }\n\
                     @media (prefers-contrast: more) { .flat { border: 1px; } }\n";
        assert_eq!(
            rules(sheet),
            [
                "@import url(\"x{.css\");",
                ".flat { color: red; }",
                "button.flat:hover, .flatter { content: \"}\"; }",
                "@media (prefers-contrast: more) { .flat { border: 1px; } }",
            ]
        );
        let found: Vec<bool> = rules(sheet)
            .iter()
            .map(|rule| names_class(rule, "flat"))
            .collect();
        assert_eq!(found, [false, true, true, true]);
        assert!(!names_class(".flatter { }", "flat"));
        // A negation selects what is not of the class.
        assert!(!names_class("button:not(.flat):not(.raised) { }", "flat"));
        assert!(names_class("button:not(:not(.pill)).flat { }", "flat"));
        assert!(!names_class("button:not(.flat { }", "flat"));
        assert_eq!(unnegated("a:not(b:not(c)).d:not(e)"), "a.d");
        assert!(!names_class("a { background: url(x.flat); }", "flat"));
        assert_eq!(one_line(".a {\n  color: red;\n}"), ".a { color: red; }");
        // A quote escaped in a string ends neither the string nor the rule.
        assert_eq!(
            rules(r#".e { content: "\"}"; } .f { }"#),
            [r#".e { content: "\"}"; }"#, ".f { }"]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn rules_joined_are_cut_back_into_the_same_rules(
            rules_written in proptest::collection::vec(
                ("[a-z.-]{1,12}", "[a-z: ;0-9]{0,20}"), 0..8)
        ) {
            let written: Vec<String> = rules_written
                .iter()
                .map(|(selector, body)| format!(".{selector} {{{body}}}"))
                .collect();
            let cut = rules(&written.join("\n"));
            let expected: Vec<String> = written.iter().map(|rule| rule.trim().to_owned()).collect();
            prop_assert_eq!(cut, expected);
        }
    }

    #[test]
    fn the_session_s_fonts_are_the_image_s_faces_under_debian_s_rules() {
        let root =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(matches!(
            session_fonts(root.path(), Path::new("/c")),
            Err(Error::Face(path)) if path == root.path().join(SESSION_FACES[0])
        ));
        assert!(matches!(
            session_fonts_under(root.path(), Path::new("/c"), &root.path().join("conf.d")),
            Err(Error::Rules)
        ));
        for face in SESSION_FACES {
            let path = root.path().join(face);
            std::fs::create_dir_all(path.parent().unwrap_or_else(|| panic!("a parent")))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(&path, b"")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        let written = session_fonts(root.path(), Path::new("/c"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let root = root.path().display();
        assert!(written.contains(&format!(
            "  <dir>{root}/usr/share/fonts/opentype/cantarell</dir>\n  <dir>{root}/usr/share/fonts/truetype/dejavu</dir>\n"
        )));
        assert!(written.contains("<cachedir>/c</cachedir>"));
        assert!(written.contains("<include>/etc/fonts/conf.d</include>"));
        assert!(written.contains(&format!(
            "<acceptfont><glob>{root}/usr/share/fonts/opentype/cantarell/Cantarell-VF.otf</glob><glob>{root}/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf</glob>"
        )));
        assert!(written.contains("<rejectfont><glob>*</glob></rejectfont>"));
    }

    /// A tree of crates: `kit` tested by the harness with a picture and a
    /// tree, `model` not tested by it.
    fn crates() -> tempfile::TempDir {
        let crates =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let put = |path: &str, text: &str| {
            let path = crates.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap_or_else(|| panic!("a parent")))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(path, text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        put(
            "kit/Cargo.toml",
            "[dev-dependencies]\natomos-desktop-testkit = { workspace = true }\n",
        );
        put("kit/tests/golden/main/window.png", "");
        put("kit/tests/golden/main/tree.txt", "");
        put("kit/tests/golden/main/notes.md", "");
        put("model/Cargo.toml", "[dependencies]\n");
        put("model/tests/golden/a.png", "");
        put("lone/tests/golden/b.png", "");
        crates
    }

    #[test]
    fn the_views_reached_are_the_goldens_of_the_crates_the_harness_tests() {
        let crates = crates();
        // A directory without a manifest is no crate.
        let reached =
            reached(crates.path()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            reached.into_iter().collect::<Vec<_>>(),
            [
                PathBuf::from("kit/main/tree.txt"),
                PathBuf::from("kit/main/window.png")
            ]
        );
        assert!(matches!(
            reached_of_nothing(),
            Err(Error::Unread(path, _)) if path == Path::new("/nonexistent-atomos-crates")
        ));
    }

    fn reached_of_nothing() -> Result<BTreeSet<PathBuf>, Error> {
        reached(Path::new("/nonexistent-atomos-crates"))
    }

    #[test]
    fn a_record_lacking_a_view_the_window_tests_reach_is_not_whole() {
        let crates = crates();
        let record =
            tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let variant = Variant::ALL[0];
        let view_of = |name: &str, run: &str| {
            let directory = record.path().join(variant.name()).join(name);
            std::fs::create_dir_all(&directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(directory.join("layout.tsv"), format!("run\t{run}\n"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        };
        let view = |name: &str| view_of(name, "r1");
        view("kit/main/window.png");
        let judged = |variants: &[Variant]| {
            judged(record.path(), crates.path(), variants, "r1")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let [lacking] = judged(&[variant])
            .try_into()
            .unwrap_or_else(|_| panic!("one"));
        assert!(!lacking.whole());
        assert_eq!((lacking.reached, lacking.recorded), (2, 1));
        assert_eq!(lacking.lacking, [PathBuf::from("kit/main/tree.txt")]);
        view("kit/main/tree.txt");
        let [whole] = judged(&[variant])
            .try_into()
            .unwrap_or_else(|_| panic!("one"));
        assert!(whole.whole(), "{whole:?}");
        // A view an earlier run left is not counted as this run's: a run
        // that recorded no view of its own is no whole record.
        let [earlier] = super::judged(record.path(), crates.path(), &[variant], "r2")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .try_into()
            .unwrap_or_else(|_| panic!("one"));
        assert_eq!((earlier.recorded, earlier.lacking.len()), (0, 2));
        assert_eq!(earlier.earlier.len(), 2);
        assert!(!earlier.whole());
        // Nor one left beside this run's views.
        view_of("kit/main/window.png", "r0");
        let [beside] = judged(&[variant])
            .try_into()
            .unwrap_or_else(|_| panic!("one"));
        assert_eq!(beside.earlier, [PathBuf::from("kit/main/window.png")]);
        assert!(!beside.whole());
        view("kit/main/window.png");
        // A view no golden names is counted, and keeps the record from
        // being whole.
        view("kit/gone/window.png");
        let [over] = judged(&[variant])
            .try_into()
            .unwrap_or_else(|_| panic!("one"));
        assert_eq!(over.unreached, [PathBuf::from("kit/gone/window.png")]);
        assert!(!over.whole());
        // A variant not recorded lacks every view.
        let [absent] = judged(&[Variant::ALL[1]])
            .try_into()
            .unwrap_or_else(|_| panic!("one"));
        assert_eq!((absent.reached, absent.recorded), (2, 0));
    }
}
