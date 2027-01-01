// SPDX-License-Identifier: Apache-2.0

//! The book: `manual/book.toml` loaded, the pages read and checked, the
//! generated reference put in its place, and the HTML written -- by mdBook
//! as a library, with nothing run beside it (§3).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use mdbook_driver::MDBook;
use mdbook_driver::book::{Book, Chapter};
use mdbook_driver::config::{Config, HtmlConfig};
use mdbook_preprocessor::{Preprocessor, PreprocessorContext};
use serde::de::IgnoredAny;

use super::{
    Error, cards, commands, configuration, diagrams, directives, pages, pictures, read, structure,
    terminology, terms, transcripts, warned, write,
};

/// The chapter the command reference is put under, one page a command.
const COMMANDS: &str = "reference/commands.md";

/// The chapter the glossary's entries are put into.
const GLOSSARY: &str = "reference/glossary.md";

/// The chapter the configuration reference is put under.
const CONFIGURATION: &str = "reference/configuration.md";

/// The chapter that ends with what each part of a machine adds to what
/// its image needs, as `docs/requirements.md` does.
const REQUIREMENTS: &str = "overview/requirements.md";

/// The page "Hardware for atomos", which ends with the hardware's rules as
/// their table says them ([`atomos_config::requirements::judged_beyond`]).
const HARDWARE: &str = "overview/hardware.md";

/// What the preprocessor found and did, for the build to say.
#[derive(Debug, Default)]
struct Found {
    /// Every page that breaks a rule, a line each.
    faults: Vec<String>,
    /// The pages read from `src/`.
    written: usize,
    /// The pages generated.
    generated: usize,
    /// The pictures made, which the build writes beside the pages.
    pictures: BTreeMap<String, pictures::Picture>,
}

/// atomos's preprocessor: every page's diagrams, pictures and cards drawn
/// in, its front matter read, held to its type's shape and taken out; the
/// generated reference put in; and every page's transcripts, the generated
/// pages' too, shown as the terminal showed them.
struct Atomos {
    /// The manual's root, where `listings/`, `diagrams/`, the pictures'
    /// list and the terminology are.
    root: PathBuf,
    /// The workspace, where the tests keep the reference pictures the
    /// manual's pictures are.
    workspace: PathBuf,
    /// Where `ci/manual-diagrams.sh` rendered the diagrams.
    rendered: PathBuf,
    /// What it found, read again after the build.
    found: Rc<RefCell<Found>>,
}

impl Preprocessor for Atomos {
    fn name(&self) -> &'static str {
        "atomos"
    }

    fn run(
        &self,
        context: &PreprocessorContext,
        mut book: Book,
    ) -> mdbook_driver::errors::Result<Book> {
        let terms = terms(&self.root)?;
        let pages_in = context.root.join(&context.config.book.src);
        let sources = diagrams::sources(&self.root)?;
        let mut found = self.found.borrow_mut();
        // The options mdBook's renderer reads the pages with; `config`
        // refused a table it cannot read before the build began.
        let html = warned::html(&context.config).unwrap_or_else(|why| {
            found.faults.push(why);
            HtmlConfig::default()
        });
        let grammar = atomos_cli::command_line::command();
        let commands = commands::named(&grammar);
        let mut used = BTreeSet::new();
        let (pictures, faults) = pictures::made(&self.root, &self.workspace, false);
        found.faults.extend(faults);
        let mut shown = BTreeSet::new();
        let rows = awaitable(&self.workspace).unwrap_or_else(|why| {
            found.faults.push(why);
            crate::site::Roadmap::default()
        });
        let mut tasks = BTreeSet::new();
        book.for_each_chapter_mut(|chapter| {
            // A page written, with its place in the book: a page the build
            // generates has no source, and a draft no place.
            let (Some(source), Some(at)) = (chapter.source_path.clone(), chapter.path.clone())
            else {
                return;
            };
            found.written += 1;
            found.faults.extend(as_written(&pages_in, &source));
            if pages::task(&chapter.content) {
                tasks.insert(at.clone());
            }
            let (drawn, faults) = diagrams::inline(
                &source.display().to_string(),
                &chapter.content,
                (&self.root, &self.rendered),
                &mut used,
            );
            chapter.content = drawn;
            found.faults.extend(faults);
            let (figured, faults) =
                pictures::inline(&source, &chapter.content, &pictures, &mut shown);
            chapter.content = figured;
            found.faults.extend(faults);
            let (carded, faults) = cards::inline(&source, &chapter.content, &rows);
            chapter.content = carded;
            found.faults.extend(faults);
            // What the page of releases says once, held where a page names
            // it (crate::site::checking).
            let (held, faults) = directives::replaced(
                &source.display().to_string(),
                &chapter.content,
                "release",
                &mut BTreeSet::new(),
                |name| crate::site::checking::held(&self.workspace, name),
            );
            chapter.content = held;
            found.faults.extend(faults);
            found.faults.extend(structure::cited(
                &source.display().to_string(),
                &chapter.content,
            ));
            match pages::page(&source, &chapter.content, &self.root, &rows) {
                Ok(page) => chapter.content = page,
                Err(faults) => found.faults.extend(faults),
            }
            let (linked, faults) = commands::linked(&at, &chapter.content, &commands);
            chapter.content = linked;
            found.faults.extend(faults);
            let generated = generated(chapter, &grammar, &terms);
            found.generated += generated.len();
            let (items, faults) = structure::nested(&generated, chapter);
            chapter.sub_items.extend(items);
            found.faults.extend(faults);
        });
        // Every page's transcripts, the generated pages' among them, shown
        // as the terminal showed them, in this one place.
        book.for_each_chapter_mut(|chapter| {
            chapter.content = transcripts::rendered(&chapter.content);
        });
        found.faults.extend(structure::faults(&book));
        found.faults.extend(warned::pages(&book, &html));
        found.faults.extend(structure::unreached(&book, &tasks));
        found.faults.extend(undrawn(&sources, &used));
        found.faults.extend(pictures::unshown(&pictures, &shown));
        found.pictures = pictures;
        if found.faults.is_empty() {
            Ok(book)
        } else {
            Err(Error::Faults(found.faults.clone()).into())
        }
    }
}

/// Each diagram among `sources` that no page drew, as `used` names those
/// pages drew: a fault, as a diagram is drawn for the page that explains it.
fn undrawn<'a>(
    sources: &'a [String],
    used: &'a BTreeSet<String>,
) -> impl Iterator<Item = String> + 'a {
    sources
        .iter()
        .filter(|name| !used.contains(*name))
        .map(|name| {
            format!(
                "{}/{name}.dot: no page shows it; a diagram is drawn for the page that \
                 explains it, or it goes",
                diagrams::SOURCES
            )
        })
}

/// What is generated for `chapter`, by its path: the command reference's
/// pages, from `grammar`, and the configuration's, each beneath it; the
/// glossary of `terms`, and the requirements' and the hardware's tables,
/// written into its text. None for any other chapter.
fn generated(
    chapter: &mut Chapter,
    grammar: &clap::Command,
    terms: &[terminology::Entry],
) -> BTreeMap<String, commands::Generated> {
    match chapter.path.as_deref().and_then(Path::to_str) {
        Some(COMMANDS) => commands::pages(grammar),
        Some(CONFIGURATION) => configuration::pages(),
        Some(GLOSSARY) => {
            chapter.content.push_str(&terminology::glossary(terms));
            BTreeMap::new()
        }
        Some(REQUIREMENTS) => {
            chapter.content.push('\n');
            chapter
                .content
                .push_str(&atomos_config::requirements::documented());
            BTreeMap::new()
        }
        Some(HARDWARE) => {
            chapter.content.push('\n');
            chapter
                .content
                .push_str(&atomos_config::requirements::judged_beyond());
            BTreeMap::new()
        }
        _ => BTreeMap::new(),
    }
}

/// What mdBook would only warn of in the page at `source`, in `pages`, read
/// as it is written: what mdBook included is in the page by the time the
/// preprocessor reads it.
fn as_written(pages: &Path, source: &Path) -> Vec<String> {
    let mut faults: Vec<String> = warned::readme(pages, source).into_iter().collect();
    let written = pages.join(source);
    if let Ok(text) = std::fs::read_to_string(&written) {
        faults.extend(warned::includes(
            &source.display().to_string(),
            &text,
            written.parent().unwrap_or(pages),
        ));
    }
    faults
}

/// The file a build leaves in the directory it built into: what says that
/// the next build may empty it.
pub(super) const MARK: &str = ".atomos-manual-build";

/// The command of `cargo xtask`'s tree that builds the manual, its words
/// after the program's name, which [`MARK`] names.
pub(crate) const BUILT_BY: &[&str] = &["build", "manual"];

/// What [`MARK`] says, to whoever finds it: the command [`BUILT_BY`] names.
fn marked() -> String {
    format!(
        "Built by `cargo xtask {}`: the next build empties this directory and builds the manual \
         into it again.\n",
        BUILT_BY.join(" ")
    )
}

/// The roadmap of `workspace`, whose rows a section of the desktop's
/// chapter may await: empty where the workspace has none, and why where it
/// has one that cannot be read -- not an empty one, under which every
/// awaited row would be said to be missing.
fn awaitable(workspace: &Path) -> Result<crate::site::Roadmap, String> {
    match std::fs::read_to_string(workspace.join(atomos_roadmap::PATH)) {
        Ok(text) => Ok(crate::site::roadmap(&text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(crate::site::Roadmap::default())
        }
        Err(error) => Err(format!(
            "{} could not be read: {}",
            atomos_roadmap::PATH,
            atomos_error::said(&error)
        )),
    }
}

/// The manual built from `root` into `into`: how many pages it has. Its
/// diagrams are drawn as `ci/manual-diagrams.sh` rendered them beneath
/// `target`, and its pictures made from the reference pictures the tests of
/// `workspace` keep, each written beneath `into` as `pictures/<id>.png`.
///
/// `into` is read from the working directory, as every path a person
/// names is; mdBook would read it from the book's root, and empties it
/// before it writes. So it is refused where that would lose anything: in
/// the manual's sources, above them, or a directory that holds files no
/// build of the manual made and that is not within `target`, cargo's
/// target directory, whose contents cargo makes again.
///
/// # Errors
///
/// A page that breaks a rule, every one of them named; a destination that
/// is refused; a `book.toml` that asks for a program to be run; or what
/// mdBook says when it cannot build.
pub(super) fn build(
    root: &Path,
    workspace: &Path,
    into: &Path,
    target: &Path,
) -> Result<usize, Error> {
    let mut config = config(root)?;
    runs_nothing(&config)?;
    let into = destination(root, into, target)?;
    write(&into.join(MARK), marked().as_bytes())?;
    into.clone_into(&mut config.build.build_dir);
    let mut book = MDBook::load_with_config(root, config)
        .map_err(|error| Error::Book(atomos_error::said(error.as_ref())))?;
    let found = Rc::new(RefCell::new(Found::default()));
    book.with_preprocessor(Atomos {
        root: root.to_owned(),
        workspace: workspace.to_owned(),
        rendered: target.join(diagrams::RENDERED),
        found: Rc::clone(&found),
    });
    let built = book.build();
    let found = found.borrow();
    if !found.faults.is_empty() {
        return Err(Error::Faults(found.faults.clone()));
    }
    built.map_err(|error| Error::Book(atomos_error::said(error.as_ref())))?;
    // mdBook emptied the directory before it wrote the pages.
    write(&into.join(MARK), marked().as_bytes())?;
    for (id, picture) in &found.pictures {
        write(
            &into.join(pictures::BUILT).join(format!("{id}.png")),
            &picture.png,
        )?;
    }
    Ok(found.written + found.generated)
}

/// Where the manual of `root` may be built, `into` named: absolute, and
/// neither in the sources nor above them, nor a directory of other files
/// outside `target`.
fn destination(root: &Path, into: &Path, target: &Path) -> Result<PathBuf, Error> {
    let refused = |why| Error::Destination {
        path: into.to_owned(),
        why,
    };
    let (absolute, sources) = (resolved(into)?, resolved(root)?);
    if absolute.starts_with(&sources) {
        return Err(refused(
            "it is in the manual's sources, which a build would empty it of",
        ));
    }
    if sources.starts_with(&absolute) {
        return Err(refused(
            "it holds the manual's sources, which a build would empty",
        ));
    }
    match std::fs::read_dir(&absolute) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(absolute),
        Err(source) => Err(Error::File {
            doing: "listing",
            path: absolute,
            source,
        }),
        Ok(mut entries) => {
            if entries.next().is_none()
                || absolute.join(MARK).is_file()
                || within(&absolute, &resolved(target)?)
            {
                Ok(absolute)
            } else {
                Err(refused(
                    "it holds files no build of the manual made, and a build empties it first",
                ))
            }
        }
    }
}

/// Whether `directory` is within `target`, cargo's target directory, whose
/// contents cargo makes again: below it, never the target directory itself.
/// Both are resolved; a `CACHEDIR.TAG` says nothing here, as cargo writes
/// none into a target directory that was there before it.
fn within(directory: &Path, target: &Path) -> bool {
    directory.ancestors().skip(1).any(|above| above == target)
}

/// `path` as it is on the disk: absolute from the working directory, with
/// its links and `..` resolved as far as it exists, and the rest after it.
fn resolved(path: &Path) -> Result<PathBuf, Error> {
    let absolute = std::path::absolute(path).map_err(|source| Error::File {
        doing: "finding",
        path: path.to_owned(),
        source,
    })?;
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = existing.canonicalize() {
            return Ok(rest.iter().rev().fold(real, |path, name| path.join(name)));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                existing = parent;
            }
            _ => return Ok(absolute),
        }
    }
}

/// The `book.toml` of the book in `root`, read as mdBook reads it: its
/// `[output.html]` table too, and every file of the theme it names that
/// is there, which mdBook would only warn of and build without.
pub(super) fn config(root: &Path) -> Result<Config, Error> {
    let config = read(&root.join("book.toml"))?
        .parse::<Config>()
        .map_err(|error| Error::Book(atomos_error::said(error.as_ref())))?;
    let html = warned::html(&config).map_err(|why| Error::Faults(vec![why]))?;
    super::faults(warned::configured(&html, root))?;
    Ok(config)
}

/// Every way `config` would not show the manual's sidebar as Q-503 decided
/// it, a line each: its chapters' numbers shown, and folded to the parts
/// and their chapters -- which the rules of the sidebar's structure count
/// on, and which nothing else would hold.
pub(super) fn sidebar(config: &Config) -> Vec<String> {
    let html = config.html_config().unwrap_or_default();
    let mut found = Vec::new();
    if html.no_section_label {
        found.push(
            "book.toml: `no-section-label = true` hides the chapters' numbers, which the sidebar \
             shows (Q-503)"
                .to_owned(),
        );
    }
    if !html.fold.enable || html.fold.level != 0 {
        found.push(format!(
            "book.toml: `[output.html.fold]` is `enable = {}`, `level = {}`; the sidebar is \
             folded to the parts and their chapters, `enable = true`, `level = 0` (Q-503)",
            html.fold.enable, html.fold.level
        ));
    }
    found
}

/// Refused: a `book.toml` with a preprocessor or a renderer of its own,
/// which mdBook would start as a program -- the manual is built by this
/// task and the HTML renderer alone (§3).
fn runs_nothing(config: &Config) -> Result<(), Error> {
    let said =
        |error: mdbook_driver::errors::Error| Error::Book(atomos_error::said(error.as_ref()));
    let preprocessors = config
        .preprocessors::<IgnoredAny>()
        .map_err(said)?
        .into_keys();
    let renderers = config
        .outputs::<IgnoredAny>()
        .map_err(said)?
        .into_keys()
        .filter(|name| name != "html");
    let named: Vec<String> = preprocessors
        .map(|name| format!("[preprocessor.{name}]"))
        .chain(renderers.map(|name| format!("[output.{name}]")))
        .collect();
    if named.is_empty() {
        Ok(())
    } else {
        Err(Error::Faults(vec![format!(
            "book.toml: {} would have mdBook run a program; the manual is built by `cargo xtask \
             build manual` alone, with the HTML renderer (§3)",
            named.join(", ")
        )]))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

    use mdbook_driver::book::{Book, BookItem, Chapter, SectionNumber};
    use mdbook_driver::config::Config;
    use mdbook_preprocessor::{Preprocessor as _, PreprocessorContext};

    use super::{Atomos, Error, Found, MARK, awaitable, build, resolved, runs_nothing, sidebar};

    /// A book of its own in a directory of the test's own: `book.toml`,
    /// the terminology and the pages given.
    fn book(toml: &str, pages: &[(&str, &str)]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::write(root.join("book.toml"), toml).expect("written");
        std::fs::write(
            root.join("terminology.yaml"),
            "- term: machine\n  definition: One computer atomos builds an image for.\n",
        )
        .expect("written");
        for (path, text) in pages {
            let at = root.join("src").join(path);
            std::fs::create_dir_all(at.parent().expect("a page's directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
        directory
    }

    /// A directory of the test's own to build into, outside the book.
    fn elsewhere() -> tempfile::TempDir {
        tempfile::tempdir().expect("a directory of the test's own")
    }

    const TOML: &str = "[book]\ntitle = \"A test\"\n[output.html]\n";

    /// A target directory no destination of a test is within.
    fn nowhere() -> &'static Path {
        Path::new("/nowhere-the-test-made")
    }

    #[test]
    fn a_roadmap_that_cannot_be_read_is_said_and_one_that_is_not_there_is_empty() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(
            awaitable(workspace.path()),
            Ok(crate::site::Roadmap::default())
        );
        let path = workspace.path().join(atomos_roadmap::PATH);
        std::fs::create_dir_all(path.parent().expect("the roadmap's directory")).expect("made");
        std::fs::write(&path, "| M1.1 | One | 1 | 50 | here |\n").expect("written");
        let read = awaitable(workspace.path()).expect("the roadmap read");
        assert_eq!(read.done.get("M1.1"), Some(&Some("50".to_owned())));
        // Not UTF-8: a roadmap there that does not read, not an empty one.
        std::fs::write(&path, b"| M1.1 | \xff | 1 | 50 | here |\n").expect("written");
        let why = awaitable(workspace.path()).expect_err("refused");
        assert!(
            why.starts_with("docs/planning/roadmap.md could not be read: "),
            "{why}"
        );
    }

    #[test]
    fn a_diagram_is_drawn_into_the_page_that_shows_it_and_one_no_page_shows_is_refused() {
        let directory = book(
            TOML,
            &[
                ("SUMMARY.md", "# Summary\n\n[The manual](index.md)\n"),
                (
                    "index.md",
                    "---\ntype: overview\n---\n\n# The manual\n\n{{#diagram shown}}\n",
                ),
            ],
        );
        let root = directory.path();
        std::fs::create_dir(root.join("diagrams")).expect("made");
        std::fs::write(root.join("diagrams/shown.dot"), "digraph shown {}\n").expect("written");
        std::fs::write(root.join(super::diagrams::RECIPE), crate::manual::RECIPED)
            .expect("written");
        let out = tempfile::tempdir().expect("a directory of the test's own");
        crate::manual::rendered_for(root, &out.path().join("manual/diagrams"));
        let into = out.path().join("html");
        build(root, root, &into, out.path()).expect("it builds");
        let index = std::fs::read_to_string(into.join("index.html")).expect("built");
        assert!(
            index.contains("<figure class=\"diagram\" id=\"diagram-shown\">"),
            "{index}"
        );
        std::fs::write(root.join("diagrams/unshown.dot"), "digraph unshown {}\n").expect("written");
        crate::manual::rendered_for(root, &out.path().join("manual/diagrams"));
        let Err(Error::Faults(found)) = build(root, root, &into, out.path()) else {
            panic!("refused");
        };
        assert_eq!(
            found,
            [
                "diagrams/unshown.dot: no page shows it; a diagram is drawn for the page that \
              explains it, or it goes"
            ]
        );
    }

    #[test]
    fn a_picture_is_written_beside_the_pages_and_shown_on_its_page_and_the_print_page() {
        let directory = crate::manual::pictured(crate::manual::LISTED);
        let (workspace, root) = (directory.path(), directory.path().join("manual"));
        std::fs::write(root.join("book.toml"), TOML).expect("written");
        std::fs::write(
            root.join("terminology.yaml"),
            "- term: machine\n  definition: One computer atomos builds an image for.\n",
        )
        .expect("written");
        let pages = [
            (
                "SUMMARY.md",
                "# Summary\n\n[The manual](index.md)\n\n- [App](desktop/app.md)\n",
            ),
            (
                "index.md",
                "---\ntype: overview\n---\n\n# The manual\n\n{{#picture desktop}}\n",
            ),
            (
                "desktop/app.md",
                "---\ntype: reference\narea: desktop\noffscreen: [Keys]\n---\n\n# App\n\n\
                 What it does.\n\n{{#picture app-main}}\n\n## Keys\n\nNone.\n",
            ),
        ];
        for (path, text) in pages {
            let at = root.join("src").join(path);
            std::fs::create_dir_all(at.parent().expect("a page's directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
        let out = elsewhere();
        let into = out.path().join("html");
        let Err(Error::Faults(found)) = build(&root, workspace, &into, out.path()) else {
            panic!("refused while its words are not pinned");
        };
        assert_eq!(found.len(), 2, "{found:?}");
        let (pictures, _) = super::pictures::made(&root, workspace, true);
        std::fs::write(
            root.join(super::pictures::LOCK),
            super::pictures::lock(&pictures),
        )
        .expect("pinned");
        assert_eq!(
            build(&root, workspace, &into, out.path()).expect("built"),
            2
        );
        assert_eq!(
            std::fs::read(into.join("pictures/app-main.png")).expect("written"),
            pictures["app-main"].png
        );
        let app = std::fs::read_to_string(into.join("desktop/app.html")).expect("built");
        assert!(app.contains("src=\"../pictures/app-main.png\""), "{app}");
        let print = std::fs::read_to_string(into.join("print.html")).expect("built");
        assert!(
            print.contains("src=\"pictures/app-main.png\""),
            "the print page names it from where it is"
        );
        let (broken, _) = crate::manual::links::broken(
            &crate::manual::contents(crate::manual::tree(&into).expect("read")),
            "/",
        );
        assert_eq!(broken, Vec::<String>::new());
        std::fs::write(
            root.join("src/index.md"),
            "---\ntype: overview\n---\n\n# The manual\n\nNo picture.\n",
        )
        .expect("written");
        let Err(Error::Faults(found)) = build(&root, workspace, &into, out.path()) else {
            panic!("refused");
        };
        assert_eq!(
            found,
            [
                "pictures.yaml: no page shows the picture desktop; a picture is named for the \
                 page that shows it, or it goes"
            ]
        );
    }

    #[test]
    fn a_book_whose_pages_keep_the_rules_builds_with_its_generated_reference() {
        let directory = book(
            TOML,
            &[
                (
                    "SUMMARY.md",
                    "# Summary\n\n[The manual](index.md)\n\n- [Commands](reference/commands.md)\n- \
                     [Glossary](reference/glossary.md)\n- [Configuration](reference/configuration.md)\n\
                     - [Requirements](overview/requirements.md)\n- [Hardware](overview/hardware.md)\n",
                ),
                (
                    "overview/requirements.md",
                    "---\ntype: reference\n---\n\n# Requirements\n\nWhat an image needs.\n",
                ),
                (
                    "overview/hardware.md",
                    "---\ntype: reference\n---\n\n# Hardware\n\nWhat is judged.\n",
                ),
                (
                    "index.md",
                    "---\ntype: overview\n---\n\n# The manual\n\nWhat is in it.\n",
                ),
                (
                    "reference/commands.md",
                    "---\ntype: reference\n---\n\n# Commands\n\nEvery command.\n",
                ),
                (
                    "reference/glossary.md",
                    "---\ntype: reference\n---\n\n# Glossary\n\nEvery term.\n",
                ),
                (
                    "reference/configuration.md",
                    "---\ntype: reference\n---\n\n# Configuration\n\nEvery block.\n",
                ),
            ],
        );
        let out = tempfile::tempdir().expect("a directory of the test's own");
        let into = out.path().join("html");
        let pages =
            build(directory.path(), directory.path(), &into, out.path()).expect("it builds");
        assert!(pages > 5, "the written pages and every command's: {pages}");
        let glossary =
            std::fs::read_to_string(into.join("reference/glossary.html")).expect("built");
        assert!(glossary.contains("One computer atomos builds an image for."));
        assert!(into.join("reference/commands/atomos-build.html").is_file());
        // The requirements' contributors, and the hardware's rules with
        // their sources' words, each on its page.
        let requirements =
            std::fs::read_to_string(into.join("overview/requirements.html")).expect("built");
        assert!(requirements.contains("What each part of a machine needs"));
        let hardware = std::fs::read_to_string(into.join("overview/hardware.html")).expect("built");
        assert!(hardware.contains("CPU is affected and no mitigation in effect"));
        let index = std::fs::read_to_string(into.join("index.html")).expect("built");
        assert!(
            !index.contains("type: overview"),
            "the front matter is taken out"
        );
    }

    /// Verifies: REQ-DOCS-277. Technique: partition. Oracle:
    /// D-20261230-0009 (the owner, 2026-12-30 00:09: no machine has a start
    /// PIN), which replaced D-20261224-0100's PIN, and
    /// D-20261224-0100-2 (the owner, 2026-12-24 01:00: a network that
    /// blocks UDP); the page held against each decision's words -- no start
    /// asks for a PIN and no setting makes it ask, every machine starts by
    /// itself after a power cut and its persons' data stays closed until
    /// each signs in;
    /// servers rely on a locked rack and room and access control; a network
    /// that blocks UDP is reported, with no way round it and no further
    /// protocol in 1.0.
    #[test]
    fn the_hardware_page_says_what_the_owner_decided_of_the_start_physical_security_and_udp() {
        let page = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../manual/src/overview/hardware.md"
        ))
        .expect("the page");
        let said = page
            .replace("**", "")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for decided in [
            "No machine asks for a PIN when it starts, and no setting makes it ask.",
            "After a power cut every machine starts by itself, its vault opened by its TPM, and \
             the data of its persons stays closed until each of them signs in",
            "A server relies on physical security: a locked rack and room, and access control.",
            "On a network that blocks UDP, atomos reports the network by name. There is no way \
             round it, and atomos 1.0 supports no further protocol.",
        ] {
            assert!(said.contains(decided), "{decided}");
        }
    }

    /// What atomos claims against theft, in the words of D-20261230-0028-3
    /// as round 17 corrected them (decision 0258 as amended 2026-12-30): the
    /// claim whole, and no other wall.
    const AGAINST_THEFT: &str = "Against theft atomos claims exactly this. A disk taken out of \
         its machine stays closed to anyone without the project's recovery key, for the \
         machine's data, whose key is escrowed on the ESP, or the person's recovery code, for \
         that person's data; readable on it stay the signed system, with the names and SSH keys \
         of the local persons it carries, the names and sizes of the datasets, and the dataset \
         of sealed records. A whole stolen machine opens what its TPM opens -- the measured \
         start holding out anything changed -- and a person's data stays closed until that \
         person signs in; a reset-and-replay attack on a discrete TPM is not held out. No other \
         wall is claimed.";

    /// The claim's sentence of a whole stolen machine.
    const A_WHOLE_MACHINE: &str = "A whole stolen machine opens what its TPM opens -- the \
         measured start holding out anything changed -- and a person's data stays closed until \
         that person signs in; a reset-and-replay attack on a discrete TPM is not held out.";

    /// The sentence of a session opened at boot, beside the claim
    /// (D-20261230-0028-4; seamsintake K17): there the claim does not hold
    /// for that person's data.
    const OPENED_AT_BOOT: &str = "Where a machine's desktop signs a person in at boot, the \
         claim does not hold for that person's data: whoever starts the stolen machine finds \
         that person's session open, and such a session is a finding on every machine.";

    /// The sentence of a session locked for 24 hours, as what will be, by
    /// its row (D-20261230-0032-2, roadmap M22.16).
    const LOCKED_A_DAY: &str = "Ending a person's session once it has stayed locked for 24 \
         hours, as at logging out, so that the person's keys leave memory while the machine runs \
         on, is planned (roadmap M22.16).";

    /// `text` as a reader reads it: emphasis taken off, every run of white
    /// space one space.
    fn as_read(text: &str) -> String {
        text.replace("**", "")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The pages of the manual that say what atomos claims against a
    /// stolen machine, each by its path below `manual/src`, with what it
    /// holds: encryption at rest the claim whole, as a paragraph of its own
    /// and nothing beside it in that paragraph, and after it the sentence of
    /// a session opened at boot and the session's end after 24 hours locked
    /// as what will be, by its row (M22.16, D-20261230-0032-2); the TPM's
    /// page and trust and keys its sentence of a whole stolen machine and
    /// that of a session opened at boot, with the way to the claim; the
    /// shell the lock before sleep and the session's end by its row; and the
    /// hardware the start that asks for no PIN, with the way to the claim.
    const THEFT_PAGES: [&str; 5] = [
        "foundations/storage/encryption-at-rest.md",
        "foundations/boot/tpm.md",
        "concepts/trust-and-keys.md",
        "desktop/shell.md",
        "overview/hardware.md",
    ];

    /// Why the pages `read` -- each of [`THEFT_PAGES`] with its text --
    /// say more or less than atomos claims against theft, or nothing where
    /// each says it as [`THEFT_PAGES`] has it.
    fn against_theft_said(read: &[(&str, String)]) -> Result<(), String> {
        let claim_link = "says all that atomos claims against theft";
        for (page, text) in read {
            let said = as_read(text);
            let holds: Vec<&str> = match *page {
                "foundations/storage/encryption-at-rest.md" => {
                    let paragraph = text
                        .split("\n\n")
                        .map(as_read)
                        .find(|paragraph| paragraph.starts_with("Against theft atomos claims"));
                    if paragraph.as_deref() != Some(AGAINST_THEFT) {
                        return Err(format!(
                            "{page} says against theft {paragraph:?}, not the claim whole \
                             and alone"
                        ));
                    }
                    vec![OPENED_AT_BOOT, LOCKED_A_DAY]
                }
                "foundations/boot/tpm.md" | "concepts/trust-and-keys.md" => {
                    vec![A_WHOLE_MACHINE, OPENED_AT_BOOT, claim_link]
                }
                "desktop/shell.md" => vec![
                    "the screen locks before the machine sleeps",
                    "Ending your session once it has stayed locked for 24 hours, as at logging \
                     out, so that your keys leave memory while the machine runs on, is planned \
                     (roadmap M22.16).",
                ],
                "overview/hardware.md" => vec![
                    "No machine asks for a PIN when it starts, and no setting makes it ask.",
                    "What atomos claims against a stolen machine, and nothing beyond it, is \
                     said in [Encryption at rest]",
                ],
                other => return Err(format!("{other} is no page that says it")),
            };
            if let Some(missing) = holds.iter().find(|words| !said.contains(*words)) {
                return Err(format!("{page} does not say: {missing}"));
            }
        }
        Ok(())
    }

    /// Verifies: REQ-DOCS-277. Technique: exhaustive, fault-injection.
    /// Oracle: D-20261230-0028-3 (the coordinator, 2026-12-30: against
    /// theft atomos claims exactly this, and says it plainly; no other wall
    /// is claimed), in the words round 17 gave it, with the lock before sleep
    /// (roadmap M22.11) and the end of a session locked for 24 hours as what
    /// will be, by its row (D-20261230-0032-2, roadmap M22.16); D-20261229-1348-3
    /// as amended (no page warns of a part not built). Every page that says it is held
    /// to its words, and its breakers: the claim given a wall more, and the
    /// shell's lock taken back to a laptop left open unlocked, and a session
    /// opened at boot said to keep the claim (D-20261230-0028-4).
    #[test]
    fn every_page_on_a_stolen_machine_says_what_atomos_claims_and_no_wall_beyond() {
        let read: Vec<(&str, String)> = THEFT_PAGES
            .iter()
            .map(|page| {
                let path = format!("{}/../../manual/src/{page}", env!("CARGO_MANIFEST_DIR"));
                (*page, std::fs::read_to_string(&path).expect("the page"))
            })
            .collect();
        assert_eq!(against_theft_said(&read), Ok(()));

        // A wall more, said beside the claim in its paragraph.
        let mut walled = read.clone();
        walled[0].1 = walled[0].1.replace(
            "No other wall is\nclaimed.",
            "A PIN typed at every\nstart keeps a thief out. No other wall is\nclaimed.",
        );
        assert_ne!(walled[0].1, read[0].1, "the claim is there to wall");
        assert!(
            against_theft_said(&walled).is_err_and(|said| said.contains("not the claim whole")),
            "{:?}",
            against_theft_said(&walled)
        );
        // The shell's lock taken back to a laptop that stays unlocked.
        let mut unlocked = read.clone();
        unlocked[3].1 = unlocked[3].1.replace(
            "the screen locks before the\n  machine sleeps",
            "a laptop left open stays\n  unlocked",
        );
        assert_ne!(unlocked[3].1, read[3].1, "the lock is there to take");
        assert!(
            against_theft_said(&unlocked)
                .is_err_and(|said| said.contains("the screen locks before the machine sleeps")),
            "{:?}",
            against_theft_said(&unlocked)
        );
        // A session opened at boot said to keep the claim.
        let mut opened = read.clone();
        opened[1].1 = opened[1]
            .1
            .replace("the claim does not hold for", "the claim holds for");
        assert_ne!(
            opened[1].1, read[1].1,
            "the session at boot is there to say"
        );
        assert!(
            against_theft_said(&opened).is_err_and(|said| said.contains(OPENED_AT_BOOT)),
            "{:?}",
            against_theft_said(&opened)
        );
    }

    #[test]
    fn a_page_that_breaks_a_rule_stops_the_build_naming_it() {
        let directory = book(
            TOML,
            &[
                ("SUMMARY.md", "# Summary\n\n[The manual](index.md)\n"),
                ("index.md", "# No front matter\n"),
            ],
        );
        let refused = build(
            directory.path(),
            directory.path(),
            &elsewhere().path().join("html"),
            nowhere(),
        )
        .expect_err("refused");
        let Error::Faults(faults) = refused else {
            panic!("the page's fault, not {refused:?}");
        };
        assert!(faults[0].starts_with("index.md: "), "{faults:?}");
    }

    /// Verifies: REQ-DOCS-273. Technique: scenario (a whole build of a book
    /// mdBook would only warn of). Oracle: specification -- the build fails,
    /// naming the page and the fault.
    #[test]
    fn what_mdbook_would_only_warn_of_stops_the_build_naming_it() {
        let build_of = |toml: &str, page: &str| {
            let directory = book(
                toml,
                &[
                    ("SUMMARY.md", "# Summary\n\n[The manual](index.md)\n"),
                    ("index.md", page),
                ],
            );
            build(
                directory.path(),
                directory.path(),
                &elsewhere().path().join("html"),
                nowhere(),
            )
        };
        let page = "---\ntype: overview\n---\n\n# The manual\n\nWhat is <span>in it.\n";
        let Err(Error::Faults(faults)) = build_of(TOML, page) else {
            panic!("the page's fault");
        };
        assert_eq!(
            faults,
            [
                "index.md: `<span>` is not closed before the Markdown around it ends; HTML in a \
              page balances"
            ]
        );
        let Err(Error::Faults(faults)) = build_of(
            "[book]\ntitle = \"A test\"\n[output.html]\nno-such-option = true\n",
            page,
        ) else {
            panic!("the table's fault");
        };
        assert_eq!(faults.len(), 1, "{faults:?}");
        assert!(
            faults[0].starts_with("book.toml: mdBook cannot read `[output.html]`: "),
            "{faults:?}"
        );
        // What a page is as written: a README beside an index, an include
        // of a file that includes.
        let overview = "---\ntype: overview\n---\n\n# A part\n\nWhat is in it.\n";
        let directory = book(
            TOML,
            &[
                (
                    "SUMMARY.md",
                    "# Summary\n\n[The manual](index.md)\n\n- [A part](part/README.md)\n",
                ),
                (
                    "index.md",
                    "---\ntype: overview\n---\n\n# The manual\n\n{{#include listing.md}}\n",
                ),
                ("listing.md", "{{#include plain.txt}}\n"),
                ("plain.txt", "plain\n"),
                ("part/README.md", overview),
                ("part/index.md", overview),
            ],
        );
        let Err(Error::Faults(faults)) = build(
            directory.path(),
            directory.path(),
            &elsewhere().path().join("html"),
            nowhere(),
        ) else {
            panic!("the pages' faults");
        };
        for fault in [
            "part/README.md: mdBook makes it the index of its directory",
            "index.md: it includes listing.md, which includes a file itself",
        ] {
            assert!(
                faults.iter().any(|said| said.starts_with(fault)),
                "{fault}: {faults:?}"
            );
        }
    }

    #[test]
    fn a_sidebar_numbered_and_folded_is_what_the_manual_s_book_toml_asks_for() {
        let read = |toml: &str| sidebar(&toml.parse::<Config>().expect("a configuration"));
        assert_eq!(
            read(include_str!("../../../../manual/book.toml")),
            Vec::<String>::new()
        );
        assert_eq!(
            read(
                "[output.html]\nno-section-label = true\n[output.html.fold]\nenable = true\nlevel = 1\n"
            ),
            [
                "book.toml: `no-section-label = true` hides the chapters' numbers, which the \
                 sidebar shows (Q-503)",
                "book.toml: `[output.html.fold]` is `enable = true`, `level = 1`; the sidebar is \
                 folded to the parts and their chapters, `enable = true`, `level = 0` (Q-503)",
            ]
        );
        assert_eq!(read("[book]\n").len(), 1);
    }

    #[test]
    fn a_book_toml_that_would_run_a_program_is_refused_before_anything_is_built() {
        let directory = book(
            "[book]\ntitle = \"A test\"\n[preprocessor.mermaid]\ncommand = \"mdbook-mermaid\"\n\
             [output.html]\n[output.pdf]\n",
            &[("SUMMARY.md", "# Summary\n")],
        );
        let into = directory.path().join("out");
        let refused =
            build(directory.path(), directory.path(), &into, nowhere()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "the manual breaks 1 of its rules (CONTRIBUTING §8a):\n  book.toml: \
             [preprocessor.mermaid], [output.pdf] would have mdBook run a program; the manual is \
             built by `cargo xtask build manual` alone, with the HTML renderer (§3)"
        );
        assert!(!into.exists());
    }

    #[test]
    fn a_book_mdbook_cannot_read_is_said_in_mdbooks_words() {
        let directory = book("[book\n", &[]);
        let refused = build(
            directory.path(),
            directory.path(),
            Path::new("unused"),
            nowhere(),
        )
        .expect_err("refused");
        assert!(matches!(refused, Error::Book(_)), "{refused:?}");
        let missing = tempfile::tempdir().expect("a directory of the test's own");
        let refused = build(
            missing.path(),
            missing.path(),
            Path::new("unused"),
            nowhere(),
        )
        .expect_err("no book.toml");
        assert!(matches!(
            refused,
            Error::File {
                doing: "reading",
                ..
            }
        ));
    }

    #[test]
    fn a_draft_chapter_is_left_alone_and_a_terminology_it_cannot_read_stops_the_build() {
        let pages = [
            (
                "SUMMARY.md",
                "# Summary\n\n[The manual](index.md)\n\n- [A draft]()\n",
            ),
            (
                "index.md",
                "---\ntype: overview\n---\n\n# The manual\n\nWhat is in it.\n",
            ),
        ];
        let directory = book(TOML, &pages);
        assert_eq!(
            build(
                directory.path(),
                directory.path(),
                &elsewhere().path().join("html"),
                nowhere()
            )
            .expect("it builds"),
            1
        );
        std::fs::write(
            directory.path().join("terminology.yaml"),
            "- term: machine\n",
        )
        .expect("written");
        // mdBook says what its preprocessor said, in its own words.
        let refused = build(
            directory.path(),
            directory.path(),
            &elsewhere().path().join("html"),
            nowhere(),
        )
        .expect_err("refused");
        let Error::Book(said) = refused else {
            panic!("the terminology's fault, not {refused:?}");
        };
        assert!(
            said.contains("terminology.yaml: it does not read"),
            "{said}"
        );
    }

    #[test]
    fn a_preprocessor_or_output_table_that_is_no_table_is_said_in_mdbooks_words() {
        for key in ["preprocessor", "output"] {
            let mut config = Config::default();
            config.set(key, 1).expect("set");
            let refused = runs_nothing(&config).expect_err("refused");
            assert!(
                matches!(&refused, Error::Book(said) if said.starts_with("Failed to read")),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn a_chapter_no_file_was_read_for_is_left_as_it_is() {
        // A chapter of no file of `src/` -- one another step made -- is no
        // page of the manual's to check, but for the sidebar's rules, which
        // hold every page it shows: it is headed by its title.
        let directory = book(TOML, &[]);
        let found = Rc::new(RefCell::new(Found::default()));
        let atomos = Atomos {
            root: directory.path().to_owned(),
            workspace: directory.path().to_owned(),
            rendered: directory.path().join("rendered"),
            found: Rc::clone(&found),
        };
        let mut made = Chapter::new(
            "Made",
            "# Made\n\nmade elsewhere".into(),
            "made.md",
            Vec::new(),
        );
        made.source_path = None;
        let context = PreprocessorContext::new(
            directory.path().to_owned(),
            Config::default(),
            "html".into(),
        );
        let book = atomos
            .run(
                &context,
                Book::new_with_items(vec![BookItem::Chapter(made)]),
            )
            .expect("run");
        let Some(BookItem::Chapter(chapter)) = book.items.first() else {
            panic!("the chapter, kept: {book:?}");
        };
        assert_eq!(chapter.content, "# Made\n\nmade elsewhere");
        assert_eq!(found.borrow().written, 0);
    }

    /// Verifies: REQ-DOCS-271. Technique: partition (a page of a file of
    /// `src/`, and one another step generated, nested under it). Oracle:
    /// specification (the rendering's rules, CONTRIBUTING §8).
    #[test]
    fn every_page_s_transcripts_are_rendered_the_generated_pages_too() {
        let directory = book(TOML, &[]);
        let atomos = Atomos {
            root: directory.path().to_owned(),
            workspace: directory.path().to_owned(),
            rendered: directory.path().join("rendered"),
            found: Rc::new(RefCell::new(Found::default())),
        };
        let mut generated = Chapter::new(
            "Made",
            "# Made\n\n```console\n$ atomos validate\n? 2\n```\n".into(),
            "made.md",
            vec!["Parent".to_owned()],
        );
        generated.source_path = None;
        generated.number = Some(SectionNumber::new(vec![1, 1]));
        let mut parent = Chapter::new(
            "Parent",
            "# Parent\n\n```console\n$ atomos x\n...\n```\n".into(),
            "parent.md",
            Vec::new(),
        );
        parent.source_path = None;
        parent.number = Some(SectionNumber::new(vec![1]));
        parent.sub_items.push(BookItem::Chapter(generated));
        let context = PreprocessorContext::new(
            directory.path().to_owned(),
            Config::default(),
            "html".into(),
        );
        let book = atomos
            .run(
                &context,
                Book::new_with_items(vec![BookItem::Chapter(parent)]),
            )
            .expect("run");
        let Some(BookItem::Chapter(parent)) = book.items.first() else {
            panic!("the chapter, kept: {book:?}");
        };
        assert_eq!(parent.content, "# Parent\n\n```console\n$ atomos x\n```\n");
        let Some(BookItem::Chapter(generated)) = parent.sub_items.first() else {
            panic!("the generated page, kept: {parent:?}");
        };
        assert_eq!(
            generated.content,
            "# Made\n\n```console\n$ atomos validate\n(exit status 2)\n```\n"
        );
    }

    #[test]
    fn a_workspace_whose_roadmap_cannot_be_read_fails_the_manual_naming_it() {
        let directory = book(TOML, &[]);
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let roadmap = workspace.path().join(atomos_roadmap::PATH);
        std::fs::create_dir_all(roadmap.parent().expect("the roadmap's directory")).expect("made");
        std::fs::write(&roadmap, b"| M1.1 | \xff | 1 | 50 | here |\n").expect("written");
        let found = Rc::new(RefCell::new(Found::default()));
        let atomos = Atomos {
            root: directory.path().to_owned(),
            workspace: workspace.path().to_owned(),
            rendered: directory.path().join("rendered"),
            found: Rc::clone(&found),
        };
        let context = PreprocessorContext::new(
            directory.path().to_owned(),
            Config::default(),
            "html".into(),
        );
        atomos
            .run(&context, Book::new_with_items(Vec::new()))
            .expect_err("the manual refused");
        let faults = &found.borrow().faults;
        assert!(
            faults
                .iter()
                .any(|fault| fault.starts_with("docs/planning/roadmap.md could not be read: ")),
            "{faults:?}"
        );
    }

    #[test]
    fn a_summary_naming_a_page_that_is_not_there_is_said_by_mdbook() {
        let directory = book(
            "[book]\ntitle = \"A test\"\n[build]\ncreate-missing = false\n[output.html]\n",
            &[("SUMMARY.md", "# Summary\n\n- [Gone](gone.md)\n")],
        );
        let refused = build(
            directory.path(),
            directory.path(),
            &elsewhere().path().join("html"),
            nowhere(),
        )
        .expect_err("refused");
        assert!(matches!(refused, Error::Book(_)), "{refused:?}");
    }

    /// Verifies: C-MANUAL-12.
    #[test]
    fn a_destination_in_above_or_beside_other_files_is_refused_and_its_own_is_built_again() {
        let pages = [
            ("SUMMARY.md", "# Summary\n\n[The manual](index.md)\n"),
            (
                "index.md",
                "---\ntype: overview\n---\n\n# The manual\n\nWhat is in it.\n",
            ),
        ];
        let directory = book(TOML, &pages);
        let root = directory.path();
        let refused = |into: &Path, target: &Path| match build(root, root, into, target) {
            Err(Error::Destination { why, .. }) => why,
            other => panic!("{into:?}: refused, not {other:?}"),
        };
        // Not even within the target directory are the sources emptied.
        assert!(refused(root, root).starts_with("it is in the manual's sources"));
        let in_sources = root.join("src");
        assert!(refused(&in_sources, root).starts_with("it is in the manual's sources"));
        let climbed = root.join("out/../src/new");
        assert!(refused(&climbed, nowhere()).starts_with("it is in the manual's sources"));
        assert!(refused(&root.join(".."), nowhere()).starts_with("it holds the manual's sources"));
        assert!(root.join("src/index.md").is_file(), "nothing was emptied");

        let out = elsewhere();
        std::fs::write(out.path().join("notes.txt"), "mine").expect("written");
        assert!(
            refused(out.path(), nowhere())
                .starts_with("it holds files no build of the manual made")
        );
        assert!(
            out.path().join("notes.txt").is_file(),
            "nothing was emptied"
        );

        let into = out.path().join("html");
        assert_eq!(build(root, root, &into, nowhere()).expect("built"), 1);
        assert!(into.join(MARK).is_file(), "the build marks what it made");
        std::fs::write(into.join("stale.html"), "old").expect("written");
        assert_eq!(build(root, root, &into, nowhere()).expect("built again"), 1);
        assert!(
            !into.join("stale.html").exists(),
            "its own directory, emptied"
        );

        let file = out.path().join("notes.txt");
        assert!(matches!(
            build(root, root, &file, nowhere()),
            Err(Error::File {
                doing: "listing",
                ..
            })
        ));
    }

    #[test]
    fn only_within_cargos_target_directory_are_files_no_build_made_emptied() {
        let pages = [
            ("SUMMARY.md", "# Summary\n\n[The manual](index.md)\n"),
            (
                "index.md",
                "---\ntype: overview\n---\n\n# The manual\n\nWhat is in it.\n",
            ),
        ];
        let directory = book(TOML, &pages);
        let root = directory.path();
        let target = elsewhere();
        let kept = target.path().join("kept");
        std::fs::create_dir(&kept).expect("made");
        std::fs::write(kept.join("old.html"), "old").expect("written");

        // The same directory, its target directory another: refused.
        let elsewhere = elsewhere();
        assert!(matches!(
            build(root, root, &kept, elsewhere.path()),
            Err(Error::Destination { .. })
        ));
        assert!(kept.join("old.html").is_file(), "nothing was emptied");
        // The target directory itself holds what cargo built: never emptied.
        assert!(matches!(
            build(root, root, target.path(), target.path()),
            Err(Error::Destination { .. })
        ));
        assert!(kept.join("old.html").is_file(), "nothing was emptied");
        // A cache directory's tag above a destination makes it no target
        // directory: it was the sign once, and cargo writes none into a
        // target directory that was there before it.
        std::fs::write(
            elsewhere.path().join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .expect("tagged");
        let tagged = elsewhere.path().join("tagged");
        std::fs::create_dir(&tagged).expect("made");
        std::fs::write(tagged.join("notes.txt"), "mine").expect("written");
        assert!(matches!(
            build(root, root, &tagged, target.path()),
            Err(Error::Destination { .. })
        ));
        assert!(tagged.join("notes.txt").is_file(), "nothing was emptied");

        // Within the target directory, named through a link, whatever is
        // there cargo makes again.
        let link = elsewhere.path().join("link");
        std::os::unix::fs::symlink(target.path(), &link).expect("linked");
        assert_eq!(
            build(root, root, &kept, &link).expect("built over its files"),
            1
        );
        assert!(!kept.join("old.html").exists(), "emptied, then built");
        assert!(kept.join("index.html").is_file());
    }

    #[test]
    fn a_destination_is_read_from_the_working_directory_through_its_links() {
        let here = std::env::current_dir().expect("the working directory");
        assert_eq!(
            resolved(Path::new("relative/out")).expect("resolved"),
            here.canonicalize().expect("real").join("relative/out")
        );
        let directory = elsewhere();
        let real = directory.path().canonicalize().expect("real");
        std::fs::create_dir(real.join("sources")).expect("made");
        std::os::unix::fs::symlink(real.join("sources"), real.join("link")).expect("linked");
        assert_eq!(
            resolved(&real.join("link/html")).expect("resolved"),
            real.join("sources/html")
        );
        assert!(matches!(
            resolved(Path::new("")),
            Err(Error::File {
                doing: "finding",
                ..
            })
        ));
        // A climb out of what is not there stays as it is written.
        assert_eq!(
            resolved(Path::new("/nowhere-the-test-made/../x")).expect("resolved"),
            Path::new("/nowhere-the-test-made/../x")
        );
    }
}
