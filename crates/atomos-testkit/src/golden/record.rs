// SPDX-License-Identifier: Apache-2.0

//! A screen's view in the look's references, recorded without a toolkit
//! (roadmap M22.463, measurement 0425): a run of the window targets that
//! names a record's directory ([`DIRECTORY`]), its variants ([`VARIANT`])
//! and itself ([`RUN`]) judges no picture a test took otherwise -- a
//! compositor's screen read back -- but records it as it is, in each
//! variant named, as `atomos-desktop-testkit`'s `reference` module records
//! a widget GTK drew and judges the record whole:
//! `<directory>/<variant>/<view>/picture.png` and its `layout.tsv`, headed
//! by the run, the picture's size and its source ([`NO_WIDGET`]).
//!
//! The variants' names are read as their directories' names alone: the
//! harness that draws them checks each ([`recorded`]).
//!
//! ```
//! use atomos_png::picture::Pixels;
//! use atomos_testkit::golden::record::{self, Asked};
//!
//! let directory = tempfile::tempdir()?;
//! let asked = Asked {
//!     directory: directory.path().to_owned(),
//!     variants: vec!["software-1x-light".to_owned()],
//!     run: "a-run".to_owned(),
//! };
//! let screen = Pixels { width: 1, height: 1, rgba: vec![36, 31, 49, 255] };
//! let reference = std::path::Path::new("crates/atomos-compositor/tests/golden/bar/clock.png");
//! let views = asked.record(&screen, reference)?;
//! assert_eq!(views, [directory.path().join("software-1x-light/atomos-compositor/bar/clock.png")]);
//! assert!(std::fs::read_to_string(views[0].join("layout.tsv"))?.starts_with("run\ta-run\n"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use atomos_png::picture::Pixels;

/// The variable that names the directory a run records its views in.
///
/// ```
/// assert_eq!(atomos_testkit::golden::record::DIRECTORY, "ATOMOS_REFERENCES");
/// ```
pub const DIRECTORY: &str = "ATOMOS_REFERENCES";

/// The variable that names the run's variant, or several separated by
/// commas.
///
/// ```
/// assert_eq!(atomos_testkit::golden::record::VARIANT, "ATOMOS_REFERENCE_VARIANT");
/// ```
pub const VARIANT: &str = "ATOMOS_REFERENCE_VARIANT";

/// The variable that names the run: each view's layout begins with it,
/// and the judge counts the views of the run it is told of alone.
///
/// ```
/// assert_eq!(atomos_testkit::golden::record::RUN, "ATOMOS_REFERENCE_RUN");
/// ```
pub const RUN: &str = "ATOMOS_REFERENCE_RUN";

/// The source a view of a picture no widget was drawn for says in its
/// layout, in place of a widget's.
///
/// ```
/// assert_eq!(atomos_testkit::golden::record::NO_WIDGET, "no widget of a window the harness drew");
/// ```
pub const NO_WIDGET: &str = "no widget of a window the harness drew";

/// Why a view could not be recorded.
///
/// ```
/// use atomos_testkit::golden::record::Error;
///
/// let said = Error::Unnamed("a/b".to_owned()).to_string();
/// assert_eq!(said, "ATOMOS_REFERENCE_VARIANT names no variant in \"a/b\"");
/// ```
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A record's directory was named without a variant or a run.
    #[error(
        "a record of the look's references is asked for in {DIRECTORY} without its variant \
         ({VARIANT}) or its run's name ({RUN})"
    )]
    Unvaried,
    /// A variant's name is no name of one directory.
    #[error("{VARIANT} names no variant in {0:?}")]
    Unnamed(String),
    /// The reference is not below a crate's `tests/golden`.
    #[error("{} names no view: it is not below a crate's tests/golden", .0.display())]
    Unplaced(PathBuf),
    /// The picture could not be written as a PNG file.
    #[error("the picture of {} could not be written as a PNG file", .path.display())]
    Unencoded {
        /// The view's picture.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_png::picture::Error,
    },
    /// A file or directory of the view could not be written.
    #[error("{} could not be written", .path.display())]
    Unwritten {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// A record a run's environment asks for: where, in which variants, and
/// the run's name.
///
/// ```
/// use std::path::PathBuf;
/// use atomos_testkit::golden::record::Asked;
///
/// let asked = Asked {
///     directory: PathBuf::from("/record"),
///     variants: vec!["software-1x-light".to_owned()],
///     run: "a-run".to_owned(),
/// };
/// assert_eq!(asked.variants, ["software-1x-light"]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The directory of the record.
    pub directory: PathBuf,
    /// The variants' names, each its directory's in the record.
    pub variants: Vec<String>,
    /// The run's name.
    pub run: String,
}

impl Asked {
    /// The record this process's environment asks for, if it asks for
    /// one: [`DIRECTORY`], [`VARIANT`] and [`RUN`].
    ///
    /// ```
    /// // A test run with no record asked for judges its pictures.
    /// assert_eq!(atomos_testkit::golden::record::Asked::of_the_run()?, None);
    /// # Ok::<(), atomos_testkit::golden::record::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Where a directory is named without a variant or a run, or a variant
    /// names no directory.
    pub fn of_the_run() -> Result<Option<Self>, Error> {
        asked_of(
            std::env::var_os(DIRECTORY),
            std::env::var(VARIANT).ok(),
            std::env::var(RUN).ok(),
        )
    }

    /// Records `picture`, held to `reference`, as the view `reference`
    /// names in each variant: its directory made afresh, so that no file of
    /// an earlier recording stays beside it. The views' directories.
    ///
    /// ```
    /// use atomos_png::picture::Pixels;
    /// use atomos_testkit::golden::record::{Asked, Error};
    ///
    /// let directory = tempfile::tempdir()?;
    /// let asked = Asked {
    ///     directory: directory.path().to_owned(),
    ///     variants: vec!["software-1x-light".to_owned(), "software-2x-dark".to_owned()],
    ///     run: "a-run".to_owned(),
    /// };
    /// let screen = Pixels { width: 1, height: 1, rgba: vec![0, 0, 0, 255] };
    /// let reference = std::path::Path::new("crates/atomos-compositor/tests/golden/dock/a.png");
    /// assert_eq!(asked.record(&screen, reference)?.len(), 2);
    /// // A picture that is no golden names no view.
    /// let elsewhere = std::path::Path::new("crates/atomos-compositor/a.png");
    /// assert!(matches!(asked.record(&screen, elsewhere), Err(Error::Unplaced(_))));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Where `reference` names no view, or a file cannot be written.
    pub fn record(&self, picture: &Pixels, reference: &Path) -> Result<Vec<PathBuf>, Error> {
        let name = view_name(reference).ok_or_else(|| Error::Unplaced(reference.to_owned()))?;
        let png = |path: PathBuf| {
            atomos_png::picture::encoded(picture)
                .map_err(|source| Error::Unencoded { path, source })
        };
        let bytes = png(reference.to_owned())?;
        let layout = format!(
            "run\t{}\npicture\t{}\t{}\nsource\t{NO_WIDGET}\n",
            self.run, picture.width, picture.height
        );
        self.variants
            .iter()
            .map(|variant| {
                let view = self.directory.join(variant).join(&name);
                if view.exists() {
                    std::fs::remove_dir_all(&view).map_err(unwritten(&view))?;
                }
                std::fs::create_dir_all(&view).map_err(unwritten(&view))?;
                for (file, contents) in [
                    ("picture.png", &bytes[..]),
                    ("layout.tsv", layout.as_bytes()),
                ] {
                    let path = view.join(file);
                    std::fs::write(&path, contents).map_err(unwritten(&path))?;
                }
                Ok(view)
            })
            .collect()
    }
}

/// Records `picture`, held to `reference`, where the run's environment
/// asks for a record ([`Asked::of_the_run`]): whether it did, and the
/// picture is not to be judged. The variants' names are not checked
/// against the harness's: a run of a harness's targets beside it checks
/// each, and its judge counts the views of each variant it knows.
///
/// ```
/// use atomos_png::picture::Pixels;
///
/// let screen = Pixels { width: 1, height: 1, rgba: vec![0, 0, 0, 255] };
/// let reference = std::path::Path::new("crates/atomos-compositor/tests/golden/dock/a.png");
/// // No record is asked for: the picture is judged.
/// assert!(!atomos_testkit::golden::record::recorded(&screen, reference)?);
/// # Ok::<(), atomos_testkit::golden::record::Error>(())
/// ```
///
/// # Errors
///
/// Where the record is asked for wrongly, `reference` names no view, or a
/// file cannot be written.
pub fn recorded(picture: &Pixels, reference: &Path) -> Result<bool, Error> {
    recorded_as(Asked::of_the_run()?, picture, reference)
}

/// Records `picture`, held to `reference`, where a record is `asked`:
/// whether it did.
fn recorded_as(asked: Option<Asked>, picture: &Pixels, reference: &Path) -> Result<bool, Error> {
    let Some(asked) = asked else {
        return Ok(false);
    };
    asked.record(picture, reference).map(|_| true)
}

/// The record asked for by a directory's name, the variants' and the
/// run's: none where no directory is named, or an empty one.
fn asked_of(
    directory: Option<OsString>,
    variants: Option<String>,
    run: Option<String>,
) -> Result<Option<Asked>, Error> {
    let Some(directory) = directory.filter(|directory| !directory.is_empty()) else {
        return Ok(None);
    };
    let variants = variants
        .filter(|variants| !variants.is_empty())
        .ok_or(Error::Unvaried)?;
    let run = run.filter(|run| !run.is_empty()).ok_or(Error::Unvaried)?;
    let variants = variants
        .split(',')
        .map(|variant| {
            let mut parts = Path::new(variant).components();
            match (parts.next(), parts.next()) {
                (Some(Component::Normal(_)), None) => Ok(variant.to_owned()),
                _ => Err(Error::Unnamed(variant.to_owned())),
            }
        })
        .collect::<Result<_, _>>()?;
    Ok(Some(Asked {
        directory: PathBuf::from(directory),
        variants,
        run,
    }))
}

/// The name of the view a golden at `reference` is recorded as: its
/// crate's directory's name and its path below the crate's
/// `tests/golden`, or none where the path is not below a crate's
/// `tests/golden`.
///
/// ```
/// use std::path::Path;
/// use atomos_testkit::golden::record::view_name;
///
/// let golden = Path::new("/w/crates/atomos-clocks/tests/golden/alarms/empty.png");
/// assert_eq!(view_name(golden), Some(Path::new("atomos-clocks/alarms/empty.png").to_owned()));
/// assert_eq!(view_name(Path::new("/w/crates/atomos-clocks/tests/golden")), None);
/// ```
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

/// The error of a file or directory of a view that could not be written.
fn unwritten(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    |source| Error::Unwritten {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use atomos_png::picture::Pixels;

    use super::{Asked, Error, asked_of, recorded, recorded_as, view_name};

    fn screen() -> Pixels {
        Pixels {
            width: 2,
            height: 1,
            rgba: vec![36, 31, 49, 255, 250, 250, 250, 255],
        }
    }

    fn asked(directory: &Path, variants: &[&str]) -> Asked {
        Asked {
            directory: directory.to_owned(),
            variants: variants.iter().map(|&variant| variant.to_owned()).collect(),
            run: "this-run".to_owned(),
        }
    }

    const GOLDEN: &str = "/w/crates/atomos-compositor/tests/golden/windows/two.png";

    /// Verifies: REQ-TEST-913.
    /// Technique: scenario. Oracle: the view holds the screen's pixels as a
    /// PNG file and a layout headed by the run, its size and its source --
    /// what the harness's judge counts as this run's view.
    #[test]
    fn a_screen_is_recorded_as_it_is_in_each_variant_named() {
        let directory = tempfile::tempdir().expect("a directory");
        let asked = asked(directory.path(), &["software-1x-light", "gpu-2x-dark"]);
        let views = asked
            .record(&screen(), Path::new(GOLDEN))
            .expect("recorded");
        assert_eq!(
            views,
            [
                directory
                    .path()
                    .join("software-1x-light/atomos-compositor/windows/two.png"),
                directory
                    .path()
                    .join("gpu-2x-dark/atomos-compositor/windows/two.png"),
            ]
        );
        for view in &views {
            let png = std::fs::read(view.join("picture.png")).expect("the picture");
            let read = atomos_png::picture::read(&png, 16).expect("a PNG file");
            assert_eq!(read, screen());
            let layout = std::fs::read_to_string(view.join("layout.tsv")).expect("the layout");
            assert_eq!(
                layout,
                "run\tthis-run\npicture\t2\t1\nsource\tno widget of a window the harness drew\n"
            );
        }
    }

    /// Verifies: REQ-TEST-913.
    /// Technique: state transition (an earlier run's view, recorded anew).
    /// Oracle: no file of the earlier recording stays beside the new one.
    #[test]
    fn a_view_recorded_again_keeps_no_file_of_the_earlier_recording() {
        let directory = tempfile::tempdir().expect("a directory");
        let earlier = asked(directory.path(), &["software-1x-light"]);
        let view = earlier
            .record(&screen(), Path::new(GOLDEN))
            .expect("recorded")
            .remove(0);
        std::fs::write(view.join("tree.txt"), "left by an earlier run").expect("written");
        let again = Asked {
            run: "the-next-run".to_owned(),
            ..earlier
        };
        again
            .record(&screen(), Path::new(GOLDEN))
            .expect("recorded again");
        assert!(!view.join("tree.txt").exists());
        let layout = std::fs::read_to_string(view.join("layout.tsv")).expect("the layout");
        assert!(layout.starts_with("run\tthe-next-run\n"), "{layout}");
    }

    /// Verifies: REQ-TEST-913.
    /// Technique: fault injection (a file where the view's directory goes;
    /// a picture no PNG file holds). Oracle: each is said, naming its path.
    #[test]
    fn a_view_that_cannot_be_written_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let blocked = directory.path().join("software-1x-light");
        std::fs::write(&blocked, "a file, no directory").expect("written");
        let asked = asked(directory.path(), &["software-1x-light"]);
        let error = asked
            .record(&screen(), Path::new(GOLDEN))
            .expect_err("a file stands there");
        assert!(matches!(&error, Error::Unwritten { path, .. } if path.starts_with(&blocked)));
        let unheld = Pixels {
            rgba: vec![0; 3],
            ..screen()
        };
        let error = asked
            .record(&unheld, Path::new(GOLDEN))
            .expect_err("no picture");
        assert!(
            matches!(error, Error::Unencoded { .. }),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Verifies: REQ-TEST-913.
    /// Technique: partition (directory, variants, run: each named, empty
    /// or missing; a variant that is no one directory's name). Oracle:
    /// none is asked for without a directory; each other gap is refused.
    #[test]
    fn a_record_is_asked_for_by_its_directory_variants_and_run() {
        let some = |text: &str| Some(text.to_owned());
        let directory = || Some(OsString::from("/record"));
        assert_eq!(asked_of(None, some("a"), some("r")).expect("none"), None);
        assert_eq!(
            asked_of(Some(OsString::new()), some("a"), some("r")).expect("none"),
            None
        );
        assert_eq!(
            asked_of(directory(), some("a,b"), some("r")).expect("asked"),
            Some(Asked {
                directory: PathBuf::from("/record"),
                variants: vec!["a".to_owned(), "b".to_owned()],
                run: "r".to_owned(),
            })
        );
        for (variants, run) in [
            (None, some("r")),
            (some(""), some("r")),
            (some("a"), None),
            (some("a"), some("")),
        ] {
            let refused = asked_of(directory(), variants, run);
            assert!(matches!(refused, Err(Error::Unvaried)), "{refused:?}");
        }
        for wrong in ["a,", "../a", "a/b", "."] {
            let refused = asked_of(directory(), some(wrong), some("r"));
            assert!(
                matches!(refused, Err(Error::Unnamed(_))),
                "{wrong}: {refused:?}"
            );
        }
        let error = Asked {
            directory: PathBuf::from("/record"),
            variants: Vec::new(),
            run: "r".to_owned(),
        }
        .record(&screen(), Path::new("/w/crates/a/src/x.png"))
        .expect_err("no golden");
        assert_eq!(
            atomos_error::said(&error),
            "/w/crates/a/src/x.png names no view: it is not below a crate's tests/golden"
        );
    }

    /// Verifies: REQ-TEST-913. Technique: scenario (a test process, whose
    /// environment names no record: this crate's tests run in none).
    /// Oracle: specification -- where no record is asked for, a screen is
    /// judged, and nothing is written.
    #[test]
    fn a_screen_is_judged_where_no_record_is_asked_for() {
        assert_eq!(Asked::of_the_run().expect("none asked for"), None);
        let directory = tempfile::tempdir().expect("a directory");
        let golden = directory
            .path()
            .join("atomos-compositor/tests/golden/windows/two.png");
        assert!(!recorded(&screen(), &golden).expect("none asked for"));
        assert_eq!(
            std::fs::read_dir(directory.path())
                .expect("the directory")
                .count(),
            0
        );
    }

    /// Verifies: REQ-TEST-913. Technique: scenario (a record asked for in
    /// two variants). Oracle: specification -- the screen is recorded, and
    /// said to be, in each variant asked for, as its PNG file read back.
    #[test]
    fn a_screen_is_recorded_in_each_variant_asked_for() {
        let directory = tempfile::tempdir().expect("a directory");
        let asked = asked(directory.path(), &["software-1x-light", "gpu-2x-dark"]);
        assert!(recorded_as(Some(asked), &screen(), Path::new(GOLDEN)).expect("recorded"));
        for variant in ["software-1x-light", "gpu-2x-dark"] {
            let view = directory
                .path()
                .join(variant)
                .join("atomos-compositor/windows/two.png");
            let png = std::fs::read(view.join("picture.png")).expect("the picture");
            assert_eq!(
                atomos_png::picture::read(&png, 16).expect("a PNG file"),
                screen()
            );
        }
    }

    /// Verifies: REQ-TEST-913.
    /// Technique: partition (below a crate's goldens, deeper, the directory
    /// itself, a parent step, no crate before it). Oracle: the crate and
    /// the path below its goldens, or none.
    #[test]
    fn a_view_is_named_by_its_crate_and_its_path_below_the_goldens() {
        let named = |path: &str| view_name(Path::new(path));
        assert_eq!(
            named(GOLDEN),
            Some(PathBuf::from("atomos-compositor/windows/two.png"))
        );
        assert_eq!(
            named("c/tests/golden/a/b/c.txt"),
            Some(PathBuf::from("c/a/b/c.txt"))
        );
        assert_eq!(named("c/tests/golden"), None);
        assert_eq!(named("c/tests/golden/../x.png"), None);
        assert_eq!(named("tests/golden/x.png"), None);
        assert_eq!(named("/tests/golden/x.png"), None);
    }
}
