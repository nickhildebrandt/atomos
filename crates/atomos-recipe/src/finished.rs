// SPDX-License-Identifier: Apache-2.0

//! A finished release of the base line: one its project ships as files
//! made for every machine alike -- firmware, processor microcode -- which
//! atomos lays as released and never compiles (decision 0300, point 2:
//! "finished binaries" where upstream makes them; roadmap M24.15).
//!
//! It is a file of atomos's configuration language, like a recipe, in the
//! base line's `data/finished/` (`atomos-base-line`), and says:
//!
//! - **the release** -- `name`, upstream's `version`, the `tag` every
//!   citation is read at, and the moment it was `released`, as a recipe
//!   says it ([`crate::Recipe::released`]): when its project signed it,
//!   which the one verifier holds to the project's signature, or where the
//!   project signs nothing, the moment it announces at the source's
//!   `announced`;
//! - **its `licence`**: one SPDX `expression` for every file it lays, with
//!   where the release says it, or `whence` -- each file its own, as the
//!   release's catalogue says (linux-firmware's `WHENCE`, which
//!   `atomos-kernel-firmware` reads; decision 0118, amended 2026-12-23:
//!   firmware is proprietary by its licence, file by file); and its
//!   `texts`, the release's files that say it, laid beside what it lays
//!   under [`TEXTS`];
//! - **its `source`** ([`crate::source`]) and **its `watch`**
//!   ([`crate::watch`]), as a recipe's;
//! - **its `directory`**: the one directory its archive holds everything
//!   in;
//! - **what it `lays`**: `whence` -- the files and links of the catalogue a
//!   selection names, under one directory, as the release's own installer
//!   lays them -- or `directories`, each of the release laid whole under a
//!   directory of the image, but for what it is `leaving`: a directory or a
//!   file's ending, each with why and where the release says it.
//!
//! What it does not say is what of it a machine takes: the `kernel`
//! module decides that from the machine's drivers and the project's
//! consent (`atomos_config::proprietary`). The engine holds the fetched
//! archive to the source as it holds a recipe's (`atomos_engine::release`).

use serde::Deserialize;

use super::Licensed;
use super::source::Source;
use super::value::{Citations, ImagePath, Moment, Name, Word};
use super::watch::Watch;
use super::{Refused, read_as};

/// Where a finished release's texts of its licence are laid: under this
/// directory, in one of the release's name.
pub const TEXTS: &str = "/usr/share/doc";

/// The release's licence table in the image, beside its texts: every file
/// of the release the image holds, one a line, its path in the image and
/// its licence apart by a tab, after lines of `#` that say what was taken
/// and why ([`Finished::table_laid`]). It names the image's own files, not
/// the release's. Every row is of the one form [`FILES`].
pub const TABLE: &str = "files.tsv";

/// The form of a row of the licence table ([`TABLE`]): a file's path in
/// the image and its licence, a tab between -- the one form the kernel's
/// firmware step writes the table by and the bill of materials reads it
/// by, so that neither writes or reads a row the other would not.
pub const FILES: atomos_tsv::Form<2> = atomos_tsv::Form::new(["path", "licence"]);

/// One finished release.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finished {
    /// Its name, which its file is named by.
    pub name: Name,
    /// Upstream's version.
    pub version: Word,
    /// The release's tag, which every citation is read at.
    pub tag: Word,
    /// When its project signed the release, as a recipe's
    /// [`crate::Recipe::released`] says it: the moment of its signature, of
    /// its list of checksums or of its signed tag, to the second, which the
    /// one verifier holds the release to; where the project signs nothing,
    /// the moment it announces, cited at the source's `announced` and not
    /// verified.
    pub released: Moment,
    /// Its licence.
    pub licence: Licensing,
    /// The release's files that say its licence, laid under [`TEXTS`].
    pub texts: Vec<Word>,
    /// The release's file and how it is authenticated.
    pub source: Source,
    /// Where new releases are seen.
    pub watch: Watch,
    /// The one directory its archive holds everything in.
    pub directory: Word,
    /// What it lays.
    pub lays: Lays,
}

/// A finished release's licence, the kind the key (decision 0282, S3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawLicensing")]
pub enum Licensing {
    /// One expression for every file it lays.
    Expression(Licensed),
    /// Each file its own, as the release's catalogue says: where the
    /// release says its catalogue is the licence's word.
    Whence(Citations),
}

/// What a finished release lays, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawLays")]
pub enum Lays {
    /// The catalogue's files and links a selection names, under a
    /// directory of the image.
    Whence(Whence),
    /// Directories of the release, each whole but for what it leaves.
    Directories(Vec<Directory>),
}

/// Where the files and links of a release's catalogue are laid.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Whence {
    /// The directory of the image.
    pub to: ImagePath,
    /// Where the release's installer says so.
    pub verified_in: Citations,
}

/// Directories of a release laid whole, each under the same place.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    /// The directories, or links to one, at the top of the release.
    pub from: Vec<Word>,
    /// Where it is laid: `from` becomes a part of the image's path under
    /// it.
    pub to: ImagePath,
    /// What of it is left out.
    #[serde(default)]
    pub leaving: Vec<Leaving>,
    /// Where the release says it goes there.
    pub verified_in: Citations,
}

/// What laid directories leave out, wherever below them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawLeaving")]
pub struct Leaving {
    /// What.
    pub what: Left,
    /// Why.
    pub why: String,
    /// Where the release says what it is.
    pub verified_in: Citations,
}

/// What is left out, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Left {
    /// Every directory of this name, with all it holds.
    Named(Word),
    /// Every file whose name ends so.
    Ending(Word),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLicensing {
    #[serde(default)]
    expression: Option<super::value::Licence>,
    #[serde(default)]
    verified_in: Option<Citations>,
    #[serde(default)]
    whence: Option<Citations>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLays {
    #[serde(default)]
    whence: Option<Whence>,
    #[serde(default)]
    directories: Option<Vec<Directory>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeaving {
    #[serde(default)]
    named: Option<Word>,
    #[serde(default)]
    ending: Option<Word>,
    why: String,
    verified_in: Citations,
}

atomos_error::error! {
    /// Why a finished release as written is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unfinished {
        /// No licence, or two.
        #[error(
            "a finished release's licence is one expression with where it is said (expression, \
             verified_in), or its catalogue's (whence) -- exactly one"
        )]
        Licence,
        /// Nothing laid, or two ways.
        #[error(
            "a finished release lays its catalogue's files (whence) or directories -- exactly one, and some"
        )]
        Lays,
        /// What is left out is not one thing, or has no reason.
        #[error("what a directory leaves is one thing, named or ending, and says why")]
        Leaving,
    }
}

impl Licensing {
    /// The one SPDX expression every file of the release is under, where
    /// it has one; none where each file's is the release's catalogue's.
    #[must_use]
    pub fn expression(&self) -> Option<&str> {
        match self {
            Self::Expression(licensed) => Some(licensed.expression.as_str()),
            Self::Whence(_) => None,
        }
    }
}

impl TryFrom<RawLicensing> for Licensing {
    type Error = Unfinished;

    fn try_from(raw: RawLicensing) -> Result<Self, Unfinished> {
        match raw {
            RawLicensing {
                expression: Some(expression),
                verified_in: Some(verified_in),
                whence: None,
            } => Ok(Self::Expression(Licensed {
                expression,
                verified_in,
            })),
            RawLicensing {
                expression: None,
                verified_in: None,
                whence: Some(whence),
            } => Ok(Self::Whence(whence)),
            _ => Err(Unfinished::Licence),
        }
    }
}

impl TryFrom<RawLays> for Lays {
    type Error = Unfinished;

    fn try_from(raw: RawLays) -> Result<Self, Unfinished> {
        match raw {
            RawLays {
                whence: Some(whence),
                directories: None,
            } => Ok(Self::Whence(whence)),
            RawLays {
                whence: None,
                directories: Some(directories),
            } if !directories.is_empty() => Ok(Self::Directories(directories)),
            _ => Err(Unfinished::Lays),
        }
    }
}

impl TryFrom<RawLeaving> for Leaving {
    type Error = Unfinished;

    fn try_from(raw: RawLeaving) -> Result<Self, Unfinished> {
        let what = match (raw.named, raw.ending) {
            (Some(named), None) => Left::Named(named),
            (None, Some(ending)) => Left::Ending(ending),
            _ => return Err(Unfinished::Leaving),
        };
        if raw.why.trim().is_empty() {
            return Err(Unfinished::Leaving);
        }
        Ok(Self {
            what,
            why: raw.why,
            verified_in: raw.verified_in,
        })
    }
}

impl Finished {
    /// Where the release's entry `path` -- as its archive names it, its
    /// [`Finished::directory`] first -- is laid in the image, if it is:
    /// under a directory the release [`Lays::Directories`], and nothing it
    /// leaves. A path the catalogue lays ([`Lays::Whence`]) is the
    /// selection's to say, so none is here.
    #[must_use]
    pub fn laid(&self, path: &str) -> Option<String> {
        let Lays::Directories(directories) = &self.lays else {
            return None;
        };
        let inside = path
            .strip_prefix(self.directory.as_str())?
            .strip_prefix('/')?;
        directories.iter().find_map(|directory| {
            let first = inside.split('/').next()?;
            directory
                .from
                .iter()
                .any(|from| from.as_str() == first)
                .then_some(())?;
            let parts: Vec<&str> = inside.split('/').filter(|part| !part.is_empty()).collect();
            let left = directory.leaving.iter().any(|leaving| match &leaving.what {
                Left::Named(name) => parts.iter().any(|part| *part == name.as_str()),
                Left::Ending(ending) => parts
                    .last()
                    .is_some_and(|last| last.ends_with(ending.as_str())),
            });
            (!left).then(|| format!("{}/{}", directory.to, parts.join("/")))
        })
    }

    /// Where the release's text `text` of its licence is laid.
    #[must_use]
    pub fn text_laid(&self, text: &str) -> String {
        format!("{TEXTS}/{}/{text}", self.name)
    }

    /// Where the release's licence table is laid ([`TABLE`]).
    #[must_use]
    pub fn table_laid(&self) -> String {
        format!("{TEXTS}/{}/{TABLE}", self.name)
    }
}

/// The finished release `text`, from the file named `name`.
///
/// # Errors
///
/// [`Refused`], at the line and column of what is not one.
pub fn read(name: &str, text: &str) -> Result<Finished, Refused> {
    read_as(name, text)
}

#[cfg(test)]
mod tests {
    use super::read;

    const RELEASE: &str = "name: firmware
version: \"1\"
tag: v1
released: 2026-12-01T14:25:36Z
licence:
  expression: LicenseRef-vendor
  verified_in: [LICENCE:1-3]
texts: [LICENCE]
source:
  url: https://example.org/firmware-1.tar.gz
  sha256: 0000000000000000000000000000000000000000000000000000000000000000
  size: 1
  unsigned:
    reason: none published
    announced: https://example.org/firmware/releases/1
watch:
  github: vendor/firmware
  fixes_in: series
directory: firmware-1
lays:
  directories:
    - from: [sof]
      to: /usr/lib/firmware/intel
      leaving:
        - named: community
          why: the vendor's key alone is taken
          verified_in: [README:1]
        - ending: .ldc
          why: a logger's dictionary
          verified_in: [README:2]
      verified_in: [\"install.sh:13,63\"]
";

    /// Requirement: a directory is laid whole under its place, but for
    /// what it leaves, wherever below it (brief: "SOF ... `intel-signed`
    /// only"). Technique: equivalence partitioning of an archive's paths.
    /// Oracle: the shape's rule, by hand.
    #[test]
    fn a_directory_is_laid_whole_but_for_what_it_leaves() {
        let finished = read("firmware", RELEASE).expect("a finished release");
        for (path, laid) in [
            (
                "firmware-1/sof/sof-tgl.ri",
                Some("/usr/lib/firmware/intel/sof/sof-tgl.ri"),
            ),
            (
                "firmware-1/sof/intel-signed/sof-tgl.ri",
                Some("/usr/lib/firmware/intel/sof/intel-signed/sof-tgl.ri"),
            ),
            ("firmware-1/sof", Some("/usr/lib/firmware/intel/sof")),
            ("firmware-1/sof/community/sof-tgl.ri", None),
            ("firmware-1/sof/community", None),
            ("firmware-1/sof/sof-tgl.ldc", None),
            ("firmware-1/sof-tplg/x.tplg", None),
            ("firmware-1/tools/sof-ctl", None),
            ("other/sof/sof-tgl.ri", None),
        ] {
            assert_eq!(finished.laid(path).as_deref(), laid, "{path}");
        }
        assert_eq!(
            finished.text_laid("LICENCE"),
            "/usr/share/doc/firmware/LICENCE"
        );
        assert_eq!(finished.table_laid(), "/usr/share/doc/firmware/files.tsv");
    }

    /// Requirement: what is left out is one thing, said with why and
    /// where; a field the shape does not have is refused. Technique: error
    /// guessing. Oracle: the reader's refusal.
    #[test]
    fn what_a_release_leaves_is_one_thing_with_its_reason() {
        for (from, to) in [
            (
                "        - named: community\n",
                "        - named: community\n          ending: .ri\n",
            ),
            (
                "          why: a logger's dictionary\n",
                "          why: \" \"\n",
            ),
            (
                "  verified_in: [LICENCE:1-3]\n",
                "  verified_in: [LICENCE:1-3]\n  whence: [WHENCE:1]\n",
            ),
            (
                "directory: firmware-1\n",
                "directory: firmware-1\nbuild: none\n",
            ),
        ] {
            let text = RELEASE.replacen(from, to, 1);
            assert!(read("firmware", &text).is_err(), "{to}");
        }
    }

    /// Requirement: a finished release says the moment it was released as
    /// a recipe says it -- RFC 3339 in UTC to the second, and always (brief
    /// kernelfirmware2: "the same type, the same rule ... no second form,
    /// no default"). Technique: equivalence partitioning -- the moment,
    /// none, a day without its time. Oracle: the recipes' own rule
    /// (`tests/recipes.rs`) and the moment's seconds, by hand.
    #[test]
    fn a_finished_release_says_its_moment_as_a_recipe_does() {
        let finished = read("firmware", RELEASE).expect("a finished release");
        assert_eq!(finished.released.seconds(), 1_796_135_136);
        assert_eq!(finished.released.to_string(), "2026-12-01T14:25:36Z");
        for (text, says) in [
            (
                RELEASE.replace("released: 2026-12-01T14:25:36Z\n", ""),
                "released",
            ),
            (
                RELEASE.replace("released: 2026-12-01T14:25:36Z", "released: 2026-12-01"),
                "no moment",
            ),
        ] {
            let refused = read("firmware", &text).expect_err(says);
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{says}: {said}");
        }
    }

    /// Requirement: a finished release lays its catalogue's files or its
    /// directories, one of the two, and something. Technique: equivalence
    /// partitioning -- both, and an empty list. Oracle: the reader's
    /// refusal.
    #[test]
    fn a_release_lays_one_way_and_something() {
        let both = RELEASE.replacen(
            "lays:\n",
            "lays:\n  whence:\n    to: /usr/lib/firmware\n    verified_in: [Makefile:3]\n",
            1,
        );
        let start = RELEASE.find("  directories:\n").expect("its directories");
        let none = format!("{}  directories: []\n", &RELEASE[..start]);
        for text in [both, none] {
            let refused = read("firmware", &text).expect_err("refused");
            assert!(
                atomos_error::said(&refused).contains("exactly one, and some"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: a release under one expression says it for every file;
    /// one whose files are each their catalogue's says none (decision 0282,
    /// S3). Technique: equivalence partitioning, each kind of licence.
    /// Oracle: the release's own words.
    #[test]
    fn a_release_s_one_expression_is_said_and_a_catalogue_s_is_none() {
        let one = read("firmware", RELEASE).expect("read");
        assert_eq!(one.licence.expression(), Some("LicenseRef-vendor"));
        let whence = RELEASE.replacen(
            "  expression: LicenseRef-vendor\n  verified_in: [LICENCE:1-3]\n",
            "  whence: [WHENCE:1]\n",
            1,
        );
        let each = read("firmware", &whence).expect("read");
        assert_eq!(each.licence.expression(), None);
    }
}
