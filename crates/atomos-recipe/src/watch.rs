// SPDX-License-Identifier: Apache-2.0

//! Where a recipe's new releases are seen, and how its project ships its
//! fixes: what the one upstream watch (M24.9) reads of a recipe, and its
//! intake rule decides by. The watch fetches; the recipe only says where.
//!
//! The project's own release source is the truth, one kind of it, the kind
//! the key (decision 0282, S3; debianexit strand S, section 1.1):
//! `github` (a repository's releases and tags), `gitlab` (a project of a
//! GitLab forge), `listing` (a directory the project publishes its tarballs
//! in), `kernel` (kernel.org's `releases.json`, one moniker), `gnome`
//! (GNOME's `cache.json` of one module) and `chromium` (chromiumdash, one
//! channel).
//!
//! **`fixes_in`**, the cadence class: whether the project ships its fixes
//! in point releases of a maintained series (`point`: OpenSSL's 3.5.x, the
//! kernel's longterm lines), in new minor releases of its one series
//! (`series`: curl, Unbound), or only in new major releases (`major`:
//! Chromium, which follows Google's Stable). The intake (M24.9) holds a new
//! series of a `point` project and takes the others' normal updates.
//!
//! **`carries`**: the copies of other projects a release carries and
//! builds as its own -- NSS's SQLite, `lib/sqlite` -- each with the
//! version carried and where that project's releases are seen, so that a
//! fix of the copy's project is seen too, though no recipe of the line
//! builds it.
//!
//! **`limited_by`**: a recipe whose own metadata bounds which series of
//! this one the line may take -- the kernel's, by OpenZFS's `META`
//! (`Linux-Maximum`). The watch reads that datum at the pinned version of
//! the recipe named; the kernel's recipe defines no intake rule of its own.
//!
//! **`holder`**: where a release whose project keeps no repository is held
//! to a second holder ([`crate::tag_tree::Holder`]), the holder's listing
//! of its copies -- Debian's pool directory of the source package -- which
//! the watch reads beside the project's own: a copy there of a version
//! nearer the recipe's than the one its holder names says that the nearest
//! holder is closer now, and the file of differences is measured anew
//! against it (the coordinator's ruling of 2026-12-31).

use serde::Deserialize;

use super::value::{Https, Name, Word};

/// A recipe's watch entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawWatch")]
pub struct Watch {
    /// Where its releases are seen.
    pub releases: Releases,
    /// How its project ships its fixes.
    pub fixes_in: Cadence,
    /// The recipe whose metadata bounds which series is taken, if any.
    pub limited_by: Option<Name>,
    /// The second holder's listing of its copies, where the release is held
    /// to one.
    pub holder: Option<Https>,
    /// The copies of other projects its release carries.
    pub carries: Vec<Carried>,
}

/// A copy of another project a release carries and builds as its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawCarried")]
pub struct Carried {
    /// The project: `sqlite`.
    pub name: Name,
    /// The version carried, as its project numbers it.
    pub version: Word,
    /// Where the project's releases are seen: a GitHub repository or a
    /// listing.
    pub releases: Releases,
    /// Where the release says the copy's version.
    pub verified_in: super::value::Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCarried {
    name: Name,
    version: Word,
    #[serde(default)]
    github: Option<Word>,
    #[serde(default)]
    listing: Option<Https>,
    verified_in: super::value::Citations,
}

impl TryFrom<RawCarried> for Carried {
    type Error = Unwatchable;

    fn try_from(raw: RawCarried) -> Result<Self, Unwatchable> {
        let releases = match (raw.github, raw.listing) {
            (Some(repository), None) => Releases::Github(repository),
            (None, Some(listing)) => Releases::Listing(listing),
            _ => return Err(Unwatchable::NotOnePlace),
        };
        Ok(Self {
            name: raw.name,
            version: raw.version,
            releases,
            verified_in: raw.verified_in,
        })
    }
}

/// Where a project's releases are seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Releases {
    /// A GitHub repository, `owner/name`.
    Github(Word),
    /// A project of a GitLab forge, by its address.
    Gitlab(Https),
    /// A directory the project publishes its tarballs in.
    Listing(Https),
    /// A moniker of kernel.org's `releases.json`: `longterm`, `stable`.
    Kernel(Word),
    /// A module of GNOME's `cache.json`.
    Gnome(Word),
    /// A channel of chromiumdash: `Stable`.
    Chromium(Word),
}

/// How a project ships its fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cadence {
    /// In point releases of a maintained series.
    Point,
    /// In new minor releases of its one series.
    Series,
    /// Only in new major releases.
    Major,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWatch {
    #[serde(default)]
    github: Option<Word>,
    #[serde(default)]
    gitlab: Option<Https>,
    #[serde(default)]
    listing: Option<Https>,
    #[serde(default)]
    kernel: Option<Word>,
    #[serde(default)]
    gnome: Option<Word>,
    #[serde(default)]
    chromium: Option<Word>,
    fixes_in: Cadence,
    #[serde(default)]
    limited_by: Option<Name>,
    #[serde(default)]
    holder: Option<Https>,
    #[serde(default)]
    carries: Vec<Carried>,
}

/// Why a watch as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unwatchable {
    /// A GitHub repository not named `owner/name`.
    #[error("github: {0} is no repository: owner/name")]
    Repository(String),
    /// None, or more than one, place.
    #[error(
        "a watch sees releases in one place: github, gitlab, listing, kernel, gnome or chromium \
         -- exactly one"
    )]
    NotOnePlace,
}

impl TryFrom<RawWatch> for Watch {
    type Error = Unwatchable;

    fn try_from(raw: RawWatch) -> Result<Self, Unwatchable> {
        if let Some(repository) = &raw.github {
            let parts: Vec<&str> = repository.as_str().split('/').collect();
            if parts.len() != 2 || parts.iter().any(|part| part.is_empty()) {
                return Err(Unwatchable::Repository(repository.to_string()));
            }
        }
        let kinds: Vec<Releases> = [
            raw.github.map(Releases::Github),
            raw.gitlab.map(Releases::Gitlab),
            raw.listing.map(Releases::Listing),
            raw.kernel.map(Releases::Kernel),
            raw.gnome.map(Releases::Gnome),
            raw.chromium.map(Releases::Chromium),
        ]
        .into_iter()
        .flatten()
        .collect();
        let [releases] = <[Releases; 1]>::try_from(kinds).map_err(|_| Unwatchable::NotOnePlace)?;
        Ok(Self {
            releases,
            fixes_in: raw.fixes_in,
            limited_by: raw.limited_by,
            holder: raw.holder,
            carries: raw.carries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Cadence, Carried, Releases, Watch};

    /// Requirement: a watch entry names one place releases are seen and the
    /// cadence class M24.9's intake reads (brief; debianexit's addendum,
    /// item 5), and beside them a second holder's listing where the release
    /// is held to one (the coordinator's ruling of 2026-12-31). Technique:
    /// equivalence partitioning. Oracle: the shapes' rules and the three
    /// classes.
    #[test]
    fn a_watch_is_one_place_and_a_cadence_class() {
        let watch = |text: &str| atomos_yaml::read::<Watch>(text);
        let github = watch("github: openssl/openssl\nfixes_in: point\n").expect("github");
        assert!(matches!(github.releases, Releases::Github(_)));
        assert_eq!(github.fixes_in, Cadence::Point);
        let kernel =
            watch("kernel: longterm\nfixes_in: point\nlimited_by: openzfs\n").expect("kernel");
        assert_eq!(
            kernel.limited_by.map(|name| name.to_string()),
            Some("openzfs".to_owned())
        );
        assert_eq!(kernel.holder, None);
        let held = watch(
            "listing: https://example.org/download/\nfixes_in: series\nholder: \
             https://deb.debian.org/debian/pool/main/x/x/\n",
        )
        .expect("a holder's listing beside the project's");
        assert_eq!(
            held.holder.map(|listing| listing.to_string()),
            Some("https://deb.debian.org/debian/pool/main/x/x/".to_owned())
        );
        for (text, says) in [
            ("fixes_in: point\n", "exactly one"),
            ("github: a/b\ngnome: gtk\nfixes_in: major\n", "exactly one"),
            ("github: openssl\nfixes_in: point\n", "owner/name"),
            ("github: a/b\n", "fixes_in"),
            (
                "github: a/b\nfixes_in: sometimes\n",
                "expected one of point, series, major",
            ),
        ] {
            let refused = watch(text).expect_err(text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        for text in [
            "gitlab: https://gitlab.freedesktop.org/pipewire/pipewire\nfixes_in: series\n",
            "listing: https://www.kernel.org/pub/linux/utils/util-linux/\nfixes_in: point\n",
            "gnome: gtk\nfixes_in: point\n",
            "chromium: Stable\nfixes_in: major\n",
        ] {
            assert!(watch(text).is_ok(), "{text}");
        }
    }

    /// Requirement: a watch names each copy of another project its release
    /// carries, with the version carried and one place that project's
    /// releases are seen (the coordinator's ruling on nssrecipe's review,
    /// 2026-12-31 00:39: nss's watch names SQLite), so that a fix of the
    /// copy is seen though no recipe builds it.
    ///
    /// Verifies: M24.9, M24.18. Technique: partition. Oracle: specification.
    #[test]
    fn a_watch_names_each_carried_copy_by_one_place() {
        let watch = |carried: &str| {
            atomos_yaml::read::<Watch>(&format!(
                "listing: https://ftp.mozilla.org/pub/security/nss/releases/\nfixes_in: series\n\
                 carries:\n  - name: sqlite\n    version: 3.53.0\n{carried}    verified_in: \
                 [\"nss/lib/sqlite/sqlite3.h:149\"]\n"
            ))
        };
        let read = watch(
            "    github: sqlite/sqlite
",
        )
        .expect("one place");
        let [
            Carried {
                name,
                version,
                releases: Releases::Github(repository),
                ..
            },
        ] = read.carries.as_slice()
        else {
            panic!("one copy, by its repository: {:?}", read.carries);
        };
        assert_eq!(
            (name.to_string(), version.as_str(), repository.as_str()),
            ("sqlite".to_owned(), "3.53.0", "sqlite/sqlite")
        );
        assert!(matches!(
            watch(
                "    listing: https://sqlite.org/download.html
"
            )
            .expect("a listing")
            .carries[0]
                .releases,
            Releases::Listing(_)
        ));
        for places in [
            "",
            "    github: sqlite/sqlite
    listing: https://sqlite.org/download.html
",
        ] {
            let refused = watch(places).expect_err(places);
            assert!(refused.to_string().contains("exactly one"), "{places}");
        }
        let plain = atomos_yaml::read::<Watch>("github: a/b\nfixes_in: point\n").expect("plain");
        assert_eq!(plain.carries.len(), 0);
    }
}
