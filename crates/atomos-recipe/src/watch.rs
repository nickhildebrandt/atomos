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
}

atomos_error::error! {
    /// Why a watch as written is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Cadence, Releases, Watch};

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
}
