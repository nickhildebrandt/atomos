// SPDX-License-Identifier: Apache-2.0

//! How much of the build machine's cache what the project's own builds
//! alone use may take (the owner, 2026-12-15; decision 0091).
//!
//! ```yaml
//! cache:
//!   size: 80GiB
//! ```
//!
//! Optional, and so is the block. Without a size, reachability alone
//! decides what the cache keeps: whatever an image, a project or a record
//! still uses stays, and what none of them does goes once the next command
//! that builds ends. With one, what the project's roots -- the records of
//! its machines' builds -- reach and no other root does goes too, longest
//! unused first, once it takes more than the size: never an entry another
//! project or a configuration of no project reaches as well, and never what
//! a running build holds
//! ([the cache](../../../../docs/build/cache.md#it-does-not-grow-without-bound)).
//!
//! The one field of a configuration that is about where a machine is built
//! rather than what it is: the owner's, who wanted a project to be able to
//! say how much of a disk its builds may take. A build machine's operator
//! bounds the whole cache with `--cache-size` or `ATOMOS_CACHE_SIZE`
//! (Q-213), beside it: each cap is met by taking what it bounds.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::Size;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The smallest size a cache may be held to: a gibibyte, the packages of
/// an image's root and its compressed blocks. Below it a cap would take
/// what the very next build asks for, every build.
pub const SMALLEST: u64 = 1 << 30;

/// How much of the build machine's cache what the project's own builds alone
/// use may take (decision 0091).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    /// Described in [`Self::BLOCK`] as `size`.
    ///
    /// Bounds what the project's roots -- the records of its machines'
    /// builds -- alone reach.
    #[serde(default)]
    pub size: Option<Spanned<Size>>,
}

impl Described for Cache {
    const BLOCK: &'static Block = {
        let (size,) = match None::<&Self> {
            Some(Self { size }) => (Some(size),),
            None => (None,),
        };
        &Block {
            name: "Cache",
            help: "How much of the build machine's cache what the project's own builds alone use \
                   may take.",
            closed: true,
            fields: &[Field::of(
                size,
                "size",
                Kind::Narrowing,
                Absence::Nothing(
                    "none: reachability alone decides what the build machine's cache keeps -- what \
                        an image, a project or a record still uses, and nothing else. A size \
                        bounds what this project's roots alone reach, never what another project \
                        uses as well",
                ),
                "How much of the build machine's cache what only the project's own builds use \
                    may take, `80GiB`.",
            )],
        }
    };
}

impl Cache {
    /// How many bytes what the project's roots alone reach may take, where
    /// the project says.
    #[must_use]
    pub fn size_bytes(&self) -> Option<u64> {
        self.size.as_ref().map(|size| size.value.bytes())
    }
}

/// Check the block's own field.
///
/// # Errors
///
/// [`Error::Invalid`] for a size below [`SMALLEST`].
pub fn validate(path: &str, cache: &Cache) -> Result<(), Error> {
    if let Some(size) = &cache.size
        && size.value.bytes() < SMALLEST
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(size),
            field: "cache.size".to_owned(),
            problem: "smaller than one image's packages and blocks".to_owned(),
            expected: "1GiB at least: 20GiB, 80GiB".to_owned(),
            found: format!("{:?}", size.value.to_string()),
            remedy: "no smaller than a gibibyte, or every build would take from the cache what \
                     the next one asks for; leave it out, and what no image uses goes and \
                     nothing else"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::error::Error;
    use crate::project;

    /// A project of one machine, with `cache` written after it.
    fn with(cache: &str) -> String {
        format!("name: office\nmachines:\n  - name: gw\n    instances: one\n{cache}")
    }

    #[test]
    fn a_project_says_how_much_its_cache_may_hold_or_nothing() {
        let read = project::read(project::FILE, &with("cache:\n  size: 80GiB\n")).expect("read");
        assert_eq!(
            read.cache.as_ref().and_then(super::Cache::size_bytes),
            Some(80 << 30)
        );
        let read = project::read(project::FILE, &with("")).expect("read");
        assert!(read.cache.is_none(), "reachability alone");
        let read = project::read(project::FILE, &with("cache:\n  size: 1GiB\n")).expect("read");
        assert_eq!(
            read.cache.as_ref().and_then(super::Cache::size_bytes),
            Some(super::SMALLEST),
            "the smallest there is"
        );
    }

    #[test]
    fn a_cache_smaller_than_a_gibibyte_or_not_a_size_is_refused_at_its_line() {
        let Err(Error::Invalid(invalid)) =
            project::read(project::FILE, &with("cache:\n  size: 512MiB\n"))
        else {
            panic!("512MiB should be refused");
        };
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            ("cache.size", 6)
        );
        assert!(invalid.remedy.contains("gibibyte"), "{}", invalid.remedy);
        // Not a size, not a field of the block, and the block with nothing
        // in it, which says what leaving it out says.
        for refused in [
            "cache:\n  size: 80GB\n",
            "cache:\n  ceiling: 80GiB\n",
            "cache: {}\n",
        ] {
            assert!(
                project::read(project::FILE, &with(refused)).is_err(),
                "{refused:?}"
            );
        }
    }
}
