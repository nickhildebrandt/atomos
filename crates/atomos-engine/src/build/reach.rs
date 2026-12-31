// SPDX-License-Identifier: Apache-2.0

//! Where a build reaches Debian's archives: the mirrors chosen for it, by a
//! race or a setting, and how long the raced one took to answer.

use atomos_config::warnings::Warning;
use atomos_modulekit::registry::Registry;

use super::{At, Error, Progress};
use crate::store::Cache;
use crate::{plan, upstream};

/// Where a build reaches Debian's archives ([`crate::mirror::race`]) -- and
/// how long the raced mirror took to answer the release file it was raced
/// on this time, which tells whether its line still holds what it won with.
pub(super) struct Reach {
    /// How the archives' mirrors were chosen; none for a build that was
    /// given no setting, a test's, or one from a record.
    pub(super) chosen: Option<crate::mirror::race::Chosen>,
    /// Where each archive is taken from.
    pub(super) mirrors: crate::mirror::Mirrors,
    /// The raced mirror's address of the release file it was raced on.
    pub(super) release: Option<String>,
    /// That file as the race verified it, where a race ran now: taken in
    /// place of asking for it again.
    pub(super) answer: std::sync::Mutex<Option<Vec<u8>>>,
    /// How long its answer took, where it was asked.
    pub(super) took: std::sync::Mutex<Option<std::time::Duration>>,
}

impl Reach {
    /// The build machine's `setting` reached for a build that `installs`
    /// or not: a race run where it calls for one, by `fetcher`'s scheduler
    /// -- once a run of several machines, `kept`, that race alike.
    pub(super) fn of(
        setting: Option<crate::mirror::race::Setting>,
        (registry, cache): (&Registry, &Cache),
        (fetcher, kept): (&atomos_oci::fetch::Fetcher, Option<&crate::supply::Kept>),
        installs: bool,
    ) -> Self {
        let race = |setting: &crate::mirror::race::Setting| {
            crate::supply::reached(setting, (registry, cache), fetcher, installs)
        };
        Self::chosen(setting.map(|setting| match kept {
            Some(kept) => kept.reached((setting, installs), race),
            None => race(&setting),
        }))
    }

    /// A build that reaches Debian's archives as `chosen` says.
    pub(super) fn chosen(mut chosen: Option<crate::mirror::race::Chosen>) -> Self {
        let answer = chosen.as_mut().and_then(|chosen| chosen.answer.take());
        let mirrors = chosen
            .as_ref()
            .map_or_else(crate::mirror::Mirrors::network, |chosen| {
                chosen.mirrors.clone()
            });
        let release = chosen
            .as_ref()
            .and_then(|chosen| Some(format!("{}/{}", chosen.raced()?, chosen.on.as_deref()?)));
        Self {
            chosen,
            mirrors,
            release,
            answer: std::sync::Mutex::new(answer),
            took: std::sync::Mutex::new(None),
        }
    }

    /// `files`, timed where it fetches the raced mirror's release file --
    /// and that file as the race verified it, where a race ran now.
    pub(super) fn timed<'a>(
        &'a self,
        files: &'a (dyn Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync),
    ) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync + 'a {
        move |url: &str| {
            let raced = (self.release.as_deref() == Some(url))
                .then(|| {
                    self.answer
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                })
                .flatten();
            if let Some(bytes) = raced {
                return Ok(bytes);
            }
            let started = std::time::Instant::now();
            let answer = files(url);
            if self.release.as_deref() == Some(url) && answer.is_ok() {
                *self
                    .took
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(started.elapsed());
            }
            answer
        }
    }

    /// What `plan` installs is installed from ([`crate::supply::supplied`]),
    /// its release files fetched by `files` from these mirrors, timed -- or
    /// what a machine of the run, `kept`, heard that asked alike.
    pub(super) fn supplied(
        &self,
        taken: (
            Option<&crate::recorded::Recorded>,
            Option<&crate::lock::Locking>,
        ),
        around: (&Registry, &Cache),
        plan: &plan::Plan,
        files: &(dyn Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync),
        (progress, at, kept): (&dyn Progress, &At, Option<&crate::supply::Kept>),
    ) -> Result<crate::supply::Supply, Error> {
        let stages = crate::supply::Stages {
            release: at.release,
            indexes: at.indexes,
        };
        let fetch = self.timed(files);
        crate::supply::supplied(
            taken,
            around,
            plan,
            (&fetch, &self.mirrors),
            (progress, stages, kept),
        )
    }

    /// The places of this build's mirrors among `passed`, each a package's
    /// place the fetch scheduler did not take it from
    /// ([`atomos_oci::fetch::Fetcher::passed_over`]).
    pub(super) fn mirrors_among(
        &self,
        passed: Vec<atomos_oci::fetch::PassedOver>,
    ) -> Vec<crate::mirror::PassedOver> {
        passed
            .into_iter()
            .filter(|passed| {
                self.mirrors
                    .mirrored()
                    .any(|(_, base, _)| passed.place.starts_with(base))
            })
            .map(|passed| crate::mirror::PassedOver {
                place: passed.place,
                why: passed.why,
            })
            .collect()
    }

    /// What a build says of a mirror the build machine names that follows
    /// Debian no more, as `upstream` says ([`crate::mirror::behind_warning`]).
    pub(super) fn behind(&self, upstream: &upstream::Asked) -> Option<Warning> {
        let chosen = self.chosen.as_ref()?;
        crate::mirror::behind_warning(chosen, upstream, std::time::SystemTime::now())
    }

    /// What the build's summary says of its mirror, where it installs: how
    /// it was chosen, and -- where the raced mirror was passed over, by any
    /// place of `passed_over`, or slowed -- that the next build races again
    /// ([`crate::mirror::race::Chosen::judged`]).
    pub(super) fn said(
        &self,
        cache: &Cache,
        installs: bool,
        passed_over: &[crate::mirror::PassedOver],
    ) -> Option<String> {
        let chosen = self.chosen.as_ref().filter(|_| installs)?;
        let given_up = chosen.raced().is_some_and(|base| {
            passed_over
                .iter()
                .any(|passed| passed.place.starts_with(base.as_str()))
        });
        let took = *self
            .took
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(match chosen.judged(cache, given_up, took) {
            Some(why) => format!("{chosen}; {why}"),
            None => chosen.to_string(),
        })
    }
}
