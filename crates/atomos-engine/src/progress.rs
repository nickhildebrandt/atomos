// SPDX-License-Identifier: Apache-2.0

//! What a build says while it happens, for whoever is watching it.
//!
//! A build takes a minute, and a minute of nothing on a terminal is a minute of
//! wondering whether it hangs. So a build works out every stage it will go
//! through before it begins the first -- the archive, each
//! step of the plan, the packing, each file it writes -- as its [`Stages`],
//! and says to the [`Progress`] its caller hands it as each begins and ends.
//! The command line draws that as the route; a test records it; a caller that
//! wants nothing passes [`Silent`].
//!
//! Not the log. What this says is a fixed set of moments, for a person
//! watching; what a build says for a person working out what it did goes
//! through atomos's events (`atomos_journal::event`).

use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::ModuleId;

use crate::plan::Plan;
use crate::watchdog::Bound;

/// How long each of the build's own phases may take (decision 0051): five
/// times the slowest measured, never under 30 seconds -- and where a phase
/// downloads, one request lost on the way besides ([`fetching`])
/// ([measurement 0082]). A wait for a file of the build's is no part of
/// any phase's clock ([`crate::watchdog`]). And what each limit counts, by
/// what the phase is (the decision's amendment of 2026-12-27): the clock
/// for a phase that waits on what is outside the build's process -- a
/// sandbox's programs, the network, a file written out -- or that works on
/// every processor; the processor time its own thread used for one that
/// works in memory on the thread that began it, which a full host
/// stretches on the clock and not in its work ([measurement 0459]).
///
/// [measurement 0082]: ../../../docs/measurements/0082-how-long-a-step-takes.md
/// [measurement 0459]: ../../../docs/measurements/0459-a-stage-under-six-builds-at-once.md
mod limits {
    use atomos_modulekit::limit::Limit;

    use crate::watchdog::Counted::{self, Clock, Processor};

    /// A phase's limit, and what it counts.
    pub(super) type Held = (Limit, Counted);

    /// A phase that fetches, its own work as `limit` sizes it, and besides
    /// one request the network loses -- a name not looked up, no
    /// connection, no answer begun -- waited out by the fetcher and asked
    /// again ([`atomos_oci::fetch::Settings::unanswered`], 71 seconds): the
    /// fetcher gives such a request up and asks again before the phase's
    /// limit ends the build. Its work is under a second even on a loaded
    /// build machine; a lost request waits as long as the fetcher lets it,
    /// and the release files' 30 seconds alone ended a build while one
    /// waited ([measurement 0082], 2026-12-24).
    ///
    /// [measurement 0082]: ../../../docs/measurements/0082-how-long-a-step-takes.md
    pub(super) fn fetching(limit: Limit) -> Held {
        (
            limit.and(atomos_oci::fetch::Settings::default().unanswered()),
            Clock,
        )
    }

    /// A phase that may wait for snapshot.debian.org's import of the state
    /// a record or a lock list names, its own work as `limit` sizes it: and
    /// besides the most a build waits for an import, all told
    /// ([`Patience::MOST`]). The patience is the build's, over every wait of
    /// it, so the whole of it may fall into any one of the phases that can
    /// wait -- the release files' (`Snapshot::locate`, and each release
    /// file's own import) and the indexes' (an index of an import not yet
    /// served) -- and each holds all of it. A package is never waited for.
    ///
    /// [`Patience::MOST`]: crate::snapshot::Patience::MOST
    pub(super) fn waiting(limit: Limit) -> Limit {
        limit.and(crate::snapshot::Patience::MOST)
    }

    /// One sandbox started and asked a question: under a second.
    pub(super) const SANDBOX: Held = (Limit::seconds(30), Clock);
    /// The release file, a few hundred kilobytes.
    pub(super) const RELEASE: Limit = Limit::seconds(30);
    /// The indexes, about ten mebibytes compressed and fifty-six unpacked.
    pub(super) const INDEXES: Limit = Limit::minutes(2);
    /// The downloads the steps want, asked for or fetched: besides, what
    /// each one's fetches take at the longest ([`crate::download::within`]).
    pub(super) const DOWNLOADS: Limit = Limit::seconds(30);
    /// The kernel taken out of the tree.
    pub(super) const KERNEL: Held = (Limit::seconds(30), Processor);
    /// The programs of atomos's own the modules run written in, each read
    /// once for what it needs to start.
    pub(super) const PROGRAMS: Held = (Limit::seconds(30), Processor);
    /// The vault written in.
    pub(super) const VAULT: Held = (Limit::seconds(30), Processor);
    /// Every path of the tree read once, on every processor: the clock's,
    /// as its threads' time is many times its own.
    pub(super) const AUDIT: Held = (Limit::minutes(1), Clock);
    /// The package database read, and the tree's files hashed on every
    /// processor: the clock's, as the audit's.
    pub(super) const INVENTORY: Held = (Limit::seconds(30), Clock);
    /// The package tooling taken out by its lists, and every program left
    /// read once for the interpreter it names.
    pub(super) const TOOLING: Held = (Limit::seconds(30), Processor);
    /// The tree laid out in the sandbox at the times it ships with and the
    /// image's cache builders run over it once (CONTRIBUTING §15.18), then
    /// the journal's catalogue files read and the stamps laid: the
    /// desktop's builders took 3.4 s at most (measurement 0082), five times
    /// which is under the floor.
    pub(super) const CACHES: Held = (Limit::seconds(30), Clock);
    /// The tree compressed: half a gibibyte for a desktop, each block kept
    /// in the build's cache as it is made -- written out.
    pub(super) const PACK: Held = (Limit::minutes(5), Clock);
    /// The initramfs and the unified kernel image put together, and signed
    /// by whatever signs: a key of the build machine's, or a device.
    pub(super) const BOOT: Held = (Limit::minutes(2), Clock);
    /// One file written: a disk image of the size of the image.
    pub(super) const OUTPUT: Held = (Limit::minutes(2), Clock);
}

/// How a stage ended: a step of the plan by its key, whichever way it
/// ended -- what the build's record joins the step's time with
/// (REQ-BUILD-17) -- and any other stage by its work done, or laid from the
/// output index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// A stage of the build's own work, not a step of the plan, did it.
    Done,
    /// A stage of the build's own work, not a step of the plan, whose
    /// output the output index named: laid from the cache, not made
    /// (roadmap M15.79). Its key is the record's `actions`', never its
    /// time's, which only a step of the plan's carries.
    Found,
    /// A step of the plan whose result was in the cache under `key`.
    FromTheCache {
        /// The step's key, whole, as the record's `steps` writes it.
        key: String,
    },
    /// A step of the plan that ran, its result kept under `key`.
    Ran {
        /// The step's key, whole, as the record's `steps` writes it.
        key: String,
    },
}

/// Whoever is watching a build.
///
/// Both methods have a body that does nothing, so a watcher says only what it
/// wants to hear about. A stage that began and did not end is the one the
/// build failed in: the error says why.
pub trait Progress: Sync {
    /// A stage began: its place among the [`Stages`], counting from nought.
    fn began(&self, stage: usize) {
        let _ = stage;
    }

    /// A stage ended.
    fn ended(&self, stage: usize, how: Ended) {
        let _ = (stage, how);
    }

    /// A stage that has not begun was found to have more to do than its
    /// limit allows for, and may take `more` besides: a step that installs
    /// packages, by what they weigh (decision 0051).
    fn allows(&self, stage: usize, more: std::time::Duration) {
        let _ = (stage, more);
    }

    /// What a stage that ended spent, just before it is said to have ended
    /// ([`crate::spent`]): what a build keeps of each stage in its record.
    fn spent(&self, stage: usize, spent: &crate::spent::Spent) {
        let _ = (stage, spent);
    }
}

/// Nobody watching.
#[derive(Debug, Clone, Copy, Default)]
pub struct Silent;

impl Progress for Silent {}

/// What a stage is, for whoever times a build by its phases (roadmap
/// M15.49): the phase of the work, and for a step of the plan the module
/// that does it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Whether the sandbox can be made, asked before anything is fetched.
    Check,
    /// The archive and what the steps download: the signed release files,
    /// the package indexes read, the pinned downloads.
    Fetch,
    /// A step of the plan, by the module that does it: its packages
    /// resolved, installed and configured, or its recipe built.
    Step(ModuleId),
    /// The tree made ready to ship: the kernel taken out, the vault put in,
    /// the tree audited, its packages recorded, the package tooling taken
    /// out.
    Assemble,
    /// The tree compressed.
    Pack,
    /// The initramfs and the unified kernel image put together, and signed.
    Boot,
    /// The unified kernel image written.
    Output,
}

impl Kind {
    /// The phase's word, as a timeline names it.
    #[must_use]
    pub const fn phase(self) -> &'static str {
        match self {
            Self::Check => "check",
            Self::Fetch => "fetch",
            Self::Step(_) => "step",
            Self::Assemble => "assemble",
            Self::Pack => "pack",
            Self::Boot => "boot",
            Self::Output => "output",
        }
    }

    /// The module that does the stage, for a step of the plan.
    #[must_use]
    pub fn module(self) -> Option<ModuleId> {
        match self {
            Self::Step(module) => Some(module),
            _ => None,
        }
    }
}

/// Every stage of one build, in the order it goes through them, known before
/// the first begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stages {
    names: Vec<String>,
    /// Each stage's limit, in the same order.
    bounds: Vec<Bound>,
    /// What each stage is, in the same order.
    kinds: Vec<Kind>,
    at: At,
}

/// Where each stage is among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct At {
    /// Asking whether the sandbox can be made, for a plan that installs:
    /// held against its first step the cache does not hold that installs.
    pub(crate) sandbox: Option<usize>,
    pub(crate) release: usize,
    pub(crate) indexes: usize,
    /// Pinning the downloads the steps want, for a plan that wants any
    /// ([`crate::download`]).
    pub(crate) downloads: Option<usize>,
    /// The plan's first step; the rest follow it.
    pub(crate) steps: usize,
    pub(crate) kernel: usize,
    /// Putting the programs of atomos's own the modules run in, where they
    /// run any.
    pub(crate) programs: Option<usize>,
    /// Putting the vault in, for a vault that opens at boot.
    pub(crate) vault: Option<usize>,
    pub(crate) audit: usize,
    pub(crate) inventory: usize,
    /// Taking the package tooling out (Q-402).
    pub(crate) tooling: usize,
    /// Building the image's caches over the finished tree, the tooling out,
    /// for a plan that installs (CONTRIBUTING §15.18, roadmap M15.102).
    pub(crate) caches: Option<usize>,
    pub(crate) pack: usize,
    pub(crate) boot: usize,
    /// Writing the UKI.
    pub(crate) outputs: usize,
}

/// The phase that pins the downloads `plan`'s steps want, where they want
/// any: its name, naming them, and its limit -- besides the phase's own,
/// what each download's fetches take at the longest ([`crate::download::within`]).
fn pinned(plan: &Plan) -> Option<(String, Limit)> {
    let wanted = plan.downloads();
    (!wanted.is_empty()).then(|| {
        let names: Vec<&str> = wanted.iter().map(|(wanted, _)| wanted.name()).collect();
        let fetching = wanted
            .iter()
            .map(|(wanted, _)| crate::download::within(*wanted))
            .fold(
                std::time::Duration::ZERO,
                std::time::Duration::saturating_add,
            );
        (
            format!("Pin downloads: {}", names.join(", ")),
            limits::DOWNLOADS.and(fetching),
        )
    })
}

impl Stages {
    /// The stages of a build of this plan, carrying the `programs` of
    /// atomos's own its modules run, and a vault or not -- and, where it
    /// `waits` for snapshot.debian.org's import of the archive's state its
    /// record or lock list names ([`crate::lock::waits`]), its phases that
    /// can wait holding the wait ([`limits::waiting`]). A build that names
    /// no state never waits, and keeps their own limits.
    pub(crate) fn of(plan: &Plan, (programs, vaulted): (&[&str], bool), waits: bool) -> Self {
        let mut listed = Listed::default();
        let mut next = |name: &str, kind, limit| listed.phase(name.to_owned(), kind, limit);
        let waiting = |limit| if waits { limits::waiting(limit) } else { limit };
        let [release, indexes] = [
            (
                "Verify signed Debian archive release",
                waiting(limits::RELEASE),
            ),
            ("Read package indexes", waiting(limits::INDEXES)),
        ]
        .map(|(name, limit)| next(name, Kind::Fetch, limits::fetching(limit)));
        let downloads =
            pinned(plan).map(|(name, limit)| next(&name, Kind::Fetch, limits::fetching(limit)));
        // Once the archive and the pins say which steps the cache holds, and
        // before a package is fetched.
        let sandbox = plan
            .installs()
            .then(|| next("Check build sandbox", Kind::Check, limits::SANDBOX));
        let steps = listed.names.len();
        for planned in &plan.steps {
            let step = &planned.step;
            let from = step
                .declared
                .as_ref()
                .map_or_default(|declared| format!(", from {declared}"));
            listed.add(
                (step.summary.clone(), Kind::Step(planned.module)),
                Bound::clock(
                    format!("step {:?} (module {}{from})", step.summary, planned.module),
                    step.limit,
                ),
            );
        }
        let mut next = |name: &str, kind, limit| listed.phase(name.to_owned(), kind, limit);
        let kernel = next(
            "Extract kernel for boot image",
            Kind::Assemble,
            limits::KERNEL,
        );
        let programs = (!programs.is_empty()).then(|| {
            let named = format!("Install atomos's programs: {}", programs.join(", "));
            next(&named, Kind::Assemble, limits::PROGRAMS)
        });
        let vault = vaulted.then(|| next("Install the vault", Kind::Assemble, limits::VAULT));
        let [audit, inventory, tooling] = [
            ("Audit root filesystem for shipping", limits::AUDIT),
            ("Record installed packages", limits::INVENTORY),
            ("Remove package tooling", limits::TOOLING),
        ]
        .map(|(name, limit)| next(name, Kind::Assemble, limit));
        let caches = plan
            .installs()
            .then(|| next("Build the image's caches", Kind::Assemble, limits::CACHES));
        let [pack, boot, outputs] = [
            (
                "Compress root filesystem (squashfs, zstd)",
                Kind::Pack,
                limits::PACK,
            ),
            (
                "Assemble initramfs and unified kernel image",
                Kind::Boot,
                limits::BOOT,
            ),
            ("Write unified kernel image", Kind::Output, limits::OUTPUT),
        ]
        .map(|(name, kind, limit)| next(name, kind, limit));
        let Listed {
            names,
            bounds,
            kinds,
        } = listed;
        Self {
            names,
            bounds,
            kinds,
            at: At {
                sandbox,
                release,
                indexes,
                downloads,
                steps,
                kernel,
                programs,
                vault,
                audit,
                inventory,
                tooling,
                caches,
                pack,
                boot,
                outputs,
            },
        }
    }

    /// What each stage is called, in order.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Each stage's limit, in the order of [`Stages::names`].
    pub(crate) fn bounds(&self) -> &[Bound] {
        &self.bounds
    }

    /// What each stage is, in the order of [`Stages::names`].
    #[must_use]
    pub fn kinds(&self) -> &[Kind] {
        &self.kinds
    }

    /// Where each stage is among them.
    pub(crate) fn at(&self) -> &At {
        &self.at
    }

    /// These stages up to the plan's last step, and none after it: what a
    /// run of the steps alone goes through, which assembles nothing
    /// ([`crate::build::recipes`]).
    #[must_use]
    pub fn through_the_steps(mut self) -> Self {
        let kept = self.at.kernel;
        self.names.truncate(kept);
        self.bounds.truncate(kept);
        self.kinds.truncate(kept);
        self
    }
}

/// The stages, as [`Stages::of`] lists them.
#[derive(Default)]
struct Listed {
    names: Vec<String>,
    bounds: Vec<Bound>,
    kinds: Vec<Kind>,
}

impl Listed {
    /// One more stage, of a kind, held as `bound` says: its place.
    fn add(&mut self, (name, kind): (String, Kind), bound: Bound) -> usize {
        self.bounds.push(bound);
        self.kinds.push(kind);
        self.names.push(name);
        self.names.len() - 1
    }

    /// One more of the build's own phases, held as `held` says.
    fn phase(&mut self, name: String, kind: Kind, (limit, counted): limits::Held) -> usize {
        let bound = Bound {
            what: format!("stage {name:?}"),
            limit,
            counted,
        };
        self.add((name, kind), bound)
    }
}

/// A part of a build's progress whose stages are counted from `first`: the
/// steps of the plan are its own count to the run, and a place among the
/// stages to whoever watches.
pub(crate) struct Shifted<'a> {
    pub(crate) first: usize,
    pub(crate) to: &'a dyn Progress,
}

impl Progress for Shifted<'_> {
    fn began(&self, stage: usize) {
        self.to.began(self.first + stage);
    }

    fn ended(&self, stage: usize, how: Ended) {
        self.to.ended(self.first + stage, how);
    }

    fn allows(&self, stage: usize, more: std::time::Duration) {
        self.to.allows(self.first + stage, more);
    }

    fn spent(&self, stage: usize, spent: &crate::spent::Spent) {
        self.to.spent(self.first + stage, spent);
    }
}

/// Go through one stage: say it began, do it, and say it ended -- unless it
/// failed, which the error says.
pub(crate) fn stage<T, E>(
    progress: &dyn Progress,
    at: usize,
    work: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    progress.began(at);
    let done = work()?;
    progress.ended(at, Ended::Done);
    Ok(done)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::{Ended, Kind, Progress, Shifted, Stages, stage};

    /// A watcher that writes down what it hears.
    #[derive(Default)]
    struct Heard(Mutex<Vec<String>>);

    impl Heard {
        fn taken(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().expect("not poisoned"))
        }
    }

    impl Progress for Heard {
        fn began(&self, stage: usize) {
            self.0
                .lock()
                .expect("not poisoned")
                .push(format!("began {stage}"));
        }

        fn ended(&self, stage: usize, how: Ended) {
            self.0
                .lock()
                .expect("not poisoned")
                .push(format!("ended {stage} {how:?}"));
        }

        fn allows(&self, stage: usize, more: Duration) {
            self.0
                .lock()
                .expect("not poisoned")
                .push(format!("allows {stage} {}s", more.as_secs()));
        }

        fn spent(&self, stage: usize, spent: &crate::spent::Spent) {
            self.0
                .lock()
                .expect("not poisoned")
                .push(format!("spent {stage} {}s", spent.wall.as_secs()));
        }
    }

    #[test]
    fn a_shifted_part_says_each_stage_at_its_place_among_all() {
        let heard = Heard::default();
        let shifted = Shifted {
            first: 5,
            to: &heard,
        };
        shifted.began(1);
        shifted.allows(1, Duration::from_secs(30));
        shifted.spent(1, &crate::spent::Spent::default());
        shifted.ended(
            1,
            Ended::FromTheCache {
                key: "a key".to_owned(),
            },
        );
        assert_eq!(
            heard.taken(),
            [
                "began 6",
                "allows 6 30s",
                "spent 6 0s",
                "ended 6 FromTheCache { key: \"a key\" }"
            ]
        );
    }

    #[test]
    fn every_phase_that_fetches_outlasts_a_request_the_network_lost() {
        // Measurement 0082, 2026-12-24: the release files' work is under a
        // second on a loaded machine, and a build ended at the phase's 30
        // seconds while a request waited on the network. Each phase that
        // fetches lets the fetcher give such a request up and ask again; a
        // phase that fetches nothing keeps its own limit.
        let plan = crate::plan::Plan { steps: Vec::new() };
        let stages = Stages::of(&plan, (&[], false), false);
        let unanswered = atomos_oci::fetch::Settings::default().unanswered();
        let limited: Vec<(&str, Kind, Duration)> = stages
            .names()
            .iter()
            .zip(stages.kinds())
            .zip(stages.bounds())
            .map(|((name, kind), bound)| (name.as_str(), *kind, bound.limit.duration()))
            .collect();
        let seconds = Duration::from_secs;
        assert_eq!(
            limited[..3],
            [
                (
                    "Verify signed Debian archive release",
                    Kind::Fetch,
                    seconds(30) + unanswered
                ),
                (
                    "Read package indexes",
                    Kind::Fetch,
                    seconds(120) + unanswered
                ),
                ("Extract kernel for boot image", Kind::Assemble, seconds(30)),
            ]
        );
        assert_eq!(unanswered, seconds(71), "the fetcher's own patience");
    }

    #[test]
    fn a_phase_that_may_wait_for_snapshot_debian_org_holds_the_whole_wait() {
        // The desktop built twice from its record, 2026-12-27: the archive's
        // state the record named was an hour old, snapshot.debian.org had
        // not imported it, and the release files' 101 seconds ended the
        // build while it waited, as its patience lets it, 30 minutes. Each
        // phase that can wait holds the whole patience besides its own
        // limit, derived from it; every other phase keeps its own.
        let plan = crate::plan::Plan { steps: Vec::new() };
        let limits = |waits| {
            let stages = Stages::of(&plan, (&[], false), waits);
            stages
                .bounds()
                .iter()
                .map(|bound| bound.limit.duration())
                .collect::<Vec<_>>()
        };
        let (own, held) = (limits(false), limits(true));
        let most = crate::snapshot::Patience::MOST;
        assert_eq!(
            held[..2],
            [
                super::limits::fetching(super::limits::RELEASE).0.duration() + most,
                super::limits::fetching(super::limits::INDEXES).0.duration() + most,
            ],
            "the release files' and the indexes'"
        );
        assert_eq!(held[..2], [own[0] + most, own[1] + most]);
        assert_eq!(held[2..], own[2..], "every other phase as it was");
    }

    #[test]
    fn a_phase_that_works_in_memory_is_held_to_its_processor_time_and_the_rest_to_the_clock() {
        // Measurement 0459, 2026-12-27: six builds at once ended "Remove
        // package tooling", which works in memory, at its thirty seconds on
        // the clock. A phase that waits on what is outside the build's
        // process -- a sandbox's programs, the network, a file written --
        // or that works on every processor keeps the clock.
        use crate::watchdog::Counted::{Clock, Processor};
        let plan = crate::plan::Plan { steps: Vec::new() };
        let stages = Stages::of(&plan, (&["atomos-time"], true), false);
        let counted: Vec<(&str, crate::watchdog::Counted)> = stages
            .names()
            .iter()
            .zip(stages.bounds())
            .map(|(name, bound)| (name.as_str(), bound.counted))
            .collect();
        assert_eq!(
            counted,
            [
                ("Verify signed Debian archive release", Clock),
                ("Read package indexes", Clock),
                ("Extract kernel for boot image", Processor),
                ("Install atomos's programs: atomos-time", Processor),
                ("Install the vault", Processor),
                ("Audit root filesystem for shipping", Clock),
                ("Record installed packages", Clock),
                ("Remove package tooling", Processor),
                ("Compress root filesystem (squashfs, zstd)", Clock),
                ("Assemble initramfs and unified kernel image", Clock),
                ("Write unified kernel image", Clock),
            ]
        );
    }

    /// A download's address that names the month, and one that names none.
    const MONTHLY: &str = "https://example.org/countries-{month}.csv.gz";
    const UNDATED: &str = "https://example.org/countries.csv.gz";

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever size a module asks a download to be at most, and
        /// whether its address names the month: the phase that pins it
        /// allows the fetcher's whole fetch of it, all its attempts
        /// (`Settings::longest`), and the month before's request, one lost
        /// before it --
        /// so a download that cannot be had is said by the fetcher's reason,
        /// never by the phase's limit. Until 2026-12-26 the phase allowed
        /// two seconds a mebibyte while the fetcher waited a body out at 128
        /// KiB a second: db-ip's 64 MiB at most, 158 s against 512 s an
        /// attempt.
        #[test]
        fn the_phase_that_pins_downloads_outlasts_every_fetch_of_them(
            most in proptest::prelude::any::<u64>(),
            monthly in proptest::prelude::any::<bool>(),
        ) {
            let wanted = atomos_modulekit::download::Wanted {
                name: "countries",
                template: if monthly { MONTHLY } else { UNDATED },
                most,
                sha256: None,
                git: None,
                version: None,
                purl: None,
                carried: None,
                module: None,
            };
            let settings = atomos_oci::fetch::Settings::default();
            let asked_before = if monthly {
                settings.unanswered().saturating_add(settings.answered())
            } else {
                Duration::ZERO
            };
            proptest::prop_assert!(
                crate::download::within(crate::download::Asked::Wanted(&wanted))
                    >= settings.longest(most).saturating_add(asked_before)
            );
        }
    }

    #[test]
    fn a_stage_that_fails_began_and_never_ended() {
        let heard = Heard::default();
        assert_eq!(stage(&heard, 3, || Ok::<_, ()>(42)), Ok(42));
        assert_eq!(heard.taken(), ["began 3", "ended 3 Done"]);
        assert_eq!(stage(&heard, 4, || Err::<(), _>("refused")), Err("refused"));
        assert_eq!(heard.taken(), ["began 4"]);
    }
}
