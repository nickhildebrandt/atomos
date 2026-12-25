// SPDX-License-Identifier: Apache-2.0

//! Endurance (Q-266, roadmap M0.138): a machine's resources sampled through
//! the long run, each judged by its slope -- and the line the test daemon
//! says each judgement in, which `atomos test` reads (`docs/boot/testd.md`,
//! "Asked on its line").
//!
//! ```text
//! TESTD endured lasts memory machine<TAB>412 of 2014 MiB ...
//! TESTD endured exhausts descriptors system.slice/unbound.service<TAB>...
//! TESTD endured summary 141 last, 1 exhausts, 3 unjudged
//! ```
//!
//! (each `<TAB>` a tab)
//!
//! ## The judgement
//!
//! A resource is a level and the ceiling it is exhausted at, sampled every
//! [`EVERY`] of the machine's own clock. Of its samples after
//! [`WARM_UP`], the slope is estimated and bounded, and a growth that would
//! exhaust what is left within [`HORIZON`] fails:
//!
//! - **The slope is Sen's** (Sen, 1968; Theil, 1950): the median of the
//!   slopes between every two samples. A single outlier -- a cache filled
//!   at once, a journal file opened, a burst of connections -- moves it by
//!   one rank, not by its size, where least squares would follow it; and a
//!   resource's samples are anything but normal: steps, plateaus, saws.
//! - **Its interval is Kendall's**, the distribution-free one of the same
//!   statistic (Sen, 1968; Gilbert, *Statistical Methods for Environmental
//!   Pollution Monitoring*, 1987, section 16.5): the ranks of the ordered
//!   slopes that the variance of Kendall's S, corrected for ties, puts
//!   [`Z_INTERVAL`] standard deviations either side of the median, at a
//!   confidence of 99 % -- the one atomos's comparisons of times take
//!   (`atomos-ci`'s bench).
//! - **Samples in a row are not independent.** A resource that steps up
//!   and stays has residuals correlated in time, and an interval that took
//!   them for independent ones would be too narrow. The variance is
//!   widened by Hamed and Rao's factor (Hamed and Rao, "A modified
//!   Mann-Kendall trend test for autocorrelated data", Journal of Hydrology
//!   204, 1998): every autocorrelation of the detrended series' ranks that
//!   is significant at 5 % adds to it. A factor below one -- correlation
//!   that alternates -- is taken as one: it would narrow the interval the
//!   verdict rests on.
//! - **What is left** is the last sample's ceiling less the fitted line's
//!   level there (its intercept the median of each sample less the slope's
//!   part, as Sen's is), so that one high or low last sample moves nothing.
//! - **A growth fails where it is shown, never where noise or one step
//!   merely allows it.** The slope that would use up what is left in
//!   exactly [`HORIZON`] is the bound. A resource exhausts where the
//!   interval's low end is above the bound: the growth proven at 99 %.
//!   Where nothing is left, it exhausts whatever its slope. Everything else
//!   lasts: a noisy flat series whose interval reaches past the bound, a
//!   step that fills once and stays. No point estimate alone -- of the
//!   whole run or of a part of it -- fails a resource: one comes out above
//!   a bound near nought in every other run of a flat resource near its
//!   ceiling. atomos's comparison of times judges so too (`atomos-ci`'s
//!   bench: slower only where its interval is). The interval's high end,
//!   the steepest slope the samples allow, is said beside the verdict.
//! - **The journal is held to its share**, not judged by its slope:
//!   journald removes its oldest files where they reach the share it keeps
//!   them to (`MAX_USE`; decision 0295), so a journal at its share is one
//!   working as it should. It fails only where it holds more than the
//!   share -- journald broke its own bound. Its growth is judged once,
//!   with its file system's, whose ceiling the share is kept from.
//! - **Fewer than [`MINIMUM`] samples after the warm-up judge nothing:** a
//!   subject that came or went during the run is said so, and the
//!   machine's own -- which lasts the whole run -- fails then, as a run too
//!   short to prove anything. The warm-up is counted from each resource's
//!   own first sample: a unit that starts during the run warms up as one
//!   that ran from its start.
//!
//! ## Why one hour of warm-up, every ten minutes, thirty days
//!
//! The long run's machine has its periods short where they are built so
//! (`ATOMOS_PERIODS=short`, docs/planning/the-long-run.md): the keyring's
//! intermediate, an hour. After an hour it and every period shorter have
//! run once and made what they keep; what grows after that grows with
//! time. A period still long -- a daily timer -- steps a level once in the
//! run, and a step is not a sustained growth. Ten minutes of the machine's own is a few hundred
//! samples in the 36 hours Q-266 asks and few wake-ups: what wakes an idle
//! machine on the virtual clock costs its age (measurement 0166). Thirty
//! days is the row's (M0.138): a machine that runs for a month between two
//! updates has not run out of anything.

use std::time::Duration;

use crate::answer::PREFIX;

/// How often the machine's resources are sampled, on its own clock.
pub const EVERY: Duration = Duration::from_mins(10);

/// How long after a resource's first sample its samples begin to count:
/// every short period has run once by then.
pub const WARM_UP: Duration = Duration::from_hours(1);

/// How long a resource has to last at the slope its samples show.
pub const HORIZON: Duration = Duration::from_hours(30 * 24);

/// The fewest samples after the warm-up a slope is judged from: below ten,
/// the normal approximation of Kendall's S that the interval rests on no
/// longer holds (Kendall, *Rank Correlation Methods*, 1975).
pub const MINIMUM: usize = 10;

/// The standard normal quantile of 0.995: a two-sided interval of 99 %.
pub const Z_INTERVAL: f64 = 2.575_829_303_548_900_4;

/// The standard normal quantile of 0.975: an autocorrelation significant at
/// 5 %, two-sided, as Hamed and Rao count it.
pub const Z_CORRELATION: f64 = 1.959_963_984_540_054;

/// The subject of what the machine as a whole holds.
pub const MACHINE: &str = "machine";

/// What follows [`PREFIX`] on an endurance line.
pub const ENDURED: &str = "endured ";

/// What a resource is sampled as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// Memory in use, against all there is, or a unit's `MemoryMax`.
    Memory,
    /// Open descriptors, against the open-file limit.
    Descriptors,
    /// Tasks, against the kernel's limit, or a unit's `TasksMax`.
    Threads,
    /// The bytes the journal's files take, against the share of their file
    /// system journald keeps them to.
    Journal,
    /// The bytes a file system holds, against its size.
    Disk,
    /// The inodes a file system holds, against its count.
    Inodes,
}

impl Resource {
    /// Every resource, in the order they are said.
    pub const ALL: [Self; 6] = [
        Self::Memory,
        Self::Descriptors,
        Self::Threads,
        Self::Journal,
        Self::Disk,
        Self::Inodes,
    ];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Descriptors => "descriptors",
            Self::Threads => "threads",
            Self::Journal => "journal",
            Self::Disk => "disk",
            Self::Inodes => "inodes",
        }
    }

    /// What it is counted in.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::Memory | Self::Journal | Self::Disk => "bytes",
            Self::Descriptors => "descriptors",
            Self::Threads => "threads",
            Self::Inodes => "inodes",
        }
    }

    /// The resource a word says, where it is one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|resource| resource.word() == word)
    }
}

/// What holds a resource: [`MACHINE`], a unit's control group by its path
/// below the hierarchy's root, a file system by where it is mounted. One
/// word: never empty, and no whitespace or control character in it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject(String);

impl Subject {
    /// `name` as a subject, where it is one word.
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        (!name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c.is_control()))
            .then(|| Self(name.to_owned()))
    }

    /// The machine as a whole.
    #[must_use]
    pub fn machine() -> Self {
        Self(MACHINE.to_owned())
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// One sample of a resource: when, on the machine's own clock since the
/// sampling began, how much was held, and at how much it is exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// When it was taken.
    pub at: Duration,
    /// What was held.
    pub level: u64,
    /// What exhausts it.
    pub ceiling: u64,
}

/// A slope and its interval, each per second.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Trend {
    /// Sen's estimate.
    pub slope: f64,
    /// The interval's low end.
    pub low: f64,
    /// Its high end: the steepest slope the samples allow.
    pub high: f64,
    /// The fitted line's level at the last sample.
    pub level: f64,
}

/// Sen's slope of `samples`, its 99 % interval and the fitted level at the
/// last of them; none where fewer than two were taken at different times.
#[must_use]
pub fn trend(samples: &[Sample]) -> Option<Trend> {
    let points = points(samples);
    let slopes = slopes(&points);
    let slope = median(&slopes)?;
    // Each level less the slope's part, from the first sample: a level or
    // a time the same distance from the first one detrends the same,
    // whatever either began at.
    let &(first_t, first_y) = points.first()?;
    let detrended: Vec<f64> = points
        .iter()
        .map(|&(t, y)| (y - first_y) - slope * (t - first_t))
        .collect();
    let mut residuals = detrended.clone();
    residuals.sort_by(f64::total_cmp);
    let intercept = median(&residuals)?;
    let last = points.last().map_or(0.0, |&(t, _)| t - first_t);
    let spread = Z_INTERVAL * (variance(&points) * widening(&detrended)).sqrt();
    let count = as_float_count(slopes.len());
    // Gilbert's ranks, one-based: the low end the M1-th slope, the high end
    // the (M2 + 1)-th, each rounded outward.
    let low_rank = ((count - spread) / 2.0).floor().max(1.0);
    let high_rank = (f64::midpoint(count, spread) + 1.0).ceil().min(count);
    let at = |rank: f64| slopes.get(rank_index(rank)).copied();
    Some(Trend {
        slope,
        low: at(low_rank)?,
        high: at(high_rank)?,
        level: first_y + intercept + slope * last,
    })
}

/// Each sample as a point: its time in seconds, its level.
fn points(samples: &[Sample]) -> Vec<(f64, f64)> {
    samples
        .iter()
        .map(|sample| (sample.at.as_secs_f64(), as_float(sample.level)))
        .collect()
}

/// The slopes between every two of `points` taken at different times, in
/// order.
fn slopes(points: &[(f64, f64)]) -> Vec<f64> {
    let mut slopes: Vec<f64> = Vec::new();
    for (index, &(t, y)) in points.iter().enumerate() {
        for &(later_t, later_y) in points.get(index + 1..).unwrap_or_default() {
            // Two samples at one instant have no slope between them.
            let apart = later_t - t;
            if apart.abs() > 0.0 {
                slopes.push((later_y - y) / apart);
            }
        }
    }
    slopes.sort_by(f64::total_cmp);
    slopes
}

/// A count as a float: exact below 2^53, which no count of samples or
/// slopes reaches.
#[expect(
    clippy::cast_precision_loss,
    reason = "a count of samples or of their pairs, far below 2^53"
)]
fn as_float_count(count: usize) -> f64 {
    count as f64
}

/// A level as a float: exact below 2^53 bytes, eight pebibytes.
#[expect(
    clippy::cast_precision_loss,
    reason = "a level of bytes or of things counted; below 2^53 exact, above it within a part in 2^53, which no verdict turns on"
)]
fn as_float(level: u64) -> f64 {
    level as f64
}

/// A rank, one-based and already within one and the count, as an index.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole rank of at least one, rounded and clamped by its caller"
)]
fn rank_index(rank: f64) -> usize {
    (rank as usize).saturating_sub(1)
}

/// The median of `sorted`, none of nothing.
fn median(sorted: &[f64]) -> Option<f64> {
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted.get(middle).copied()
    } else {
        Some(f64::midpoint(
            *sorted.get(middle.checked_sub(1)?)?,
            *sorted.get(middle)?,
        ))
    }
}

/// The variance of Kendall's S over `points`, corrected for ties among the
/// levels: `[n(n-1)(2n+5) - sum t(t-1)(2t+5)] / 18`, each `t` the size of a
/// group of equal levels.
fn variance(points: &[(f64, f64)]) -> f64 {
    let term = |n: usize| {
        let n = as_float_count(n);
        n * (n - 1.0) * (2.0 * n + 5.0)
    };
    let mut levels: Vec<f64> = points.iter().map(|&(_, y)| y).collect();
    levels.sort_by(f64::total_cmp);
    let ties: f64 = levels
        .chunk_by(|a, b| a.total_cmp(b).is_eq())
        .map(|group| term(group.len()))
        .sum();
    (term(points.len()) - ties) / 18.0
}

/// Hamed and Rao's factor for `detrended`, the levels less the slope's part
/// in their order of time: one plus every significant autocorrelation of
/// their ranks, weighted as the variance of S weighs pairs that far apart,
/// and never below one.
fn widening(detrended: &[f64]) -> f64 {
    let n = detrended.len();
    if n < 3 {
        return 1.0;
    }
    let ranks = ranks(detrended);
    let mean = f64::midpoint(as_float_count(n), 1.0);
    let deviation: Vec<f64> = ranks.iter().map(|rank| rank - mean).collect();
    let spread: f64 = deviation.iter().map(|d| d * d).sum();
    // Every level equal: nothing to correlate.
    if spread <= 0.0 {
        return 1.0;
    }
    let size = as_float_count(n);
    let significant = Z_CORRELATION / size.sqrt();
    let mut sum = 0.0;
    for lag in 1..n - 2 {
        let correlation: f64 = deviation
            .iter()
            .zip(deviation.get(lag..).unwrap_or_default())
            .map(|(a, b)| a * b)
            .sum::<f64>()
            / spread;
        if correlation.abs() > significant {
            let k = as_float_count(n - lag);
            sum += k * (k - 1.0) * (k - 2.0) * correlation;
        }
    }
    (1.0 + 2.0 * sum / (size * (size - 1.0) * (size - 2.0))).max(1.0)
}

/// The ranks of `values`, one-based, equal values sharing their mean rank.
fn ranks(values: &[f64]) -> Vec<f64> {
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|&a, &b| values[a].total_cmp(&values[b]));
    let mut ranks = vec![0.0; values.len()];
    let mut start = 0;
    while start < order.len() {
        let mut end = start + 1;
        while end < order.len() && values[order[end]].total_cmp(&values[order[start]]).is_eq() {
            end += 1;
        }
        // Ranks start + 1 to end, one-based: their mean.
        let shared = as_float_count(start + 1 + end) / 2.0;
        for &index in &order[start..end] {
            ranks[index] = shared;
        }
        start = end;
    }
    ranks
}

/// What a resource's samples came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// It lasts beyond [`HORIZON`] at the steepest slope its samples allow:
    /// `lasts`.
    Lasts,
    /// It is exhausted within [`HORIZON`], or is already: `exhausts`.
    Exhausts,
    /// Too few samples after the warm-up to judge: `unjudged`.
    Unjudged,
}

impl Verdict {
    /// Every verdict.
    pub const ALL: [Self; 3] = [Self::Lasts, Self::Exhausts, Self::Unjudged];

    /// The word the line says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Lasts => "lasts",
            Self::Exhausts => "exhausts",
            Self::Unjudged => "unjudged",
        }
    }

    /// The verdict a word says, where it is one.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|verdict| verdict.word() == word)
    }
}

/// One resource of one subject, judged: the line the daemon says it in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endured {
    /// What came of it.
    pub verdict: Verdict,
    /// What was sampled.
    pub resource: Resource,
    /// Of what.
    pub subject: Subject,
    /// Why, in words, with the figures.
    pub reason: String,
}

impl Endured {
    /// `samples` of `resource` held by `subject`, in the order they were
    /// taken, judged: those after the warm-up's end -- [`WARM_UP`] after
    /// the first of them -- by their slope.
    #[must_use]
    pub fn judged(resource: Resource, subject: Subject, samples: &[Sample]) -> Self {
        let began = samples.first().map_or(Duration::ZERO, |first| first.at);
        let counted: Vec<Sample> = samples
            .iter()
            .filter(|sample| sample.at >= began + WARM_UP)
            .copied()
            .collect();
        let unit = resource.unit();
        let (verdict, reason) = match (counted.len() >= MINIMUM, trend(&counted), counted.last()) {
            (true, _, Some(last)) if resource == Resource::Journal => {
                held_to_share(*last, counted.len())
            }
            (true, Some(trend), Some(last)) => {
                concluded(trend, last.ceiling, (unit, counted.len()))
            }
            _ => (
                Verdict::Unjudged,
                format!(
                    "{} samples after the warm-up, of the {MINIMUM} a slope is judged from",
                    counted.len()
                ),
            ),
        };
        Self {
            verdict,
            resource,
            subject,
            reason,
        }
    }

    /// Whether it fails the run: a resource exhausted within the horizon,
    /// or one of the machine's own left unjudged -- which lasts the whole
    /// run, so that its run was too short to prove anything.
    #[must_use]
    pub fn fails(&self) -> bool {
        match self.verdict {
            Verdict::Lasts => false,
            Verdict::Exhausts => true,
            Verdict::Unjudged => self.subject.name() == MACHINE,
        }
    }

    /// The line the daemon says it in: `TESTD endured <verdict> <resource>
    /// <subject>`, a tab and the reason, escaped.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{PREFIX}{ENDURED}{} {} {}\t{}",
            self.verdict.word(),
            self.resource.word(),
            self.subject.name(),
            crate::escape(&self.reason)
        )
    }

    /// What `line` says, where it is an endurance line: read from the first
    /// `TESTD endured ` on it, as an answer is, a console's carriage return
    /// at its end passed over.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let line = line.trim_end_matches('\r');
        let marker = format!("{PREFIX}{ENDURED}");
        let rest = &line[line.find(&marker)? + marker.len()..];
        let (words, reason) = rest.split_once('\t').unwrap_or((rest, ""));
        let mut words = words.split(' ');
        let verdict = Verdict::named(words.next()?)?;
        let resource = Resource::named(words.next()?)?;
        let subject = Subject::new(words.next()?)?;
        if words.next().is_some() {
            return None;
        }
        Some(Self {
            verdict,
            resource,
            subject,
            reason: crate::unescape(reason),
        })
    }
}

/// The verdict on a journal whose `last` sample held its level against
/// journald's share, of `samples` samples, and why: within the share it
/// lasts, journald removing its oldest files there; beyond it, journald
/// broke its own bound.
fn held_to_share(last: Sample, samples: usize) -> (Verdict, String) {
    let figures = format!(
        "{} of the {} bytes journald keeps it to held at the last of {samples} samples",
        last.level, last.ceiling
    );
    if last.level > last.ceiling {
        (
            Verdict::Exhausts,
            format!("{figures}: more than its share, which journald keeps no longer"),
        )
    } else {
        (
            Verdict::Lasts,
            format!(
                "{figures}: within its share, where journald removes its oldest files; its \
                 growth is judged with its file system's"
            ),
        )
    }
}

/// The verdict on `trend` against `ceiling`, what exhausts it, and why, in
/// `unit`, of `samples` samples.
fn concluded(trend: Trend, ceiling: u64, (unit, samples): (&str, usize)) -> (Verdict, String) {
    let hour = 3600.0;
    let day = 86_400.0;
    let left = as_float(ceiling) - trend.level;
    // The slope that uses up what is left in exactly the horizon.
    let bound = left / HORIZON.as_secs_f64();
    let figures = format!(
        "{:.0} of {ceiling} {unit} held; {:.1} {unit} an hour, {:.1} to {:.1} at 99 %, of \
         {samples} samples",
        trend.level,
        trend.slope * hour,
        trend.low * hour,
        trend.high * hour,
    );
    let lasting = |slope: f64| {
        if slope > 0.0 {
            format!("{:.1} days", left / slope / day)
        } else {
            "ever".to_owned()
        }
    };
    if left <= 0.0 {
        return (Verdict::Exhausts, format!("{figures}: nothing left"));
    }
    if trend.low > bound {
        (
            Verdict::Exhausts,
            format!(
                "{figures}: {left:.0} {unit} left are gone in {} at its slope, and in {} at \
                 the least its interval allows, within the thirty days a machine has to last",
                lasting(trend.slope),
                lasting(trend.low)
            ),
        )
    } else {
        (
            Verdict::Lasts,
            format!(
                "{figures}: {left:.0} {unit} left last {} at its slope, {} at the steepest",
                lasting(trend.slope),
                lasting(trend.high)
            ),
        )
    }
}

/// The count of each verdict, said last: `TESTD endured summary <n> last,
/// <n> exhausts, <n> unjudged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Summary {
    /// Those that last.
    pub lasting: usize,
    /// Those exhausted within the horizon.
    pub exhausting: usize,
    /// Those not judged.
    pub unjudged: usize,
}

impl Summary {
    /// The counts of `endured`.
    #[must_use]
    pub fn of(endured: &[Endured]) -> Self {
        let count = |verdict: Verdict| {
            endured
                .iter()
                .filter(|endured| endured.verdict == verdict)
                .count()
        };
        Self {
            lasting: count(Verdict::Lasts),
            exhausting: count(Verdict::Exhausts),
            unjudged: count(Verdict::Unjudged),
        }
    }

    /// The line the daemon says it in.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{PREFIX}{ENDURED}summary {} last, {} exhausts, {} unjudged",
            self.lasting, self.exhausting, self.unjudged
        )
    }

    /// What `line` says, where it is the summary.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let line = line.trim_end_matches('\r');
        let marker = format!("{PREFIX}{ENDURED}summary ");
        let rest = &line[line.find(&marker)? + marker.len()..];
        let (lasting, rest) = rest.split_once(" last, ")?;
        let (exhausting, rest) = rest.split_once(" exhausts, ")?;
        let unjudged = rest.strip_suffix(" unjudged")?;
        let count = |digits: &str| {
            (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| digits.parse().ok())
                .flatten()
        };
        let summary = Self {
            lasting: count(lasting)?,
            exhausting: count(exhausting)?,
            unjudged: count(unjudged)?,
        };
        // Counts no machine says -- more judgements than a count holds --
        // are no summary.
        summary.total().map(|_| summary)
    }

    /// How many judgements it counts; none where that is more than a
    /// count holds.
    #[must_use]
    pub fn total(&self) -> Option<usize> {
        self.lasting
            .checked_add(self.exhausting)?
            .checked_add(self.unjudged)
    }
}

/// What the machine itself is sampled in: each a run must show to last.
/// Its open files are not among them: systemd sets the kernel's `file-max`
/// to 2^63 - 1, which nothing exhausts; each unit's descriptors are judged
/// against its own process's limit instead.
pub const OF_THE_MACHINE: [Resource; 2] = [Resource::Memory, Resource::Threads];

/// What some subject must be judged in by every run, whose ever it is: the
/// descriptors of a unit's process, the journal and a file system.
pub const OF_SOME_SUBJECT: [Resource; 3] =
    [Resource::Descriptors, Resource::Journal, Resource::Disk];

/// What keeps `endured` from showing that the machine lasts, each by what
/// it is -- the resource and whose -- and why: every judgement that fails,
/// each resource of the machine's own that no line judged, and each of
/// [`OF_SOME_SUBJECT`] no subject's was judged in. Nothing where it lasts.
#[must_use]
pub fn unproven(endured: &[Endured]) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = endured
        .iter()
        .filter(|endured| endured.fails())
        .map(|endured| {
            (
                format!("{} {}", endured.resource.word(), endured.subject.name()),
                format!("{}: {}", endured.verdict.word(), endured.reason),
            )
        })
        .collect();
    for resource in OF_THE_MACHINE {
        let judged = endured
            .iter()
            .any(|endured| endured.resource == resource && endured.subject.name() == MACHINE);
        if !judged {
            found.push((
                format!("{} {MACHINE}", resource.word()),
                "not sampled".to_owned(),
            ));
        }
    }
    for resource in OF_SOME_SUBJECT {
        let judged = endured
            .iter()
            .any(|endured| endured.resource == resource && endured.verdict != Verdict::Unjudged);
        if !judged {
            found.push((resource.word().to_owned(), "judged of nothing".to_owned()));
        }
    }
    found
}

/// What a daemon said of the long run, read from `said`: each judgement up
/// to the first summary, and the summary; none before the summary is said.
#[must_use]
pub fn read(said: &str) -> Option<(Vec<Endured>, Summary)> {
    let mut endured = Vec::new();
    for line in said.lines() {
        if let Some(summary) = Summary::read(line) {
            return Some((endured, summary));
        }
        endured.extend(Endured::read(line));
    }
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        EVERY, Endured, HORIZON, MACHINE, MINIMUM, OF_THE_MACHINE, Resource, Sample, Subject,
        Summary, Verdict, WARM_UP, read, trend, unproven, widening,
    };

    /// `levels`, one every [`EVERY`] from nought, each exhausted at
    /// `ceiling`.
    fn series(levels: &[u64], ceiling: u64) -> Vec<Sample> {
        (0_u32..)
            .zip(levels)
            .map(|(index, &level)| Sample {
                at: EVERY * index,
                level,
                ceiling,
            })
            .collect()
    }

    /// A resource of `subject`'s judged from `samples`.
    fn judged(subject: &str, samples: &[Sample]) -> Endured {
        Endured::judged(
            Resource::Memory,
            Subject::new(subject).expect("a subject"),
            samples,
        )
    }

    /// `count` values of Knuth's MMIX generator from `seed`, each below a
    /// hundred thousand: independent noise, the same on every run.
    fn noise(seed: u64, count: usize) -> Vec<u64> {
        let mut state = seed;
        (0..count)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (state >> 44) % 100_000
            })
            .collect()
    }

    /// A rise of `per_sample` every sample, for the warm-up and `counted`
    /// samples after it, from `from`.
    fn rising(from: u64, per_sample: u64, counted: u32) -> Vec<u64> {
        let warm = u32::try_from(WARM_UP.as_secs() / EVERY.as_secs()).expect("a count");
        (0..warm + counted)
            .map(|index| from + per_sample * u64::from(index))
            .collect()
    }

    #[test]
    fn a_straight_line_s_slope_is_its_own_and_its_interval_is_that_slope() {
        // Requirement (M0.138): each slope judged with its interval. Technique:
        // example; oracle: Sen's slope of points on a line is the line's,
        // every pairwise slope being it.
        let samples = series(&[100, 160, 220, 280, 340, 400, 460, 520, 580, 640], 10_000);
        let trend = trend(&samples).expect("a trend");
        let per_second = 60.0 / EVERY.as_secs_f64();
        assert!((trend.slope - per_second).abs() < 1e-12, "{trend:?}");
        assert!((trend.low - per_second).abs() < 1e-12, "{trend:?}");
        assert!((trend.high - per_second).abs() < 1e-12, "{trend:?}");
        assert!((trend.level - 640.0).abs() < 1e-9, "{trend:?}");
    }

    #[test]
    fn samples_at_one_instant_have_no_slope_between_them() {
        // Technique: boundary -- two samples taken at once, alone and
        // beside a third.
        // Oracle: a slope is a rise over a time apart, of which there is
        // none.
        let at = |seconds: u64, level: u64| Sample {
            at: std::time::Duration::from_secs(seconds),
            level,
            ceiling: 100,
        };
        assert_eq!(trend(&[at(5, 1), at(5, 2)]), None);
        let three = trend(&[at(0, 1), at(0, 3), at(2, 5)]).expect("a slope of two pairs");
        // Two slopes, 2 and 1 a second: their median.
        assert!((three.slope - 1.5).abs() < 1e-12, "{three:?}");
    }

    #[test]
    fn the_interval_is_kendall_s_at_ninety_nine_per_cent_as_an_independent_reference_has_it() {
        // Requirement: the interval of Sen's slope (Sen 1968; Gilbert 1987,
        // section 16.5). Technique: example of independent noise about a rise.
        // Oracle: SciPy 1.15.3's `stats.theilslopes(y, t, alpha=0.99)` and an
        // implementation of Gilbert's ranks written apart in Python, which
        // agree: slope 0.005611..., low 0.0020833..., high 0.0108333...
        // a second, and the fitted level at the last sample 1040.01666...;
        // the series' only significant autocorrelation is negative, so that
        // the variance is not widened.
        let samples = series(
            &[
                1000, 1013, 1004, 1021, 1017, 1009, 1030, 1026, 1019, 1041, 1035, 1044,
            ],
            1_000_000,
        );
        let trend = trend(&samples).expect("a trend");
        for (found, reference) in [
            (trend.slope, 0.005_611_111_111_111_112),
            (trend.low, 0.002_083_333_333_333_333_3),
            (trend.high, 0.010_833_333_333_333_334),
            (trend.level, 1_040.016_666_666_666_7),
        ] {
            assert!(
                (found - reference).abs() < 1e-9,
                "{found} against {reference}"
            );
        }
    }

    #[test]
    fn levels_in_a_row_that_go_together_widen_the_variance_and_alternating_ones_do_not() {
        // Requirement: samples in a row are not independent (Hamed and Rao
        // 1998). Technique: partition -- positively correlated, alternating,
        // constant, too few. Oracle: the factor's definition: at least one,
        // above one for steps that stay, exactly one where correlation
        // alternates or nothing varies; the steps' 1.42477..., as the same
        // factor written apart in Python over SciPy's ranks has it.
        let steps = [
            1.0, 1.0, 1.0, 1.0, 5.0, 5.0, 5.0, 5.0, 1.0, 1.0, 1.0, 1.0, 5.0, 5.0, 5.0, 5.0,
        ];
        assert!((widening(&steps) - 1.424_776_785_714_285_7).abs() < 1e-12);
        let alternating: Vec<f64> = (0..16).map(|index| f64::from(index % 2)).collect();
        assert!((widening(&alternating) - 1.0).abs() < f64::EPSILON);
        assert!((widening(&[3.0; 16]) - 1.0).abs() < f64::EPSILON);
        assert!((widening(&[1.0, 2.0]) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn a_growth_that_exhausts_its_budget_at_twenty_nine_days_fails_and_at_thirty_one_lasts() {
        // Requirement (M0.138): a growth that would exhaust its budget within
        // thirty days fails. Technique: boundary, a day either side of the
        // horizon. Oracle: the row's thirty-day rule: what is left, divided
        // by the slope, against thirty days.
        let per_sample = 1_000;
        let levels = rising(0, per_sample, 20);
        let last = *levels.last().expect("a level");
        let per_day = per_sample * (86_400 / EVERY.as_secs());
        for (days, verdict) in [(29, Verdict::Exhausts), (31, Verdict::Lasts)] {
            let endured = judged(
                "system.slice/a.service",
                &series(&levels, last + per_day * days),
            );
            assert_eq!(endured.verdict, verdict, "{}", endured.reason);
        }
        assert_eq!(HORIZON.as_secs() / 86_400, 30);
    }

    #[test]
    fn a_flat_resource_lasts_and_one_at_its_ceiling_is_exhausted_whatever_its_slope() {
        // Technique: partition -- flat with room, flat with none. Oracle: the
        // definition of exhausted: nothing left.
        let flat = judged(MACHINE, &series(&[500; 20], 1_000));
        assert_eq!(flat.verdict, Verdict::Lasts, "{}", flat.reason);
        assert!(
            flat.reason
                .ends_with("left last ever at its slope, ever at the steepest"),
            "{}",
            flat.reason
        );
        let full = judged(MACHINE, &series(&[1_000; 20], 1_000));
        assert_eq!(full.verdict, Verdict::Exhausts, "{}", full.reason);
        assert!(full.reason.ends_with("nothing left"), "{}", full.reason);
    }

    #[test]
    fn noisy_flat_series_last_within_their_interval() {
        // Requirement: a slope is judged with its interval, never one point:
        // "a noisy flat series passes within its interval". Technique:
        // sixty-four recorded series of independent noise of a tenth of
        // their level about a flat line, each from its own seed, their
        // ceiling so near that the interval of more than half of them
        // reaches past the slope that would use up what is left in thirty
        // days. Oracle: the row's rule: a flat resource lasts. The same
        // series judged by the rule written apart in Python agree.
        let mut straddling = 0;
        for seed in 1_u64..=64 {
            let levels: Vec<u64> = noise(seed, 60).into_iter().map(|n| 1_000_000 + n).collect();
            let samples = series(&levels, 3_930_000);
            let endured = judged(MACHINE, &samples);
            assert_eq!(
                endured.verdict,
                Verdict::Lasts,
                "seed {seed}: {}",
                endured.reason
            );
            let counted = &samples[6..];
            let trend = trend(counted).expect("a trend");
            let bound = (3_930_000.0 - trend.level) / HORIZON.as_secs_f64();
            if trend.high > bound {
                straddling += 1;
            }
        }
        assert_eq!(straddling, 36);
    }

    #[test]
    fn a_cache_filled_once_and_kept_lasts_and_a_leak_through_the_run_exhausts() {
        // Requirement: a growth that would exhaust its budget fails, and only
        // a growth: one step is no growth. Technique: partition -- a step in
        // the middle, two leaks their interval shows, and one whose
        // estimates of the whole run and of each half lie above the bound
        // but whose interval reaches below it. Oracle: the rule written
        // apart in Python, which says the same of each.
        let warm = usize::try_from(WARM_UP.as_secs() / EVERY.as_secs()).expect("a count");
        let step: Vec<u64> = (0..warm + 20)
            .map(|index| if index < warm + 10 { 1_000 } else { 51_000 })
            .collect();
        let filled = judged(MACHINE, &series(&step, 1_000_000));
        assert_eq!(filled.verdict, Verdict::Lasts, "{}", filled.reason);
        for (seed, verdict) in [
            (2, Verdict::Lasts),
            (3, Verdict::Exhausts),
            (7, Verdict::Exhausts),
        ] {
            let leak: Vec<u64> = (0..)
                .zip(noise(seed, 46))
                .map(|(index, n): (u64, u64)| 1_000_000 + 2_000 * index + n)
                .collect();
            let leaking = judged(MACHINE, &series(&leak, 6_000_000));
            assert_eq!(leaking.verdict, verdict, "seed {seed}: {}", leaking.reason);
            let shown = leaking.reason.contains("at the least its interval allows");
            assert_eq!(shown, verdict == Verdict::Exhausts, "{}", leaking.reason);
        }
    }

    #[test]
    fn a_flat_resource_near_its_ceiling_lasts_where_no_interval_shows_a_growth() {
        // Requirement: "a noisy flat series passes within its interval",
        // where the bound is near nought. Technique: sixty-four recorded
        // series of independent noise about a flat line at nine tenths of
        // the ceiling, so that the slope that uses up what is left in
        // thirty days is small beside the noise. Oracle: the row's rule: a
        // flat resource lasts. Judged by point estimates of the whole run
        // and of each half, four of them would exhaust (the rule written
        // apart in Python).
        for seed in 1_u64..=64 {
            let levels: Vec<u64> = noise(seed, 60).into_iter().map(|n| 3_600_000 + n).collect();
            let endured = judged(MACHINE, &series(&levels, 4_000_000));
            assert_eq!(
                endured.verdict,
                Verdict::Lasts,
                "seed {seed}: {}",
                endured.reason
            );
        }
    }

    #[test]
    fn a_journal_lasts_within_journald_s_share_and_fails_only_beyond_it() {
        // Requirement (decision 0295): journald keeps the journal to its
        // share, removing its oldest files there; a journal beyond its
        // share is journald's bound broken. Technique: partition and
        // boundary -- one growing toward its share within thirty days, one
        // at its share, one a byte beyond it. Oracle: the decision's rule.
        let journal = |levels: &[u64]| {
            Endured::judged(
                Resource::Journal,
                Subject::new("/run/log/journal").expect("a subject"),
                &series(levels, 64 << 20),
            )
        };
        // About 100 KiB an hour: its share reached in some 27 days.
        let growing: Vec<u64> = (0..30).map(|index| (1 << 20) + index * 17_000).collect();
        let at_its_share = vec![64 << 20; 30];
        let mut beyond = at_its_share.clone();
        if let Some(last) = beyond.last_mut() {
            *last += 1;
        }
        for (levels, verdict) in [
            (growing, Verdict::Lasts),
            (at_its_share, Verdict::Lasts),
            (beyond, Verdict::Exhausts),
        ] {
            let endured = journal(&levels);
            assert_eq!(endured.verdict, verdict, "{}", endured.reason);
            assert!(
                endured.reason.starts_with(&format!(
                    "{} of the 67108864 bytes journald keeps it to held at the last of 24 samples",
                    levels[29]
                )),
                "{}",
                endured.reason
            );
        }
        assert_eq!(journal(&[1; 15]).verdict, Verdict::Unjudged);
    }

    #[test]
    fn what_rises_during_the_warm_up_is_not_counted() {
        // Requirement: the slope over the samples after warm-up. Technique:
        // boundary of the warm-up. Oracle: the first hour's fill counts
        // nothing; a rise after it does.
        let warm = WARM_UP.as_secs() / EVERY.as_secs();
        let filled: Vec<u64> = (0..warm + 20)
            .map(|index| if index < warm { index * 1_000 } else { 100_000 })
            .collect();
        let endured = judged(MACHINE, &series(&filled, 200_000));
        assert_eq!(endured.verdict, Verdict::Lasts, "{}", endured.reason);
        let rising_after = rising(0, 1_000, 20);
        let endured = judged(MACHINE, &series(&rising_after, 100_000));
        assert_eq!(endured.verdict, Verdict::Exhausts, "{}", endured.reason);
    }

    #[test]
    fn too_few_samples_judge_nothing_and_fail_only_the_machine_itself() {
        // Requirement: fewer than the fewest samples judge no slope; the
        // machine's own resources last the whole run, so its run was too
        // short. Technique: boundary at the minimum; partition of subjects.
        let warm = WARM_UP.as_secs() / EVERY.as_secs();
        let count = usize::try_from(warm).expect("a count") + MINIMUM;
        let enough = series(&vec![1; count], 10);
        let short = &enough[..count - 1];
        assert_eq!(judged(MACHINE, &enough).verdict, Verdict::Lasts);
        for (subject, fails) in [(MACHINE, true), ("system.slice/a.service", false)] {
            let endured = judged(subject, short);
            assert_eq!(endured.verdict, Verdict::Unjudged);
            assert_eq!(endured.fails(), fails, "{subject}");
            assert_eq!(
                endured.reason,
                format!(
                    "{} samples after the warm-up, of the 10 a slope is judged from",
                    MINIMUM - 1
                )
            );
        }
        assert!(!judged(MACHINE, &series(&[1; 20], 2)).fails());
        assert!(judged(MACHINE, &series(&[2; 20], 2)).fails());
    }

    #[test]
    fn every_judgement_is_said_and_read_back_as_it_was_said() {
        // Requirement: the daemon writes the line and `atomos test` reads it
        // by one definition. Technique: partition of every verdict and
        // resource; a console's carriage return and the kernel's line before
        // it. Oracle: the line read back is the judgement.
        for verdict in Verdict::ALL {
            for resource in Resource::ALL {
                let endured = Endured {
                    verdict,
                    resource,
                    subject: Subject::new("system.slice/chrony.service").expect("a subject"),
                    reason: "a reason\twith a tab".to_owned(),
                };
                let line = endured.line();
                assert_eq!(Endured::read(&line), Some(endured.clone()));
                assert_eq!(Endured::read(&format!("[  3.1] x{line}\r")), Some(endured));
            }
        }
        assert_eq!(
            Endured::read("TESTD endured lasts memory machine\tfine").map(|endured| endured.reason),
            Some("fine".to_owned())
        );
        for refused in [
            "TESTD endured lasts memory",
            "TESTD endured holds memory machine\tx",
            "TESTD endured lasts mana machine\tx",
            "TESTD endured lasts memory two words\tx",
            "TESTD ok memory machine",
        ] {
            assert_eq!(Endured::read(refused), None, "{refused}");
        }
        assert_eq!(Subject::new(""), None);
        assert_eq!(Subject::new("a b"), None);
        assert_eq!(Subject::new("a\u{7}"), None);
        assert_eq!(Subject::machine().name(), MACHINE);
    }

    #[test]
    fn the_summary_counts_each_verdict_and_ends_what_is_read() {
        // Technique: example and partition of malformed counts. Oracle: the
        // specification of the summary line (docs/boot/testd.md).
        let endured: Vec<Endured> = [Verdict::Lasts, Verdict::Lasts, Verdict::Exhausts]
            .into_iter()
            .map(|verdict| Endured {
                verdict,
                resource: Resource::Disk,
                subject: Subject::new("/var").expect("a subject"),
                reason: String::new(),
            })
            .collect();
        let summary = Summary::of(&endured);
        assert_eq!(
            summary.line(),
            "TESTD endured summary 2 last, 1 exhausts, 0 unjudged"
        );
        assert_eq!(summary.total(), Some(3));
        // Counts whose sum no count holds: none, and no summary read --
        // never an overflow, which aborts the host's release build.
        let beyond = Summary {
            lasting: usize::MAX,
            exhausting: 1,
            unjudged: 0,
        };
        assert_eq!(beyond.total(), None);
        assert_eq!(Summary::read(&beyond.line()), None);
        assert_eq!(
            Summary::read(&format!(
                "TESTD endured summary {} last, 0 exhausts, 0 unjudged",
                usize::MAX
            ))
            .and_then(|summary| summary.total()),
            Some(usize::MAX)
        );
        assert_eq!(
            Summary::read(&format!("{}\r", summary.line())),
            Some(summary)
        );
        for refused in [
            "TESTD endured summary 2 last, 1 exhausts",
            "TESTD endured summary +2 last, 1 exhausts, 0 unjudged",
            "TESTD endured summary 2 last, x exhausts, 0 unjudged",
            "TESTD endured summary 2 last, 1 exhausts,  unjudged",
        ] {
            assert_eq!(Summary::read(refused), None, "{refused}");
        }
        let said: String = endured
            .iter()
            .map(Endured::line)
            .chain([summary.line(), endured[0].line()])
            .map(|line| line + "\n")
            .collect();
        assert_eq!(read(&said), Some((endured.clone(), summary)));
        assert_eq!(read(&endured[0].line()), None);
    }

    #[test]
    fn a_run_shows_its_machine_lasts_only_where_nothing_fails_and_each_of_its_own_was_judged() {
        // Requirement: a positive verdict -- the machine's memory and
        // threads each shown to last, and some unit's descriptors, the
        // journal and a disk. Technique: partition -- all lasting, one
        // exhausting, the machine's own unjudged, one of its own missing,
        // the descriptors and the journal judged of no subject. Oracle: the
        // row's rule and `fails`.
        let of = |verdict: Verdict, resource: Resource, subject: &str| Endured {
            verdict,
            resource,
            subject: Subject::new(subject).expect("a subject"),
            reason: "why".to_owned(),
        };
        let mut endured: Vec<Endured> = OF_THE_MACHINE
            .into_iter()
            .map(|resource| of(Verdict::Lasts, resource, MACHINE))
            .chain([
                of(Verdict::Unjudged, Resource::Memory, "init.scope"),
                of(Verdict::Lasts, Resource::Journal, "/var/log/journal"),
                of(Verdict::Lasts, Resource::Disk, "/"),
                of(
                    Verdict::Lasts,
                    Resource::Descriptors,
                    "system.slice/a.service",
                ),
            ])
            .collect();
        assert_eq!(unproven(&endured), []);
        endured.push(of(Verdict::Exhausts, Resource::Inodes, "/var"));
        endured[0].verdict = Verdict::Unjudged;
        endured.remove(1);
        endured[2].verdict = Verdict::Unjudged;
        endured[4].verdict = Verdict::Unjudged;
        assert_eq!(
            unproven(&endured),
            [
                ("memory machine".to_owned(), "unjudged: why".to_owned()),
                ("inodes /var".to_owned(), "exhausts: why".to_owned()),
                ("threads machine".to_owned(), "not sampled".to_owned()),
                ("descriptors".to_owned(), "judged of nothing".to_owned()),
                ("journal".to_owned(), "judged of nothing".to_owned()),
            ]
        );
    }

    #[test]
    fn every_line_the_specification_shows_reads_as_it_says_and_writes_back_as_written() {
        // Technique: specification-based, over the document's own examples
        // (docs/boot/testd.md, `endured`). Oracle: its literal lines.
        let shown: Vec<&str> = include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with("TESTD endured "))
            .collect();
        assert_eq!(shown.len(), 4, "{shown:?}");
        let (endured, summary) = read(&shown.join("\n")).expect("read");
        assert_eq!(
            endured
                .iter()
                .map(|endured| endured.verdict)
                .collect::<Vec<_>>(),
            [Verdict::Lasts, Verdict::Exhausts, Verdict::Unjudged]
        );
        for (line, endured) in shown.iter().zip(&endured) {
            assert_eq!(endured.line(), *line);
        }
        assert_eq!(summary.line(), shown[3]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        #[test]
        fn a_constant_offset_of_time_or_of_level_and_ceiling_changes_no_verdict(
            levels in proptest::collection::vec(0_u64..1_000_000, 18..60),
            room in 0_u64..2_000_000,
            later in 0_u32..100_000,
            raised in 0_u64..1_000_000_000,
        ) {
            // Requirement: a slope judges growth, never where it began.
            // Technique: metamorphic -- every time shifted by a whole number
            // of samples, every level and the ceiling raised alike. Oracle:
            // the same slope, interval and verdict.
            let ceiling = levels.iter().copied().max().unwrap_or_default() + room;
            let samples = series(&levels, ceiling);
            let first = judged(MACHINE, &samples);
            let shifted: Vec<Sample> = samples
                .iter()
                .map(|sample| Sample { at: sample.at + EVERY * later, ..*sample })
                .collect();
            let shifted = Endured::judged(Resource::Memory, Subject::machine(), &shifted);
            prop_assert_eq!(&shifted, &first);
            let raised_samples: Vec<Sample> = samples
                .iter()
                .map(|sample| Sample {
                    level: sample.level + raised,
                    ceiling: sample.ceiling + raised,
                    ..*sample
                })
                .collect();
            let original = trend(&samples).expect("a trend");
            let lifted = trend(&raised_samples).expect("a trend");
            prop_assert_eq!(
                (lifted.slope, lifted.low, lifted.high),
                (original.slope, original.low, original.high)
            );
            prop_assert_eq!(judged(MACHINE, &raised_samples).verdict, first.verdict);
        }

        #[test]
        fn any_line_that_reads_as_a_judgement_says_it_again(line in "\\PC*") {
            // Technique: property over any text. Oracle: what reads, written
            // again, reads as itself.
            if let Some(endured) = Endured::read(&line) {
                prop_assert_eq!(Endured::read(&endured.line()), Some(endured));
            }
            if let Some(summary) = Summary::read(&line) {
                prop_assert_eq!(Summary::read(&summary.line()), Some(summary));
            }
        }
    }
}
