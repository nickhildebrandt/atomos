// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! How far one colour transform's output lies from another's, in code
//! values (roadmap M22.685): atomos's engine against lcms2, the colour
//! management engine most programs that read ICC profiles use and the one
//! the study names as the bar (imagelibrary section 5.13), per depth and
//! rendering intent. Each sample --
//! a channel of a pixel -- is compared with the reference's sample in its
//! place ([`Deviation::of`]): the largest absolute difference, the mean
//! absolute difference, and how many differ at all and by more than one
//! code value, the step a rounding of either side may take.
//!
//! `deviations.tsv` holds a run's deviations, each `engine`, `version`,
//! `reference`, `reference_version`, `depth`, `intent`, `source` (the
//! profile transformed from, named as a transform's task names it),
//! `picture`, and the deviation's `samples`, `max`, `mean`, `differing`
//! and `over_one`; its engines are held to the pinned ones as a reading's
//! are, the measured one atomos's and the reference a reference engine,
//! and its picture to the corpus and the run's derived pictures
//! ([`read`]).

use std::collections::BTreeSet;

use atomos_tsv::{Form, Misfit};

use crate::engines::{Engines, Kind, Refused};
use crate::manifest::Manifest;
use crate::measures::figure;
use crate::readings::{Intent, Readings, is_setting};

/// The deviations table as the crate carries it.
pub const DEVIATIONS: &str = include_str!("../data/deviations.tsv");

/// How far one output lies from another, sample by sample.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Deviation {
    /// How many samples were compared.
    pub samples: u64,
    /// The largest absolute difference, in code values.
    pub max: u32,
    /// The mean absolute difference, in code values.
    pub mean: f64,
    /// How many samples differ at all.
    pub differing: u64,
    /// How many differ by more than one code value.
    pub over_one: u64,
}

/// Two outputs of different lengths, which cannot be compared sample by
/// sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{computed} samples against {reference}")]
pub struct Unequal {
    /// The samples of the output measured.
    pub computed: usize,
    /// The reference's.
    pub reference: usize,
}

impl Deviation {
    /// The deviation of `computed` from `reference`, samples of one depth
    /// in the same order -- eight bits as `u8`, sixteen as `u16`.
    ///
    /// # Errors
    ///
    /// [`Unequal`] where they are not as many.
    pub fn of<T: Copy + Into<u32>>(computed: &[T], reference: &[T]) -> Result<Self, Unequal> {
        if computed.len() != reference.len() {
            return Err(Unequal {
                computed: computed.len(),
                reference: reference.len(),
            });
        }
        let mut deviation = Self {
            samples: 0,
            max: 0,
            mean: 0.0,
            differing: 0,
            over_one: 0,
        };
        let mut sum: u64 = 0;
        for (&one, &other) in computed.iter().zip(reference) {
            let difference = one.into().abs_diff(other.into());
            deviation.samples += 1;
            deviation.max = deviation.max.max(difference);
            deviation.differing += u64::from(difference > 0);
            deviation.over_one += u64::from(difference > 1);
            sum += u64::from(difference);
        }
        deviation.mean = mean(sum, deviation.samples);
        Ok(deviation)
    }

    /// The share of the samples that differ at all, nought where there are
    /// none.
    #[must_use]
    pub fn differing_share(&self) -> f64 {
        mean(self.differing, self.samples)
    }

    /// The share of the samples that differ by more than one code value.
    #[must_use]
    pub fn over_one_share(&self) -> f64 {
        mean(self.over_one, self.samples)
    }
}

/// `sum` over `count`, nought where `count` is.
fn mean(sum: u64, count: u64) -> f64 {
    if count == 0 {
        0.0
    } else {
        figure(sum) / figure(count)
    }
}

/// A deviation a run measured.
#[derive(Debug, Clone, PartialEq)]
pub struct Deviated {
    /// The engine measured.
    pub engine: String,
    /// Its version.
    pub version: String,
    /// The reference.
    pub reference: String,
    /// The reference's version.
    pub reference_version: String,
    /// Bits a sample: 8 or 16.
    pub depth: u8,
    /// The rendering intent.
    pub intent: Intent,
    /// The profile transformed from.
    pub source: String,
    /// The picture transformed.
    pub picture: String,
    /// The deviation.
    pub deviation: Deviation,
}

/// Why the deviations table does not read, at the line that says it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("deviations.tsv, line {line}: {why}")]
pub struct Error {
    /// The line, counting from one.
    pub line: usize,
    /// What is wrong there.
    pub why: Why,
}

/// What is wrong with a row of the deviations table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// A row not of the table's form.
    #[error(transparent)]
    Form(#[from] Misfit),
    /// An engine not pinned, or of another version.
    #[error(transparent)]
    Engine(#[from] Refused),
    /// An engine measured that is no codec of atomos's, or a reference
    /// that is no reference engine.
    #[error("{engine:?} is no {kind} engine")]
    Kind {
        /// The engine.
        engine: String,
        /// The kind its column asks for.
        kind: &'static str,
    },
    /// An engine the run does not say it built from the archive pinned.
    #[error("the run names no `release {0}` fact of the archive engines.tsv pins")]
    Release(String),
    /// A second deviation of one engine, depth, intent, source and picture.
    #[error("{0} is read twice")]
    Again(String),
    /// A picture that is neither a corpus file nor a derived picture.
    #[error("{0:?} is neither a file of the corpus nor a derived picture")]
    Picture(String),
    /// A depth neither 8 nor 16.
    #[error("{0:?} is neither 8 nor 16")]
    Depth(String),
    /// A profile's name that is not one as a transform's task names it.
    #[error("{0:?} is no profile's name: lower-case letters, digits and full stops")]
    Source(String),
    /// An intent the lab does not know.
    #[error("{0:?} is no rendering intent: perceptual, relative, saturation or absolute")]
    Intent(String),
    /// A figure that does not read, or that the others contradict, by its
    /// column: a largest difference past the depth's code values, a mean
    /// past the largest, more differing samples than samples, more over
    /// one than differing, or a largest difference that the counts deny.
    #[error("the column {0} does not read, or contradicts the others")]
    Figure(&'static str),
}

/// The deviations table's columns, as its header declares them.
pub const FORM: Form<13> = Form::new([
    "engine",
    "version",
    "reference",
    "reference_version",
    "depth",
    "intent",
    "source",
    "picture",
    "samples",
    "max",
    "mean",
    "differing",
    "over_one",
]);

/// The deviations of the table `text`, their engines held to `engines` --
/// the measured one atomos's, the reference a reference engine -- and their
/// pictures to `manifest`'s corpus and `readings`' derived pictures, each
/// engine built from the archive `readings`' run names, and each engine,
/// depth, intent, source and picture read once.
///
/// # Errors
///
/// [`Error`] at the first row that does not read or does not hold.
pub fn read(
    text: &str,
    engines: &Engines,
    manifest: &Manifest,
    readings: &Readings,
) -> Result<Vec<Deviated>, Error> {
    let mut deviated: Vec<Deviated> = Vec::new();
    let mut read_once = BTreeSet::new();
    for fields in FORM.rows(text) {
        let fields = fields.map_err(|refused| Error {
            line: refused.line,
            why: refused.misfit.into(),
        })?;
        let at = |why| Error {
            line: fields.line,
            why,
        };
        let one = row(fields.values, engines, manifest, readings).map_err(at)?;
        let key = format!(
            "{} at {} bits, {}, from {}, on {}",
            one.engine,
            one.depth,
            one.intent.word(),
            one.source,
            one.picture
        );
        if !read_once.insert(key.clone()) {
            return Err(at(Why::Again(key)));
        }
        deviated.push(one);
    }
    Ok(deviated)
}

/// `written` read as a count of `column`: decimal digits alone.
fn count(column: &'static str, written: &str) -> Result<u64, Why> {
    Some(written)
        .filter(|written| !written.is_empty() && written.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|written| written.parse().ok())
        .ok_or(Why::Figure(column))
}

/// The engine `name` at `version`, held to be of `kind` and built from
/// the archive pinned, as `readings`' run says.
fn engine_of(
    engines: &Engines,
    readings: &Readings,
    (name, version): (&str, &str),
    kind: Kind,
) -> Result<(), Why> {
    let engine = engines.admits(name, version)?;
    if engine.kind != kind {
        return Err(Why::Kind {
            engine: name.to_owned(),
            kind: kind.word(),
        });
    }
    if readings.fact(&format!("release {name}")) != Some(engine.digest.to_string().as_str()) {
        return Err(Why::Release(name.to_owned()));
    }
    Ok(())
}

/// A row of the deviations table.
fn row(
    values: [&str; 13],
    engines: &Engines,
    manifest: &Manifest,
    readings: &Readings,
) -> Result<Deviated, Why> {
    let [
        engine,
        version,
        reference,
        reference_version,
        depth,
        intent,
        source,
        picture,
        samples,
        max,
        mean,
        differing,
        over_one,
    ] = values;
    engine_of(engines, readings, (engine, version), Kind::Atomos)?;
    engine_of(
        engines,
        readings,
        (reference, reference_version),
        Kind::Reference,
    )?;
    let depth: u8 = match depth {
        "8" => 8,
        "16" => 16,
        other => return Err(Why::Depth(other.to_owned())),
    };
    let intent = Intent::named(intent).ok_or_else(|| Why::Intent(intent.to_owned()))?;
    if !is_setting(source) {
        return Err(Why::Source(source.to_owned()));
    }
    if !readings.holds(picture, manifest) {
        return Err(Why::Picture(picture.to_owned()));
    }
    let samples = count("samples", samples)?;
    let max = count("max", max)?;
    let max = u32::try_from(max)
        .ok()
        .filter(|max| *max < 1 << depth)
        .ok_or(Why::Figure("max"))?;
    let mean = mean
        .parse::<f64>()
        .ok()
        .filter(|mean| mean.is_finite() && *mean >= 0.0 && *mean <= f64::from(max))
        .ok_or(Why::Figure("mean"))?;
    let differing = count("differing", differing)?;
    let over_one = count("over_one", over_one)?;
    if differing > samples {
        return Err(Why::Figure("differing"));
    }
    if over_one > differing {
        return Err(Why::Figure("over_one"));
    }
    if (max == 0) != (differing == 0) || (max > 1) != (over_one > 0) {
        return Err(Why::Figure("max"));
    }
    Ok(Deviated {
        engine: engine.to_owned(),
        version: version.to_owned(),
        reference: reference.to_owned(),
        reference_version: reference_version.to_owned(),
        depth,
        intent,
        source: source.to_owned(),
        picture: picture.to_owned(),
        deviation: Deviation {
            samples,
            max,
            mean,
            differing,
            over_one,
        },
    })
}
