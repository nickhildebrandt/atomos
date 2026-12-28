// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A run's readings: what each engine took to decode, encode or transform
//! each picture (roadmap M22.685), as the lab's run on a build machine
//! writes them, held to the corpus and the engines before any figure is
//! made of them.
//!
//! `readings.tsv` holds a row for each engine, task, output, picture and
//! number of threads: `engine` and `version` (as it reported it),
//! [`Task`], [`Output`], `picture` (a corpus path, or `derived/<name>`),
//! `sha256` (the digest of the bytes measured), `width` and `height` (of
//! the whole picture), `threads`, `cpu_ns` and `wall_ns` (every measured
//! run's processor and wall time, in nanoseconds, apart by commas, in
//! order), `peak_bytes` (the memory the first decode in a fresh process
//! grew its high-water mark by -- nought where it stayed beneath it -- or
//! `-`), `size` (the bytes of the output: a raster's, or an
//! encoder's file), and `ssimulacra2` and `butteraugli` (an encoder's file
//! scored against its source, or `-`). Its comment lines `# run:` say the
//! run's facts, a key and a value, each once: the machine, its load, the
//! date, the compilers and their flags, and for each engine read
//! `release <engine>`, the SHA-256 of the archive the run built it from.
//! A reading counts each engine, task, output, picture and number of
//! threads once.
//!
//! `derived.tsv` holds the pictures a run made -- a crop of a corpus file, a
//! photo encoded by a reference engine, an icon drawn by the run itself --
//! each `name`, `sha256`, `size`, `from` (the corpus file, or the derived
//! picture above it, it was made from; `-` for a picture drawn from
//! nothing) and `made` (how).
//!
//! A reading is refused at its line ([`Readings::read`]) where its engine
//! is not pinned, reported another version or was built from an archive
//! other than the one pinned, where its picture is not a
//! corpus file or a derived picture, or where the bytes it measured are not
//! that picture's: **a figure is one of a pinned engine on a pinned
//! picture, or none.**

use std::collections::BTreeMap;
use std::fmt;

use atomos_pdf_lab::manifest::Digest;
use atomos_pdf_lab::words::{byte_count, is_plain_path};
use atomos_tsv::{Form, Misfit};

use crate::engines::{Engine, Engines, Refused};
use crate::manifest::Manifest;

/// The readings table as the crate carries it: the run of the lab's
/// measurement record.
pub const READINGS: &str = include_str!("../data/readings.tsv");

/// The derived pictures' table as the crate carries it.
pub const DERIVED: &str = include_str!("../data/derived.tsv");

/// The fewest runs a reading may have: the figures are medians and 90th
/// percentiles, and fewer runs say too little of either.
pub const LEAST_RUNS: usize = 15;

/// What a run's comment line of a fact begins with.
const FACT: &str = "# run:";

/// The key of the fact that names the SHA-256 of the archive an engine was
/// built from, the engine's name after it and a space between.
const RELEASE: &str = "release ";

/// The readings table's columns, as its header declares them.
pub const READINGS_FORM: Form<15> = Form::new([
    "engine",
    "version",
    "task",
    "output",
    "picture",
    "sha256",
    "width",
    "height",
    "threads",
    "cpu_ns",
    "wall_ns",
    "peak_bytes",
    "size",
    "ssimulacra2",
    "butteraugli",
]);

/// The derived pictures' table's columns, as its header declares them.
pub const DERIVED_FORM: Form<5> = Form::new(["name", "sha256", "size", "from", "made"]);

/// The scale of a decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scale {
    /// The whole picture.
    Whole,
    /// Half of each side, by the format's own reduction.
    Half,
    /// A quarter of each side.
    Quarter,
    /// An eighth of each side.
    Eighth,
}

/// A colour transform's rendering intent (ICC.1:2022 section 6.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Intent {
    /// Perceptual.
    Perceptual,
    /// Media-relative colorimetric.
    Relative,
    /// Saturation.
    Saturation,
    /// ICC-absolute colorimetric.
    Absolute,
}

impl Intent {
    /// Every intent, in the order of their numbers in a profile.
    pub const ALL: [Self; 4] = [
        Self::Perceptual,
        Self::Relative,
        Self::Saturation,
        Self::Absolute,
    ];

    /// The word a row writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Perceptual => "perceptual",
            Self::Relative => "relative",
            Self::Saturation => "saturation",
            Self::Absolute => "absolute",
        }
    }

    /// The intent `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|intent| intent.word() == word)
    }
}

/// What a reading measured.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Task {
    /// A picture decoded at a scale: `decode`, `decode-half`,
    /// `decode-quarter`, `decode-eighth`.
    Decode(Scale),
    /// A picture encoded at a setting: `encode-<setting>`, the setting a
    /// word of lower-case letters, digits and full stops (`q85`, `z6`,
    /// `fast`, `q85.optimize`).
    Encode(String),
    /// A raster's colours transformed: `transform-<depth>-<intent>-<source>`,
    /// eight or sixteen bits a sample, from the source profile named
    /// (`p3`, `adobergb`) to sRGB.
    Transform {
        /// Bits a sample: 8 or 16.
        depth: u8,
        /// The rendering intent.
        intent: Intent,
        /// The source profile's name.
        source: String,
    },
}

impl Task {
    /// The task `word` names.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        match word {
            "decode" => return Some(Self::Decode(Scale::Whole)),
            "decode-half" => return Some(Self::Decode(Scale::Half)),
            "decode-quarter" => return Some(Self::Decode(Scale::Quarter)),
            "decode-eighth" => return Some(Self::Decode(Scale::Eighth)),
            _ => {}
        }
        if let Some(setting) = word.strip_prefix("encode-") {
            return is_setting(setting).then(|| Self::Encode(setting.to_owned()));
        }
        let mut parts = word.strip_prefix("transform-")?.splitn(3, '-');
        let depth = match parts.next()? {
            "8" => 8,
            "16" => 16,
            _ => return None,
        };
        let intent = Intent::named(parts.next()?)?;
        let source = parts.next().filter(|source| is_setting(source))?;
        Some(Self::Transform {
            depth,
            intent,
            source: source.to_owned(),
        })
    }
}

impl fmt::Display for Task {
    /// As a row writes it, which [`Task::read`] reads back.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(Scale::Whole) => formatter.write_str("decode"),
            Self::Decode(Scale::Half) => formatter.write_str("decode-half"),
            Self::Decode(Scale::Quarter) => formatter.write_str("decode-quarter"),
            Self::Decode(Scale::Eighth) => formatter.write_str("decode-eighth"),
            Self::Encode(setting) => write!(formatter, "encode-{setting}"),
            Self::Transform {
                depth,
                intent,
                source,
            } => write!(formatter, "transform-{depth}-{}-{source}", intent.word()),
        }
    }
}

/// Whether `word` is a setting's or a profile's name: lower-case letters,
/// digits and full stops, at least one.
pub(crate) fn is_setting(word: &str) -> bool {
    !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.')
}

/// What an engine handed back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Output {
    /// Red, green and blue, eight bits each.
    Rgb8,
    /// Red, green, blue and alpha, eight bits each.
    Rgba8,
    /// Grey, eight bits.
    G8,
    /// Red, green and blue, sixteen bits each.
    Rgb16,
    /// The samples as the file holds them (a PNG's own layout).
    Native,
    /// The planes of luma and chroma as the decoder made them, no colour
    /// conversion and no chroma upsampling.
    Yuv,
    /// An encoder's file.
    File,
}

impl Output {
    /// Every output, in the order of their words.
    pub const ALL: [Self; 7] = [
        Self::Rgb8,
        Self::Rgba8,
        Self::G8,
        Self::Rgb16,
        Self::Native,
        Self::Yuv,
        Self::File,
    ];

    /// The word a row writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Rgb8 => "rgb8",
            Self::Rgba8 => "rgba8",
            Self::G8 => "g8",
            Self::Rgb16 => "rgb16",
            Self::Native => "native",
            Self::Yuv => "yuv",
            Self::File => "file",
        }
    }

    /// The output `word` names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|output| output.word() == word)
    }
}

/// One engine's runs of one task on one picture.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The engine.
    pub engine: String,
    /// Its version, as it reported it.
    pub version: String,
    /// What it did.
    pub task: Task,
    /// What it handed back.
    pub output: Output,
    /// The picture: a corpus path, or `derived/<name>`.
    pub picture: String,
    /// The digest of the bytes measured.
    pub digest: Digest,
    /// The whole picture's width, in pixels.
    pub width: u32,
    /// Its height.
    pub height: u32,
    /// The threads the engine was given.
    pub threads: u32,
    /// Each run's processor time, in nanoseconds, in order.
    pub cpu: Vec<u64>,
    /// Each run's wall time, in nanoseconds, in order.
    pub wall: Vec<u64>,
    /// The memory the first decode in a fresh process grew its
    /// high-water mark by, in bytes -- nought where it stayed beneath it;
    /// none where it was not measured.
    pub peak: Option<u64>,
    /// The bytes of the output.
    pub size: u64,
    /// An encoder's file's SSIMULACRA2 against its source.
    pub ssimulacra2: Option<f64>,
    /// Its Butteraugli distance (the 3-norm) against its source.
    pub butteraugli: Option<f64>,
}

/// A picture a run made from a corpus file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// Its name, `derived/<name>`.
    pub name: String,
    /// Its SHA-256.
    pub digest: Digest,
    /// Its size in bytes.
    pub size: u64,
    /// The corpus file, or the derived picture before it, it was made from;
    /// none for a picture drawn from nothing.
    pub from: Option<String>,
    /// How it was made.
    pub made: String,
}

/// A run's readings and the pictures it made, held to the corpus and the
/// engines.
#[derive(Debug, Clone, PartialEq)]
pub struct Readings {
    facts: BTreeMap<String, String>,
    derived: BTreeMap<String, Derived>,
    rows: Vec<Reading>,
}

/// Which table a line is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// `readings.tsv`.
    Readings,
    /// `derived.tsv`.
    Derived,
}

impl fmt::Display for Table {
    /// By its file's name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Readings => "readings.tsv",
            Self::Derived => "derived.tsv",
        })
    }
}

/// Why the readings do not read, at the line that says it.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{table}, line {line}: {why}")]
pub struct Error {
    /// The table.
    pub table: Table,
    /// The line, counting from one.
    pub line: usize,
    /// What is wrong there.
    pub why: Why,
}

/// What is wrong with a line of the readings or of the derived pictures.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Why {
    /// A row not of its table's form.
    #[error(transparent)]
    Form(#[from] Misfit),
    /// A reading of an engine not pinned, or of another version.
    #[error(transparent)]
    Engine(#[from] Refused),
    /// A reading of an engine whose release the run does not say it was
    /// built from, or says another.
    #[error(
        "{engine} was built from the archive the run names {named:?}, where engines.tsv pins {pinned}: write `# run:` and `release {engine}` with the archive's SHA-256"
    )]
    Release {
        /// The engine.
        engine: String,
        /// The SHA-256 the run's fact names; none where it names none.
        named: Option<String>,
        /// The SHA-256 engines.tsv pins.
        pinned: Digest,
    },
    /// A run's fact said twice.
    #[error("the run's fact {0:?} is said twice")]
    Fact(String),
    /// A run's release fact of an engine engines.tsv does not pin.
    #[error("the run names the release of {0:?}, which engines.tsv does not pin")]
    Unpinned(String),
    /// A line of a run's fact that is not `# run:`, a tab, its key, a tab
    /// and its value.
    #[error("{0:?} is no run's fact: write `# run:`, a tab, its key, a tab and its value")]
    FactForm(String),
    /// A task and an output that do not go together: an encoder hands back
    /// a file and nothing else does, a transform the raster of its depth.
    #[error("{task} hands back no {output}")]
    Pair {
        /// The task.
        task: String,
        /// The output.
        output: &'static str,
    },
    /// A second reading of one engine, task, output, picture and number of
    /// threads: a run merged with another, or one left over.
    #[error("{0} is read twice")]
    Again(String),
    /// A task the lab does not know.
    #[error(
        "{0:?} is no task: decode, decode-half, decode-quarter, decode-eighth, encode-<setting> or transform-<8|16>-<intent>-<source>"
    )]
    Task(String),
    /// An output the lab does not know.
    #[error("{0:?} is no output: rgb8, rgba8, g8, rgb16, native, yuv or file")]
    Output(String),
    /// A picture that is neither a corpus file nor a derived picture.
    #[error("{0:?} is neither a file of the corpus nor a derived picture")]
    Picture(String),
    /// A digest that is not 64 lower-case hexadecimal digits.
    #[error("{0:?} is not a SHA-256 in 64 lower-case hexadecimal digits")]
    Digest(String),
    /// Bytes measured that are not the picture's.
    #[error(
        "{picture}: the bytes measured have the SHA-256 {measured}, where the picture's is {pinned}"
    )]
    Differs {
        /// The picture.
        picture: String,
        /// The digest of what was measured.
        measured: Digest,
        /// The picture's.
        pinned: Digest,
    },
    /// A column that is not a number of the kind it holds.
    #[error("the column {column} holds {written:?}, which is no {kind}")]
    Number {
        /// The column.
        column: &'static str,
        /// What it holds.
        written: String,
        /// What it should be.
        kind: &'static str,
    },
    /// Fewer runs than [`LEAST_RUNS`].
    #[error("{0} runs, where a reading has at least {LEAST_RUNS}")]
    Runs(usize),
    /// Another count of wall times than of processor times.
    #[error("{cpu} processor times and {wall} wall times")]
    Counts {
        /// The processor times.
        cpu: usize,
        /// The wall times.
        wall: usize,
    },
    /// A score on a reading of no encoder's file.
    #[error("a score on a reading that is no encoder's file")]
    Score,
    /// A derived picture given twice.
    #[error("{0:?} is given twice")]
    Twice(String),
    /// A derived picture's name not of the form `derived/<name>`.
    #[error("{0:?} is not derived/<name>")]
    Name(String),
    /// A derived picture made from neither a corpus file nor a derived
    /// picture before it.
    #[error(
        "{picture:?} is made from {from:?}, which is neither a file of the corpus nor a derived picture before it"
    )]
    Origin {
        /// The derived picture.
        picture: String,
        /// What it says it was made from.
        from: String,
    },
}

/// Whether `task` hands back `output`: an encoder a file and nothing else
/// a file; a transform of eight bits `rgb8`, of sixteen `rgb16`.
fn hands_back(task: &Task, output: Output) -> bool {
    match task {
        Task::Encode(_) => output == Output::File,
        Task::Transform { depth: 8, .. } => output == Output::Rgb8,
        Task::Transform { .. } => output == Output::Rgb16,
        Task::Decode(_) => output != Output::File,
    }
}

/// `written` read as a count of `column`: decimal digits alone.
fn number(column: &'static str, written: &str) -> Result<u64, Why> {
    Some(written)
        .filter(|written| !written.is_empty() && written.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|written| written.parse().ok())
        .ok_or_else(|| Why::Number {
            column,
            written: written.to_owned(),
            kind: "count",
        })
}

/// `written` read as a count of `column` above nought that a `u32` holds:
/// a side in pixels, a number of threads.
fn positive(column: &'static str, written: &str) -> Result<u32, Why> {
    number(column, written)
        .ok()
        .and_then(|count| u32::try_from(count).ok())
        .filter(|count| *count > 0)
        .ok_or_else(|| Why::Number {
            column,
            written: written.to_owned(),
            kind: "count above nought",
        })
}

/// The processor and wall times of a reading's runs: as many of each, and
/// at least [`LEAST_RUNS`].
fn runs(cpu_ns: &str, wall_ns: &str) -> Result<(Vec<u64>, Vec<u64>), Why> {
    let cpu = times("cpu_ns", cpu_ns)?;
    let wall = times("wall_ns", wall_ns)?;
    if cpu.len() < LEAST_RUNS {
        return Err(Why::Runs(cpu.len()));
    }
    if cpu.len() != wall.len() {
        return Err(Why::Counts {
            cpu: cpu.len(),
            wall: wall.len(),
        });
    }
    Ok((cpu, wall))
}

/// The distance `written` says for `column`: a score of nought or more,
/// or none for `-`.
fn distance(column: &'static str, written: &str) -> Result<Option<f64>, Why> {
    let distance = score(column, written)?;
    if distance.is_some_and(|distance| distance < 0.0) {
        return Err(Why::Number {
            column,
            written: written.to_owned(),
            kind: "distance of nought or more",
        });
    }
    Ok(distance)
}

/// The times `written` lists for `column`, apart by commas.
fn times(column: &'static str, written: &str) -> Result<Vec<u64>, Why> {
    written
        .split(',')
        .map(|time| number(column, time))
        .collect()
}

/// The score `written` says for `column`: a finite number, or none for `-`.
fn score(column: &'static str, written: &str) -> Result<Option<f64>, Why> {
    if written == "-" {
        return Ok(None);
    }
    written
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .map(Some)
        .ok_or_else(|| Why::Number {
            column,
            written: written.to_owned(),
            kind: "finite number",
        })
}

impl Readings {
    /// The readings the crate carries, held to the corpus and the engines
    /// it carries.
    ///
    /// # Errors
    ///
    /// As [`Readings::read`]; a test holds that they read.
    pub fn pinned(manifest: &Manifest, engines: &Engines) -> Result<Self, Error> {
        Self::read(READINGS, DERIVED, manifest, engines)
    }

    /// The readings of `readings` and the derived pictures of `derived`,
    /// held to `manifest` and `engines`.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line that does not read or does not hold.
    pub fn read(
        readings: &str,
        derived: &str,
        manifest: &Manifest,
        engines: &Engines,
    ) -> Result<Self, Error> {
        let mut read = Self {
            facts: BTreeMap::new(),
            derived: BTreeMap::new(),
            rows: Vec::new(),
        };
        for fields in DERIVED_FORM.rows(derived) {
            let fields = fields.map_err(|refused| Error {
                table: Table::Derived,
                line: refused.line,
                why: refused.misfit.into(),
            })?;
            let at = |why| Error {
                table: Table::Derived,
                line: fields.line,
                why,
            };
            let made = derived_row(fields.values).map_err(at)?;
            if read.derived.contains_key(&made.name) {
                return Err(at(Why::Twice(made.name)));
            }
            if let Some(from) = &made.from
                && manifest.entry(from).is_none()
                && !read.derived.contains_key(from)
            {
                return Err(at(Why::Origin {
                    picture: made.name,
                    from: from.clone(),
                }));
            }
            read.derived.insert(made.name.clone(), made);
        }
        let at = |line, why| Error {
            table: Table::Readings,
            line,
            why,
        };
        for (index, line) in readings.lines().enumerate() {
            let Some(fact) = line.strip_prefix(FACT) else {
                continue;
            };
            let (key, value) = fact
                .strip_prefix('\t')
                .and_then(|fact| fact.split_once('\t'))
                .filter(|(key, value)| !key.trim().is_empty() && !value.trim().is_empty())
                .ok_or_else(|| at(index + 1, Why::FactForm(line.to_owned())))?;
            if let Some(engine) = key.strip_prefix(RELEASE)
                && engines.engine(engine).is_none()
            {
                return Err(at(index + 1, Why::Unpinned(engine.to_owned())));
            }
            if read
                .facts
                .insert(key.to_owned(), value.to_owned())
                .is_some()
            {
                return Err(at(index + 1, Why::Fact(key.to_owned())));
            }
        }
        let mut read_once = BTreeMap::new();
        for fields in READINGS_FORM.rows(readings) {
            let fields = fields.map_err(|refused| at(refused.line, refused.misfit.into()))?;
            let reading = read
                .reading_row(fields.values, manifest, engines)
                .map_err(|why| at(fields.line, why))?;
            let key = format!(
                "{} {} {} of {} on {} threads",
                reading.engine,
                reading.task,
                reading.output.word(),
                reading.picture,
                reading.threads
            );
            if read_once.insert(key.clone(), fields.line).is_some() {
                return Err(at(fields.line, Why::Again(key)));
            }
            read.rows.push(reading);
        }
        Ok(read)
    }

    /// Whether `picture` is a corpus file of `manifest` or a derived
    /// picture of this run.
    #[must_use]
    pub fn holds(&self, picture: &str, manifest: &Manifest) -> bool {
        self.pinned_digest(picture, manifest).is_some()
    }

    /// The digest of `picture`, a corpus file or a derived picture.
    fn pinned_digest(&self, picture: &str, manifest: &Manifest) -> Option<Digest> {
        self.derived
            .get(picture)
            .map(|made| made.digest)
            .or_else(|| manifest.entry(picture).map(|entry| entry.digest))
    }

    /// Whether the run names `engine`'s pinned archive as the one it built
    /// the engine from.
    fn built_from_release(&self, engine: &Engine) -> Result<(), Why> {
        let named = self.fact(&format!("{RELEASE}{}", engine.name));
        if named == Some(engine.digest.to_string().as_str()) {
            Ok(())
        } else {
            Err(Why::Release {
                engine: engine.name.clone(),
                named: named.map(str::to_owned),
                pinned: engine.digest,
            })
        }
    }

    /// A row of the readings table.
    fn reading_row(
        &self,
        values: [&str; 15],
        manifest: &Manifest,
        engines: &Engines,
    ) -> Result<Reading, Why> {
        let [
            engine,
            version,
            task,
            output,
            picture,
            sha256,
            width,
            height,
            threads,
            cpu_ns,
            wall_ns,
            peak_bytes,
            size,
            ssimulacra2,
            written_butteraugli,
        ] = values;
        self.built_from_release(engines.admits(engine, version)?)?;
        let task = Task::read(task).ok_or_else(|| Why::Task(task.to_owned()))?;
        let output = Output::named(output).ok_or_else(|| Why::Output(output.to_owned()))?;
        if !hands_back(&task, output) {
            return Err(Why::Pair {
                task: task.to_string(),
                output: output.word(),
            });
        }
        let pinned = self
            .pinned_digest(picture, manifest)
            .ok_or_else(|| Why::Picture(picture.to_owned()))?;
        let digest = Digest::read(sha256).ok_or_else(|| Why::Digest(sha256.to_owned()))?;
        if digest != pinned {
            return Err(Why::Differs {
                picture: picture.to_owned(),
                measured: digest,
                pinned,
            });
        }
        let (cpu, wall) = runs(cpu_ns, wall_ns)?;
        let peak = match peak_bytes {
            "-" => None,
            written => Some(number("peak_bytes", written)?),
        };
        let ssimulacra2 = score("ssimulacra2", ssimulacra2)?;
        let butteraugli = distance("butteraugli", written_butteraugli)?;
        if (ssimulacra2.is_some() || butteraugli.is_some()) && output != Output::File {
            return Err(Why::Score);
        }
        Ok(Reading {
            engine: engine.to_owned(),
            version: version.to_owned(),
            task,
            output,
            picture: picture.to_owned(),
            digest,
            width: positive("width", width)?,
            height: positive("height", height)?,
            threads: positive("threads", threads)?,
            cpu,
            wall,
            peak,
            size: byte_count(size).ok_or_else(|| Why::Number {
                column: "size",
                written: size.to_owned(),
                kind: "size in bytes above nought",
            })?,
            ssimulacra2,
            butteraugli,
        })
    }

    /// Every reading, in the table's order.
    #[must_use]
    pub fn readings(&self) -> &[Reading] {
        &self.rows
    }

    /// The derived picture `name`.
    #[must_use]
    pub fn derived(&self, name: &str) -> Option<&Derived> {
        self.derived.get(name)
    }

    /// The run's fact `key` -- `machine`, `load`, `date` and the like --
    /// as its comment line says it.
    #[must_use]
    pub fn fact(&self, key: &str) -> Option<&str> {
        self.facts.get(key).map(String::as_str)
    }
}

/// A row of the derived pictures' table.
fn derived_row(values: [&str; 5]) -> Result<Derived, Why> {
    let [name, sha256, size, from, made] = values;
    if !name.starts_with("derived/") || !is_plain_path(name) {
        return Err(Why::Name(name.to_owned()));
    }
    let digest = Digest::read(sha256).ok_or_else(|| Why::Digest(sha256.to_owned()))?;
    let size = byte_count(size).ok_or_else(|| Why::Number {
        column: "size",
        written: size.to_owned(),
        kind: "size in bytes above nought",
    })?;
    Ok(Derived {
        name: name.to_owned(),
        digest,
        size,
        from: (from != "-").then(|| from.to_owned()),
        made: made.to_owned(),
    })
}
