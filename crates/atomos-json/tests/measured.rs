// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos-json against the unchanged `serde_json` 1.0.158 it was adopted
//! from, both reading every float exactly (`float_roundtrip`), on the
//! largest JSON of the workspace (measurement 0444, decision
//! D-20261226-1648): the throughput of every reader -- a `&str`, a
//! `&[u8]`, a buffered stream, into a value and into a typed model -- and
//! of every writer -- compact and pretty text, bytes, and a value's
//! `Display`. A sample is the own time of the thread
//! (`atomos_testkit::own_time`) over as many passes as fill it, the two
//! libraries timed alternately and in turn first, so that load and drift
//! reach both alike; a pass drops what it made. Before any case is timed,
//! both libraries are held to give the same result. Each test is ignored,
//! a measurement (§5d rule 33), and run alone in a release build; its rows
//! are the lines that begin with `measured`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_error::said;
use atomos_statistics::Sample;
use atomos_syscall_process::random::Seeded;
use atomos_testkit::own_time::own_time;
use serde::Deserialize;

/// The samples each library's side of a case is timed over.
const SAMPLES: usize = 41;

/// The passes each side runs before its samples are taken.
const WARM_UPS: usize = 3;

/// The own time a sample holds at least, in nanoseconds: a small document
/// is passed over many times within one sample, so that the clock's
/// granularity and the reading of the run queue stay below a thousandth.
const SAMPLE_NANOS: u128 = 20_000_000;

/// The most passes one sample holds.
const MOST_PASSES: u128 = 100_000;

/// The numbers of the synthetic input of floats.
const FLOATS: usize = 100_000;

/// One input: its name and the documents it holds, each read whole.
#[derive(Debug)]
struct MeasuredInput {
    /// The name its rows give it.
    name: &'static str,
    /// Its documents' texts.
    texts: Vec<String>,
}

impl MeasuredInput {
    /// The bytes of all its documents.
    fn bytes(&self) -> usize {
        self.texts.iter().map(String::len).sum()
    }
}

/// One side's own time of a pass over an input.
#[derive(Debug, Clone, Copy)]
struct PassTime {
    /// The median of the samples.
    median: Duration,
    /// The fastest sample.
    fastest: Duration,
}

/// A measured case on one input.
#[derive(Debug)]
struct MeasuredRow {
    /// What was done.
    case: &'static str,
    /// To which input.
    input: &'static str,
    /// The bytes a pass reads or writes.
    bytes: usize,
    /// atomos-json's time.
    atomos: PassTime,
    /// `serde_json`'s time.
    serde: PassTime,
}

impl MeasuredRow {
    /// The row as a line of tab-separated fields: case, input, bytes,
    /// atomos-json's and `serde_json`'s MB/s at the median, their ratio
    /// (above 1: atomos-json is faster), and both MB/s of the fastest
    /// sample.
    fn line(&self) -> String {
        let atomos = megabytes_per_second(self.bytes, self.atomos.median);
        let serde = megabytes_per_second(self.bytes, self.serde.median);
        format!(
            "measured\t{}\t{}\t{}\t{atomos:.1}\t{serde:.1}\t{:.3}\t{:.1}\t{:.1}",
            self.case,
            self.input,
            self.bytes,
            atomos / serde,
            megabytes_per_second(self.bytes, self.atomos.fastest),
            megabytes_per_second(self.bytes, self.serde.fastest),
        )
    }
}

/// The Smithy model of S3, typed as a generator reads it: every shape's
/// kind, members and documentation, the strings borrowed from the input
/// where they hold no escape; the other traits passed over.
#[derive(Debug, PartialEq, Deserialize)]
struct SmithyModel<'a> {
    /// The version of Smithy.
    #[serde(borrow)]
    smithy: Cow<'a, str>,
    /// The shapes by their absolute names.
    #[serde(borrow)]
    shapes: BTreeMap<Cow<'a, str>, SmithyShape<'a>>,
}

/// A shape of the Smithy model.
#[derive(Debug, PartialEq, Deserialize)]
struct SmithyShape<'a> {
    /// Its kind: `structure`, `operation`, `string` and so on.
    #[serde(rename = "type", borrow)]
    kind: Cow<'a, str>,
    /// Its members by name.
    #[serde(default, borrow)]
    members: BTreeMap<Cow<'a, str>, SmithyMember<'a>>,
    /// An operation's input.
    #[serde(borrow)]
    input: Option<SmithyTarget<'a>>,
    /// An operation's output.
    #[serde(borrow)]
    output: Option<SmithyTarget<'a>>,
    /// An operation's errors.
    #[serde(default, borrow)]
    errors: Vec<SmithyTarget<'a>>,
    /// Its traits.
    #[serde(default, borrow)]
    traits: SmithyTraits<'a>,
}

/// A member of a shape.
#[derive(Debug, PartialEq, Deserialize)]
struct SmithyMember<'a> {
    /// The shape it holds.
    #[serde(borrow)]
    target: Cow<'a, str>,
    /// Its traits.
    #[serde(default, borrow)]
    traits: SmithyTraits<'a>,
}

/// A reference to a shape.
#[derive(Debug, PartialEq, Deserialize)]
struct SmithyTarget<'a> {
    /// The shape's absolute name.
    #[serde(borrow)]
    target: Cow<'a, str>,
}

/// The traits a generator reads; the others are passed over.
#[derive(Debug, PartialEq, Default, Deserialize)]
struct SmithyTraits<'a> {
    /// The documentation, HTML.
    #[serde(rename = "smithy.api#documentation", borrow)]
    documentation: Option<Cow<'a, str>>,
}

/// A node of a JSON Schema, typed as a validator reads CycloneDX's, every
/// string owned; the keywords it does not name are passed over.
#[derive(Debug, PartialEq, Default, Deserialize)]
#[serde(default)]
struct SchemaNode {
    /// A reference to another node.
    #[serde(rename = "$ref")]
    reference: Option<String>,
    /// The type of an instance.
    #[serde(rename = "type")]
    kind: Option<String>,
    /// The title.
    title: Option<String>,
    /// The description.
    description: Option<String>,
    /// The properties of an object by name.
    properties: BTreeMap<String, SchemaNode>,
    /// The definitions by name.
    definitions: BTreeMap<String, SchemaNode>,
    /// The node of an array's items.
    items: Option<Box<SchemaNode>>,
    /// The names of the properties an object must have.
    required: Vec<String>,
    /// Nodes of which exactly one must hold.
    #[serde(rename = "oneOf")]
    one_of: Vec<SchemaNode>,
    /// Nodes of which at least one must hold.
    #[serde(rename = "anyOf")]
    any_of: Vec<SchemaNode>,
    /// Nodes of which every one must hold.
    #[serde(rename = "allOf")]
    all_of: Vec<SchemaNode>,
}

/// A file's text.
fn measured_text(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(refused) => panic!("{} reads: {}", path.display(), said(&refused)),
    }
}

/// An input of one file of the workspace, at `path`.
fn one_file_input(name: &'static str, path: &str) -> MeasuredInput {
    MeasuredInput {
        name,
        texts: vec![measured_text(Path::new(path))],
    }
}

/// Every CycloneDX example of atomos-cyclonedx, in the order of their
/// names: many documents of 1 to 100 KB, where what a call costs beside
/// its bytes shows.
fn cyclonedx_examples() -> MeasuredInput {
    let directory = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atomos-cyclonedx/data/examples"
    ));
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(refused) => panic!("{} lists: {}", directory.display(), said(&refused)),
    };
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| match entry {
            Ok(entry) => entry.path(),
            Err(refused) => panic!("{} lists: {}", directory.display(), said(&refused)),
        })
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    assert!(paths.len() > 50, "the examples are there");
    MeasuredInput {
        name: "cyclonedx-examples",
        texts: paths.iter().map(|path| measured_text(path)).collect(),
    }
}

/// An array of [`FLOATS`] numbers of 17 significant digits between 1e-10
/// and 1e12, each the quotient of the two halves of a draw of the
/// workspace's seeded stream of a fixed seed, as `serde_json` writes them:
/// the input where reading floats exactly costs most.
fn synthetic_floats() -> MeasuredInput {
    let mut stream = Seeded::new(0x9e37_79b9_7f4a_7c15);
    let values: Vec<f64> = (0..FLOATS)
        .map(|index| {
            let drawn = stream.draw();
            let numerator = f64::from(u32::try_from(drawn >> 32).unwrap_or(u32::MAX));
            let denominator = f64::from(
                u32::try_from(drawn & 0xffff_ffff)
                    .unwrap_or(u32::MAX)
                    .max(1),
            );
            let exponent = i32::try_from(index % 21).unwrap_or(0) - 10;
            numerator / denominator * 10_f64.powi(exponent)
        })
        .collect();
    match serde_json::to_string(&values) {
        Ok(text) => MeasuredInput {
            name: "floats",
            texts: vec![text],
        },
        Err(refused) => panic!("the floats are written: {}", said(&refused)),
    }
}

/// The characters of one string at most this long are escaped ones.
const ESCAPED: usize = 1 << 20;

/// The strings of the inputs of many escaped strings.
const ESCAPED_STRINGS: usize = 10_000;

/// `strings` as `serde_json` writes them, an array, named `name`.
fn written_strings(name: &'static str, strings: &[String]) -> MeasuredInput {
    match serde_json::to_string(strings) {
        Ok(text) => MeasuredInput {
            name,
            texts: vec![text],
        },
        Err(refused) => panic!("the strings of {name} are written: {}", said(&refused)),
    }
}

/// One string of [`ESCAPED`] control characters, each of the 32 in turn:
/// written, five of them by their short escape and the others by `\u`
/// and four hexadecimal digits; the input where escaping costs most.
fn escaped_controls() -> MeasuredInput {
    let controls: String = (0..ESCAPED)
        .map(|index| char::from(u8::try_from(index % 32).unwrap_or(0)))
        .collect();
    written_strings("escapes-control", &[controls])
}

/// [`ESCAPED_STRINGS`] strings of 64 quotation marks and reverse solidi,
/// in turn: every character escaped by a short escape.
fn escaped_marks() -> MeasuredInput {
    let marks: String = "\"\\".repeat(32);
    written_strings("escapes-marks", &vec![marks; ESCAPED_STRINGS])
}

/// [`ESCAPED_STRINGS`] strings of text with an escape every few
/// characters -- a line's end, a tab, a quotation, a path's reverse
/// solidus, a control character -- and characters beyond ASCII between
/// them, as a description or a log line holds them.
fn escaped_mix() -> MeasuredInput {
    let line = "line one\n\t\"quoted\" in C:\\path\\to \u{e9}t\u{e9}\u{1}, \u{1f600}\r\n";
    let strings: Vec<String> = (0..ESCAPED_STRINGS)
        .map(|index| format!("{index}: {line}{line}"))
        .collect();
    written_strings("escapes-mix", &strings)
}

/// The inputs every case runs on: the largest JSON of the workspace that
/// is a crate's data or model, not another crate's test fixtures
/// (C-DATA-1), and the synthetic inputs of floats and of escaped strings,
/// where a reader's and a writer's own work per byte is most.
fn measured_inputs() -> Vec<MeasuredInput> {
    vec![
        one_file_input(
            "s3-model",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../atomos-s3/data/model/s3.json"
            ),
        ),
        one_file_input(
            "cyclonedx-bom-schema",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../atomos-cyclonedx/data/bom-1.7.schema.json"
            ),
        ),
        cyclonedx_examples(),
        synthetic_floats(),
        escaped_controls(),
        escaped_marks(),
        escaped_mix(),
    ]
}

/// MB (10^6 bytes) a second of `bytes` in `took`.
#[expect(
    clippy::cast_precision_loss,
    reason = "a document's few million bytes, exact in an f64"
)]
fn megabytes_per_second(bytes: usize, took: Duration) -> f64 {
    bytes as f64 / took.as_secs_f64() / 1e6
}

/// The own time of `passes` passes of `work`, a pass's share.
fn sampled_pass(work: &mut dyn FnMut() -> usize, passes: u32) -> Duration {
    let ((), took) = own_time(|| {
        for _ in 0..passes {
            black_box(work());
        }
    });
    took / passes
}

/// The median, by the one definition of a median ([`Sample::median`]),
/// and the fastest of `times`: nought of none.
fn pass_time_of(times: &[Duration]) -> PassTime {
    let nanoseconds: Vec<i64> = times
        .iter()
        .map(|time| i64::try_from(time.as_nanos()).expect("nanoseconds within i64"))
        .collect();
    let time = |nanoseconds: i64| {
        Duration::from_nanos(u64::try_from(nanoseconds).expect("a time no less than nought"))
    };
    Sample::of_integers(&nanoseconds).map_or(
        PassTime {
            median: Duration::ZERO,
            fastest: Duration::ZERO,
        },
        |sample| PassTime {
            median: time(sample.median_rounded()),
            fastest: time(sample.least_rounded()),
        },
    )
}

/// Both libraries' pass times of one case: warmed, then [`SAMPLES`]
/// samples each, taken alternately, the side that goes first changing
/// from sample to sample.
fn timed_side_by_side(
    case: &'static str,
    corpus: &MeasuredInput,
    bytes: usize,
    atomos: &mut dyn FnMut() -> usize,
    serde: &mut dyn FnMut() -> usize,
) -> MeasuredRow {
    for _ in 0..WARM_UPS {
        black_box(atomos());
        black_box(serde());
    }
    let ((), once) = own_time(|| {
        black_box(atomos());
    });
    let passes = (SAMPLE_NANOS / once.as_nanos().max(1)).clamp(1, MOST_PASSES);
    let passes = u32::try_from(passes).unwrap_or(1);
    let mut atomos_times = Vec::with_capacity(SAMPLES);
    let mut serde_times = Vec::with_capacity(SAMPLES);
    for index in 0..SAMPLES {
        if index % 2 == 0 {
            atomos_times.push(sampled_pass(atomos, passes));
            serde_times.push(sampled_pass(serde, passes));
        } else {
            serde_times.push(sampled_pass(serde, passes));
            atomos_times.push(sampled_pass(atomos, passes));
        }
    }
    MeasuredRow {
        case,
        input: corpus.name,
        bytes,
        atomos: pass_time_of(&atomos_times),
        serde: pass_time_of(&serde_times),
    }
}

/// Each document of `corpus` read by atomos-json into a value.
fn atomos_values(corpus: &MeasuredInput) -> Vec<atomos_json::Value> {
    corpus
        .texts
        .iter()
        .map(|text| match atomos_json::from_str(text) {
            Ok(value) => value,
            Err(refused) => panic!("atomos-json reads {}: {}", corpus.name, said(&refused)),
        })
        .collect()
}

/// Each document of `corpus` read by `serde_json` into a value.
fn serde_values(corpus: &MeasuredInput) -> Vec<serde_json::Value> {
    corpus
        .texts
        .iter()
        .map(|text| match serde_json::from_str(text) {
            Ok(value) => value,
            Err(refused) => panic!("serde_json reads {}: {}", corpus.name, said(&refused)),
        })
        .collect()
}

/// Each value of `values` written by `write`, joined: what a pass writes.
fn joined_writing<V, E: std::error::Error>(
    values: &[V],
    write: impl Fn(&V) -> Result<String, E>,
) -> String {
    values
        .iter()
        .map(|value| match write(value) {
            Ok(text) => text,
            Err(refused) => panic!("a value is written: {}", said(&refused)),
        })
        .collect()
}

/// Whether a reading went through: 1 for a document read, 0 for one
/// refused.
fn went_through<T, E>(result: Result<T, E>) -> usize {
    usize::from(black_box(result).is_ok())
}

/// The reading cases of one input: into a value from a `&str`, a `&[u8]`
/// and a buffered stream, each held first to read the value `serde_json`
/// reads.
fn reading_rows(corpus: &MeasuredInput) -> Vec<MeasuredRow> {
    let bytes = corpus.bytes();
    let expected = joined_writing(&serde_values(corpus), serde_json::to_string);
    let atomos = atomos_values(corpus);
    assert_eq!(
        joined_writing(&atomos, atomos_json::to_string),
        expected,
        "atomos-json reads {} as serde_json does",
        corpus.name
    );
    for text in &corpus.texts {
        let from_slice = atomos_json::from_slice::<atomos_json::Value>(text.as_bytes());
        let from_reader =
            atomos_json::from_reader::<_, atomos_json::Value>(BufReader::new(text.as_bytes()));
        assert!(
            from_slice.is_ok_and(|value| atomos.contains(&value)),
            "atomos-json reads {} from bytes as from text",
            corpus.name
        );
        assert!(
            from_reader.is_ok_and(|value| atomos.contains(&value)),
            "atomos-json reads {} from a stream as from text",
            corpus.name
        );
    }
    let texts = &corpus.texts;
    vec![
        timed_side_by_side(
            "from_str value",
            corpus,
            bytes,
            &mut || {
                texts
                    .iter()
                    .map(|text| went_through(atomos_json::from_str::<atomos_json::Value>(text)))
                    .sum()
            },
            &mut || {
                texts
                    .iter()
                    .map(|text| went_through(serde_json::from_str::<serde_json::Value>(text)))
                    .sum()
            },
        ),
        timed_side_by_side(
            "from_slice value",
            corpus,
            bytes,
            &mut || {
                texts
                    .iter()
                    .map(|text| {
                        went_through(atomos_json::from_slice::<atomos_json::Value>(
                            text.as_bytes(),
                        ))
                    })
                    .sum()
            },
            &mut || {
                texts
                    .iter()
                    .map(|text| {
                        went_through(serde_json::from_slice::<serde_json::Value>(text.as_bytes()))
                    })
                    .sum()
            },
        ),
        timed_side_by_side(
            "from_reader value",
            corpus,
            bytes,
            &mut || {
                texts
                    .iter()
                    .map(|text| {
                        went_through(atomos_json::from_reader::<_, atomos_json::Value>(
                            BufReader::new(text.as_bytes()),
                        ))
                    })
                    .sum()
            },
            &mut || {
                texts
                    .iter()
                    .map(|text| {
                        went_through(serde_json::from_reader::<_, serde_json::Value>(
                            BufReader::new(text.as_bytes()),
                        ))
                    })
                    .sum()
            },
        ),
    ]
}

/// The typed reading cases of one input of type `T`, from a `&str` and a
/// `&[u8]`, each held first to read what `serde_json` reads.
fn typed_rows<'a, T>(corpus: &'a MeasuredInput) -> Vec<MeasuredRow>
where
    T: Deserialize<'a> + PartialEq + std::fmt::Debug,
{
    let bytes = corpus.bytes();
    let texts = &corpus.texts;
    for text in texts {
        let atomos = atomos_json::from_str::<T>(text);
        let serde = serde_json::from_str::<T>(text);
        let (Ok(atomos), Ok(serde)) = (atomos, serde) else {
            panic!("both read {} typed", corpus.name);
        };
        assert_eq!(
            atomos, serde,
            "atomos-json types {} as serde_json does",
            corpus.name
        );
        let from_slice = atomos_json::from_slice::<T>(text.as_bytes());
        assert!(
            from_slice.is_ok_and(|value| value == serde),
            "atomos-json types {} from bytes as from text",
            corpus.name
        );
    }
    vec![
        timed_side_by_side(
            "from_str typed",
            corpus,
            bytes,
            &mut || {
                texts
                    .iter()
                    .map(|text| went_through(atomos_json::from_str::<T>(text)))
                    .sum()
            },
            &mut || {
                texts
                    .iter()
                    .map(|text| went_through(serde_json::from_str::<T>(text)))
                    .sum()
            },
        ),
        timed_side_by_side(
            "from_slice typed",
            corpus,
            bytes,
            &mut || {
                texts
                    .iter()
                    .map(|text| went_through(atomos_json::from_slice::<T>(text.as_bytes())))
                    .sum()
            },
            &mut || {
                texts
                    .iter()
                    .map(|text| went_through(serde_json::from_slice::<T>(text.as_bytes())))
                    .sum()
            },
        ),
    ]
}

/// The writing cases of one input's values: compact text and bytes,
/// pretty text, and `Display`, each held first to write what `serde_json`
/// writes; a row's bytes are what it writes.
fn writing_rows(corpus: &MeasuredInput) -> Vec<MeasuredRow> {
    let atomos = atomos_values(corpus);
    let serde = serde_values(corpus);
    let compact = joined_writing(&serde, serde_json::to_string);
    let pretty = joined_writing(&serde, serde_json::to_string_pretty);
    assert_eq!(
        joined_writing(&atomos, atomos_json::to_string),
        compact,
        "atomos-json writes {} as serde_json does",
        corpus.name
    );
    assert_eq!(
        joined_writing(&atomos, atomos_json::to_string_pretty),
        pretty,
        "atomos-json writes {} pretty as serde_json does",
        corpus.name
    );
    assert_eq!(
        atomos.iter().map(ToString::to_string).collect::<String>(),
        compact,
        "atomos-json displays {} as it writes it",
        corpus.name
    );
    let bytes = atomos
        .iter()
        .map(atomos_json::to_vec)
        .collect::<Result<Vec<Vec<u8>>, _>>();
    assert!(
        bytes.is_ok_and(|bytes| bytes.concat() == compact.as_bytes()),
        "atomos-json writes {} as bytes as it writes text",
        corpus.name
    );
    vec![
        timed_side_by_side(
            "to_string value",
            corpus,
            compact.len(),
            &mut || {
                atomos
                    .iter()
                    .map(|value| atomos_json::to_string(value).map_or(0, |text| text.len()))
                    .sum()
            },
            &mut || {
                serde
                    .iter()
                    .map(|value| serde_json::to_string(value).map_or(0, |text| text.len()))
                    .sum()
            },
        ),
        timed_side_by_side(
            "to_vec value",
            corpus,
            compact.len(),
            &mut || {
                atomos
                    .iter()
                    .map(|value| atomos_json::to_vec(value).map_or(0, |bytes| bytes.len()))
                    .sum()
            },
            &mut || {
                serde
                    .iter()
                    .map(|value| serde_json::to_vec(value).map_or(0, |bytes| bytes.len()))
                    .sum()
            },
        ),
        timed_side_by_side(
            "to_string_pretty value",
            corpus,
            pretty.len(),
            &mut || {
                atomos
                    .iter()
                    .map(|value| atomos_json::to_string_pretty(value).map_or(0, |text| text.len()))
                    .sum()
            },
            &mut || {
                serde
                    .iter()
                    .map(|value| serde_json::to_string_pretty(value).map_or(0, |text| text.len()))
                    .sum()
            },
        ),
        timed_side_by_side(
            "Display value",
            corpus,
            compact.len(),
            &mut || atomos.iter().map(|value| format!("{value}").len()).sum(),
            &mut || serde.iter().map(|value| format!("{value}").len()).sum(),
        ),
    ]
}

/// Every reader of atomos-json reads the workspace's largest JSON as
/// `serde_json` 1.0.158 does, into a value and typed, and is timed beside
/// it.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0444 is taken again, alone, in a release build"]
fn every_reader_reads_what_serde_json_reads_and_is_timed_beside_it() {
    // The rows begin on a line of their own, after libtest's name.
    println!();
    let inputs = measured_inputs();
    for corpus in &inputs {
        for row in reading_rows(corpus) {
            println!("{}", row.line());
        }
    }
    let model = inputs.iter().find(|corpus| corpus.name == "s3-model");
    let schema = inputs
        .iter()
        .find(|corpus| corpus.name == "cyclonedx-bom-schema");
    let (Some(model), Some(schema)) = (model, schema) else {
        panic!("the typed inputs are among the inputs");
    };
    for row in typed_rows::<SmithyModel<'_>>(model) {
        println!("{}", row.line());
    }
    for row in typed_rows::<SchemaNode>(schema) {
        println!("{}", row.line());
    }
}

/// Every writer of atomos-json writes the values of the workspace's
/// largest JSON as `serde_json` 1.0.158 does, and is timed beside it.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0444 is taken again, alone, in a release build"]
fn every_writer_writes_what_serde_json_writes_and_is_timed_beside_it() {
    // The rows begin on a line of their own, after libtest's name.
    println!();
    for corpus in &measured_inputs() {
        for row in writing_rows(corpus) {
            println!("{}", row.line());
        }
    }
}
