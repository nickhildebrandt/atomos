// SPDX-License-Identifier: Apache-2.0

//! The reader's throughput over the workspace's largest XML documents of
//! each kind atomos reads -- a Wayland protocol's, of long texts and
//! comments; a picture's SVG, of many namespaces and long attributes; a
//! settings schema -- and over a document made here of every construct
//! the reader takes, references and namespaced attributes among them. A
//! sample is the own time of the thread (`atomos_testkit::own_time`) over
//! as many passes as fill it, the median of the samples a document's
//! figure. The test is ignored, a measurement (§5d rule 33), run alone in a
//! release build; its rows are the lines that begin with `measured`. A
//! second reads each document ten times, for valgrind's callgrind to count
//! the instructions, which no load on the machine changes. The same file,
//! run in a tree of the reader before it, is the comparison measurement
//! records.

use std::fmt::Write as _;
use std::hint::black_box;
use std::path::Path;
use std::time::Duration;

use atomos_testkit::own_time::own_time;
use atomos_xml::{Bounds, Element, Spaces, read};

/// The samples a document is timed over.
const SAMPLES: usize = 41;

/// The own time a sample holds at least, in nanoseconds.
const SAMPLE_NANOS: u128 = 20_000_000;

/// Room for every document measured.
const ROOMY: Bounds = Bounds {
    bytes: 16 << 20,
    depth: 64,
    elements: 1 << 20,
    attributes: 64,
    declarations: 64,
    text: 1 << 20,
    namespaces: 1 << 10,
    definitions: 0,
};

/// The namespaces the measurement tells apart, as a reader of drawings
/// does: SVG's and any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drawing {
    /// SVG's.
    Svg,
    /// Any other, or none.
    Other,
}

impl Spaces for Drawing {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(b"http://www.w3.org/2000/svg") => Self::Svg,
            _ => Self::Other,
        }
    }
}

/// A document of the workspace, by its path from this crate's directory.
fn workspace(path: &str) -> Vec<u8> {
    std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).expect("a document")
}

/// A document of `elements` items, each an element in a declared
/// namespace with attributes, text with references, a CDATA section and
/// a comment.
fn made(elements: usize) -> Vec<u8> {
    let mut document = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<list xmlns=\"urn:atomos:list\" \
         xmlns:m=\"urn:atomos:measure\">\n",
    );
    for item in 0..elements {
        write!(
            document,
            "  <!-- item {item} -->\n  <m:item id=\"i{item}\" m:kind=\"plain &amp; simple\" \
             size=\"{item}\">text of {item} &lt;{item}&gt; &#x20AC;<![CDATA[<raw/>]]></m:item>\n"
        )
        .expect("written");
    }
    document.push_str("</list>\n");
    document.into_bytes()
}

/// How many elements `element` holds, itself among them.
fn counted(element: &Element<Drawing>) -> usize {
    1 + element.children.iter().map(counted).sum::<usize>()
}

/// MB (10^6 bytes) a second of `bytes` in `took`.
#[expect(
    clippy::cast_precision_loss,
    reason = "a document's few million bytes, exact in an f64"
)]
fn megabytes_per_second(bytes: usize, took: Duration) -> f64 {
    bytes as f64 / took.as_secs_f64() / 1e6
}

/// The documents measured, each by its name.
fn documents() -> [(&'static str, Vec<u8>); 4] {
    [
        (
            "wayland.xml",
            workspace("../atomos-wayland-protocols/protocols/wayland.xml"),
        ),
        (
            "weather-storm-large.svg",
            workspace(
                "../atomos-weather/data/resources/icons/scalable/status/weather-storm-large.svg",
            ),
        ),
        (
            "SystemMonitor.gschema.xml",
            workspace("../atomos-system-monitor/data/de.ts13.atomos.SystemMonitor.gschema.xml"),
        ),
        ("made-10000.xml", made(10_000)),
    ]
}

#[test]
#[ignore = "a measurement: run it with --ignored when the reader's speed is measured again, alone, in a release build, beside a tree of the reader before it"]
fn the_reader_s_throughput_is_measured_over_each_kind_of_document() {
    for (name, document) in documents() {
        let pass = || counted(&read::<Drawing>(black_box(&document), &ROOMY).expect("read"));
        let elements = pass();
        for _ in 0..3 {
            black_box(pass());
        }
        let ((), once) = own_time(|| {
            black_box(pass());
        });
        let passes =
            u32::try_from((SAMPLE_NANOS / once.as_nanos().max(1)).clamp(1, 100_000)).unwrap_or(1);
        let mut samples: Vec<Duration> = (0..SAMPLES)
            .map(|_| {
                let ((), took) = own_time(|| {
                    for _ in 0..passes {
                        black_box(pass());
                    }
                });
                took / passes
            })
            .collect();
        samples.sort_unstable();
        let median = samples[SAMPLES / 2];
        println!(
            "measured\t{name}\t{} bytes\t{elements} elements\tmedian {} ns\tfastest {} ns\t{:.1} MB/s",
            document.len(),
            median.as_nanos(),
            samples[0].as_nanos(),
            megabytes_per_second(document.len(), median)
        );
    }
}

/// The passes a count of instructions reads each document in.
const COUNTED_PASSES: usize = 10;

#[test]
#[ignore = "a measurement: run it with --ignored when the reader's instructions are counted again, under valgrind's callgrind, in a release build, beside a tree of the reader before it"]
fn each_document_is_read_ten_times_for_a_count_of_instructions() {
    for (_, document) in documents() {
        for _ in 0..COUNTED_PASSES {
            black_box(counted(
                &read::<Drawing>(black_box(&document), &ROOMY).expect("read"),
            ));
        }
    }
}
