// SPDX-License-Identifier: Apache-2.0

//! What reading a project file holds at its peak, counted by the kernel:
//! in a process of its own whose address space is bounded by the reading's
//! figure and the frame beside it (`atomos_testkit::address_space`), every
//! generated project file is read or refused by name -- never ended by the
//! bound, as the helper that reads one would be ended by its own
//! (`RLIMIT_AS`, decision 0247). The bound counts every allocation the
//! reading makes -- the process allocates from the C library's one arena
//! (`address_space::ONE_ARENA`) -- as a counting allocator would, without
//! one: that takes `unsafe`, which no crate but a binding's `raw` module
//! may write (CONTRIBUTING.md §3).
//!
//! What the bound holds is the reading within the archive's bounds, which
//! are the figure itself (`Limits::archive`), and the frame: a file whose
//! entries say more is refused before any of it is read, and one that says
//! less expands to no more than the figure whatever is charged. So the
//! property does not stand for the charges; `projects.rs` does, each
//! charge's refusal by name (`each_bound_of_the_reader_is_held_and_named`,
//! `a_picture_past_what_its_header_can_need_is_refused_by_name_before_it_is_expanded`),
//! and of the fixed files here one is within the archive's bounds and past
//! the figure once the file itself is charged: it is refused by a charge,
//! by name.

mod common;

use std::io::Cursor;

use atomos_archive_read::zip;
use atomos_openraster::limits::Limits;
use atomos_openraster::{Error, read};
use atomos_testkit::address_space;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;
use proptest::strategy::ValueTree as _;
use proptest::test_runner::TestRunner;

use crate::common::padded_project;

/// A picture's padding and whether it is deflated.
type Padding = (u32, bool);

/// A fixed project's pictures: its layers', its composite's and its
/// thumbnail's.
type Fixed = (&'static [Padding], Padding, Padding);

/// A project's pictures, fixed or drawn.
type Pictures = (Vec<Padding>, Padding, Padding);

/// The variable that makes this binary the bounded process.
const BOUNDED: &str = "ATOMOS_OPENRASTER_PEAK";

/// The reading's figure: 4 MiB.
const MEMORY: u64 = 4 << 20;

/// What the process holds beside the reading's figure: its frame -- the
/// central directory, the names, the one decoder's state, a picture's
/// header -- and the generator's, each case's file made in the bounded
/// process as it streams into the archive writer: 16 MiB.
const FRAME: u64 = 16 << 20;

/// How many files are generated beside the two fixed ones: each deflates
/// and sums at most 24 MiB of zeros.
const CASES: u32 = 14;

/// The largest file: four layers, the composite and the thumbnail, each
/// deflated with 6 MiB of zeros -- 36 MiB in all, past the figure and past
/// the bound. Each entry says it is more than the figure, so the archive's
/// bound on one entry refuses the first of them, the composite.
const LARGEST: Fixed = (&[(6 << 20, true); 4], (6 << 20, true), (6 << 20, true));

/// The smallest: a layer, the composite and the thumbnail, stored, each a
/// PNG of one pixel and nothing beside it.
const SMALLEST: Fixed = (&[(0, false)], (0, false), (0, false));

/// What `file`'s entries say they hold together: the figure the
/// archive's bound on all of them judges.
fn said(file: &[u8]) -> u64 {
    zip::read(
        &mut Cursor::new(file),
        &atomos_archive_read::limits::Limits::default(),
    )
    .unwrap_or_else(|error| panic!("listed: {}", atomos_error::said(&error)))
    .entries
    .iter()
    .map(|entry| entry.size)
    .sum()
}

/// A file within the archive's bounds and past the figure once charged:
/// its one layer deflated with zeros so that its entries say 1 KiB less
/// than the figure together, where the file itself -- the layer's
/// deflated zeros among it, some 4 KiB -- is charged beside what the
/// entries expand to. The layer's expansion is refused by the charge.
fn charged_past_its_figure() -> Pictures {
    let beside = said(&padded_project(&[(0, true)], (0, false), (0, false)));
    let padding = u32::try_from(MEMORY - beside - (1 << 10)).expect("a padding");
    let pictures = (vec![(padding, true)], (0, false), (0, false));
    let file = padded_project(&pictures.0, pictures.1, pictures.2);
    assert_eq!(
        said(&file),
        MEMORY - (1 << 10),
        "within the archive's bounds"
    );
    pictures
}

/// One picture's padding, drawn. A stored one is held
/// whole in the generated file, so it stays small; a deflated one may
/// carry up to 4 MiB, the figure itself, so that a file of several passes
/// it.
fn padding() -> impl Strategy<Value = Padding> {
    prop_oneof![
        (0u32..=1 << 16).prop_map(|padding| (padding, false)),
        (0u32..=4 << 20).prop_map(|padding| (padding, true)),
    ]
}

/// The paddings of a project's pictures: one to four layers', the
/// composite's and the thumbnail's.
fn paddings() -> impl Strategy<Value = Pictures> {
    (
        proptest::collection::vec(padding(), 1..=4),
        padding(),
        padding(),
    )
}

/// Verifies: REQ-FORMAT-71. Technique: property, boundary. Oracle:
/// observation.
///
/// In a process whose address space is bounded at the reading's figure
/// and its frame beyond what it maps, every project file is read or
/// refused by name, and the process ends well, having said each file's
/// answer: the reading is held within the archive's bounds, derived from
/// the figure, and the frame. The fixed files say which refusal each
/// meets: the largest the archive's bound on one entry, the smallest
/// none, and the one within the archive's bounds the charge of its
/// layer's expansion ([`Error::Memory`]). Its breaker: the same files read
/// under a figure past the bound -- the archive's bounds and the charges
/// lifted together -- end the process at the bound (the second run below).
#[test]
fn every_project_file_is_read_or_refused_within_its_figure() {
    if let Some(memory) = std::env::var_os(BOUNDED) {
        let memory: u64 = memory
            .to_str()
            .and_then(|memory| memory.parse().ok())
            .expect("a figure");
        address_space::bound(MEMORY + FRAME)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // A fixed seed: an abort at the bound is no failure the runner can
        // shrink or keep, so the files are drawn the same each run.
        let mut runner = TestRunner::deterministic();
        let strategy = paddings();
        let generated =
            (0..CASES).map(|_| strategy.new_tree(&mut runner).expect("paddings").current());
        let fixed = [LARGEST, SMALLEST]
            .map(|(layers, merged, thumbnail)| (layers.to_vec(), merged, thumbnail))
            .into_iter()
            .chain([charged_past_its_figure()]);
        for (case, (layers, merged, thumbnail)) in fixed.chain(generated).enumerate() {
            let file = padded_project(&layers, merged, thumbnail);
            let answer = match read(&file, &Limits::new(memory)) {
                Ok(_) => "read".to_owned(),
                Err(error @ Error::Memory { .. }) => {
                    format!("refused by a charge: {}", atomos_error::said(&error))
                }
                Err(
                    error @ Error::Archive(zip::Error::Expanded { .. } | zip::Error::Large { .. }),
                ) => format!("refused by its archive: {}", atomos_error::said(&error)),
                Err(error) => panic!("case {case}: {}", atomos_error::said(&error)),
            };
            println!("case {case}: {answer}");
        }
        return;
    }
    let run = |memory: u64| {
        address_space::alone(
            "every_project_file_is_read_or_refused_within_its_figure",
            BOUNDED,
            memory.to_string(),
            Timeout::Start,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let charged = run(MEMORY);
    let said = String::from_utf8_lossy(&charged.stdout);
    assert!(charged.status.success(), "{}: {said}", charged.status);
    // The harness writes the test's name and no line's end before the
    // test's own first line.
    let answers: Vec<&str> = said
        .lines()
        .filter_map(|line| line.split_once("case ").map(|(_, answer)| answer))
        .collect();
    assert_eq!(answers.len(), CASES as usize + 3, "{said}");
    assert!(
        answers[0].starts_with("0: refused by its archive: ")
            && answers[0].contains(&format!(
                "the ZIP archive's entry `mergedimage.png` is larger than the {MEMORY} bytes it may be"
            )),
        "the largest: {said}"
    );
    assert_eq!(answers[1], "1: read", "the smallest: {said}");
    assert!(
        answers[2].starts_with(
            "2: refused by a charge: the project's entry `data/1.png` is more than its reading \
             may still hold, its data expanded"
        ),
        "the one within the archive's bounds: {said}"
    );
    // The breaker: a figure four times the bound, so that neither the
    // archive's bounds, which are the figure, nor a charge refuses and
    // every expansion is held -- the bound ends the process at one of the
    // largest file's pictures.
    let uncharged = run(4 * (MEMORY + FRAME));
    let said = String::from_utf8_lossy(&uncharged.stdout);
    assert!(
        !uncharged.status.success() && said.contains("memory allocation of"),
        "past the bound, the process ends at it: {}: {said}",
        uncharged.status
    );
}
