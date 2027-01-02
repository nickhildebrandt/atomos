// SPDX-License-Identifier: Apache-2.0

//! What drew a desktop machine's pictures, and a picture held to its
//! reference as drawn: the renderer the machine's compositor says it draws
//! with, on the GPU or in software, read from the console; and a reference
//! held only under the drawer that blessed it (`tests/golden/desktop/`, its
//! `drawer.tsv`), a picture another drawer drew refused with the remedy.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use std::path::Path;

use atomos_testkit::qemu::{Machine, plain};
use atomos_testkit::screen::{Drawer, Held, Picture};

use super::booted::tail;
use super::desktop::SLACK;

/// What drew `machine`'s pictures ([`Drawer`]): the renderer its
/// compositor said it draws with, in its last such line on the console,
/// where the test image's journal is forwarded -- `draws with <renderer>
/// on /dev/dri/card0 by <GL version>, on the GPU`, or, on the one machine
/// whose card draws nothing in 3D, the monitors' ([`atomos_qemu::machine::Monitors`]),
/// `..., in software: ...` -- and this host's Mesa.
pub(crate) fn drawer(machine: &Machine) -> Drawer {
    let said = plain(&machine.said());
    let renderer = said
        .lines()
        .rev()
        .find_map(renderer_said)
        .unwrap_or_else(|| {
            panic!(
                "the compositor said on the console no renderer it draws with:\n{}",
                tail(&said)
            )
        });
    Drawer::on_this_host(renderer)
}

/// The largest difference of one channel between `picture` and `other`;
/// none where they are not of one size.
fn largest_difference(picture: &Picture, other: &Picture) -> Option<u8> {
    ((picture.width, picture.height) == (other.width, other.height)).then(|| {
        picture
            .pixels
            .iter()
            .zip(&other.pixels)
            .flat_map(|(one, two)| one.iter().zip(two).map(|(a, b)| a.abs_diff(*b)))
            .max()
            .unwrap_or(0)
    })
}

/// The renderer the compositor's drawing line `line` names, on the GPU or
/// in software; none where `line` is no such line.
fn renderer_said(line: &str) -> Option<&str> {
    let (_, named) = line.split_once("draws with ")?;
    let (renderer, rest) = named.rsplit_once(" on /dev/dri/")?;
    (rest.ends_with(", on the GPU") || rest.contains(", in software")).then_some(renderer)
}

/// `shown` held to its reference at `file` at [`SLACK`], once the
/// references beside it are known blessed under the drawer of `machine`'s
/// pictures ([`drawer`], [`atomos_testkit::screen::drawn_by`]): a picture
/// another drawer drew is refused with the remedy, never held nor passed.
pub(crate) fn held_as_drawn(machine: &Machine, shown: &Picture, file: &Path) -> Held {
    as_drawn(machine, shown, file).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// [`held_as_drawn`], a reference that cannot be read or was blessed under
/// another drawer answered rather than failed: for a test that holds many
/// pictures and names every one drawn otherwise at its end.
pub(crate) fn as_drawn(
    machine: &Machine,
    shown: &Picture,
    file: &Path,
) -> Result<Held, atomos_testkit::screen::Error> {
    let references = file
        .parent()
        .unwrap_or_else(|| panic!("{} is in no directory", file.display()));
    // What [`SLACK`] is measured by: the largest difference of a channel
    // from the reference, said each run.
    if let Ok(reference) = atomos_testkit::screen::reference(file, atomos_testkit::golden::REMEDY) {
        println!(
            "{}: the largest difference of a channel from its reference: {:?}",
            file.display(),
            largest_difference(shown, &reference)
        );
    }
    atomos_testkit::screen::drawn_by(references, &drawer(machine))
        .and_then(|()| atomos_testkit::screen::held_to(shown, file, SLACK))
}

#[test]
fn the_renderer_is_read_from_the_compositor_s_drawing_line_on_the_gpu_or_in_software() {
    // Requirement: the drawer of a machine's pictures is the renderer its
    // compositor names, whether it draws on the GPU (every machine's card)
    // or in software (the monitors' machine, the coordinator's ruling of
    // 2026-12-30); any other line names none. Technique: equivalence
    // classes -- the two drawing lines, one of another message, one whose
    // node is not a DRM node's. Oracle: specification, the compositor's
    // lines (atomos-compositor kms `drawn_with`).
    assert_eq!(
        renderer_said(
            "atomos-compositor[812]: draws with virgl (LLVMPIPE (LLVM 19.1.7, 256 bits)) on \
             /dev/dri/card0 by OpenGL ES 3.2 Mesa 25.0.7, on the GPU"
        ),
        Some("virgl (LLVMPIPE (LLVM 19.1.7, 256 bits))")
    );
    assert_eq!(
        renderer_said(
            "draws with llvmpipe (LLVM 19.1.7, 256 bits) on /dev/dri/card0 by OpenGL ES 3.2 \
             Mesa 25.0.7, in software: every frame costs the processor"
        ),
        Some("llvmpipe (LLVM 19.1.7, 256 bits)")
    );
    assert_eq!(renderer_said("Virtual-1: shown, scale 1.5"), None);
    assert_eq!(
        renderer_said("draws with virgl on a card it opened, on the GPU"),
        None
    );
}

#[test]
fn the_largest_difference_is_that_of_the_channel_furthest_from_the_other_s() {
    // Technique: equivalence classes -- alike, one channel apart, another
    // size. Oracle: the channels counted by hand.
    let one = Picture {
        width: 2,
        height: 1,
        pixels: vec![[10, 20, 30], [40, 50, 60]],
    };
    assert_eq!(largest_difference(&one, &one), Some(0));
    let mut other = one.clone();
    other.pixels[1] = [40, 47, 61];
    assert_eq!(largest_difference(&one, &other), Some(3));
    other.width = 1;
    other.pixels.truncate(1);
    assert_eq!(largest_difference(&one, &other), None);
}
