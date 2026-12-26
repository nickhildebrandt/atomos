// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `tests/errors.rs` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the names as sentences, the errors as values of one
// enum and the trace lines are atomos's own.

//! Streams no decode can go past, each with the error it names: too few
//! quantisation exponents, an empty component mapping, a reduction below
//! a tile's levels and a codestream box whose COD is broken. Upstream's
//! strict test of a palette column is not applicable (there is no strict
//! mode; `palette.rs` decodes the stream leniently), nor is its test of
//! storing samples into too short a buffer (the decode makes its own).

mod common;

use atomos_jpeg2000::{Error, Settings};

use common::check_error;

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: specification.
#[test]
fn too_few_quantisation_exponents_are_refused() {
    check_error(
        "errors_too_few_exponents",
        &Settings::default(),
        &Error::TooFewStepSizes,
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_palette_with_an_empty_component_mapping_is_refused() {
    check_error(
        "errors_palette_empty_cmap",
        &Settings::default(),
        &Error::BrokenBox,
    );
}

/// Verifies: REQ-PDF-19, REQ-PDF-23. Technique: boundary. Oracle: specification.
/// (Two levels asked away, which the main header has and a tile's COD
/// has not.)
#[test]
fn a_reduction_below_a_tiles_levels_is_refused() {
    check_error(
        "codestream_tile_cod_fewer_levels",
        &Settings {
            target_size: Some((32, 24)),
            ..Settings::default()
        },
        &Error::ComponentInvalid,
    );
}

/// Verifies: REQ-PDF-19. Technique: fault-injection. Oracle: specification.
#[test]
fn a_codestream_box_with_a_broken_cod_is_refused() {
    check_error(
        "errors_jp2_invalid_codestream",
        &Settings::default(),
        &Error::BrokenMarker("COD"),
    );
}
