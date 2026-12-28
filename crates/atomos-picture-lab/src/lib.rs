// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The picture library's reference lab (roadmap M22.685; the owner's
//! D-20261227-1953-3, every picture format atomos's own and "maximal
//! optimiert"; the study imagelibrary sections 4 and 5.13): the corpora
//! pinned file by file with their terms, the reference engines pinned by
//! release, a run's readings held to both, and the measures every codec of
//! the library is judged by against the fastest known engines -- the
//! decode's processor time, its megapixels a second, its peak memory, an
//! encoder's size at equal SSIMULACRA2 or Butteraugli distance, a colour
//! transform's deviation -- each format's target held as a bound. It is
//! the PDF lab's form (decision 0254 section 8) and stands on its store
//! and its listings, so that the workspace has one store and one fetcher
//! of corpora.
//!
//! - [`manifest`]: every corpus file by its path, SHA-256, size, origin,
//!   source and terms, and what the lab uses it for.
//! - [`survey`]: the corpus table written from the sources, each listed at
//!   its pinned version.
//! - [`engines`]: the engines a run measures, each pinned.
//! - [`readings`]: a run's readings and the pictures it made, refused at
//!   their line where an engine or a picture is not the pinned one.
//! - [`measures`]: a run's median and 90th percentile, megapixels a second,
//!   an encoder's size at a quality, a ratio of two engines and the
//!   geometric mean of ratios.
//! - [`deviation`]: how far a colour transform's output lies from the
//!   reference's, in code values.
//! - [`ssimulacra2`]: the perceptual metric, libjxl's adopted in safe Rust.
//!   Butteraugli has no port yet: a run's Butteraugli distances are
//!   libjxl's own tool's, a reference engine's figure.
//! - [`targets`]: each format's target, and a run's readings and
//!   deviations judged against it.
//!
//! The reference engines -- libjpeg-turbo, libpng, libspng, libwebp,
//! lcms2, giflib, FFmpeg, jpegli and mozjpeg -- are never linked, shipped or
//! called by a test: their readings are data a run makes on a build
//! machine, which these measures read.
//!
//! A caller starts from the pinned tables and judges each target on the
//! pinned run:
//!
//! ```
//! use atomos_picture_lab::deviation;
//! use atomos_picture_lab::engines::Engines;
//! use atomos_picture_lab::manifest::Manifest;
//! use atomos_picture_lab::readings::Readings;
//! use atomos_picture_lab::targets;
//!
//! let manifest = Manifest::pinned().expect("the pinned corpus");
//! let engines = Engines::pinned().expect("the pinned engines");
//! let readings = Readings::pinned(&manifest, &engines).expect("the pinned run");
//! let deviations = deviation::read(deviation::DEVIATIONS, &engines, &manifest, &readings)
//!     .expect("the pinned deviations");
//! for target in targets::pinned(&engines).expect("the pinned targets") {
//!     let judged = targets::judge(&target, &readings, &deviations);
//!     assert!(judged.verdict.holds(), "{}: {:?}", target.name, judged.verdict);
//! }
//! ```

#![forbid(unsafe_code)]

pub mod deviation;
pub mod engines;
pub mod manifest;
pub mod measures;
pub mod readings;
pub mod ssimulacra2;
pub mod survey;
pub mod targets;
