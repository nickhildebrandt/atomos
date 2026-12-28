// SPDX-License-Identifier: Apache-2.0

//! The PDF engine's reference lab (decision 0254 section 8, roadmap
//! M22.193): the corpora pinned file by file, the files fetched and kept
//! by their digests, and the measures by which atomos's drawings and
//! texts are judged against the reference engines'.
//!
//! - [`manifest`]: every corpus file by its path, SHA-256, size, origin,
//!   source and terms, and the gates that use it; a gate's sample chosen
//!   by a seed.
//! - [`store`]: the files on a machine, each fetched from its origin and
//!   kept only where it is the manifest's -- any lab's files, the picture
//!   lab's too (roadmap M22.685).
//! - [`gate`]: the corpus gates' reading of the store the stage laid,
//!   offline: each file chosen handed to a gate's own reading, and those
//!   not laid or not the manifest's failing it naming the lay.
//! - [`survey`]: the corpus table written from the sources table, each
//!   source listed at its pinned version and each file's digest taken
//!   from its bytes.
//! - [`words`]: the words every lab's tables hold -- a name, a URL, a
//!   file's origin, a path, a size -- judged one way for every lab.
//! - [`raster`]: a page as an engine drew it.
//! - [`agreement`]: how far two drawings of a page agree -- the
//!   shift-tolerant fraction that decides, and the strict fraction, PSNR
//!   and SSIM beside it.
//! - [`consensus`]: the consensus set of PDFium and MuPDF, and a
//!   candidate judged against it and against Poppler.
//! - [`text`]: how far two texts of a page agree.
//! - [`hostile`]: the hostile files of the engine's bounds, one generator
//!   of every class a reader must end on with a finding.
//!
//! The reference engines -- PDFium, MuPDF, Poppler, qpdf and upstream
//! hayro -- are never linked, shipped or called by a test: their drawings
//! and texts are data the lab makes in a container of its own on a build
//! machine, which these measures read.
//!
//! ```
//! use atomos_pdf_lab::agreement::{Class, compare};
//! use atomos_pdf_lab::raster::Raster;
//!
//! // A white page, and the same page with a black dot one engine drew
//! // one pixel to the right of the other's.
//! let mut first = vec![[255, 255, 255]; 64 * 64];
//! let mut second = first.clone();
//! first[20 * 64 + 20] = [0, 0, 0];
//! second[20 * 64 + 21] = [0, 0, 0];
//! let first = Raster::new(64, 64, first)?;
//! let second = Raster::new(64, 64, second)?;
//! assert_eq!(compare(&first, &second).class(), Class::Agrees);
//! # Ok::<(), atomos_pdf_lab::raster::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod agreement;
pub mod consensus;
pub mod gate;
pub mod hostile;
pub mod manifest;
pub mod raster;
pub mod store;
pub mod survey;
pub mod text;
pub mod words;
