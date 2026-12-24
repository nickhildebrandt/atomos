// SPDX-License-Identifier: Apache-2.0

//! The hardware test harness's media program (roadmap M22.224, decision
//! 0263 amended 2026-12-24): the claims only GStreamer can answer, asked
//! of a machine under test the way the harness asks its own.
//!
//! The hardware harness links the C library alone, so that its one file
//! runs on any Debian 13 machine it is copied to (decision 0263); a
//! machine's media claims need GStreamer's libraries and its plugins,
//! which a desktop image alone carries. So they are a second program,
//! copied by `cargo xtask hardware run --program` into the same `/run`
//! and started the same way, answering in the harness's own record
//! (`atomos_hardware_harness::record`) to its journal entry and its trend.
//!
//! ## What it asks
//!
//! [`claims`]: `encoding` -- the card's encoders against the processor's
//! by time, energy (RAPL) and XPSNR at equal size, and the size
//! estimator's error and time with GStreamer's own elements; `hdr` -- HDR
//! video decoded and made SDR by each, the card's tone mapping where it
//! has one; `encode-fluidity` -- the overview's frames while a 4K software
//! encode runs.
//!
//! ## What it is built of
//!
//! [`graph`], the GStreamer graphs, element by element as the converting
//! graph builds them (convertdesign §8.3), never from a launch line;
//! [`encoders`], the table of the catalogue's elements; [`estimate`],
//! measurement 0211's estimator as arithmetic; [`xpsnr`], the quality
//! measure, written from its published papers alone and held to FFmpeg's
//! printed figures.

#![forbid(unsafe_code)]

pub mod claims;
pub mod command;
pub mod encoders;
pub mod estimate;
pub mod graph;
pub mod xpsnr;
