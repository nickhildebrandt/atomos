// SPDX-License-Identifier: Apache-2.0

//! The browser an image carries: Chromium, by Debian's packages, and the one
//! way any module installs it -- a kiosk that shows a page, and a desktop
//! session, whose pages open in it.
//!
//! Chromium carries American English itself; its other languages,
//! `chromium-l10n`, come always beside it (the owner, 2026-12-20), so that
//! a person who changes the page's language, or a page that asks for its
//! own, finds it, whatever the machine's locale says.

/// The browser's package.
pub const PACKAGE: &str = "chromium";

/// What the browser is installed as: the browser, and Chromium in every
/// language but American English.
pub const PACKAGES: [&str; 2] = [PACKAGE, "chromium-l10n"];
