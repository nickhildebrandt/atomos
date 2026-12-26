// SPDX-License-Identifier: GPL-3.0-or-later

//! The Image Viewer's settings: the schema's identifier
//! (`data/de.ts13.atomos.ImageViewer.gschema.xml`, ported from Loupe
//! 48.1's `data/org.gnome.Loupe.gschema.xml.in`). Its keys are the
//! window's size, which the kit keeps (`atomos_desktop_kit::window_state`,
//! the rulebook R23.13); upstream's one key, whether the properties are
//! shown, comes with the properties view.

/// The schema's identifier: the application's.
pub const SCHEMA: &str = "de.ts13.atomos.ImageViewer";
