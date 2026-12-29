// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `data/org.gnome.SimpleScan.gschema.xml`; the keys the port uses, by
//! upstream's names and defaults, without brightness, contrast, the post-processing script and the
//! window's size.
//!
//! The Document Scanner's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.DocumentScanner.gschema.xml`, ported from GNOME
//! Document Scanner's `data/org.gnome.SimpleScan.gschema.xml`).
//!
//! Kept from upstream: the scanner chosen, text or image, the two
//! resolutions, the sides the feeder scans, the paper's size, the delay
//! between the pages of a batch, the format a document is saved in and its
//! folder, and the JPEG quality. The window's size is the compositor's
//! (decision 0361). Not kept: brightness and
//! contrast, which the scan service does not ask of a scanner, and the
//! post-processing script, which the port has none of (rulebook R22.23).

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("DocumentScanner");

/// The keys of the schema.
pub mod keys {
    /// The id of the scanner last scanned from.
    pub const SELECTED_DEVICE: &str = "selected-device";
    /// `text` or `photo`.
    pub const DOCUMENT_TYPE: &str = "document-type";
    /// The resolution text is scanned at.
    pub const TEXT_DPI: &str = "text-dpi";
    /// The resolution an image is scanned at.
    pub const PHOTO_DPI: &str = "photo-dpi";
    /// `front` or `both`.
    pub const PAGE_SIDE: &str = "page-side";
    /// The paper's width in tenths of a millimetre; 0 for the whole.
    pub const PAPER_WIDTH: &str = "paper-width";
    /// The paper's height.
    pub const PAPER_HEIGHT: &str = "paper-height";
    /// The media type a document is saved as.
    pub const SAVE_FORMAT: &str = "save-format";
    /// The folder a document was last saved in.
    pub const SAVE_DIRECTORY: &str = "save-directory";
    /// The delay between the pages of a batch, in milliseconds.
    pub const PAGE_DELAY: &str = "page-delay";
    /// The JPEG quality, 0 to 100.
    pub const JPEG_QUALITY: &str = "jpeg-quality";
}
