// SPDX-License-Identifier: Apache-2.0

//! A file's metadata: the one reader and writer of it in atomos (decision
//! 0315, amending 0233). Three layers:
//!
//! - the lossless [`container`] layer reads a JPEG, a PNG or a TIFF into
//!   regions -- content never interpreted, metadata blocks, preserved
//!   structures -- and writes a plan of them with the inverse delta that
//!   rebuilds the file read;
//! - the native models of each standard: [`exif`] (on the TIFF structure
//!   of [`tiff`]), [`xmp`] and [`iptc`];
//! - the [`semantic`] view: a closed vocabulary of properties, each of a
//!   [`semantic::Class`], read across their forms by MWG 2.0's rules.
//!
//! A [`Record`] holds a file read. Three operations, and nothing else,
//! change it: [`edit`], [`transform`] and [`strip`]; [`Record::written`]
//! writes it, keeping byte for byte what they did not change.
//!
//! ```
//! use atomos_metadata::semantic::{Property, Value};
//! use atomos_metadata::{Record, edit};
//!
//! // The smallest JPEG the container layer reads: one scan of one byte.
//! let file = [0xff, 0xd8, 0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9];
//! let record = Record::read(&file)?;
//! let title = Value::Text("Harbour at dawn".to_owned());
//! let titled = edit(&record, &[(Property::Title, Some(title.clone()))])?;
//! let written = titled.written()?;
//! assert_eq!(Record::read(&written.bytes)?.value(Property::Title), Some(title));
//! // The inverse delta rebuilds the file read.
//! assert_eq!(written.inverse.applied(&written.bytes)?, file);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The models a record holds are read from it, never changed or written
//! past the three operations: their setters and their writers are the
//! engine's own, so that every change goes through the operations, which
//! keep a property's forms in step. A model's value set from outside does
//! not compile --
//!
//! ```compile_fail,E0624
//! use atomos_metadata::Record;
//! use atomos_metadata::exif::{Exif, Ifd};
//!
//! fn described(record: &Record) -> Option<Exif> {
//!     let mut exif = record.exif()?.clone();
//!     exif.set_text(Ifd::Image, 0x010e, "A harbour");
//!     Some(exif)
//! }
//! ```
//!
//! -- nor does a model written into bytes of its own:
//!
//! ```compile_fail,E0624
//! fn packed(packet: &atomos_metadata::xmp::Packet) -> Vec<u8> {
//!     packet.written()
//! }
//! ```
//!
//! The [`allowed`] module is the allow-list of before 0315, kept until
//! the image editor's save moves onto [`transform`].

#![forbid(unsafe_code)]

pub mod allowed;
pub mod container;
pub mod exif;
pub mod iptc;
mod operations;
mod orientation;
mod record;
pub mod semantic;
mod stripping;
pub mod tiff;
pub mod xmp;

pub use self::operations::{Change, Content, edit, transform};
pub use self::orientation::Orientation;
pub use self::record::{Error, Held, Record, Unreadable};
pub use self::stripping::strip;

#[cfg(test)]
mod tests {
    //! The twins of the crate root's `compile_fail` examples: the same text,
    //! its paths the crate's own, which compiles here, where the models'
    //! setters and writers are in reach. A `compile_fail` example passes for
    //! any error at all, and stable rustdoc checks no error code; held equal
    //! to a twin that compiles, each example fails for the one reason it
    //! shows -- the setter or the writer it calls is the engine's alone.

    // twin: begin
    use crate::Record;
    use crate::exif::{Exif, Ifd};

    fn described(record: &Record) -> Option<Exif> {
        let mut exif = record.exif()?.clone();
        exif.set_text(Ifd::Image, 0x010e, "A harbour");
        Some(exif)
    }
    // twin: end

    // twin: begin
    fn packed(packet: &crate::xmp::Packet) -> Vec<u8> {
        packet.written()
    }
    // twin: end

    /// The code of each `compile_fail` block of the crate root's
    /// documentation, in order.
    fn refused() -> Vec<String> {
        let mut blocks = Vec::new();
        let mut block: Option<Vec<&str>> = None;
        for line in include_str!("lib.rs").lines() {
            let Some(text) = line.strip_prefix("//!") else {
                continue;
            };
            let text = text.strip_prefix(' ').unwrap_or(text);
            if let Some(lines) = block.as_mut() {
                if text == "```" {
                    blocks.push(lines.join("\n"));
                    block = None;
                } else {
                    lines.push(text);
                }
            } else if text.starts_with("```compile_fail") {
                block = Some(Vec::new());
            }
        }
        blocks
    }

    /// The code between each pair of twin marks of this module, in order,
    /// without the module's indent.
    fn twins() -> Vec<String> {
        let mut twins = Vec::new();
        let mut twin: Option<Vec<&str>> = None;
        for line in include_str!("lib.rs").lines() {
            let line = line.strip_prefix("    ").unwrap_or(line);
            if let Some(lines) = twin.as_mut() {
                if line == "// twin: end" {
                    twins.push(lines.join("\n"));
                    twin = None;
                } else {
                    lines.push(line);
                }
            } else if line == "// twin: begin" {
                twin = Some(Vec::new());
            }
        }
        twins
    }

    /// Verifies: REQ-METADATA-16. Technique: equivalence. Oracle: specification.
    /// Each `compile_fail` example of the crate root is its twin here with
    /// the crate's paths: the one difference between the example refused and
    /// the twin compiled is where it is compiled.
    #[test]
    fn each_refused_example_is_a_twin_that_compiles_within_the_crate() {
        let refused: Vec<String> = refused()
            .iter()
            .map(|block| block.replace("atomos_metadata::", "crate::"))
            .collect();
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert_eq!(refused, twins());
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    /// The twins do what the examples would: the description set in a copy of
    /// a record's EXIF, none where the record holds no EXIF; and a record's
    /// XMP written, which reads back as itself.
    #[test]
    fn the_twins_set_a_model_s_value_and_write_a_model() {
        let file = [0xff, 0xd8, 0xff, 0xda, 0x00, 0x02, 0x00, 0xff, 0xd9];
        let bare = Record::read(&file).expect("a record");
        assert_eq!(described(&bare), None);
        let edited = crate::edit(
            &bare,
            &[(
                crate::semantic::Property::Description,
                Some(crate::semantic::Value::Text("A lighthouse".to_owned())),
            )],
        )
        .expect("edited");
        let record = Record::read(&edited.written().expect("written").bytes).expect("a record");
        let exif = described(&record).expect("EXIF");
        assert_eq!(exif.text(Ifd::Image, 0x010e).as_deref(), Some("A harbour"));
        let packet = record.xmp().expect("XMP");
        assert_eq!(
            crate::xmp::read(&packed(packet)).ok().as_ref(),
            Some(packet),
            "the packet written reads back as the record's"
        );
    }
}
