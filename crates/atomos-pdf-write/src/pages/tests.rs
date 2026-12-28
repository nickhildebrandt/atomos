// SPDX-License-Identifier: Apache-2.0

//! The page operations' private parts -- renaming a field, the labels'
//! ranges, a new document's header -- tested from inside the crate.

use std::collections::BTreeSet;

use atomos_pdf_syntax::document::Version;

use super::form::renamed;
use super::labels::{Label, tree};
use crate::clean::header;
use crate::object::{Dictionary, Object};

/// Verifies: REQ-PDF-236. Technique: example. Oracle: section 12.7.4.2's
/// partial names, a suffix after the name in the name's own encoding: the
/// bytes of `_2` and `_3` written by hand, in UTF-16BE after the mark.
#[test]
fn a_clashing_field_name_takes_the_first_free_suffix_in_its_own_encoding() {
    let used: BTreeSet<Vec<u8>> = [b"name".to_vec(), b"name_2".to_vec()].into();
    let wide = [0xfe, 0xff, 0x00, b'n'];
    assert_eq!(
        (renamed(b"name", &used), renamed(&wide, &BTreeSet::new())),
        (
            b"name_3".to_vec(),
            vec![0xfe, 0xff, 0x00, b'n', 0x00, b'_', 0x00, b'2']
        )
    );
}

/// Verifies: REQ-PDF-236. Technique: example of every version. Oracle:
/// section 7.5.7, object streams since PDF 1.5.
#[test]
fn a_new_document_s_header_is_its_sources_version_but_1_5_at_least() {
    assert_eq!(
        [
            Version::Pdf20,
            Version::Pdf17,
            Version::Pdf16,
            Version::Pdf14
        ]
        .map(header),
        ["2.0", "1.7", "1.6", "1.5"]
    );
}

/// Verifies: REQ-PDF-236. Technique: example. Oracle: section 12.4.2's
/// decimal numbering from 1, one range for pages that continue it.
#[test]
fn page_numbers_that_continue_each_other_are_one_range() {
    let labels: Vec<Label> = (0..3).map(Label::number).collect();
    let range = Object::Dictionary(Dictionary::new().with("S", "D"));
    assert_eq!(
        tree(&labels),
        Dictionary::new().with("Nums", vec![Object::Integer(0), range])
    );
}
