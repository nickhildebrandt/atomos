// SPDX-License-Identifier: Apache-2.0

//! `CMap` files as the font layer reads them: their metadata, their CID,
//! `.notdef` and `bf` mappings, a `CMap` extending its base, the predefined
//! `CMap`s compiled in, and the cutting of a string into character codes
//! by the codespace ranges (ISO 32000-2 sections 9.7.5, 9.7.6 and 9.10.3).
//!
//! The tests ported from upstream hayro-cmap (commit abc33a272) keep their
//! inputs and expectations; where upstream resolved a `usecmap` through a
//! caller's function, the base is handed to `CMap::read_with_base`, the
//! one way atomos extends a `CMap` that is not predefined.

use std::sync::Arc;

use atomos_budget::{Budget, Limits, Stop};
use atomos_pdf_font::Shared;
use atomos_pdf_font::cmap::{
    BfString, CMap, CMapName, CharacterCollection, CidFamily, CidRange, Error, WritingMode,
};
use proptest::prelude::*;

/// A `CMap`'s character collection, name, writing mode and codespace
/// ranges -- one byte and two -- that the tests' bodies follow.
const PREAMBLE: &[u8] = br"/CIDSystemInfo 3 dict dup begin
  /Registry (Adobe) def
  /Ordering (Japan1) def
  /Supplement 0 def
end def
/CMapName /Test def
/WMode 0 def
2 begincodespacerange
<00> <FF>
<0000> <FFFF>
endcodespacerange
";

/// The `CMap` of [`PREAMBLE`] followed by `body`.
fn with_preamble(body: &[u8]) -> CMap {
    let mut data = PREAMBLE.to_vec();
    data.extend_from_slice(body);
    CMap::read(&data, &Budget::new(Limits::UNLIMITED)).expect("the CMap is well formed")
}

/// The predefined `CMap` named `name`.
fn predefined(name: CMapName<'_>) -> Arc<CMap> {
    CMap::predefined(name).expect("the predefined CMap is compiled in")
}

/// The text of `text` as a `bf` mapping gives it.
fn text(text: &str) -> Option<BfString> {
    BfString::from_string(text.to_owned())
}

/// A base `CMap` of codes 0 to 255, two bytes, CIDs from 0.
const BASE: &[u8] = br"
/CIDSystemInfo 3 dict dup begin
  /Registry (Adobe) def
  /Ordering (Japan1) def
  /Supplement 0 def
end def
/CMapName /Base def
/WMode 0 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 begincidrange
<0000> <00FF> 0
endcidrange
";

/// A `CMap` that names [`BASE`] and adds a range of its own.
fn extending(range: &[u8]) -> CMap {
    let mut child = b"/Base usecmap\n/CMapName /Child def\n".to_vec();
    child.extend_from_slice(b"1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n");
    child.extend_from_slice(b"1 begincidrange\n");
    child.extend_from_slice(range);
    child.extend_from_slice(b"\nendcidrange\n");
    let base = Arc::new(
        CMap::read(BASE, &Budget::new(Limits::UNLIMITED)).expect("the base is well formed"),
    );
    CMap::read_with_base(
        &child,
        &Budget::new(Limits::UNLIMITED),
        Shared::Process(base),
    )
    .expect("the child is well formed")
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// whole `CMap` program; upstream's `metadata_parsing`). Oracle:
/// specification (Adobe's technical note 5014, section 8).
#[test]
fn a_cmap_says_its_character_collection_name_and_writing_mode() {
    let data = br"
/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CIDSystemInfo 3 dict dup begin
  /Registry (Adobe) def
  /Ordering (Japan1) def
  /Supplement 6 def
end def
/CMapName /Adobe-Japan1-H def
/CMapType 1 def
/WMode 0 def
endcmap";
    let cmap = CMap::read(data, &Budget::new(Limits::UNLIMITED)).expect("the CMap is well formed");
    let collection = cmap
        .metadata()
        .character_collection
        .as_ref()
        .expect("a collection");
    assert_eq!(collection.family, CidFamily::AdobeJapan1);
    assert_eq!(collection.supplement, 6);
    assert_eq!(
        cmap.metadata().name.as_deref(),
        Some(b"Adobe-Japan1-H".as_slice())
    );
    assert_eq!(cmap.metadata().writing_mode, Some(WritingMode::Horizontal));
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning
/// (`/WMode 1`; upstream's `vertical_writing_mode`). Oracle: specification
/// (section 9.7.4.3).
#[test]
fn a_cmap_of_writing_mode_one_is_vertical() {
    let data = br"
/CIDSystemInfo 3 dict dup begin
  /Registry (Adobe) def
  /Ordering (Japan1) def
  /Supplement 6 def
end def
/CMapName /Adobe-Japan1-V def
/WMode 1 def
";
    let cmap = CMap::read(data, &Budget::new(Limits::UNLIMITED)).expect("the CMap is well formed");
    assert_eq!(cmap.metadata().writing_mode, Some(WritingMode::Vertical));
    assert_eq!(
        cmap.metadata().name.as_deref(),
        Some(b"Adobe-Japan1-V".as_slice())
    );
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (each
/// range's first and last code and one between; upstream's
/// `cid_range_lookup`). Oracle: specification (a range's codes select CIDs
/// counted from its first, technical note 5014 section 8.3).
#[test]
fn a_code_in_a_cid_range_selects_the_cid_counted_from_the_range_s_first() {
    let cmap = with_preamble(
        br"
3 begincidrange
<0000> <00FF> 0
<0100> <01FF> 256
<8140> <817E> 633
endcidrange
",
    );
    assert_eq!(cmap.lookup_cid_code(0x0000, 2), Some(0));
    assert_eq!(cmap.lookup_cid_code(0x0042, 2), Some(0x42));
    assert_eq!(cmap.lookup_cid_code(0x00FF, 2), Some(0xFF));
    assert_eq!(cmap.lookup_cid_code(0x0100, 2), Some(256));
    assert_eq!(cmap.lookup_cid_code(0x01FF, 2), Some(511));
    assert_eq!(cmap.lookup_cid_code(0x8140, 2), Some(633));
    assert_eq!(cmap.lookup_cid_code(0x817E, 2), Some(633 + 62));
}

/// Verifies: REQ-PDF-35. Technique: equivalence partitioning (one
/// code each; upstream's `cid_char_lookup`). Oracle: specification
/// (`begincidchar`, technical note 5014 section 8.3).
#[test]
fn a_code_of_a_cid_char_selects_its_cid() {
    let cmap = with_preamble(
        br"
3 begincidchar
<03> 1
<04> 2
<20> 50
endcidchar
",
    );
    assert_eq!(cmap.lookup_cid_code(0x03, 1), Some(1));
    assert_eq!(cmap.lookup_cid_code(0x04, 1), Some(2));
    assert_eq!(cmap.lookup_cid_code(0x20, 1), Some(50));
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (an
/// entry with text and one without; upstream's
/// `empty_bfchar_destination_keeps_the_other_entries`). Oracle:
/// specification (an empty destination maps nothing).
#[test]
fn a_bfchar_without_text_is_passed_over_and_the_others_kept() {
    let cmap = with_preamble(
        br"
2 beginbfchar
<00> <0041>
<01> <>
endbfchar
",
    );
    assert_eq!(cmap.lookup_bf_string(0x00), Some(BfString::Char('A')));
    assert_eq!(cmap.lookup_bf_string(0x01), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning
/// (empty destinations as a string and in an array; upstream's
/// `empty_bfrange_destination_keeps_the_other_entries`). Oracle:
/// specification (an empty destination maps nothing).
#[test]
fn a_bfrange_without_text_is_passed_over_and_the_others_kept() {
    let cmap = with_preamble(
        br"
3 beginbfrange
<02> <03> <>
<04> <05> <0042>
<06> <07> [<> <0044>]
endbfrange
",
    );
    assert_eq!(cmap.lookup_bf_string(0x02), None);
    assert_eq!(cmap.lookup_bf_string(0x03), None);
    assert_eq!(cmap.lookup_bf_string(0x04), Some(BfString::Char('B')));
    assert_eq!(cmap.lookup_bf_string(0x05), Some(BfString::Char('C')));
    assert_eq!(cmap.lookup_bf_string(0x06), None);
    assert_eq!(cmap.lookup_bf_string(0x07), Some(BfString::Char('D')));
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (the
/// codes just before and after a range, and the last code; upstream's
/// `lookup_miss`). Oracle: specification (a code no mapping covers selects
/// no CID).
#[test]
fn a_code_outside_every_range_selects_no_cid() {
    let cmap = with_preamble(
        br"
1 begincidrange
<0100> <01FF> 0
endcidrange
",
    );
    assert_eq!(cmap.lookup_cid_code(0x00FF, 2), None);
    assert_eq!(cmap.lookup_cid_code(0x0200, 2), None);
    assert_eq!(cmap.lookup_cid_code(0xFFFF, 2), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning
/// (three sections of two kinds; upstream's `multiple_sections`). Oracle:
/// specification (a `CMap`'s sections add up).
#[test]
fn the_sections_of_a_cmap_add_up() {
    let cmap = with_preamble(
        br"
2 begincidrange
<0000> <00FF> 0
<0100> <01FF> 256
endcidrange
1 begincidchar
<0200> 600
endcidchar
1 begincidrange
<8140> <817E> 633
endcidrange
",
    );
    assert_eq!(cmap.lookup_cid_code(0x0000, 2), Some(0));
    assert_eq!(cmap.lookup_cid_code(0x0100, 2), Some(256));
    assert_eq!(cmap.lookup_cid_code(0x0200, 2), Some(600));
    assert_eq!(cmap.lookup_cid_code(0x8140, 2), Some(633));
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (each
/// range's ends, codes of one byte; upstream's `single_byte_codes`).
/// Oracle: specification (a code's length is part of what it is).
#[test]
fn one_byte_codes_select_cids_of_their_own_length() {
    let cmap = with_preamble(
        br"
2 begincidrange
<00> <7F> 0
<80> <FF> 200
endcidrange
",
    );
    assert_eq!(cmap.lookup_cid_code(0x00, 1), Some(0));
    assert_eq!(cmap.lookup_cid_code(0x41, 1), Some(0x41));
    assert_eq!(cmap.lookup_cid_code(0x80, 1), Some(200));
    assert_eq!(cmap.lookup_cid_code(0xFF, 1), Some(200 + 127));
    assert_eq!(cmap.lookup_cid_code(0x41, 2), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// `/CIDSystemInfo` written as a dictionary, a `ToUnicode` map; upstream's
/// `dict_style_cidsysteminfo`). Oracle: specification (ISO 32000-2
/// section 9.10.3, Example 2).
#[test]
fn a_cid_system_info_written_as_a_dictionary_is_read() {
    let data = br"
/CIDInit /ProcSet findresource begin
10 dict begin
begincmap
/CIDSystemInfo
<< /Registry (Adobe)
/Ordering (UCS)
/Supplement 0
>> def
/CMapName /Adobe-Identity-UCS def
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
2 beginbfchar
<001F> <F049>
<002A> <F055>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end
";
    let cmap = CMap::read(data, &Budget::new(Limits::UNLIMITED)).expect("the CMap is well formed");
    let collection = cmap
        .metadata()
        .character_collection
        .as_ref()
        .expect("a collection");
    assert_eq!(
        collection.family,
        CidFamily::Custom {
            registry: b"Adobe".to_vec(),
            ordering: b"UCS".to_vec(),
        }
    );
    assert_eq!(collection.supplement, 0);
    assert_eq!(
        cmap.metadata().name.as_deref(),
        Some(b"Adobe-Identity-UCS".as_slice())
    );
    assert_eq!(
        cmap.lookup_bf_string(0x001F),
        Some(BfString::Char('\u{F049}'))
    );
    assert_eq!(
        cmap.lookup_bf_string(0x002A),
        Some(BfString::Char('\u{F055}'))
    );
}

/// Verifies: REQ-PDF-35. Technique: equivalence partitioning (a
/// code of the `CMap`'s own range, one of its base's, one of neither;
/// upstream's `usecmap_chaining`). Oracle: specification (`usecmap`,
/// technical note 5014 section 8.1).
#[test]
fn a_cmap_extends_its_base() {
    let cmap = extending(b"<0100> <01FF> 256");
    assert_eq!(cmap.lookup_cid_code(0x0100, 2), Some(256));
    assert_eq!(cmap.lookup_cid_code(0x01FF, 2), Some(511));
    assert_eq!(cmap.lookup_cid_code(0x0000, 2), Some(0));
    assert_eq!(cmap.lookup_cid_code(0x00FF, 2), Some(0xFF));
    assert_eq!(cmap.lookup_cid_code(0x0200, 2), None);
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (the
/// codes on each side of the overriding range; upstream's
/// `usecmap_partial_override`). Oracle: specification (a `CMap`'s own
/// mappings precede its base's).
#[test]
fn a_cmap_s_own_mappings_precede_its_base_s() {
    let cmap = extending(b"<0040> <007F> 500");
    assert_eq!(cmap.lookup_cid_code(0x0000, 2), Some(0));
    assert_eq!(cmap.lookup_cid_code(0x003F, 2), Some(0x3F));
    assert_eq!(cmap.lookup_cid_code(0x0040, 2), Some(500));
    assert_eq!(cmap.lookup_cid_code(0x007F, 2), Some(563));
    assert_eq!(cmap.lookup_cid_code(0x0080, 2), Some(0x80));
    assert_eq!(cmap.lookup_cid_code(0x00FF, 2), Some(0xFF));
}

/// Verifies: REQ-PDF-35. Technique: equivalence partitioning (codes
/// of a `.notdef` char and one of none; upstream's `notdef_char_lookup`).
/// Oracle: specification (`beginnotdefchar`, technical note 5014 section
/// 8.4).
#[test]
fn a_notdef_char_gives_its_cid_where_no_mapping_does() {
    let cmap = with_preamble(
        br"
2 beginnotdefchar
<03> 10
<20> 20
endnotdefchar
",
    );
    assert_eq!(cmap.lookup_cid_code(0x03, 1), Some(10));
    assert_eq!(cmap.lookup_cid_code(0x20, 1), Some(20));
    assert_eq!(cmap.lookup_cid_code(0x04, 1), None);
}

/// Verifies: REQ-PDF-35. Technique: decision table (a CID mapping
/// of the base against a `.notdef` mapping of the `CMap` itself; upstream's
/// `normal_cid_precedes_child_notdef`). Oracle: specification (a `.notdef`
/// mapping applies only where no CID mapping of the chain does).
#[test]
fn a_base_s_cid_mapping_precedes_the_cmap_s_own_notdef_mapping() {
    let base = CMap::read(
        b"1 begincidchar <01> 17 endcidchar",
        &Budget::new(Limits::UNLIMITED),
    )
    .expect("well formed");
    let cmap = CMap::read_with_base(
        b"1 beginnotdefrange <01> <02> 42 endnotdefrange",
        &Budget::new(Limits::UNLIMITED),
        Shared::Process(Arc::new(base)),
    )
    .expect("well formed");
    assert_eq!(cmap.lookup_cid_code(1, 1), Some(17));
    assert_eq!(cmap.lookup_cid_code(2, 1), Some(42));
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (the
/// range's first, second and last code and the one after; upstream's
/// `notdef_range_lookup`). Oracle: specification (every code of a
/// `.notdef` range selects its one CID).
#[test]
fn a_notdef_range_gives_its_one_cid_to_each_of_its_codes() {
    let cmap = with_preamble(
        br"
1 beginnotdefrange
<0000> <001F> 100
endnotdefrange
",
    );
    assert_eq!(cmap.lookup_cid_code(0x0000, 2), Some(100));
    assert_eq!(cmap.lookup_cid_code(0x0001, 2), Some(100));
    assert_eq!(cmap.lookup_cid_code(0x001F, 2), Some(100));
    assert_eq!(cmap.lookup_cid_code(0x0020, 2), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (two
/// mapped codes and one not; upstream's `bfchar_lookup`). Oracle:
/// specification (`beginbfchar`, ISO 32000-2 section 9.10.3).
#[test]
fn a_bfchar_gives_a_code_its_text() {
    let cmap = with_preamble(
        br"
2 beginbfchar
<0041> <0048>
<0042> <0065>
endbfchar
",
    );
    assert_eq!(cmap.lookup_bf_string(0x0041), Some(BfString::Char('H')));
    assert_eq!(cmap.lookup_bf_string(0x0042), Some(BfString::Char('e')));
    assert_eq!(cmap.lookup_bf_string(0x0043), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// destination of two characters; upstream's `bfchar_ligature`). Oracle:
/// specification (a ligature maps to its letters, section 9.10.3).
#[test]
fn a_bfchar_gives_a_ligature_its_letters() {
    let cmap = with_preamble(b"1 beginbfchar\n<005F> <00660066>\nendbfchar\n");
    assert_eq!(cmap.lookup_bf_string(0x005F), text("ff"));
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// destination of a surrogate pair; upstream's `bfchar_surrogate_pair`).
/// Oracle: specification (UTF-16BE, section 9.10.3).
#[test]
fn a_bfchar_s_surrogate_pair_is_one_character() {
    let cmap = with_preamble(b"1 beginbfchar\n<3A51> <D840DC3E>\nendbfchar\n");
    assert_eq!(
        cmap.lookup_bf_string(0x3A51),
        Some(BfString::Char('\u{2003E}'))
    );
}

/// Verifies: REQ-PDF-37. Technique: boundary value analysis (the
/// range's first, second and last code and the one after; upstream's
/// `bfrange_incrementing`). Oracle: specification (a range's text is
/// counted up code by code, section 9.10.3).
#[test]
fn a_bfrange_counts_its_text_up_code_by_code() {
    let cmap = with_preamble(b"1 beginbfrange\n<0000> <0004> <0041>\nendbfrange\n");
    assert_eq!(cmap.lookup_bf_string(0x0000), Some(BfString::Char('A')));
    assert_eq!(cmap.lookup_bf_string(0x0001), Some(BfString::Char('B')));
    assert_eq!(cmap.lookup_bf_string(0x0004), Some(BfString::Char('E')));
    assert_eq!(cmap.lookup_bf_string(0x0005), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (an
/// array of ligatures; upstream's `bfrange_array`). Oracle: specification
/// (an array gives each code its own text, section 9.10.3).
#[test]
fn a_bfrange_array_gives_each_code_its_own_text() {
    let cmap = with_preamble(
        b"1 beginbfrange\n<005F> <0061> [<00660066> <00660069> <0066006C>]\nendbfrange\n",
    );
    assert_eq!(cmap.lookup_bf_string(0x005F), text("ff"));
    assert_eq!(cmap.lookup_bf_string(0x0060), text("fi"));
    assert_eq!(cmap.lookup_bf_string(0x0061), text("fl"));
}

/// Verifies: REQ-PDF-37. Technique: boundary value analysis (an
/// array one text short of its range and one text past it). Oracle:
/// specification of atomos's reading (an array keeps the texts it gives
/// for its range's codes; pdf.js reads such arrays alike).
#[test]
fn a_bfrange_array_shorter_or_longer_than_its_range_keeps_what_it_maps() {
    let cmap = with_preamble(
        b"2 beginbfrange\n<10> <12> [<0041> <0042>]\n<20> <21> [<0043> <0044> <0045>]\nendbfrange\n",
    );
    assert_eq!(cmap.lookup_bf_string(0x10), Some(BfString::Char('A')));
    assert_eq!(cmap.lookup_bf_string(0x11), Some(BfString::Char('B')));
    assert_eq!(cmap.lookup_bf_string(0x12), None);
    assert_eq!(cmap.lookup_bf_string(0x20), Some(BfString::Char('C')));
    assert_eq!(cmap.lookup_bf_string(0x21), Some(BfString::Char('D')));
    assert_eq!(cmap.lookup_bf_string(0x22), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning
/// (codes without a mapping; upstream's `unicode_lookup_miss`). Oracle:
/// specification (a code without a `bf` mapping has no text).
#[test]
fn a_code_without_a_bf_mapping_has_no_text() {
    let cmap = with_preamble(b"1 beginbfchar\n<0041> <0048>\nendbfchar\n");
    assert_eq!(cmap.lookup_bf_string(0x0000), None);
    assert_eq!(cmap.lookup_bf_string(0x0042), None);
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (the
/// first, a middle and the last two-byte code; codes of one and three
/// bytes; upstream's `identity_h`). Oracle: specification (`Identity-H`,
/// ISO 32000-2 Table 116).
#[test]
fn identity_h_maps_every_two_byte_code_to_itself_horizontally() {
    let cmap = CMap::identity_h();
    assert_eq!(
        cmap.metadata().name.as_deref(),
        Some(b"Identity-H".as_slice())
    );
    assert_eq!(cmap.metadata().writing_mode, Some(WritingMode::Horizontal));
    assert_eq!(cmap.lookup_cid_code(0x0041, 2), Some(0x0041));
    assert_eq!(cmap.lookup_cid_code(0x1234, 2), Some(0x1234));
    assert_eq!(cmap.lookup_cid_code(0xFFFF, 2), Some(0xFFFF));
    assert_eq!(cmap.lookup_cid_code(0x0041, 1), None);
    assert_eq!(cmap.lookup_cid_code(0x0041, 3), None);
}

/// Verifies: REQ-PDF-35. Technique: boundary value analysis (the
/// first, a middle and the last two-byte code; upstream's `identity_v`).
/// Oracle: specification (`Identity-V`, ISO 32000-2 Table 116).
#[test]
fn identity_v_maps_every_two_byte_code_to_itself_vertically() {
    let cmap = CMap::identity_v();
    assert_eq!(
        cmap.metadata().name.as_deref(),
        Some(b"Identity-V".as_slice())
    );
    assert_eq!(cmap.metadata().writing_mode, Some(WritingMode::Vertical));
    assert_eq!(cmap.lookup_cid_code(0x0041, 2), Some(0x0041));
    assert_eq!(cmap.lookup_cid_code(0xFFFF, 2), Some(0xFFFF));
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// `ToUnicode` map with no name, collection or writing mode; upstream's
/// `minimal_cmap_no_name_no_wmode`, from its corpus' PDF 0500013). Oracle:
/// specification (none of the three is needed to map).
#[test]
fn a_cmap_without_name_collection_or_writing_mode_still_maps() {
    let data = br"
/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CMapType 2 def
1 begincodespacerange
<00><ff>
endcodespacerange
1 beginbfrange
<01><01><0020>
endbfrange
endcmap
";
    let cmap = CMap::read(data, &Budget::new(Limits::UNLIMITED)).expect("the CMap is well formed");
    assert_eq!(cmap.metadata().name, None);
    assert_eq!(cmap.metadata().character_collection, None);
    assert_eq!(cmap.metadata().writing_mode, None);
    assert_eq!(cmap.lookup_bf_string(0x01), Some(BfString::Char(' ')));
}

/// Verifies: REQ-PDF-37. Technique: error guessing (a registry
/// written as a name; upstream's `registry_as_name`, from its corpus' PDF
/// 0875241). Oracle: specification (the name's bytes are the registry).
#[test]
fn a_registry_written_as_a_name_is_read() {
    let data = br"
/CIDSystemInfo
<< /Registry /ABCDEF+SimSun
/Ordering (pdfbeaninc)
/Supplement 0
>> def
/CMapName /ABCDEF+SimSun def
/CMapType 2 def
1 begincodespacerange
<0000> <FFFF>
endcodespacerange
1 beginbfrange
<0000> <0000> <6881>
endbfrange
";
    let cmap = CMap::read(data, &Budget::new(Limits::UNLIMITED)).expect("the CMap is well formed");
    let collection = cmap
        .metadata()
        .character_collection
        .as_ref()
        .expect("a collection");
    assert_eq!(
        collection.family,
        CidFamily::Custom {
            registry: b"ABCDEF+SimSun".to_vec(),
            ordering: b"pdfbeaninc".to_vec(),
        }
    );
    assert_eq!(collection.supplement, 0);
    assert_eq!(
        cmap.lookup_bf_string(0x0000),
        Some(BfString::Char('\u{6881}'))
    );
}

/// Verifies: REQ-PDF-37. Technique: boundary value analysis (a
/// one-byte destination counted up to the range's end; upstream's
/// `single_byte_bfrange_destination`, from its corpus' PDF 0625248).
/// Oracle: specification (an odd byte is a unit of its own).
#[test]
fn a_bfrange_of_one_byte_destinations_counts_up() {
    let cmap = with_preamble(b"1 beginbfrange\n<00> <7f> <00>\nendbfrange\n");
    assert_eq!(
        cmap.lookup_bf_string(0x00),
        Some(BfString::Char('\u{0000}'))
    );
    assert_eq!(cmap.lookup_bf_string(0x41), Some(BfString::Char('A')));
    assert_eq!(
        cmap.lookup_bf_string(0x7f),
        Some(BfString::Char('\u{007F}'))
    );
}

/// The first code, last code and first CID of `range`.
fn ends(range: &CidRange) -> (u32, u32, u32) {
    (range.start(), range.end(), range.cid_start())
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// `CMap`'s own codespace, CID and `.notdef` ranges, its base's, and the
/// identity `CMap`s'; upstream's `raw_ranges`). Oracle: specification
/// (each range as it is written).
#[test]
fn a_cmap_gives_its_own_ranges_and_its_base_s() {
    let base = br"
1 begincodespacerange
<00> <80>
endcodespacerange
1 begincidrange
<20> <7E> 1
endcidrange
";
    let child = br"
/Base usecmap
1 begincodespacerange
<8140> <9FFC>
endcodespacerange
1 begincidrange
<8140> <817E> 633
endcidrange
1 beginnotdefrange
<8180> <81FC> 7
endnotdefrange
";
    let base = Arc::new(CMap::read(base, &Budget::new(Limits::UNLIMITED)).expect("well formed"));
    let cmap = CMap::read_with_base(
        child,
        &Budget::new(Limits::UNLIMITED),
        Shared::Process(base),
    )
    .expect("well formed");

    let codespace = cmap.codespace_ranges();
    assert_eq!(codespace.len(), 1);
    assert_eq!(
        (
            codespace[0].byte_len(),
            codespace[0].low(),
            codespace[0].high()
        ),
        (2, 0x8140, 0x9FFC)
    );
    let cids = cmap.cid_ranges(2);
    assert_eq!(cids.len(), 1);
    assert_eq!(ends(&cids[0]), (0x8140, 0x817E, 633));
    assert!(cmap.cid_ranges(1).is_empty());
    assert!(cmap.cid_ranges(5).is_empty());
    let notdef = cmap.notdef_ranges(2);
    assert_eq!(notdef.len(), 1);
    assert_eq!(ends(&notdef[0]), (0x8180, 0x81FC, 7));
    assert!(cmap.notdef_ranges(0).is_empty());

    let base = cmap.base().expect("the base");
    assert!(base.base().is_none());
    assert_eq!(base.codespace_ranges()[0].byte_len(), 1);
    assert_eq!(ends(&base.cid_ranges(1)[0]), (0x20, 0x7E, 1));

    for identity in [CMap::identity_h(), CMap::identity_v()] {
        let codespace = identity.codespace_ranges();
        assert_eq!(codespace.len(), 1);
        assert_eq!(
            (
                codespace[0].byte_len(),
                codespace[0].low(),
                codespace[0].high()
            ),
            (2, 0x0000, 0xFFFF)
        );
    }
}

/// Verifies: REQ-PDF-36. Technique: equivalence partitioning
/// (a `usecmap` naming a predefined `CMap`, one naming another, one whose
/// operand is a string, none, or a name without its slash). Oracle:
/// specification (a predefined base is the compiled-in one; another name
/// leaves the `CMap` its own mappings; a `usecmap` without its name
/// breaks the program).
#[test]
fn a_usecmap_takes_a_predefined_base_and_reads_on_without_another() {
    let extending = CMap::read(b"/90ms-RKSJ-H usecmap\n1 begincidchar\n<8140> 1\nendcidchar\n1 begincidchar\n<41> 7\nendcidchar\n", &Budget::new(Limits::UNLIMITED))
    .expect("well formed");
    assert_eq!(extending.lookup_cid_code(0x8140, 2), Some(1));
    assert_eq!(extending.lookup_cid_code(0x41, 1), Some(7));
    assert_eq!(extending.lookup_cid_code(0x8141, 2), Some(634));
    let base = extending.base().expect("the predefined base");
    assert_eq!(
        base.metadata().name.as_deref(),
        Some(b"90ms-RKSJ-H".as_slice())
    );

    let unknown = CMap::read(
        b"/NoSuchCMap usecmap\n1 begincidchar\n<41> 7\nendcidchar\n",
        &Budget::new(Limits::UNLIMITED),
    )
    .expect("well formed");
    assert!(unknown.base().is_none());
    assert_eq!(unknown.lookup_cid_code(0x41, 1), Some(7));

    for program in [
        b"(90ms-RKSJ-H) usecmap".as_slice(),
        b"usecmap",
        b"Base usecmap",
    ] {
        assert_eq!(
            CMap::read(program, &Budget::new(Limits::UNLIMITED)).err(),
            Some(Error::UseCMap)
        );
    }
}

/// Verifies: REQ-PDF-37. Technique: syntax testing (a token the
/// lexer refuses, a section cut short, an entry of the wrong kind, a
/// codespace range whose codes differ in length). Oracle: specification (a
/// broken program is refused whole, never half-read).
#[test]
fn a_cmap_program_that_breaks_its_grammar_is_refused_whole() {
    assert!(matches!(
        CMap::read(
            b"1 begincidchar <41> 7 endcidchar )",
            &Budget::new(Limits::UNLIMITED)
        ),
        Err(Error::Lexed(_))
    ));
    for (program, section) in [
        (b"1 begincidrange <41> <42>".as_slice(), "begincidrange"),
        (
            b"1 begincidrange <41> <42> /seven endcidrange",
            "begincidrange",
        ),
        (
            b"1 begincodespacerange <00> <FFFF> endcodespacerange",
            "begincodespacerange",
        ),
        (b"1 beginbfrange <00> <01> 7 endbfrange", "beginbfrange"),
        (
            b"1 beginbfrange <00> <01> [<0041> 7] endbfrange",
            "beginbfrange",
        ),
        (b"1 beginbfchar <00> 7 endbfchar", "beginbfchar"),
        (b"1 begincidchar <0102030405> 7 endcidchar", "begincidchar"),
        (b"1 begincidchar 65 7 endcidchar", "begincidchar"),
        (
            b"1 beginnotdefrange <41> <42> endnotdefrange",
            "beginnotdefrange",
        ),
        (b"1 beginnotdefchar <41> endnotdefchar", "beginnotdefchar"),
    ] {
        assert_eq!(
            CMap::read(program, &Budget::new(Limits::UNLIMITED)).err(),
            Some(Error::Section(section)),
            "{section}"
        );
    }
    let empty = CMap::read(b"", &Budget::new(Limits::UNLIMITED))
        .expect("an empty program is an empty CMap");
    assert!(empty.codespace_ranges().is_empty());
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a
/// `/WMode` of 2, a `/Supplement` that is a real, a `/CIDSystemInfo`
/// without its supplement, a `/Registry` that is a number). Oracle:
/// specification (a value outside its domain is no value).
#[test]
fn metadata_outside_its_domain_is_left_unsaid() {
    let cmap = CMap::read(b"/CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 1.5 >> def /WMode 2 def /CMapName (x) def", &Budget::new(Limits::UNLIMITED))
    .expect("well formed");
    assert_eq!(cmap.metadata().writing_mode, None);
    assert_eq!(cmap.metadata().character_collection, None);
    assert_eq!(cmap.metadata().name, None);
    let numbered = CMap::read(
        b"/CIDSystemInfo << /Registry 5 /Ordering (GB1) /Supplement 1 >> def /CMapName /x def",
        &Budget::new(Limits::UNLIMITED),
    )
    .expect("well formed");
    assert_eq!(numbered.metadata().character_collection, None);
    assert_eq!(numbered.metadata().name.as_deref(), Some(b"x".as_slice()));
}

/// Verifies: REQ-PDF-36. Technique: equivalence partitioning
/// (every predefined name; upstream's
/// `embedded_cmaps_follow_predefined_order`). Oracle: specification (each
/// compiled-in `CMap` names itself as it is asked for).
#[test]
fn every_predefined_cmap_is_read_under_its_own_name() {
    for name in CMapName::PREDEFINED {
        let cmap = predefined(*name);
        assert_eq!(cmap.metadata().name.as_deref(), Some(name.to_bytes()));
        assert_eq!(CMapName::from_bytes(name.to_bytes()), *name);
    }
    assert!(CMap::predefined(CMapName::Custom(b"NoSuchCMap")).is_none());
    assert_eq!(
        CMapName::from_bytes(b"NoSuchCMap"),
        CMapName::Custom(b"NoSuchCMap")
    );
    assert_eq!(CMapName::Custom(b"NoSuchCMap").to_bytes(), b"NoSuchCMap");
    let first = predefined(CMapName::GbkEucH);
    let again = predefined(CMapName::GbkEucH);
    assert!(
        Arc::ptr_eq(&first, &again),
        "a predefined CMap is read once"
    );
}

/// The collection `family` of supplement `supplement`.
fn collection(family: CidFamily, supplement: i32) -> CharacterCollection {
    CharacterCollection { family, supplement }
}

/// The Adobe collection of a UCS-2 `CMap`, as its `/CIDSystemInfo` names it.
fn ucs2_collection(ordering: &[u8], supplement: i32) -> CharacterCollection {
    collection(
        CidFamily::Custom {
            registry: b"Adobe".to_vec(),
            ordering: ordering.to_vec(),
        },
        supplement,
    )
}

/// Verifies: REQ-PDF-36. Technique: equivalence partitioning
/// (one predefined `CMap` of each Japanese kind: row-cell, Shift-JIS,
/// vertical, UTF-16; upstream's `embedded_h_cmap`, `embedded_90ms_rksj_h`,
/// `embedded_v_cmap` and `embedded_unijis_utf16_h`). Oracle: Adobe's
/// `CMap` sources (cmap-resources, Adobe-Japan1).
#[test]
fn the_japanese_predefined_cmaps_map_as_adobe_s_sources() {
    let h = predefined(CMapName::H);
    assert_eq!(h.metadata().writing_mode, None);
    assert_eq!(
        h.metadata().character_collection,
        Some(collection(CidFamily::AdobeJapan1, 1))
    );
    assert_eq!(h.lookup_cid_code(0x2121, 2), Some(633));
    assert_eq!(h.lookup_cid_code(0x2221, 2), Some(727));

    let shift_jis = predefined(CMapName::N90msRksjH);
    assert_eq!(
        shift_jis.metadata().character_collection,
        Some(collection(CidFamily::AdobeJapan1, 2))
    );
    assert_eq!(shift_jis.lookup_cid_code(0x20, 1), Some(231));
    assert_eq!(shift_jis.lookup_cid_code(0x8140, 2), Some(633));

    let v = predefined(CMapName::V);
    assert_eq!(v.metadata().writing_mode, Some(WritingMode::Vertical));
    assert_eq!(
        v.metadata().character_collection,
        Some(collection(CidFamily::AdobeJapan1, 1))
    );
    assert_eq!(v.lookup_cid_code(0x2121, 2), Some(633));

    let utf16 = predefined(CMapName::UniJisUtf16H);
    assert_eq!(
        utf16.metadata().character_collection,
        Some(collection(CidFamily::AdobeJapan1, 7))
    );
    assert_eq!(utf16.lookup_cid_code(0x20, 2), Some(1));
    assert_eq!(utf16.lookup_cid_code(0x41, 2), Some(1 + 0x41 - 0x20));
    assert_eq!(utf16.lookup_cid_code(0x5C, 2), Some(97));
    assert_eq!(utf16.lookup_cid_code(0x5BCC, 2), Some(3531));
    assert_eq!(utf16.lookup_cid_code(0xD884_DF50, 4), Some(19130));
}

/// Verifies: REQ-PDF-36. Technique: boundary value analysis
/// (the ends of a range of one byte and of two in each; upstream's
/// `embedded_gbk_euc_h`, `embedded_ksc_euc_h`, `embedded_b5pc_h` and
/// `embedded_eten_b5_h`). Oracle: Adobe's `CMap` sources (cmap-resources,
/// Adobe-GB1, Adobe-Korea1, Adobe-CNS1).
#[test]
fn the_chinese_and_korean_predefined_cmaps_map_as_adobe_s_sources() {
    let gbk = predefined(CMapName::GbkEucH);
    assert_eq!(
        gbk.metadata().character_collection,
        Some(collection(CidFamily::AdobeGB1, 2))
    );
    assert_eq!(gbk.lookup_cid_code(0x20, 1), Some(7716));
    assert_eq!(gbk.lookup_cid_code(0x21, 1), Some(814));
    assert_eq!(gbk.lookup_cid_code(0x7E, 1), Some(814 + 0x7E - 0x21));
    assert_eq!(gbk.lookup_cid_code(0xFE80, 2), Some(22094));
    assert_eq!(gbk.lookup_cid_code(0xFEA0, 2), Some(22094 + 0xA0 - 0x80));

    let ksc = predefined(CMapName::KscEucH);
    assert_eq!(
        ksc.metadata().character_collection,
        Some(collection(CidFamily::AdobeKorea1, 0))
    );
    assert_eq!(ksc.lookup_cid_code(0x20, 1), Some(8094));
    assert_eq!(ksc.lookup_cid_code(0x41, 1), Some(8094 + 0x41 - 0x20));
    assert_eq!(ksc.lookup_cid_code(0xA1A1, 2), Some(101));
    assert_eq!(ksc.lookup_cid_code(0xA1FE, 2), Some(101 + 0xFE - 0xA1));
    assert_eq!(ksc.lookup_cid_code(0xFDA1, 2), Some(7962));

    let b5pc = predefined(CMapName::B5pcH);
    assert_eq!(
        b5pc.metadata().character_collection,
        Some(collection(CidFamily::AdobeCNS1, 0))
    );
    assert_eq!(b5pc.lookup_cid_code(0x20, 1), Some(1));
    assert_eq!(b5pc.lookup_cid_code(0x41, 1), Some(1 + 0x41 - 0x20));
    assert_eq!(b5pc.lookup_cid_code(0x80, 1), Some(61));
    assert_eq!(b5pc.lookup_cid_code(0xD140, 2), Some(7251));
    assert_eq!(b5pc.lookup_cid_code(0xD17E, 2), Some(7251 + 0x7E - 0x40));
    assert_eq!(b5pc.lookup_cid_code(0xF9D5, 2), Some(13642 + 3));

    let eten = predefined(CMapName::ETenB5H);
    assert_eq!(
        eten.metadata().character_collection,
        Some(collection(CidFamily::AdobeCNS1, 0))
    );
    assert_eq!(eten.lookup_cid_code(0x20, 1), Some(13648));
    assert_eq!(eten.lookup_cid_code(0x7E, 1), Some(13648 + 0x7E - 0x20));
    assert_eq!(eten.lookup_cid_code(0xA140, 2), Some(99));
    assert_eq!(eten.lookup_cid_code(0xA158, 2), Some(99 + 0x58 - 0x40));
    assert_eq!(eten.lookup_cid_code(0xD040, 2), Some(7094));
    assert_eq!(eten.lookup_cid_code(0xF9FE, 2), Some(14056 + 0xFE - 0xD6));
}

/// Verifies: REQ-PDF-36. Technique: equivalence partitioning
/// (`Identity-H` and `Identity-V` as compiled in; upstream's
/// `embedded_identity_h` and `embedded_identity_v`). Oracle: specification
/// (ISO 32000-2 Table 116).
#[test]
fn the_predefined_identity_cmaps_map_every_two_byte_code_to_itself() {
    for (name, writing_mode) in [
        (CMapName::IdentityH, None),
        (CMapName::IdentityV, Some(WritingMode::Vertical)),
    ] {
        let cmap = predefined(name);
        assert_eq!(cmap.metadata().writing_mode, writing_mode);
        assert_eq!(
            cmap.metadata().character_collection,
            Some(collection(CidFamily::AdobeIdentity, 0))
        );
        assert_eq!(cmap.lookup_cid_code(0x0000, 2), Some(0));
        assert_eq!(cmap.lookup_cid_code(0x0041, 2), Some(0x41));
        assert_eq!(cmap.lookup_cid_code(0xFFFF, 2), Some(0xFFFF));
    }
}

/// Verifies: REQ-PDF-36. Technique: equivalence partitioning
/// (each collection's UCS-2 `CMap`, codes of one character, of a
/// variation sequence and of several characters; upstream's
/// `embedded_adobe_*_ucs2`). Oracle: Adobe's `CMap` sources
/// (cmap-resources, `Adobe-*-UCS2`).
#[test]
fn the_ucs2_cmaps_give_each_collection_s_cids_their_text() {
    let gb1 = predefined(CMapName::AdobeGb1Ucs2);
    assert_eq!(
        gb1.metadata().character_collection,
        Some(ucs2_collection(b"Adobe_GB1_UCS2", 5))
    );
    assert_eq!(
        gb1.lookup_bf_string(0x0063),
        Some(BfString::Char('\u{00B7}'))
    );
    assert_eq!(gb1.lookup_bf_string(0x0001), Some(BfString::Char(' ')));
    assert_eq!(gb1.lookup_bf_string(0x0022), Some(BfString::Char('A')));
    assert_eq!(gb1.lookup_bf_string(0x005F), Some(BfString::Char('~')));
    assert_eq!(gb1.lookup_bf_string(0x560F), text("\u{90CE}\u{FE00}"));

    let japan1 = predefined(CMapName::AdobeJapan1Ucs2);
    assert_eq!(
        japan1.metadata().character_collection,
        Some(ucs2_collection(b"Adobe_Japan1_UCS2", 7))
    );
    assert_eq!(
        japan1.lookup_bf_string(0x003D),
        Some(BfString::Char('\u{00A5}'))
    );
    assert_eq!(japan1.lookup_bf_string(0x0001), Some(BfString::Char(' ')));
    assert_eq!(japan1.lookup_bf_string(0x003C), Some(BfString::Char('[')));
    assert_eq!(japan1.lookup_bf_string(0x0476), text("\u{82A6}\u{E0100}"));
    assert_eq!(japan1.lookup_bf_string(0x265B), text("10/11"));
    assert_eq!(
        japan1.lookup_bf_string(0x2E6B),
        text("\u{30AA}\u{30F3}\u{30B0}\u{30B9}\u{30C8}\u{30ED}\u{30FC}\u{30E0}")
    );

    let korea1 = predefined(CMapName::AdobeKorea1Ucs2);
    assert_eq!(
        korea1.metadata().character_collection,
        Some(ucs2_collection(b"Adobe_Korea1_UCS2", 2))
    );
    assert_eq!(
        korea1.lookup_bf_string(0x0060),
        Some(BfString::Char('\u{20A9}'))
    );
    assert_eq!(korea1.lookup_bf_string(0x2072), text("[10]"));
    assert_eq!(korea1.lookup_bf_string(0x2073), text("[11]"));

    let cns1 = predefined(CMapName::AdobeCns1Ucs2);
    assert_eq!(
        cns1.metadata().character_collection,
        Some(ucs2_collection(b"Adobe_CNS1_UCS2", 7))
    );
    assert_eq!(
        cns1.lookup_bf_string(0x0060),
        Some(BfString::Char('\u{00A9}'))
    );
    assert_eq!(cns1.lookup_bf_string(0x0001), Some(BfString::Char(' ')));
    assert_eq!(cns1.lookup_bf_string(0x005F), Some(BfString::Char('~')));
    assert_eq!(
        cns1.lookup_bf_string(0x36B0),
        Some(BfString::Char('\u{200CC}'))
    );
}

/// Verifies: REQ-PDF-36. Technique: equivalence partitioning
/// (each family). Oracle: specification (ISO 32000-2 section 9.7.5.2 and
/// 9.10.2: a collection's UTF-16 and UCS-2 `CMap`s; Identity and other
/// collections have none).
#[test]
fn each_adobe_collection_names_its_unicode_and_ucs2_cmaps() {
    let families = [
        (
            b"Japan1".as_slice(),
            CMapName::UniJisUtf16H,
            CMapName::AdobeJapan1Ucs2,
        ),
        (
            b"GB1".as_slice(),
            CMapName::UniGbUtf16H,
            CMapName::AdobeGb1Ucs2,
        ),
        (
            b"CNS1".as_slice(),
            CMapName::UniCnsUtf16H,
            CMapName::AdobeCns1Ucs2,
        ),
        (
            b"Korea1".as_slice(),
            CMapName::UniKsUtf16H,
            CMapName::AdobeKorea1Ucs2,
        ),
    ];
    for (ordering, unicode, ucs2) in families {
        let family = CidFamily::from_registry_ordering(b"Adobe", ordering);
        assert_eq!(family.unicode_cmap(), Some(unicode));
        assert_eq!(family.ucs2_cmap(), Some(ucs2));
    }
    for family in [
        CidFamily::from_registry_ordering(b"Adobe", b"Identity"),
        CidFamily::from_registry_ordering(b"Other", b"Japan1"),
    ] {
        assert_eq!(family.unicode_cmap(), None);
        assert_eq!(family.ucs2_cmap(), None);
    }
    assert_eq!(
        CidFamily::from_registry_ordering(b"Adobe", b"Identity"),
        CidFamily::AdobeIdentity
    );
}

/// The big-endian bytes of the code `code` of `length` bytes.
fn bytes_of(code: u32, length: u8) -> Vec<u8> {
    code.to_be_bytes()[4 - usize::from(length)..].to_vec()
}

/// Whether `code` of `length` bytes lies, byte by byte, in a codespace
/// range of that length of `cmap` or its bases.
fn in_codespace(cmap: &CMap, code: u32, length: u8) -> bool {
    std::iter::successors(Some(cmap), |cmap| cmap.base()).any(|cmap| {
        cmap.codespace_ranges().iter().any(|range| {
            range.byte_len() == length
                && bytes_of(code, length)
                    .iter()
                    .zip(
                        bytes_of(range.low(), length)
                            .iter()
                            .zip(bytes_of(range.high(), length)),
                    )
                    .all(|(byte, (low, high))| (*low..=high).contains(byte))
        })
    })
}

/// Verifies: REQ-PDF-36, REQ-PDF-35. Technique:
/// property-based (invariant) over every CID range of every predefined
/// `CMap` -- its first, middle and last code. Oracle: invariant (a code
/// that one range alone covers selects the CID counted from the range's
/// first; the first and last code of a range, where they lie in a
/// codespace range, read back from their bytes as themselves).
#[test]
fn every_predefined_cmap_round_trips_each_code_range_it_declares() {
    let mut checked = 0_usize;
    for name in CMapName::PREDEFINED {
        let cmap = predefined(*name);
        for length in 1..=4_u8 {
            let ranges = cmap.cid_ranges(length);
            let mut reach: Option<u32> = None;
            for (index, range) in ranges.iter().enumerate() {
                let overlaps_before = reach.is_some_and(|end| end >= range.start());
                let overlaps_after = ranges
                    .get(index + 1)
                    .is_some_and(|next| next.start() <= range.end());
                reach = Some(reach.map_or(range.end(), |end| end.max(range.end())));
                if overlaps_before || overlaps_after || range.start() > range.end() {
                    continue;
                }
                let middle = range.start() + (range.end() - range.start()) / 2;
                for code in [range.start(), middle, range.end()] {
                    let expected = range.cid_start() + (code - range.start());
                    assert_eq!(
                        cmap.lookup_cid_code(code, length),
                        Some(expected),
                        "{name:?}: code {code:#x} of {length} bytes"
                    );
                    checked += 1;
                }
                for code in [range.start(), range.end()] {
                    if in_codespace(&cmap, code, length) {
                        assert_eq!(
                            cmap.read_code(&bytes_of(code, length)),
                            Some((code, length)),
                            "{name:?}: code {code:#x} read from its bytes"
                        );
                    }
                }
            }
        }
    }
    assert!(checked > 1_000, "the predefined CMaps' ranges were walked");
}

/// Verifies: REQ-PDF-35. Technique: decision table (a code that
/// matches a range whole, one byte and two; a prefix of a longer range; a
/// byte of no range; bytes that end inside a code; no bytes). Oracle:
/// specification (ISO 32000-2 sections 9.7.6.2 and 9.7.6.3, with
/// `90ms-RKSJ-H`'s codespace: `<00> <80>`, `<8140> <9FFC>`, `<A0> <DF>`,
/// `<E040> <FCFC>`).
#[test]
fn a_code_is_read_by_the_codespace_ranges_of_its_cmap() {
    let shift_jis = predefined(CMapName::N90msRksjH);
    assert_eq!(shift_jis.read_code(&[0x81, 0x40, 0x41]), Some((0x8140, 2)));
    assert_eq!(shift_jis.read_code(&[0x41, 0x81, 0x40]), Some((0x41, 1)));
    assert_eq!(shift_jis.read_code(&[0xA5, 0x41]), Some((0xA5, 1)));
    assert_eq!(shift_jis.read_code(&[0xE0, 0x40]), Some((0xE040, 2)));
    // 0x81 opens a two-byte range whose second byte 0x20 is outside it:
    // the partial match gives the code its two bytes (9.7.6.3).
    assert_eq!(shift_jis.read_code(&[0x81, 0x20]), Some((0x8120, 2)));
    // A byte of no range: the shortest range's length, one byte.
    assert_eq!(shift_jis.read_code(&[0xFD, 0x41]), Some((0xFD, 1)));
    // Bytes that end inside a code: what there is.
    assert_eq!(shift_jis.read_code(&[0x81]), Some((0x81, 1)));
    assert_eq!(shift_jis.read_code(&[]), None);

    let identity = CMap::identity_h();
    assert_eq!(identity.read_code(&[0x00, 0x41, 0x42]), Some((0x41, 2)));
    assert_eq!(identity.read_code(&[0x41]), Some((0x41, 1)));
}

/// Verifies: REQ-PDF-35. Technique: decision table (a `CMap`
/// without codespace ranges: a code a mapping covers in one byte, in two,
/// and none). Oracle: upstream's rule (the shortest code a mapping covers,
/// else one byte), which atomos keeps for `CMap`s that declare no
/// codespace.
#[test]
fn a_cmap_without_codespace_ranges_reads_the_shortest_code_it_maps() {
    let cmap = CMap::read(
        b"2 begincidchar\n<0102> 5\n<07> 6\nendcidchar\n",
        &Budget::new(Limits::UNLIMITED),
    )
    .expect("well formed");
    assert_eq!(cmap.read_code(&[0x01, 0x02, 0x03]), Some((0x0102, 2)));
    assert_eq!(cmap.read_code(&[0x07, 0x02]), Some((0x07, 1)));
    assert_eq!(cmap.read_code(&[0x09, 0x02]), Some((0x09, 1)));
}

/// A `CMap` program built from the sections' keywords, codes, numbers and
/// names in any order: the reader's every branch, mostly broken.
fn cmap_programs() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        prop::sample::select(vec![
            "begincodespacerange",
            "endcodespacerange",
            "begincidrange",
            "endcidrange",
            "begincidchar",
            "endcidchar",
            "beginnotdefrange",
            "endnotdefrange",
            "beginnotdefchar",
            "endnotdefchar",
            "beginbfchar",
            "endbfchar",
            "beginbfrange",
            "endbfrange",
            "usecmap",
            "/90ms-RKSJ-H",
            "/Other",
            "/Registry",
            "/Ordering",
            "/Supplement",
            "/CMapName",
            "/WMode",
            "[",
            "]",
            "<<",
            ">>",
            "(Adobe)",
            "<>",
        ])
        .prop_map(|word| word.as_bytes().to_vec()),
        (1_usize..=5, any::<u32>()).prop_map(|(length, value)| {
            let digits = format!("{value:08X}");
            format!("<{}>", &digits[..2 * length.min(4)]).into_bytes()
        }),
        any::<i32>().prop_map(|number| number.to_string().into_bytes()),
        prop::collection::vec(any::<u8>(), 0..4),
    ];
    prop::collection::vec(piece, 0..64).prop_map(|pieces| pieces.join(&b' '))
}

/// A `ToUnicode` program of `count` `bfchar` entries, each a two-byte code
/// given the text `a`.
fn bf_chars(count: u16) -> Vec<u8> {
    let mut data = b"1 begincodespacerange <0000> <FFFF> endcodespacerange\n".to_vec();
    data.extend_from_slice(format!("{count} beginbfchar\n").as_bytes());
    for code in 0..count {
        data.extend_from_slice(format!("<{code:04X}> <0061>\n").as_bytes());
    }
    data.extend_from_slice(b"endbfchar\n");
    data
}

/// Verifies: REQ-PDF-37, REQ-PDF-46. Technique: boundary, fault-injection.
/// Oracle: specification (decision 0254 section 1: a `CMap` program is
/// read on the document's budget, its strings' bytes and its tokens' work
/// drawn from it; one the budget cannot read is refused with the budget's
/// own stop -- never a panic, a broken section or a map read in part --
/// and with room the same program is read whole).
#[test]
fn a_cmap_the_budget_cannot_read_is_refused_with_the_budget_s_stop() {
    let data = bf_chars(1024);
    for limits in [
        Limits {
            bytes: 1,
            work: u64::MAX,
        },
        Limits {
            bytes: u64::MAX,
            work: 1,
        },
    ] {
        let refused = CMap::read(&data, &Budget::new(limits)).unwrap_err();
        assert!(
            matches!(refused.stop(), Some(Stop::Exhausted(_))),
            "{limits:?}: {}",
            atomos_error::said(&refused)
        );
    }
    let map = CMap::read(&data, &Budget::new(Limits::UNLIMITED)).unwrap();
    assert_eq!(map.lookup_bf_string(1023), text("a"));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-37. Technique: property-based (invariant)
    /// over arbitrary bytes and over programs of the sections' own words.
    /// Oracle: invariant (reading ends in a `CMap` or none, never a panic;
    /// every code a read `CMap` gives is read from at most four of the
    /// bytes it was given, as their big-endian value).
    #[test]
    fn any_program_is_read_to_a_cmap_or_none(
        program in prop_oneof![cmap_programs(), prop::collection::vec(any::<u8>(), 0..512)],
        bytes in prop::collection::vec(any::<u8>(), 0..8),
    ) {
        if let Ok(cmap) = CMap::read(&program, &Budget::new(Limits::UNLIMITED)) {
            match cmap.read_code(&bytes) {
                None => prop_assert!(bytes.is_empty()),
                Some((code, length)) => {
                    let length = usize::from(length);
                    prop_assert!((1..=4.min(bytes.len())).contains(&length));
                    let value = bytes[..length]
                        .iter()
                        .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte));
                    prop_assert_eq!(code, value);
                }
            }
            for code in [0_u32, 0x41, 0x8140, 0xFFFF] {
                let _ = cmap.lookup_bf_string(code);
                for length in 0..=5 {
                    let _ = cmap.lookup_cid_code(code, length);
                }
            }
        }
    }
}

/// Verifies: REQ-PDF-37, REQ-PDF-35. Technique: decision-table. Oracle:
/// specification (ISO 32000-2 section 9.7.6.1: a `CMap` program defines
/// its mappings in order, so a later mapping of a code replaces an earlier
/// one; the earlier range keeps its codes on either side, counted from
/// its own first code; a range whose end lies before its start maps
/// nothing).
#[test]
fn a_later_mapping_replaces_the_codes_it_names_and_the_earlier_keeps_the_rest() {
    let cmap = with_preamble(
        b"1 beginbfrange <00> <FF> <0041> endbfrange
          1 beginbfchar <10> <0058> endbfchar
          2 beginbfchar <20> <0061> <20> <0062> endbfchar
          1 begincidrange <00> <FF> 100 endcidrange
          1 begincidchar <10> 5 endcidchar
          1 begincidchar <0120> 7 endcidchar
          1 begincidrange <0100> <01FF> 300 endcidrange
          1 begincidrange <0230> <0220> 9 endcidrange",
    );
    // The bfchar inside the bfrange.
    assert_eq!(cmap.lookup_bf_string(0x0F), Some(BfString::Char('\u{50}')));
    assert_eq!(cmap.lookup_bf_string(0x10), Some(BfString::Char('X')));
    assert_eq!(cmap.lookup_bf_string(0x11), Some(BfString::Char('\u{52}')));
    assert_eq!(cmap.lookup_bf_string(0x50), Some(BfString::Char('\u{91}')));
    // A code mapped twice: the later mapping; the code after it is the
    // range's own again, U+0041 counted up by 0x21.
    assert_eq!(cmap.lookup_bf_string(0x20), Some(BfString::Char('b')));
    assert_eq!(cmap.lookup_bf_string(0x1F), Some(BfString::Char('\u{60}')));
    assert_eq!(cmap.lookup_bf_string(0x21), Some(BfString::Char('b')));
    // The cidchar inside the cidrange; the later cidrange over the cidchar.
    assert_eq!(cmap.lookup_cid_code(0x0F, 1), Some(115));
    assert_eq!(cmap.lookup_cid_code(0x10, 1), Some(5));
    assert_eq!(cmap.lookup_cid_code(0x11, 1), Some(117));
    assert_eq!(cmap.lookup_cid_code(0x50, 1), Some(180));
    assert_eq!(cmap.lookup_cid_code(0x0120, 2), Some(332));
    assert_eq!(cmap.lookup_cid_code(0x0225, 2), None);
}

/// Verifies: REQ-PDF-37, REQ-PDF-35. Technique: decision-table (an
/// earlier range that begins inside a later one and ends past it; an
/// earlier `bf` range whose codes after a later mapping count past
/// U+FFFF). Oracle: specification (ISO 32000-2 section 9.7.6.1: the later
/// mapping replaces the codes it names, the earlier keeps the codes after
/// it counted from its own first code; a code whose text would pass
/// U+FFFF has none, before the later mapping or after).
#[test]
fn an_earlier_range_keeps_its_codes_past_a_later_one_that_reaches_into_it() {
    let cmap = with_preamble(
        b"1 begincidrange <20> <30> 100 endcidrange
          1 begincidrange <10> <25> 200 endcidrange
          1 beginbfrange <40> <4F> <FFFA> endbfrange
          1 beginbfchar <46> <0058> endbfchar",
    );
    assert_eq!(cmap.lookup_cid_code(0x1F, 1), Some(215));
    assert_eq!(cmap.lookup_cid_code(0x25, 1), Some(221));
    assert_eq!(cmap.lookup_cid_code(0x26, 1), Some(106));
    assert_eq!(cmap.lookup_cid_code(0x30, 1), Some(116));
    assert_eq!(
        cmap.lookup_bf_string(0x45),
        Some(BfString::Char('\u{FFFF}'))
    );
    assert_eq!(cmap.lookup_bf_string(0x46), Some(BfString::Char('X')));
    assert_eq!(cmap.lookup_bf_string(0x47), None);
    assert_eq!(cmap.lookup_bf_string(0x4F), None);
}

/// Verifies: REQ-PDF-37. Technique: equivalence partitioning (a code
/// with no CID mapping whose `bf` mapping is one character, and one whose
/// mapping is two). Oracle: upstream's rule (hayro-cmap's
/// `lookup_cid_code`: a code mapped to one character selects that
/// character's value as its CID; a code mapped to more selects none).
#[test]
fn a_code_mapped_only_to_one_character_selects_that_character_as_its_cid() {
    let cmap = with_preamble(b"2 beginbfchar <41> <0042> <43> <00410042> endbfchar");
    assert_eq!(cmap.lookup_cid_code(0x41, 1), Some(0x42));
    assert_eq!(cmap.lookup_cid_code(0x43, 1), None);
    assert_eq!(cmap.lookup_cid_code(0x44, 1), None);
}
