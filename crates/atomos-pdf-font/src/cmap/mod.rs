// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-cmap`: `hayro-cmap/src/lib.rs`; the reading of a character
//! code by the codespace ranges, the predefined `CMap`s parsed once each and
//! shared, the base shared with the reservation of its bytes, a document's
//! program read on its budget, a later mapping in place of an earlier one it
//! overlaps, and the binary form read only from the compiled-in set are
//! atomos's own.
//!
//! `CMap` files (ISO 32000-2 section 9.7.5, Adobe's technical note 5014):
//! how a composite font's strings are cut into character codes, which CID
//! each code selects, and -- as a `ToUnicode` map (section 9.10.3) -- what
//! text a code stands for.
//!
//! A `CMap` is a PostScript program. Its *codespace ranges*
//! (`begincodespacerange`) say how many bytes a code is; its CID mappings
//! (`begincidrange`, `begincidchar`) give each code its CID, and its
//! `.notdef` mappings (`beginnotdefrange`, `beginnotdefchar`) the CID of a
//! code no other mapping covers; its `bf` mappings (`beginbfrange`,
//! `beginbfchar`) give a code its text, UTF-16 encoded; `usecmap` names
//! another `CMap` whose mappings it extends. [`CMap::read`] reads the
//! program with atomos-pdf-syntax's PostScript lexer; nothing of it runs.
//!
//! The predefined `CMap`s of section 9.7.5.2 (Table 116) and the UCS-2 maps
//! of Adobe's four character collections are compiled in, from Adobe's
//! `cmap-resources` in hayro's binary form, Brotli-compressed
//! (`data/cmaps/cmaps.brotli`, BSD-3-Clause, its licence beside it):
//! [`CMap::predefined`] reads each once a process and shares it. The
//! binary form is read only from that compiled-in set: a document's `CMap`
//! is always read as the text it must be.
//!
//! Every lookup is total. A code that no mapping covers selects no CID;
//! bytes no codespace range covers are still cut into a code
//! ([`CMap::read_code`]), as section 9.7.6.3 asks, so that one bad byte
//! loses one glyph, not the rest of the string.

mod binary;
mod parse;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use atomos_budget::{Budget, Stop};

use crate::font::Shared;

/// A CID: a character's number in its character collection (section
/// 9.7.2).
pub type Cid = u32;

/// How deep `usecmap` chains are followed, the `CMap` itself the first.
const MOST_NESTING: u32 = 16;

/// The number of predefined `CMap`s compiled in.
const PREDEFINED_COUNT: usize = SPELLINGS.len();

/// The predefined `CMap`s, each parsed when it is first asked for and kept
/// for the process: they are the crate's own data, the same for every
/// document, so no document's budget pays for them.
static PARSED: [OnceLock<Option<Arc<CMap>>>; PREDEFINED_COUNT] =
    [const { OnceLock::new() }; PREDEFINED_COUNT];

/// A `CMap`, read.
#[derive(Debug, Clone)]
pub struct CMap {
    metadata: Metadata,
    codespace_ranges: Vec<CodespaceRange>,
    cid_ranges: PartitionedRanges,
    notdef_ranges: PartitionedRanges,
    bf_entries: Vec<BfRange>,
    base: Option<Shared<CMap>>,
}

impl CMap {
    /// The `CMap` written in `data`, a PostScript program, its tokens'
    /// work and its strings' bytes drawn from `budget`.
    ///
    /// A `usecmap` naming a predefined `CMap` takes that one as its base;
    /// one naming any other `CMap` is read without a base, so that its own
    /// mappings still hold (a `CMap` stream's `/UseCMap` entry is its
    /// caller's to hand to [`Self::read_with_base`]).
    ///
    /// # Errors
    ///
    /// [`Error`] where a token cannot be lexed, a section is broken or a
    /// `usecmap` names no `CMap`: the whole map is refused, since a
    /// half-read one would give wrong CIDs silently; [`Error::Stopped`]
    /// where `budget` stops its reading.
    pub fn read(data: &[u8], budget: &Budget) -> Result<Self, Error> {
        parse::read(data, budget, None, &|name| {
            Self::predefined(name).map(Shared::Process)
        })
    }

    /// The `CMap` written in `data`, extending `base`; its own `usecmap`, if
    /// any, is not followed.
    ///
    /// # Errors
    ///
    /// [`Error`], as [`Self::read`] refuses a program.
    pub fn read_with_base(data: &[u8], budget: &Budget, base: Shared<Self>) -> Result<Self, Error> {
        parse::read(data, budget, Some(base), &|_| None)
    }

    /// The predefined `CMap` named `name`, read once a process from the
    /// compiled-in set; none for a name that is not predefined.
    #[must_use]
    pub fn predefined(name: CMapName<'_>) -> Option<Arc<Self>> {
        let index = name.predefined_index()?;
        PARSED
            .get(index)?
            .get_or_init(|| binary::read_predefined(index, 0))
            .clone()
    }

    /// What the `CMap` says of itself.
    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The `CMap` this one extends (`usecmap`), if any.
    #[must_use]
    pub fn base(&self) -> Option<&Self> {
        self.base.as_deref()
    }

    /// The codespace ranges this `CMap` declares itself, without its
    /// base's.
    #[must_use]
    pub fn codespace_ranges(&self) -> &[CodespaceRange] {
        &self.codespace_ranges
    }

    /// The CID ranges this `CMap` declares itself for codes of `byte_len`
    /// bytes; none for a length outside 1 to 4.
    #[must_use]
    pub fn cid_ranges(&self, byte_len: u8) -> &[CidRange] {
        self.cid_ranges.get(byte_len).unwrap_or_default()
    }

    /// The `.notdef` ranges this `CMap` declares itself for codes of
    /// `byte_len` bytes; none for a length outside 1 to 4.
    #[must_use]
    pub fn notdef_ranges(&self, byte_len: u8) -> &[CidRange] {
        self.notdef_ranges.get(byte_len).unwrap_or_default()
    }

    /// The CID of the code `code` of `byte_len` bytes: by the CID mappings
    /// of this `CMap` and then of its bases, then by their `.notdef`
    /// mappings; failing both, by a `bf` mapping to one character, whose
    /// value is taken as the CID (some files map their codes so, as
    /// pdf.js's test file `bug920426.pdf` does).
    ///
    /// The codespace ranges are not consulted first, as Acrobat does not.
    #[must_use]
    pub fn lookup_cid_code(&self, code: u32, byte_len: u8) -> Option<Cid> {
        for cmap in self.chain() {
            if let Some(entry) = find_range(cmap.cid_ranges.get(byte_len)?, code) {
                return entry
                    .cid_start
                    .checked_add(code.checked_sub(entry.range.start)?);
            }
        }
        for cmap in self.chain() {
            if let Some(entry) = find_range(cmap.notdef_ranges.get(byte_len)?, code) {
                return Some(entry.cid_start);
            }
        }
        self.chain()
            .find_map(|cmap| match cmap.bf_entry(code)?.bf_string(code)? {
                BfString::Char(character) => Some(u32::from(character)),
                BfString::String(_) => None,
            })
    }

    /// The text of the code `code`, by the `bf` mappings of this `CMap` and
    /// then of its bases.
    #[must_use]
    pub fn lookup_bf_string(&self, code: u32) -> Option<BfString> {
        self.chain()
            .find_map(|cmap| cmap.bf_entry(code))?
            .bf_string(code)
    }

    /// The character code at the start of `bytes` and the number of bytes
    /// it takes (section 9.7.6.2); none only for no bytes.
    ///
    /// The bytes are matched against the codespace ranges of this `CMap`
    /// and its bases, each byte of a code within the range's bounds for
    /// that byte, as the section describes a range: the shortest range
    /// that matches whole gives the code. Where none does (section
    /// 9.7.6.3), the range whose leading bytes match the most bytes gives
    /// the code's length, the shortest of them on a tie, and where no byte
    /// matches, the shortest range does -- so that a byte outside every
    /// range costs one code, never the rest of the string. A `CMap` that
    /// declares no codespace range at all takes the shortest code, of one
    /// to four bytes, that one of its mappings covers, and one byte where
    /// none does.
    #[must_use]
    pub fn read_code(&self, bytes: &[u8]) -> Option<(u32, u8)> {
        if bytes.is_empty() {
            return None;
        }
        let mut whole: Option<u8> = None;
        let mut partial: Option<(usize, u8)> = None;
        let mut shortest: Option<u8> = None;
        for range in self.codespaces() {
            let length = range.number_bytes;
            shortest = Some(shortest.map_or(length, |known| known.min(length)));
            let matched = range.matched_prefix(bytes);
            if matched == usize::from(length) {
                whole = Some(whole.map_or(length, |known| known.min(length)));
            } else if matched > 0
                && partial.is_none_or(|(most, known)| {
                    matched > most || (matched == most && length < known)
                })
            {
                partial = Some((matched, length));
            }
        }
        let Some(length) = whole.or(partial.map(|(_, length)| length)).or(shortest) else {
            return Some(self.read_code_by_mappings(bytes));
        };
        let taken = bytes.get(..usize::from(length)).unwrap_or(bytes);
        Some((big_endian(taken), u8::try_from(taken.len()).ok()?))
    }

    /// The code at the start of `bytes`, which are not empty, of a `CMap`
    /// without codespace ranges: the shortest that a mapping covers, else
    /// one byte.
    fn read_code_by_mappings(&self, bytes: &[u8]) -> (u32, u8) {
        let mut value = 0_u32;
        for (length, byte) in (1_u8..=4).zip(bytes) {
            value = (value << 8) | u32::from(*byte);
            if self.lookup_cid_code(value, length).is_some() {
                return (value, length);
            }
        }
        (bytes.first().map_or(0, |byte| u32::from(*byte)), 1)
    }

    /// This `CMap` and its bases, nearest first.
    fn chain(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(Some(self), |cmap| cmap.base())
    }

    /// The bytes its own mappings hold, its bases' not counted: what the
    /// document's budget is asked for when it is kept.
    pub(crate) fn size(&self) -> usize {
        let cid_ranges = self
            .cid_ranges
            .buckets
            .iter()
            .chain(&self.notdef_ranges.buckets)
            .map(Vec::len)
            .sum::<usize>();
        let bf_entries = self
            .bf_entries
            .iter()
            .map(|entry| size_of::<BfRange>() + size_of::<u16>() * entry.destination.len())
            .sum::<usize>();
        size_of::<Self>()
            + size_of::<CodespaceRange>() * self.codespace_ranges.len()
            + size_of::<CidRange>() * cid_ranges
            + bf_entries
            + self.metadata.name.as_ref().map_or(0, Vec::len)
    }

    /// The codes the `bf` mappings of this `CMap` and its bases give
    /// text to, the first `most` of them; a code mapped twice comes twice.
    pub(crate) fn bf_codes(&self, most: usize) -> impl Iterator<Item = u32> {
        self.chain()
            .flat_map(|cmap| cmap.bf_entries.iter())
            .flat_map(|entry| entry.range.start..=entry.range.end)
            .take(most)
    }

    /// The codespace ranges of this `CMap` and its bases, of one to four
    /// bytes.
    fn codespaces(&self) -> impl Iterator<Item = &CodespaceRange> {
        self.chain()
            .flat_map(|cmap| cmap.codespace_ranges.iter())
            .filter(|range| (1..=4).contains(&range.number_bytes))
    }

    /// A `CMap` with nothing in it, which a reader fills.
    fn empty() -> Self {
        Self {
            metadata: Metadata {
                character_collection: None,
                name: None,
                writing_mode: None,
            },
            codespace_ranges: Vec::new(),
            cid_ranges: PartitionedRanges::default(),
            notdef_ranges: PartitionedRanges::default(),
            bf_entries: Vec::new(),
            base: None,
        }
    }

    /// The `CMap` filled, its ranges sorted for the lookups' binary search.
    fn finish(mut self) -> Self {
        self.cid_ranges.make_disjoint();
        self.notdef_ranges.make_disjoint();
        self.bf_entries = disjoint(std::mem::take(&mut self.bf_entries), |entry| &entry.range);
        self
    }

    /// The `bf` mapping of this `CMap` itself that covers `code`.
    fn bf_entry(&self, code: u32) -> Option<&BfRange> {
        find_in_ranges(&self.bf_entries, code, |entry| &entry.range)
    }
}

/// A `CMap`'s name: one of the predefined of ISO 32000-2 section 9.7.5.2
/// (Table 116) and the UCS-2 maps of Adobe's character collections, or
/// another name a document gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CMapName<'a> {
    /// `83pv-RKSJ-H` -- Adobe-Japan1, Mac Shift-JIS (`KanjiTalk` 6), horizontal.
    N83pvRksjH,
    /// `90ms-RKSJ-H` -- Adobe-Japan1, Windows Shift-JIS (code page 932), horizontal.
    N90msRksjH,
    /// `90ms-RKSJ-V` -- Adobe-Japan1, Windows Shift-JIS (code page 932), vertical.
    N90msRksjV,
    /// `90msp-RKSJ-H` -- Adobe-Japan1, Windows Shift-JIS with proportional Roman, horizontal.
    N90mspRksjH,
    /// `90msp-RKSJ-V` -- Adobe-Japan1, Windows Shift-JIS with proportional Roman, vertical.
    N90mspRksjV,
    /// `90pv-RKSJ-H` -- Adobe-Japan1, Mac Shift-JIS (`KanjiTalk` 7), horizontal.
    N90pvRksjH,
    /// `Add-RKSJ-H` -- Adobe-Japan1, Fujitsu FMR Shift-JIS, horizontal.
    AddRksjH,
    /// `Add-RKSJ-V` -- Adobe-Japan1, Fujitsu FMR Shift-JIS, vertical.
    AddRksjV,
    /// `Adobe-CNS1-UCS2` -- Adobe-CNS1, CID-to-Unicode mapping.
    AdobeCns1Ucs2,
    /// `Adobe-GB1-UCS2` -- Adobe-GB1, CID-to-Unicode mapping.
    AdobeGb1Ucs2,
    /// `Adobe-Japan1-UCS2` -- Adobe-Japan1, CID-to-Unicode mapping.
    AdobeJapan1Ucs2,
    /// `Adobe-Korea1-UCS2` -- Adobe-Korea1, CID-to-Unicode mapping.
    AdobeKorea1Ucs2,
    /// `B5pc-H` -- Adobe-CNS1, Mac Big Five (`ETen` extensions), horizontal.
    B5pcH,
    /// `B5pc-V` -- Adobe-CNS1, Mac Big Five (`ETen` extensions), vertical.
    B5pcV,
    /// `CNS-EUC-H` -- Adobe-CNS1, CNS 11643 EUC encoding, horizontal.
    CnsEucH,
    /// `CNS-EUC-V` -- Adobe-CNS1, CNS 11643 EUC encoding, vertical.
    CnsEucV,
    /// `ETen-B5-H` -- Adobe-CNS1, `ETen` Big Five extensions, horizontal.
    ETenB5H,
    /// `ETen-B5-V` -- Adobe-CNS1, `ETen` Big Five extensions, vertical.
    ETenB5V,
    /// `ETenms-B5-H` -- Adobe-CNS1, `ETen` Big Five with Microsoft symbol extensions, horizontal.
    ETenmsB5H,
    /// `ETenms-B5-V` -- Adobe-CNS1, `ETen` Big Five with Microsoft symbol extensions, vertical.
    ETenmsB5V,
    /// `EUC-H` -- Adobe-Japan1, JIS X 0208 EUC-JP encoding, horizontal.
    EucH,
    /// `EUC-V` -- Adobe-Japan1, JIS X 0208 EUC-JP encoding, vertical.
    EucV,
    /// `Ext-RKSJ-H` -- Adobe-Japan1, Shift-JIS with NEC/IBM extensions, horizontal.
    ExtRksjH,
    /// `Ext-RKSJ-V` -- Adobe-Japan1, Shift-JIS with NEC/IBM extensions, vertical.
    ExtRksjV,
    /// `GB-EUC-H` -- Adobe-GB1, GB 2312-80 EUC encoding, horizontal.
    GbEucH,
    /// `GB-EUC-V` -- Adobe-GB1, GB 2312-80 EUC encoding, vertical.
    GbEucV,
    /// `GBK-EUC-H` -- Adobe-GB1, GBK encoding (Microsoft code page 936), horizontal.
    GbkEucH,
    /// `GBK-EUC-V` -- Adobe-GB1, GBK encoding (Microsoft code page 936), vertical.
    GbkEucV,
    /// `GBK2K-H` -- Adobe-GB1, GB 18030-2000 encoding, horizontal.
    Gbk2kH,
    /// `GBK2K-V` -- Adobe-GB1, GB 18030-2000 encoding, vertical.
    Gbk2kV,
    /// `GBKp-EUC-H` -- Adobe-GB1, GBK with proportional Roman, horizontal.
    GbkpEucH,
    /// `GBKp-EUC-V` -- Adobe-GB1, GBK with proportional Roman, vertical.
    GbkpEucV,
    /// `GBpc-EUC-H` -- Adobe-GB1, Mac GB 2312 (simplified) EUC encoding, horizontal.
    GbpcEucH,
    /// `GBpc-EUC-V` -- Adobe-GB1, Mac GB 2312 (simplified) EUC encoding, vertical.
    GbpcEucV,
    /// `H` -- Adobe-Japan1, JIS X 0208 row-cell encoding, horizontal.
    H,
    /// `HKscs-B5-H` -- Adobe-CNS1, Hong Kong SCS (Big Five with HKSCS extensions), horizontal.
    HKscsB5H,
    /// `HKscs-B5-V` -- Adobe-CNS1, Hong Kong SCS (Big Five with HKSCS extensions), vertical.
    HKscsB5V,
    /// `Identity-H` -- Adobe-Identity, two-byte identity mapping, horizontal.
    IdentityH,
    /// `Identity-V` -- Adobe-Identity, two-byte identity mapping, vertical.
    IdentityV,
    /// `KSC-EUC-H` -- Adobe-Korea1, KS X 1001:1992 EUC-KR encoding, horizontal.
    KscEucH,
    /// `KSC-EUC-V` -- Adobe-Korea1, KS X 1001:1992 EUC-KR encoding, vertical.
    KscEucV,
    /// `KSCms-UHC-H` -- Adobe-Korea1, Microsoft UHC (Unified Hangul Code, code page 949), horizontal.
    KscmsUhcH,
    /// `KSCms-UHC-HW-H` -- Adobe-Korea1, Microsoft UHC with half-width Roman, horizontal.
    KscmsUhcHwH,
    /// `KSCms-UHC-HW-V` -- Adobe-Korea1, Microsoft UHC with half-width Roman, vertical.
    KscmsUhcHwV,
    /// `KSCms-UHC-V` -- Adobe-Korea1, Microsoft UHC (Unified Hangul Code, code page 949), vertical.
    KscmsUhcV,
    /// `KSCpc-EUC-H` -- Adobe-Korea1, Mac KS X 1001:1992 EUC-KR encoding, horizontal.
    KscpcEucH,
    /// `UniCNS-UCS2-H` -- Adobe-CNS1, Unicode UCS-2 encoding, horizontal.
    UniCnsUcs2H,
    /// `UniCNS-UCS2-V` -- Adobe-CNS1, Unicode UCS-2 encoding, vertical.
    UniCnsUcs2V,
    /// `UniCNS-UTF16-H` -- Adobe-CNS1, Unicode UTF-16 encoding, horizontal.
    UniCnsUtf16H,
    /// `UniCNS-UTF16-V` -- Adobe-CNS1, Unicode UTF-16 encoding, vertical.
    UniCnsUtf16V,
    /// `UniGB-UCS2-H` -- Adobe-GB1, Unicode UCS-2 encoding, horizontal.
    UniGbUcs2H,
    /// `UniGB-UCS2-V` -- Adobe-GB1, Unicode UCS-2 encoding, vertical.
    UniGbUcs2V,
    /// `UniGB-UTF16-H` -- Adobe-GB1, Unicode UTF-16 encoding, horizontal.
    UniGbUtf16H,
    /// `UniGB-UTF16-V` -- Adobe-GB1, Unicode UTF-16 encoding, vertical.
    UniGbUtf16V,
    /// `UniJIS-UCS2-H` -- Adobe-Japan1, Unicode UCS-2 encoding, horizontal.
    UniJisUcs2H,
    /// `UniJIS-UCS2-HW-H` -- Adobe-Japan1, Unicode UCS-2 with half-width Roman, horizontal.
    UniJisUcs2HwH,
    /// `UniJIS-UCS2-HW-V` -- Adobe-Japan1, Unicode UCS-2 with half-width Roman, vertical.
    UniJisUcs2HwV,
    /// `UniJIS-UCS2-V` -- Adobe-Japan1, Unicode UCS-2 encoding, vertical.
    UniJisUcs2V,
    /// `UniJIS-UTF16-H` -- Adobe-Japan1, Unicode UTF-16 encoding, horizontal.
    UniJisUtf16H,
    /// `UniJIS-UTF16-V` -- Adobe-Japan1, Unicode UTF-16 encoding, vertical.
    UniJisUtf16V,
    /// `UniKS-UCS2-H` -- Adobe-Korea1, Unicode UCS-2 encoding, horizontal.
    UniKsUcs2H,
    /// `UniKS-UCS2-V` -- Adobe-Korea1, Unicode UCS-2 encoding, vertical.
    UniKsUcs2V,
    /// `UniKS-UTF16-H` -- Adobe-Korea1, Unicode UTF-16 encoding, horizontal.
    UniKsUtf16H,
    /// `UniKS-UTF16-V` -- Adobe-Korea1, Unicode UTF-16 encoding, vertical.
    UniKsUtf16V,
    /// `V` -- Adobe-Japan1, JIS X 0208 row-cell encoding, vertical.
    V,
    /// A name that is none of the predefined.
    Custom(&'a [u8]),
}

/// The predefined names with the bytes each is written with, in the order
/// of the compiled-in set (`data/cmaps/cmaps.brotli`).
const SPELLINGS: [(CMapName<'static>, &[u8]); 65] = [
    (CMapName::N83pvRksjH, b"83pv-RKSJ-H"),
    (CMapName::N90msRksjH, b"90ms-RKSJ-H"),
    (CMapName::N90msRksjV, b"90ms-RKSJ-V"),
    (CMapName::N90mspRksjH, b"90msp-RKSJ-H"),
    (CMapName::N90mspRksjV, b"90msp-RKSJ-V"),
    (CMapName::N90pvRksjH, b"90pv-RKSJ-H"),
    (CMapName::AddRksjH, b"Add-RKSJ-H"),
    (CMapName::AddRksjV, b"Add-RKSJ-V"),
    (CMapName::AdobeCns1Ucs2, b"Adobe-CNS1-UCS2"),
    (CMapName::AdobeGb1Ucs2, b"Adobe-GB1-UCS2"),
    (CMapName::AdobeJapan1Ucs2, b"Adobe-Japan1-UCS2"),
    (CMapName::AdobeKorea1Ucs2, b"Adobe-Korea1-UCS2"),
    (CMapName::B5pcH, b"B5pc-H"),
    (CMapName::B5pcV, b"B5pc-V"),
    (CMapName::CnsEucH, b"CNS-EUC-H"),
    (CMapName::CnsEucV, b"CNS-EUC-V"),
    (CMapName::ETenB5H, b"ETen-B5-H"),
    (CMapName::ETenB5V, b"ETen-B5-V"),
    (CMapName::ETenmsB5H, b"ETenms-B5-H"),
    (CMapName::ETenmsB5V, b"ETenms-B5-V"),
    (CMapName::EucH, b"EUC-H"),
    (CMapName::EucV, b"EUC-V"),
    (CMapName::ExtRksjH, b"Ext-RKSJ-H"),
    (CMapName::ExtRksjV, b"Ext-RKSJ-V"),
    (CMapName::GbEucH, b"GB-EUC-H"),
    (CMapName::GbEucV, b"GB-EUC-V"),
    (CMapName::GbkEucH, b"GBK-EUC-H"),
    (CMapName::GbkEucV, b"GBK-EUC-V"),
    (CMapName::Gbk2kH, b"GBK2K-H"),
    (CMapName::Gbk2kV, b"GBK2K-V"),
    (CMapName::GbkpEucH, b"GBKp-EUC-H"),
    (CMapName::GbkpEucV, b"GBKp-EUC-V"),
    (CMapName::GbpcEucH, b"GBpc-EUC-H"),
    (CMapName::GbpcEucV, b"GBpc-EUC-V"),
    (CMapName::H, b"H"),
    (CMapName::HKscsB5H, b"HKscs-B5-H"),
    (CMapName::HKscsB5V, b"HKscs-B5-V"),
    (CMapName::IdentityH, b"Identity-H"),
    (CMapName::IdentityV, b"Identity-V"),
    (CMapName::KscEucH, b"KSC-EUC-H"),
    (CMapName::KscEucV, b"KSC-EUC-V"),
    (CMapName::KscmsUhcH, b"KSCms-UHC-H"),
    (CMapName::KscmsUhcHwH, b"KSCms-UHC-HW-H"),
    (CMapName::KscmsUhcHwV, b"KSCms-UHC-HW-V"),
    (CMapName::KscmsUhcV, b"KSCms-UHC-V"),
    (CMapName::KscpcEucH, b"KSCpc-EUC-H"),
    (CMapName::UniCnsUcs2H, b"UniCNS-UCS2-H"),
    (CMapName::UniCnsUcs2V, b"UniCNS-UCS2-V"),
    (CMapName::UniCnsUtf16H, b"UniCNS-UTF16-H"),
    (CMapName::UniCnsUtf16V, b"UniCNS-UTF16-V"),
    (CMapName::UniGbUcs2H, b"UniGB-UCS2-H"),
    (CMapName::UniGbUcs2V, b"UniGB-UCS2-V"),
    (CMapName::UniGbUtf16H, b"UniGB-UTF16-H"),
    (CMapName::UniGbUtf16V, b"UniGB-UTF16-V"),
    (CMapName::UniJisUcs2H, b"UniJIS-UCS2-H"),
    (CMapName::UniJisUcs2HwH, b"UniJIS-UCS2-HW-H"),
    (CMapName::UniJisUcs2HwV, b"UniJIS-UCS2-HW-V"),
    (CMapName::UniJisUcs2V, b"UniJIS-UCS2-V"),
    (CMapName::UniJisUtf16H, b"UniJIS-UTF16-H"),
    (CMapName::UniJisUtf16V, b"UniJIS-UTF16-V"),
    (CMapName::UniKsUcs2H, b"UniKS-UCS2-H"),
    (CMapName::UniKsUcs2V, b"UniKS-UCS2-V"),
    (CMapName::UniKsUtf16H, b"UniKS-UTF16-H"),
    (CMapName::UniKsUtf16V, b"UniKS-UTF16-V"),
    (CMapName::V, b"V"),
];

impl<'a> CMapName<'a> {
    /// The name written as `name`: a predefined one where it is spelled so,
    /// else [`Self::Custom`].
    #[must_use]
    pub fn from_bytes(name: &'a [u8]) -> Self {
        SPELLINGS
            .iter()
            .find(|(_, spelling)| *spelling == name)
            .map_or(Self::Custom(name), |(predefined, _)| *predefined)
    }

    /// The bytes the name is written with.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        match self {
            Self::Custom(name) => name,
            predefined => SPELLINGS
                .iter()
                .find(|(known, _)| known == predefined)
                .map_or(&[][..], |(_, spelling)| *spelling),
        }
    }

    /// The place of a predefined name in the compiled-in set.
    fn predefined_index(&self) -> Option<usize> {
        SPELLINGS.iter().position(|(known, _)| known == self)
    }
}

/// What a `CMap` says of itself.
#[derive(Debug, Clone)]
pub struct Metadata {
    /// The character collection its CIDs are of (`/CIDSystemInfo`), where
    /// it names a whole one.
    pub character_collection: Option<CharacterCollection>,
    /// Its name (`/CMapName`).
    pub name: Option<Vec<u8>>,
    /// Its writing mode (`/WMode`).
    pub writing_mode: Option<WritingMode>,
}

/// A character collection (section 9.7.3): the set of characters a CID
/// numbers, and the supplement that extends it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CharacterCollection {
    /// Its registry and ordering.
    pub family: CidFamily,
    /// Its supplement.
    pub supplement: i32,
}

/// The registry and ordering of a character collection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CidFamily {
    /// `Adobe-Japan1`: Japanese.
    AdobeJapan1,
    /// `Adobe-GB1`: Simplified Chinese.
    AdobeGB1,
    /// `Adobe-CNS1`: Traditional Chinese.
    AdobeCNS1,
    /// `Adobe-Korea1`: Korean.
    AdobeKorea1,
    /// `Adobe-Identity`: CIDs that are glyph numbers.
    AdobeIdentity,
    /// Any other registry and ordering.
    Custom {
        /// The registry.
        registry: Vec<u8>,
        /// The ordering.
        ordering: Vec<u8>,
    },
}

impl CidFamily {
    /// The family of the registry `registry` and the ordering `ordering`.
    #[must_use]
    pub fn from_registry_ordering(registry: &[u8], ordering: &[u8]) -> Self {
        match (registry, ordering) {
            (b"Adobe", b"Japan1") => Self::AdobeJapan1,
            (b"Adobe", b"GB1") => Self::AdobeGB1,
            (b"Adobe", b"CNS1") => Self::AdobeCNS1,
            (b"Adobe", b"Korea1") => Self::AdobeKorea1,
            (b"Adobe", b"Identity") => Self::AdobeIdentity,
            _ => Self::Custom {
                registry: registry.to_vec(),
                ordering: ordering.to_vec(),
            },
        }
    }

    /// The predefined `CMap` from the family's CIDs to their text, UCS-2
    /// (section 9.10.2, the third way to Unicode).
    #[must_use]
    pub fn ucs2_cmap(&self) -> Option<CMapName<'static>> {
        match self {
            Self::AdobeJapan1 => Some(CMapName::AdobeJapan1Ucs2),
            Self::AdobeGB1 => Some(CMapName::AdobeGb1Ucs2),
            Self::AdobeCNS1 => Some(CMapName::AdobeCns1Ucs2),
            Self::AdobeKorea1 => Some(CMapName::AdobeKorea1Ucs2),
            Self::AdobeIdentity | Self::Custom { .. } => None,
        }
    }
}

/// How a font's text runs (section 9.7.4.3, `/WMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WritingMode {
    /// Left to right, `/WMode 0`.
    #[default]
    Horizontal,
    /// Top to bottom, `/WMode 1`.
    Vertical,
}

/// A codespace range: the codes of one length that a string may hold.
#[derive(Debug, Clone)]
pub struct CodespaceRange {
    number_bytes: u8,
    low: u32,
    high: u32,
}

impl CodespaceRange {
    /// The number of bytes of the range's codes.
    #[must_use]
    pub fn byte_len(&self) -> u8 {
        self.number_bytes
    }

    /// The range's lowest code.
    #[must_use]
    pub fn low(&self) -> u32 {
        self.low
    }

    /// The range's highest code.
    #[must_use]
    pub fn high(&self) -> u32 {
        self.high
    }

    /// How many of the leading bytes of `bytes`, up to the range's length,
    /// lie each within the range's bounds for that byte.
    fn matched_prefix(&self, bytes: &[u8]) -> usize {
        let length = u32::from(self.number_bytes);
        (0..length)
            .zip(bytes)
            .take_while(|(place, byte)| {
                let shift = 8 * (length - 1 - place);
                let low = (self.low >> shift) & 0xFF;
                let high = (self.high >> shift) & 0xFF;
                (low..=high).contains(&u32::from(**byte))
            })
            .count()
    }
}

/// Codes mapped to CIDs: a range of codes, each to the CID after its
/// predecessor's.
#[derive(Debug, Clone)]
pub struct CidRange {
    range: Range,
    cid_start: Cid,
}

impl CidRange {
    /// The range's first code.
    #[must_use]
    pub fn start(&self) -> u32 {
        self.range.start
    }

    /// The range's last code.
    #[must_use]
    pub fn end(&self) -> u32 {
        self.range.end
    }

    /// The CID of the range's first code.
    #[must_use]
    pub fn cid_start(&self) -> Cid {
        self.cid_start
    }
}

/// The text a `bf` mapping gives a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BfString {
    /// One character.
    Char(char),
    /// More than one.
    String(String),
}

impl BfString {
    /// `text` as one character or several; none for no text.
    #[must_use]
    pub fn from_string(text: String) -> Option<Self> {
        let mut characters = text.chars();
        match (characters.next(), characters.next()) {
            (Some(character), None) => Some(Self::Char(character)),
            (Some(_), Some(_)) => Some(Self::String(text)),
            (None, _) => None,
        }
    }
}

atomos_error::error! {
    /// Why a `CMap` program was refused whole.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// A token of the program could not be lexed.
        #[error("a token of the CMap program could not be lexed")]
        Lexed(#[source] atomos_pdf_syntax::postscript::Error),
        /// A section, named by its opening operator, holds what it may not,
        /// or the program ends inside it.
        #[error("the CMap's {0} section is broken")]
        Section(&'static str),
        /// A `usecmap` without the literal name of a `CMap` before it.
        #[error("the CMap's usecmap names no CMap before it")]
        UseCMap,
        /// The document's budget stopped the reading: a string's bytes refused,
        /// or the request it was for stale.
        #[error("the CMap's reading was stopped")]
        Stopped(#[source] Stop),
    }
}

impl Error {
    /// The budget's stop, where it refused the map: of a string's bytes, or
    /// of the lexer's work.
    #[must_use]
    pub fn stop(&self) -> Option<Stop> {
        match self {
            Self::Stopped(stop)
            | Self::Lexed(atomos_pdf_syntax::postscript::Error::Stopped { stop, .. }) => {
                Some(*stop)
            }
            Self::Lexed(_) | Self::Section(_) | Self::UseCMap => None,
        }
    }
}

/// Codes from `start` to `end`, both included.
#[derive(Debug, Clone)]
struct Range {
    start: u32,
    end: u32,
}

/// A mapping of a range of codes that can be cut down to part of it.
trait Piece: Sized {
    /// The mapping of the codes `start` to `end` of this one's range,
    /// each to what this one maps it to; none where it maps none of them.
    fn piece(&self, start: u32, end: u32) -> Option<Self>;
}

impl Piece for CidRange {
    fn piece(&self, start: u32, end: u32) -> Option<Self> {
        Some(Self {
            range: Range { start, end },
            cid_start: self
                .cid_start
                .checked_add(start.checked_sub(self.range.start)?)?,
        })
    }
}

impl Piece for BfRange {
    fn piece(&self, start: u32, end: u32) -> Option<Self> {
        let offset = u16::try_from(start.checked_sub(self.range.start)?).ok()?;
        let mut destination = self.destination.clone();
        let last = destination.last_mut()?;
        *last = last.checked_add(offset)?;
        Some(Self {
            range: Range { start, end },
            destination,
        })
    }
}

/// `entries`, in the order the `CMap` declares them, made disjoint and
/// sorted by their first code: a later mapping takes the codes it names
/// from the earlier ones, which keep their codes on either side of it --
/// as a later `bfchar` overrides a `bfrange` it falls inside. A range
/// whose end lies before its start maps nothing.
fn disjoint<T: Piece>(entries: Vec<T>, range: impl Fn(&T) -> &Range) -> Vec<T> {
    let mut kept: BTreeMap<u32, T> = BTreeMap::new();
    for entry in entries {
        let (first, last) = (range(&entry).start, range(&entry).end);
        if last < first {
            continue;
        }
        // An earlier mapping that begins before this one and reaches into
        // it keeps its codes before it, and those after it.
        let before = kept
            .range(..first)
            .next_back()
            .filter(|(_, earlier)| range(earlier).end >= first)
            .map(|(start, _)| *start);
        if let Some(earlier) = before.and_then(|start| kept.remove(&start)) {
            let (start, end) = (range(&earlier).start, range(&earlier).end);
            if let Some(head) = earlier.piece(start, first - 1) {
                kept.insert(start, head);
            }
            if end > last
                && let Some(tail) = earlier.piece(last + 1, end)
            {
                kept.insert(last + 1, tail);
            }
        }
        // Earlier mappings that begin inside this one keep their codes
        // after it.
        let inside: Vec<u32> = kept.range(first..=last).map(|(start, _)| *start).collect();
        let earlier_inside: Vec<T> = inside
            .iter()
            .filter_map(|start| kept.remove(start))
            .collect();
        for earlier in earlier_inside {
            let end = range(&earlier).end;
            if end > last
                && let Some(tail) = earlier.piece(last + 1, end)
            {
                kept.insert(last + 1, tail);
            }
        }
        kept.insert(first, entry);
    }
    kept.into_values().collect()
}

/// CID ranges by the length of their codes, one to four bytes.
#[derive(Debug, Clone, Default)]
struct PartitionedRanges {
    buckets: [Vec<CidRange>; 4],
}

impl PartitionedRanges {
    /// Keeps `range` of codes of `byte_len` bytes; a length outside 1 to
    /// 4 keeps nothing.
    fn push(&mut self, byte_len: usize, range: CidRange) {
        if let Some(bucket) = byte_len
            .checked_sub(1)
            .and_then(|index| self.buckets.get_mut(index))
        {
            bucket.push(range);
        }
    }

    /// Each length's ranges made disjoint and sorted by their first code,
    /// a later range over an earlier one ([`disjoint`]).
    fn make_disjoint(&mut self) {
        for bucket in &mut self.buckets {
            *bucket = disjoint(std::mem::take(bucket), |range| &range.range);
        }
    }

    /// The ranges of codes of `byte_len` bytes; none for a length outside
    /// 1 to 4.
    fn get(&self, byte_len: u8) -> Option<&[CidRange]> {
        let index = usize::from(byte_len).checked_sub(1)?;
        self.buckets.get(index).map(Vec::as_slice)
    }
}

/// A `bf` mapping: a range of codes, the first to the UTF-16 units of
/// `destination`, each following one to the units with the last one
/// counted up.
#[derive(Debug, Clone)]
struct BfRange {
    range: Range,
    destination: Vec<u16>,
}

impl BfRange {
    /// The text of `code`, which the range covers; none where the units
    /// are no UTF-16 or the last one counted up passes `0xFFFF`.
    fn bf_string(&self, code: u32) -> Option<BfString> {
        let offset = u16::try_from(code.checked_sub(self.range.start)?).ok()?;
        let (last, rest) = self.destination.split_last()?;
        let units = rest
            .iter()
            .copied()
            .chain(std::iter::once(last.checked_add(offset)?));
        let text = char::decode_utf16(units)
            .collect::<Result<String, _>>()
            .ok()?;
        BfString::from_string(text)
    }
}

/// The range of `ranges`, sorted by their first codes, that covers `code`.
fn find_range(ranges: &[CidRange], code: u32) -> Option<&CidRange> {
    find_in_ranges(ranges, code, |entry| &entry.range)
}

/// The entry of `entries`, sorted by their ranges' first codes, whose
/// range covers `code`.
fn find_in_ranges<T>(entries: &[T], code: u32, range: impl Fn(&T) -> &Range) -> Option<&T> {
    let index = entries
        .binary_search_by(|entry| {
            let range = range(entry);
            if code < range.start {
                Ordering::Greater
            } else if code > range.end {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .ok()?;
    entries.get(index)
}

/// The value of up to four bytes, the first the most significant.
fn big_endian(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::cmap::{
        BfRange, CMap, CMapName, CidRange, PartitionedRanges, Range, SPELLINGS, disjoint,
    };

    /// The predefined `CMap` named `name`.
    fn predefined(name: CMapName<'_>) -> Arc<CMap> {
        CMap::predefined(name).expect("the predefined CMap is compiled in")
    }

    /// Every predefined name, in the order of the compiled-in set.
    fn predefined_names() -> impl Iterator<Item = CMapName<'static>> {
        SPELLINGS.iter().map(|(name, _)| *name)
    }

    /// Verifies: REQ-PDF-36. Technique: equivalence partitioning
    /// (every predefined name; upstream's
    /// `embedded_cmaps_follow_predefined_order`). Oracle: specification (each
    /// compiled-in `CMap` names itself as it is asked for).
    #[test]
    fn every_predefined_cmap_is_read_under_its_own_name() {
        for name in predefined_names() {
            let cmap = predefined(name);
            assert_eq!(cmap.metadata().name.as_deref(), Some(name.to_bytes()));
            assert_eq!(CMapName::from_bytes(name.to_bytes()), name);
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
        for name in predefined_names() {
            let cmap = predefined(name);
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

    /// Verifies: REQ-PDF-37. Technique: boundary value analysis (codes of
    /// no byte and of five, either side of one to four). Oracle:
    /// specification (a code is one to four bytes, section 9.7.6.2; a
    /// range of any other length is kept nowhere).
    #[test]
    fn a_range_of_codes_of_no_byte_or_of_five_is_kept_nowhere() {
        let mut ranges = PartitionedRanges::default();
        let range = CidRange {
            range: Range { start: 0, end: 9 },
            cid_start: 1,
        };
        ranges.push(0, range.clone());
        ranges.push(5, range);
        assert!(ranges.buckets.iter().all(Vec::is_empty));
    }

    /// Verifies: REQ-PDF-37. Technique: equivalence partitioning (an
    /// earlier `bf` range with no units, cut by a later mapping inside it).
    /// Oracle: invariant (a piece that maps no code is not kept; the later
    /// mapping keeps its own codes).
    #[test]
    fn an_earlier_bf_range_of_no_units_leaves_no_pieces_beside_a_later_one() {
        let earlier = BfRange {
            range: Range {
                start: 0x20,
                end: 0x30,
            },
            destination: Vec::new(),
        };
        let later = BfRange {
            range: Range {
                start: 0x25,
                end: 0x25,
            },
            destination: vec![0x41],
        };
        let kept = disjoint(vec![earlier, later], |entry| &entry.range);
        assert_eq!(kept.len(), 1);
        assert!(
            kept.iter()
                .all(|entry| entry.range.start == 0x25 && entry.destination == [0x41])
        );
    }
}
