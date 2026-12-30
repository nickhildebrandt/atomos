// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::keys` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md), whose list was copied and adapted from Apache PDFBox's
// `COSName` (Apache-2.0); the constants written out instead of generated
// by a macro are atomos's own.

//! The names that PDF dictionaries use as keys and values, as constants.
//!
//! A dictionary is looked up by the bytes of a name without its solidus
//! (ISO 32000-2 section 7.3.5), and a name's value compared with them, so
//! each constant is those bytes: [`TYPE`] is `b"Type"`, the key of `/Type`.
//! The list holds the names that something of atomos's engine reads, so
//! that every crate of it spells a name once, here; a name joins the list
//! with the code that first reads it. Of upstream's list, taken from
//! PDFBox, the 481 names nothing read were left out, the
//! misspelt values among them (`/BEAD`, `/CRLS`, `default`, `/Tx`) too.

/// The name `/AF`.
pub const AF: &[u8] = b"AF";
/// The name `/AFRelationship`.
pub const AF_RELATIONSHIP: &[u8] = b"AFRelationship";
/// The name `/ASCIIHexDecode`.
pub const ASCII_HEX_DECODE: &[u8] = b"ASCIIHexDecode";
/// The name `/AHx`.
pub const ASCII_HEX_DECODE_ABBREVIATION: &[u8] = b"AHx";
/// The name `/ASCII85Decode`.
pub const ASCII85_DECODE: &[u8] = b"ASCII85Decode";
/// The name `/A85`.
pub const ASCII85_DECODE_ABBREVIATION: &[u8] = b"A85";
/// The name `/BaseEncoding`.
pub const BASE_ENCODING: &[u8] = b"BaseEncoding";
/// The name `/BaseFont`.
pub const BASE_FONT: &[u8] = b"BaseFont";
/// The name `/BitsPerComponent`.
pub const BITS_PER_COMPONENT: &[u8] = b"BitsPerComponent";
/// The name `/BlackIs1`.
pub const BLACK_IS_1: &[u8] = b"BlackIs1";
/// The name `/BPC`.
pub const BPC: &[u8] = b"BPC";
/// The name `/BrotliDecode`.
pub const BROTLI_DECODE: &[u8] = b"BrotliDecode";
/// The name `/Catalog`.
pub const CATALOG: &[u8] = b"Catalog";
/// The name `/CCITTFaxDecode`.
pub const CCITTFAX_DECODE: &[u8] = b"CCITTFaxDecode";
/// The name `/CCF`.
pub const CCITTFAX_DECODE_ABBREVIATION: &[u8] = b"CCF";
/// The name `/CF`.
pub const CF: &[u8] = b"CF";
/// The name `/CFM`.
pub const CFM: &[u8] = b"CFM";
/// The name `/CharProcs`.
pub const CHAR_PROCS: &[u8] = b"CharProcs";
/// The name `/CIDToGIDMap`.
pub const CID_TO_GID_MAP: &[u8] = b"CIDToGIDMap";
/// The name `/CIDSystemInfo`.
pub const CIDSYSTEMINFO: &[u8] = b"CIDSystemInfo";
/// The name `/Collection`.
pub const COLLECTION: &[u8] = b"Collection";
/// The name `/Colors`.
pub const COLORS: &[u8] = b"Colors";
/// The name `/ColorSpace`.
pub const COLORSPACE: &[u8] = b"ColorSpace";
/// The name `/ColorTransform`.
pub const COLOR_TRANSFORM: &[u8] = b"ColorTransform";
/// The name `/Columns`.
pub const COLUMNS: &[u8] = b"Columns";
/// The name `/Contents`.
pub const CONTENTS: &[u8] = b"Contents";
/// The name `/CropBox`.
pub const CROP_BOX: &[u8] = b"CropBox";
/// The name `/Crypt`.
pub const CRYPT: &[u8] = b"Crypt";
/// The name `/CS`.
pub const CS: &[u8] = b"CS";
/// The name `/D`.
pub const D: &[u8] = b"D";
/// The name `/DamagedRowsBeforeError`.
pub const DAMAGED_ROWS_BEFORE_ERROR: &[u8] = b"DamagedRowsBeforeError";
/// The name `/DCTDecode`.
pub const DCT_DECODE: &[u8] = b"DCTDecode";
/// The name `/DCT`.
pub const DCT_DECODE_ABBREVIATION: &[u8] = b"DCT";
/// The name `/Decode`.
pub const DECODE: &[u8] = b"Decode";
/// The name `/DecodeParms`.
pub const DECODE_PARMS: &[u8] = b"DecodeParms";
/// The name `/DescendantFonts`.
pub const DESCENDANT_FONTS: &[u8] = b"DescendantFonts";
/// The name `/Differences`.
pub const DIFFERENCES: &[u8] = b"Differences";
/// The name `/DocTimeStamp`.
pub const DOC_TIME_STAMP: &[u8] = b"DocTimeStamp";
/// The name `/DP`.
pub const DP: &[u8] = b"DP";
/// The name `/DW`.
pub const DW: &[u8] = b"DW";
/// The name `/DW2`.
pub const DW2: &[u8] = b"DW2";
/// The name `/EarlyChange`.
pub const EARLY_CHANGE: &[u8] = b"EarlyChange";
/// The name `/EF`.
pub const EF: &[u8] = b"EF";
/// The name `/EFF`.
pub const EFF: &[u8] = b"EFF";
/// The name `/EmbeddedFile`.
pub const EMBEDDED_FILE: &[u8] = b"EmbeddedFile";
/// The name `/EncodedByteAlign`.
pub const ENCODED_BYTE_ALIGN: &[u8] = b"EncodedByteAlign";
/// The name `/Encoding`.
pub const ENCODING: &[u8] = b"Encoding";
/// The name `/Encrypt`.
pub const ENCRYPT: &[u8] = b"Encrypt";
/// The name `/EncryptMetadata`.
pub const ENCRYPT_METADATA: &[u8] = b"EncryptMetadata";
/// The name `/EncryptedPayload`.
pub const ENCRYPTED_PAYLOAD: &[u8] = b"EncryptedPayload";
/// The name `/EP`.
pub const EP: &[u8] = b"EP";
/// The name `/EndOfBlock`.
pub const END_OF_BLOCK: &[u8] = b"EndOfBlock";
/// The name `/EndOfLine`.
pub const END_OF_LINE: &[u8] = b"EndOfLine";
/// The name `/F`.
pub const F: &[u8] = b"F";
/// The name `/Filter`.
pub const FILTER: &[u8] = b"Filter";
/// The name `/First`.
pub const FIRST: &[u8] = b"First";
/// The name `/FirstChar`.
pub const FIRST_CHAR: &[u8] = b"FirstChar";
/// The name `/Flags`.
pub const FLAGS: &[u8] = b"Flags";
/// The name `/FlateDecode`.
pub const FLATE_DECODE: &[u8] = b"FlateDecode";
/// The name `/Fl`.
pub const FLATE_DECODE_ABBREVIATION: &[u8] = b"Fl";
/// The name `/FontDescriptor`.
pub const FONT_DESC: &[u8] = b"FontDescriptor";
/// The name `/FontFamily`.
pub const FONT_FAMILY: &[u8] = b"FontFamily";
/// The name `/FontFile`.
pub const FONT_FILE: &[u8] = b"FontFile";
/// The name `/FontFile2`.
pub const FONT_FILE2: &[u8] = b"FontFile2";
/// The name `/FontFile3`.
pub const FONT_FILE3: &[u8] = b"FontFile3";
/// The name `/FontMatrix`.
pub const FONT_MATRIX: &[u8] = b"FontMatrix";
/// The name `/FontName`.
pub const FONT_NAME: &[u8] = b"FontName";
/// The name `/FontWeight`.
pub const FONT_WEIGHT: &[u8] = b"FontWeight";
/// The name `/H`.
pub const H: &[u8] = b"H";
/// The name `/Height`.
pub const HEIGHT: &[u8] = b"Height";
/// The name `/I`.
pub const I: &[u8] = b"I";
/// The name `/ID`.
pub const ID: &[u8] = b"ID";
/// The name `/Identity`.
pub const IDENTITY: &[u8] = b"Identity";
/// The name `/IM`.
pub const IM: &[u8] = b"IM";
/// The name `/ImageMask`.
pub const IMAGE_MASK: &[u8] = b"ImageMask";
/// The name `/Index`.
pub const INDEX: &[u8] = b"Index";
/// The name `/Interpolate`.
pub const INTERPOLATE: &[u8] = b"Interpolate";
/// The name `/ItalicAngle`.
pub const ITALIC_ANGLE: &[u8] = b"ItalicAngle";
/// The name `/JBIG2Decode`.
pub const JBIG2_DECODE: &[u8] = b"JBIG2Decode";
/// The name `/JBIG2Globals`.
pub const JBIG2_GLOBALS: &[u8] = b"JBIG2Globals";
/// The name `/JPXDecode`.
pub const JPX_DECODE: &[u8] = b"JPXDecode";
/// The name `/K`.
pub const K: &[u8] = b"K";
/// The name `/Kids`.
pub const KIDS: &[u8] = b"Kids";
/// The name `/L`.
pub const L: &[u8] = b"L";
/// The name `/LastChar`.
pub const LAST_CHAR: &[u8] = b"LastChar";
/// The name `/Length`.
pub const LENGTH: &[u8] = b"Length";
/// The name `/LZWDecode`.
pub const LZW_DECODE: &[u8] = b"LZWDecode";
/// The name `/LZW`.
pub const LZW_DECODE_ABBREVIATION: &[u8] = b"LZW";
/// The name `/MacExpertEncoding`.
pub const MAC_EXPERT_ENCODING: &[u8] = b"MacExpertEncoding";
/// The name `/MacRomanEncoding`.
pub const MAC_ROMAN_ENCODING: &[u8] = b"MacRomanEncoding";
/// The name `/MediaBox`.
pub const MEDIA_BOX: &[u8] = b"MediaBox";
/// The name `/Metadata`.
pub const METADATA: &[u8] = b"Metadata";
/// The name `/MissingWidth`.
pub const MISSING_WIDTH: &[u8] = b"MissingWidth";
/// The name `/MMType1`.
pub const MM_TYPE1: &[u8] = b"MMType1";
/// The name `/N`.
pub const N: &[u8] = b"N";
/// The name `/Name`.
pub const NAME: &[u8] = b"Name";
/// The name `/O`.
pub const O: &[u8] = b"O";
/// The name `/ObjStm`.
pub const OBJ_STM: &[u8] = b"ObjStm";
/// The name `/OE`.
pub const OE: &[u8] = b"OE";
/// The name `/OpenType`.
pub const OPEN_TYPE: &[u8] = b"OpenType";
/// The name `/Ordering`.
pub const ORDERING: &[u8] = b"Ordering";
/// The name `/P`.
pub const P: &[u8] = b"P";
/// The name `/Page`.
pub const PAGE: &[u8] = b"Page";
/// The name `/Pages`.
pub const PAGES: &[u8] = b"Pages";
/// The name `/Perms`.
pub const PERMS: &[u8] = b"Perms";
/// The name `/Predictor`.
pub const PREDICTOR: &[u8] = b"Predictor";
/// The name `/Prev`.
pub const PREV: &[u8] = b"Prev";
/// The name `/R`.
pub const R: &[u8] = b"R";
/// The name `/Recipients`.
pub const RECIPIENTS: &[u8] = b"Recipients";
/// The name `/Registry`.
pub const REGISTRY: &[u8] = b"Registry";
/// The name `/Resources`.
pub const RESOURCES: &[u8] = b"Resources";
/// The name `/Root`.
pub const ROOT: &[u8] = b"Root";
/// The name `/Rotate`.
pub const ROTATE: &[u8] = b"Rotate";
/// The name `/Rows`.
pub const ROWS: &[u8] = b"Rows";
/// The name `/RunLengthDecode`.
pub const RUN_LENGTH_DECODE: &[u8] = b"RunLengthDecode";
/// The name `/RL`.
pub const RUN_LENGTH_DECODE_ABBREVIATION: &[u8] = b"RL";
/// The name `/Sig`.
pub const SIG: &[u8] = b"Sig";
/// The name `/Size`.
pub const SIZE: &[u8] = b"Size";
/// The name `/SMaskInData`.
pub const SMASK_IN_DATA: &[u8] = b"SMaskInData";
/// The name `/StandardEncoding`.
pub const STANDARD_ENCODING: &[u8] = b"StandardEncoding";
/// The name `/StmF`.
pub const STM_F: &[u8] = b"StmF";
/// The name `/StrF`.
pub const STR_F: &[u8] = b"StrF";
/// The name `/Subtype`.
pub const SUBTYPE: &[u8] = b"Subtype";
/// The name `/SubFilter`.
pub const SUB_FILTER: &[u8] = b"SubFilter";
/// The name `/Supplement`.
pub const SUPPLEMENT: &[u8] = b"Supplement";
/// The name `/ToUnicode`.
pub const TO_UNICODE: &[u8] = b"ToUnicode";
/// The name `/TrueType`.
pub const TRUE_TYPE: &[u8] = b"TrueType";
/// The name `/Type`.
pub const TYPE: &[u8] = b"Type";
/// The name `/Type0`.
pub const TYPE0: &[u8] = b"Type0";
/// The name `/Type1`.
pub const TYPE1: &[u8] = b"Type1";
/// The name `/Type3`.
pub const TYPE3: &[u8] = b"Type3";
/// The name `/U`.
pub const U: &[u8] = b"U";
/// The name `/UE`.
pub const UE: &[u8] = b"UE";
/// The name `/UF`.
pub const UF: &[u8] = b"UF";
/// The name `/UseCMap`.
pub const USE_CMAP: &[u8] = b"UseCMap";
/// The name `/V`.
pub const V: &[u8] = b"V";
/// The name `/Version`.
pub const VERSION: &[u8] = b"Version";
/// The name `/W`.
pub const W: &[u8] = b"W";
/// The name `/W2`.
pub const W2: &[u8] = b"W2";
/// The name `/Width`.
pub const WIDTH: &[u8] = b"Width";
/// The name `/Widths`.
pub const WIDTHS: &[u8] = b"Widths";
/// The name `/WinAnsiEncoding`.
pub const WIN_ANSI_ENCODING: &[u8] = b"WinAnsiEncoding";
/// The name `/XML`.
pub const XML: &[u8] = b"XML";
/// The name `/XRef`.
pub const XREF: &[u8] = b"XRef";
/// The name `/XRefStm`.
pub const XREF_STM: &[u8] = b"XRefStm";
