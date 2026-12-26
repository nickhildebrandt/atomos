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
//! The list holds the names that atomos's engine reads, writes or signs
//! -- those of the syntax (section 7), of the graphics, fonts and images
//! the interpreter draws, of the interactive features and of signatures,
//! and a few producers' conventions beside the standard (`/Helv`,
//! `/AIMetaData`) -- so that every crate of the engine spells a name once,
//! here.

/// The name `/A`.
pub const A: &[u8] = b"A";
/// The name `/AA`.
pub const AA: &[u8] = b"AA";
/// The name `/AbsoluteColorimetric`.
pub const ABSOLUTE_COLORIMETRIC: &[u8] = b"AbsoluteColorimetric";
/// The name `/AC`.
pub const AC: &[u8] = b"AC";
/// The name `/AcroForm`.
pub const ACRO_FORM: &[u8] = b"AcroForm";
/// The name `/ActualText`.
pub const ACTUAL_TEXT: &[u8] = b"ActualText";
/// The name `/ADBE`.
pub const ADBE: &[u8] = b"ADBE";
/// The name `/adbe.pkcs7.detached`.
pub const ADBE_PKCS7_DETACHED: &[u8] = b"adbe.pkcs7.detached";
/// The name `/adbe.pkcs7.sha1`.
pub const ADBE_PKCS7_SHA1: &[u8] = b"adbe.pkcs7.sha1";
/// The name `/adbe.x509.rsa_sha1`.
pub const ADBE_X509_RSA_SHA1: &[u8] = b"adbe.x509.rsa_sha1";
/// The name `/Adobe.PPKLite`.
pub const ADOBE_PPKLITE: &[u8] = b"Adobe.PPKLite";
/// The name `/AESV2`.
pub const AESV2: &[u8] = b"AESV2";
/// The name `/AESV3`.
pub const AESV3: &[u8] = b"AESV3";
/// The name `/AF`.
pub const AF: &[u8] = b"AF";
/// The name `/AFRelationship`.
pub const AF_RELATIONSHIP: &[u8] = b"AFRelationship";
/// The name `/After`.
pub const AFTER: &[u8] = b"After";
/// The name `/AIMetaData`.
pub const AI_META_DATA: &[u8] = b"AIMetaData";
/// The name `/AIS`.
pub const AIS: &[u8] = b"AIS";
/// The name `/AllOff`.
pub const ALL_OFF: &[u8] = b"AllOff";
/// The name `/AllOn`.
pub const ALL_ON: &[u8] = b"AllOn";
/// The name `/Alt`.
pub const ALT: &[u8] = b"Alt";
/// The name `/Alpha`.
pub const ALPHA: &[u8] = b"Alpha";
/// The name `/Alternate`.
pub const ALTERNATE: &[u8] = b"Alternate";
/// The name `/Annot`.
pub const ANNOT: &[u8] = b"Annot";
/// The name `/Annots`.
pub const ANNOTS: &[u8] = b"Annots";
/// The name `/AntiAlias`.
pub const ANTI_ALIAS: &[u8] = b"AntiAlias";
/// The name `/AnyOff`.
pub const ANY_OFF: &[u8] = b"AnyOff";
/// The name `/AnyOn`.
pub const ANY_ON: &[u8] = b"AnyOn";
/// The name `/AP`.
pub const AP: &[u8] = b"AP";
/// The name `/APRef`.
pub const AP_REF: &[u8] = b"APRef";
/// The name `/App`.
pub const APP: &[u8] = b"App";
/// The name `/ArtBox`.
pub const ART_BOX: &[u8] = b"ArtBox";
/// The name `/Artifact`.
pub const ARTIFACT: &[u8] = b"Artifact";
/// The name `/AS`.
pub const AS: &[u8] = b"AS";
/// The name `/Ascent`.
pub const ASCENT: &[u8] = b"Ascent";
/// The name `/ASCIIHexDecode`.
pub const ASCII_HEX_DECODE: &[u8] = b"ASCIIHexDecode";
/// The name `/AHx`.
pub const ASCII_HEX_DECODE_ABBREVIATION: &[u8] = b"AHx";
/// The name `/ASCII85Decode`.
pub const ASCII85_DECODE: &[u8] = b"ASCII85Decode";
/// The name `/A85`.
pub const ASCII85_DECODE_ABBREVIATION: &[u8] = b"A85";
/// The name `/Attached`.
pub const ATTACHED: &[u8] = b"Attached";
/// The name `/Author`.
pub const AUTHOR: &[u8] = b"Author";
/// The name `/AvgWidth`.
pub const AVG_WIDTH: &[u8] = b"AvgWidth";

/// The name `/B`.
pub const B: &[u8] = b"B";
/// The name `/Background`.
pub const BACKGROUND: &[u8] = b"Background";
/// The name `/BaseEncoding`.
pub const BASE_ENCODING: &[u8] = b"BaseEncoding";
/// The name `/BaseFont`.
pub const BASE_FONT: &[u8] = b"BaseFont";
/// The name `/BaseState`.
pub const BASE_STATE: &[u8] = b"BaseState";
/// The name `/BaseVersion`.
pub const BASE_VERSION: &[u8] = b"BaseVersion";
/// The name `/BBox`.
pub const BBOX: &[u8] = b"BBox";
/// The name `/BC`.
pub const BC: &[u8] = b"BC";
/// The name `/BE`.
pub const BE: &[u8] = b"BE";
/// The name `/BEAD`.
pub const BEAD: &[u8] = b"BEAD";
/// The name `/Before`.
pub const BEFORE: &[u8] = b"Before";
/// The name `/BG`.
pub const BG: &[u8] = b"BG";
/// The name `/BitsPerComponent`.
pub const BITS_PER_COMPONENT: &[u8] = b"BitsPerComponent";
/// The name `/BitsPerCoordinate`.
pub const BITS_PER_COORDINATE: &[u8] = b"BitsPerCoordinate";
/// The name `/BitsPerFlag`.
pub const BITS_PER_FLAG: &[u8] = b"BitsPerFlag";
/// The name `/BitsPerSample`.
pub const BITS_PER_SAMPLE: &[u8] = b"BitsPerSample";
/// The name `/Bl`.
pub const BL: &[u8] = b"Bl";
/// The name `/BlackIs1`.
pub const BLACK_IS_1: &[u8] = b"BlackIs1";
/// The name `/BlackPoint`.
pub const BLACK_POINT: &[u8] = b"BlackPoint";
/// The name `/BleedBox`.
pub const BLEED_BOX: &[u8] = b"BleedBox";
/// The name `/BM`.
pub const BM: &[u8] = b"BM";
/// The name `/Border`.
pub const BORDER: &[u8] = b"Border";
/// The name `/Bounds`.
pub const BOUNDS: &[u8] = b"Bounds";
/// The name `/BPC`.
pub const BPC: &[u8] = b"BPC";
/// The name `/BrotliDecode`.
pub const BROTLI_DECODE: &[u8] = b"BrotliDecode";
/// The name `/BS`.
pub const BS: &[u8] = b"BS";
/// The name `/Btn`.
pub const BTN: &[u8] = b"Btn";
/// The name `/ByteRange`.
pub const BYTERANGE: &[u8] = b"ByteRange";

/// The name `/C`.
pub const C: &[u8] = b"C";
/// The name `/C0`.
pub const C0: &[u8] = b"C0";
/// The name `/C1`.
pub const C1: &[u8] = b"C1";
/// The name `/CA`.
pub const CA: &[u8] = b"CA";
/// The name `/ca`.
pub const CA_NS: &[u8] = b"ca";
/// The name `/CalGray`.
pub const CALGRAY: &[u8] = b"CalGray";
/// The name `/CalRGB`.
pub const CALRGB: &[u8] = b"CalRGB";
/// The name `/CalCMYK`.
pub const CALCMYK: &[u8] = b"CalCMYK";
/// The name `/Cap`.
pub const CAP: &[u8] = b"Cap";
/// The name `/CapHeight`.
pub const CAP_HEIGHT: &[u8] = b"CapHeight";
/// The name `/Catalog`.
pub const CATALOG: &[u8] = b"Catalog";
/// The name `/CCITTFaxDecode`.
pub const CCITTFAX_DECODE: &[u8] = b"CCITTFaxDecode";
/// The name `/CCF`.
pub const CCITTFAX_DECODE_ABBREVIATION: &[u8] = b"CCF";
/// The name `/CenterWindow`.
pub const CENTER_WINDOW: &[u8] = b"CenterWindow";
/// The name `/Cert`.
pub const CERT: &[u8] = b"Cert";
/// The name `/Certs`.
pub const CERTS: &[u8] = b"Certs";
/// The name `/CF`.
pub const CF: &[u8] = b"CF";
/// The name `/CFM`.
pub const CFM: &[u8] = b"CFM";
/// The name `/Ch`.
pub const CH: &[u8] = b"Ch";
/// The name `/CharProcs`.
pub const CHAR_PROCS: &[u8] = b"CharProcs";
/// The name `/CharSet`.
pub const CHAR_SET: &[u8] = b"CharSet";
/// The name `/CheckSum`.
pub const CHECK_SUM: &[u8] = b"CheckSum";
/// The name `/CI`.
pub const CI: &[u8] = b"CI";
/// The name `/CICI.SignIt`.
pub const CICI_SIGNIT: &[u8] = b"CICI.SignIt";
/// The name `/CIDFontType0`.
pub const CID_FONT_TYPE0: &[u8] = b"CIDFontType0";
/// The name `/CIDFontType0C`.
pub const CID_FONT_TYPE0C: &[u8] = b"CIDFontType0C";
/// The name `/CIDFontType2`.
pub const CID_FONT_TYPE2: &[u8] = b"CIDFontType2";
/// The name `/CIDToGIDMap`.
pub const CID_TO_GID_MAP: &[u8] = b"CIDToGIDMap";
/// The name `/CIDSet`.
pub const CID_SET: &[u8] = b"CIDSet";
/// The name `/CIDSystemInfo`.
pub const CIDSYSTEMINFO: &[u8] = b"CIDSystemInfo";
/// The name `/CL`.
pub const CL: &[u8] = b"CL";
/// The name `/ClassMap`.
pub const CLASS_MAP: &[u8] = b"ClassMap";
/// The name `/ClrF`.
pub const CLR_F: &[u8] = b"ClrF";
/// The name `/ClrFf`.
pub const CLR_FF: &[u8] = b"ClrFf";
/// The name `/CMap`.
pub const CMAP: &[u8] = b"CMap";
/// The name `/CMapName`.
pub const CMAPNAME: &[u8] = b"CMapName";
/// The name `/CMYK`.
pub const CMYK: &[u8] = b"CMYK";
/// The name `/CO`.
pub const CO: &[u8] = b"CO";
/// The name `/Color`.
pub const COLOR: &[u8] = b"Color";
/// The name `/Collection`.
pub const COLLECTION: &[u8] = b"Collection";
/// The name `/CollectionItem`.
pub const COLLECTION_ITEM: &[u8] = b"CollectionItem";
/// The name `/CollectionField`.
pub const COLLECTION_FIELD: &[u8] = b"CollectionField";
/// The name `/CollectionSchema`.
pub const COLLECTION_SCHEMA: &[u8] = b"CollectionSchema";
/// The name `/CollectionSort`.
pub const COLLECTION_SORT: &[u8] = b"CollectionSort";
/// The name `/CollectionSubitem`.
pub const COLLECTION_SUBITEM: &[u8] = b"CollectionSubitem";
/// The name `/ColorBurn`.
pub const COLOR_BURN: &[u8] = b"ColorBurn";
/// The name `/ColorDodge`.
pub const COLOR_DODGE: &[u8] = b"ColorDodge";
/// The name `/Colorants`.
pub const COLORANTS: &[u8] = b"Colorants";
/// The name `/Colors`.
pub const COLORS: &[u8] = b"Colors";
/// The name `/ColorSpace`.
pub const COLORSPACE: &[u8] = b"ColorSpace";
/// The name `/ColorTransform`.
pub const COLOR_TRANSFORM: &[u8] = b"ColorTransform";
/// The name `/Columns`.
pub const COLUMNS: &[u8] = b"Columns";
/// The name `/Compatible`.
pub const COMPATIBLE: &[u8] = b"Compatible";
/// The name `/Components`.
pub const COMPONENTS: &[u8] = b"Components";
/// The name `/ContactInfo`.
pub const CONTACT_INFO: &[u8] = b"ContactInfo";
/// The name `/Contents`.
pub const CONTENTS: &[u8] = b"Contents";
/// The name `/Coords`.
pub const COORDS: &[u8] = b"Coords";
/// The name `/Count`.
pub const COUNT: &[u8] = b"Count";
/// The name `/CP`.
pub const CP: &[u8] = b"CP";
/// The name `/CreationDate`.
pub const CREATION_DATE: &[u8] = b"CreationDate";
/// The name `/Creator`.
pub const CREATOR: &[u8] = b"Creator";
/// The name `/CRL`.
pub const CRL: &[u8] = b"CRL";
/// The name `/CRLS`.
pub const CRLS: &[u8] = b"CRLS";
/// The name `/CropBox`.
pub const CROP_BOX: &[u8] = b"CropBox";
/// The name `/Crypt`.
pub const CRYPT: &[u8] = b"Crypt";
/// The name `/CS`.
pub const CS: &[u8] = b"CS";
/// The name `/CYX`.
pub const CYX: &[u8] = b"CYX";

/// The name `/D`.
pub const D: &[u8] = b"D";
/// The name `/DA`.
pub const DA: &[u8] = b"DA";
/// The name `/DamagedRowsBeforeError`.
pub const DAMAGED_ROWS_BEFORE_ERROR: &[u8] = b"DamagedRowsBeforeError";
/// The name `/Darken`.
pub const DARKEN: &[u8] = b"Darken";
/// The name `/Date`.
pub const DATE: &[u8] = b"Date";
/// The name `/DCTDecode`.
pub const DCT_DECODE: &[u8] = b"DCTDecode";
/// The name `/DCT`.
pub const DCT_DECODE_ABBREVIATION: &[u8] = b"DCT";
/// The name `/Decode`.
pub const DECODE: &[u8] = b"Decode";
/// The name `/DecodeParms`.
pub const DECODE_PARMS: &[u8] = b"DecodeParms";
/// The name `/default`.
pub const DEFAULT: &[u8] = b"default";
/// The name `/DefaultCMYK`.
pub const DEFAULT_CMYK: &[u8] = b"DefaultCMYK";
/// The name `/DefaultCryptFilter`.
pub const DEFAULT_CRYPT_FILTER: &[u8] = b"DefaultCryptFilter";
/// The name `/DefaultGray`.
pub const DEFAULT_GRAY: &[u8] = b"DefaultGray";
/// The name `/DefaultRGB`.
pub const DEFAULT_RGB: &[u8] = b"DefaultRGB";
/// The name `/Desc`.
pub const DESC: &[u8] = b"Desc";
/// The name `/DescendantFonts`.
pub const DESCENDANT_FONTS: &[u8] = b"DescendantFonts";
/// The name `/Descent`.
pub const DESCENT: &[u8] = b"Descent";
/// The name `/Dest`.
pub const DEST: &[u8] = b"Dest";
/// The name `/DestOutputProfile`.
pub const DEST_OUTPUT_PROFILE: &[u8] = b"DestOutputProfile";
/// The name `/Dests`.
pub const DESTS: &[u8] = b"Dests";
/// The name `/DeviceCMYK`.
pub const DEVICE_CMYK: &[u8] = b"DeviceCMYK";
/// The name `/DeviceGray`.
pub const DEVICE_GRAY: &[u8] = b"DeviceGray";
/// The name `/DeviceN`.
pub const DEVICE_N: &[u8] = b"DeviceN";
/// The name `/DeviceRGB`.
pub const DEVICE_RGB: &[u8] = b"DeviceRGB";
/// The name `/Di`.
pub const DI: &[u8] = b"Di";
/// The name `/Difference`.
pub const DIFFERENCE: &[u8] = b"Difference";
/// The name `/Differences`.
pub const DIFFERENCES: &[u8] = b"Differences";
/// The name `/DigestMethod`.
pub const DIGEST_METHOD: &[u8] = b"DigestMethod";
/// The name `/RIPEMD160`.
pub const DIGEST_RIPEMD160: &[u8] = b"RIPEMD160";
/// The name `/SHA1`.
pub const DIGEST_SHA1: &[u8] = b"SHA1";
/// The name `/SHA256`.
pub const DIGEST_SHA256: &[u8] = b"SHA256";
/// The name `/SHA384`.
pub const DIGEST_SHA384: &[u8] = b"SHA384";
/// The name `/SHA512`.
pub const DIGEST_SHA512: &[u8] = b"SHA512";
/// The name `/Direction`.
pub const DIRECTION: &[u8] = b"Direction";
/// The name `/DisplayDocTitle`.
pub const DISPLAY_DOC_TITLE: &[u8] = b"DisplayDocTitle";
/// The name `/DL`.
pub const DL: &[u8] = b"DL";
/// The name `/Dm`.
pub const DM: &[u8] = b"Dm";
/// The name `/Doc`.
pub const DOC: &[u8] = b"Doc";
/// The name `/DocChecksum`.
pub const DOC_CHECKSUM: &[u8] = b"DocChecksum";
/// The name `/DocTimeStamp`.
pub const DOC_TIME_STAMP: &[u8] = b"DocTimeStamp";
/// The name `/DocMDP`.
pub const DOCMDP: &[u8] = b"DocMDP";
/// The name `/Document`.
pub const DOCUMENT: &[u8] = b"Document";
/// The name `/Domain`.
pub const DOMAIN: &[u8] = b"Domain";
/// The name `/DOS`.
pub const DOS: &[u8] = b"DOS";
/// The name `/DP`.
pub const DP: &[u8] = b"DP";
/// The name `/DR`.
pub const DR: &[u8] = b"DR";
/// The name `/DS`.
pub const DS: &[u8] = b"DS";
/// The name `/DSS`.
pub const DSS: &[u8] = b"DSS";
/// The name `/Duplex`.
pub const DUPLEX: &[u8] = b"Duplex";
/// The name `/Dur`.
pub const DUR: &[u8] = b"Dur";
/// The name `/DV`.
pub const DV: &[u8] = b"DV";
/// The name `/DW`.
pub const DW: &[u8] = b"DW";
/// The name `/DW2`.
pub const DW2: &[u8] = b"DW2";

/// The name `/E`.
pub const E: &[u8] = b"E";
/// The name `/EarlyChange`.
pub const EARLY_CHANGE: &[u8] = b"EarlyChange";
/// The name `/EF`.
pub const EF: &[u8] = b"EF";
/// The name `/EmbeddedFDFs`.
pub const EMBEDDED_FDFS: &[u8] = b"EmbeddedFDFs";
/// The name `/EmbeddedFile`.
pub const EMBEDDED_FILE: &[u8] = b"EmbeddedFile";
/// The name `/EmbeddedFiles`.
pub const EMBEDDED_FILES: &[u8] = b"EmbeddedFiles";
/// The empty name `/`.
pub const EMPTY: &[u8] = b"";
/// The name `/Encode`.
pub const ENCODE: &[u8] = b"Encode";
/// The name `/EncodedByteAlign`.
pub const ENCODED_BYTE_ALIGN: &[u8] = b"EncodedByteAlign";
/// The name `/Encoding`.
pub const ENCODING: &[u8] = b"Encoding";
/// The name `/90ms-RKSJ-H`.
pub const ENCODING_90MS_RKSJ_H: &[u8] = b"90ms-RKSJ-H";
/// The name `/90ms-RKSJ-V`.
pub const ENCODING_90MS_RKSJ_V: &[u8] = b"90ms-RKSJ-V";
/// The name `/ETen-B5-H`.
pub const ENCODING_ETEN_B5_H: &[u8] = b"ETen-B5-H";
/// The name `/ETen-B5-V`.
pub const ENCODING_ETEN_B5_V: &[u8] = b"ETen-B5-V";
/// The name `/Encrypt`.
pub const ENCRYPT: &[u8] = b"Encrypt";
/// The name `/EncryptMetadata`.
pub const ENCRYPT_META_DATA: &[u8] = b"EncryptMetadata";
/// The name `/EncryptedPayload`.
pub const ENCRYPTED_PAYLOAD: &[u8] = b"EncryptedPayload";
/// The name `/EndOfBlock`.
pub const END_OF_BLOCK: &[u8] = b"EndOfBlock";
/// The name `/EndOfLine`.
pub const END_OF_LINE: &[u8] = b"EndOfLine";
/// The name `/Entrust.PPKEF`.
pub const ENTRUST_PPKEF: &[u8] = b"Entrust.PPKEF";
/// The name `/Exclusion`.
pub const EXCLUSION: &[u8] = b"Exclusion";
/// The name `/Extensions`.
pub const EXTENSIONS: &[u8] = b"Extensions";
/// The name `/ExtensionLevel`.
pub const EXTENSION_LEVEL: &[u8] = b"ExtensionLevel";
/// The name `/ExData`.
pub const EX_DATA: &[u8] = b"ExData";
/// The name `/Export`.
pub const EXPORT: &[u8] = b"Export";
/// The name `/ExportState`.
pub const EXPORT_STATE: &[u8] = b"ExportState";
/// The name `/ExtGState`.
pub const EXT_G_STATE: &[u8] = b"ExtGState";
/// The name `/Extend`.
pub const EXTEND: &[u8] = b"Extend";
/// The name `/Extends`.
pub const EXTENDS: &[u8] = b"Extends";

/// The name `/F`.
pub const F: &[u8] = b"F";
/// The name `/FDecodeParms`.
pub const F_DECODE_PARMS: &[u8] = b"FDecodeParms";
/// The name `/FFilter`.
pub const F_FILTER: &[u8] = b"FFilter";
/// The name `/FB`.
pub const FB: &[u8] = b"FB";
/// The name `/FDF`.
pub const FDF: &[u8] = b"FDF";
/// The name `/Ff`.
pub const FF: &[u8] = b"Ff";
/// The name `/Fields`.
pub const FIELDS: &[u8] = b"Fields";
/// The name `/Filespec`.
pub const FILESPEC: &[u8] = b"Filespec";
/// The name `/Filter`.
pub const FILTER: &[u8] = b"Filter";
/// The name `/First`.
pub const FIRST: &[u8] = b"First";
/// The name `/FirstChar`.
pub const FIRST_CHAR: &[u8] = b"FirstChar";
/// The name `/FitWindow`.
pub const FIT_WINDOW: &[u8] = b"FitWindow";
/// The name `/FL`.
pub const FL: &[u8] = b"FL";
/// The name `/Flags`.
pub const FLAGS: &[u8] = b"Flags";
/// The name `/FlateDecode`.
pub const FLATE_DECODE: &[u8] = b"FlateDecode";
/// The name `/Fl`.
pub const FLATE_DECODE_ABBREVIATION: &[u8] = b"Fl";
/// The name `/Fo`.
pub const FO: &[u8] = b"Fo";
/// The name `/Folders`.
pub const FOLDERS: &[u8] = b"Folders";
/// The name `/Font`.
pub const FONT: &[u8] = b"Font";
/// The name `/FontBBox`.
pub const FONT_BBOX: &[u8] = b"FontBBox";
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
/// The name `/FontStretch`.
pub const FONT_STRETCH: &[u8] = b"FontStretch";
/// The name `/FontWeight`.
pub const FONT_WEIGHT: &[u8] = b"FontWeight";
/// The name `/Form`.
pub const FORM: &[u8] = b"Form";
/// The name `/FormType`.
pub const FORMTYPE: &[u8] = b"FormType";
/// The name `/FRM`.
pub const FRM: &[u8] = b"FRM";
/// The name `/FS`.
pub const FS: &[u8] = b"FS";
/// The name `/FT`.
pub const FT: &[u8] = b"FT";
/// The name `/Function`.
pub const FUNCTION: &[u8] = b"Function";
/// The name `/FunctionType`.
pub const FUNCTION_TYPE: &[u8] = b"FunctionType";
/// The name `/Functions`.
pub const FUNCTIONS: &[u8] = b"Functions";

/// The name `/G`.
pub const G: &[u8] = b"G";
/// The name `/Gamma`.
pub const GAMMA: &[u8] = b"Gamma";
/// The name `/Group`.
pub const GROUP: &[u8] = b"Group";
/// The name `/GTS_PDFA1`.
pub const GTS_PDFA1: &[u8] = b"GTS_PDFA1";

/// The name `/H`.
pub const H: &[u8] = b"H";
/// The name `/HardLight`.
pub const HARD_LIGHT: &[u8] = b"HardLight";
/// The name `/Height`.
pub const HEIGHT: &[u8] = b"Height";
/// The name `/Helv`.
pub const HELV: &[u8] = b"Helv";
/// The name `/HideMenubar`.
pub const HIDE_MENUBAR: &[u8] = b"HideMenubar";
/// The name `/HideToolbar`.
pub const HIDE_TOOLBAR: &[u8] = b"HideToolbar";
/// The name `/HideWindowUI`.
pub const HIDE_WINDOWUI: &[u8] = b"HideWindowUI";
/// The name `/Hue`.
pub const HUE: &[u8] = b"Hue";

/// The name `/I`.
pub const I: &[u8] = b"I";
/// The name `/IC`.
pub const IC: &[u8] = b"IC";
/// The name `/ICCBased`.
pub const ICC_BASED: &[u8] = b"ICCBased";
/// The name `/ID`.
pub const ID: &[u8] = b"ID";
/// The name `/IDTree`.
pub const ID_TREE: &[u8] = b"IDTree";
/// The name `/Identity`.
pub const IDENTITY: &[u8] = b"Identity";
/// The name `/Identity-H`.
pub const IDENTITY_H: &[u8] = b"Identity-H";
/// The name `/Identity-V`.
pub const IDENTITY_V: &[u8] = b"Identity-V";
/// The name `/IF`.
pub const IF: &[u8] = b"IF";
/// The name `/Illustrator`.
pub const ILLUSTRATOR: &[u8] = b"Illustrator";
/// The name `/IM`.
pub const IM: &[u8] = b"IM";
/// The name `/Image`.
pub const IMAGE: &[u8] = b"Image";
/// The name `/ImageMask`.
pub const IMAGE_MASK: &[u8] = b"ImageMask";
/// The name `/Index`.
pub const INDEX: &[u8] = b"Index";
/// The name `/Indexed`.
pub const INDEXED: &[u8] = b"Indexed";
/// The name `/Info`.
pub const INFO: &[u8] = b"Info";
/// The name `/InkList`.
pub const INKLIST: &[u8] = b"InkList";
/// The name `/Intent`.
pub const INTENT: &[u8] = b"Intent";
/// The name `/Interpolate`.
pub const INTERPOLATE: &[u8] = b"Interpolate";
/// The name `/IRT`.
pub const IRT: &[u8] = b"IRT";
/// The name `/IT`.
pub const IT: &[u8] = b"IT";
/// The name `/ItalicAngle`.
pub const ITALIC_ANGLE: &[u8] = b"ItalicAngle";
/// The name `/Issuer`.
pub const ISSUER: &[u8] = b"Issuer";
/// The name `/IX`.
pub const IX: &[u8] = b"IX";

/// The name `/JavaScript`.
pub const JAVA_SCRIPT: &[u8] = b"JavaScript";
/// The name `/JBIG2Decode`.
pub const JBIG2_DECODE: &[u8] = b"JBIG2Decode";
/// The name `/JBIG2Globals`.
pub const JBIG2_GLOBALS: &[u8] = b"JBIG2Globals";
/// The name `/JPXDecode`.
pub const JPX_DECODE: &[u8] = b"JPXDecode";
/// The name `/JS`.
pub const JS: &[u8] = b"JS";

/// The name `/K`.
pub const K: &[u8] = b"K";
/// The name `/Keywords`.
pub const KEYWORDS: &[u8] = b"Keywords";
/// The name `/KeyUsage`.
pub const KEY_USAGE: &[u8] = b"KeyUsage";
/// The name `/Kids`.
pub const KIDS: &[u8] = b"Kids";

/// The name `/L`.
pub const L: &[u8] = b"L";
/// The name `/Lab`.
pub const LAB: &[u8] = b"Lab";
/// The name `/Lang`.
pub const LANG: &[u8] = b"Lang";
/// The name `/Last`.
pub const LAST: &[u8] = b"Last";
/// The name `/LastChar`.
pub const LAST_CHAR: &[u8] = b"LastChar";
/// The name `/LastModified`.
pub const LAST_MODIFIED: &[u8] = b"LastModified";
/// The name `/LC`.
pub const LC: &[u8] = b"LC";
/// The name `/LE`.
pub const LE: &[u8] = b"LE";
/// The name `/Leading`.
pub const LEADING: &[u8] = b"Leading";
/// The name `/LegalAttestation`.
pub const LEGAL_ATTESTATION: &[u8] = b"LegalAttestation";
/// The name `/Length`.
pub const LENGTH: &[u8] = b"Length";
/// The name `/Length1`.
pub const LENGTH1: &[u8] = b"Length1";
/// The name `/Length2`.
pub const LENGTH2: &[u8] = b"Length2";
/// The name `/Length3`.
pub const LENGTH3: &[u8] = b"Length3";
/// The name `/Lighten`.
pub const LIGHTEN: &[u8] = b"Lighten";
/// The name `/Limits`.
pub const LIMITS: &[u8] = b"Limits";
/// The name `/Linearized`.
pub const LINEARIZED: &[u8] = b"Linearized";
/// The name `/LJ`.
pub const LJ: &[u8] = b"LJ";
/// The name `/LL`.
pub const LL: &[u8] = b"LL";
/// The name `/LLE`.
pub const LLE: &[u8] = b"LLE";
/// The name `/LLO`.
pub const LLO: &[u8] = b"LLO";
/// The name `/Location`.
pub const LOCATION: &[u8] = b"Location";
/// The name `/Luminosity`.
pub const LUMINOSITY: &[u8] = b"Luminosity";
/// The name `/LW`.
pub const LW: &[u8] = b"LW";
/// The name `/LZWDecode`.
pub const LZW_DECODE: &[u8] = b"LZWDecode";
/// The name `/LZW`.
pub const LZW_DECODE_ABBREVIATION: &[u8] = b"LZW";

/// The name `/M`.
pub const M: &[u8] = b"M";
/// The name `/Mac`.
pub const MAC: &[u8] = b"Mac";
/// The name `/MacExpertEncoding`.
pub const MAC_EXPERT_ENCODING: &[u8] = b"MacExpertEncoding";
/// The name `/MacRomanEncoding`.
pub const MAC_ROMAN_ENCODING: &[u8] = b"MacRomanEncoding";
/// The name `/MarkInfo`.
pub const MARK_INFO: &[u8] = b"MarkInfo";
/// The name `/Mask`.
pub const MASK: &[u8] = b"Mask";
/// The name `/Matrix`.
pub const MATRIX: &[u8] = b"Matrix";
/// The name `/Matte`.
pub const MATTE: &[u8] = b"Matte";
/// The name `/MaxLen`.
pub const MAX_LEN: &[u8] = b"MaxLen";
/// The name `/MaxWidth`.
pub const MAX_WIDTH: &[u8] = b"MaxWidth";
/// The name `/MCID`.
pub const MCID: &[u8] = b"MCID";
/// The name `/MDP`.
pub const MDP: &[u8] = b"MDP";
/// The name `/MediaBox`.
pub const MEDIA_BOX: &[u8] = b"MediaBox";
/// The name `/Measure`.
pub const MEASURE: &[u8] = b"Measure";
/// The name `/Metadata`.
pub const METADATA: &[u8] = b"Metadata";
/// The name `/MissingWidth`.
pub const MISSING_WIDTH: &[u8] = b"MissingWidth";
/// The name `/Mix`.
pub const MIX: &[u8] = b"Mix";
/// The name `/MK`.
pub const MK: &[u8] = b"MK";
/// The name `/ML`.
pub const ML: &[u8] = b"ML";
/// The name `/MMType1`.
pub const MM_TYPE1: &[u8] = b"MMType1";
/// The name `/ModDate`.
pub const MOD_DATE: &[u8] = b"ModDate";
/// The name `/Multiply`.
pub const MULTIPLY: &[u8] = b"Multiply";

/// The name `/N`.
pub const N: &[u8] = b"N";
/// The name `/Name`.
pub const NAME: &[u8] = b"Name";
/// The name `/Names`.
pub const NAMES: &[u8] = b"Names";
/// The name `/Navigator`.
pub const NAVIGATOR: &[u8] = b"Navigator";
/// The name `/NeedAppearances`.
pub const NEED_APPEARANCES: &[u8] = b"NeedAppearances";
/// The name `/NewWindow`.
pub const NEW_WINDOW: &[u8] = b"NewWindow";
/// The name `/Next`.
pub const NEXT: &[u8] = b"Next";
/// The name `/NM`.
pub const NM: &[u8] = b"NM";
/// The name `/NonEFontNoWarn`.
pub const NON_EFONT_NO_WARN: &[u8] = b"NonEFontNoWarn";
/// The name `/NonFullScreenPageMode`.
pub const NON_FULL_SCREEN_PAGE_MODE: &[u8] = b"NonFullScreenPageMode";
/// The name `/None`.
pub const NONE: &[u8] = b"None";
/// The name `/Normal`.
pub const NORMAL: &[u8] = b"Normal";
/// The name `/Nums`.
pub const NUMS: &[u8] = b"Nums";

/// The name `/O`.
pub const O: &[u8] = b"O";
/// The name `/Obj`.
pub const OBJ: &[u8] = b"Obj";
/// The name `/OBJR`.
pub const OBJR: &[u8] = b"OBJR";
/// The name `/ObjStm`.
pub const OBJ_STM: &[u8] = b"ObjStm";
/// The name `/OC`.
pub const OC: &[u8] = b"OC";
/// The name `/OCG`.
pub const OCG: &[u8] = b"OCG";
/// The name `/OCGs`.
pub const OCGS: &[u8] = b"OCGs";
/// The name `/OCMD`.
pub const OCMD: &[u8] = b"OCMD";
/// The name `/OCProperties`.
pub const OCPROPERTIES: &[u8] = b"OCProperties";
/// The name `/OCSP`.
pub const OCSP: &[u8] = b"OCSP";
/// The name `/OCSPs`.
pub const OCSPS: &[u8] = b"OCSPs";
/// The name `/OE`.
pub const OE: &[u8] = b"OE";
/// The name `/OID`.
pub const OID: &[u8] = b"OID";
/// The name `/OFF`.
pub const OFF: &[u8] = b"OFF";
/// The name `/ON`.
pub const ON: &[u8] = b"ON";
/// The name `/OP`.
pub const OP: &[u8] = b"OP";
/// The name `/op`.
pub const OP_NS: &[u8] = b"op";
/// The name `/OpenAction`.
pub const OPEN_ACTION: &[u8] = b"OpenAction";
/// The name `/OpenType`.
pub const OPEN_TYPE: &[u8] = b"OpenType";
/// The name `/OPI`.
pub const OPI: &[u8] = b"OPI";
/// The name `/OPM`.
pub const OPM: &[u8] = b"OPM";
/// The name `/Opt`.
pub const OPT: &[u8] = b"Opt";
/// The name `/Order`.
pub const ORDER: &[u8] = b"Order";
/// The name `/Ordering`.
pub const ORDERING: &[u8] = b"Ordering";
/// The name `/OS`.
pub const OS: &[u8] = b"OS";
/// The name `/Outlines`.
pub const OUTLINES: &[u8] = b"Outlines";
/// The name `/OutputCondition`.
pub const OUTPUT_CONDITION: &[u8] = b"OutputCondition";
/// The name `/OutputConditionIdentifier`.
pub const OUTPUT_CONDITION_IDENTIFIER: &[u8] = b"OutputConditionIdentifier";
/// The name `/OutputIntent`.
pub const OUTPUT_INTENT: &[u8] = b"OutputIntent";
/// The name `/OutputIntents`.
pub const OUTPUT_INTENTS: &[u8] = b"OutputIntents";
/// The name `/Overlay`.
pub const OVERLAY: &[u8] = b"Overlay";

/// The name `/P`.
pub const P: &[u8] = b"P";
/// The name `/PA`.
pub const PA: &[u8] = b"PA";
/// The name `/Page`.
pub const PAGE: &[u8] = b"Page";
/// The name `/PageLabels`.
pub const PAGE_LABELS: &[u8] = b"PageLabels";
/// The name `/PageLayout`.
pub const PAGE_LAYOUT: &[u8] = b"PageLayout";
/// The name `/PageMode`.
pub const PAGE_MODE: &[u8] = b"PageMode";
/// The name `/Pages`.
pub const PAGES: &[u8] = b"Pages";
/// The name `/PaintType`.
pub const PAINT_TYPE: &[u8] = b"PaintType";
/// The name `/Panose`.
pub const PANOSE: &[u8] = b"Panose";
/// The name `/Params`.
pub const PARAMS: &[u8] = b"Params";
/// The name `/Parent`.
pub const PARENT: &[u8] = b"Parent";
/// The name `/ParentTree`.
pub const PARENT_TREE: &[u8] = b"ParentTree";
/// The name `/ParentTreeNextKey`.
pub const PARENT_TREE_NEXT_KEY: &[u8] = b"ParentTreeNextKey";
/// The name `/Part`.
pub const PART: &[u8] = b"Part";
/// The name `/Path`.
pub const PATH: &[u8] = b"Path";
/// The name `/Pattern`.
pub const PATTERN: &[u8] = b"Pattern";
/// The name `/PatternType`.
pub const PATTERN_TYPE: &[u8] = b"PatternType";
/// The name `/PC`.
pub const PC: &[u8] = b"PC";
/// The name `/PDFDocEncoding`.
pub const PDF_DOC_ENCODING: &[u8] = b"PDFDocEncoding";
/// The name `/Perms`.
pub const PERMS: &[u8] = b"Perms";
/// The name `/Perceptual`.
pub const PERCEPTUAL: &[u8] = b"Perceptual";
/// The name `/PieceInfo`.
pub const PIECE_INFO: &[u8] = b"PieceInfo";
/// The name `/Pg`.
pub const PG: &[u8] = b"Pg";
/// The name `/PI`.
pub const PI: &[u8] = b"PI";
/// The name `/PO`.
pub const PO: &[u8] = b"PO";
/// The name `/Popup`.
pub const POPUP: &[u8] = b"Popup";
/// The name `/PreRelease`.
pub const PRE_RELEASE: &[u8] = b"PreRelease";
/// The name `/Predictor`.
pub const PREDICTOR: &[u8] = b"Predictor";
/// The name `/Prev`.
pub const PREV: &[u8] = b"Prev";
/// The name `/Print`.
pub const PRINT: &[u8] = b"Print";
/// The name `/PrintArea`.
pub const PRINT_AREA: &[u8] = b"PrintArea";
/// The name `/PrintClip`.
pub const PRINT_CLIP: &[u8] = b"PrintClip";
/// The name `/PrintScaling`.
pub const PRINT_SCALING: &[u8] = b"PrintScaling";
/// The name `/PrintState`.
pub const PRINT_STATE: &[u8] = b"PrintState";
/// The name `/Private`.
pub const PRIVATE: &[u8] = b"Private";
/// The name `/ProcSet`.
pub const PROC_SET: &[u8] = b"ProcSet";
/// The name `/Process`.
pub const PROCESS: &[u8] = b"Process";
/// The name `/Producer`.
pub const PRODUCER: &[u8] = b"Producer";
/// The name `/Prop_Build`.
pub const PROP_BUILD: &[u8] = b"Prop_Build";
/// The name `/Properties`.
pub const PROPERTIES: &[u8] = b"Properties";
/// The name `/PS`.
pub const PS: &[u8] = b"PS";
/// The name `/PtData`.
pub const PT_DATA: &[u8] = b"PtData";
/// The name `/PubSec`.
pub const PUB_SEC: &[u8] = b"PubSec";
/// The name `/PV`.
pub const PV: &[u8] = b"PV";

/// The name `/Q`.
pub const Q: &[u8] = b"Q";
/// The name `/QuadPoints`.
pub const QUADPOINTS: &[u8] = b"QuadPoints";

/// The name `/R`.
pub const R: &[u8] = b"R";
/// The name `/Range`.
pub const RANGE: &[u8] = b"Range";
/// The name `/RC`.
pub const RC: &[u8] = b"RC";
/// The name `/RD`.
pub const RD: &[u8] = b"RD";
/// The name `/Reason`.
pub const REASON: &[u8] = b"Reason";
/// The name `/Reasons`.
pub const REASONS: &[u8] = b"Reasons";
/// The name `/Recipients`.
pub const RECIPIENTS: &[u8] = b"Recipients";
/// The name `/Rect`.
pub const RECT: &[u8] = b"Rect";
/// The name `/Ref`.
pub const REF: &[u8] = b"Ref";
/// The name `/Reference`.
pub const REFERENCE: &[u8] = b"Reference";
/// The name `/Registry`.
pub const REGISTRY: &[u8] = b"Registry";
/// The name `/RegistryName`.
pub const REGISTRY_NAME: &[u8] = b"RegistryName";
/// The name `/RelativeColorimetric`.
pub const RELATIVE_COLORIMETRIC: &[u8] = b"RelativeColorimetric";
/// The name `/Rename`.
pub const RENAME: &[u8] = b"Rename";
/// The name `/Repeat`.
pub const REPEAT: &[u8] = b"Repeat";
/// The name `/ResFork`.
pub const RES_FORK: &[u8] = b"ResFork";
/// The name `/Resources`.
pub const RESOURCES: &[u8] = b"Resources";
/// The name `/RGB`.
pub const RGB: &[u8] = b"RGB";
/// The name `/RI`.
pub const RI: &[u8] = b"RI";
/// The name `/RoleMap`.
pub const ROLE_MAP: &[u8] = b"RoleMap";
/// The name `/Root`.
pub const ROOT: &[u8] = b"Root";
/// The name `/Rotate`.
pub const ROTATE: &[u8] = b"Rotate";
/// The name `/Rows`.
pub const ROWS: &[u8] = b"Rows";
/// The name `/RT`.
pub const RT: &[u8] = b"RT";
/// The name `/RunLengthDecode`.
pub const RUN_LENGTH_DECODE: &[u8] = b"RunLengthDecode";
/// The name `/RL`.
pub const RUN_LENGTH_DECODE_ABBREVIATION: &[u8] = b"RL";
/// The name `/RV`.
pub const RV: &[u8] = b"RV";

/// The name `/S`.
pub const S: &[u8] = b"S";
/// The name `/SA`.
pub const SA: &[u8] = b"SA";
/// The name `/Saturation`.
pub const SATURATION: &[u8] = b"Saturation";
/// The name `/Schema`.
pub const SCHEMA: &[u8] = b"Schema";
/// The name `/Screen`.
pub const SCREEN: &[u8] = b"Screen";
/// The name `/SE`.
pub const SE: &[u8] = b"SE";
/// The name `/Separation`.
pub const SEPARATION: &[u8] = b"Separation";
/// The name `/SetF`.
pub const SET_F: &[u8] = b"SetF";
/// The name `/SetFf`.
pub const SET_FF: &[u8] = b"SetFf";
/// The name `/Shading`.
pub const SHADING: &[u8] = b"Shading";
/// The name `/ShadingType`.
pub const SHADING_TYPE: &[u8] = b"ShadingType";
/// The name `/Sig`.
pub const SIG: &[u8] = b"Sig";
/// The name `/SigFlags`.
pub const SIG_FLAGS: &[u8] = b"SigFlags";
/// The name `/SigRef`.
pub const SIG_REF: &[u8] = b"SigRef";
/// The name `/Size`.
pub const SIZE: &[u8] = b"Size";
/// The name `/SM`.
pub const SM: &[u8] = b"SM";
/// The name `/SMask`.
pub const SMASK: &[u8] = b"SMask";
/// The name `/SMaskInData`.
pub const SMASK_IN_DATA: &[u8] = b"SMaskInData";
/// The name `/SoftLight`.
pub const SOFT_LIGHT: &[u8] = b"SoftLight";
/// The name `/Sort`.
pub const SORT: &[u8] = b"Sort";
/// The name `/Sound`.
pub const SOUND: &[u8] = b"Sound";
/// The name `/Split`.
pub const SPLIT: &[u8] = b"Split";
/// The name `/SS`.
pub const SS: &[u8] = b"SS";
/// The name `/St`.
pub const ST: &[u8] = b"St";
/// The name `/StandardEncoding`.
pub const STANDARD_ENCODING: &[u8] = b"StandardEncoding";
/// The name `/State`.
pub const STATE: &[u8] = b"State";
/// The name `/StateModel`.
pub const STATE_MODEL: &[u8] = b"StateModel";
/// The name `/Status`.
pub const STATUS: &[u8] = b"Status";
/// The name `/StdCF`.
pub const STD_CF: &[u8] = b"StdCF";
/// The name `/StemH`.
pub const STEM_H: &[u8] = b"StemH";
/// The name `/StemV`.
pub const STEM_V: &[u8] = b"StemV";
/// The name `/StmF`.
pub const STM_F: &[u8] = b"StmF";
/// The name `/StrF`.
pub const STR_F: &[u8] = b"StrF";
/// The name `/StructElem`.
pub const STRUCT_ELEM: &[u8] = b"StructElem";
/// The name `/StructParent`.
pub const STRUCT_PARENT: &[u8] = b"StructParent";
/// The name `/StructParents`.
pub const STRUCT_PARENTS: &[u8] = b"StructParents";
/// The name `/StructTreeRoot`.
pub const STRUCT_TREE_ROOT: &[u8] = b"StructTreeRoot";
/// The name `/Style`.
pub const STYLE: &[u8] = b"Style";
/// The name `/SubFilter`.
pub const SUB_FILTER: &[u8] = b"SubFilter";
/// The name `/Subj`.
pub const SUBJ: &[u8] = b"Subj";
/// The name `/Subject`.
pub const SUBJECT: &[u8] = b"Subject";
/// The name `/SubjectDN`.
pub const SUBJECT_DN: &[u8] = b"SubjectDN";
/// The name `/Subtype`.
pub const SUBTYPE: &[u8] = b"Subtype";
/// The name `/Supplement`.
pub const SUPPLEMENT: &[u8] = b"Supplement";
/// The name `/SV`.
pub const SV: &[u8] = b"SV";
/// The name `/SVCert`.
pub const SV_CERT: &[u8] = b"SVCert";
/// The name `/SW`.
pub const SW: &[u8] = b"SW";
/// The name `/Sy`.
pub const SY: &[u8] = b"Sy";
/// The name `/Synchronous`.
pub const SYNCHRONOUS: &[u8] = b"Synchronous";

/// The name `/T`.
pub const T: &[u8] = b"T";
/// The name `/Target`.
pub const TARGET: &[u8] = b"Target";
/// The name `/Templates`.
pub const TEMPLATES: &[u8] = b"Templates";
/// The name `/Thread`.
pub const THREAD: &[u8] = b"Thread";
/// The name `/Threads`.
pub const THREADS: &[u8] = b"Threads";
/// The name `/3DD`.
pub const THREE_DD: &[u8] = b"3DD";
/// The name `/Thumb`.
pub const THUMB: &[u8] = b"Thumb";
/// The name `/TI`.
pub const TI: &[u8] = b"TI";
/// The name `/TilingType`.
pub const TILING_TYPE: &[u8] = b"TilingType";
/// The name `/TimeStamp`.
pub const TIME_STAMP: &[u8] = b"TimeStamp";
/// The name `/Title`.
pub const TITLE: &[u8] = b"Title";
/// The name `/TK`.
pub const TK: &[u8] = b"TK";
/// The name `/TM`.
pub const TM: &[u8] = b"TM";
/// The name `/ToUnicode`.
pub const TO_UNICODE: &[u8] = b"ToUnicode";
/// The name `/TR`.
pub const TR: &[u8] = b"TR";
/// The name `/TR2`.
pub const TR2: &[u8] = b"TR2";
/// The name `/Trapped`.
pub const TRAPPED: &[u8] = b"Trapped";
/// The name `/Trans`.
pub const TRANS: &[u8] = b"Trans";
/// The name `/TransformMethod`.
pub const TRANSFORM_METHOD: &[u8] = b"TransformMethod";
/// The name `/TransformParams`.
pub const TRANSFORM_PARAMS: &[u8] = b"TransformParams";
/// The name `/Transparency`.
pub const TRANSPARENCY: &[u8] = b"Transparency";
/// The name `/TRef`.
pub const TREF: &[u8] = b"TRef";
/// The name `/TrimBox`.
pub const TRIM_BOX: &[u8] = b"TrimBox";
/// The name `/TrueType`.
pub const TRUE_TYPE: &[u8] = b"TrueType";
/// The name `/TrustedMode`.
pub const TRUSTED_MODE: &[u8] = b"TrustedMode";
/// The name `/TU`.
pub const TU: &[u8] = b"TU";
/// The name `/Tx`.
pub const TX: &[u8] = b"Tx";
/// The name `/Type`.
pub const TYPE: &[u8] = b"Type";
/// The name `/Type0`.
pub const TYPE0: &[u8] = b"Type0";
/// The name `/Type1`.
pub const TYPE1: &[u8] = b"Type1";
/// The name `/Type1C`.
pub const TYPE1C: &[u8] = b"Type1C";
/// The name `/Type3`.
pub const TYPE3: &[u8] = b"Type3";

/// The name `/U`.
pub const U: &[u8] = b"U";
/// The name `/UE`.
pub const UE: &[u8] = b"UE";
/// The name `/UF`.
pub const UF: &[u8] = b"UF";
/// The name `/Unchanged`.
pub const UNCHANGED: &[u8] = b"Unchanged";
/// The name `/Unix`.
pub const UNIX: &[u8] = b"Unix";
/// The name `/URI`.
pub const URI: &[u8] = b"URI";
/// The name `/URL`.
pub const URL: &[u8] = b"URL";
/// The name `/URLType`.
pub const URL_TYPE: &[u8] = b"URLType";
/// The name `/Usage`.
pub const USAGE: &[u8] = b"Usage";
/// The name `/UseCMap`.
pub const USE_CMAP: &[u8] = b"UseCMap";
/// The name `/UserUnit`.
pub const USER_UNIT: &[u8] = b"UserUnit";

/// The name `/V`.
pub const V: &[u8] = b"V";
/// The name `/VE`.
pub const VE: &[u8] = b"VE";
/// The name `/VeriSign.PPKVS`.
pub const VERISIGN_PPKVS: &[u8] = b"VeriSign.PPKVS";
/// The name `/Version`.
pub const VERSION: &[u8] = b"Version";
/// The name `/Vertices`.
pub const VERTICES: &[u8] = b"Vertices";
/// The name `/VerticesPerRow`.
pub const VERTICES_PER_ROW: &[u8] = b"VerticesPerRow";
/// The name `/View`.
pub const VIEW: &[u8] = b"View";
/// The name `/ViewArea`.
pub const VIEW_AREA: &[u8] = b"ViewArea";
/// The name `/ViewClip`.
pub const VIEW_CLIP: &[u8] = b"ViewClip";
/// The name `/ViewState`.
pub const VIEW_STATE: &[u8] = b"ViewState";
/// The name `/ViewerPreferences`.
pub const VIEWER_PREFERENCES: &[u8] = b"ViewerPreferences";
/// The name `/Volume`.
pub const VOLUME: &[u8] = b"Volume";
/// The name `/VP`.
pub const VP: &[u8] = b"VP";
/// The name `/VRI`.
pub const VRI: &[u8] = b"VRI";

/// The name `/W`.
pub const W: &[u8] = b"W";
/// The name `/W2`.
pub const W2: &[u8] = b"W2";
/// The name `/WC`.
pub const WC: &[u8] = b"WC";
/// The name `/WhitePoint`.
pub const WHITE_POINT: &[u8] = b"WhitePoint";
/// The name `/Widget`.
pub const WIDGET: &[u8] = b"Widget";
/// The name `/Width`.
pub const WIDTH: &[u8] = b"Width";
/// The name `/Widths`.
pub const WIDTHS: &[u8] = b"Widths";
/// The name `/Win`.
pub const WIN: &[u8] = b"Win";
/// The name `/WinAnsiEncoding`.
pub const WIN_ANSI_ENCODING: &[u8] = b"WinAnsiEncoding";
/// The name `/WMode`.
pub const WMODE: &[u8] = b"WMode";
/// The name `/WP`.
pub const WP: &[u8] = b"WP";
/// The name `/WS`.
pub const WS: &[u8] = b"WS";

/// The name `/X`.
pub const X: &[u8] = b"X";
/// The name `/XFA`.
pub const XFA: &[u8] = b"XFA";
/// The name `/XStep`.
pub const X_STEP: &[u8] = b"XStep";
/// The name `/XHeight`.
pub const XHEIGHT: &[u8] = b"XHeight";
/// The name `/XObject`.
pub const XOBJECT: &[u8] = b"XObject";
/// The name `/XRef`.
pub const XREF: &[u8] = b"XRef";
/// The name `/XRefStm`.
pub const XREF_STM: &[u8] = b"XRefStm";

/// The name `/Y`.
pub const Y: &[u8] = b"Y";
/// The name `/YStep`.
pub const Y_STEP: &[u8] = b"YStep";
/// The name `/Yes`.
pub const YES: &[u8] = b"Yes";

/// The name `/ZaDb`.
pub const ZA_DB: &[u8] = b"ZaDb";
