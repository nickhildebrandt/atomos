// SPDX-License-Identifier: GPL-3.0-or-later

//! The encodings a document is read and saved in, and what the program
//! decides about a file's bytes before a byte of them is shown: whether
//! they are text at all, which encoding they are read in, and how many
//! characters of a text an encoding cannot hold.
//!
//! GNOME Text Editor 51.0 offers GtkSourceView's 62 encodings and lets
//! GtkSourceView's loader guess among UTF-8, the locale's character set,
//! ISO 8859-15 and UTF-16, in that order. ISO 8859-15 accepts every byte,
//! so a file in Windows-1252 -- the commonest legacy set of Western Europe,
//! with its euro sign and curly quotes at 0x80 to 0x9F -- is read as ISO
//! 8859-15 without a word, those characters drawn as invisible controls,
//! and UTF-16 is never reached. Here:
//!
//! - the [`OFFERED`] encodings are GtkSourceView's without the one set it
//!   lists twice (`KOI8R` beside `KOI8-R`), without UTF-7 (obsolete, and
//!   refused by every browser for its injection of markup), and without
//!   UCS-2 and UCS-4 (UTF-16's and UTF-32's subsets under older names);
//!   each is named by the [`Region`] whose languages it writes, which the
//!   program words, and by its registered name ([`Encoding::registered`]);
//! - a file is read ([`reading`]) in the Unicode encoding its byte order mark
//!   names, else in UTF-8 where all of it is UTF-8, else in the legacy set
//!   of the person's language ([`legacy`]), and only where that set does
//!   not read it in ISO 8859-1, the set that accepts every byte and writes
//!   each back as it was ([`after`]); a file whose mark names an encoding
//!   that does not read it is read as UTF-8 with the bytes it does not hold
//!   shown as their codes. Each choice names its [`Step`] of that order,
//!   which the page says where the encoding was guessed: the legacy set
//!   and the last resort;
//! - bytes are not text ([`sniff`]) where a NUL byte is among the first
//!   [`HEAD`] without a byte order mark of UTF-16 or UTF-32;
//! - a text is saved in an encoding only where the encoding holds every
//!   character of it ([`unencodable_in`]).
//!
//! Which characters an encoding holds is its converter's table: iconv's,
//! which the program reads and GtkSourceView's saver writes through, kept
//! here byte by byte for every offered single-byte set (`tables`, glibc
//! 2.41's, which the Text Editor's tests hold to iconv's answers, frozen); the sets
//! of many bytes a character, TCVN 5712 and Windows-1258 have no table,
//! and are not judged ([`holds`]).

use std::collections::BTreeMap;
use std::fmt::Write as _;

mod tables;

/// The bytes of a file read to decide whether it is text: Git's bound
/// (`FIRST_FEW_BYTES`, `xdiff-interface.c`'s `buffer_is_binary`), which a
/// project of every kind of file has held since 2006. A NUL byte is so rare
/// in text and so common in every binary format -- a PNG's header holds
/// one in its first sixteen bytes, an ELF file's in its first eight -- that
/// one look at the start says it; the bound is the head of the first
/// slice the file is read in.
pub const HEAD: usize = 8000;

/// The languages, or the script, an encoding is made for: the first part
/// of its name as the person reads it, worded by the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Region {
    /// Every script: the encodings of Unicode.
    Unicode,
    /// The languages of Western Europe and the Americas.
    WesternEuropean,
    /// The languages of Central Europe written in the Latin script.
    CentralEuropean,
    /// Maltese and Esperanto (ISO 8859-3, "Latin-3").
    MalteseAndEsperanto,
    /// The languages of the Baltic states.
    Baltic,
    /// The Nordic languages (ISO 8859-10, "Latin-6").
    Nordic,
    /// The Celtic languages: Irish, Welsh, Scottish Gaelic, Breton (ISO
    /// 8859-14, "Latin-8").
    CelticLanguages,
    /// The languages of South-Eastern Europe (ISO 8859-16, "Latin-10").
    SouthEasternEuropean,
    /// The languages written in the Cyrillic script.
    Cyrillic,
    /// Russian.
    Russian,
    /// Ukrainian.
    Ukrainian,
    /// Greek.
    Greek,
    /// Turkish.
    Turkish,
    /// Hebrew, its characters in the order they are read.
    Hebrew,
    /// Hebrew, its characters in the order they are drawn.
    HebrewVisual,
    /// Arabic.
    Arabic,
    /// Armenian.
    Armenian,
    /// Georgian.
    Georgian,
    /// Thai.
    Thai,
    /// Vietnamese.
    Vietnamese,
    /// Japanese.
    Japanese,
    /// Chinese in its simplified characters.
    ChineseSimplified,
    /// Chinese in its traditional characters.
    ChineseTraditional,
    /// Korean.
    Korean,
}

/// One encoding a document is read or saved in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encoding {
    /// Its name as iconv and GtkSourceView know it, which reads and writes
    /// it.
    pub charset: &'static str,
    /// Its name as it is registered -- IANA's preferred name where it has
    /// one, else the name its standard or its maker gives it -- written
    /// after its region.
    pub registered: &'static str,
    /// The languages it is made for.
    pub region: Region,
}

impl Encoding {
    /// Whether the encoding holds every character: Unicode's encodings, and
    /// GB18030, which maps every code point.
    #[must_use]
    pub fn holds_every_character(&self) -> bool {
        self.region == Region::Unicode || *self == GB18030
    }
}

/// The encoding of the region `$region` named `$charset` by iconv and
/// `$registered` as registered: a row of the table, made as the program is
/// built.
macro_rules! of {
    ($region:ident, $charset:literal, $registered:literal) => {
        Encoding {
            charset: $charset,
            registered: $registered,
            region: Region::$region,
        }
    };
}

/// Unicode's UTF-8: the encoding a text is saved in where its own cannot
/// hold it.
pub const UTF_8: Encoding = of!(Unicode, "UTF-8", "UTF-8");
/// UTF-16, its byte order named by its mark.
pub const UTF_16: Encoding = of!(Unicode, "UTF-16", "UTF-16");
/// UTF-32, its byte order named by its mark.
pub const UTF_32: Encoding = of!(Unicode, "UTF-32", "UTF-32");
/// ISO 8859-1, whose every byte is the character of its value: the set a
/// file no other reads is read in, so that a save writes the same bytes
/// back (the coordinator's ruling of 2026-12-28 on the review's finding 1).
pub const ISO_8859_1: Encoding = of!(WesternEuropean, "ISO-8859-1", "ISO-8859-1");
/// Western Europe's legacy set of Windows.
pub const WINDOWS_1252: Encoding = of!(WesternEuropean, "WINDOWS-1252", "Windows-1252");
/// The Chinese national standard that maps every code point.
const GB18030: Encoding = of!(ChineseSimplified, "GB18030", "GB18030");

/// Every encoding a document can be read in or saved in: GtkSourceView
/// 5.16's own (`gtksourceencoding.c`), less the four the module names, by
/// region and then as GtkSourceView lists them. The program orders them
/// for the person.
pub const OFFERED: [Encoding; 58] = [
    UTF_8,
    UTF_16,
    of!(Unicode, "UTF-16BE", "UTF-16BE"),
    of!(Unicode, "UTF-16LE", "UTF-16LE"),
    UTF_32,
    ISO_8859_1,
    of!(WesternEuropean, "ISO-8859-15", "ISO-8859-15"),
    of!(WesternEuropean, "IBM850", "IBM850"),
    WINDOWS_1252,
    of!(CentralEuropean, "ISO-8859-2", "ISO-8859-2"),
    of!(CentralEuropean, "IBM852", "IBM852"),
    of!(CentralEuropean, "WINDOWS-1250", "Windows-1250"),
    of!(MalteseAndEsperanto, "ISO-8859-3", "ISO-8859-3"),
    of!(Baltic, "ISO-8859-4", "ISO-8859-4"),
    of!(Baltic, "ISO-8859-13", "ISO-8859-13"),
    of!(Baltic, "WINDOWS-1257", "Windows-1257"),
    of!(Nordic, "ISO-8859-10", "ISO-8859-10"),
    of!(CelticLanguages, "ISO-8859-14", "ISO-8859-14"),
    of!(SouthEasternEuropean, "ISO-8859-16", "ISO-8859-16"),
    of!(Cyrillic, "ISO-8859-5", "ISO-8859-5"),
    of!(Cyrillic, "IBM855", "IBM855"),
    of!(Cyrillic, "ISO-IR-111", "ISO-IR-111"),
    of!(Cyrillic, "WINDOWS-1251", "Windows-1251"),
    of!(Russian, "KOI8-R", "KOI8-R"),
    of!(Russian, "CP866", "IBM866"),
    of!(Ukrainian, "KOI8U", "KOI8-U"),
    of!(Greek, "ISO-8859-7", "ISO-8859-7"),
    of!(Greek, "WINDOWS-1253", "Windows-1253"),
    of!(Turkish, "ISO-8859-9", "ISO-8859-9"),
    of!(Turkish, "IBM857", "IBM857"),
    of!(Turkish, "WINDOWS-1254", "Windows-1254"),
    of!(Hebrew, "IBM862", "IBM862"),
    of!(Hebrew, "WINDOWS-1255", "Windows-1255"),
    of!(HebrewVisual, "ISO-8859-8", "ISO-8859-8"),
    of!(Arabic, "ISO-8859-6", "ISO-8859-6"),
    of!(Arabic, "IBM864", "IBM864"),
    of!(Arabic, "WINDOWS-1256", "Windows-1256"),
    of!(Armenian, "ARMSCII-8", "ARMSCII-8"),
    of!(Georgian, "GEORGIAN-ACADEMY", "Georgian-Academy"),
    of!(Thai, "TIS-620", "TIS-620"),
    of!(Vietnamese, "TCVN", "TCVN 5712"),
    of!(Vietnamese, "VISCII", "VISCII"),
    of!(Vietnamese, "WINDOWS-1258", "Windows-1258"),
    of!(Japanese, "EUC-JP", "EUC-JP"),
    of!(Japanese, "EUC-JP-MS", "eucJP-ms"),
    of!(Japanese, "CP932", "Windows-31J"),
    of!(Japanese, "ISO-2022-JP", "ISO-2022-JP"),
    of!(Japanese, "SHIFT_JIS", "Shift_JIS"),
    GB18030,
    of!(ChineseSimplified, "GB2312", "GB2312"),
    of!(ChineseSimplified, "GBK", "GBK"),
    of!(ChineseTraditional, "BIG5", "Big5"),
    of!(ChineseTraditional, "BIG5-HKSCS", "Big5-HKSCS"),
    of!(ChineseTraditional, "EUC-TW", "EUC-TW"),
    of!(Korean, "EUC-KR", "EUC-KR"),
    of!(Korean, "ISO-2022-KR", "ISO-2022-KR"),
    of!(Korean, "JOHAB", "Johab"),
    of!(Korean, "UHC", "Windows-949"),
];

/// The offered encoding named `charset`, its case ignored: the one way a
/// character set read, chosen or kept is taken back to its encoding.
#[must_use]
pub fn find(charset: &str) -> Option<Encoding> {
    OFFERED
        .into_iter()
        .find(|encoding| encoding.charset.eq_ignore_ascii_case(charset))
}

/// The legacy set texts of the person's language were written in before
/// Unicode, for `locale` as POSIX writes one (`de_DE.UTF-8`, `sr_RS@latin`,
/// `zh_TW`): the ANSI code page Windows gives the locale (its
/// `LOCALE_IDEFAULTANSICODEPAGE`), where most such files were written, as
/// GtkSourceView names it. Windows-1252 for every language Windows gives
/// none (those written in Unicode alone, Hindi or Georgian say) and for a
/// locale not read: the commonest legacy set of all. Thai's code page 874
/// is TIS-620 with eight more characters, which GtkSourceView does not
/// list: TIS-620 is read.
#[must_use]
pub fn legacy(locale: &str) -> Encoding {
    let (name, modifier) = locale.split_once('@').unwrap_or((locale, ""));
    let name = name.split_once('.').map_or(name, |(name, _)| name);
    let (language, territory) = name.split_once('_').unwrap_or((name, ""));
    let charset = match language {
        "sr" if modifier == "latin" => "WINDOWS-1250",
        "bs" | "cs" | "hr" | "hu" | "pl" | "ro" | "sk" | "sl" | "sq" => "WINDOWS-1250",
        "ba" | "be" | "bg" | "kk" | "ky" | "mk" | "mn" | "ru" | "sah" | "sr" | "tg" | "tt"
        | "uk" => "WINDOWS-1251",
        "el" => "WINDOWS-1253",
        "az" | "tr" | "uz" => "WINDOWS-1254",
        "he" | "yi" => "WINDOWS-1255",
        "ar" | "fa" | "ps" | "ug" | "ur" => "WINDOWS-1256",
        "et" | "lt" | "lv" => "WINDOWS-1257",
        "vi" => "WINDOWS-1258",
        "th" => "TIS-620",
        "ja" => "CP932",
        "ko" => "UHC",
        "zh" if matches!(territory, "TW" | "HK" | "MO") => "BIG5",
        "zh" => "GBK",
        _ => return WINDOWS_1252,
    };
    find(charset).unwrap_or(WINDOWS_1252)
}

/// What the first bytes of a file say of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffed {
    /// A byte order mark of the Unicode encoding it names: text, read in
    /// that encoding.
    Marked(Encoding),
    /// The magic number of gzip, whose content GtkSourceView's loader
    /// unpacks and reads: judged once unpacked.
    Compressed,
    /// Bytes of no mark, that may be text.
    Unmarked,
    /// Not text: a NUL byte among the first [`HEAD`], without a mark of
    /// UTF-16 or UTF-32, whose text holds NULs.
    NotText,
}

/// The magic number gzip writes first (RFC 1952, section 2.3.1).
const GZIP: [u8; 2] = [0x1f, 0x8b];

/// What `head`, a file's first bytes, says of the file: only its first
/// [`HEAD`] are read. A byte order mark of UTF-32 is told before UTF-16's,
/// whose little-endian mark begins it (Unicode 16.0, section 23.8).
#[must_use]
pub fn sniff(head: &[u8]) -> Sniffed {
    let head = head.get(..HEAD).unwrap_or(head);
    let marks: [(&[u8], Encoding); 5] = [
        (&[0xef, 0xbb, 0xbf], UTF_8),
        (&[0x00, 0x00, 0xfe, 0xff], UTF_32),
        (&[0xff, 0xfe, 0x00, 0x00], UTF_32),
        (&[0xfe, 0xff], UTF_16),
        (&[0xff, 0xfe], UTF_16),
    ];
    if let Some((_, encoding)) = marks.iter().find(|(mark, _)| head.starts_with(mark)) {
        return Sniffed::Marked(*encoding);
    }
    if head.starts_with(&GZIP) {
        Sniffed::Compressed
    } else if head.contains(&0) {
        Sniffed::NotText
    } else {
        Sniffed::Unmarked
    }
}

/// How a file of bytes is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// By GtkSourceView's loader, which reads UTF-8 -- with its mark, kept
    /// as the text's first character -- and unpacks gzip.
    Loader,
    /// Converted from the encoding: a mark's Unicode encoding, or the
    /// legacy set of the person's language. Where the encoding does not
    /// read every byte, the file is read as [`after`] says.
    Converted(Encoding),
    /// As UTF-8, each byte that is no UTF-8 shown as its code: a file whose
    /// mark names an encoding that does not read it. The page says so, and
    /// a save, which writes the codes in the bytes' place, asks first.
    Shown,
}

/// The step of the reading order ([`reading`], [`after`]) that chose how a
/// file is read: what the page says of the read, which it reads here and
/// never guesses from the encoding's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// A byte order mark named the encoding.
    ByteOrderMark,
    /// The file has no mark, and all of it is UTF-8.
    Utf8,
    /// The file is gzip's, which GtkSourceView's loader unpacks and reads
    /// in the encoding it finds among its own candidates.
    Unpacked,
    /// The file has no mark and is not UTF-8: the legacy set of the
    /// person's language, in which every byte or most are a character, so
    /// that it may read a file written in another set without a fault.
    Legacy,
    /// No set before it read every byte: ISO 8859-1, the last resort.
    LastResort,
    /// Bytes no encoding tried reads, shown as their codes.
    Codes,
}

/// How a file is read, and the step of the reading order that chose it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    /// How the file is read.
    pub reading: Reading,
    /// The step that chose it.
    pub step: Step,
}

/// The choice of `reading` made by `step`.
const fn chosen(reading: Reading, step: Step) -> Choice {
    Choice { reading, step }
}

/// How a file whose first bytes are `sniffed`, and whose bytes are UTF-8
/// throughout where `utf8`, is read, and the step that chose it; `legacy`
/// is the legacy set of the person's language ([`legacy`]). `None` for a
/// file that is not text.
#[must_use]
pub fn reading(sniffed: Sniffed, utf8: bool, legacy: Encoding) -> Option<Choice> {
    Some(match sniffed {
        Sniffed::NotText => return None,
        Sniffed::Compressed => chosen(Reading::Loader, Step::Unpacked),
        Sniffed::Marked(UTF_8) if utf8 => chosen(Reading::Loader, Step::ByteOrderMark),
        Sniffed::Unmarked if utf8 => chosen(Reading::Loader, Step::Utf8),
        Sniffed::Marked(UTF_8) => chosen(Reading::Shown, Step::Codes),
        Sniffed::Marked(encoding) => chosen(Reading::Converted(encoding), Step::ByteOrderMark),
        Sniffed::Unmarked => chosen(Reading::Converted(legacy), Step::Legacy),
    })
}

/// How a file whose first bytes are `sniffed` is read where the encoding
/// [`reading`] converts it from does not read every byte, and the step
/// that chose it: an unmarked file in [`ISO_8859_1`], which reads any byte
/// and writes it back as it was, the last resort; one whose mark names its
/// encoding with its bytes shown ([`Reading::Shown`]), for the mark says
/// that set and no other.
#[must_use]
pub fn after(sniffed: Sniffed) -> Choice {
    match sniffed {
        Sniffed::Unmarked => chosen(Reading::Converted(ISO_8859_1), Step::LastResort),
        Sniffed::Marked(_) | Sniffed::Compressed | Sniffed::NotText => {
            chosen(Reading::Shown, Step::Codes)
        }
    }
}

/// `bytes` read as UTF-8, each byte that is no UTF-8 and each NUL written
/// as a backslash and its code in two upper-case hexadecimal digits, `\89`
/// and `\00`: GtkSourceView's own way of showing a byte its loader could
/// not read (`gtksourcebufferoutputstream.c`, whose check stops at a NUL as
/// `g_utf8_validate` does), so that the text of [`Reading::Shown`] looks as
/// a fallback of the loader looks, and GTK's text buffer, which takes no
/// NUL, takes it.
#[must_use]
pub fn escaped(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(&nul_escaped(chunk.valid()).unwrap_or_else(|| chunk.valid().to_owned()));
        for byte in chunk.invalid() {
            // Writing into a string cannot fail.
            let _ = write!(text, "\\{byte:02X}");
        }
    }
    text
}

/// `text` with each NUL written as [`escaped`] writes it, `\00`, where it
/// holds one; `None` where it holds none. Text converted from an encoding
/// that writes NUL as a byte of its own is so shown, as GtkSourceView's
/// loader shows it.
#[must_use]
pub fn nul_escaped(text: &str) -> Option<String> {
    text.contains('\0').then(|| text.replace('\0', "\\00"))
}

/// The bytes [`escaped`] writes of `bytes`, counted before any is written
/// and no further than `most`: `Err` with the count that first passed it
/// -- a byte that is no UTF-8 and a NUL are written in three --, so that a
/// text past a bound is refused before it is built (the desktop's rule
/// R12.7).
///
/// # Errors
///
/// The count that first passed `most`.
pub fn escaped_length(bytes: &[u8], most: u64) -> Result<u64, u64> {
    let widths = bytes.utf8_chunks().flat_map(|chunk| {
        let valid = chunk
            .valid()
            .bytes()
            .map(|byte| if byte == 0 { 3 } else { 1 });
        valid.chain(chunk.invalid().iter().map(|_| 3))
    });
    counted(widths, most)
}

/// The bytes [`nul_escaped`] writes of `text`, or `text` holds where it
/// holds no NUL, counted as [`escaped_length`] counts.
///
/// # Errors
///
/// The count that first passed `most`.
pub fn nul_escaped_length(text: &str, most: u64) -> Result<u64, u64> {
    counted(text.bytes().map(|byte| if byte == 0 { 3 } else { 1 }), most)
}

/// The bytes [`latin1`] writes of `bytes`, counted as [`escaped_length`]
/// counts: a byte past ASCII is a character of two.
///
/// # Errors
///
/// The count that first passed `most`.
pub fn latin1_length(bytes: &[u8], most: u64) -> Result<u64, u64> {
    counted(
        bytes.iter().map(|byte| if byte.is_ascii() { 1 } else { 2 }),
        most,
    )
}

/// The sum of `widths`, added one by one no further than `most`: `Err`
/// with the sum that first passed it.
fn counted(widths: impl Iterator<Item = u64>, most: u64) -> Result<u64, u64> {
    let mut sum = 0_u64;
    for width in widths {
        sum = sum.saturating_add(width);
        if sum > most {
            return Err(sum);
        }
    }
    Ok(sum)
}

/// `bytes` read in ISO 8859-1, each byte the character of its value, as
/// iconv reads them: no byte is refused.
#[must_use]
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

/// Bytes checked, part after part, for being UTF-8 throughout: a file
/// read in slices, of which none need hold whole characters.
#[derive(Debug, Clone, Default)]
pub struct Utf8Check {
    /// The bytes of a character the last part began and did not end.
    pending: Vec<u8>,
    /// Whether a byte that is no UTF-8 was met.
    broken: bool,
}

impl Utf8Check {
    /// A check of no bytes yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks the next part of the bytes.
    pub fn feed(&mut self, part: &[u8]) {
        if self.broken {
            return;
        }
        let mut joined;
        let bytes = if self.pending.is_empty() {
            part
        } else {
            joined = std::mem::take(&mut self.pending);
            joined.extend_from_slice(part);
            joined.as_slice()
        };
        if let Err(error) = std::str::from_utf8(bytes) {
            match error.error_len() {
                // A character the part cut short: kept for the next.
                None => self.pending = bytes[error.valid_up_to()..].to_vec(),
                Some(_) => self.broken = true,
            }
        }
    }

    /// Whether every byte fed so far is UTF-8, a character the last part
    /// cut short not yet judged.
    #[must_use]
    pub fn holds(&self) -> bool {
        !self.broken
    }

    /// Whether every byte fed is UTF-8, no character left unended.
    #[must_use]
    pub fn finish(self) -> bool {
        !self.broken && self.pending.is_empty()
    }
}

/// What an offered single-byte encoding holds, byte by byte (`tables`).
#[derive(Debug, Clone, Copy)]
struct Table {
    /// Its character set, as [`Encoding::charset`].
    charset: &'static str,
    /// The bytes below 0x80 it reads as other than ASCII, each with its
    /// character.
    low: &'static [(u8, u16)],
    /// The characters iconv writes in it as a letter and its marks, which
    /// no single byte reads as.
    composed: &'static [u16],
    /// The characters of the bytes 0x80 to 0xFF, `tables::NONE` for a byte
    /// it reads as none.
    high: [u16; 128],
}

impl Table {
    /// Whether a byte of the encoding is `character`.
    fn holds(&self, character: char) -> bool {
        let Ok(code) = u16::try_from(u32::from(character)) else {
            return false;
        };
        let ascii = code < 0x80 && !self.low.iter().any(|(byte, _)| u16::from(*byte) == code);
        ascii
            || self.low.iter().any(|(_, held)| *held == code)
            || (code != tables::NONE && self.high.contains(&code))
            || self.composed.contains(&code)
    }
}

/// Whether `encoding` holds `character`, as its converter writes it: every
/// character for one of Unicode and GB18030, its bytes' for an offered
/// single-byte set; `None` for one the model has no table of -- the sets
/// of many bytes a character, TCVN 5712 and Windows-1258, in which iconv
/// writes a letter as a base and a combining mark --, which only their
/// converter judges.
#[must_use]
pub fn holds(encoding: &Encoding, character: char) -> Option<bool> {
    if encoding.holds_every_character() {
        return Some(true);
    }
    table(encoding).map(|table| table.holds(character))
}

/// The table of `encoding`, where it is an offered single-byte set.
fn table(encoding: &Encoding) -> Option<&'static Table> {
    tables::TABLES
        .iter()
        .find(|table| table.charset == encoding.charset)
}

/// How many characters of `text` `encoding` cannot hold ([`unencodable`],
/// as [`holds`] judges); `None` where the model does not judge the
/// encoding.
#[must_use]
pub fn unencodable_in(text: &str, encoding: &Encoding) -> Option<usize> {
    if encoding.holds_every_character() {
        return Some(0);
    }
    let table = table(encoding)?;
    Some(unencodable(text, |character| table.holds(character)))
}

/// How many characters of `text` an encoding cannot hold, where `holds`
/// says whether it holds a character: each character asked once, however
/// often the text has it, ASCII's too -- VISCII and TCVN 5712 put
/// Vietnamese letters on control codes, IBM864 an Arabic percent sign on
/// `%`.
#[must_use]
pub fn unencodable(text: &str, mut holds: impl FnMut(char) -> bool) -> usize {
    let mut asked: BTreeMap<char, bool> = BTreeMap::new();
    text.chars()
        .filter(|character| !*asked.entry(*character).or_insert_with(|| holds(*character)))
        .count()
}

#[cfg(test)]
mod tests {
    use super::{OFFERED, Region, UTF_8, Utf8Check, find, legacy};

    #[test]
    fn every_offered_encoding_is_found_by_its_name_in_any_case() {
        for encoding in OFFERED {
            assert_eq!(find(&encoding.charset.to_lowercase()), Some(encoding));
        }
        assert_eq!(find("UTF-7"), None);
        assert_eq!(find("KOI8R"), None);
    }

    #[test]
    fn a_locale_s_modifier_and_character_set_are_read_past() {
        assert_eq!(legacy("sr_RS.UTF-8@latin").charset, "WINDOWS-1250");
        assert_eq!(legacy("sr_RS.UTF-8").charset, "WINDOWS-1251");
        assert_eq!(legacy("zh_HK.UTF-8").charset, "BIG5");
        assert_eq!(legacy("").charset, "WINDOWS-1252");
        assert_eq!(legacy("C.UTF-8").region, Region::WesternEuropean);
    }

    #[test]
    fn a_check_fed_nothing_is_utf8_and_a_broken_one_stays_broken() {
        assert!(Utf8Check::new().finish());
        let mut check = Utf8Check::new();
        check.feed(&[0xff]);
        check.feed(b"plain");
        assert!(!check.finish());
        assert!(UTF_8.holds_every_character());
    }
}
