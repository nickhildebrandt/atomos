// SPDX-License-Identifier: Apache-2.0

//! The reference rates as the ECB publishes them, and the one reader of
//! its document, [`read`]: the euro foreign exchange reference rates of one
//! day, `eurofxref-daily.xml`, a GESMES envelope (the ECB's vocabulary of
//! 2002-08-01) around one cube of the day's date holding a cube for each
//! currency with its rate.
//!
//! A rate is how many of a currency one euro buys, written by the ECB as a
//! decimal of up to five significant figures (`1.0695`, `19709.66`); it is
//! kept and answered as the decimal written, exactly, never through a
//! binary floating-point number, so that a conversion a caller makes with
//! it is the ECB's to the last digit (decision 0369).
//!
//! The document comes from the network, so the reader is bounded before
//! it is anything else ([`BOUNDS`], atomos's one XML reader under them),
//! and takes exactly the form the ECB writes: the envelope in the GESMES
//! namespace, the cubes in the ECB's, one dated cube, its date a day of the
//! calendar written `YYYY-MM-DD`, and its currencies. A currency passes by
//! its form -- three capital letters, as ISO 4217 writes a code -- never by
//! a list, so that a currency the ECB adds costs nothing; the euro, which
//! every rate is of, is no currency of the list, and none is given twice.
//! What else the envelope holds -- its subject and sender -- is passed
//! over. Every refusal names its place in the document, by its line and
//! column.

use std::fmt;

use atomos_text_location::Location;
use atomos_xml::{Bounds, Spaces};
use jiff::civil::Date;

/// The most bytes the ECB's document may have: it has some 1,500.
pub const LARGEST: usize = 64 * 1024;

/// The most currencies a day's rates may give: the ECB gives 29, and gave
/// 41 at the most.
pub const MOST: usize = 64;

/// The most significant digits a rate may be written with: a rate is held
/// as a whole number of digits under `u64`'s 19.
pub const DIGITS: usize = 18;

/// What the ECB's document may make its reader hold.
pub const BOUNDS: Bounds = Bounds {
    bytes: LARGEST,
    depth: 8,
    elements: 256,
    attributes: 8,
    declarations: 8,
    text: 1024,
    namespaces: 8,
    definitions: 0,
};

/// The namespace of the envelope, GESMES/TS's.
pub const GESMES: &str = "http://www.gesmes.org/xml/2002-08-01";

/// The namespace of the cubes, the ECB's vocabulary of the reference
/// rates.
pub const EUROFXREF: &str = "http://www.ecb.int/vocabulary/2002-08-01/eurofxref";

/// The namespace an element is in, of those the reader tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Space {
    /// [`GESMES`].
    Gesmes,
    /// [`EUROFXREF`].
    Eurofxref,
    /// Any other, or none.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(namespace) if namespace == GESMES.as_bytes() => Self::Gesmes,
            Some(namespace) if namespace == EUROFXREF.as_bytes() => Self::Eurofxref,
            _ => Self::Other,
        }
    }
}

/// An element of the ECB's document.
type Element = atomos_xml::Element<Space>;

/// A currency, by its code: three capital letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Currency([u8; 3]);

impl Currency {
    /// The euro, which every rate is of.
    pub const EURO: Self = Self(*b"EUR");

    /// The currency `code` names, where it is three capital letters.
    #[must_use]
    pub fn of(code: &str) -> Option<Self> {
        let code: [u8; 3] = code.as_bytes().try_into().ok()?;
        code.iter()
            .all(u8::is_ascii_uppercase)
            .then_some(Self(code))
    }

    /// Its code.
    #[must_use]
    pub fn code(&self) -> &str {
        // Three capital letters, as [`Currency::of`] alone makes one.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

/// A rate: how many of a currency one euro buys, a positive decimal held
/// exactly as written -- its digits as a whole number and how many of them
/// follow the point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rate {
    digits: u64,
    scale: u8,
}

impl Rate {
    /// The rate `text` writes: digits, a point and digits after it where it
    /// has any, at most [`DIGITS`] of them, no leading zero but the one
    /// before the point, and more than nothing.
    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let written = whole.len() + fraction.len();
        if whole.is_empty()
            || (text.contains('.') && fraction.is_empty())
            || written > DIGITS
            || (whole.len() > 1 && whole.starts_with('0'))
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        let digits = whole
            .bytes()
            .chain(fraction.bytes())
            .fold(0_u64, |digits, byte| digits * 10 + u64::from(byte - b'0'));
        (digits > 0).then_some(Self {
            digits,
            scale: u8::try_from(fraction.len()).ok()?,
        })
    }

    /// Its digits, as a whole number: `10695` of `1.0695`.
    #[must_use]
    pub fn digits(self) -> u64 {
        self.digits
    }

    /// How many of its digits follow the point: `4` of `1.0695`.
    #[must_use]
    pub fn scale(self) -> u8 {
        self.scale
    }
}

/// The rate as written: its digits, the point before the last
/// [`Rate::scale`] of them.
impl fmt::Display for Rate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scale = usize::from(self.scale);
        let digits = format!("{:0>width$}", self.digits, width = scale + 1);
        let (whole, fraction) = digits.split_at(digits.len() - scale);
        if fraction.is_empty() {
            formatter.write_str(whole)
        } else {
            write!(formatter, "{whole}.{fraction}")
        }
    }
}

/// The reference rates of one day: its date, and each currency's rate, in
/// the order the ECB gives them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rates {
    /// The day they are of.
    pub date: Date,
    /// Each currency's rate.
    pub rates: Vec<(Currency, Rate)>,
}

atomos_error::error! {
    /// Why the ECB's document is no day's reference rates, and where in it:
    /// the place the reader stood when it refused it.
    #[error("the reference rates' document, at {at}")]
    #[derive(Debug)]
    pub struct Malformed {
        /// Where.
        pub at: Location,
        /// What was refused.
        #[source]
        pub why: Refusal,
    }
}

impl From<atomos_xml::Error> for Malformed {
    fn from(error: atomos_xml::Error) -> Self {
        Self {
            at: error.at,
            why: Refusal::Document(error.why),
        }
    }
}

atomos_error::error! {
    /// What the reader refused: what the XML reader refuses, or a document of
    /// another form than the ECB's.
    #[derive(Debug)]
    pub enum Refusal {
        /// What atomos's XML reader refuses, within [`BOUNDS`]: no well-formed
        /// XML, or well-formed XML it does not read.
        #[error(transparent)]
        Document(atomos_xml::Refused),
        /// Its root is no envelope of GESMES's.
        #[error("its root is no GESMES envelope")]
        Envelope,
        /// The envelope holds no cube of the ECB's, or more than one.
        #[error("the envelope holds {0} cubes of the ECB's, where it holds one")]
        Cubes(usize),
        /// The cube holds no dated cube, or more than one.
        #[error("the cube holds {0} dated cubes, where it holds one")]
        Days(usize),
        /// The dated cube's `time` is missing.
        #[error("the day's cube has no time")]
        Undated,
        /// The dated cube's `time` is no day of the calendar written
        /// `YYYY-MM-DD`.
        #[error("the day's time {0:?} is no day written YYYY-MM-DD")]
        Date(String),
        /// A cube in the day's is no currency's.
        #[error("the day's cube holds an element {0:?}, where it holds a currency's cubes")]
        Element(String),
        /// A currency's cube has no `currency` or no `rate`.
        #[error("a currency's cube has no {0}")]
        Missing(&'static str),
        /// A currency's code is not three capital letters.
        #[error("{0:?} is no currency's code of three capital letters")]
        Currency(String),
        /// The euro is given a rate, where every rate is of it.
        #[error("the euro is given a rate, where every rate is one of the euro")]
        Euro,
        /// A currency is given twice.
        #[error("{0} is given twice")]
        Twice(Currency),
        /// A rate is no positive decimal of at most [`DIGITS`] digits.
        #[error("{0:?} is no positive decimal of at most 18 digits")]
        Rate(String),
        /// The day gives no currency, or more than [`MOST`].
        #[error("the day gives {0} currencies, where it gives 1 to 64")]
        Count(usize),
    }
}

/// The day's reference rates `input` -- the ECB's `eurofxref-daily.xml` --
/// gives.
///
/// # Errors
///
/// [`Malformed`], where it is no document the reader takes or of another
/// form than the ECB's, at the place it was refused.
pub fn read(input: &[u8]) -> Result<Rates, Malformed> {
    let envelope: Element = atomos_xml::read(input, &BOUNDS)?;
    let refused = |element: &Element, why: Refusal| Malformed {
        at: element.at,
        why,
    };
    if !envelope.is(Space::Gesmes, "Envelope") {
        return Err(refused(&envelope, Refusal::Envelope));
    }
    let cube = only(&envelope, Refusal::Cubes)?;
    let day = only(cube, Refusal::Days)?;
    let time = day
        .attribute("time")
        .ok_or_else(|| refused(day, Refusal::Undated))?;
    let date = date(time).ok_or_else(|| refused(day, Refusal::Date(time.to_owned())))?;
    let mut rates: Vec<(Currency, Rate)> = Vec::new();
    for child in &day.children {
        if !child.is(Space::Eurofxref, "Cube") {
            return Err(refused(child, Refusal::Element(child.name.clone())));
        }
        let code = child
            .attribute("currency")
            .ok_or_else(|| refused(child, Refusal::Missing("currency")))?;
        let written = child
            .attribute("rate")
            .ok_or_else(|| refused(child, Refusal::Missing("rate")))?;
        let currency =
            Currency::of(code).ok_or_else(|| refused(child, Refusal::Currency(code.to_owned())))?;
        if currency == Currency::EURO {
            return Err(refused(child, Refusal::Euro));
        }
        if rates.iter().any(|(given, _)| *given == currency) {
            return Err(refused(child, Refusal::Twice(currency)));
        }
        let rate =
            Rate::of(written).ok_or_else(|| refused(child, Refusal::Rate(written.to_owned())))?;
        rates.push((currency, rate));
    }
    if rates.is_empty() || rates.len() > MOST {
        return Err(refused(day, Refusal::Count(rates.len())));
    }
    Ok(Rates { date, rates })
}

/// The one cube of the ECB's in `parent`, or the refusal `refusal` makes of
/// the count where there is none or more than one.
fn only(parent: &Element, refusal: fn(usize) -> Refusal) -> Result<&Element, Malformed> {
    let mut cubes = parent.all(Space::Eurofxref, "Cube");
    match (cubes.next(), cubes.next()) {
        (Some(cube), None) => Ok(cube),
        _ => Err(Malformed {
            at: parent.at,
            why: refusal(parent.all(Space::Eurofxref, "Cube").count()),
        }),
    }
}

/// The day `text` writes as `YYYY-MM-DD`.
#[must_use]
pub fn date(text: &str) -> Option<Date> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i16> {
        let part = text.get(range)?;
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let year = number(0..4)?;
    let month = i8::try_from(number(5..7)?).ok()?;
    let day = i8::try_from(number(8..10)?).ok()?;
    Date::new(year, month, day).ok()
}

#[cfg(test)]
mod tests {
    use atomos_xml::Spaces;
    use jiff::civil::date;
    use proptest::prelude::*;

    use super::{
        Currency, DIGITS, EUROFXREF, GESMES, LARGEST, MOST, Malformed, Rate, Refusal, Space, read,
    };

    /// The ECB's document of 24 December 2026, as fetched.
    fn fetched() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ecb/eurofxref-daily-2026-12-24.xml"
        ))
        .expect("the fixture")
    }

    /// A document of the ECB's form of the day `time`, holding `cubes`.
    fn document(time: &str, cubes: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<gesmes:Envelope \
             xmlns:gesmes=\"{GESMES}\" xmlns=\"{EUROFXREF}\">\n<gesmes:subject>Reference \
             rates</gesmes:subject>\n<Cube>\n<Cube time='{time}'>\n{cubes}\n</Cube>\n</Cube>\n\
             </gesmes:Envelope>"
        )
    }

    /// What `input` is refused for, and at which line and column.
    fn refusal(input: &str) -> (String, (u64, u64)) {
        match read(input.as_bytes()) {
            Err(Malformed { at, why }) => (why.to_string(), (at.line(), at.column())),
            other => panic!("refused, not {other:?}"),
        }
    }

    /// Verifies: REQ-RATES-5, REQ-RATES-6. Technique: scenario, the ECB's
    /// own document as fetched. Oracle: reference, the values the document
    /// writes, copied here by hand.
    #[test]
    fn the_ecb_s_document_gives_its_day_and_every_currency_s_rate_as_written() {
        let rates =
            read(&fetched()).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(rates.date, date(2026, 12, 24));
        let written: Vec<(String, String)> = rates
            .rates
            .iter()
            .map(|(currency, rate)| (currency.to_string(), rate.to_string()))
            .collect();
        let expected = [
            ("USD", "1.0695"),
            ("JPY", "173.21"),
            ("CZK", "24.493"),
            ("DKK", "7.4748"),
            ("GBP", "0.83718"),
            ("HUF", "365.58"),
            ("PLN", "4.4243"),
            ("RON", "5.3489"),
            ("SEK", "11.2380"),
            ("CHF", "0.9249"),
            ("ISK", "135.80"),
            ("NOK", "10.6640"),
            ("TRY", "55.1905"),
            ("AUD", "1.6412"),
            ("BRL", "6.0418"),
            ("CAD", "1.5362"),
            ("CNY", "7.1433"),
            ("HKD", "8.3825"),
            ("IDR", "19709.66"),
            ("ILS", "3.5323"),
            ("INR", "99.3505"),
            ("KRW", "1427.52"),
            ("MXN", "21.3220"),
            ("MYR", "4.4481"),
            ("NZD", "1.9855"),
            ("PHP", "68.560"),
            ("SGD", "1.3894"),
            ("THB", "36.267"),
            ("ZAR", "18.9841"),
        ];
        assert_eq!(
            written,
            expected
                .iter()
                .map(|(currency, rate)| ((*currency).to_owned(), (*rate).to_owned()))
                .collect::<Vec<_>>()
        );
        let (_, usd) = rates.rates[0];
        assert_eq!((usd.digits(), usd.scale()), (10_695, 4));
    }

    /// Verifies: REQ-RATES-5. Technique: partition, each form the reader
    /// refuses, each at its element's place. Oracle: specification, the
    /// ECB's document's form.
    #[test]
    fn a_document_of_another_form_is_refused_at_the_element_that_departs() {
        let usd = "<Cube currency='USD' rate='1.0695'/>";
        for (input, why, at) in [
            (
                format!("<Envelope xmlns=\"{GESMES}\"/>").replace("Envelope", "Other"),
                Refusal::Envelope,
                (1, 1),
            ),
            (
                format!("<e:Envelope xmlns:e=\"{GESMES}\"/>"),
                Refusal::Cubes(0),
                (1, 1),
            ),
            (
                format!(
                    "<e:Envelope xmlns:e=\"{GESMES}\" xmlns=\"{EUROFXREF}\"><Cube/><Cube/>\
                     </e:Envelope>"
                ),
                Refusal::Cubes(2),
                (1, 1),
            ),
            (
                format!(
                    "<e:Envelope xmlns:e=\"{GESMES}\" xmlns=\"{EUROFXREF}\"><Cube/></e:Envelope>"
                ),
                Refusal::Days(0),
                (1, 119),
            ),
            (
                document("2026-12-24", usd).replace(" time='2026-12-24'", ""),
                Refusal::Undated,
                (5, 1),
            ),
            (
                document("2026-12-32", usd),
                Refusal::Date("2026-12-32".to_owned()),
                (5, 1),
            ),
            (
                document("2026-2-24", usd),
                Refusal::Date("2026-2-24".to_owned()),
                (5, 1),
            ),
            (
                document("2026/12/24", usd),
                Refusal::Date("2026/12/24".to_owned()),
                (5, 1),
            ),
            (
                document("+026-12-24", usd),
                Refusal::Date("+026-12-24".to_owned()),
                (5, 1),
            ),
            (
                document("2026-12-24", "<Rate/>"),
                Refusal::Element("Rate".to_owned()),
                (6, 1),
            ),
            (
                document("2026-12-24", "<Cube rate='1'/>"),
                Refusal::Missing("currency"),
                (6, 1),
            ),
            (
                document("2026-12-24", "<Cube currency='USD'/>"),
                Refusal::Missing("rate"),
                (6, 1),
            ),
            (
                document("2026-12-24", "<Cube currency='usd' rate='1'/>"),
                Refusal::Currency("usd".to_owned()),
                (6, 1),
            ),
            (
                document("2026-12-24", "<Cube currency='EUR' rate='1'/>"),
                Refusal::Euro,
                (6, 1),
            ),
            (
                document("2026-12-24", &format!("{usd}\n{usd}")),
                Refusal::Twice(Currency::of("USD").expect("a currency")),
                (7, 1),
            ),
            (
                document("2026-12-24", "<Cube currency='USD' rate='-1'/>"),
                Refusal::Rate("-1".to_owned()),
                (6, 1),
            ),
            (document("2026-12-24", ""), Refusal::Count(0), (5, 1)),
        ] {
            assert_eq!(refusal(&input), (why.to_string(), at), "{input}");
        }
    }

    /// Verifies: REQ-RATES-5. Technique: boundary, the most currencies a
    /// day may give and one more. Oracle: specification, [`MOST`].
    #[test]
    fn a_day_gives_at_most_sixty_four_currencies() {
        let codes = |count: usize| {
            (0..count)
                .map(|index| {
                    let letter = |place: usize| {
                        char::from(b'A' + u8::try_from(place % 26).expect("a letter"))
                    };
                    format!(
                        "<Cube currency='X{}{}' rate='1'/>",
                        letter(index / 26),
                        letter(index)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(
            read(document("2026-12-24", &codes(MOST)).as_bytes())
                .expect("read")
                .rates
                .len(),
            MOST
        );
        assert_eq!(
            refusal(&document("2026-12-24", &codes(MOST + 1))).0,
            Refusal::Count(MOST + 1).to_string()
        );
    }

    /// Verifies: REQ-RATES-5. Technique: boundary, the largest document
    /// and one byte more. Oracle: specification, [`LARGEST`] through the
    /// one XML reader.
    #[test]
    fn a_document_larger_than_sixty_four_kibibytes_is_refused_by_the_reader() {
        let plain = document("2026-12-24", "<Cube currency='USD' rate='1'/>");
        let padded = |bytes: usize| format!("{plain}{}", " ".repeat(bytes - plain.len()));
        assert!(read(padded(LARGEST).as_bytes()).is_ok());
        assert!(matches!(
            read(padded(LARGEST + 1).as_bytes()),
            Err(Malformed {
                why: Refusal::Document(atomos_xml::Refused::Unread(atomos_xml::Unread::Bytes {
                    limit: LARGEST
                })),
                ..
            })
        ));
        assert_eq!(
            atomos_error::said(&read(b"<a").expect_err("refused")),
            "the reference rates' document, at line 1, column 1: a start tag is not closed \
             before the document ends"
        );
    }

    /// Verifies: REQ-RATES-6. Technique: boundary and partition, each form
    /// of a rate taken and refused. Oracle: specification, a positive
    /// decimal of at most 18 digits, written as the ECB writes one.
    #[test]
    fn a_rate_is_a_positive_decimal_of_at_most_eighteen_digits_as_written() {
        for (text, taken) in [
            ("1", Some((1, 0))),
            ("0.5", Some((5, 1))),
            ("11.2380", Some((112_380, 4))),
            ("0.000001", Some((1, 6))),
            ("123456789012345678", Some((123_456_789_012_345_678, 0))),
            ("1234567890.12345678", Some((123_456_789_012_345_678, 8))),
            ("1234567890123456789", None),
            ("0", None),
            ("0.000", None),
            ("", None),
            (".5", None),
            ("5.", None),
            ("05", None),
            ("00.5", None),
            ("1.2.3", None),
            ("1e3", None),
            ("+1", None),
            ("-1", None),
            (" 1", None),
            ("1,5", None),
            ("\u{0661}", None),
        ] {
            assert_eq!(
                Rate::of(text).map(|rate| (rate.digits(), rate.scale())),
                taken,
                "{text:?}"
            );
            if let Some(rate) = Rate::of(text) {
                assert_eq!(rate.to_string(), text);
            }
        }
        assert_eq!(DIGITS, 18);
    }

    /// Verifies: REQ-RATES-5. Technique: partition, codes taken and
    /// refused. Oracle: specification, ISO 4217's form of a code.
    #[test]
    fn a_currency_is_three_capital_letters() {
        for (code, taken) in [
            ("USD", true),
            ("XAU", true),
            ("usd", false),
            ("US", false),
            ("USDT", false),
            ("U$D", false),
            ("\u{00c4}A", false),
        ] {
            assert_eq!(Currency::of(code).is_some(), taken, "{code}");
        }
        assert_eq!(Currency::EURO.code(), "EUR");
    }

    /// Verifies: REQ-RATES-5. Technique: partition, the namespaces the
    /// reader tells apart. Oracle: specification, the ECB's namespaces.
    #[test]
    fn elements_are_told_apart_by_their_namespace_not_their_prefix() {
        assert_eq!(Space::named(Some(GESMES.as_bytes())), Space::Gesmes);
        assert_eq!(Space::named(Some(EUROFXREF.as_bytes())), Space::Eurofxref);
        assert_eq!(Space::named(Some(b"urn:other")), Space::Other);
        assert_eq!(Space::named(None), Space::Other);
        // The ECB's document with its prefixes swapped reads the same.
        let swapped = document("2026-12-24", "<Cube currency='USD' rate='1.0695'/>")
            .replace("xmlns:gesmes=", "xmlns:g=")
            .replace("gesmes:", "g:")
            .replace("xmlns=\"", "xmlns:gesmes=\"")
            .replace("<Cube", "<gesmes:Cube")
            .replace("</Cube", "</gesmes:Cube");
        assert_eq!(
            read(swapped.as_bytes()).expect("read").rates[0]
                .1
                .to_string(),
            "1.0695"
        );
    }

    /// Verifies: REQ-RATES-5. Technique: scenario, the refusal said whole.
    /// Oracle: specification, a refusal names its place by line and column.
    #[test]
    fn a_refusal_is_said_with_its_line_and_its_column() {
        let said = atomos_error::said(
            &read(document("2026-12-24", "<Cube currency='EUR' rate='1'/>").as_bytes())
                .expect_err("refused"),
        );
        assert_eq!(
            said,
            "the reference rates' document, at line 6, column 1: the euro is given a rate, where \
             every rate is one of the euro"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-RATES-5, REQ-RATES-6. Technique: property, any
        /// day and any currencies with any rates, written in the ECB's form.
        /// Oracle: round trip, the reader gives back exactly the day, the
        /// codes and the generated digits and scales, every one of them, in
        /// their order.
        #[test]
        fn any_day_written_in_the_ecb_s_form_reads_back_as_written(
            day in 0_i32..73_000,
            rates in proptest::collection::btree_map("[A-Z]{3}", (1_u64..u64::pow(10, 18), 0_u8..10), 1..=MOST),
        ) {
            let day = date(1970, 1, 1)
                .checked_add(jiff::Span::new().days(day))
                .expect("a day");
            let rates: Vec<(String, Rate)> = rates
                .into_iter()
                .filter(|(code, _)| code != "EUR")
                .map(|(code, (digits, scale))| (code, Rate { digits, scale }))
                .collect();
            prop_assume!(!rates.is_empty());
            let cubes: Vec<String> = rates
                .iter()
                .map(|(code, rate)| format!("<Cube currency='{code}' rate='{rate}'/>"))
                .collect();
            let read = read(document(&day.to_string(), &cubes.join("\n")).as_bytes())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            prop_assert_eq!(read.date, day);
            let codes: Vec<String> = read.rates.iter().map(|(currency, _)| currency.to_string()).collect();
            prop_assert_eq!(codes, rates.iter().map(|(code, _)| code.clone()).collect::<Vec<_>>());
            prop_assert_eq!(
                read.rates.iter().map(|(_, rate)| *rate).collect::<Vec<_>>(),
                rates.iter().map(|(_, rate)| *rate).collect::<Vec<_>>()
            );
        }

        /// Verifies: REQ-RATES-5. Technique: property, any bytes. Oracle:
        /// invariant, the reader answers every input with the rates or a
        /// refusal, never a panic.
        #[test]
        fn any_bytes_are_read_or_refused(input in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read(&input);
        }
    }
}
