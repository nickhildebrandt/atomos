// SPDX-License-Identifier: Apache-2.0

//! The vocabulary's forms read from a record, written into it and taken
//! out of it: the one place that knows how a property is held in each
//! standard. The operations ([`crate::edit`], [`crate::transform`],
//! [`crate::strip`]) change a record through it alone.

use super::{
    ARTIST, Altitude, Angle, CREATOR_SEPARATOR, Form, GPS_ALTITUDE, GPS_ALTITUDE_REFERENCE,
    GPS_LATITUDE, GPS_LATITUDE_REFERENCE, GPS_LONGITUDE, GPS_LONGITUDE_REFERENCE, GPS_VERSION,
    INTEROPERABILITY_INDEX, Moment, Position, Property, RATING_PERCENT, Shape, Value,
    WINDOWS_AUTHOR, WINDOWS_KEYWORDS, xmp_fraction,
};
use crate::container::{Format, Part, jpeg};
use crate::exif::{Exif, Ifd};
use crate::iptc::{self, Iim, Tag};
use crate::record::{Error, Model, Record};
use crate::tiff::Order;
use crate::xmp::{self, ArrayKind, Packet};

/// The percentages Windows writes `RatingPercent` as for the ratings 0 to
/// 5 (`System.Rating`, the Windows SDK's propkey.h: `RATING_..._SET`).
const RATING_PERCENTAGES: [u16; 6] = [0, 1, 25, 50, 75, 99];

/// The least percentage Windows reads as each rating 0 to 5
/// (`System.Rating`, propkey.h: one star 1 to 12, two 13 to 37, three 38
/// to 62, four 63 to 87, five 88 to 99).
const RATING_PERCENT_LEAST: [u32; 6] = [0, 1, 13, 38, 63, 88];

/// The GPS version EXIF 3.0 writes, 2.3.0.0 (EXIF 3.0, 4.6.6).
const GPS_VERSION_WRITTEN: [u8; 4] = [2, 3, 0, 0];

/// The forms of a moment: the EXIF entry of its date and time, with the
/// Exif directory's offset and fraction of a second beside it; IIM's date
/// and time; and the XMP properties, in the order MWG reads them.
#[derive(Debug, Clone, Copy)]
struct Times {
    /// The date and time's directory and tag.
    date: (Ifd, u16),
    /// The offset's tag, in the Exif directory.
    offset: u16,
    /// The fraction of a second's tag, in the Exif directory.
    fraction: u16,
    /// IIM's date and time, where IIM holds the moment.
    iim: Option<(Tag, Tag)>,
    /// The XMP properties.
    xmp: &'static [(&'static str, &'static str)],
}

impl Times {
    /// The forms of `property`'s moment, where it is one.
    fn of(property: Property) -> Option<Self> {
        let forms = property.forms();
        let exif: Vec<(Ifd, u16)> = forms
            .iter()
            .filter_map(|form| match form {
                Form::Exif(ifd, tag) => Some((*ifd, *tag)),
                _ => None,
            })
            .collect();
        let iim: Vec<Tag> = forms
            .iter()
            .filter_map(|form| match form {
                Form::Iim(tag) => Some(*tag),
                _ => None,
            })
            .collect();
        let xmp: &'static [(&'static str, &'static str)] = match property {
            Property::CaptureTime => &[
                (xmp::PHOTOSHOP, "DateCreated"),
                (xmp::EXIF, "DateTimeOriginal"),
            ],
            Property::DigitisedTime => {
                &[(xmp::XMP, "CreateDate"), (xmp::EXIF, "DateTimeDigitized")]
            }
            Property::ModifiedTime => &[(xmp::XMP, "ModifyDate")],
            _ => return None,
        };
        // A moment's EXIF forms are its date, its offset and its fraction,
        // in that order; its IIM forms its date and its time.
        let [date, (_, offset), (_, fraction)] = <[(Ifd, u16); 3]>::try_from(exif).ok()?;
        let iim = match iim.as_slice() {
            [date, time] => Some((*date, *time)),
            _ => None,
        };
        Some(Self {
            date,
            offset,
            fraction,
            iim,
            xmp,
        })
    }
}

/// Whether the XMP property `local` of `namespace` is a language
/// alternative (XMP Part 2, 8.4: `dc:title`, `dc:description`,
/// `dc:rights`).
fn is_alternative(namespace: &str, local: &str) -> bool {
    namespace == xmp::DC && matches!(local, "title" | "description" | "rights")
}

/// The kind of array the XMP property `local` holds several texts in:
/// `dc:creator` is ordered, the rest unordered (XMP Part 2, 8.4).
fn array_kind(local: &str) -> ArrayKind {
    if local == "creator" {
        ArrayKind::Seq
    } else {
        ArrayKind::Bag
    }
}

/// Whether EXIF defines `property` itself, so that an edit writes it into
/// EXIF where the file holds no form of it (MWG 2.0, 4.3).
fn exif_defines(property: Property) -> bool {
    matches!(
        property,
        Property::Description
            | Property::Copyright
            | Property::Creator
            | Property::CaptureTime
            | Property::Orientation
            | Property::Position
    )
}

/// `text` cut to `maximum` bytes at a character's boundary.
fn cut(text: &str, maximum: usize) -> String {
    let mut end = maximum.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// `text` with each character XML 1.0 does not hold -- a C0 control
/// character but a tab, a line feed and a carriage return, which IIM, EXIF
/// and a PNG's text hold as bytes, or U+FFFE or U+FFFF -- read as U+FFFD,
/// as a byte that breaks a stream's UTF-8 is (IIM's `texts`): a value read
/// is one every form of its property holds, its XMP form among them, so
/// that MWG's writing of it into XMP (`reconcile`) writes a packet that
/// reads.
fn xml_text(text: String) -> String {
    if text.chars().all(atomos_xml::holds) {
        return text;
    }
    text.chars()
        .map(|character| {
            if atomos_xml::holds(character) {
                character
            } else {
                char::REPLACEMENT_CHARACTER
            }
        })
        .collect()
}

/// The texts of `text` split at `separator`, each trimmed, the empty ones
/// left out.
fn split(text: &str, separator: char) -> Vec<String> {
    text.split(separator)
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Record {
    /// The value of `property`, read across its forms as MWG 2.0 section 4
    /// reads them: EXIF first, then IPTC-IIM where no digest says the IIM
    /// was written with the XMP, then XMP, then IIM in any case, then the
    /// rest. A property that cannot be shown as one value -- the people
    /// shown, the history, a maker note, thumbnails -- reads as how many
    /// forms of it the file holds; serial numbers and identifiers read as
    /// every one of them.
    #[must_use]
    pub fn value(&self, property: Property) -> Option<Value> {
        let shape = property.shape();
        match shape {
            Shape::Present => {
                let count = property
                    .forms()
                    .iter()
                    .filter(|form| self.holds(**form))
                    .count();
                (count > 0).then_some(Value::Present(count))
            }
            Shape::Moment => self.moment(property).map(Value::Moment),
            Shape::Position => self.position().map(Value::Position),
            _ if matches!(property, Property::SerialNumbers | Property::Identifiers) => {
                let mut texts: Vec<String> = Vec::new();
                for form in property.forms() {
                    for text in self.texts_of(*form).unwrap_or_default() {
                        if !texts.contains(&text) {
                            texts.push(text);
                        }
                    }
                }
                (!texts.is_empty()).then_some(Value::Texts(texts))
            }
            _ => self
                .reading_order(property)
                .into_iter()
                .find_map(|form| self.read_form(form, shape)),
        }
    }

    /// The forms of `property` in the order they are read: IIM's after
    /// XMP's where the IIM's digest says the XMP is the newer.
    fn reading_order(&self, property: Property) -> Vec<Form> {
        let mut forms = property.forms().to_vec();
        if !self.iim_preferred {
            let iim: Vec<Form> = forms
                .iter()
                .copied()
                .filter(|form| matches!(form, Form::Iim(_)))
                .collect();
            forms.retain(|form| !matches!(form, Form::Iim(_)));
            let after = forms
                .iter()
                .rposition(|form| matches!(form, Form::Xmp(..) | Form::XmpPrefix(..)))
                .map_or(forms.len(), |place| place + 1);
            forms.splice(after..after, iim);
        }
        forms
    }

    /// The value `form` holds, read as `shape`.
    fn read_form(&self, form: Form, shape: Shape) -> Option<Value> {
        let exif = self.exif.as_ref();
        match (form, shape) {
            (Form::Exif(ifd, RATING_PERCENT), Shape::Rating) => {
                let percent = *exif?.numbers(ifd, RATING_PERCENT)?.first()?;
                let rating = RATING_PERCENT_LEAST
                    .iter()
                    .rposition(|least| *least <= percent)?;
                Some(Value::Rating(i8::try_from(rating).ok()?))
            }
            (Form::Exif(ifd, tag), Shape::Rating) => {
                let rating = i8::try_from(*exif?.numbers(ifd, tag)?.first()?).ok()?;
                Some(Value::Rating(rating)).filter(|value| value.fits(shape))
            }
            (Form::Exif(ifd, tag), Shape::Number) => {
                Some(Value::Number(*exif?.numbers(ifd, tag)?.first()?))
            }
            (Form::Exif(ifd, tag), Shape::Fraction) => {
                let (numerator, denominator) = *exif?.fractions(ifd, tag)?.first()?;
                Some(Value::Fraction(
                    u32::try_from(numerator).ok()?,
                    u32::try_from(denominator).ok()?,
                ))
            }
            (Form::Exif(Ifd::Photo, super::COLOUR_SPACE), Shape::Text) => {
                match exif?.numbers(Ifd::Photo, super::COLOUR_SPACE)?.first()? {
                    1 => Some(Value::Text("sRGB".to_owned())),
                    0xffff => Some(Value::Text("uncalibrated".to_owned())),
                    _ => None,
                }
            }
            (Form::Exif(Ifd::Interoperability, INTEROPERABILITY_INDEX), Shape::Text) => match exif?
                .text(Ifd::Interoperability, INTEROPERABILITY_INDEX)?
                .as_str()
            {
                "R98" => Some(Value::Text("sRGB".to_owned())),
                "R03" => Some(Value::Text("Adobe RGB".to_owned())),
                _ => None,
            },
            (Form::Xmp(xmp::EXIF, "ColorSpace"), Shape::Text) => {
                match self.texts_of(form)?.first()?.as_str() {
                    "1" => Some(Value::Text("sRGB".to_owned())),
                    "65535" => Some(Value::Text("uncalibrated".to_owned())),
                    _ => None,
                }
            }
            (_, Shape::Text) => self.texts_of(form)?.into_iter().next().map(Value::Text),
            (_, Shape::Texts) => self.texts_of(form).map(Value::Texts),
            // XMP's rating is a Real (XMP Part 2, 8.4): a whole number,
            // written with a fraction of zeros or none.
            (_, Shape::Rating) => {
                let texts = self.texts_of(form)?;
                let text = texts.first()?;
                let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
                if !fraction.bytes().all(|digit| digit == b'0') {
                    return None;
                }
                Some(Value::Rating(whole.parse().ok()?)).filter(|value| value.fits(shape))
            }
            (_, Shape::Number) => {
                let texts = self.texts_of(form)?;
                texts.first()?.parse().ok().map(Value::Number)
            }
            (_, Shape::Fraction) => {
                let (numerator, denominator) = xmp_fraction(self.texts_of(form)?.first()?)?;
                Some(Value::Fraction(numerator, denominator))
            }
            _ => None,
        }
    }

    /// The texts `form` holds, where it holds any that are not blank.
    fn texts_of(&self, form: Form) -> Option<Vec<String>> {
        let texts = match form {
            Form::Exif(ifd, tag) => {
                let text = self.exif.as_ref()?.text(ifd, tag)?;
                if (ifd, tag) == (Ifd::Image, ARTIST) {
                    split(&text, ';')
                } else {
                    vec![text.trim().to_owned()]
                }
            }
            Form::Windows(tag) => {
                let text = self.exif.as_ref()?.windows_text(tag)?;
                if matches!(tag, WINDOWS_KEYWORDS | WINDOWS_AUTHOR) {
                    split(&text, ';')
                } else {
                    vec![text.trim().to_owned()]
                }
            }
            Form::Xmp(namespace, local) => {
                let property = self.xmp.as_ref()?.property(namespace, local)?;
                match &property.value {
                    xmp::Value::Simple(text) | xmp::Value::Resource(text) => {
                        vec![text.trim().to_owned()]
                    }
                    xmp::Value::Array(array) if array.kind == ArrayKind::Alt => {
                        let default = array
                            .alternative(xmp::X_DEFAULT)
                            .or_else(|| array.texts().next())?;
                        vec![default.trim().to_owned()]
                    }
                    xmp::Value::Array(array) => {
                        array.texts().map(|text| text.trim().to_owned()).collect()
                    }
                    xmp::Value::Structure(_) => return None,
                }
            }
            Form::Iim(tag) => self
                .iim
                .as_ref()?
                .texts(tag)
                .iter()
                .map(|text| text.trim().to_owned())
                .collect(),
            // Several authors are joined as EXIF's Artist joins them, and
            // split again.
            Form::Text(keyword) => self
                .texts
                .iter()
                .filter(|text| text.keyword == keyword)
                .filter_map(|text| text.text.as_deref())
                .flat_map(|text| {
                    if keyword == "Author" {
                        split(text, ';')
                    } else {
                        vec![text.trim().to_owned()]
                    }
                })
                .collect(),
            Form::Part(Part::Comment) if self.format == Format::Jpeg => self
                .layout
                .all(Part::Comment)
                .map(|region| {
                    String::from_utf8_lossy(jpeg::payload(&self.source, region))
                        .trim()
                        .to_owned()
                })
                .collect(),
            Form::Part(_) | Form::Directory(_) | Form::XmpPrefix(..) | Form::Resource(_) => {
                return None;
            }
        };
        let texts: Vec<String> = texts
            .into_iter()
            .filter(|text| !text.is_empty())
            .map(xml_text)
            .collect();
        (!texts.is_empty()).then_some(texts)
    }

    /// The moment `property` names: EXIF's, else IIM's and XMP's in the
    /// order [`Record::value`] reads them.
    fn moment(&self, property: Property) -> Option<Moment> {
        let times = Times::of(property)?;
        let exif = || {
            let exif = self.exif.as_ref()?;
            let date = exif.text(times.date.0, times.date.1)?;
            Moment::from_exif(
                &date,
                exif.text(Ifd::Photo, times.offset).as_deref(),
                exif.text(Ifd::Photo, times.fraction).as_deref(),
            )
        };
        let iim = || {
            let (date, time) = times.iim?;
            let iim = self.iim.as_ref()?;
            let date = iim.texts(date).into_iter().next()?;
            let time = iim.texts(time).into_iter().next();
            Moment::from_iim(&date, time.as_deref())
        };
        let xmp = || {
            let packet = self.xmp.as_ref()?;
            times
                .xmp
                .iter()
                .find_map(|(namespace, local)| Moment::from_xmp(packet.text(namespace, local)?))
        };
        exif().or_else(|| {
            if self.iim_preferred {
                iim().or_else(xmp)
            } else {
                xmp().or_else(iim)
            }
        })
    }

    /// The place: the GPS directory's, else XMP's `exif:GPS` properties'.
    fn position(&self) -> Option<Position> {
        let from_exif = || {
            let exif = self.exif.as_ref()?;
            let angle = |reference: u16, tag: u16| {
                Angle::from_exif(
                    &exif.text(Ifd::Location, reference)?,
                    &exif.fractions(Ifd::Location, tag)?,
                )
            };
            let latitude = angle(GPS_LATITUDE_REFERENCE, GPS_LATITUDE)?;
            let longitude = angle(GPS_LONGITUDE_REFERENCE, GPS_LONGITUDE)?;
            let altitude = exif
                .fractions(Ifd::Location, GPS_ALTITUDE)
                .and_then(|fractions| {
                    let reference = exif
                        .numbers(Ifd::Location, GPS_ALTITUDE_REFERENCE)
                        .and_then(|numbers| numbers.first().copied())
                        .unwrap_or(0);
                    // An absent reference is EXIF's default, above sea level.
                    Altitude::from_exif(u8::try_from(reference).ok()?, *fractions.first()?)
                });
            Some(Position {
                latitude,
                longitude,
                altitude,
            })
        };
        let from_xmp = || {
            let packet = self.xmp.as_ref()?;
            let latitude = Angle::from_xmp(packet.text(xmp::EXIF, "GPSLatitude")?)?;
            let longitude = Angle::from_xmp(packet.text(xmp::EXIF, "GPSLongitude")?)?;
            let altitude = packet.text(xmp::EXIF, "GPSAltitude").and_then(|altitude| {
                Altitude::from_xmp(
                    packet.text(xmp::EXIF, "GPSAltitudeRef").unwrap_or("0"),
                    altitude,
                )
            });
            Some(Position {
                latitude,
                longitude,
                altitude,
            })
        };
        from_exif().or_else(from_xmp)
    }

    /// Whether the record holds `form`.
    pub(crate) fn holds(&self, form: Form) -> bool {
        let exif = self.exif.as_ref();
        let packet = self.xmp.as_ref();
        match form {
            // An image's own attribute in any directory of the chain, IFD1's
            // and a TIFF's further pages' with IFD0's.
            Form::Exif(Ifd::Image, tag) | Form::Windows(tag) => exif.is_some_and(|exif| {
                exif.entry(Ifd::Image, tag).is_some()
                    || exif.further_images_with(self.format == Format::Tiff, tag) > 0
            }),
            Form::Exif(ifd, tag) => exif.is_some_and(|exif| exif.entry(ifd, tag).is_some()),
            // A TIFF's second directory is its next page, no thumbnail.
            Form::Directory(Ifd::Thumbnail) if self.format == Format::Tiff => false,
            Form::Directory(ifd) => exif
                .and_then(|exif| exif.directory(ifd))
                .is_some_and(|directory| !directory.is_empty()),
            Form::Xmp(namespace, local) => {
                packet.is_some_and(|packet| packet.property(namespace, local).is_some())
            }
            Form::XmpPrefix(namespace, prefix) => packet.is_some_and(|packet| {
                packet.properties.iter().any(|property| {
                    property.name.namespace == namespace && property.name.local.starts_with(prefix)
                })
            }),
            Form::Iim(tag) => self
                .iim
                .as_ref()
                .is_some_and(|iim| iim.datasets.iter().any(|dataset| dataset.tag == tag)),
            Form::Resource(id) => self
                .resources
                .as_ref()
                .is_some_and(|section| section.blocks.iter().any(|block| block.id == id)),
            Form::Text(keyword) => self
                .texts
                .iter()
                .any(|text| text.keyword == keyword && text.text.is_some()),
            Form::Part(part) => {
                !self.left_out.contains(&part) && self.layout.all(part).next().is_some()
            }
        }
    }

    /// The EXIF model, to change: made where the file has no EXIF block;
    /// none where it has one that does not read, which is carried as it is
    /// and never doubled.
    pub(crate) fn exif_mut(&mut self) -> Option<&mut Exif> {
        if self.exif.is_none() && self.unreadable.iter().any(|block| block.part == Part::Exif) {
            return None;
        }
        self.changed.insert(Model::Exif);
        Some(self.exif.get_or_insert_with(|| Exif::empty(Order::Little)))
    }

    /// The XMP model, to change: made where the file has no XMP packet;
    /// none where it has one that does not read.
    pub(crate) fn xmp_mut(&mut self) -> Option<&mut Packet> {
        if self.xmp.is_none() && self.unreadable.iter().any(|block| block.part == Part::Xmp) {
            return None;
        }
        self.changed.insert(Model::Xmp);
        Some(self.xmp.get_or_insert_with(Packet::default))
    }

    /// The IIM model, to change: only where the file holds IIM (MWG 2.0,
    /// 4.3: IIM is written only where it is present).
    fn iim_mut(&mut self) -> Option<&mut Iim> {
        let iim = self.iim.as_mut()?;
        self.changed.insert(Model::Iim);
        Some(iim)
    }

    /// The forms an edit of `property` writes: every form of it the record
    /// holds; where it holds none, its first XMP form and, where EXIF
    /// defines it, its first EXIF form. IIM's where the file holds IIM.
    fn written_forms(&self, property: Property) -> Vec<Form> {
        let mut forms: Vec<Form> = property
            .forms()
            .iter()
            .copied()
            .filter(|form| self.holds(*form))
            .collect();
        if forms.is_empty() {
            forms.extend(
                property
                    .forms()
                    .iter()
                    .find(|form| matches!(form, Form::Xmp(..) | Form::XmpPrefix(..))),
            );
            if exif_defines(property) {
                forms.extend(
                    property
                        .forms()
                        .iter()
                        .find(|form| matches!(form, Form::Exif(..) | Form::Directory(_))),
                );
            }
        }
        if self.iim.is_some() && !forms.iter().any(|form| matches!(form, Form::Iim(_))) {
            forms.extend(
                property
                    .forms()
                    .iter()
                    .find(|form| matches!(form, Form::Iim(_))),
            );
        }
        forms
    }

    /// `value` written into every form of `property` [`Record::written_forms`]
    /// names.
    ///
    /// # Errors
    ///
    /// [`Error::Iptc`] for a digest the cryptography library refuses.
    pub(crate) fn set(&mut self, property: Property, value: &Value) -> Result<(), Error> {
        let mut forms = self.written_forms(property);
        // A value EXIF cannot hold -- a rejection, a moment without its
        // second -- leaves EXIF's forms, so it goes into XMP too, lest it
        // be held nowhere.
        let beyond_exif = match value {
            Value::Rating(rating) => *rating < 0,
            Value::Moment(moment) => moment.exif().is_none(),
            _ => false,
        };
        if beyond_exif && !forms.iter().any(|form| matches!(form, Form::Xmp(..))) {
            forms.extend(
                property
                    .forms()
                    .iter()
                    .find(|form| matches!(form, Form::Xmp(..))),
            );
        }
        match value {
            Value::Moment(moment) => self.set_moment(property, moment, &forms),
            Value::Position(position) => {
                self.set_position(position, &forms);
                Ok(())
            }
            _ => {
                for form in forms {
                    self.set_form(form, value)?;
                }
                Ok(())
            }
        }
    }

    /// `value` written into `form`. A moment and a place have writers of
    /// their own, and a count is no value: none of them is written here.
    fn set_form(&mut self, form: Form, value: &Value) -> Result<(), Error> {
        let texts: Vec<String> = match value {
            Value::Text(text) => vec![text.clone()],
            Value::Texts(texts) => texts.clone(),
            Value::Rating(rating) => vec![rating.to_string()],
            Value::Number(number) => vec![number.to_string()],
            Value::Fraction(numerator, denominator) => vec![format!("{numerator}/{denominator}")],
            Value::Moment(_) | Value::Position(_) | Value::Present(_) => return Ok(()),
        };
        if let Form::Iim(tag) = form {
            // IIM bounds each dataset; a longer text is cut there, as MWG
            // 2.0 (4.2.3) lets a writer do, and XMP keeps it whole.
            let maximum = tag.maximum().unwrap_or(usize::MAX);
            let texts: Vec<String> = texts.iter().map(|text| cut(text, maximum)).collect();
            // Written only where the file holds IIM ([`Record::iim_mut`]).
            self.iim_mut()
                .map(|iim| iim.set_texts(tag, &texts))
                .transpose()
                .map_err(Error::Iptc)?;
        } else {
            self.set_texts_of(form, value, &texts);
        }
        Ok(())
    }

    /// `value`, as `texts`, written into `form`, which is no IIM dataset;
    /// none where the model `form` is in is a block that does not read,
    /// which is carried as it is. An EXIF form is written wherever it is
    /// held -- an image's attribute into each image directory that holds it
    /// with IFD0's ([`Exif::spread`]), TIFF/EP's in IFD0 with the Exif
    /// directory's -- and taken out of each where EXIF cannot hold the
    /// value, so that no copy keeps the value replaced.
    fn set_texts_of(&mut self, form: Form, value: &Value, texts: &[String]) -> Option<()> {
        let joined = texts.join(CREATOR_SEPARATOR);
        let tiff = self.format == Format::Tiff;
        match form {
            Form::Exif(ifd, tag) => {
                let exif = self.exif_mut()?;
                match value {
                    // EXIF holds no rejection: its forms are taken out.
                    Value::Rating(rating) => match usize::try_from(*rating) {
                        Ok(rating) if tag == RATING_PERCENT => {
                            exif.set_short(ifd, tag, RATING_PERCENTAGES[rating.min(5)]);
                        }
                        Ok(rating) => exif.set_short(ifd, tag, u16::try_from(rating).unwrap_or(0)),
                        Err(_) => {
                            exif.remove_held(tiff, ifd, tag);
                            return Some(());
                        }
                    },
                    // A number is a SHORT where it fits and the entry was
                    // no LONG, else a LONG (EXIF 3.0 lets both hold a
                    // dimension).
                    Value::Number(number) => {
                        let long = exif
                            .entry(ifd, tag)
                            .is_some_and(|entry| entry.kind == crate::tiff::KIND_LONG);
                        match u16::try_from(*number) {
                            Ok(short) if !long => exif.set_short(ifd, tag, short),
                            _ => exif.set_long(ifd, tag, *number),
                        }
                    }
                    // A fraction is EXIF's RATIONAL (EXIF 3.0, 4.6.2).
                    Value::Fraction(numerator, denominator) => {
                        exif.set_fractions(ifd, tag, &[(*numerator, *denominator)]);
                    }
                    _ => exif.set_text(ifd, tag, &joined),
                }
                exif.spread(tiff, ifd, tag);
            }
            Form::Windows(tag) => {
                let exif = self.exif_mut()?;
                exif.set_windows_text(tag, &texts.join(";"));
                exif.spread(tiff, Ifd::Image, tag);
            }
            Form::Xmp(namespace, local) => {
                let packet = self.xmp_mut()?;
                match value {
                    Value::Texts(texts) => {
                        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
                        packet.set_texts(namespace, local, array_kind(local), &texts);
                    }
                    Value::Text(text) if is_alternative(namespace, local) => {
                        packet.set_alternative(namespace, local, xmp::X_DEFAULT, text);
                    }
                    _ => {
                        packet.set(xmp::Property::new(
                            namespace,
                            local,
                            xmp::Value::Simple(joined),
                        ));
                    }
                }
            }
            Form::Text(keyword) => {
                for text in self.texts.iter_mut().filter(|text| text.keyword == keyword) {
                    text.text = Some(joined.clone());
                    text.changed = true;
                }
            }
            // IIM is written by [`Record::set_form`]; a directory, a
            // namespace's properties, a resource and a container's part
            // hold no text.
            Form::Iim(_)
            | Form::Directory(_)
            | Form::XmpPrefix(..)
            | Form::Resource(_)
            | Form::Part(_) => {}
        }
        Some(())
    }

    /// `moment` written into the forms of `property` among `forms`: EXIF's
    /// date, offset and fraction together, IIM's date and time together,
    /// and each XMP property. A form that cannot hold the moment -- EXIF
    /// without its second, say -- is taken out, so that no form disagrees.
    fn set_moment(
        &mut self,
        property: Property,
        moment: &Moment,
        forms: &[Form],
    ) -> Result<(), Error> {
        let Some(times) = Times::of(property) else {
            return Ok(());
        };
        let tiff = self.format == Format::Tiff;
        if forms.iter().any(|form| matches!(form, Form::Exif(..)))
            && let Some(exif) = self.exif_mut()
        {
            // Each written wherever it is held, and taken out of each
            // where the moment has none of it ([`Record::set_texts_of`]).
            let (date_ifd, date_tag) = times.date;
            let (date, offset, fraction) = match moment.exif() {
                Some((date, offset, fraction)) => (Some(date), offset, fraction),
                None => (None, None, None),
            };
            for (ifd, tag, text) in [
                (date_ifd, date_tag, date),
                (Ifd::Photo, times.offset, offset),
                (Ifd::Photo, times.fraction, fraction),
            ] {
                match text {
                    Some(text) => {
                        exif.set_text(ifd, tag, &text);
                        exif.spread(tiff, ifd, tag);
                    }
                    None => exif.remove_held(tiff, ifd, tag),
                }
            }
        }
        if let Some((date_tag, time_tag)) = times.iim
            && forms.iter().any(|form| matches!(form, Form::Iim(_)))
            && let Some(iim) = self.iim_mut()
        {
            let (date, time) = moment.iim().unwrap_or_default();
            let date: Vec<String> = Some(date)
                .filter(|date| !date.is_empty())
                .into_iter()
                .collect();
            iim.set_texts(date_tag, &date).map_err(Error::Iptc)?;
            iim.set_texts(time_tag, &time.into_iter().collect::<Vec<_>>())
                .map_err(Error::Iptc)?;
        }
        let xmp_forms: Vec<(&str, &str)> = forms
            .iter()
            .filter_map(|form| match form {
                Form::Xmp(namespace, local) => Some((*namespace, *local)),
                _ => None,
            })
            .collect();
        if !xmp_forms.is_empty()
            && let Some(packet) = self.xmp_mut()
        {
            for (namespace, local) in xmp_forms {
                packet.set(xmp::Property::new(
                    namespace,
                    local,
                    xmp::Value::Simple(moment.xmp()),
                ));
            }
        }
        Ok(())
    }

    /// `position` written into the forms among `forms`: the GPS directory
    /// and XMP's `exif:GPS` properties, each replaced whole, since what
    /// else they held -- the fix's time, the direction -- belonged to the
    /// place replaced.
    fn set_position(&mut self, position: &Position, forms: &[Form]) {
        if forms.contains(&Form::Directory(Ifd::Location))
            && let Some(exif) = self.exif_mut()
        {
            exif.remove_directory(Ifd::Location);
            exif.set_bytes(Ifd::Location, GPS_VERSION, &GPS_VERSION_WRITTEN);
            let (reference, fractions) = position.latitude.exif_latitude();
            exif.set_text(Ifd::Location, GPS_LATITUDE_REFERENCE, &reference);
            exif.set_fractions(Ifd::Location, GPS_LATITUDE, &fractions);
            let (reference, fractions) = position.longitude.exif_longitude();
            exif.set_text(Ifd::Location, GPS_LONGITUDE_REFERENCE, &reference);
            exif.set_fractions(Ifd::Location, GPS_LONGITUDE, &fractions);
            if let Some(altitude) = position.altitude {
                let (reference, fraction) = altitude.exif();
                exif.set_bytes(Ifd::Location, GPS_ALTITUDE_REFERENCE, &[reference]);
                exif.set_fractions(Ifd::Location, GPS_ALTITUDE, &[fraction]);
            }
        }
        if forms.contains(&Form::XmpPrefix(xmp::EXIF, "GPS"))
            && let Some(packet) = self.xmp_mut()
        {
            packet.properties.retain(|property| {
                !(property.name.namespace == xmp::EXIF && property.name.local.starts_with("GPS"))
            });
            let simple = |local: &str, text: String| {
                xmp::Property::new(xmp::EXIF, local, xmp::Value::Simple(text))
            };
            packet.set(simple("GPSVersionID", "2.3.0.0".to_owned()));
            packet.set(simple("GPSLatitude", position.latitude.xmp_latitude()));
            packet.set(simple("GPSLongitude", position.longitude.xmp_longitude()));
            if let Some(altitude) = position.altitude {
                let (reference, text) = altitude.xmp();
                packet.set(simple("GPSAltitudeRef", reference));
                packet.set(simple("GPSAltitude", text));
            }
        }
    }

    /// `form` taken out of the record, where it holds it: the models it
    /// is in marked changed only then, so that what no form of it is in
    /// stays byte for byte.
    pub(crate) fn remove_form(&mut self, form: Form) {
        if self.holds(form) {
            self.take_out(form);
        }
    }

    /// `form`, which the record holds, taken out of the model it is in --
    /// which is there, since the record holds the form.
    fn take_out(&mut self, form: Form) -> Option<()> {
        match form {
            // An image's own attribute goes from every image directory,
            // IFD1's and a TIFF's every page's with IFD0's; TIFF/EP's
            // placement in IFD0 with the Exif directory's.
            Form::Exif(ifd, tag) => {
                let tiff = self.format == Format::Tiff;
                self.exif_mut()?.remove_held(tiff, ifd, tag);
            }
            Form::Windows(tag) => {
                let tiff = self.format == Format::Tiff;
                self.exif_mut()?.remove_held(tiff, Ifd::Image, tag);
            }
            Form::Directory(ifd) => {
                self.exif_mut()?.remove_directory(ifd);
            }
            Form::Xmp(namespace, local) => {
                self.xmp_mut()?.remove(namespace, local);
            }
            Form::XmpPrefix(namespace, prefix) => {
                self.xmp_mut()?.properties.retain(|property| {
                    !(property.name.namespace == namespace
                        && property.name.local.starts_with(prefix))
                });
            }
            Form::Iim(tag) => {
                self.iim_mut()?.remove(tag);
            }
            Form::Resource(id) => {
                self.resources
                    .as_mut()?
                    .blocks
                    .retain(|block| block.id != id);
                self.changed.insert(Model::Resources);
            }
            Form::Text(keyword) => {
                for text in self.texts.iter_mut().filter(|text| text.keyword == keyword) {
                    text.text = None;
                    text.changed = true;
                }
            }
            Form::Part(part) => {
                self.left_out.insert(part);
            }
        }
        Some(())
    }

    /// XMP brought into step with the IIM before a digest says the two
    /// are: where IIM was read before XMP (no digest, or a stale one), the
    /// value each property read is written into its XMP forms where XMP
    /// says another, so that the digest written changes no value read
    /// (MWG 2.0, 4.1.2 and 4.3).
    ///
    /// # Errors
    ///
    /// [`Error::Iptc`] for an IIM text past its dataset's bounds.
    fn reconcile(&mut self) -> Result<(), Error> {
        if !self.iim_preferred {
            return Ok(());
        }
        let read: Vec<(Property, Option<Value>)> = Property::ALL
            .into_iter()
            .filter(|property| {
                property
                    .forms()
                    .iter()
                    .any(|form| matches!(form, Form::Iim(_)))
            })
            .map(|property| (property, self.value(property)))
            .collect();
        self.iim_preferred = false;
        for (property, before) in read {
            let Some(before) =
                before.filter(|before| self.value(property).as_ref() != Some(before))
            else {
                continue;
            };
            let held: Vec<Form> = property
                .forms()
                .iter()
                .copied()
                .filter(|form| matches!(form, Form::Xmp(..)) && self.holds(*form))
                .collect();
            if let Value::Moment(moment) = &before {
                self.set_moment(property, moment, &held)?;
            } else {
                for form in held {
                    self.set_form(form, &before)?;
                }
            }
        }
        Ok(())
    }

    /// Every value read from a property IIM holds written into XMP too --
    /// into each XMP form of it held, or its first XMP form where none is
    /// -- before the IIM goes where a file cannot hold it (a PNG): so the
    /// value read is the one XMP gives.
    ///
    /// # Errors
    ///
    /// [`Error::Iptc`] for a digest the cryptography library refuses.
    pub(crate) fn reconcile_into_xmp(&mut self) -> Result<(), Error> {
        let read: Vec<(Property, Value)> = Property::ALL
            .into_iter()
            .filter(|property| {
                property
                    .forms()
                    .iter()
                    .any(|form| matches!(form, Form::Iim(_)) && self.holds(*form))
            })
            .filter_map(|property| Some((property, self.value(property)?)))
            .collect();
        for (property, value) in read {
            let mut forms: Vec<Form> = property
                .forms()
                .iter()
                .copied()
                .filter(|form| matches!(form, Form::Xmp(..)) && self.holds(*form))
                .collect();
            if forms.is_empty() {
                forms.extend(
                    property
                        .forms()
                        .iter()
                        .find(|form| matches!(form, Form::Xmp(..))),
                );
            }
            // No property IIM holds is a position: a moment has a writer
            // of its own, every other value is written form by form.
            if let Value::Moment(moment) = &value {
                self.set_moment(property, moment, &forms)?;
            } else {
                for form in forms {
                    self.set_form(form, &value)?;
                }
            }
        }
        Ok(())
    }

    /// The models brought into step after an operation: an IIM changed is
    /// written into Photoshop's resources with its digest recomputed
    /// (REQ-METADATA-13), or taken out with its digest where it holds no
    /// value any more.
    ///
    /// # Errors
    ///
    /// [`Error::Iptc`] for a digest the cryptography library refuses.
    pub(crate) fn settle(&mut self) -> Result<(), Error> {
        // Only an IIM changed is brought into step; a record holds the IIM
        // it changed.
        let Some(iim) = self
            .iim
            .as_ref()
            .filter(|_| self.changed.contains(&Model::Iim))
        else {
            return Ok(());
        };
        let empty = iim
            .datasets
            .iter()
            .all(|dataset| dataset.tag.record == 1 || dataset.tag == iptc::RECORD_VERSION);
        let stream = iim.written();
        if self.resources.is_some() && !empty {
            self.reconcile()?;
        }
        if let Some(section) = self.resources.as_mut() {
            if empty {
                section.blocks.retain(|block| {
                    !matches!(
                        block.id,
                        iptc::resources::IPTC | iptc::resources::IPTC_DIGEST
                    )
                });
            } else {
                section.set_iim(&stream).map_err(Error::Iptc)?;
                // A further IIM block, which readers do not read, goes: the
                // one written -- the first of Photoshop's own signature, as
                // `set_iim` writes it -- is the IIM; one of another
                // signature is no IIM a reader reads either.
                let mut first = [true, true];
                section.blocks.retain(|block| {
                    let place = match block.id {
                        iptc::resources::IPTC => 0,
                        iptc::resources::IPTC_DIGEST => 1,
                        _ => return true,
                    };
                    block.signature == iptc::resources::PHOTOSHOP
                        && std::mem::replace(&mut first[place], false)
                });
            }
            self.changed.insert(Model::Resources);
        }
        if empty {
            self.iim = Some(Iim::default());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Times;
    use crate::container::{Part, jpeg, png};
    use crate::exif::{Exif, Ifd};
    use crate::iptc::{self, Dataset, Iim, resources};
    use crate::record::Record;
    use crate::semantic::{
        AUX, Altitude, Angle, Class, Clock, Form, Moment, Position, Property, Shape, Value,
    };
    use crate::tiff::{Directory, Entry, Order};
    use crate::xmp::{self, ArrayKind, Packet};
    use crate::{edit, strip};

    // EXIF 3.0's tags (4.6.4 to 4.6.6), Microsoft's in IFD0, and TIFF/EP's
    // IPTC value.
    const RATING: u16 = 0x4746;
    const RATING_PERCENT: u16 = 0x4749;
    const EXPOSURE_TIME: u16 = 0x829a;
    const DATE_TIME_ORIGINAL: u16 = 0x9003;
    const OFFSET_TIME_ORIGINAL: u16 = 0x9011;
    const SUBSECOND_ORIGINAL: u16 = 0x9291;
    const COLOUR_SPACE: u16 = 0xa001;
    const BODY_SERIAL: u16 = 0xa431;
    const LENS_SERIAL: u16 = 0xa435;
    const INTEROPERABILITY_INDEX: u16 = 0x0001;
    const WINDOWS_TITLE: u16 = 0x9c9b;
    const WINDOWS_AUTHOR: u16 = 0x9c9d;
    const WINDOWS_KEYWORDS: u16 = 0x9c9e;
    const GPS_VERSION: u16 = 0x0000;
    const GPS_LATITUDE_REFERENCE: u16 = 0x0001;
    const GPS_LATITUDE: u16 = 0x0002;
    const GPS_LONGITUDE_REFERENCE: u16 = 0x0003;
    const GPS_LONGITUDE: u16 = 0x0004;
    const GPS_ALTITUDE_REFERENCE: u16 = 0x0005;
    const GPS_ALTITUDE: u16 = 0x0006;
    const GPS_IMAGE_DIRECTION: u16 = 0x0011;
    const TIFF_IPTC: u16 = 33_723;
    const IMAGE_DESCRIPTION: u16 = 0x010e;
    const SOFTWARE: u16 = 0x0131;
    const DATE_TIME: u16 = 0x0132;
    const ARTIST: u16 = 0x013b;
    const SENSITIVITY: u16 = 0x8827;

    /// A JPEG of `segments`, then one scan of two bytes.
    fn jpeg_of(segments: &[Vec<u8>]) -> Vec<u8> {
        let mut file = vec![0xff, 0xd8];
        for segment in segments {
            file.extend_from_slice(segment);
        }
        file.extend_from_slice(&[0xff, 0xda, 0x00, 0x02, 0x12, 0x34, 0xff, 0xd9]);
        file
    }

    /// The record of a JPEG of `segments`.
    fn record_of(segments: &[Vec<u8>]) -> Record {
        Record::read(&jpeg_of(segments)).expect("a record")
    }

    /// A PNG of one grey pixel with `chunks` after its image data.
    fn png_of(chunks: &[Vec<u8>]) -> Vec<u8> {
        let chunk = |kind: &[u8; 4], data: &[u8]| atomos_png::framed(*kind, data).expect("a chunk");
        let mut file = atomos_png::SIGNATURE.to_vec();
        file.extend(
            atomos_png::Header::new(
                1,
                1,
                8,
                atomos_png::ColourType::Grey,
                atomos_png::Interlace::None,
            )
            .expect("a header PNG allows")
            .framed(),
        );
        file.extend(chunk(b"IDAT", b"pixels"));
        for framed in chunks {
            file.extend_from_slice(framed);
        }
        file.extend(chunk(b"IEND", b""));
        file
    }

    /// `record` written and read again.
    fn written_again(record: &Record) -> Record {
        Record::read(&record.written().expect("written").bytes).expect("read again")
    }

    /// An EXIF segment of the block `build` makes.
    fn exif_segment(build: impl FnOnce(&mut Exif)) -> Vec<u8> {
        let mut exif = Exif::empty(Order::Big);
        build(&mut exif);
        jpeg::exif_segment(&exif.written().expect("an EXIF block").bytes).expect("a segment")
    }

    /// An XMP segment of the packet `build` makes.
    fn xmp_segment(build: impl FnOnce(&mut Packet)) -> Vec<u8> {
        let mut packet = Packet::default();
        build(&mut packet);
        jpeg::xmp_segment(&packet.written()).expect("a segment")
    }

    /// `packet` given the simple property `local` of `namespace`, `text`.
    fn simple(packet: &mut Packet, namespace: &str, local: &str, text: &str) {
        packet.set(xmp::Property::new(
            namespace,
            local,
            xmp::Value::Simple(text.to_owned()),
        ));
    }

    /// The IIM stream of `datasets`.
    fn iim_of(datasets: &[(iptc::Tag, &str)]) -> Iim {
        Iim {
            datasets: datasets
                .iter()
                .map(|(tag, text)| Dataset {
                    tag: *tag,
                    value: text.as_bytes().to_vec(),
                })
                .collect(),
            padding: 0,
        }
    }

    /// Photoshop's resources holding the IIM of `datasets`, with its digest
    /// where `digest`.
    fn iim_section(datasets: &[(iptc::Tag, &str)], digest: bool) -> resources::Section {
        let mut section = resources::Section::default();
        section
            .set_iim(&iim_of(datasets).written())
            .expect("a digest");
        if !digest {
            section
                .blocks
                .retain(|block| block.id != resources::IPTC_DIGEST);
        }
        section
    }

    /// Photoshop's resource `id` holding `data`.
    fn block(id: u16, data: &[u8]) -> resources::Block {
        resources::Block {
            signature: resources::PHOTOSHOP,
            id,
            name: Vec::new(),
            data: data.to_vec(),
        }
    }

    /// The APP13 segments of `section`.
    fn resources_segment(section: &resources::Section) -> Vec<u8> {
        jpeg::resources_segments(&section.written().expect("resources")).expect("segments")
    }

    /// A comment segment of `text`.
    fn comment(text: &str) -> Vec<u8> {
        jpeg::segment(jpeg::COMMENT, text.as_bytes()).expect("a segment")
    }

    /// `text` as a value.
    fn text(text: &str) -> Value {
        Value::Text(text.to_owned())
    }

    /// `texts` as a value.
    fn texts(texts: &[&str]) -> Value {
        Value::Texts(texts.iter().map(|text| (*text).to_owned()).collect())
    }

    /// The ids of the resources of `record`.
    fn resource_ids(record: &Record) -> Option<Vec<u16>> {
        record
            .resources()
            .map(|section| section.blocks.iter().map(|block| block.id).collect())
    }

    /// The place 54 degrees 19 minutes 30 seconds north, 10 degrees 7
    /// minutes 30 seconds east: 54.325 and 10.125 degrees.
    fn place(altitude: Option<i64>) -> Position {
        Position {
            latitude: Angle::from_exif("N", &[(54, 1), (19, 1), (30, 1)]).expect("a latitude"),
            longitude: Angle::from_exif("E", &[(10, 1), (7, 1), (30, 1)]).expect("a longitude"),
            altitude: altitude.map(|millimetres: i64| {
                Altitude::from_exif(u8::from(millimetres < 0), (millimetres.abs(), 1000))
                    .expect("an altitude")
            }),
        }
    }

    /// 2026-12-24 at 18:30, one hour east of UTC, to the second where
    /// `second` is given.
    fn christmas_eve(second: Option<u8>) -> Moment {
        Moment {
            year: 2026,
            month: Some(12),
            day: Some(24),
            clock: Some(Clock {
                hour: 18,
                minute: 30,
                second,
                fraction: None,
            }),
            offset: Some(60),
        }
    }

    /// Verifies: REQ-METADATA-14. Technique: exhaustive. Oracle: specification.
    #[test]
    fn each_moment_has_its_exif_iim_and_xmp_forms_and_no_other_property_has_any() {
        // EXIF 3.0 (4.6.5): DateTimeOriginal 0x9003 with OffsetTimeOriginal
        // 0x9011 and SubSecTimeOriginal 0x9291; DateTimeDigitized 0x9004
        // with 0x9012 and 0x9292; IFD0's DateTime 0x0132 with OffsetTime
        // 0x9010 and SubSecTime 0x9290. IIM 4.2: 2:55 and 2:60, 2:62 and
        // 2:63. MWG 2.0 (5.6 to 5.8) for the XMP properties.
        let found: Vec<_> = Property::ALL
            .iter()
            .filter_map(|property| {
                Times::of(*property).map(|times| {
                    (
                        *property,
                        times.date,
                        times.offset,
                        times.fraction,
                        times.iim,
                        times.xmp.to_vec(),
                    )
                })
            })
            .collect();
        let expected = vec![
            (
                Property::CaptureTime,
                (Ifd::Photo, 0x9003),
                0x9011,
                0x9291,
                Some((iptc::DATE_CREATED, iptc::TIME_CREATED)),
                vec![
                    (xmp::PHOTOSHOP, "DateCreated"),
                    (xmp::EXIF, "DateTimeOriginal"),
                ],
            ),
            (
                Property::DigitisedTime,
                (Ifd::Photo, 0x9004),
                0x9012,
                0x9292,
                Some((iptc::DIGITAL_CREATION_DATE, iptc::DIGITAL_CREATION_TIME)),
                vec![(xmp::XMP, "CreateDate"), (xmp::EXIF, "DateTimeDigitized")],
            ),
            (
                Property::ModifiedTime,
                (Ifd::Image, 0x0132),
                0x9010,
                0x9290,
                None,
                vec![(xmp::XMP, "ModifyDate")],
            ),
        ];
        assert_eq!(found, expected);
    }

    /// Verifies: REQ-METADATA-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_moment_a_place_and_a_count_are_never_read_from_one_form() {
        let record = record_of(&[xmp_segment(|packet| {
            simple(packet, xmp::XMP, "CreatorTool", "Editor 1.0");
        })]);
        let form = Form::Xmp(xmp::XMP, "CreatorTool");
        let read = [Shape::Text, Shape::Moment, Shape::Position, Shape::Present]
            .map(|shape| record.read_form(form, shape));
        assert_eq!(read, [Some(text("Editor 1.0")), None, None, None]);
    }

    /// Verifies: REQ-METADATA-14. Technique: boundary. Oracle: specification.
    #[test]
    fn rating_percent_reads_by_the_ranges_windows_gives_each_rating() {
        // System.Rating in the Windows SDK's propkey.h: 0 unrated, one star
        // 1 to 12, two 13 to 37, three 38 to 62, four 63 to 87, five 88 to
        // 99.
        let rows: [(u16, i8); 11] = [
            (0, 0),
            (1, 1),
            (12, 1),
            (13, 2),
            (37, 2),
            (38, 3),
            (62, 3),
            (63, 4),
            (87, 4),
            (88, 5),
            (99, 5),
        ];
        let read: Vec<(u16, Option<Value>)> = rows
            .iter()
            .map(|(percent, _)| {
                let record = record_of(&[exif_segment(|exif| {
                    exif.set_short(Ifd::Image, RATING_PERCENT, *percent);
                })]);
                (*percent, record.value(Property::Rating))
            })
            .collect();
        let expected: Vec<(u16, Option<Value>)> = rows
            .iter()
            .map(|(percent, rating)| (*percent, Some(Value::Rating(*rating))))
            .collect();
        assert_eq!(read, expected);
    }

    /// Verifies: REQ-METADATA-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_rating_reads_only_from_minus_one_to_five_and_as_a_whole_real() {
        // Microsoft's Rating (0x4746) holds 0 to 5 stars: past that, the
        // next form is read.
        let only = record_of(&[exif_segment(|exif| exif.set_short(Ifd::Image, RATING, 3))]);
        let past = record_of(&[exif_segment(|exif| exif.set_short(Ifd::Image, RATING, 7))]);
        let beside = record_of(&[exif_segment(|exif| {
            exif.set_short(Ifd::Image, RATING, 7);
            exif.set_short(Ifd::Image, RATING_PERCENT, 50);
        })]);
        assert_eq!(
            [only, past, beside].map(|record| record.value(Property::Rating)),
            [Some(Value::Rating(3)), None, Some(Value::Rating(3))]
        );
        // XMP Part 2 (8.4): xmp:Rating is a Real, -1 rejected, 0 unrated,
        // 1 to 5.
        let from_xmp = |rating: &str| {
            record_of(&[xmp_segment(|packet| {
                simple(packet, xmp::XMP, "Rating", rating);
            })])
            .value(Property::Rating)
        };
        assert_eq!(
            ["4.0", "2", "-1", "3.5", "6"].map(from_xmp),
            [
                Some(Value::Rating(4)),
                Some(Value::Rating(2)),
                Some(Value::Rating(-1)),
                None,
                None
            ]
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    /// An image's own attribute IFD1 holds too (EXIF 3.0, 4.6.4) is written
    /// wherever it is held, in each shape -- a rating and its percent, a
    /// moment, a number, a text and a Windows text -- and a value EXIF
    /// cannot hold -- a rejection, a moment without its second -- is taken
    /// out of each: no copy keeps the value an edit replaced.
    #[test]
    fn an_image_s_attribute_is_written_wherever_it_is_held() {
        let orientation = crate::semantic::ORIENTATION;
        let tags = [
            RATING,
            RATING_PERCENT,
            DATE_TIME,
            orientation,
            ARTIST,
            WINDOWS_AUTHOR,
        ];
        let mut exif = Exif::empty(Order::Little);
        exif.set_short(Ifd::Image, RATING, 1);
        exif.set_short(Ifd::Image, RATING_PERCENT, 1);
        exif.set_text(Ifd::Image, DATE_TIME, "2020:01:01 00:00:00");
        exif.set_short(Ifd::Image, orientation, 6);
        exif.set_text(Ifd::Image, ARTIST, "Old");
        exif.set_windows_text(WINDOWS_AUTHOR, "Old");
        let mut structure = exif.structure().clone();
        structure.chain.push(structure.chain[0].clone());
        let block = structure.written(&[]).expect("written").bytes;
        let mut record = record_of(&[jpeg::exif_segment(&block).expect("a segment")]);
        let changes = [
            (Property::Rating, Value::Rating(4)),
            (
                Property::ModifiedTime,
                Value::Moment(christmas_eve(Some(5))),
            ),
            (Property::Orientation, Value::Number(3)),
            (Property::Creator, texts(&["New"])),
        ];
        for (property, value) in &changes {
            record.set(*property, value).expect("set");
        }
        let mut again = written_again(&record);
        let exif = again.exif().expect("EXIF");
        for tag in tags {
            let first = exif.entry(Ifd::Image, tag);
            assert!(first.is_some(), "{tag:#06x}");
            assert_eq!(exif.entry(Ifd::Thumbnail, tag), first, "{tag:#06x}");
        }
        assert_eq!(exif.numbers(Ifd::Thumbnail, RATING_PERCENT), Some(vec![75]));
        assert_eq!(exif.numbers(Ifd::Thumbnail, orientation), Some(vec![3]));
        assert_eq!(exif.text(Ifd::Thumbnail, ARTIST).as_deref(), Some("New"));
        again
            .set(Property::Rating, &Value::Rating(-1))
            .expect("set");
        again
            .set(Property::ModifiedTime, &Value::Moment(christmas_eve(None)))
            .expect("set");
        let taken = written_again(&again);
        let exif = taken.exif().expect("EXIF");
        for tag in [RATING, RATING_PERCENT, DATE_TIME] {
            for ifd in [Ifd::Image, Ifd::Thumbnail] {
                assert_eq!(exif.entry(ifd, tag), None, "{tag:#06x}");
            }
        }
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    /// Each page of a TIFF may hold its own description, artist, software
    /// and copyright (TIFF 6.0, section 8): an edit writes the value into
    /// each page that holds it, IFD0's with them, and takes it out of none.
    #[test]
    fn an_edit_writes_a_tiff_s_attribute_into_every_page_that_holds_it() {
        let mut described = Exif::empty(Order::Little);
        described.set_text(Ifd::Image, IMAGE_DESCRIPTION, "Old");
        let mut other = Exif::empty(Order::Little);
        other.set_text(Ifd::Image, SOFTWARE, "Tool");
        let page = described.structure().chain[0].clone();
        let structure = crate::tiff::Structure {
            order: Order::Little,
            chain: vec![page.clone(), other.structure().chain[0].clone(), page],
        };
        let record =
            Record::read(&structure.written(&[]).expect("written").bytes).expect("a record");
        let edited = edit(&record, &[(Property::Description, Some(text("New")))]).expect("edited");
        let again = written_again(&edited);
        let descriptions: Vec<Option<&[u8]>> = again
            .exif()
            .expect("a structure")
            .structure()
            .chain
            .iter()
            .map(|page| {
                page.entry(IMAGE_DESCRIPTION)
                    .map(|entry| entry.value.as_slice())
            })
            .collect();
        assert_eq!(
            descriptions,
            [Some(b"New\0".as_slice()), None, Some(b"New\0".as_slice())]
        );
    }

    /// Verifies: REQ-METADATA-14, REQ-METADATA-16, REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// TIFF/EP (ISO 12234-2, 5.2) places the capture time, the exposure
    /// time and the ISO speed in IFD0, as a raw file -- a DNG among them --
    /// holds them: read as the Exif directory's forms, no carrier unread,
    /// kept by a strip of another class and taken out by one of theirs; an
    /// edit writes them where they are, and an exposure time edited makes
    /// no Exif directory.
    #[test]
    fn tiff_ep_s_placements_in_ifd0_are_read_as_the_exif_directory_s() {
        let mut exif = Exif::empty(Order::Little);
        exif.set_text(Ifd::Image, DATE_TIME_ORIGINAL, "2020:01:01 00:00:00");
        exif.set_fractions(Ifd::Image, EXPOSURE_TIME, &[(1, 250)]);
        exif.set_short(Ifd::Image, SENSITIVITY, 400);
        let file = exif.structure().written(&[]).expect("written").bytes;
        let record = Record::read(&file).expect("a record");
        assert_eq!(record.format(), crate::container::Format::Tiff);
        let capture = record.value(Property::CaptureTime);
        assert!(capture.is_some());
        assert_eq!(
            record.value(Property::ExposureTime),
            Some(Value::Fraction(1, 250))
        );
        assert_eq!(
            record.value(Property::Sensitivity),
            Some(Value::Number(400))
        );
        assert_eq!(record.held(&[]).unread, []);
        let stripped_of =
            |classes: &[Class]| written_again(&strip(&record, classes).expect("stripped"));
        let kept = stripped_of(&[Class::Personal]);
        assert_eq!(kept.value(Property::CaptureTime), capture);
        assert_eq!(
            kept.value(Property::ExposureTime),
            Some(Value::Fraction(1, 250))
        );
        let taken = stripped_of(&[Class::Descriptive, Class::Technical]);
        for property in [
            Property::CaptureTime,
            Property::ExposureTime,
            Property::Sensitivity,
        ] {
            assert_eq!(taken.value(property), None, "{}", property.word());
        }
        let mut edited = record.clone();
        edited
            .set(Property::ExposureTime, &Value::Fraction(1, 500))
            .expect("set");
        let again = written_again(&edited);
        let exif = again.exif().expect("a structure");
        assert_eq!(exif.directory(Ifd::Photo), None);
        assert_eq!(
            exif.directory(Ifd::Image)
                .and_then(|image| image.entry(EXPOSURE_TIME))
                .map(|entry| entry.value.len()),
            Some(8)
        );
        assert_eq!(
            exif.fractions(Ifd::Image, EXPOSURE_TIME),
            Some(vec![(1, 500)])
        );
        edited
            .set(
                Property::CaptureTime,
                &Value::Moment(christmas_eve(Some(5))),
            )
            .expect("set");
        let again = written_again(&edited);
        let exif = again.exif().expect("a structure");
        assert_eq!(
            exif.text(Ifd::Image, DATE_TIME_ORIGINAL).as_deref(),
            Some("2026:12:24 18:30:05")
        );
        assert_eq!(
            exif.directory(Ifd::Photo)
                .and_then(|photo| photo.entry(DATE_TIME_ORIGINAL)),
            None
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_rating_is_written_into_every_form_and_a_rejection_leaves_exif() {
        let record = record_of(&[
            exif_segment(|exif| {
                exif.set_short(Ifd::Image, RATING, 1);
                exif.set_short(Ifd::Image, RATING_PERCENT, 1);
            }),
            xmp_segment(|packet| simple(packet, xmp::XMP, "Rating", "1")),
        ]);
        let forms = |record: &Record| {
            (
                record
                    .exif()
                    .and_then(|exif| exif.numbers(Ifd::Image, RATING)),
                record
                    .exif()
                    .and_then(|exif| exif.numbers(Ifd::Image, RATING_PERCENT)),
                record
                    .xmp()
                    .and_then(|packet| packet.text(xmp::XMP, "Rating"))
                    .map(str::to_owned),
            )
        };
        // propkey.h sets four stars as 75 and five as 99.
        let rated = edit(&record, &[(Property::Rating, Some(Value::Rating(4)))]).expect("edited");
        assert_eq!(
            forms(&rated),
            (Some(vec![4]), Some(vec![75]), Some("4".to_owned()))
        );
        let five = edit(&rated, &[(Property::Rating, Some(Value::Rating(5)))]).expect("edited");
        assert_eq!(
            forms(&five),
            (Some(vec![5]), Some(vec![99]), Some("5".to_owned()))
        );
        // EXIF holds no rejection: its forms go, and XMP's says it.
        let rejected = edit(&five, &[(Property::Rating, Some(Value::Rating(-1)))]).expect("edited");
        let again = written_again(&rejected);
        assert_eq!(forms(&again), (None, None, Some("-1".to_owned())));
        assert_eq!(again.value(Property::Rating), Some(Value::Rating(-1)));
    }

    /// Verifies: REQ-METADATA-14. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_colour_space_reads_from_exifs_codes_and_dcfs_index() {
        // EXIF 3.0 (4.6.5): ColorSpace 1 is sRGB, 0xFFFF uncalibrated, and
        // no other value is defined. DCF 2.0: InteroperabilityIndex R98 is
        // the basic (sRGB) file, R03 the option (Adobe RGB) file, THM a
        // thumbnail's.
        let from_exif =
            |build: fn(&mut Exif)| record_of(&[exif_segment(build)]).value(Property::ColourSpace);
        let from_xmp = |code: &str| {
            record_of(&[xmp_segment(|packet| {
                simple(packet, xmp::EXIF, "ColorSpace", code);
            })])
            .value(Property::ColourSpace)
        };
        let rows = [
            (
                from_exif(|exif| exif.set_short(Ifd::Photo, COLOUR_SPACE, 0xffff)),
                Some(text("uncalibrated")),
            ),
            (
                from_exif(|exif| {
                    exif.set_short(Ifd::Photo, COLOUR_SPACE, 2);
                    exif.set_text(Ifd::Interoperability, INTEROPERABILITY_INDEX, "R03");
                }),
                Some(text("Adobe RGB")),
            ),
            (
                from_exif(|exif| {
                    exif.set_text(Ifd::Interoperability, INTEROPERABILITY_INDEX, "R98");
                }),
                Some(text("sRGB")),
            ),
            (
                from_exif(|exif| {
                    exif.set_text(Ifd::Interoperability, INTEROPERABILITY_INDEX, "THM");
                }),
                None,
            ),
            (from_xmp("1"), Some(text("sRGB"))),
            (from_xmp("65535"), Some(text("uncalibrated"))),
            (from_xmp("2"), None),
            (
                record_of(&[xmp_segment(|packet| {
                    simple(packet, xmp::PHOTOSHOP, "ICCProfile", "Display P3");
                })])
                .value(Property::ColourSpace),
                Some(text("Display P3")),
            ),
        ];
        let (read, expected): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        assert_eq!(read, expected);
    }

    /// Verifies: REQ-METADATA-14. Technique: partition. Oracle: specification.
    #[test]
    fn windows_keywords_and_authors_split_at_semicolons_and_its_title_does_not() {
        // Microsoft's XPKeywords and XPAuthor hold several texts parted by
        // semicolons, XPTitle one text.
        let record = record_of(&[exif_segment(|exif| {
            exif.set_windows_text(WINDOWS_KEYWORDS, "sea; dawn ;");
            exif.set_windows_text(WINDOWS_AUTHOR, "Ada;Grace");
            exif.set_windows_text(WINDOWS_TITLE, "Harbour; at dawn");
        })]);
        assert_eq!(
            [Property::Keywords, Property::Creator, Property::Title]
                .map(|property| record.value(property)),
            [
                Some(texts(&["sea", "dawn"])),
                Some(texts(&["Ada", "Grace"])),
                Some(text("Harbour; at dawn"))
            ]
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: state-transition. Oracle: specification.
    #[test]
    fn windows_keywords_are_written_joined_by_semicolons_and_taken_out() {
        let record = record_of(&[exif_segment(|exif| {
            exif.set_windows_text(WINDOWS_KEYWORDS, "old");
        })]);
        let keywords = |record: &Record| {
            record
                .exif()
                .and_then(|exif| exif.windows_text(WINDOWS_KEYWORDS))
        };
        let edited = edit(
            &record,
            &[(Property::Keywords, Some(texts(&["sea", "dawn"])))],
        )
        .expect("edited");
        let again = written_again(&edited);
        assert_eq!(keywords(&again), Some("sea;dawn".to_owned()));
        assert_eq!(
            again.value(Property::Keywords),
            Some(texts(&["sea", "dawn"]))
        );
        // Only the form held is written: no XMP is made.
        assert_eq!(again.xmp(), None);
        let removed = written_again(&edit(&again, &[(Property::Keywords, None)]).expect("edited"));
        assert_eq!(keywords(&removed), None);
        assert_eq!(removed.value(Property::Keywords), None);
    }

    /// Verifies: REQ-METADATA-14. Technique: partition. Oracle: specification.
    #[test]
    fn xmp_values_read_by_their_kind_and_exifs_fractions_as_rationals() {
        let record = record_of(&[
            exif_segment(|exif| exif.set_fractions(Ifd::Photo, EXPOSURE_TIME, &[(1, 250)])),
            xmp_segment(|packet| {
                // A language alternative without x-default reads as its
                // first item; a structure holds no text.
                packet.set_alternative(xmp::DC, "title", "de", "Hafen");
                packet.set(xmp::Property::new(
                    xmp::DC,
                    "description",
                    xmp::Value::Structure(vec![xmp::Property::new(
                        xmp::DC,
                        "field",
                        xmp::Value::Simple("a field".to_owned()),
                    )]),
                ));
                // No number: the next form is read, an rdf:Seq.
                simple(packet, xmp::EXIF_EX, "PhotographicSensitivity", "fast");
                packet.set_texts(xmp::EXIF, "ISOSpeedRatings", ArrayKind::Seq, &["400"]);
                // XMP Part 2: a Rational is "numerator/denominator".
                simple(packet, xmp::EXIF, "FNumber", "28/10");
            }),
        ]);
        assert_eq!(
            [
                Property::Title,
                Property::Description,
                Property::Sensitivity,
                Property::ExposureTime,
                Property::Aperture,
            ]
            .map(|property| record.value(property)),
            [
                Some(text("Hafen")),
                None,
                Some(Value::Number(400)),
                Some(Value::Fraction(1, 250)),
                Some(Value::Fraction(28, 10))
            ]
        );
    }

    /// Verifies: REQ-METADATA-14. Technique: partition. Oracle: specification.
    #[test]
    fn serial_numbers_read_as_every_one_held_each_once() {
        let record = record_of(&[
            exif_segment(|exif| {
                exif.set_text(Ifd::Photo, BODY_SERIAL, "SN-4711");
                exif.set_text(Ifd::Photo, LENS_SERIAL, "L-12");
            }),
            xmp_segment(|packet| {
                simple(packet, xmp::EXIF_EX, "BodySerialNumber", "SN-4711");
                simple(packet, AUX, "SerialNumber", "SN-0815");
            }),
        ]);
        assert_eq!(
            record.value(Property::SerialNumbers),
            Some(texts(&["SN-4711", "L-12", "SN-0815"]))
        );
    }

    /// Verifies: REQ-METADATA-15. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_moment_is_read_from_iim_or_from_xmp_first_as_the_digest_says() {
        let datasets = [
            (iptc::DATE_CREATED, "20251001"),
            (iptc::TIME_CREATED, "120000+0000"),
        ];
        let packet = || {
            xmp_segment(|packet| {
                simple(
                    packet,
                    xmp::PHOTOSHOP,
                    "DateCreated",
                    "2026-12-24T18:30:05+01:00",
                );
            })
        };
        let from_iim = Moment {
            year: 2025,
            month: Some(10),
            day: Some(1),
            clock: Some(Clock {
                hour: 12,
                minute: 0,
                second: Some(0),
                fraction: None,
            }),
            offset: Some(0),
        };
        let date_alone = Moment {
            clock: None,
            offset: None,
            ..from_iim.clone()
        };
        let rows = [
            // No digest: the IIM was not written with the XMP, and is read
            // first (MWG 2.0, 4.1.2).
            (
                record_of(&[packet(), resources_segment(&iim_section(&datasets, false))]),
                from_iim,
            ),
            // A digest that matches: the XMP is the newer, and read first.
            (
                record_of(&[packet(), resources_segment(&iim_section(&datasets, true))]),
                christmas_eve(Some(5)),
            ),
            // IIM is read where XMP holds no moment, whatever the digest;
            // its date alone where it holds no time.
            (
                record_of(&[resources_segment(&iim_section(
                    &[(iptc::DATE_CREATED, "20251001")],
                    true,
                ))]),
                date_alone,
            ),
        ];
        let (read, expected): (Vec<_>, Vec<_>) = rows
            .into_iter()
            .map(|(record, moment)| {
                (
                    record.value(Property::CaptureTime),
                    Some(Value::Moment(moment)),
                )
            })
            .unzip();
        assert_eq!(read, expected);
    }

    /// Verifies: REQ-METADATA-14. Technique: partition. Oracle: specification.
    #[test]
    fn a_place_is_read_from_xmps_gps_properties_where_exif_holds_none() {
        // XMP's GPSCoordinate, "DDD,MM,SSk" or "DDD,MM.mmk"; GPSAltitudeRef 1
        // is below sea level, and an absent one EXIF's default 0, above.
        let read = |altitude: &[(&str, &str)]| {
            record_of(&[xmp_segment(|packet| {
                simple(packet, xmp::EXIF, "GPSLatitude", "54,19,30N");
                simple(packet, xmp::EXIF, "GPSLongitude", "10,7.5E");
                for (local, text) in altitude {
                    simple(packet, xmp::EXIF, local, text);
                }
            })])
            .value(Property::Position)
        };
        assert_eq!(
            [
                read(&[("GPSAltitudeRef", "1"), ("GPSAltitude", "12/1")]),
                read(&[("GPSAltitude", "12/1")]),
                read(&[]),
            ],
            [
                Some(Value::Position(place(Some(-12_000)))),
                Some(Value::Position(place(Some(12_000)))),
                Some(Value::Position(place(None))),
            ]
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_place_in_xmp_alone_is_written_whole_there_and_nowhere_else() {
        let record = record_of(&[xmp_segment(|packet| {
            simple(packet, xmp::EXIF, "GPSLatitude", "1,0,0N");
            simple(packet, xmp::EXIF, "GPSLongitude", "1,0,0E");
            simple(packet, xmp::EXIF, "GPSAltitude", "5/1");
            simple(packet, xmp::EXIF, "GPSTimeStamp", "2020-01-01T00:00:00Z");
        })]);
        let edited = edit(
            &record,
            &[(Property::Position, Some(Value::Position(place(None))))],
        )
        .expect("edited");
        let again = written_again(&edited);
        let gps: Vec<(&str, Option<&str>)> = again.xmp().map_or_default(|packet| {
            packet
                .properties
                .iter()
                .map(|property| (property.name.local.as_str(), property.value.text()))
                .collect()
        });
        // EXIF 3.0's GPS version 2.3.0.0; the coordinates as
        // "DDD,MM.mmk", with eight decimals of a minute.
        assert_eq!(
            gps,
            [
                ("GPSVersionID", Some("2.3.0.0")),
                ("GPSLatitude", Some("54,19.50000000N")),
                ("GPSLongitude", Some("10,07.50000000E")),
            ]
        );
        assert_eq!(again.exif(), None);
        assert_eq!(
            again.value(Property::Position),
            Some(Value::Position(place(None)))
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_place_in_exif_alone_is_written_whole_there_and_nowhere_else() {
        let record = record_of(&[exif_segment(|exif| {
            exif.set_text(Ifd::Location, GPS_LATITUDE_REFERENCE, "S");
            exif.set_fractions(Ifd::Location, GPS_LATITUDE, &[(1, 1), (0, 1), (0, 1)]);
            exif.set_text(Ifd::Location, GPS_LONGITUDE_REFERENCE, "W");
            exif.set_fractions(Ifd::Location, GPS_LONGITUDE, &[(1, 1), (0, 1), (0, 1)]);
            exif.set_bytes(Ifd::Location, GPS_ALTITUDE_REFERENCE, &[0]);
            exif.set_fractions(Ifd::Location, GPS_ALTITUDE, &[(5, 1)]);
            exif.set_fractions(Ifd::Location, GPS_IMAGE_DIRECTION, &[(90, 1)]);
        })]);
        let edited = edit(
            &record,
            &[(Property::Position, Some(Value::Position(place(None))))],
        )
        .expect("edited");
        let again = written_again(&edited);
        let exif = again.exif().expect("EXIF");
        let tags: Vec<u16> = exif
            .directory(Ifd::Location)
            .map_or_default(|directory| directory.entries.iter().map(|entry| entry.tag).collect());
        assert_eq!(tags, [0, 1, 2, 3, 4]);
        // EXIF 3.0 (4.6.6): the version 2.3.0.0 as four BYTEs, and each
        // coordinate as degrees, minutes and seconds.
        assert_eq!(
            (
                exif.numbers(Ifd::Location, GPS_VERSION),
                exif.text(Ifd::Location, GPS_LATITUDE_REFERENCE),
                exif.fractions(Ifd::Location, GPS_LATITUDE),
                exif.text(Ifd::Location, GPS_LONGITUDE_REFERENCE),
                exif.fractions(Ifd::Location, GPS_LONGITUDE),
            ),
            (
                Some(vec![2, 3, 0, 0]),
                Some("N".to_owned()),
                Some(vec![(54, 1), (19, 1), (300_000_000, 10_000_000)]),
                Some("E".to_owned()),
                Some(vec![(10, 1), (7, 1), (300_000_000, 10_000_000)]),
            )
        );
        assert_eq!(again.xmp(), None);
        assert_eq!(
            again.value(Property::Position),
            Some(Value::Position(place(None)))
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_moment_exif_cannot_hold_takes_exifs_forms_out_and_xmp_keeps_it() {
        let record = record_of(&[
            exif_segment(|exif| {
                exif.set_text(Ifd::Photo, DATE_TIME_ORIGINAL, "2020:01:01 00:00:00");
                exif.set_text(Ifd::Photo, OFFSET_TIME_ORIGINAL, "+00:00");
                exif.set_text(Ifd::Photo, SUBSECOND_ORIGINAL, "5");
            }),
            xmp_segment(|packet| {
                simple(
                    packet,
                    xmp::PHOTOSHOP,
                    "DateCreated",
                    "2020-01-01T00:00:00.5Z",
                );
            }),
        ]);
        // EXIF 3.0's DateTimeOriginal holds the second; a moment without
        // it is no EXIF value, so EXIF's forms go rather than disagree.
        let minute = christmas_eve(None);
        let edited = edit(
            &record,
            &[(Property::CaptureTime, Some(Value::Moment(minute.clone())))],
        )
        .expect("edited");
        let again = written_again(&edited);
        assert_eq!(
            [DATE_TIME_ORIGINAL, OFFSET_TIME_ORIGINAL, SUBSECOND_ORIGINAL]
                .map(|tag| again.exif().and_then(|exif| exif.text(Ifd::Photo, tag))),
            [None, None, None]
        );
        assert_eq!(
            again
                .xmp()
                .and_then(|packet| packet.text(xmp::PHOTOSHOP, "DateCreated")),
            Some("2026-12-24T18:30+01:00")
        );
        assert_eq!(
            again.value(Property::CaptureTime),
            Some(Value::Moment(minute))
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_moment_is_written_into_the_forms_held_alone() {
        let moment = Value::Moment(christmas_eve(Some(5)));
        let in_xmp = record_of(&[xmp_segment(|packet| {
            simple(packet, xmp::PHOTOSHOP, "DateCreated", "2020-01-01");
        })]);
        let in_xmp = written_again(
            &edit(&in_xmp, &[(Property::CaptureTime, Some(moment.clone()))]).expect("edited"),
        );
        assert_eq!(in_xmp.exif(), None);
        assert_eq!(
            in_xmp
                .xmp()
                .and_then(|packet| packet.text(xmp::PHOTOSHOP, "DateCreated")),
            Some("2026-12-24T18:30:05+01:00")
        );
        let in_exif = record_of(&[exif_segment(|exif| {
            exif.set_text(Ifd::Photo, DATE_TIME_ORIGINAL, "2020:01:01 00:00:00");
        })]);
        let in_exif = written_again(
            &edit(&in_exif, &[(Property::CaptureTime, Some(moment.clone()))]).expect("edited"),
        );
        assert_eq!(in_exif.xmp(), None);
        assert_eq!(
            [DATE_TIME_ORIGINAL, OFFSET_TIME_ORIGINAL, SUBSECOND_ORIGINAL]
                .map(|tag| in_exif.exif().and_then(|exif| exif.text(Ifd::Photo, tag))),
            [
                Some("2026:12:24 18:30:05".to_owned()),
                Some("+01:00".to_owned()),
                None
            ]
        );
        assert_eq!(
            [in_xmp, in_exif].map(|record| record.value(Property::CaptureTime)),
            [Some(moment.clone()), Some(moment)]
        );
    }

    /// Verifies: REQ-METADATA-16. Technique: fault-injection. Oracle: invariant.
    #[test]
    fn a_value_no_form_of_its_property_can_hold_is_written_nowhere() {
        let rows = [
            // A moment given to a property that is no moment.
            (
                jpeg_of(&[xmp_segment(|packet| {
                    simple(packet, xmp::XMP, "CreatorTool", "Editor 1.0");
                })]),
                Property::Software,
                Value::Moment(christmas_eve(Some(5))),
            ),
            // A count, which is no value.
            (jpeg_of(&[]), Property::Thumbnails, Value::Present(1)),
            // A text for a container's part: the comment is kept as it is.
            (jpeg_of(&[comment("old")]), Property::Comment, text("new")),
        ];
        for (file, property, value) in rows {
            let mut record = Record::read(&file).expect("a record");
            record.set(property, &value).expect("set");
            assert_eq!(record.written().expect("written").bytes, file);
        }
    }

    /// Verifies: REQ-METADATA-16. Technique: partition. Oracle: specification.
    #[test]
    fn a_fraction_is_written_as_exifs_rational_and_xmps_rational() {
        let mut record = record_of(&[
            exif_segment(|exif| exif.set_fractions(Ifd::Photo, EXPOSURE_TIME, &[(1, 60)])),
            xmp_segment(|packet| simple(packet, xmp::EXIF, "ExposureTime", "1/60")),
        ]);
        record
            .set(Property::ExposureTime, &Value::Fraction(1, 250))
            .expect("set");
        let again = written_again(&record);
        // EXIF 3.0 (4.6.5): ExposureTime is one RATIONAL. XMP Part 2: a
        // Rational is "numerator/denominator".
        assert_eq!(
            again
                .exif()
                .and_then(|exif| exif.fractions(Ifd::Photo, EXPOSURE_TIME)),
            Some(vec![(1, 250)])
        );
        assert_eq!(
            again
                .xmp()
                .and_then(|packet| packet.text(xmp::EXIF, "ExposureTime")),
            Some("1/250")
        );
        assert_eq!(
            again.value(Property::ExposureTime),
            Some(Value::Fraction(1, 250))
        );
    }

    /// Verifies: REQ-METADATA-13. Technique: boundary. Oracle: specification.
    #[test]
    fn an_iim_text_past_its_maximum_is_cut_at_a_character_and_xmp_keeps_it_whole() {
        // IIM 4.2: City (2:90) holds at most 32 octets. An "a" and sixteen
        // e-acutes are 33 octets in UTF-8, the 32nd the first of an
        // e-acute, which goes whole.
        let city = format!("a{}", "\u{e9}".repeat(16));
        let record = record_of(&[
            xmp_segment(|packet| simple(packet, xmp::PHOTOSHOP, "City", "Kiel")),
            resources_segment(&iim_section(&[(iptc::CITY, "Kiel")], true)),
        ]);
        let edited = edit(&record, &[(Property::City, Some(text(&city)))]).expect("edited");
        let again = written_again(&edited);
        assert_eq!(
            again.iim().map(|iim| iim.texts(iptc::CITY)),
            Some(vec![format!("a{}", "\u{e9}".repeat(15))])
        );
        assert_eq!(
            again
                .xmp()
                .and_then(|packet| packet.text(xmp::PHOTOSHOP, "City")),
            Some(city.as_str())
        );
        // The digest says the IIM was written with the XMP, read first.
        assert_eq!(again.value(Property::City), Some(text(&city)));
    }

    /// Verifies: REQ-METADATA-19. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_edit_writes_no_packet_beside_one_that_does_not_read() {
        let file = jpeg_of(&[jpeg::xmp_segment(b"no packet").expect("a segment")]);
        let record = Record::read(&file).expect("a record");
        assert_eq!(
            record
                .unreadable()
                .iter()
                .map(|block| block.part)
                .collect::<Vec<_>>(),
            [Part::Xmp]
        );
        // A title's form where none is held is XMP's alone: the block that
        // does not read is carried as it is, and no second is written.
        let edited = edit(&record, &[(Property::Title, Some(text("Harbour")))]).expect("edited");
        assert_eq!(edited.written().expect("written").bytes, file);
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    #[test]
    fn a_strip_takes_out_a_thumbnail_resource_and_a_comment() {
        // Photoshop's resource 0x040C is its thumbnail, 0x03ED its
        // resolution, which no class holds: 72 pixels an inch each way.
        let resolution = [0, 72, 0, 0, 0, 1, 0, 1, 0, 72, 0, 0, 0, 1, 0, 1];
        let section = resources::Section {
            blocks: vec![block(0x03ed, &resolution), block(0x040c, b"thumbnail")],
            padding: 0,
        };
        let record = record_of(&[resources_segment(&section), comment("a comment")]);
        let read = |record: &Record| {
            [Property::Thumbnails, Property::Comment].map(|property| record.value(property))
        };
        assert_eq!(
            read(&record),
            [Some(Value::Present(1)), Some(text("a comment"))]
        );
        let stripped = written_again(
            &strip(&record, &[Class::Descriptive, Class::Derived]).expect("stripped"),
        );
        assert_eq!(read(&stripped), [None, None]);
        assert_eq!(resource_ids(&stripped), Some(vec![0x03ed]));
        assert_eq!(stripped.layout().all(Part::Comment).count(), 0);
    }

    /// Verifies: REQ-METADATA-16. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_png_text_form_is_written_and_taken_out() {
        // PNG (third edition, 11.3.3.2): Author is the keyword of the
        // image's creator.
        let file = png_of(&[png::text_chunk("Author", "Ada").expect("a chunk")]);
        let record = Record::read(&file).expect("a record");
        assert_eq!(record.value(Property::Creator), Some(texts(&["Ada"])));
        let renamed = written_again(
            &edit(&record, &[(Property::Creator, Some(texts(&["Grace"])))]).expect("edited"),
        );
        assert_eq!(renamed.value(Property::Creator), Some(texts(&["Grace"])));
        let removed = written_again(&edit(&renamed, &[(Property::Creator, None)]).expect("edited"));
        assert_eq!(removed.value(Property::Creator), None);
        assert_eq!(removed.layout().all(Part::Text).count(), 0);
    }

    /// Verifies: REQ-METADATA-13. Technique: state-transition. Oracle: specification.
    #[test]
    fn an_iim_left_with_no_value_goes_with_its_digest_and_other_resources_stay() {
        // IIM 4.2: the Record Version (2:00) is no value, only the
        // record's version.
        let mut section = iim_section(
            &[
                (iptc::RECORD_VERSION, "\0\u{4}"),
                (iptc::OBJECT_NAME, "Harbour"),
            ],
            true,
        );
        section.blocks.insert(0, block(0x03ed, b"resolution"));
        let record = record_of(&[resources_segment(&section)]);
        let edited = edit(&record, &[(Property::Title, None)]).expect("edited");
        assert_eq!(edited.iim, Some(Iim::default()));
        let again = written_again(&edited);
        assert_eq!(resource_ids(&again), Some(vec![0x03ed]));
        assert_eq!(again.iim(), None);
        assert_eq!(again.value(Property::Title), None);
    }

    /// Verifies: REQ-METADATA-13. Technique: partition. Oracle: specification.
    #[test]
    fn a_tiffs_iim_without_resources_is_written_as_its_own_value() {
        // TIFF/EP: IFD0's value 33723 holds an IIM stream. A TIFF's second
        // directory is its next page (TIFF 6.0, section 2), no thumbnail.
        let mut exif = Exif::empty(Order::Little);
        exif.set_bytes(
            Ifd::Image,
            TIFF_IPTC,
            &iim_of(&[(iptc::CITY, "Kiel")]).written(),
        );
        let mut structure = exif.structure().clone();
        structure.chain.push(Directory {
            entries: vec![Entry {
                tag: 0x0100,
                kind: 3,
                count: 1,
                value: vec![1, 0],
                place: None,
            }],
            ..Directory::default()
        });
        let file = structure.written(&[]).expect("written").bytes;
        let record = Record::read(&file).expect("a record");
        assert_eq!(record.value(Property::Thumbnails), None);
        let edited =
            edit(&record, &[(Property::City, Some(text("Kiel Harbour")))]).expect("edited");
        let again = written_again(&edited);
        assert_eq!(again.resources(), None);
        assert_eq!(
            again.iim().map(|iim| iim.texts(iptc::CITY)),
            Some(vec!["Kiel Harbour".to_owned()])
        );
        assert_eq!(again.value(Property::City), Some(text("Kiel Harbour")));
    }
}
