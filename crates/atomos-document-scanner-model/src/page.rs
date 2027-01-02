// SPDX-License-Identifier: GPL-3.0-or-later

//! A page of the document (upstream's `src/page.vala`): the page as the
//! scanner handed it over, its rotation, and its crop.
//!
//! The scanned bytes are kept as they came -- a PNG or JPEG is a tenth of
//! its pixels or less -- and decoded where the page is shown or saved, so
//! that a document of many pages does not hold them all decoded. A page is
//! decoded once when it is taken in ([`Scan::taken`]), by the decode
//! helper in the program: its size and samples are the frame's, and the
//! pixels of that decode are the caller's to show.
//!
//! The crop is a rectangle of the page as it is shown, turned: it turns
//! with the page, as upstream's does. A crop is a paper size of the one
//! catalogue of paper sizes (`atomos_quantity_notation::paper`) centred on
//! the page, by the page's resolution and in the page's own orientation,
//! or the person's own,
//! which starts at four fifths of the page, centred, as upstream's does;
//! a crop is held within the page whatever is done to it.

use std::sync::Arc;

use atomos_quantity_notation::paper::Paper;

use crate::pixels::{Colours, Decoder, Header, Pixels, Rectangle, Rotation, Undecodable};

/// A page as the scanner handed it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    media: String,
    bytes: Arc<[u8]>,
    header: Header,
    colours: Colours,
    resolution: u32,
}

impl Scan {
    /// The page of `bytes` in the media type `media`, scanned at
    /// `resolution` dots per inch, decoded once by `decoder`: the scan,
    /// its size and samples its frame's and its colours as that decode
    /// found them, and the pixels of that decode.
    ///
    /// # Errors
    ///
    /// [`Undecodable`] where its format is not one the app decodes, or the
    /// decoder refuses it.
    pub fn taken(
        decoder: &dyn Decoder,
        media: &str,
        bytes: Vec<u8>,
        resolution: u32,
    ) -> Result<(Self, Pixels), Undecodable> {
        let page = decoder.decoded(media, &bytes)?;
        let scan = Self {
            media: media.to_owned(),
            bytes: bytes.into(),
            header: page.pixels.header(),
            colours: page.colours,
            resolution: resolution.max(1),
        };
        Ok((scan, page.pixels))
    }

    /// Its media type.
    #[must_use]
    pub fn media(&self) -> &str {
        &self.media
    }

    /// Its bytes, as the scanner sent them.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Its size and samples.
    #[must_use]
    pub fn header(&self) -> Header {
        self.header
    }

    /// Whether its colours are as the scanner stored them, or were
    /// converted into sRGB as it was decoded.
    #[must_use]
    pub fn colours(&self) -> Colours {
        self.colours
    }

    /// Its resolution in dots per inch.
    #[must_use]
    pub fn resolution(&self) -> u32 {
        self.resolution
    }

    /// Its pixels, decoded again by `decoder`.
    ///
    /// # Errors
    ///
    /// [`Undecodable`] where the decoder refuses it.
    pub fn decoded(&self, decoder: &dyn Decoder) -> Result<Pixels, Undecodable> {
        decoder
            .decoded(&self.media, &self.bytes)
            .map(|decoded| decoded.pixels)
    }
}

/// A page's crop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Crop {
    /// The paper size it is, or none for the person's own.
    pub paper: Option<Paper>,
    /// The part of the page kept, as the page is shown.
    pub rectangle: Rectangle,
}

/// A crop chosen in the crop menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CropChoice {
    /// No crop.
    None,
    /// A paper size of the catalogue.
    Paper(Paper),
    /// The person's own.
    Custom,
}

impl CropChoice {
    /// The word the crop action names it by, upstream's.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Paper(paper) => paper.name,
            Self::Custom => "custom",
        }
    }

    /// The choice `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        match word {
            "none" => Some(Self::None),
            "custom" => Some(Self::Custom),
            _ => Paper::named(word).map(Self::Paper),
        }
    }
}

/// A page of the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    scan: Arc<Scan>,
    rotation: Rotation,
    crop: Option<Crop>,
}

impl Page {
    /// `scan` as a page, upright and whole.
    #[must_use]
    pub fn new(scan: Scan) -> Self {
        Self {
            scan: Arc::new(scan),
            rotation: Rotation::Upright,
            crop: None,
        }
    }

    /// What was scanned.
    #[must_use]
    pub fn scan(&self) -> &Scan {
        &self.scan
    }

    /// Its rotation.
    #[must_use]
    pub fn rotation(&self) -> Rotation {
        self.rotation
    }

    /// Its crop.
    #[must_use]
    pub fn crop(&self) -> Option<Crop> {
        self.crop
    }

    /// The crop as the crop menu chooses it.
    #[must_use]
    pub fn crop_choice(&self) -> CropChoice {
        match self.crop {
            None => CropChoice::None,
            Some(Crop {
                paper: Some(size), ..
            }) => CropChoice::Paper(size),
            Some(_) => CropChoice::Custom,
        }
    }

    /// Its width as shown, turned.
    #[must_use]
    pub fn width(&self) -> u32 {
        let header = self.scan.header;
        if self.rotation.sideways() {
            header.height
        } else {
            header.width
        }
    }

    /// Its height as shown.
    #[must_use]
    pub fn height(&self) -> u32 {
        let header = self.scan.header;
        if self.rotation.sideways() {
            header.width
        } else {
            header.height
        }
    }

    /// Turned a quarter anticlockwise, its crop with it.
    pub fn rotate_left(&mut self) {
        let width = self.width();
        if let Some(crop) = &mut self.crop {
            let rectangle = crop.rectangle;
            crop.rectangle = Rectangle {
                x: rectangle.y,
                y: width - (rectangle.x + rectangle.width),
                width: rectangle.height,
                height: rectangle.width,
            };
        }
        self.rotation = self.rotation.left();
    }

    /// Turned a quarter clockwise, its crop with it.
    pub fn rotate_right(&mut self) {
        let height = self.height();
        if let Some(crop) = &mut self.crop {
            let rectangle = crop.rectangle;
            crop.rectangle = Rectangle {
                x: height - (rectangle.y + rectangle.height),
                y: rectangle.x,
                width: rectangle.height,
                height: rectangle.width,
            };
        }
        self.rotation = self.rotation.right();
    }

    /// Cropped as `choice` says: a paper size centred, the person's own at
    /// four fifths of the page, or none. A paper size larger than the page
    /// is cut to it.
    pub fn set_crop(&mut self, choice: CropChoice) {
        let (width, height) = (self.width(), self.height());
        self.crop = match choice {
            CropChoice::None => None,
            CropChoice::Paper(size) => {
                let (mut across, mut down) = size.size();
                if width > height {
                    (across, down) = (down, across);
                }
                let resolution = u64::from(self.scan.resolution);
                // Hundredths of a millimetre, 2540 to the inch.
                let pixels = |hundredths: u32, within: u32| {
                    let length = (u64::from(hundredths) * resolution + 1270) / 2540;
                    u32::try_from(length).unwrap_or(u32::MAX).clamp(1, within)
                };
                Some(centred(
                    Some(size),
                    (pixels(across, width), pixels(down, height)),
                    (width, height),
                ))
            }
            CropChoice::Custom => Some(centred(
                None,
                (four_fifths(width), four_fifths(height)),
                (width, height),
            )),
        };
    }

    /// The crop turned a quarter about its centre, held within the page; a
    /// paper size turned stays that size where the page holds it turned,
    /// and is the person's own crop where the page cuts it (upstream's
    /// `rotate_crop`, which lets a crop overrun the page).
    pub fn rotate_crop(&mut self) {
        let (width, height) = (self.width(), self.height());
        if let Some(crop) = &mut self.crop {
            let rectangle = crop.rectangle;
            let (across, down) = (rectangle.height.min(width), rectangle.width.min(height));
            if (across, down) != (rectangle.height, rectangle.width) {
                crop.paper = None;
            }
            let centre_x = rectangle.x + rectangle.width / 2;
            let centre_y = rectangle.y + rectangle.height / 2;
            crop.rectangle = Rectangle {
                x: centre_x.saturating_sub(across / 2).min(width - across),
                y: centre_y.saturating_sub(down / 2).min(height - down),
                width: across,
                height: down,
            };
        }
    }

    /// The crop made `rectangle`, as a person drags its edges: held within
    /// the page and at least a pixel each way; the person's own from then
    /// on, unless it kept a paper size's width and height. A page without
    /// a crop is left so.
    pub fn set_crop_rectangle(&mut self, rectangle: Rectangle) {
        let (width, height) = (self.width(), self.height());
        if let Some(crop) = &mut self.crop {
            let kept = held(rectangle, (width, height));
            if (kept.width, kept.height) != (crop.rectangle.width, crop.rectangle.height) {
                crop.paper = None;
            }
            crop.rectangle = kept;
        }
    }

    /// The crop `crop` as it was kept -- its paper size, if any, and its
    /// rectangle, held within the page -- whatever crop the page had: a
    /// draft's crop read back, a turned paper size staying that size.
    pub(crate) fn restore_crop(&mut self, crop: Crop) {
        self.crop = Some(Crop {
            paper: crop.paper,
            rectangle: held(crop.rectangle, (self.width(), self.height())),
        });
    }

    /// The page as it is saved: decoded by `decoder`, turned and cropped.
    ///
    /// # Errors
    ///
    /// [`Undecodable`] where the decoder refuses it.
    pub fn composed(&self, decoder: &dyn Decoder) -> Result<Pixels, Undecodable> {
        let turned = self.scan.decoded(decoder)?.rotated(self.rotation);
        Ok(match self.crop {
            Some(crop) => turned.cropped(crop.rectangle).unwrap_or(turned),
            None => turned,
        })
    }
}

/// Four fifths of `length`, rounded, at least a pixel.
fn four_fifths(length: u32) -> u32 {
    u32::try_from((u64::from(length) * 4 + 2) / 5)
        .unwrap_or(u32::MAX)
        .max(1)
}

/// A crop of `(width, height)` centred on a page of `(across, down)`.
fn centred(paper: Option<Paper>, (width, height): (u32, u32), (across, down): (u32, u32)) -> Crop {
    Crop {
        paper,
        rectangle: Rectangle {
            x: (across - width) / 2,
            y: (down - height) / 2,
            width,
            height,
        },
    }
}

/// `rectangle` held within a page of `width` by `height`: its corner on the
/// page, and at least a pixel wide and high, reaching no further than the
/// page's edges.
fn held(rectangle: Rectangle, (width, height): (u32, u32)) -> Rectangle {
    let x = rectangle.x.min(width - 1);
    let y = rectangle.y.min(height - 1);
    Rectangle {
        x,
        y,
        width: rectangle.width.clamp(1, width - x),
        height: rectangle.height.clamp(1, height - y),
    }
}
