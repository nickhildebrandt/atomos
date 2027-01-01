// SPDX-License-Identifier: Apache-2.0

//! What a printer says of itself in its answer to Get-Printer-Attributes
//! (RFC 8011 section 5.4; PWG 5100.14): its name and state, the addresses
//! it is reached at with their security and authentication, the versions
//! and operations it speaks, the document formats it takes, and the media,
//! sides, colour modes and copies a job may ask for.
//!
//! The attributes RFC 8011 makes every printer say, and that a client
//! needs, are required: `printer-uri-supported` with its
//! `uri-security-supported` and `uri-authentication-supported`, value for
//! value; `printer-name`, `printer-state` and `printer-state-reasons`,
//! `printer-is-accepting-jobs`, `ipp-versions-supported`,
//! `operations-supported` and `document-format-supported`. An answer that
//! lacks one is refused rather than read in part, and so is one whose
//! attribute has a value of another type.

use crate::Unusable;
use crate::attributes;
use crate::message::{self, Message, Resolution, Tag};
use crate::operation::Operation;

/// The attributes the description is read from, as a client asks for
/// them in `requested-attributes`.
pub const REQUESTED: [&str; 29] = [
    "printer-uri-supported",
    "uri-security-supported",
    "uri-authentication-supported",
    "printer-name",
    "printer-info",
    "printer-location",
    "printer-more-info",
    "printer-make-and-model",
    "printer-uuid",
    "printer-state",
    "printer-state-reasons",
    "printer-state-message",
    "printer-is-accepting-jobs",
    "ipp-versions-supported",
    "operations-supported",
    "document-format-supported",
    "media-supported",
    "media-default",
    "sides-supported",
    "sides-default",
    "print-color-mode-supported",
    "print-color-mode-default",
    "copies-supported",
    "job-creation-attributes-supported",
    "ipp-features-supported",
    "pwg-raster-document-type-supported",
    "pwg-raster-document-resolution-supported",
    "pwg-raster-document-sheet-back",
    "urf-supported",
];

/// A printer's description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// Its name.
    pub name: String,
    /// Its make and model, where it says them.
    pub make_and_model: Option<String>,
    /// What its administrator says of it, where anything.
    pub info: Option<String>,
    /// Where it stands, where it says.
    pub location: Option<String>,
    /// Where more is said of it -- its own pages, as a rule -- where it
    /// says.
    pub more_info: Option<String>,
    /// Its UUID, a `urn:uuid:` URI, where it says one.
    pub uuid: Option<String>,
    /// Its state.
    pub state: State,
    /// Why it is in its state, `none` left out: `media-empty-error`,
    /// `toner-low-warning` and their kind.
    pub reasons: Vec<String>,
    /// What it says of its state for a person, where anything.
    pub message: Option<String>,
    /// Whether it takes jobs now.
    pub accepting: bool,
    /// The addresses it is reached at.
    pub endpoints: Vec<Endpoint>,
    /// The versions of IPP it speaks: `1.1`, `2.0`.
    pub versions: Vec<String>,
    /// The codes of the operations it supports.
    pub operations: Vec<i32>,
    /// The document formats it takes.
    pub formats: Vec<String>,
    /// The media a job may ask for.
    pub media: Choices,
    /// The sides a job may be printed on.
    pub sides: Choices,
    /// The colour modes a job may ask for.
    pub colour_modes: Choices,
    /// The least and the most copies a job may ask for; none where the
    /// printer makes one copy alone.
    pub copies: Option<(i32, i32)>,
    /// The job's attributes it honours where a job is created.
    pub creation: Vec<String>,
    /// The features of IPP it says it has: `ipp-everywhere` among them for
    /// a printer of PWG 5100.14.
    pub features: Vec<String>,
    /// What it says of the PWG Raster it takes (PWG 5102.4; PWG 5100.14
    /// section 5.6, which every IPP Everywhere printer takes), as it says
    /// it: nothing where it says nothing.
    pub pwg_raster: PwgRaster,
    /// What it says of the Apple Raster it takes (`urf-supported`): its
    /// keywords, `CP1`, `RS300`, `W8`, `SRGB24` and their kind, as it says
    /// them; none where it says none.
    pub urf: Vec<String>,
}

/// What a printer says of the PWG Raster it takes (PWG 5100.14 section
/// 5.6.2): each as it says it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PwgRaster {
    /// Its colour spaces and bit depths,
    /// `pwg-raster-document-type-supported`: `black_1`, `sgray_8`,
    /// `srgb_8` and their kind.
    pub types: Vec<String>,
    /// Its resolutions, `pwg-raster-document-resolution-supported`.
    pub resolutions: Vec<Resolution>,
    /// How it lays the back of a sheet printed on both sides,
    /// `pwg-raster-document-sheet-back`: `normal`, `flipped`, `rotated`
    /// or `manual-tumble`; none where it says none.
    pub sheet_back: Option<String>,
}

/// The values a job's attribute may take on the printer, and the one it
/// takes where a job names none.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Choices {
    /// The values supported.
    pub supported: Vec<String>,
    /// The default, where the printer says one.
    pub default: Option<String>,
}

/// An address a printer is reached at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The address: an `ipp` or `ipps` URI.
    pub uri: String,
    /// The security it is reached with: `tls`, or `none`.
    pub security: String,
    /// How a client authenticates there: `none`, `requesting-user-name`,
    /// `basic`, `digest`, `certificate`, `negotiate` or `oauth`.
    pub authentication: String,
}

/// A printer's state (RFC 8011 section 5.4.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// 3: it takes a job at once.
    Idle,
    /// 4: it is printing.
    Processing,
    /// 5: it stopped, for the reasons it says.
    Stopped,
}

impl State {
    /// The state of `number`; none for a number RFC 8011 gives none.
    #[must_use]
    pub fn of(number: i32) -> Option<Self> {
        match number {
            3 => Some(Self::Idle),
            4 => Some(Self::Processing),
            5 => Some(Self::Stopped),
            _ => None,
        }
    }

    /// Its name, as RFC 8011 writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Processing => "processing",
            Self::Stopped => "stopped",
        }
    }
}

impl Description {
    /// Whether it supports `operation`.
    #[must_use]
    pub fn supports(&self, operation: Operation) -> bool {
        self.operations.contains(&i32::from(operation.code()))
    }

    /// Whether it takes documents of `format`.
    #[must_use]
    pub fn takes(&self, format: &str) -> bool {
        self.formats
            .iter()
            .any(|taken| taken.eq_ignore_ascii_case(format))
    }
}

/// The description a printer's answer to Get-Printer-Attributes,
/// `input`, gives.
///
/// # Errors
///
/// [`Unusable`] where it is no IPP message, its status is no success, or
/// it lacks an attribute the description requires or has one of another
/// type.
pub fn read(input: &[u8]) -> Result<Description, Unusable> {
    described(&message::read(input)?)
}

/// The description `message`, a printer's answer to
/// Get-Printer-Attributes, gives.
pub(crate) fn described(message: &Message) -> Result<Description, Unusable> {
    attributes::done(message)?;
    let group = message.group(Tag::Printer).ok_or(Unusable::Missing {
        attribute: "printer-attributes-tag",
    })?;
    let uris = attributes::required_strings(group, "printer-uri-supported")?;
    let security = attributes::required_strings(group, "uri-security-supported")?;
    let authentication = attributes::required_strings(group, "uri-authentication-supported")?;
    if security.len() != uris.len() {
        return Err(Unusable::Invalid {
            attribute: "uri-security-supported",
        });
    }
    if authentication.len() != uris.len() {
        return Err(Unusable::Invalid {
            attribute: "uri-authentication-supported",
        });
    }
    let endpoints = uris
        .into_iter()
        .zip(security)
        .zip(authentication)
        .map(|((uri, security), authentication)| Endpoint {
            uri,
            security,
            authentication,
        })
        .collect();
    let state = attributes::number(group, "printer-state")?
        .ok_or(Unusable::Missing {
            attribute: "printer-state",
        })
        .and_then(|number| {
            State::of(number).ok_or(Unusable::Invalid {
                attribute: "printer-state",
            })
        })?;
    let mut reasons = attributes::required_strings(group, "printer-state-reasons")?;
    reasons.retain(|reason| reason != "none");
    let accepting =
        attributes::boolean(group, "printer-is-accepting-jobs")?.ok_or(Unusable::Missing {
            attribute: "printer-is-accepting-jobs",
        })?;
    let operations =
        attributes::numbers(group, "operations-supported")?.ok_or(Unusable::Missing {
            attribute: "operations-supported",
        })?;
    let copies = attributes::range(group, "copies-supported")?;
    if copies.is_some_and(|(lower, _)| lower < 1) {
        return Err(Unusable::Invalid {
            attribute: "copies-supported",
        });
    }
    Ok(Description {
        name: attributes::string(group, "printer-name")?.ok_or(Unusable::Missing {
            attribute: "printer-name",
        })?,
        make_and_model: attributes::string(group, "printer-make-and-model")?,
        info: attributes::string(group, "printer-info")?,
        location: attributes::string(group, "printer-location")?,
        more_info: attributes::string(group, "printer-more-info")?,
        uuid: attributes::string(group, "printer-uuid")?,
        state,
        reasons,
        message: attributes::string(group, "printer-state-message")?,
        accepting,
        endpoints,
        versions: attributes::required_strings(group, "ipp-versions-supported")?,
        operations,
        formats: attributes::required_strings(group, "document-format-supported")?,
        media: Choices {
            supported: attributes::strings(group, "media-supported")?,
            default: attributes::string(group, "media-default")?,
        },
        sides: Choices {
            supported: attributes::strings(group, "sides-supported")?,
            default: attributes::string(group, "sides-default")?,
        },
        colour_modes: Choices {
            supported: attributes::strings(group, "print-color-mode-supported")?,
            default: attributes::string(group, "print-color-mode-default")?,
        },
        copies,
        creation: attributes::strings(group, "job-creation-attributes-supported")?,
        features: attributes::strings(group, "ipp-features-supported")?,
        pwg_raster: PwgRaster {
            types: attributes::strings(group, "pwg-raster-document-type-supported")?,
            resolutions: attributes::resolutions(
                group,
                "pwg-raster-document-resolution-supported",
            )?,
            sheet_back: attributes::string(group, "pwg-raster-document-sheet-back")?,
        },
        urf: attributes::strings(group, "urf-supported")?,
    })
}
