// SPDX-License-Identifier: Apache-2.0

//! The job a client asks a printer for, and its request's attributes: its
//! name and its person, its document's format, and the copies, sides,
//! colour mode and medium it is printed with.
//!
//! A ticket is held to what the printer says it supports before it is
//! sent ([`Ticket::held_to`]): a format it does not take, a number of
//! copies outside its range, a value it does not list, or an attribute it
//! does not honour where a job is created is refused here, naming what was
//! asked -- never left to the printer to substitute in silence. What it
//! leaves unnamed, the printer decides by its defaults.

use crate::message::{Attribute, Value};
use crate::printer::{Choices, Description};

/// The longest a job's or a person's name may be, in bytes: a `name`'s
/// most (RFC 8011 section 5.1.3).
pub const LONGEST_NAME: usize = 255;

/// A job asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// Its name: `job-name`.
    pub name: String,
    /// The person it is printed for: `requesting-user-name`.
    pub user: String,
    /// Its document's format: `document-format`, a media type.
    pub format: String,
    /// How many copies: `copies`, 1 unless asked.
    pub copies: i32,
    /// Its sides: `sides`, the printer's default where none.
    pub sides: Option<String>,
    /// Its colour mode: `print-color-mode`, the printer's default where
    /// none.
    pub colour_mode: Option<String>,
    /// Its medium: `media`, the printer's default where none.
    pub media: Option<String>,
}

atomos_error::error! {
    /// Why a ticket would not be printed as asked.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unsupported {
        /// A name longer than a name may be.
        #[error("the {attribute} is longer than 255 bytes")]
        Long {
            /// Which name.
            attribute: &'static str,
        },
        /// A document format the printer does not take.
        #[error("the printer takes no documents of {format}")]
        Format {
            /// The format asked.
            format: String,
        },
        /// More or fewer copies than the printer makes.
        #[error("the printer makes no {copies} copies")]
        Copies {
            /// The number asked.
            copies: i32,
        },
        /// A value the printer does not list for its attribute.
        #[error("the printer supports no {attribute} {value}")]
        Value {
            /// The attribute.
            attribute: &'static str,
            /// The value asked.
            value: String,
        },
        /// An attribute the printer does not honour where a job is created.
        #[error("the printer does not honour {attribute} where a job is created")]
        Unhonoured {
            /// The attribute.
            attribute: &'static str,
        },
    }
}

impl Ticket {
    /// A job of `name` for `user`, its document of `format`: one copy, and
    /// the printer's defaults for the rest.
    #[must_use]
    pub fn new(name: &str, user: &str, format: &str) -> Self {
        Self {
            name: name.to_owned(),
            user: user.to_owned(),
            format: format.to_owned(),
            copies: 1,
            sides: None,
            colour_mode: None,
            media: None,
        }
    }

    /// Whether `printer` would print the ticket as asked.
    ///
    /// # Errors
    ///
    /// [`Unsupported`] for the first of its attributes the printer would
    /// not print as asked.
    pub fn held_to(&self, printer: &Description) -> Result<(), Unsupported> {
        for (attribute, name) in [
            ("job-name", &self.name),
            ("requesting-user-name", &self.user),
        ] {
            if name.len() > LONGEST_NAME {
                return Err(Unsupported::Long { attribute });
            }
        }
        if !printer.takes(&self.format) {
            return Err(Unsupported::Format {
                format: self.format.clone(),
            });
        }
        if self.copies != 1 {
            honoured(printer, "copies")?;
            match printer.copies {
                Some((lower, upper)) if (lower..=upper).contains(&self.copies) => {}
                _ => {
                    return Err(Unsupported::Copies {
                        copies: self.copies,
                    });
                }
            }
        }
        for (attribute, asked, choices) in [
            ("sides", &self.sides, &printer.sides),
            ("print-color-mode", &self.colour_mode, &printer.colour_modes),
            ("media", &self.media, &printer.media),
        ] {
            if let Some(value) = asked {
                honoured(printer, attribute)?;
                listed(attribute, value, choices)?;
            }
        }
        Ok(())
    }

    /// The request's operation attributes after the printer's address and
    /// the person: the job's name and the document's format -- Print-Job's
    /// and Validate-Job's.
    pub(crate) fn operation_attributes(&self) -> Vec<Attribute> {
        let mut attributes = self.creation_attributes();
        attributes.extend(self.document_attributes());
        attributes
    }

    /// Create-Job's operation attributes after the printer's address and
    /// the person: the job's name alone, its document's format being Send-Document's (RFC 8011
    /// section 4.2.4).
    pub(crate) fn creation_attributes(&self) -> Vec<Attribute> {
        vec![Attribute::new("job-name", vec![Value::name(&self.name)])]
    }

    /// Send-Document's operation attributes after the job's number and the
    /// person: the document's format.
    pub(crate) fn document_attributes(&self) -> Vec<Attribute> {
        vec![Attribute::new(
            "document-format",
            vec![Value::MimeMediaType(self.format.clone())],
        )]
    }

    /// The request's job attributes: those the ticket names.
    pub(crate) fn job_attributes(&self) -> Vec<Attribute> {
        let mut attributes = Vec::new();
        if self.copies != 1 {
            attributes.push(Attribute::new("copies", vec![Value::Integer(self.copies)]));
        }
        for (attribute, asked) in [
            ("sides", &self.sides),
            ("print-color-mode", &self.colour_mode),
            ("media", &self.media),
        ] {
            if let Some(value) = asked {
                attributes.push(Attribute::new(attribute, vec![Value::keyword(value)]));
            }
        }
        attributes
    }
}

/// Whether `printer` honours `attribute` where a job is created: it says
/// so in `job-creation-attributes-supported`.
fn honoured(printer: &Description, attribute: &'static str) -> Result<(), Unsupported> {
    if printer
        .creation
        .iter()
        .any(|honoured| honoured == attribute)
    {
        Ok(())
    } else {
        Err(Unsupported::Unhonoured { attribute })
    }
}

/// Whether `choices` list `value` for `attribute`.
fn listed(attribute: &'static str, value: &str, choices: &Choices) -> Result<(), Unsupported> {
    if choices.supported.iter().any(|supported| supported == value) {
        Ok(())
    } else {
        Err(Unsupported::Value {
            attribute,
            value: value.to_owned(),
        })
    }
}
