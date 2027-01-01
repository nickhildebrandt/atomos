// SPDX-License-Identifier: GPL-3.0-or-later

//! `de.ts13.atomos.Scanner` on the wire (decision 0224;
//! `crates/atomos-scand/data/de.ts13.atomos.Scanner.varlink`): the calls the
//! app makes, and each reply read into the Document Scanner's records
//! (`atomos_document_scanner_model::scanner`), held to the interface's
//! types and bounds. A reply that says anything else is malformed, never
//! taken in part.
//!
//! The readers take a reply as the one Varlink client hands it over; the
//! afl target `read_scanner_reply` reads replies from bytes first.

use atomos_document_scanner_model::scanner::{
    Capabilities, Condition, Input, Key, Mode, Progress, Refusal, Request, Scanner, Source,
};
use atomos_json::{Map, Value};
use atomos_varlink::message::{Call, Reply};

/// The interface's name.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("Scanner");

/// The full name of the interface's `member`.
#[must_use]
pub fn method(member: &str) -> String {
    format!("{INTERFACE}.{member}")
}

/// The call that asks for the scan `request` names, its replies
/// streamed.
#[must_use]
pub fn scan(request: &Request) -> Call {
    let mut parameters = Map::new();
    parameters.insert("scanner".to_owned(), Value::from(request.scanner.clone()));
    parameters.insert("input".to_owned(), Value::from(request.input.word()));
    if let Some(duplex) = request.duplex {
        parameters.insert("duplex".to_owned(), Value::from(duplex));
    }
    if let Some(mode) = request.mode {
        parameters.insert("mode".to_owned(), Value::from(mode.word()));
    }
    if let Some(resolution) = request.resolution {
        parameters.insert("resolution".to_owned(), Value::from(resolution));
    }
    if let Some(region) = request.region {
        let mut written = Map::new();
        written.insert("x".to_owned(), Value::from(region.x));
        written.insert("y".to_owned(), Value::from(region.y));
        written.insert("width".to_owned(), Value::from(region.width));
        written.insert("height".to_owned(), Value::from(region.height));
        parameters.insert("region".to_owned(), Value::Object(written));
    }
    let mut call = Call::new(&method("Scan"), parameters);
    call.more = true;
    call
}

atomos_error::error! {
    /// A reply the app cannot take.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The service refused.
        Refused(Refusal),
        /// The reply breaks the interface: `field` is missing or not of its
        /// type.
        Malformed {
            /// The field.
            field: &'static str,
        },
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(..) => formatter.write_str("the scan service refused the call"),
            Self::Malformed { field } => {
                write!(formatter, "the scan service's reply has no valid {field}")
            }
        }
    }
}

/// The scanners a `ListScanners` reply names.
///
/// # Errors
///
/// [`Error::Refused`] for an error reply, [`Error::Malformed`] where a
/// field is missing or of another type.
pub fn scanners(reply: &Reply) -> Result<Vec<Scanner>, Error> {
    refused(reply)?;
    array(&reply.parameters, "scanners")?
        .iter()
        .map(|scanner| {
            let scanner = object(scanner, "scanners")?;
            Ok(Scanner {
                id: string(scanner, "id")?,
                name: string(scanner, "name")?,
                address: string(scanner, "address")?,
                secure: boolean(scanner, "secure")?,
                key_confirmed: boolean(scanner, "keyConfirmed")?,
            })
        })
        .collect()
}

/// The capabilities a `GetCapabilities` reply names.
///
/// # Errors
///
/// As [`scanners`].
pub fn capabilities(reply: &Reply) -> Result<Capabilities, Error> {
    refused(reply)?;
    let sources = array(&reply.parameters, "sources")?
        .iter()
        .map(source)
        .collect::<Result<_, _>>()?;
    Ok(Capabilities {
        make_and_model: string(&reply.parameters, "makeAndModel")?,
        sources,
    })
}

/// One source of a `GetCapabilities` reply.
fn source(value: &Value) -> Result<Source, Error> {
    let source = object(value, "sources")?;
    let modes = array(source, "modes")?
        .iter()
        .map(|mode| {
            mode.as_str()
                .and_then(Mode::of)
                .ok_or(Error::Malformed { field: "modes" })
        })
        .collect::<Result<_, _>>()?;
    let resolutions = array(source, "resolutions")?
        .iter()
        .map(|resolution| whole(resolution, "resolutions"))
        .collect::<Result<_, _>>()?;
    let formats = array(source, "formats")?
        .iter()
        .map(|format| {
            format
                .as_str()
                .map(str::to_owned)
                .ok_or(Error::Malformed { field: "formats" })
        })
        .collect::<Result<_, _>>()?;
    Ok(Source {
        input: Input::of(&string(source, "input")?).ok_or(Error::Malformed { field: "input" })?,
        duplex: boolean(source, "duplex")?,
        modes,
        resolutions,
        min_width: number(source, "minWidth")?,
        max_width: number(source, "maxWidth")?,
        min_height: number(source, "minHeight")?,
        max_height: number(source, "maxHeight")?,
        formats,
        lossless: boolean(source, "lossless")?,
    })
}

/// What a reply of a scan says.
///
/// # Errors
///
/// As [`scanners`]; a reply that is none of a page begun, a page ended and
/// the scan finished is malformed.
pub fn progress(reply: &Reply) -> Result<Progress, Error> {
    refused(reply)?;
    let parameters = &reply.parameters;
    if parameters.contains_key("pages") {
        return Ok(Progress::Finished {
            pages: number(parameters, "pages")?,
            lossy: boolean(parameters, "lossy")?,
        });
    }
    let page = number(parameters, "page")?;
    if parameters.contains_key("descriptor") {
        let descriptor: u32 = number(parameters, "descriptor")?;
        return Ok(Progress::Began {
            page,
            // A number beyond the reply's descriptors is refused where it
            // is looked up.
            descriptor: usize::try_from(descriptor).unwrap_or(usize::MAX),
        });
    }
    Ok(Progress::Ended {
        page,
        format: string(parameters, "format")?,
        bytes: parameters
            .get("bytes")
            .and_then(Value::as_u64)
            .ok_or(Error::Malformed { field: "bytes" })?,
    })
}

/// That a `ConfirmKey` reply confirmed.
///
/// # Errors
///
/// [`Error::Refused`] for an error reply.
pub fn confirmed(reply: &Reply) -> Result<(), Error> {
    refused(reply)
}

/// The refusal an error reply says, if it is one.
fn refused(reply: &Reply) -> Result<(), Error> {
    let Some(error) = &reply.error else {
        return Ok(());
    };
    let parameters = &reply.parameters;
    let member = error
        .strip_prefix(INTERFACE)
        .and_then(|rest| rest.strip_prefix('.'));
    let refusal = match member {
        Some("NoSuchScanner") => Refusal::NoSuchScanner,
        Some("Busy") => Refusal::Busy {
            user: number(parameters, "user")?,
        },
        Some("KeyUnconfirmed") => Refusal::KeyUnconfirmed(key(parameters)?),
        Some("KeyChanged") => Refusal::KeyChanged {
            shown: key(parameters)?,
            confirmed: string(parameters, "confirmed")?,
        },
        Some("Unencrypted") => Refusal::Unencrypted,
        Some("Unreachable") => Refusal::Unreachable,
        Some("DeviceFailed") => Refusal::DeviceFailed,
        Some("Unsupported") => Refusal::Unsupported {
            setting: string(parameters, "setting")?,
        },
        Some("Condition") => {
            let word = string(parameters, "condition")?;
            Refusal::Condition(
                Condition::ALL
                    .into_iter()
                    .find(|condition| condition.word() == word),
            )
        }
        Some("Cancelled") => Refusal::Cancelled,
        Some("ReaderStalled") => Refusal::ReaderStalled,
        Some("KeysUnavailable") => Refusal::KeysUnavailable,
        _ => Refusal::Other {
            error: error.clone(),
        },
    };
    Err(Error::Refused(refusal))
}

/// The key an error about a scanner's key names.
fn key(parameters: &Map<String, Value>) -> Result<Key, Error> {
    Ok(Key {
        fingerprint: string(parameters, "fingerprint")?,
        key_sha256: string(parameters, "keySha256")?,
        certificate_sha256: string(parameters, "certificateSha256")?,
    })
}

/// `value` as an object, or `field` malformed.
fn object<'a>(value: &'a Value, field: &'static str) -> Result<&'a Map<String, Value>, Error> {
    value.as_object().ok_or(Error::Malformed { field })
}

/// The array at `field`.
fn array<'a>(
    parameters: &'a Map<String, Value>,
    field: &'static str,
) -> Result<&'a [Value], Error> {
    parameters
        .get(field)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or(Error::Malformed { field })
}

/// The string at `field`.
fn string(parameters: &Map<String, Value>, field: &'static str) -> Result<String, Error> {
    parameters
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Error::Malformed { field })
}

/// The boolean at `field`.
fn boolean(parameters: &Map<String, Value>, field: &'static str) -> Result<bool, Error> {
    parameters
        .get(field)
        .and_then(Value::as_bool)
        .ok_or(Error::Malformed { field })
}

/// The whole number at `field`, within 32 bits.
fn number(parameters: &Map<String, Value>, field: &'static str) -> Result<u32, Error> {
    parameters
        .get(field)
        .ok_or(Error::Malformed { field })
        .and_then(|value| whole(value, field))
}

/// `value` as a whole number within 32 bits.
fn whole(value: &Value, field: &'static str) -> Result<u32, Error> {
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .ok_or(Error::Malformed { field })
}
