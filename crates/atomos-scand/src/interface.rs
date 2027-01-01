// SPDX-License-Identifier: Apache-2.0

//! `de.ts13.atomos.Scanner`, the service's interface (decision 0224): its
//! description, and a call read into the request it is -- every parameter
//! of its type and within its bound, or refused with the protocol's error
//! naming it, before anything is asked of a scanner.
//!
//! What an app may send is held to what the service can use: a scanner's
//! id at most [`MOST_ID`] characters of the alphabet ids are made of
//! ([`crate::found`]), a resolution at most [`MOST_RESOLUTION`] dots per
//! inch, a region within [`MOST_LENGTH`] three-hundredths of an inch -- a
//! metre and more -- and a fingerprint as [`Fingerprint`] writes one.

use std::str::FromStr as _;

use atomos_cryptography::tls::Fingerprint;
use atomos_escl::capabilities::{Input, Mode};
use atomos_escl::settings::Region;
use atomos_json::{Map, Value};
use atomos_varlink::message::{self, Call, Message};
use atomos_varlink::service::{Failure, Interface};

/// The interface: its name, atomos's own (decision 0319), and its
/// description, which declares it.
pub const DEFINITION: Interface = Interface::new(
    atomos_namespace::name!("Scanner"),
    include_str!(concat!(
        "../data/",
        atomos_namespace::reverse_domain!("Scanner"),
        ".varlink"
    )),
);

/// The interface's name.
pub const INTERFACE: &str = DEFINITION.name().word();

/// Its description, as `varlinkctl introspect` shows it.
pub const DESCRIPTION: &str = DEFINITION.description();

/// The longest id of a scanner an app may name.
pub const MOST_ID: usize = 128;

/// The highest resolution an app may ask for, in dots per inch: twice the
/// highest a flatbed sold today scans at.
pub const MOST_RESOLUTION: u32 = 9600;

/// The longest length of a region an app may name, in 1/300 inch: 1.27 m.
pub const MOST_LENGTH: u32 = 15_000;

/// What a scan asks for, as the app said it: what it left out, the
/// service chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The scanner, by its id.
    pub scanner: String,
    /// Where the page is scanned from.
    pub input: Input,
    /// Both sides of each sheet, from a feeder.
    pub duplex: bool,
    /// How its pixels are kept.
    pub mode: Option<Mode>,
    /// Dots per inch.
    pub resolution: Option<u32>,
    /// Part of the input.
    pub region: Option<Region>,
}

/// What a call asks. The service interface's calls, `org.varlink.service`,
/// are the protocol's, answered before a call is read as one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `ListScanners`.
    List,
    /// `GetCapabilities`: the scanner, by its id.
    Capabilities(String),
    /// `Scan`.
    Scan(Asked),
    /// `ConfirmKey`: the scanner, by its id, and the key confirmed for it.
    Confirm(String, Fingerprint),
}

/// A call, read, and how it is to be answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Called {
    /// What it asks.
    pub request: Request,
    /// Whether no reply is wanted.
    pub oneway: bool,
}

atomos_error::error! {
    /// Why a message is no call the interface answers.
    #[derive(Debug)]
    pub enum Error {
        /// It is no Varlink message.
        #[error("the message could not be read")]
        Message(#[source] message::Error),
        /// It is a reply, where calls are answered.
        #[error("a reply came where calls are answered")]
        Reply,
        /// It is a call the interface refuses, with the protocol's error.
        #[error("the call is refused: {0}")]
        Refused(Failure),
    }
}

/// One message, without its NUL, read into the call it is.
///
/// # Errors
///
/// [`Error`], naming what is refused.
pub fn read(input: &[u8]) -> Result<Called, Error> {
    match message::read(input).map_err(Error::Message)? {
        Message::Call(call) => called(&call).map_err(Error::Refused),
        Message::Reply(_) => Err(Error::Reply),
    }
}

/// A call, read into the request it is.
///
/// # Errors
///
/// The service interface's [`Failure`]: `InterfaceNotFound`,
/// `MethodNotFound`, `InvalidParameter`, and `ExpectedMore` for a scan
/// that asks for one reply.
pub fn called(call: &Call) -> Result<Called, Failure> {
    if call.upgrade {
        return Err(invalid("upgrade"));
    }
    // A stream to a call that wants no reply is no protocol's (sd-varlink
    // refuses it too).
    if call.oneway && call.more {
        return Err(invalid("more"));
    }
    let (interface, method) =
        message::split(&call.method).ok_or_else(|| Failure::MethodNotFound(call.method.clone()))?;
    if interface != INTERFACE {
        return Err(Failure::InterfaceNotFound(interface.to_owned()));
    }
    let request = request(call, method)?;
    // A scan's pages come as replies of their own: one reply cannot carry
    // them.
    if matches!(request, Request::Scan(_)) && !call.more {
        return Err(Failure::ExpectedMore);
    }
    Ok(Called {
        request,
        oneway: call.oneway,
    })
}

/// A call of the interface's method `method`, read.
fn request(call: &Call, method: &str) -> Result<Request, Failure> {
    let mut parameters = Parameters {
        fields: &call.parameters,
        read: Vec::new(),
    };
    let request = match method {
        "ListScanners" => Request::List,
        "GetCapabilities" => Request::Capabilities(parameters.scanner()?),
        "Scan" => Request::Scan(Asked {
            scanner: parameters.scanner()?,
            input: parameters.input()?,
            duplex: parameters
                .optional("duplex", Value::as_bool)?
                .unwrap_or(false),
            mode: parameters.mode()?,
            resolution: parameters.resolution()?,
            region: parameters.region()?,
        }),
        "ConfirmKey" => {
            let scanner = parameters.scanner()?;
            let fingerprint = parameters
                .required("fingerprint", Value::as_str)
                .and_then(|text| Fingerprint::from_str(text).map_err(|_| invalid("fingerprint")))?;
            Request::Confirm(scanner, fingerprint)
        }
        _ => return Err(Failure::MethodNotFound(call.method.clone())),
    };
    parameters.ended()?;
    Ok(request)
}

/// A parameter of another type or out of bounds.
fn invalid(name: &str) -> Failure {
    Failure::InvalidParameter(name.to_owned())
}

/// The parameters of a call, read field by field; one the method does not
/// take is refused once the rest are read.
struct Parameters<'a> {
    fields: &'a Map<String, Value>,
    read: Vec<&'static str>,
}

impl<'a> Parameters<'a> {
    /// The field `name`, of the type `kind` reads, where it is there and
    /// not null.
    fn optional<T>(
        &mut self,
        name: &'static str,
        kind: impl Fn(&'a Value) -> Option<T>,
    ) -> Result<Option<T>, Failure> {
        self.read.push(name);
        let fields: &'a Map<String, Value> = self.fields;
        match fields.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => kind(value).map(Some).ok_or_else(|| invalid(name)),
        }
    }

    /// The field `name`, which has to be there.
    fn required<T>(
        &mut self,
        name: &'static str,
        kind: impl Fn(&'a Value) -> Option<T>,
    ) -> Result<T, Failure> {
        self.optional(name, kind)?.ok_or_else(|| invalid(name))
    }

    /// `scanner`: an id as the service makes them.
    fn scanner(&mut self) -> Result<String, Failure> {
        let id = self.required("scanner", Value::as_str)?;
        if crate::found::is_id(id) {
            Ok(id.to_owned())
        } else {
            Err(invalid("scanner"))
        }
    }

    /// `input`.
    fn input(&mut self) -> Result<Input, Failure> {
        match self.required("input", Value::as_str)? {
            "platen" => Ok(Input::Platen),
            "feeder" => Ok(Input::Feeder),
            _ => Err(invalid("input")),
        }
    }

    /// `mode`, where it is given.
    fn mode(&mut self) -> Result<Option<Mode>, Failure> {
        let Some(word) = self.optional("mode", Value::as_str)? else {
            return Ok(None);
        };
        MODES
            .iter()
            .find(|(written, _)| *written == word)
            .map(|(_, mode)| Some(*mode))
            .ok_or_else(|| invalid("mode"))
    }

    /// `resolution`, where it is given: at least one dot per inch, and at
    /// most [`MOST_RESOLUTION`].
    fn resolution(&mut self) -> Result<Option<u32>, Failure> {
        self.optional("resolution", Value::as_u64)?
            .map(|resolution| {
                u32::try_from(resolution)
                    .ok()
                    .filter(|resolution| (1..=MOST_RESOLUTION).contains(resolution))
                    .ok_or_else(|| invalid("resolution"))
            })
            .transpose()
    }

    /// `region`, where it is given: its four lengths, each within
    /// [`MOST_LENGTH`], and nothing else.
    fn region(&mut self) -> Result<Option<Region>, Failure> {
        let Some(fields) = self.optional("region", Value::as_object)? else {
            return Ok(None);
        };
        let length = |name: &str| {
            fields
                .get(name)
                .and_then(Value::as_u64)
                .and_then(|length| u32::try_from(length).ok())
                .filter(|length| *length <= MOST_LENGTH)
                .ok_or_else(|| invalid("region"))
        };
        if fields.len() != 4 {
            return Err(invalid("region"));
        }
        let region = Region {
            x: length("x")?,
            y: length("y")?,
            width: length("width")?,
            height: length("height")?,
        };
        if region.width == 0 || region.height == 0 {
            return Err(invalid("region"));
        }
        Ok(Some(region))
    }

    /// Every field read: one the method does not take is refused.
    fn ended(self) -> Result<(), Failure> {
        match self
            .fields
            .keys()
            .find(|name| !self.read.contains(&name.as_str()))
        {
            Some(name) => Err(Failure::InvalidParameter(name.clone())),
            None => Ok(()),
        }
    }
}

/// The modes, as the interface writes them.
pub const MODES: [(&str, Mode); 5] = [
    ("blackAndWhite1", Mode::BlackAndWhite1),
    ("greyscale8", Mode::Greyscale8),
    ("greyscale16", Mode::Greyscale16),
    ("rgb24", Mode::Rgb24),
    ("rgb48", Mode::Rgb48),
];

/// How the interface writes `mode`.
#[must_use]
pub fn mode_word(mode: Mode) -> &'static str {
    match mode {
        Mode::BlackAndWhite1 => "blackAndWhite1",
        Mode::Greyscale8 => "greyscale8",
        Mode::Greyscale16 => "greyscale16",
        Mode::Rgb24 => "rgb24",
        Mode::Rgb48 => "rgb48",
    }
}

#[cfg(test)]
mod tests {
    use atomos_escl::capabilities::{Input, Mode};
    use atomos_escl::settings::Region;
    use atomos_json::{Value, json};
    use atomos_varlink::message::Call;
    use atomos_varlink::service::Failure;
    use proptest::prelude::{any, proptest};

    use super::{Asked, Error, MODES, Request, called, mode_word, read};

    /// The call of `method` with `parameters`, asking for more replies
    /// where `more`.
    fn call(method: &str, parameters: &Value, more: bool) -> Call {
        let mut call = Call::new(method, parameters.as_object().expect("an object").clone());
        call.more = more;
        call
    }

    /// What `method` with `parameters` is read as.
    fn requested(method: &str, parameters: &Value, more: bool) -> Result<Request, Failure> {
        called(&call(method, parameters, more)).map(|called| called.request)
    }

    const SCANNER: &str = "uuid:00000000-0000-1000-8000-001912000000";

    #[test]
    fn each_method_is_read_into_its_request() {
        assert_eq!(
            requested("de.ts13.atomos.Scanner.ListScanners", &json!({}), false),
            Ok(Request::List)
        );
        assert_eq!(
            requested(
                "de.ts13.atomos.Scanner.GetCapabilities",
                &json!({ "scanner": SCANNER }),
                false
            ),
            Ok(Request::Capabilities(SCANNER.to_owned()))
        );
        let fingerprint = atomos_cryptography::tls::Fingerprint::of(b"a key");
        assert_eq!(
            requested(
                "de.ts13.atomos.Scanner.ConfirmKey",
                &json!({ "scanner": SCANNER, "fingerprint": fingerprint.to_string() }),
                false
            ),
            Ok(Request::Confirm(SCANNER.to_owned(), fingerprint))
        );
        assert_eq!(
            requested(
                "de.ts13.atomos.Scanner.Scan",
                &json!({
                    "scanner": SCANNER,
                    "input": "feeder",
                    "duplex": true,
                    "mode": "greyscale8",
                    "resolution": 600,
                    "region": { "x": 0, "y": 30, "width": 2550, "height": 3300 },
                }),
                true
            ),
            Ok(Request::Scan(Asked {
                scanner: SCANNER.to_owned(),
                input: Input::Feeder,
                duplex: true,
                mode: Some(Mode::Greyscale8),
                resolution: Some(600),
                region: Some(Region {
                    x: 0,
                    y: 30,
                    width: 2550,
                    height: 3300,
                }),
            }))
        );
        assert_eq!(
            requested(
                "de.ts13.atomos.Scanner.Scan",
                &json!({ "scanner": SCANNER, "input": "platen", "duplex": null, "mode": null }),
                true
            ),
            Ok(Request::Scan(Asked {
                scanner: SCANNER.to_owned(),
                input: Input::Platen,
                duplex: false,
                mode: None,
                resolution: None,
                region: None,
            }))
        );
    }

    #[test]
    fn a_call_of_another_interface_or_method_is_refused_by_name() {
        assert_eq!(
            requested("de.ts13.atomos.Printer.List", &json!({}), false),
            Err(Failure::InterfaceNotFound(
                "de.ts13.atomos.Printer".to_owned()
            ))
        );
        assert_eq!(
            requested("de.ts13.atomos.Scanner.Print", &json!({}), false),
            Err(Failure::MethodNotFound(
                "de.ts13.atomos.Scanner.Print".to_owned()
            ))
        );
        assert_eq!(
            requested("Scanner", &json!({}), false),
            Err(Failure::MethodNotFound("Scanner".to_owned()))
        );
    }

    #[test]
    fn a_scan_asked_for_one_reply_or_a_stream_without_replies_is_refused() {
        let scan = json!({ "scanner": SCANNER, "input": "platen" });
        assert_eq!(
            requested("de.ts13.atomos.Scanner.Scan", &scan, false),
            Err(Failure::ExpectedMore)
        );
        let mut both = call("de.ts13.atomos.Scanner.Scan", &scan, true);
        both.oneway = true;
        assert_eq!(
            called(&both),
            Err(Failure::InvalidParameter("more".to_owned()))
        );
        let mut upgraded = call("de.ts13.atomos.Scanner.ListScanners", &json!({}), false);
        upgraded.upgrade = true;
        assert_eq!(
            called(&upgraded),
            Err(Failure::InvalidParameter("upgrade".to_owned()))
        );
    }

    #[test]
    fn every_parameter_out_of_its_type_or_bound_is_refused_by_its_name() {
        let refused = |parameters: Value, name: &str| {
            assert_eq!(
                requested("de.ts13.atomos.Scanner.Scan", &parameters, true),
                Err(Failure::InvalidParameter(name.to_owned())),
                "{parameters}"
            );
        };
        refused(json!({ "input": "platen" }), "scanner");
        refused(json!({ "scanner": 7, "input": "platen" }), "scanner");
        refused(json!({ "scanner": "a b", "input": "platen" }), "scanner");
        refused(json!({ "scanner": SCANNER }), "input");
        refused(json!({ "scanner": SCANNER, "input": "film" }), "input");
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "duplex": "yes" }),
            "duplex",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "mode": "RGB24" }),
            "mode",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "resolution": 0 }),
            "resolution",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "resolution": 9601 }),
            "resolution",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "resolution": 5_000_000_000_u64 }),
            "resolution",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "resolution": -1 }),
            "resolution",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "region": [] }),
            "region",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "region": { "x": 0, "y": 0, "width": 1 } }),
            "region",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen",
                    "region": { "x": 0, "y": 0, "width": 1, "depth": 1 } }),
            "region",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen",
                    "region": { "x": 0, "y": 0, "width": 15_001, "height": 1 } }),
            "region",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen",
                    "region": { "x": 0, "y": 0, "width": 0, "height": 1 } }),
            "region",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen",
                    "region": { "x": 0, "y": 0, "width": 1, "height": 0 } }),
            "region",
        );
        refused(
            json!({ "scanner": SCANNER, "input": "platen", "colour": "red" }),
            "colour",
        );
        assert_eq!(
            requested(
                "de.ts13.atomos.Scanner.ConfirmKey",
                &json!({ "scanner": SCANNER, "fingerprint": "MD5:00" }),
                false
            ),
            Err(Failure::InvalidParameter("fingerprint".to_owned()))
        );
        assert_eq!(
            requested(
                "de.ts13.atomos.Scanner.ConfirmKey",
                &json!({ "scanner": SCANNER }),
                false
            ),
            Err(Failure::InvalidParameter("fingerprint".to_owned()))
        );
    }

    #[test]
    fn every_mode_is_written_as_it_is_read() {
        for (word, mode) in MODES {
            assert_eq!(mode_word(mode), word);
        }
    }

    #[test]
    fn a_message_is_read_as_a_call_or_refused() {
        let called = read(br#"{"method":"de.ts13.atomos.Scanner.ListScanners"}"#).expect("a call");
        assert_eq!(called.request, Request::List);
        assert!(matches!(read(br#"{"parameters":{}}"#), Err(Error::Reply)));
        assert!(matches!(read(b"{"), Err(Error::Message(_))));
        assert!(matches!(
            read(br#"{"method":"de.ts13.atomos.Scanner.Print"}"#),
            Err(Error::Refused(Failure::MethodNotFound(_)))
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_call_of_any_bytes_is_read_into_a_request_or_refused(input in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = read(&input);
        }

        #[test]
        fn any_resolution_in_bounds_is_taken_and_none_beyond(resolution in 0_u64..20_000) {
            let asked = requested(
                "de.ts13.atomos.Scanner.Scan",
                &json!({ "scanner": SCANNER, "input": "platen", "resolution": resolution }),
                true,
            );
            proptest::prop_assert_eq!(
                asked.is_ok(),
                (1..=u64::from(super::MOST_RESOLUTION)).contains(&resolution)
            );
        }
    }

    /// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's
    /// name, its errors and its socket. Oracle: specification, decision
    /// 0319's names.
    #[test]
    fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
        assert_eq!(super::DEFINITION.name(), "de.ts13.atomos.Scanner");
        assert_eq!(super::INTERFACE, "de.ts13.atomos.Scanner");
        assert_eq!(
            crate::serving::SOCKET,
            "/run/atomos-scand/de.ts13.atomos.Scanner"
        );
    }
}
