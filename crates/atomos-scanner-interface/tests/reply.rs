// SPDX-License-Identifier: GPL-3.0-or-later

//! `de.ts13.atomos.Scanner` on the wire: the interface's names, each reply
//! read into its types, every refusal by its name, a reply that breaks the
//! interface refused by the field it lacks -- and no reply at all, however
//! it is made, read with a panic. A scan asked is held to the service's own
//! reader of a call (`atomos_scand::interface::read`): what the app asks is
//! what the service takes.

use atomos_document_scanner_model::scanner::{
    Capabilities, Condition, Input, Key, Mode, Progress, Refusal, Region, Request, Scanner, Source,
};
use atomos_json::{Map, Value, json};
use atomos_scanner_interface::reply::{self, Error, INTERFACE};
use atomos_varlink::message::{Message, Reply};
use proptest::prelude::{
    Just, Strategy, any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

/// The fields of `value`, an object.
fn fields(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(fields) => fields,
        other => panic!("not an object: {other}"),
    }
}

/// A reply of `parameters`.
fn reply(parameters: Value) -> Reply {
    Reply::new(fields(parameters))
}

/// The interface's error `member` with `parameters`.
fn error_reply(member: &str, parameters: Value) -> Reply {
    Reply::failed(&reply::method(member), fields(parameters))
}

/// A source as the service writes one.
fn platen() -> Value {
    json!({
        "input": "platen",
        "duplex": false,
        "modes": ["greyscale8", "rgb24"],
        "resolutions": [75, 300, 600],
        "minWidth": 16,
        "maxWidth": 2550,
        "minHeight": 16,
        "maxHeight": 3508,
        "formats": ["image/jpeg", "application/pdf"],
        "lossless": false,
    })
}

/// The key the errors about a key name.
fn key_fields() -> Value {
    json!({
        "scanner": "uuid:1",
        "fingerprint": "SHA256:abc",
        "keySha256": "AB:CD",
        "certificateSha256": "EF:01",
    })
}

/// The key of [`key_fields`].
fn key() -> Key {
    Key {
        fingerprint: "SHA256:abc".to_owned(),
        key_sha256: "AB:CD".to_owned(),
        certificate_sha256: "EF:01".to_owned(),
    }
}

#[test]
fn the_interface_and_its_methods_are_named_as_the_service_names_them() {
    assert_eq!(INTERFACE, "de.ts13.atomos.Scanner");
    assert_eq!(reply::method("Scan"), "de.ts13.atomos.Scanner.Scan");
}

#[test]
fn the_scanners_listed_are_read_with_every_field() {
    let read = reply::scanners(&reply(json!({ "scanners": [
        { "id": "uuid:1", "name": "Canon", "address": "192.168.1.5", "secure": true, "keyConfirmed": false },
        { "id": "uuid:2", "name": "HP", "address": "fd00::5", "secure": false, "keyConfirmed": true },
    ] })));
    assert_eq!(
        read,
        Ok(vec![
            Scanner {
                id: "uuid:1".to_owned(),
                name: "Canon".to_owned(),
                address: "192.168.1.5".to_owned(),
                secure: true,
                key_confirmed: false,
            },
            Scanner {
                id: "uuid:2".to_owned(),
                name: "HP".to_owned(),
                address: "fd00::5".to_owned(),
                secure: false,
                key_confirmed: true,
            },
        ])
    );
    assert_eq!(
        reply::scanners(&reply(json!({ "scanners": [] }))),
        Ok(Vec::new())
    );
}

#[test]
fn a_listing_that_breaks_the_interface_is_refused_by_the_field_it_lacks() {
    let whole = json!({ "id": "uuid:1", "name": "C", "address": "a", "secure": true, "keyConfirmed": true });
    for (parameters, field) in [
        (json!({}), "scanners"),
        (json!({ "scanners": {} }), "scanners"),
        (json!({ "scanners": [1] }), "scanners"),
        (json!({ "scanners": [{}] }), "id"),
        (json!({ "scanners": [{ "id": 1 }] }), "id"),
        (json!({ "scanners": [{ "id": "i" }] }), "name"),
        (
            json!({ "scanners": [{ "id": "i", "name": "n" }] }),
            "address",
        ),
        (
            json!({ "scanners": [{ "id": "i", "name": "n", "address": "a", "secure": "yes" }] }),
            "secure",
        ),
        (
            json!({ "scanners": [{ "id": "i", "name": "n", "address": "a", "secure": true }] }),
            "keyConfirmed",
        ),
        (json!({ "scanners": [whole, 2] }), "scanners"),
    ] {
        assert_eq!(
            reply::scanners(&reply(parameters.clone())),
            Err(Error::Malformed { field }),
            "{parameters}"
        );
    }
}

#[test]
fn a_scanner_s_capabilities_are_read_source_by_source() {
    let mut feeder = platen();
    feeder["input"] = json!("feeder");
    feeder["duplex"] = json!(true);
    feeder["modes"] = json!(["blackAndWhite1", "greyscale16", "rgb48"]);
    feeder["formats"] = json!(["image/png"]);
    feeder["lossless"] = json!(true);
    let read = reply::capabilities(&reply(json!({
        "makeAndModel": "Canon LiDE 400",
        "sources": [platen(), feeder],
    })))
    .expect("capabilities");
    let expected_platen = Source {
        input: Input::Platen,
        duplex: false,
        modes: vec![Mode::Greyscale8, Mode::Rgb24],
        resolutions: vec![75, 300, 600],
        min_width: 16,
        max_width: 2550,
        min_height: 16,
        max_height: 3508,
        formats: vec!["image/jpeg".to_owned(), "application/pdf".to_owned()],
        lossless: false,
    };
    let expected_feeder = Source {
        input: Input::Feeder,
        duplex: true,
        modes: vec![Mode::BlackAndWhite1, Mode::Greyscale16, Mode::Rgb48],
        formats: vec!["image/png".to_owned()],
        lossless: true,
        ..expected_platen.clone()
    };
    assert_eq!(
        read,
        Capabilities {
            make_and_model: "Canon LiDE 400".to_owned(),
            sources: vec![expected_platen.clone(), expected_feeder.clone()],
        }
    );
    assert_eq!(read.source(Input::Platen), Some(&expected_platen));
    assert_eq!(read.source(Input::Feeder), Some(&expected_feeder));
    let platen_alone = Capabilities {
        make_and_model: String::new(),
        sources: vec![expected_platen],
    };
    assert_eq!(platen_alone.source(Input::Feeder), None);
}

#[test]
fn capabilities_that_break_the_interface_are_refused_by_the_field_they_lack() {
    let broken = |field: &str, value: Value| {
        let mut source = platen();
        source[field] = value;
        json!({ "makeAndModel": "M", "sources": [source] })
    };
    let without = |field: &str| {
        let mut source = platen();
        source.as_object_mut().expect("a source").remove(field);
        json!({ "makeAndModel": "M", "sources": [source] })
    };
    for (parameters, field) in [
        (json!({ "makeAndModel": "M" }), "sources"),
        (json!({ "sources": [platen()] }), "makeAndModel"),
        (
            json!({ "makeAndModel": "M", "sources": ["platen"] }),
            "sources",
        ),
        (broken("modes", json!(["rgb96"])), "modes"),
        (broken("modes", json!([24])), "modes"),
        (without("modes"), "modes"),
        (broken("resolutions", json!([-300])), "resolutions"),
        (
            broken("resolutions", json!([4_294_967_296_u64])),
            "resolutions",
        ),
        (broken("resolutions", json!(["300"])), "resolutions"),
        (broken("formats", json!([1])), "formats"),
        (without("formats"), "formats"),
        (broken("input", json!("glass")), "input"),
        (without("input"), "input"),
        (broken("duplex", json!(0)), "duplex"),
        (without("minWidth"), "minWidth"),
        (broken("maxWidth", json!(1.5)), "maxWidth"),
        (without("minHeight"), "minHeight"),
        (without("maxHeight"), "maxHeight"),
        (without("lossless"), "lossless"),
    ] {
        assert_eq!(
            reply::capabilities(&reply(parameters.clone())),
            Err(Error::Malformed { field }),
            "{parameters}"
        );
    }
}

#[test]
fn a_scan_s_replies_are_read_as_a_page_begun_ended_and_the_scan_finished() {
    assert_eq!(
        reply::progress(&reply(json!({ "page": 1, "descriptor": 0 }))),
        Ok(Progress::Began {
            page: 1,
            descriptor: 0
        })
    );
    assert_eq!(
        reply::progress(&reply(
            json!({ "page": 2, "format": "image/png", "bytes": 5_000_000_000_u64 })
        )),
        Ok(Progress::Ended {
            page: 2,
            format: "image/png".to_owned(),
            bytes: 5_000_000_000,
        })
    );
    assert_eq!(
        reply::progress(&reply(json!({ "pages": 3, "lossy": true }))),
        Ok(Progress::Finished {
            pages: 3,
            lossy: true
        })
    );
}

#[test]
fn a_scan_s_reply_that_is_none_of_its_kinds_is_refused_by_the_field_it_lacks() {
    for (parameters, field) in [
        (json!({}), "page"),
        (json!({ "pages": 1 }), "lossy"),
        (json!({ "pages": -1, "lossy": true }), "pages"),
        (json!({ "page": "one" }), "page"),
        (json!({ "page": 1, "descriptor": "zero" }), "descriptor"),
        (json!({ "page": 1, "descriptor": -1 }), "descriptor"),
        (json!({ "page": 1 }), "format"),
        (json!({ "page": 1, "format": "image/png" }), "bytes"),
        (
            json!({ "page": 1, "format": "image/png", "bytes": -1 }),
            "bytes",
        ),
    ] {
        assert_eq!(
            reply::progress(&reply(parameters.clone())),
            Err(Error::Malformed { field }),
            "{parameters}"
        );
    }
}

#[test]
fn a_key_confirmed_is_an_empty_reply_and_a_refusal_otherwise() {
    assert_eq!(reply::confirmed(&reply(json!({}))), Ok(()));
    assert_eq!(
        reply::confirmed(&error_reply(
            "NoSuchScanner",
            json!({ "scanner": "uuid:1" })
        )),
        Err(Error::Refused(Refusal::NoSuchScanner))
    );
}

#[test]
fn every_error_the_interface_names_is_read_as_its_refusal() {
    let mut changed = key_fields();
    changed["confirmed"] = json!("SHA256:old");
    let cases = [
        (
            error_reply("NoSuchScanner", json!({ "scanner": "s" })),
            Refusal::NoSuchScanner,
        ),
        (
            error_reply("Busy", json!({ "scanner": "s", "user": 1000 })),
            Refusal::Busy { user: 1000 },
        ),
        (
            error_reply("KeyUnconfirmed", key_fields()),
            Refusal::KeyUnconfirmed(key()),
        ),
        (
            error_reply("KeyChanged", changed),
            Refusal::KeyChanged {
                shown: key(),
                confirmed: "SHA256:old".to_owned(),
            },
        ),
        (
            error_reply("Unencrypted", json!({ "scanner": "s" })),
            Refusal::Unencrypted,
        ),
        (
            error_reply("Unreachable", json!({ "scanner": "s" })),
            Refusal::Unreachable,
        ),
        (
            error_reply("DeviceFailed", json!({ "scanner": "s" })),
            Refusal::DeviceFailed,
        ),
        (
            error_reply("Unsupported", json!({ "setting": "duplex" })),
            Refusal::Unsupported {
                setting: "duplex".to_owned(),
            },
        ),
        (
            error_reply(
                "Condition",
                json!({ "scanner": "s", "condition": "feederJammed" }),
            ),
            Refusal::Condition(Some(Condition::FeederJammed)),
        ),
        (
            error_reply(
                "Condition",
                json!({ "scanner": "s", "condition": "onFire" }),
            ),
            Refusal::Condition(None),
        ),
        (error_reply("Cancelled", json!({})), Refusal::Cancelled),
        (
            error_reply("ReaderStalled", json!({})),
            Refusal::ReaderStalled,
        ),
        (
            error_reply("KeysUnavailable", json!({ "scanner": "s" })),
            Refusal::KeysUnavailable,
        ),
        (
            error_reply("Overheated", json!({})),
            Refusal::Other {
                error: "de.ts13.atomos.Scanner.Overheated".to_owned(),
            },
        ),
        (
            Reply::failed("org.varlink.service.MethodNotFound", Map::new()),
            Refusal::Other {
                error: "org.varlink.service.MethodNotFound".to_owned(),
            },
        ),
        // A name that begins as the interface's and is another's.
        (
            Reply::failed("de.ts13.atomos.ScannerTwo.Busy", Map::new()),
            Refusal::Other {
                error: "de.ts13.atomos.ScannerTwo.Busy".to_owned(),
            },
        ),
    ];
    for (answer, expected) in cases {
        let refused = Some(Error::Refused(expected));
        assert_eq!(reply::confirmed(&answer).err(), refused, "{answer:?}");
        assert_eq!(reply::progress(&answer).err(), refused, "{answer:?}");
        assert_eq!(reply::scanners(&answer).err(), refused, "{answer:?}");
        assert_eq!(reply::capabilities(&answer).err(), refused, "{answer:?}");
    }
}

#[test]
fn every_condition_the_interface_names_is_read_by_its_word() {
    for condition in Condition::ALL {
        assert_eq!(
            reply::confirmed(&error_reply(
                "Condition",
                json!({ "scanner": "s", "condition": condition.word() })
            )),
            Err(Error::Refused(Refusal::Condition(Some(condition))))
        );
    }
}

#[test]
fn an_error_without_the_fields_it_names_is_refused_by_the_field_it_lacks() {
    let mut no_certificate = key_fields();
    no_certificate
        .as_object_mut()
        .expect("fields")
        .remove("certificateSha256");
    for (answer, field) in [
        (error_reply("Busy", json!({ "scanner": "s" })), "user"),
        (
            error_reply("KeyUnconfirmed", json!({ "scanner": "s" })),
            "fingerprint",
        ),
        (
            error_reply(
                "KeyUnconfirmed",
                json!({ "scanner": "s", "fingerprint": "f" }),
            ),
            "keySha256",
        ),
        (
            error_reply("KeyUnconfirmed", no_certificate),
            "certificateSha256",
        ),
        (error_reply("KeyChanged", key_fields()), "confirmed"),
        (error_reply("Unsupported", json!({})), "setting"),
        (
            error_reply("Condition", json!({ "scanner": "s" })),
            "condition",
        ),
    ] {
        assert_eq!(
            reply::confirmed(&answer),
            Err(Error::Malformed { field }),
            "{answer:?}"
        );
    }
}

#[test]
fn an_error_says_what_was_not_taken() {
    assert_eq!(
        Error::Refused(Refusal::Cancelled).to_string(),
        "the scan service refused the call"
    );
    assert_eq!(
        Error::Malformed { field: "pages" }.to_string(),
        "the scan service's reply has no valid pages"
    );
}

#[test]
fn a_scan_asked_for_is_a_call_for_more_with_only_what_was_asked() {
    let bare = Request {
        scanner: "uuid:1".to_owned(),
        input: Input::Feeder,
        duplex: None,
        mode: None,
        resolution: None,
        region: None,
    };
    let call = reply::scan(&bare);
    assert_eq!(call.method, "de.ts13.atomos.Scanner.Scan");
    assert!(call.more);
    assert!(!call.oneway);
    assert_eq!(
        Value::Object(call.parameters),
        json!({ "scanner": "uuid:1", "input": "feeder" })
    );
    let full = Request {
        duplex: Some(true),
        mode: Some(Mode::Greyscale16),
        resolution: Some(600),
        region: Some(Region {
            x: 1,
            y: 2,
            width: 3,
            height: 4,
        }),
        ..bare
    };
    assert_eq!(
        Value::Object(reply::scan(&full).parameters),
        json!({
            "scanner": "uuid:1",
            "input": "feeder",
            "duplex": true,
            "mode": "greyscale16",
            "resolution": 600,
            "region": { "x": 1, "y": 2, "width": 3, "height": 4 },
        })
    );
}

/// Any JSON value, nested a little.
fn any_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>()
            .prop_filter("finite", |number| number.is_finite())
            .prop_map(Value::from),
        "[a-zA-Z0-9:./ -]{0,12}".prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(field(), inner, 0..4)
                .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    })
}

/// A field's name: one of the interface's, as often as another.
fn field() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "scanners",
            "id",
            "name",
            "address",
            "secure",
            "keyConfirmed",
            "makeAndModel",
            "sources",
            "input",
            "duplex",
            "modes",
            "resolutions",
            "minWidth",
            "maxWidth",
            "minHeight",
            "maxHeight",
            "formats",
            "lossless",
            "page",
            "descriptor",
            "format",
            "bytes",
            "pages",
            "lossy",
            "user",
            "fingerprint",
            "keySha256",
            "certificateSha256",
            "confirmed",
            "setting",
            "condition",
        ])
        .prop_map(str::to_owned),
        "[a-z]{1,6}",
    ]
}

/// An error's name, the interface's or another's, or none.
fn error_name() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        prop::sample::select(vec![
            "NoSuchScanner",
            "Busy",
            "KeyUnconfirmed",
            "KeyChanged",
            "Unencrypted",
            "Unreachable",
            "DeviceFailed",
            "Unsupported",
            "Condition",
            "Cancelled",
            "ReaderStalled",
            "KeysUnavailable",
            "Newer",
        ])
        .prop_map(|member| Some(reply::method(member))),
        Just(Some("org.varlink.service.InvalidParameter".to_owned())),
    ]
}

/// An id the service makes.
fn scanner_id() -> impl Strategy<Value = String> {
    "[A-Za-z0-9:.-]{1,128}"
}

/// A scan the app may ask for, within the interface's bounds.
fn request() -> impl Strategy<Value = Request> {
    let region = (
        0..=15_000_u32,
        0..=15_000_u32,
        1..=15_000_u32,
        1..=15_000_u32,
    )
        .prop_map(|(x, y, width, height)| Region {
            x,
            y,
            width,
            height,
        });
    (
        scanner_id(),
        prop::sample::select(vec![Input::Platen, Input::Feeder]),
        prop::option::of(any::<bool>()),
        prop::option::of(prop::sample::select(Mode::ALL.to_vec())),
        prop::option::of(1..=9600_u32),
        prop::option::of(region),
    )
        .prop_map(
            |(scanner, input, duplex, mode, resolution, region)| Request {
                scanner,
                input,
                duplex,
                mode,
                resolution,
                region,
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn no_reply_however_made_is_read_with_a_panic(
        parameters in prop::collection::btree_map(field(), any_json(), 0..6),
        error in error_name(),
        continues in any::<bool>(),
    ) {
        let answer = Reply {
            parameters: parameters.into_iter().collect(),
            continues,
            error,
        };
        let confirmed = reply::confirmed(&answer);
        // A refusal is the same whatever the reply was read as.
        let refused = confirmed.clone().err();
        if answer.error.is_some() {
            prop_assert!(refused.is_some());
            prop_assert_eq!(reply::scanners(&answer).err(), refused.clone());
            prop_assert_eq!(reply::capabilities(&answer).err(), refused.clone());
            prop_assert_eq!(reply::progress(&answer).err(), refused);
        } else {
            prop_assert_eq!(confirmed, Ok(()));
            let _ = reply::scanners(&answer);
            let _ = reply::capabilities(&answer);
            let _ = reply::progress(&answer);
        }
    }

    #[test]
    fn a_listing_written_as_the_interface_says_reads_back_as_itself(
        listed in prop::collection::vec(
            (scanner_id(), "[ -~]{0,20}", "[0-9a-f.:]{1,20}", any::<bool>(), any::<bool>()),
            0..5,
        ),
    ) {
        let scanners: Vec<Scanner> = listed
            .into_iter()
            .map(|(id, name, address, secure, key_confirmed)| Scanner {
                id,
                name,
                address,
                secure,
                key_confirmed,
            })
            .collect();
        let written: Vec<Value> = scanners
            .iter()
            .map(|scanner| {
                json!({
                    "id": scanner.id,
                    "name": scanner.name,
                    "address": scanner.address,
                    "secure": scanner.secure,
                    "keyConfirmed": scanner.key_confirmed,
                })
            })
            .collect();
        // Through the wire's own reader, as the client takes it.
        let wire = reply(json!({ "scanners": written })).json();
        let Ok(Message::Reply(read)) = atomos_varlink::message::read(&wire) else {
            panic!("the reply does not read back");
        };
        prop_assert_eq!(reply::scanners(&read), Ok(scanners));
    }

    #[test]
    fn a_scan_asked_for_is_the_scan_the_service_s_own_reader_takes(request in request()) {
        let call = reply::scan(&request);
        let called = atomos_scand::interface::read(&call.json())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert!(!called.oneway);
        let atomos_scand::interface::Request::Scan(asked) = called.request else {
            panic!("no scan: {:?}", called.request);
        };
        prop_assert_eq!(&asked.scanner, &request.scanner);
        let input = match request.input {
            Input::Platen => "Platen",
            Input::Feeder => "Feeder",
        };
        prop_assert_eq!(format!("{:?}", asked.input), input);
        prop_assert_eq!(asked.duplex, request.duplex.unwrap_or(false));
        prop_assert_eq!(
            asked.mode.map(atomos_scand::interface::mode_word),
            request.mode.map(Mode::word)
        );
        prop_assert_eq!(asked.resolution, request.resolution);
        prop_assert_eq!(
            asked.region.map(|region| (region.x, region.y, region.width, region.height)),
            request.region.map(|region| (region.x, region.y, region.width, region.height))
        );
    }
}
