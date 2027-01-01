// SPDX-License-Identifier: Apache-2.0

//! A ticket held to what a printer supports: every attribute it may name
//! taken where the printer lists it and honours it, and refused, naming
//! what was asked, where it does not -- never left to the printer to
//! substitute.

mod common;

use atomos_ipp::printer::{Choices, Description, State};
use atomos_ipp::ticket::{LONGEST_NAME, Ticket, Unsupported};

use common::ticket;

/// A printer that takes PDF, prints 1 to 9 copies, both sides, in colour
/// or not, on A4, and honours each where a job is created.
fn printer() -> Description {
    let choices = |values: &[&str]| Choices {
        supported: values.iter().map(|value| (*value).to_owned()).collect(),
        default: values.first().map(|value| (*value).to_owned()),
    };
    Description {
        name: "p".to_owned(),
        make_and_model: None,
        info: None,
        location: None,
        more_info: None,
        uuid: None,
        state: State::Idle,
        reasons: Vec::new(),
        message: None,
        accepting: true,
        endpoints: Vec::new(),
        versions: vec!["2.0".to_owned()],
        operations: vec![2],
        formats: vec!["application/pdf".to_owned()],
        media: choices(&["iso_a4_210x297mm"]),
        sides: choices(&["one-sided", "two-sided-long-edge"]),
        colour_modes: choices(&["monochrome", "color"]),
        copies: Some((1, 9)),
        creation: ["copies", "media", "sides", "print-color-mode"]
            .map(str::to_owned)
            .to_vec(),
        features: Vec::new(),
        pwg_raster: atomos_ipp::printer::PwgRaster::default(),
        urf: Vec::new(),
    }
}

#[test]
fn a_ticket_of_what_the_printer_supports_is_held() {
    assert_eq!(ticket().copies, 1);
    assert_eq!(ticket().held_to(&printer()), Ok(()));
    let asked = Ticket {
        copies: 9,
        sides: Some("two-sided-long-edge".to_owned()),
        colour_mode: Some("color".to_owned()),
        media: Some("iso_a4_210x297mm".to_owned()),
        ..ticket()
    };
    assert_eq!(asked.held_to(&printer()), Ok(()));
}

#[test]
fn what_the_printer_does_not_support_is_refused_naming_what_was_asked() {
    let long = "x".repeat(LONGEST_NAME + 1);
    let cases = [
        (
            Ticket {
                name: long.clone(),
                ..ticket()
            },
            Unsupported::Long {
                attribute: "job-name",
            },
        ),
        (
            Ticket {
                user: long,
                ..ticket()
            },
            Unsupported::Long {
                attribute: "requesting-user-name",
            },
        ),
        (
            Ticket {
                format: "image/urf".to_owned(),
                ..ticket()
            },
            Unsupported::Format {
                format: "image/urf".to_owned(),
            },
        ),
        (
            Ticket {
                copies: 10,
                ..ticket()
            },
            Unsupported::Copies { copies: 10 },
        ),
        (
            Ticket {
                copies: 0,
                ..ticket()
            },
            Unsupported::Copies { copies: 0 },
        ),
        (
            Ticket {
                sides: Some("two-sided-short-edge".to_owned()),
                ..ticket()
            },
            Unsupported::Value {
                attribute: "sides",
                value: "two-sided-short-edge".to_owned(),
            },
        ),
        (
            Ticket {
                colour_mode: Some("auto".to_owned()),
                ..ticket()
            },
            Unsupported::Value {
                attribute: "print-color-mode",
                value: "auto".to_owned(),
            },
        ),
        (
            Ticket {
                media: Some("na_letter_8.5x11in".to_owned()),
                ..ticket()
            },
            Unsupported::Value {
                attribute: "media",
                value: "na_letter_8.5x11in".to_owned(),
            },
        ),
    ];
    for (asked, expected) in cases {
        assert_eq!(asked.held_to(&printer()), Err(expected.clone()));
        let said = expected.to_string();
        assert!(said.starts_with(char::is_alphabetic), "{said}");
    }
}

#[test]
fn an_attribute_the_printer_does_not_honour_at_creation_is_refused_even_where_listed() {
    let mut unhonouring = printer();
    unhonouring.creation.clear();
    for (asked, attribute) in [
        (
            Ticket {
                copies: 2,
                ..ticket()
            },
            "copies",
        ),
        (
            Ticket {
                sides: Some("one-sided".to_owned()),
                ..ticket()
            },
            "sides",
        ),
    ] {
        assert_eq!(
            asked.held_to(&unhonouring),
            Err(Unsupported::Unhonoured { attribute })
        );
    }
    let mut single = printer();
    single.copies = None;
    assert_eq!(
        Ticket {
            copies: 2,
            ..ticket()
        }
        .held_to(&single),
        Err(Unsupported::Copies { copies: 2 })
    );
}
