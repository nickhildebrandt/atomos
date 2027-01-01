// SPDX-License-Identifier: Apache-2.0

//! The calls of `de.ts13.atomos.Power`, read before anything acts on them
//! (decision 0202): each method into its request, every parameter held to
//! its type and its bounds, and every other message refused with the
//! protocol's error.

use std::time::Duration;

use atomos_json::json;
use atomos_power::gauge::Gauged;
use atomos_power::interface::{
    APPLICATION, Called, DEFINITION, Error, INTERFACE, REASON, Request, State, read,
};
use atomos_power::machine::Degraded;
use atomos_power::policy::Policy;
use atomos_power::profile::Profile;
use atomos_power::supply::{Battery, Supply};
use atomos_varlink::service::Failure;
use proptest::prelude::*;

/// The request `message` reads as, or why it is refused.
fn refusal(message: &str) -> Failure {
    match read(message.as_bytes()) {
        Err(Error::Refused(failure)) => failure,
        other => panic!("{message} was not refused: {other:?}"),
    }
}

#[test]
fn each_method_is_read_into_its_request() {
    assert_eq!(
        read(br#"{"method":"de.ts13.atomos.Power.GetState"}"#).ok(),
        Some(Called {
            request: Request::State,
            more: false,
            oneway: false
        })
    );
    assert_eq!(
        read(br#"{"method":"de.ts13.atomos.Power.Subscribe","more":true}"#)
            .ok()
            .map(|called| (called.request, called.more)),
        Some((Request::Subscribe, true))
    );
    assert_eq!(
        read(br#"{"method":"de.ts13.atomos.Power.SetProfile","parameters":{"profile":"power-saver"},"oneway":true}"#)
            .ok()
            .map(|called| (called.request, called.oneway)),
        Some((Request::SetProfile(Profile::PowerSaver), true))
    );
    assert_eq!(
        read(
            br#"{"method":"de.ts13.atomos.Power.HoldProfile","more":true,"parameters":{"profile":"performance","application":"org.gnome.Builder","reason":"building"}}"#
        )
        .ok()
        .map(|called| called.request),
        Some(Request::HoldProfile {
            profile: Profile::Performance,
            application: "org.gnome.Builder".to_owned(),
            reason: "building".to_owned()
        })
    );
    // The service interface is the server form's to answer, never this
    // interface's (atomos_varlink::server).
    assert_eq!(
        refusal(r#"{"method":"org.varlink.service.GetInfo"}"#),
        Failure::InterfaceNotFound("org.varlink.service".to_owned())
    );
}

#[test]
fn every_other_message_is_refused_with_the_protocol_s_error() {
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.GetState","parameters":{"x":1}}"#),
        Failure::InvalidParameter("x".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.Subscribe","parameters":{"x":1}}"#),
        Failure::InvalidParameter("x".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.SetProfile","parameters":{"profile":"turbo"}}"#),
        Failure::InvalidParameter("profile".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.SetProfile","parameters":{"profile":3}}"#),
        Failure::InvalidParameter("profile".to_owned())
    );
    assert_eq!(
        refusal(
            r#"{"method":"de.ts13.atomos.Power.HoldProfile","parameters":{"profile":"performance","application":"a","reason":"b"}}"#
        ),
        Failure::ExpectedMore
    );
    assert_eq!(
        refusal(
            r#"{"method":"de.ts13.atomos.Power.HoldProfile","more":true,"parameters":{"profile":"performance","application":"a b","reason":"b"}}"#
        ),
        Failure::InvalidParameter("application".to_owned())
    );
    assert_eq!(
        refusal(
            r#"{"method":"de.ts13.atomos.Power.HoldProfile","more":true,"parameters":{"profile":"performance","application":"a","reason":""}}"#
        ),
        Failure::InvalidParameter("reason".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.Overclock"}"#),
        Failure::MethodNotFound("de.ts13.atomos.Power.Overclock".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"org.example.Other.Call"}"#),
        Failure::InterfaceNotFound("org.example.Other".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.GetState","upgrade":true}"#),
        Failure::InvalidParameter("upgrade".to_owned())
    );
    assert_eq!(
        refusal(r#"{"method":"de.ts13.atomos.Power.Subscribe","more":true,"oneway":true}"#),
        Failure::InvalidParameter("more".to_owned())
    );
    let reply = read(br#"{"parameters":{}}"#);
    assert!(matches!(reply, Err(Error::Reply)));
    assert_eq!(
        reply.map_or_else(|error| atomos_error::said(&error), |_| String::new()),
        "a reply came where calls are answered"
    );
    let garbage = read(b"profile");
    assert!(matches!(garbage, Err(Error::Message(_))));
    assert!(
        garbage
            .map_or_else(|error| atomos_error::said(&error), |_| String::new())
            .starts_with("the message could not be read: ")
    );
    assert_eq!(
        atomos_error::said(&Error::Refused(Failure::ExpectedMore)),
        "the call is refused: org.varlink.service.ExpectedMore"
    );
}

#[test]
fn the_description_names_the_interface_and_every_method_it_answers() {
    let description = DEFINITION.description();
    assert!(description.contains(&format!("interface {INTERFACE}\n")));
    for method in ["GetState", "Subscribe", "SetProfile", "HoldProfile"] {
        assert!(
            description.contains(&format!("method {method}(")),
            "{method}"
        );
    }
    for name in ["ProfileNotOffered", "ProfileNotHeld"] {
        assert!(description.contains(&format!("error {name} (")), "{name}");
    }
}

#[test]
fn a_battery_of_unknown_charge_and_a_held_back_performance_are_carried() {
    let policy = Policy::new(
        Profile::Balanced,
        Vec::new(),
        Supply {
            mains: true,
            outside: true,
            battery: Some(Battery {
                percent: None,
                charging: false,
            }),
        },
    );
    // The empty battery's power-off under way is carried too.
    let state = State::of(
        &policy,
        &[Degraded::Lap, Degraded::Heat],
        &[],
        true,
        true,
        &Gauged::UNKNOWN,
    );
    assert_eq!(
        state.0,
        json!({
            "defaults": true,
            "profile": "balanced",
            "chosen": "balanced",
            "profiles": [],
            "holds": [],
            "lowBattery": false,
            "poweringOff": true,
            "degraded": ["lap-detected", "high-operating-temperature"],
            "mains": true,
            "outside": true,
            "battery": {"charging": false, "held": false},
            "unmet": [],
        })
    );
    let reply = state.wire();
    assert_eq!(reply.parameters["state"], state.0);
    assert!(!reply.continues);
}

/// Verifies: R21.4 -- the time left and the charge limit carried as
/// values. Technique: example of each field set and of each absent.
/// Oracle: the interface's description, `Battery`'s fields.
#[test]
fn the_gauge_s_limit_and_times_are_carried_in_seconds_and_only_where_known() {
    let battery = |charging| {
        Policy::new(
            Profile::Balanced,
            Vec::new(),
            Supply {
                mains: charging,
                outside: charging,
                battery: Some(Battery {
                    percent: Some(80),
                    charging,
                }),
            },
        )
    };
    let wired = |policy: &Policy, gauged: &Gauged| {
        State::of(policy, &[], &[], false, false, gauged).0["battery"].clone()
    };
    assert_eq!(
        wired(
            &battery(false),
            &Gauged {
                limit: None,
                held: false,
                to_empty: Some(Duration::from_millis(10_440_900)),
                to_full: None,
            }
        ),
        json!({"percent": 80, "charging": false, "held": false, "toEmpty": 10_440})
    );
    assert_eq!(
        wired(
            &battery(true),
            &Gauged {
                limit: Some(80),
                held: false,
                to_empty: None,
                to_full: Some(Duration::from_mins(48)),
            }
        ),
        json!({"percent": 80, "charging": true, "held": false, "limit": 80, "toFull": 2_880})
    );
    assert_eq!(
        wired(
            &battery(false),
            &Gauged {
                limit: Some(80),
                held: true,
                to_empty: None,
                to_full: None,
            }
        ),
        json!({"percent": 80, "charging": false, "held": true, "limit": 80})
    );
    // A machine without a battery carries none, whatever a gauge says.
    let mains = Policy::new(Profile::Balanced, Vec::new(), Supply::MAINS);
    assert_eq!(wired(&mains, &Gauged::UNKNOWN), atomos_json::Value::Null);
    let description = DEFINITION.description();
    for field in ["held: bool", "limit: ?int", "toEmpty: ?int", "toFull: ?int"] {
        assert!(description.contains(field), "{field}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_hold_is_read_only_within_its_bounds(
        application in "[A-Za-z0-9._ -]{0,300}",
        reason in "\\PC{0,300}",
    ) {
        let message = json!({
            "method": "de.ts13.atomos.Power.HoldProfile",
            "more": true,
            "parameters": {"profile": "power-saver", "application": application, "reason": reason},
        })
        .to_string();
        match read(message.as_bytes()) {
            Ok(Called { request: Request::HoldProfile { application: read_application, reason: read_reason, .. }, .. }) => {
                prop_assert!(!read_application.is_empty() && read_application.len() <= APPLICATION);
                prop_assert!(!read_application.contains(' '));
                prop_assert!(!read_reason.is_empty() && read_reason.len() <= REASON);
                prop_assert_eq!(read_application, application);
                prop_assert_eq!(read_reason, reason);
            }
            Err(Error::Refused(Failure::InvalidParameter(parameter))) => {
                prop_assert!(parameter == "application" || parameter == "reason");
            }
            other => prop_assert!(false, "{other:?}"),
        }
    }
}

/// Verifies: REQ-NAMESPACE-6. Technique: partition, the interface's name,
/// its errors and its socket. Oracle: specification, decision 0319's
/// names.
#[test]
fn every_interface_atomos_serves_is_named_within_its_namespace_at_its_socket() {
    assert_eq!(
        atomos_power::interface::DEFINITION.name(),
        "de.ts13.atomos.Power"
    );
    assert_eq!(INTERFACE, "de.ts13.atomos.Power");
    assert_eq!(
        atomos_power::program::SOCKET,
        "/run/atomos-power/de.ts13.atomos.Power"
    );
    assert_eq!(
        atomos_power::interface::NOT_OFFERED,
        "de.ts13.atomos.Power.ProfileNotOffered"
    );
    assert_eq!(
        atomos_power::interface::NOT_HELD,
        "de.ts13.atomos.Power.ProfileNotHeld"
    );
}
