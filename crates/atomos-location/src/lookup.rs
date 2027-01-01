// SPDX-License-Identifier: Apache-2.0

//! A position looked up over the network: the Geolocation API that Google
//! defined and Mozilla's Ichnaea -- beaconDB's server -- speaks alike, a
//! JSON request posted to the service's `geolocate` address and a JSON
//! answer. One codec serves both services the project may choose.
//!
//! **Two questions, never mixed.**
//! - [`Query::Wireless`]: the access points [`crate::access_point::selected`]
//!   let leave, with their addresses, signals and ages and nothing else --
//!   no SSID, no device identifier -- and `considerIp: false` with the
//!   fallbacks off, so that a service that knows none of them says "not
//!   found" rather than passing a guess from the address off as a fix.
//! - [`Query::Address`]: nothing but the question itself, answered from
//!   the public address the request comes from: what an approximate grant
//!   may cause to leave (P-2).
//!
//! **An answer is held to the protocol** ([`read`]): a position on the
//! Earth with a radius, or the service's error, whose "not found" is no
//! failure; whatever else comes is refused. A fix the service says it took
//! from the address (`fallback: ipf`) is said so, whatever was asked.

use atomos_json::{Value, json};

use crate::access_point::AccessPoint;
use crate::position::{self, Position};

/// The most a service's answer may be, in bytes: an answer is a few dozen.
pub const LARGEST_ANSWER: u64 = 64 * 1024;

/// The longest message of a service's error said in the journal, in
/// characters.
const LONGEST_MESSAGE: usize = 160;

/// What is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Query<'a> {
    /// Where these access points are.
    Wireless(&'a [&'a AccessPoint]),
    /// Where the address the request comes from is.
    Address,
}

/// What a service answered.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Answer {
    /// A position.
    Found {
        /// Where.
        position: Position,
        /// Whether the service took it from the request's address.
        by_address: bool,
    },
    /// The service knows no position for what was asked.
    NotFound,
}

atomos_error::error! {
    /// An answer that does not follow the protocol, or an error the service
    /// said.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Error {
        /// Not JSON, or not an object.
        #[error("the answer is not a JSON object")]
        NotAnObject,
        /// An object with neither a position nor an error.
        #[error("the answer has neither a location and an accuracy nor an error")]
        Incomplete,
        /// A position that is no place.
        #[error("the answer's position is no place on the Earth")]
        NoPlace(#[source] position::Error),
        /// An error the service said, other than "not found".
        #[error("the service refused with {code}: {message}")]
        Refused {
            /// Its code, the HTTP status it names.
            code: u64,
            /// Its message, made safe for the journal.
            message: String,
        },
    }
}

/// The request's body for `query`.
#[must_use]
pub fn request(query: Query<'_>) -> Vec<u8> {
    let body = match query {
        Query::Wireless(points) => json!({
            "considerIp": false,
            "fallbacks": { "ipf": false, "lacf": false },
            "wifiAccessPoints": points
                .iter()
                .map(|point| json!({
                    "macAddress": point.address(),
                    "signalStrength": point.signal,
                    "age": u64::try_from(point.age.as_millis()).unwrap_or(u64::MAX),
                }))
                .collect::<Vec<_>>(),
        }),
        Query::Address => json!({ "considerIp": true }),
    };
    body.to_string().into_bytes()
}

/// Read a service's answer.
///
/// # Errors
///
/// [`Error`] where it is no answer the protocol has, or an error but "not
/// found".
pub fn read(body: &[u8]) -> Result<Answer, Error> {
    let Ok(Value::Object(answer)) = atomos_json::from_slice::<Value>(body) else {
        return Err(Error::NotAnObject);
    };
    if let Some(error) = answer.get("error") {
        let code = error.get("code").and_then(Value::as_u64).unwrap_or(0);
        if code == 404 {
            return Ok(Answer::NotFound);
        }
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .filter(|character| character.is_ascii_graphic() || *character == ' ')
            .take(LONGEST_MESSAGE)
            .collect();
        return Err(Error::Refused { code, message });
    }
    let number = |value: Option<&Value>| value.and_then(Value::as_f64);
    let location = answer.get("location");
    let (Some(latitude), Some(longitude), Some(radius)) = (
        number(location.and_then(|location| location.get("lat"))),
        number(location.and_then(|location| location.get("lng"))),
        number(answer.get("accuracy")),
    ) else {
        return Err(Error::Incomplete);
    };
    let position = Position::new(latitude, longitude, radius).map_err(Error::NoPlace)?;
    let by_address = answer.get("fallback").and_then(Value::as_str) == Some("ipf");
    Ok(Answer::Found {
        position,
        by_address,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_json::{Value, json};

    use super::{Answer, Error, Query, read, request};
    use crate::access_point::AccessPoint;
    use crate::position::{self, Position};

    fn point(last: u8, signal: i16) -> AccessPoint {
        AccessPoint {
            bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, last],
            ssid: b"secret name".to_vec(),
            signal,
            age: Duration::from_millis(1500),
            hotspot: false,
        }
    }

    #[test]
    fn a_wireless_question_sends_addresses_signals_and_ages_alone() {
        let points = [point(1, -50), point(2, -70)];
        let sent: Vec<&AccessPoint> = points.iter().collect();
        let body: Value = atomos_json::from_slice(&request(Query::Wireless(&sent))).expect("JSON");
        assert_eq!(
            body,
            json!({
                "considerIp": false,
                "fallbacks": { "ipf": false, "lacf": false },
                "wifiAccessPoints": [
                    { "macAddress": "00:1a:2b:3c:4d:01", "signalStrength": -50, "age": 1500 },
                    { "macAddress": "00:1a:2b:3c:4d:02", "signalStrength": -70, "age": 1500 },
                ],
            })
        );
        let text = String::from_utf8(request(Query::Wireless(&sent))).expect("UTF-8");
        assert!(!text.contains("secret"), "{text}");
    }

    #[test]
    fn an_address_question_says_nothing_but_the_question() {
        assert_eq!(request(Query::Address), br#"{"considerIp":true}"#);
    }

    #[test]
    fn a_position_is_read_with_where_it_came_from() {
        let answer = read(br#"{"location":{"lat":52.52,"lng":13.405},"accuracy":35.5}"#);
        assert_eq!(
            answer,
            Ok(Answer::Found {
                position: Position::new(52.52, 13.405, 35.5).expect("a position"),
                by_address: false,
            })
        );
        let answer =
            read(br#"{"location":{"lat":52.5,"lng":13.4},"accuracy":25000,"fallback":"ipf"}"#);
        assert!(matches!(
            answer,
            Ok(Answer::Found {
                by_address: true,
                ..
            })
        ));
    }

    #[test]
    fn not_found_is_an_answer_and_other_errors_are_refusals() {
        let not_found = br#"{"error":{"errors":[{"domain":"geolocation","reason":"notFound"}],"code":404,"message":"Not found"}}"#;
        assert_eq!(read(not_found), Ok(Answer::NotFound));
        assert_eq!(
            read(br#"{"error":{"code":403,"message":"key\u001b[31m invalid\n"}}"#),
            Err(Error::Refused {
                code: 403,
                message: "key[31m invalid".to_owned()
            })
        );
        assert_eq!(
            read(br#"{"error":{}}"#),
            Err(Error::Refused {
                code: 0,
                message: String::new()
            })
        );
        let long = format!(
            r#"{{"error":{{"code":500,"message":"{}"}}}}"#,
            "x".repeat(400)
        );
        let Err(Error::Refused { message, .. }) = read(long.as_bytes()) else {
            panic!("a refusal");
        };
        assert_eq!(message.len(), 160);
    }

    #[test]
    fn what_is_no_answer_is_refused_by_what_is_wrong() {
        assert_eq!(read(b"not json"), Err(Error::NotAnObject));
        assert_eq!(read(b"[1, 2]"), Err(Error::NotAnObject));
        assert_eq!(read(b"{}"), Err(Error::Incomplete));
        assert_eq!(
            read(br#"{"location":{"lat":1,"lng":2}}"#),
            Err(Error::Incomplete)
        );
        assert_eq!(
            read(br#"{"location":{"lat":"1","lng":2},"accuracy":3}"#),
            Err(Error::Incomplete)
        );
        assert_eq!(
            read(br#"{"location":{"lat":91,"lng":2},"accuracy":3}"#),
            Err(Error::NoPlace(position::Error::Latitude(91.0)))
        );
        assert_eq!(
            Error::Refused {
                code: 403,
                message: "no".to_owned()
            }
            .to_string(),
            "the service refused with 403: no"
        );
        assert_eq!(
            atomos_error::said(&Error::NoPlace(position::Error::Radius(0.0))),
            "the answer's position is no place on the Earth: the radius 0 m is not a distance on the Earth"
        );
        assert_eq!(
            Error::NotAnObject.to_string(),
            "the answer is not a JSON object"
        );
        assert_eq!(
            Error::Incomplete.to_string(),
            "the answer has neither a location and an accuracy nor an error"
        );
    }
}
