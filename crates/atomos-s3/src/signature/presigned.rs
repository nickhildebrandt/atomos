// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/presigned_url.rs`; each refusal
//! named, and the validity bounded to a week.
//!
//! A presigned URL's `SigV4` parameters, in its query: `X-Amz-Algorithm`,
//! `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`,
//! `X-Amz-SignedHeaders` and `X-Amz-Signature`, each exactly once, with
//! the validity bounded as s3s pull request 906 bounds it: the validity is
//! read to `SigV4`'s own bound, a week, and is never none, before anything
//! else of the request is looked at; a parameter given twice, as in
//! s3s-sigv4, is refused; and each refusal names the parameter it is
//! about, where s3s-sigv4 answers one error for all.

use atomos_uri::Query;

use crate::signature::canonical::{ALGORITHM, SignedHeaders, Unlisted};
use crate::signature::credential::{self, Credential};
use crate::signature::date::{self, AmzDate};
use crate::signature::key::{Signature, Unwritten};

/// The longest a presigned URL is valid: seven days, `SigV4`'s bound.
pub const LONGEST_VALIDITY: u32 = 604_800;

/// The parameter that carries the algorithm, by which a presigned request
/// is told from any other.
pub(crate) const ALGORITHM_PARAMETER: &str = "X-Amz-Algorithm";

/// The parameters of a presigned URL beside its algorithm, any one of
/// which makes a query a presigned URL's.
const PARAMETERS: [&str; 5] = [
    "X-Amz-Credential",
    "X-Amz-Date",
    "X-Amz-Expires",
    "X-Amz-SignedHeaders",
    SIGNATURE_PARAMETER,
];

/// The parameter that carries the signature, which the canonical query
/// leaves out.
pub(crate) const SIGNATURE_PARAMETER: &str = "X-Amz-Signature";

/// A presigned URL's parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presigned {
    /// Whose key, for what scope.
    pub credential: Credential,
    /// When it was signed.
    pub date: AmzDate,
    /// For how many seconds after `date` it is valid: 1 to
    /// [`LONGEST_VALIDITY`].
    pub validity: u32,
    /// The headers the signature covers.
    pub signed_headers: SignedHeaders,
    /// The signature.
    pub signature: Signature,
}

atomos_error::error! {
    /// How a presigned URL's parameters are not `SigV4`'s.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A parameter is missing.
        #[error("{0} is missing")]
        Missing(&'static str),
        /// A parameter is given more than once.
        #[error("{0} is given more than once")]
        Repeated(&'static str),
        /// The algorithm is not `AWS4-HMAC-SHA256`.
        #[error("X-Amz-Algorithm is AWS4-HMAC-SHA256, not {0:?}")]
        Algorithm(String),
        /// The credential is not `SigV4`'s.
        #[error("X-Amz-Credential is not SigV4's")]
        Credential(#[source] credential::Malformed),
        /// The date is not `SigV4`'s.
        #[error("X-Amz-Date is not SigV4's")]
        Date(#[source] date::Malformed),
        /// The validity is no number of seconds from 1 to 604800.
        #[error("X-Amz-Expires is a number of seconds from 1 to 604800")]
        Validity,
        /// The signed headers are not `SigV4`'s.
        #[error("X-Amz-SignedHeaders is not SigV4's")]
        SignedHeaders(#[source] Unlisted),
        /// The signature is not `SigV4`'s.
        #[error("X-Amz-Signature is not SigV4's")]
        Signature(#[source] Unwritten),
    }
}

impl Presigned {
    /// The parameters `query` holds, or `None` where it holds no
    /// `X-Amz-Algorithm`: no presigned URL at all.
    ///
    /// # Errors
    ///
    /// [`Malformed`], naming the first parameter that is not `SigV4`'s.
    pub fn read(query: &Query) -> Result<Option<Self>, Malformed> {
        let Some(algorithm) = once(query, ALGORITHM_PARAMETER)? else {
            // A presigned URL's other parameters without its algorithm are
            // no URL signed in no way: never served as one.
            if PARAMETERS.iter().any(|name| query.has(name)) {
                return Err(Malformed::Missing(ALGORITHM_PARAMETER));
            }
            return Ok(None);
        };
        if algorithm != ALGORITHM {
            return Err(Malformed::Algorithm(algorithm.to_owned()));
        }
        let credential = required(query, "X-Amz-Credential")?;
        let credential = Credential::read(credential).map_err(Malformed::Credential)?;
        let date =
            AmzDate::read(required(query, "X-Amz-Date")?.as_bytes()).map_err(Malformed::Date)?;
        let validity = validity(required(query, "X-Amz-Expires")?)?;
        let signed_headers = SignedHeaders::read(required(query, "X-Amz-SignedHeaders")?)
            .map_err(Malformed::SignedHeaders)?;
        let signature = Signature::read(required(query, SIGNATURE_PARAMETER)?.as_bytes())
            .map_err(Malformed::Signature)?;
        Ok(Some(Self {
            credential,
            date,
            validity,
            signed_headers,
            signature,
        }))
    }
}

/// The one value of `name`, if it is given.
fn once<'a>(query: &'a Query, name: &'static str) -> Result<Option<&'a str>, Malformed> {
    let mut values = query.values(name);
    let first = values.next();
    if values.next().is_some() {
        return Err(Malformed::Repeated(name));
    }
    Ok(first)
}

/// The one value of `name`, which must be given.
fn required<'a>(query: &'a Query, name: &'static str) -> Result<&'a str, Malformed> {
    once(query, name)?.ok_or(Malformed::Missing(name))
}

/// The seconds `text` writes: decimal digits alone, 1 to a week.
fn validity(text: &str) -> Result<u32, Malformed> {
    if text.is_empty() || text.len() > 6 || !text.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err(Malformed::Validity);
    }
    let seconds: u32 = text.parse().map_err(|_| Malformed::Validity)?;
    if seconds == 0 || seconds > LONGEST_VALIDITY {
        return Err(Malformed::Validity);
    }
    Ok(seconds)
}

#[cfg(test)]
mod tests {
    use atomos_uri::Query;

    use super::{Malformed, Presigned};
    use crate::signature::canonical::Unlisted;
    use crate::signature::key::Unwritten;
    use crate::signature::{credential, date};

    const SIGNATURE: &str = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";

    fn example() -> String {
        // Oracle: the S3 API reference's presigned-URL example
        // ("Authenticating Requests: Using Query Parameters").
        format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature={SIGNATURE}"
        )
    }

    #[test]
    fn aws_s_example_presigned_url_is_read_into_its_parameters() {
        let query = Query::read(&example()).expect("a query");
        let presigned = Presigned::read(&query).expect("read").expect("presigned");
        assert_eq!(presigned.credential.access_key(), "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(presigned.date.to_string(), "20130524T000000Z");
        assert_eq!(presigned.validity, 86_400);
        assert_eq!(presigned.signed_headers.to_string(), "host");
        assert_eq!(presigned.signature.to_string(), SIGNATURE);
    }

    #[test]
    fn a_query_without_the_algorithm_is_no_presigned_url() {
        let query = Query::read("list-type=2&prefix=a").expect("a query");
        assert_eq!(Presigned::read(&query), Ok(None));
    }

    #[test]
    fn a_presigned_url_s_parameters_without_its_algorithm_are_refused() {
        // Partition: each other parameter alone, and all of them. Oracle:
        // s3s, which takes X-Amz-Signature as the mark of a presigned
        // URL; S3 answers AuthorizationQueryParametersError.
        for text in [
            "X-Amz-Credential=a".to_owned(),
            "X-Amz-Date=20130524T000000Z".to_owned(),
            "X-Amz-Expires=1".to_owned(),
            "X-Amz-SignedHeaders=host".to_owned(),
            format!("X-Amz-Signature={SIGNATURE}"),
            example().replace("X-Amz-Algorithm=AWS4-HMAC-SHA256&", ""),
        ] {
            let query = Query::read(&text).expect("a query");
            assert_eq!(
                Presigned::read(&query),
                Err(Malformed::Missing("X-Amz-Algorithm")),
                "{text}"
            );
        }
    }

    #[test]
    fn each_way_the_parameters_are_not_sigv4_s_is_named() {
        // Partition: one parameter wrong at a time.
        let cases: Vec<(String, Malformed)> = vec![
            (
                example().replace("X-Amz-Expires=86400&", ""),
                Malformed::Missing("X-Amz-Expires"),
            ),
            (
                format!("{}&X-Amz-Date=20130524T000000Z", example()),
                Malformed::Repeated("X-Amz-Date"),
            ),
            (
                format!("{}&X-Amz-Algorithm=AWS4-HMAC-SHA256", example()),
                Malformed::Repeated("X-Amz-Algorithm"),
            ),
            (
                example().replace("AWS4-HMAC-SHA256", "AWS4-ECDSA-P256-SHA256"),
                Malformed::Algorithm("AWS4-ECDSA-P256-SHA256".to_owned()),
            ),
            (
                example().replace("%2Faws4_request", ""),
                Malformed::Credential(credential::Malformed::Parts),
            ),
            (
                example().replace("20130524T000000Z", "20130524"),
                Malformed::Date(date::Malformed),
            ),
            (example().replace("86400", "604801"), Malformed::Validity),
            (example().replace("86400", "0"), Malformed::Validity),
            (example().replace("86400", "-1"), Malformed::Validity),
            (example().replace("86400", "1000000"), Malformed::Validity),
            (example().replace("86400", ""), Malformed::Validity),
            (
                example().replace("SignedHeaders=host", "SignedHeaders=Host"),
                Malformed::SignedHeaders(Unlisted::Name),
            ),
            (
                example().replace(SIGNATURE, "00"),
                Malformed::Signature(Unwritten),
            ),
        ];
        for (text, refusal) in cases {
            let query = Query::read(&text).expect("a query");
            assert_ne!(refusal.to_string(), "");
            assert_eq!(Presigned::read(&query), Err(refusal), "{text}");
        }
    }

    #[test]
    fn a_validity_of_one_second_and_of_a_week_is_read() {
        // Boundary: the two ends of SigV4's bound.
        for (written, seconds) in [("1", 1), ("604800", 604_800), ("000001", 1)] {
            let query = Query::read(&example().replace("86400", written)).expect("a query");
            let presigned = Presigned::read(&query).expect("read").expect("presigned");
            assert_eq!(presigned.validity, seconds);
        }
    }
}
