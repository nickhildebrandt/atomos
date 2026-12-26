// SPDX-License-Identifier: Apache-2.0

//! What a workload says of its own observation (decision 0278 section 1):
//! the endpoint it serves its metrics at, and the dashboards people wrote
//! for it. One type for both blocks that run workloads, a native service
//! (`services:`) and a workload of the cluster (`workloads:`), so that
//! both are observed alike (research `platform-services` §3.4).
//!
//! ```yaml
//! services:
//!   - name: home
//!     command: [/usr/bin/home-assistant]
//!     speaks: [https]
//!     reachable_from: [home]
//!     metrics:
//!       port: 8124                    # a fact: where it serves them
//!       path: /api/prometheus         # a fact; assumed /metrics
//!       bearer_token: vault:home-metrics
//!     dashboards:
//!       - dashboards/home/climate.json
//! ```
//!
//! Nothing about observation has to be written: every workload gets its
//! folder, its dashboard and its data sources ([`crate::observation`]).
//! What is written here adds to that floor.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{VaultRef, at};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The path a workload's metrics are assumed at where `path` is not
/// written: Prometheus's convention, assumed conservatively (the
/// rulebook's D5), since a wrong assumption shows at once as
/// `metrics-unreachable`.
pub const PATH: &str = "/metrics";

/// The most series one scrape of a workload keeps, where it writes no
/// `series_limit` (decision 0278 section 5): vmagent drops the series past
/// it and keeps the rest.
pub const SERIES_LIMIT: u32 = 20_000;

/// The endpoint a workload serves its own metrics at, in Prometheus's
/// exposition format.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    /// The port it serves them on: a fact of the program. A port of its
    /// own, which no network need reach -- the collector reaches it from
    /// the machine or the cluster -- or one of those it speaks on.
    pub port: Spanned<u16>,
    /// The path it serves them at: a fact, [`PATH`] where not written.
    #[serde(default)]
    pub path: Option<Spanned<String>>,
    /// The bearer token (RFC 6750) its endpoint asks for, from the vault:
    /// a credential presented across the network, which raises the held
    /// finding `metrics-bearer-token`.
    #[serde(default)]
    pub bearer_token: Option<Spanned<VaultRef>>,
    /// The most series one scrape keeps, where more than [`SERIES_LIMIT`]:
    /// a deviation from the standard, held as `metrics-series-limit-raised`;
    /// fewer is the workload's own bound.
    #[serde(default)]
    pub series_limit: Option<Spanned<u32>>,
}

impl Described for Metrics {
    const BLOCK: &'static Block = {
        let (port, path, bearer_token, series_limit) = match None::<&Self> {
            Some(Self {
                port,
                path,
                bearer_token,
                series_limit,
            }) => (
                Some(port),
                Some(path),
                Some(bearer_token),
                Some(series_limit),
            ),
            None => (None, None, None, None),
        };
        &Block {
            name: "Metrics",
            help: "The endpoint a workload serves its own metrics at, in Prometheus's \
                exposition format.",
            closed: true,
            fields: &[
                Field::of(
                    port,
                    "port",
                    Kind::Fact,
                    Absence::Refused("where it serves them; a fact of the program"),
                    "The port it serves them on: a fact of the program. A port of its own, which \
                        no network need reach -- the collector reaches it from the machine or the \
                        cluster -- or one of those it speaks on.",
                ),
                Field::of(
                    path,
                    "path",
                    Kind::Fact,
                    Absence::Assumed(
                        "`/metrics`, Prometheus's convention, assumed conservatively (`PATH`)",
                    ),
                    "The path it serves them at: a fact, `/metrics` where not written.",
                ),
                Field::of(
                    bearer_token,
                    "bearer_token",
                    Kind::Fact,
                    Absence::Nothing("none: its endpoint asks for no token"),
                    "The bearer token (RFC 6750) its endpoint asks for, from the vault: a \
                        credential presented across the network, which raises the held finding \
                        `metrics-bearer-token`.",
                ),
                Field::of(
                    series_limit,
                    "series_limit",
                    Kind::Standard,
                    Absence::Standard("20000 series a scrape keeps, the standard (`SERIES_LIMIT`)"),
                    "The most series one scrape keeps, where more than 20000: a deviation from \
                        the standard, held as `metrics-series-limit-raised`; fewer is the \
                        workload's own bound.",
                ),
            ],
        }
    };
}

impl Metrics {
    /// The path, as written or assumed.
    #[must_use]
    pub fn path(&self) -> &str {
        self.path.as_ref().map_or(PATH, |path| path.value.as_str())
    }

    /// The most series one scrape keeps, as written or the standard.
    #[must_use]
    pub fn series_limit(&self) -> u32 {
        self.series_limit
            .as_ref()
            .map_or(SERIES_LIMIT, |limit| limit.value)
    }
}

/// A refusal of a field of `block`'s observation.
fn refused(
    path: &str,
    location: crate::error::Location,
    field: String,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field,
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// `metrics` and `dashboards` of one entry of `block` (`services` or
/// `workloads`), each on its own terms: a port, an absolute path of the
/// endpoint, a vault reference, a limit that is no limit at all refused,
/// and each dashboard a JSON file of the project's, once.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(
    path: &str,
    block: &str,
    metrics: Option<&Spanned<Metrics>>,
    dashboards: &[Spanned<String>],
) -> Result<(), Error> {
    if let Some(metrics) = metrics {
        let metrics = &metrics.value;
        if metrics.port.value == 0 {
            return Err(refused(
                path,
                at(&metrics.port),
                format!("{block}.metrics.port"),
                (
                    "no port",
                    "the port the program serves its metrics on, 1 to 65535",
                ),
                "0".to_owned(),
                "write the port the program listens on for its metrics",
            ));
        }
        if let Some(endpoint) = &metrics.path {
            endpoint_path(path, block, endpoint)?;
        }
        if let Some(token) = &metrics.bearer_token {
            super::vault_ref::validate(path, &format!("{block}.metrics.bearer_token"), token)?;
        }
        if let Some(limit) = &metrics.series_limit {
            series_limit(path, block, limit)?;
        }
    }
    for dashboard in dashboards {
        dashboard_path(path, block, dashboard)?;
    }
    super::once(
        path,
        dashboards,
        &format!("{block}.dashboards"),
        "dashboard",
    )
}

/// An endpoint's path: absolute, of the characters a URL's path takes
/// unescaped, with no query, fragment, `.` or `..`.
fn endpoint_path(path: &str, block: &str, endpoint: &Spanned<String>) -> Result<(), Error> {
    let text = endpoint.value.as_str();
    let fits = text.starts_with('/')
        && !text.contains("//")
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/-._~".contains(character))
        && !text.split('/').any(|part| part == "." || part == "..");
    if fits {
        return Ok(());
    }
    Err(refused(
        path,
        at(endpoint),
        format!("{block}.metrics.path"),
        (
            "not the path of an endpoint",
            "an absolute path of letters, digits and -._~, such as /api/prometheus",
        ),
        format!("{text:?}"),
        "write the path the program serves its metrics at, without a query, a fragment or a \
         `.` or `..` part: what the collector asks is the path, and nothing to interpret",
    ))
}

/// A series limit: at least one, and not the standard itself, which
/// writing would say nothing leaving it out does not (rules.md).
fn series_limit(path: &str, block: &str, limit: &Spanned<u32>) -> Result<(), Error> {
    let (problem, remedy) = match limit.value {
        0 => (
            "a limit that keeps nothing",
            "a scrape that keeps no series observes nothing: take `metrics` away, or write how \
             many series the workload serves",
        ),
        SERIES_LIMIT => (
            "the standard written out",
            "20000 is the standard: a field that says what leaving it out says is refused \
             (rules.md); take it away",
        ),
        _ => return Ok(()),
    };
    Err(refused(
        path,
        at(limit),
        format!("{block}.metrics.series_limit"),
        (problem, "a number of series other than 0 and 20000"),
        limit.value.to_string(),
        remedy,
    ))
}

/// A dashboard's path: relative to the file that names it, within the
/// project's repository -- no `..`, no `.`, no doubled slash -- and a
/// JSON file, as Grafana exports one.
fn dashboard_path(path: &str, block: &str, dashboard: &Spanned<String>) -> Result<(), Error> {
    let text = dashboard.value.as_str();
    let fits = !text.starts_with('/')
        && !text.contains("//")
        && !text.contains('\\')
        && !text
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        && std::path::Path::new(text)
            .extension()
            .is_some_and(|extension| extension == "json");
    if fits {
        return Ok(());
    }
    Err(refused(
        path,
        at(dashboard),
        format!("{block}.dashboards"),
        (
            "not the path of a dashboard file of the project's",
            "a relative path of a .json file in the project's repository, such as \
             dashboards/home/climate.json",
        ),
        format!("{text:?}"),
        "a dashboard is a file of the project's, read from beside the file that names it: \
         write its path without a leading slash, `.` or `..`, ending in .json",
    ))
}
