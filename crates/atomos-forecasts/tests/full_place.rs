// SPDX-License-Identifier: Apache-2.0

//! atomos-forecasts started on what it keeps with no room left
//! (`atomos_testkit::full_place`, startsonfullplace): each place it keeps
//! laid while there is room, filled to its last block and its last name,
//! and the program started on it and asked one thing it holds -- its rows
//! of the kit's table, `KEPT`, which the kit's own target holds whole.

use std::path::Path;
use std::process::ExitCode;

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_journal::Recording;
use atomos_testkit::full_place::{self, NOWHERE, Row, nothing_erred, now};
use atomos_testkit::namespaces::Test;

fn main() -> ExitCode {
    full_place::run(ROWS, TESTS)
}

/// Verifies: REQ-FILE-13. Technique: scenario. Oracle: specification --
/// atomos-forecasts started on its place with no block and no name left answers
/// what was laid there. Its rows of `atomos_testkit::full_place::KEPT`.
const ROWS: &[Row] = &[Row {
    name: "atomos_forecasts_starts_on_a_full_cache",
    laid: forecasts_laid,
    served: forecasts_served,
}];

/// That the rows here are the table's for atomos-forecasts.
const TESTS: &[Test] = &[Test {
    name: "its_rows_are_the_table_s",
    body: its_rows_are_the_table_s,
}];

/// The rows here are those the table names for atomos-forecasts, each once.
fn its_rows_are_the_table_s() {
    full_place::held_by("atomos-forecasts", ROWS);
}

// The forecasts: its start (`Service::new`, which `program::run` calls)
// sweeps the cache -- what a stop left and what is past its day, each a
// name taken away --, reads the state, and keeps it again only where the
// hour's pruning changed it, its failure said; a forecast is written only
// as MET answers, a later act.

/// The person's account, as the cache reads the accounts.
const FORECASTS_PASSWD: &str = "user:x:1000:1000::/home/user:/bin/bash\n";

/// Their user.
const FORECASTS_USER: u32 = 1_000;

fn forecasts_cache(place: &Path) -> atomos_forecasts::cache::Cache {
    atomos_forecasts::cache::Cache::new(
        place.to_owned(),
        atomos_forecasts::accounts::Accounts::read(FORECASTS_PASSWD),
    )
}

fn oslo() -> atomos_forecasts::cell::Cell {
    atomos_forecasts::cell::Cell::of(59.91, 10.75).expect("a cell")
}

fn oslo_forecast() -> atomos_forecasts_interface::forecast::Forecast {
    use atomos_forecasts_interface::forecast::{Forecast, Step};
    const FETCHED: i64 = 1_798_761_600;
    let cell = oslo();
    Forecast {
        latitude: cell.latitude(),
        longitude: cell.longitude(),
        altitude: Some(3.0),
        updated: FETCHED - 600,
        fetched: FETCHED,
        expires: FETCHED + 1_800,
        steps: vec![Step {
            time: FETCHED,
            temperature: 3.4,
            ..Step::default()
        }],
    }
}

fn forecasts_laid(place: &Path) {
    use atomos_forecasts::cache::Kept;
    use atomos_forecasts::service::REFUSED_FOR;
    use atomos_forecasts::state::{Backoff, State};
    let now = i64::try_from(now()).expect("a moment");
    let cache = forecasts_cache(place);
    cache
        .keep(
            FORECASTS_USER,
            &oslo(),
            &Kept {
                forecast: oslo_forecast(),
                modified: None,
            },
            now,
        )
        .expect("a forecast kept");
    // MET's refusal of a moment ago: a state the start's pruning leaves.
    cache
        .keep_state(
            &State {
                backoff: Some(Backoff {
                    status: 403,
                    until: now + REFUSED_FOR,
                }),
                ..State::default()
            },
            now,
        )
        .expect("the state kept");
}

fn forecasts_served(place: &Path) {
    use atomos_forecasts::interface::Request;
    use atomos_forecasts::service::{Answer, Journal, Service, machine_clock};
    use atomos_forecasts_interface::reply::Cause;
    let (sender, heard) = std::sync::mpsc::channel::<atomos_journal::Recorded>();
    let service = Service::new(
        forecasts_cache(place),
        atomos_forecasts::fetch::Fetcher::new(
            atomos_https::Client::new(
                atomos_http_agent::policy::FORECASTS,
                Checked::Not(Unchecked::TestAuthority),
            )
            .reaching(NOWHERE),
            NOWHERE,
        ),
        machine_clock(),
        Journal::new(atomos_journal::Sending(sender)),
    );
    assert_eq!(
        service.answer(Request::Held(oslo()), FORECASTS_USER),
        Answer::Forecast(oslo_forecast())
    );
    // MET's refusal, read at the start: a cell nobody holds is not asked.
    let berlin = atomos_forecasts::cell::Cell::of(52.52, 13.405).expect("a cell");
    assert_eq!(
        service.answer(Request::Forecast(berlin), FORECASTS_USER),
        Answer::Unavailable(Cause::Refused)
    );
    drop(service);
    let said = Recording {
        entries: heard.try_iter().collect(),
    };
    nothing_erred(&said).unwrap_or_else(|erred| panic!("said at the error level: {erred:?}"));
}
