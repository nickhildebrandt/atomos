// SPDX-License-Identifier: GPL-3.0-or-later

//! A fake forecast service: `de.ts13.atomos.Forecasts` on a socket of the
//! tests' own, answering every call as the test sets it -- the fixture's
//! forecast for Oslo, an error of the interface, a reply that is no
//! forecast, or nothing -- and keeping the methods it was called with, so
//! that a test sees what the program asked. It speaks Varlink by hand,
//! a call and its reply each a JSON object ended by a NUL, so that the
//! program's client is held to the protocol, not to itself.
//!
//! Every window and the application's own entries ask the one fake of the
//! process ([`fake`]). A program asks the service on a thread of GIO's pool
//! (`gio::spawn_blocking`), which a window's end does not stop: an ask a
//! test's window began may reach that fake after the next test has set its
//! answers. What a test judges of one party's asking is therefore judged
//! on a fake of its own ([`own`]), which that party alone is handed.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use atomos_json::{Value, json};

use crate::{NOW, said};

/// How the fake answers a method.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Answer {
    /// The fixture's forecast, fetched `age` seconds before the tests'
    /// time and expiring `left` seconds after it.
    Forecast {
        /// Seconds since it was fetched.
        age: i64,
        /// Seconds until it expires; negative where it has.
        left: i64,
    },
    /// The fixture's forecast, current, thinned as MET's later steps are:
    /// the hour after now without its amount of precipitation, the third
    /// hour without its periods -- where the hours end -- and the
    /// percentiles of every step gone, but for now's and the next hour's
    /// where `banded`.
    Sparse {
        /// Whether now and the hour after keep their percentiles.
        banded: bool,
    },
    /// The fixture's forecast, current, without a step.
    Stepless,
    /// The fixture's forecast, current, the step in force without its
    /// periods: past MET's hourly range.
    Hourless,
    /// An error of the interface, by its name and parameters.
    Error(&'static str, Value),
    /// A reply that is no forecast.
    Garbage,
    /// No reply, until the client gives up.
    Silent,
}

impl Answer {
    /// The fixture's forecast, current: fetched five minutes ago, expiring
    /// in half an hour.
    pub(crate) const CURRENT: Self = Self::Forecast {
        age: 300,
        left: 1800,
    };
}

/// What the fake answers and what it was asked.
#[derive(Debug)]
struct State {
    /// The answer to `Forecast`.
    forecast: Answer,
    /// The answer to `Held`.
    held: Answer,
    /// The methods called, in order.
    seen: Vec<String>,
    /// The latitude and longitude of each call, in order.
    positions: Vec<(f64, f64)>,
}

/// The fake service.
#[derive(Debug)]
pub(crate) struct Fake {
    /// Its socket.
    path: PathBuf,
    /// What it answers and was asked.
    state: Arc<Mutex<State>>,
    /// Whether it has ended: its listener's thread, woken, ends.
    ended: Arc<AtomicBool>,
    /// The socket's directory, removed when it ends.
    _directory: atomos_testkit::shallow::Directory,
}

/// The fake of the process, started the first time it is asked for.
pub(crate) fn fake() -> &'static Fake {
    static FAKE: OnceLock<Fake> = OnceLock::new();
    FAKE.get_or_init(start)
}

/// A fake of the test's own, on a socket of its own: what is judged of it
/// is the asking of what the test handed it alone. It ends when dropped.
pub(crate) fn own() -> Fake {
    start()
}

/// Starts the fake on a socket of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn start() -> Fake {
    // The kit's directory (CONTRIBUTING.md §5d rule 31), whose path is
    // short wherever it lies, as the app under test connects to the socket
    // by the path it is given.
    let directory = atomos_testkit::shallow::directory("forecasts")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = directory.path().join("de.ts13.atomos.Forecasts");
    let listener = UnixListener::bind(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let state = Arc::new(Mutex::new(State {
        forecast: Answer::CURRENT,
        held: Answer::CURRENT,
        seen: Vec::new(),
        positions: Vec::new(),
    }));
    let served = state.clone();
    let ended = Arc::new(AtomicBool::new(false));
    let ending = ended.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            // Ordering: Acquire -- pairs with the Release store in `Fake::drop`; the flag
            // publishes no data -- on seeing it the listener only stops.
            if ending.load(Ordering::Acquire) {
                return;
            }
            let state = served.clone();
            std::thread::spawn(move || serve(stream, &state));
        }
    });
    Fake {
        path,
        state,
        ended,
        _directory: directory,
    }
}

impl Drop for Fake {
    /// Its listener's thread woken by a connection of its own, which finds
    /// it ended, before its socket is removed.
    fn drop(&mut self) {
        // Ordering: Release -- pairs with the Acquire load in the listener's thread of
        // `start`; the flag publishes no data -- on seeing it the listener only stops.
        self.ended.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.path);
    }
}

impl Fake {
    /// Its socket.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Answers `Forecast` with `forecast` and `Held` with `held` from now
    /// on, and forgets what was asked.
    pub(crate) fn answer(&self, forecast: Answer, held: Answer) {
        let mut state = self.lock();
        state.forecast = forecast;
        state.held = held;
        state.seen.clear();
        state.positions.clear();
    }

    /// The methods called since the answers were set.
    pub(crate) fn seen(&self) -> Vec<String> {
        self.lock().seen.clone()
    }

    /// The positions of the calls since the answers were set: latitude and
    /// longitude.
    pub(crate) fn positions(&self) -> Vec<(f64, f64)> {
        self.lock().positions.clone()
    }

    /// The state, locked.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The fixture's forecast as the service answers it, fetched `age` seconds
/// before the tests' time and expiring `left` seconds after.
pub(crate) fn forecast(age: i64, left: i64) -> Value {
    let text = std::fs::read_to_string(crate::fixture("forecasts").join("oslo.json"))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut parameters: Value =
        atomos_json::from_str(&text).unwrap_or_else(|error| panic!("{}", said(&error)));
    parameters["forecast"]["fetched"] = json!(NOW - age);
    parameters["forecast"]["expires"] = json!(NOW + left);
    parameters
}

/// The fixture's forecast, current, thinned as [`Answer::Sparse`] says.
fn thinned(banded: bool) -> Value {
    let Answer::Forecast { age, left } = Answer::CURRENT else {
        unreachable!("the current answer is a forecast")
    };
    let mut parameters = forecast(age, left);
    let steps = parameters["forecast"]["steps"]
        .as_array_mut()
        .unwrap_or_else(|| panic!("the fixture has no steps"));
    let next = NOW + 3600;
    for step in steps {
        let time = step["time"].as_i64().unwrap_or_default();
        if time == next {
            for period in step["periods"].as_array_mut().into_iter().flatten() {
                if let Some(period) = period.as_object_mut() {
                    period.remove("precipitation");
                }
            }
        }
        if time == next + 3600 {
            step["periods"] = json!([]);
        }
        if !(banded && (time == NOW || time == next)) {
            let step = step
                .as_object_mut()
                .unwrap_or_else(|| panic!("a step that is no object"));
            step.remove("temperature_percentile_10");
            step.remove("temperature_percentile_90");
        }
    }
    parameters
}

/// Answers the calls of one connection until it ends.
fn serve(stream: UnixStream, state: &Mutex<State>) {
    let Ok(writer) = stream.try_clone() else {
        return;
    };
    let mut writer = writer;
    let mut reader = BufReader::new(stream);
    loop {
        let mut call = Vec::new();
        match reader.read_until(0, &mut call) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        call.pop();
        let call = atomos_json::from_slice::<Value>(&call).unwrap_or_default();
        let method = call["method"].as_str().unwrap_or_default().to_owned();
        let coordinate = |key: &str| call["parameters"][key].as_f64().unwrap_or(f64::NAN);
        let position = (coordinate("latitude"), coordinate("longitude"));
        let answer = {
            let mut state = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.seen.push(method.clone());
            state.positions.push(position);
            if method.ends_with(".Held") {
                state.held.clone()
            } else {
                state.forecast.clone()
            }
        };
        let reply = match answer {
            Answer::Forecast { age, left } => json!({ "parameters": forecast(age, left) }),
            Answer::Sparse { banded } => json!({ "parameters": thinned(banded) }),
            Answer::Hourless => {
                let mut parameters = forecast(300, 1800);
                for step in parameters["forecast"]["steps"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                {
                    if step["time"] == NOW {
                        step["periods"] = json!([]);
                    }
                }
                json!({ "parameters": parameters })
            }
            Answer::Stepless => {
                let mut parameters = forecast(300, 1800);
                parameters["forecast"]["steps"] = json!([]);
                json!({ "parameters": parameters })
            }
            Answer::Error(name, parameters) => json!({
                "error": format!("de.ts13.atomos.Forecasts.{name}"),
                "parameters": parameters,
            }),
            Answer::Garbage => json!({ "parameters": { "forecast": "rain" } }),
            Answer::Silent => continue,
        };
        let mut written = reply.to_string().into_bytes();
        written.push(0);
        if writer.write_all(&written).is_err() {
            return;
        }
    }
}
