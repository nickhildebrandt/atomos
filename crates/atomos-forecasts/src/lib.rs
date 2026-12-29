// SPDX-License-Identifier: Apache-2.0

//! The weather forecasts of the atomos Desktop's Weather app (decision
//! 0206): MET Norway's, fetched for a cell of about 2 km by the one process
//! with the network for them, kept as long as MET says they are current, and
//! served over Varlink to the Weather app and its search -- as a library its
//! program runs and its tests and fuzz targets hold to their rules.
//!
//! - [`cell`]: the cell a position falls in, the one place MET is asked for.
//! - [`time`]: MET's moments and HTTP's dates, read.
//! - [`answer`]: MET's answer, read.
//! - [`interface`]: a call of `de.ts13.atomos.Forecasts` read into its
//!   cell.
//!
//! The interface itself -- its description, a forecast and its bounds, the
//! replies and the form of MET's symbols -- is `atomos-forecasts-interface`'s,
//! the one definition the service writes and the Weather reads
//! (CONTRIBUTING §5d rule 4).
//! - [`accounts`]: the machine's accounts, whose persons forecasts are held
//!   for.
//! - [`cache`]: the forecasts held, one file a cell.
//! - [`state`]: what the service keeps of its own beside them.
//! - [`fetch`]: MET asked over HTTPS.
//! - [`service`]: when MET is asked, what is answered to whom, and the
//!   journal the service says it in, the messages of
//!   `atomos_journal::message::forecasts`.
//! - [`journal`]: the messages more than one place of the service says,
//!   each by one function.
//! - [`program`]: the socket, a thread for each connection, and the end once
//!   idle.
//! - [`command_line`]: its command line's tree, by which the program reads
//!   its words.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod answer;
pub mod cache;
pub mod cell;
pub mod command_line;
pub mod fetch;
pub mod interface;
pub mod journal;
pub mod program;
pub mod service;
pub mod state;
pub mod time;

/// How it introduces itself to MET, as MET's terms ask: the client and
/// where it is described, and nothing of the machine or a person.
pub const USER_AGENT: &str = concat!(
    "atomos-forecasts/",
    env!("CARGO_PKG_VERSION"),
    " +",
    atomos_namespace::website!()
);

/// What the service's tests share.
#[cfg(test)]
pub(crate) mod tests {
    use atomos_json::Value;

    /// `value` with what is at `pointer` (RFC 6901) set to `to`, or taken
    /// away where `to` is none; the whole, where `pointer` is empty.
    pub(crate) fn changed(mut value: Value, pointer: &str, to: Option<Value>) -> Value {
        let Some((parent, key)) = pointer.rsplit_once('/') else {
            return to.unwrap_or(Value::Null);
        };
        match (value.pointer_mut(parent).expect("its parent"), to) {
            (Value::Object(object), Some(to)) => {
                object.insert(key.to_owned(), to);
            }
            (Value::Object(object), None) => {
                object.remove(key);
            }
            (Value::Array(array), Some(to)) => {
                array[key.parse::<usize>().expect("an index")] = to;
            }
            _ => panic!("{pointer} is no place a value is set"),
        }
        value
    }
}
