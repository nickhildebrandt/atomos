// SPDX-License-Identifier: Apache-2.0

//! What the atomos Network Manager holds of a link's neighbours, asked of
//! its model as root asks it (`neighbour-told`, `neighbour-untold`;
//! roadmap M21.6): whether a neighbour that describes itself as the prober
//! on a network is among the link's.
//!
//! The neighbour is the prober's: it tells one by LLDP on every wire it
//! stands on where a claim asks ([`crate::probe::announcing`]), described
//! as [`system_description`] has it. The model answers `Subscribe` without `more`
//! once, with every object of the kinds asked: a claim that fails while the
//! machine settles is asked again, so the answer waits for nothing.

use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_json::{Map, Value, json};
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

use crate::answer::Answer;

/// The model's socket (`atomos_network_manager::program::SOCKET`).
const MODEL: &str = atomos_namespace::varlink_socket!("atomos-network-manager", "NetworkManager");

/// The model's method that lists its objects of the kinds asked.
const SUBSCRIBE: &str = atomos_namespace::reverse_domain!("NetworkManager", "Subscribe");

/// How long the model is given to answer: it answers from what it holds.
const PATIENCE: Duration = Duration::from_secs(5);

/// The longest answer read: every neighbour of every link, each at most
/// what an engine may tell of it.
const LONGEST: usize = 4 << 20;

/// What the prober on `network` says of itself, its LLDP system
/// description.
pub(crate) fn system_description(network: &str) -> String {
    format!("the prober on {network}")
}

/// The answer to a claim about a link's neighbours, or none where the
/// claim is of another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let told = match kind {
        "neighbour-told" => true,
        "neighbour-untold" => false,
        _ => return None,
    };
    let [link, network] = fields else {
        return None;
    };
    let client = Client::connect(Path::new(MODEL), LONGEST, PATIENCE)
        .map_err(|error| format!("{MODEL}: {}", said(&error)));
    Some(asked(client, link, network, told))
}

/// Whether `link`'s neighbours, as `client`'s model lists them, hold the
/// prober on `network` -- `told` -- or not.
fn asked(client: Result<Client, String>, link: &str, network: &str, told: bool) -> Answer {
    let description = system_description(network);
    let heard = match client.and_then(neighbours) {
        Ok(heard) => heard,
        Err(why) => return Answer::Failed(why),
    };
    let on_the_link: Vec<&str> = heard
        .iter()
        .filter(|neighbour| neighbour.get("link").and_then(Value::as_str) == Some(link))
        .map(|neighbour| {
            neighbour
                .get("systemDescription")
                .and_then(Value::as_str)
                .unwrap_or("no description")
        })
        .collect();
    match (on_the_link.contains(&description.as_str()), told) {
        (true, true) | (false, false) => Answer::Ok(crate::answer::value(on_the_link.join(","))),
        (false, true) => Answer::Failed(format!(
            "{link} holds no neighbour that says it is {description:?}: {on_the_link:?}"
        )),
        (true, false) => Answer::Failed(format!(
            "{link} holds a neighbour that says it is {description:?}, another wire's"
        )),
    }
}

/// Every neighbour `client`'s model holds, as its objects carry them.
fn neighbours(mut client: Client) -> Result<Vec<Value>, String> {
    let mut parameters = Map::new();
    parameters.insert("kinds".to_owned(), json!(["neighbour"]));
    let answered = client
        .call(&Call::new(SUBSCRIBE, parameters), Vec::new(), PATIENCE)
        .map_err(|error| format!("{SUBSCRIBE}: {}", said(&error)))?;
    if let Some(why) = answered.reply.error {
        return Err(format!("{SUBSCRIBE}: {why}"));
    }
    Ok(answered
        .reply
        .parameters
        .get("objects")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|object| object.get("neighbour").cloned())
        .collect())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;

    use atomos_json::{Value, json};
    use atomos_varlink::client::Client;

    use super::{about, asked};

    /// A model that answers its one call with `reply`, and the call it
    /// was asked.
    fn model(reply: &Value) -> (Client, std::thread::JoinHandle<Value>) {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let mut reply = atomos_json::to_vec(reply).expect("written");
        reply.push(0);
        let answering = std::thread::spawn(move || {
            let mut call = Vec::new();
            let mut byte = [0_u8; 1];
            while theirs.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                call.push(byte[0]);
            }
            theirs.write_all(&reply).expect("answered");
            atomos_json::from_slice(&call).expect("a call")
        });
        (Client::over(ours, 1 << 20), answering)
    }

    /// The model's answer, the neighbours of `objects` in it.
    fn listing(objects: &[Value]) -> Value {
        json!({ "parameters": {
            "generation": 7, "lineage": "l", "snapshot": true, "objects": objects,
        }})
    }

    /// A neighbour object of `link` that says `description`.
    fn neighbour(link: &str, description: Option<&str>) -> Value {
        json!({ "kind": "neighbour", "key": format!("{link}/local/p/local/wire"),
        "generation": 3, "neighbour": {
            "link": link, "systemDescription": description,
        }})
    }

    /// Verifies: REQ-NET-809. Technique: partition -- the prober on the
    /// link, on another link, none described, and each asked told and not
    /// told. Oracle: the model's interface
    /// (`de.ts13.atomos.NetworkManager.varlink`).
    #[test]
    fn a_link_holds_the_prober_on_its_network_where_its_model_lists_it_there() {
        let objects = [
            neighbour("lan", Some("the prober on lan")),
            neighbour("fibre", Some("the prober on guests")),
            neighbour("lan", None),
            json!({ "kind": "link", "key": "lan", "generation": 1 }),
        ];
        for (link, network, told, holds) in [
            ("lan", "lan", true, true),
            ("lan", "lan", false, false),
            ("lan", "guests", true, false),
            ("lan", "guests", false, true),
            ("fibre", "guests", true, true),
        ] {
            let (client, answering) = model(&listing(&objects));
            let answer = asked(Ok(client), link, network, told);
            assert_eq!(
                answer.holds(),
                holds,
                "{link} {network} {told}: {}",
                answer.detail()
            );
            assert_eq!(
                answering.join().expect("the model"),
                json!({ "method": "de.ts13.atomos.NetworkManager.Subscribe",
                    "parameters": { "kinds": ["neighbour"] } })
            );
        }
        let (client, _) = model(&listing(&objects));
        let unheard = asked(Ok(client), "lan", "guests", true);
        assert_eq!(unheard.word(), "failed");
        assert!(
            unheard
                .detail()
                .contains("[\"the prober on lan\", \"no description\"]"),
            "{}",
            unheard.detail()
        );
    }

    /// Verifies: REQ-NET-809. Technique: error guessing -- a model that
    /// refuses, one that lists nothing, none to ask, and a kind or fields
    /// of another claim. Oracle: the claim's own words.
    #[test]
    fn a_model_that_cannot_be_asked_or_refuses_holds_no_neighbour() {
        let (client, _) = model(&json!({ "error": "de.ts13.atomos.NetworkManager.Refused",
            "parameters": { "reason": "no" } }));
        let refused = asked(Ok(client), "lan", "lan", false);
        assert_eq!(refused.word(), "failed");
        assert!(
            refused
                .detail()
                .ends_with("Subscribe: de.ts13.atomos.NetworkManager.Refused"),
            "{}",
            refused.detail()
        );
        let (client, _) = model(&json!({ "parameters": {} }));
        assert!(asked(Ok(client), "lan", "lan", false).holds());
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        drop(theirs);
        let gone = asked(Ok(Client::over(ours, 1 << 20)), "lan", "lan", true);
        assert!(!gone.holds(), "{}", gone.detail());
        let absent = about("neighbour-told", &["lan", "lan"]).expect("a claim of its kind");
        assert_eq!(absent.word(), "failed", "no model on the host");
        assert!(
            absent.detail().starts_with("/run/atomos-network-manager/"),
            "{}",
            absent.detail()
        );
        assert!(about("neighbour-heard", &["lan", "lan"]).is_none());
        assert!(about("neighbour-told", &["lan"]).is_none());
    }
}
