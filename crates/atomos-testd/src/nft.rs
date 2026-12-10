// SPDX-License-Identifier: Apache-2.0

//! Whether a pair's ports are narrowed to the groups that say so, as nftables
//! itself answers (Q-095).
//!
//! A pair may be open to the whole source network on some ports and narrowed
//! to groups on others, so "nothing crosses without a group" is no longer the
//! question, and a needle in the listed text cannot ask the one that is: of the
//! rules that accept this port between these two networks, does every one
//! match one of these sets, and does one? That is asked of what `nft -j list
//! ruleset` answers, rule by rule, rather than of how its text happens to be
//! laid out.

use crate::json::Json;

/// A port as the claim names one: `tcp/22`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Port {
    protocol: Protocol,
    number: u16,
}

/// The two protocols a route carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    fn named(name: &str) -> Option<Self> {
        match name {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

impl Port {
    /// `tcp/22` or `udp/123`.
    pub(crate) fn written(written: &str) -> Option<Self> {
        let (protocol, number) = written.split_once('/')?;
        Some(Self {
            protocol: Protocol::named(protocol)?,
            number: number.parse().ok()?,
        })
    }
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let protocol = match self.protocol {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        };
        write!(f, "{protocol}/{}", self.number)
    }
}

/// What a claim asks.
#[derive(Debug)]
pub(crate) struct Narrowing<'a> {
    /// The network traffic comes from.
    pub(crate) from: &'a str,
    /// The network it goes to.
    pub(crate) to: &'a str,
    /// The port, or none for every port but the exempt ones.
    pub(crate) port: Option<Port>,
    /// With no port: the ports some other entry answers for.
    pub(crate) exempt: Vec<Port>,
    /// The sets a rule accepting it has to match, one of them.
    pub(crate) sets: Vec<&'a str>,
}

/// What a rule carries.
#[derive(Debug, PartialEq)]
enum Carried {
    /// These ports and no others.
    Ports(Vec<Port>),
    /// Any port of these protocols.
    Protocols(Vec<Protocol>),
    /// An echo, which is no port (Q-255).
    Echo,
    /// Anything at all.
    Everything,
}

/// One rule of the forward chain, as far as a narrowing is concerned.
#[derive(Debug)]
struct Rule {
    handle: String,
    from: Option<String>,
    to: Option<String>,
    set: Option<String>,
    carried: Carried,
    accepts: bool,
    /// A match this reader does not know. If such a rule accepts, nothing can
    /// be said about what it lets through, and the claim fails rather than
    /// guessing.
    unread: Option<String>,
}

impl Rule {
    fn carries(&self, port: Port) -> bool {
        match &self.carried {
            Carried::Ports(ports) => ports.contains(&port),
            Carried::Protocols(protocols) => protocols.contains(&port.protocol),
            Carried::Echo => false,
            Carried::Everything => true,
        }
    }

    fn carries_other_than(&self, exempt: &[Port]) -> bool {
        match &self.carried {
            Carried::Ports(ports) => ports.iter().any(|port| !exempt.contains(port)),
            Carried::Protocols(_) | Carried::Echo | Carried::Everything => true,
        }
    }
}

/// The answer, as the daemon says one: nothing for a claim that holds.
///
/// # Errors
///
/// Why it does not: a rule that lets the port through without one of the
/// sets, none that lets it through with one, or an answer that could not be
/// read.
pub(crate) fn judge(answer: &Json, asked: &Narrowing<'_>) -> Result<(), String> {
    let what = asked.port.map_or_else(
        || "any port no other entry answers for".to_owned(),
        |port| port.to_string(),
    );
    let mut granted = false;
    let mut seen = false;
    for rule in rules(answer)? {
        seen = true;
        if !rule.accepts
            || rule.from.as_deref() != Some(asked.from)
            || rule.to.as_deref() != Some(asked.to)
        {
            continue;
        }
        if let Some(unread) = &rule.unread {
            return Err(format!(
                "rule {} accepts from {} to {} on terms this daemon cannot read: {unread}",
                rule.handle, asked.from, asked.to
            ));
        }
        let relevant = match asked.port {
            Some(port) => rule.carries(port),
            None => rule.carries_other_than(&asked.exempt),
        };
        if !relevant {
            continue;
        }
        if rule
            .set
            .as_deref()
            .is_some_and(|set| asked.sets.contains(&set))
        {
            granted = true;
        } else {
            return Err(format!(
                "rule {} accepts {what} from {} to {} {}",
                rule.handle,
                asked.from,
                asked.to,
                rule.set.as_deref().map_or_else(
                    || "from the whole network".to_owned(),
                    |set| format!("for @{set}, which is not {}", asked.sets.join(" or ")),
                )
            ));
        }
    }
    if !seen {
        return Err("nftables lists no forward rule of atomos's at all".to_owned());
    }
    if granted {
        Ok(())
    } else {
        Err(format!(
            "nothing accepts {what} from {} to {} for {}",
            asked.from,
            asked.to,
            asked.sets.join(" or ")
        ))
    }
}

/// The rules of atomos's forward chain.
fn rules(answer: &Json) -> Result<Vec<Rule>, String> {
    let entries = answer
        .get("nftables")
        .and_then(Json::as_array)
        .ok_or("the answer has no \"nftables\" list")?;
    Ok(entries
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .filter(|rule| {
            rule.get("table").and_then(Json::as_str) == Some("atomos")
                && rule.get("chain").and_then(Json::as_str) == Some("forward")
        })
        .map(read_rule)
        .collect())
}

fn read_rule(rule: &Json) -> Rule {
    let mut read = Rule {
        handle: match rule.get("handle") {
            Some(Json::Number(handle)) => format!("{handle}"),
            Some(other) => describe(other),
            None => "without a handle".to_owned(),
        },
        from: None,
        to: None,
        set: None,
        carried: Carried::Everything,
        accepts: false,
        unread: None,
    };
    for expression in rule
        .get("expr")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        if let Some(matched) = expression.get("match") {
            if let Err(unread) = read_match(matched, &mut read) {
                read.unread.get_or_insert(unread);
            }
        } else if expression.get("accept").is_some() {
            read.accepts = true;
        }
    }
    read
}

/// One match, into what it says about the rule.
fn read_match(matched: &Json, rule: &mut Rule) -> Result<(), String> {
    let (left, right) = (matched.get("left"), matched.get("right"));
    if matched.get("op").and_then(Json::as_str) != Some("==") {
        return Err(format!(
            "a match that is not equality: {}",
            describe(matched)
        ));
    }
    let meta = left
        .and_then(|left| left.get("meta"))
        .and_then(|meta| meta.get("key"));
    let payload = left.and_then(|left| left.get("payload"));
    let field = |name: &str| {
        payload
            .and_then(|payload| payload.get(name))
            .and_then(Json::as_str)
    };
    let set_of = || {
        right
            .and_then(Json::as_str)
            .and_then(|named| named.strip_prefix('@'))
            .map(str::to_owned)
    };

    match (
        meta.and_then(Json::as_str),
        field("protocol"),
        field("field"),
    ) {
        (Some("iifname"), ..) => rule.from = right.and_then(Json::as_str).map(str::to_owned),
        (Some("oifname"), ..) => rule.to = right.and_then(Json::as_str).map(str::to_owned),
        (Some("l4proto"), ..) => {
            let protocols = strings(right)
                .iter()
                .map(|name| Protocol::named(name))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    format!("a protocol that is not TCP or UDP: {}", describe(matched))
                })?;
            rule.carried = Carried::Protocols(protocols);
        }
        (None, Some("ip" | "ip6"), Some("saddr")) => rule.set = set_of(),
        (None, Some(protocol @ ("tcp" | "udp")), Some("dport")) => {
            let protocol = Protocol::named(protocol).ok_or("a protocol it just named")?;
            let numbers = right
                .and_then(|right| right.get("set"))
                .and_then(Json::as_array)
                .map_or_else(
                    || right.into_iter().collect(),
                    |set| set.iter().collect::<Vec<_>>(),
                );
            let mut ports = match std::mem::replace(&mut rule.carried, Carried::Everything) {
                Carried::Ports(ports) => ports,
                _ => Vec::new(),
            };
            for number in numbers {
                ports.push(Port {
                    protocol,
                    number: number
                        .as_port()
                        .ok_or_else(|| format!("a port that is not one: {}", describe(number)))?,
                });
            }
            rule.carried = Carried::Ports(ports);
        }
        (None, Some("icmp"), Some("type"))
            if right.and_then(Json::as_str) == Some("echo-request") =>
        {
            rule.carried = Carried::Echo;
        }
        // An address together with the hardware it has to come from.
        _ if left.and_then(|left| left.get("concat")).is_some() => rule.set = set_of(),
        _ => return Err(describe(matched)),
    }
    Ok(())
}

/// A string, or the strings of a set of them.
fn strings(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::String(one)) => vec![one.clone()],
        Some(other) => other
            .get("set")
            .and_then(Json::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(Json::as_str)
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    }
}

/// A value as a message can carry it: written back as JSON, short, on one
/// line.
fn describe(value: &Json) -> String {
    let mut said = String::new();
    written(value, &mut said);
    said.chars().take(160).collect()
}

fn written(value: &Json, out: &mut String) {
    use std::fmt::Write as _;

    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(truth) => out.push_str(if *truth { "true" } else { "false" }),
        Json::Number(number) => out.push_str(&number.to_string()),
        Json::String(text) => {
            let _ = write!(out, "{text:?}");
        }
        Json::Array(values) => {
            out.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                written(value, out);
            }
            out.push(']');
        }
        Json::Object(fields) => {
            out.push('{');
            for (index, (name, value)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{name:?}: ");
                written(value, out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Narrowing, Port, judge};
    use crate::json::parse;

    /// What `nft -j list ruleset` answered for a ruleset the firewall module
    /// writes -- the web for everyone, SSH for the administrators, loose and
    /// bound -- with a limit and the drop it guards in front, which are not
    /// accepts.
    const ANSWERED: &str = include_str!("nft_answered.json");

    fn asked<'a>(port: Option<&str>, exempt: &[&str], sets: &[&'a str]) -> Narrowing<'a> {
        Narrowing {
            from: "private",
            to: "uplink",
            port: port.and_then(Port::written),
            exempt: exempt
                .iter()
                .filter_map(|port| Port::written(port))
                .collect(),
            sets: sets.to_vec(),
        }
    }

    /// JSON written with single quotes, which a fixture can carry in an
    /// ordinary string literal.
    fn quoted(single: &str) -> String {
        single.replace('\'', "\"")
    }

    fn judged(answer: &str, narrowing: &Narrowing<'_>) -> Result<(), String> {
        judge(&parse(answer).expect("JSON"), narrowing)
    }

    #[test]
    fn a_port_given_to_groups_holds_when_only_they_are_let_through() {
        let admins = ["group.admins", "group.admins.bound"];
        assert_eq!(
            judged(ANSWERED, &asked(Some("tcp/22"), &[], &admins)),
            Ok(())
        );

        // The web is everyone's: asked as though it were narrowed, the rule
        // that opens it to the whole network is the answer.
        let said = judged(ANSWERED, &asked(Some("tcp/443"), &[], &admins)).expect_err("open");
        assert!(
            said.contains("rule 10 accepts tcp/443 from private to uplink from the whole network"),
            "{said}"
        );

        // A port nothing accepts is not narrowed, it is closed.
        let said = judged(ANSWERED, &asked(Some("udp/53"), &[], &admins)).expect_err("closed");
        assert!(said.starts_with("nothing accepts udp/53"), "{said}");

        // Another group's set is not one of these.
        let said = judged(ANSWERED, &asked(Some("tcp/22"), &[], &["group.printers"]))
            .expect_err("someone else's");
        assert!(
            said.contains("for @group.admins, which is not group.printers"),
            "{said}"
        );
    }

    #[test]
    fn everything_else_for_the_groups_spares_the_ports_others_answer_for() {
        // A narrowed entry without ports: every port but the web, which the
        // open entry answers for.
        let admins = ["group.admins", "group.admins.bound"];
        assert_eq!(
            judged(ANSWERED, &asked(None, &["tcp/443"], &admins)),
            Ok(())
        );
        let said = judged(ANSWERED, &asked(None, &[], &admins)).expect_err("the web is open");
        assert!(said.contains("rule 10"), "{said}");
    }

    #[test]
    fn a_rule_this_daemon_cannot_read_is_no_rule_that_holds() {
        for (shape, said) in [
            (
                "{'op': '!=', 'left': {'meta': {'key': 'iifname'}}, 'right': 'x'}",
                "not equality",
            ),
            (
                "{'op': '==', 'left': {'meta': {'key': 'mark'}}, 'right': 1}",
                "mark",
            ),
            (
                "{'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'icmp'}",
                "not TCP or UDP",
            ),
            (
                "{'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}}, \
                 'right': 70000}",
                "not one",
            ),
        ] {
            let answer = quoted(&format!(
                "{{'nftables': [{{'rule': {{'table': 'atomos', 'chain': 'forward', 'handle': 3, \
                 'expr': [{{'match': {{'op': '==', 'left': {{'meta': {{'key': 'iifname'}}}}, \
                 'right': 'private'}}}}, {{'match': {{'op': '==', 'left': {{'meta': {{'key': \
                 'oifname'}}}}, 'right': 'uplink'}}}}, {{'match': {shape}}}, \
                 {{'accept': null}}]}}}}]}}"
            ));
            let found = judged(&answer, &asked(Some("tcp/22"), &[], &["group.admins"]))
                .expect_err("unreadable");
            assert!(
                found.contains("cannot read") && found.contains(said),
                "{shape}: {found}"
            );
        }
        // Any protocol, written as nft writes it for a route with no ports.
        let any = quoted(
            "{'nftables': [{'rule': {'table': 'atomos', 'chain': 'forward', 'expr': [\
             {'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}}, 'right': 'private'}}, \
             {'match': {'op': '==', 'left': {'meta': {'key': 'oifname'}}, 'right': 'uplink'}}, \
             {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'saddr'}}, \
             'right': '@group.admins'}}, {'match': {'op': '==', 'left': {'meta': \
             {'key': 'l4proto'}}, 'right': {'set': ['tcp', 'udp']}}}, {'accept': null}]}}]}",
        );
        assert_eq!(
            judged(&any, &asked(Some("udp/123"), &[], &["group.admins"])),
            Ok(())
        );
        let said =
            judged(&any, &asked(Some("udp/123"), &[], &["group.printers"])).expect_err("theirs");
        assert!(said.contains("rule without a handle"), "{said}");
    }

    #[test]
    fn an_echo_is_carried_by_the_groups_a_route_without_ports_names() {
        // Q-255: a route that names no port carries an echo beside TCP and
        // UDP, narrowed as everything else it carries -- as nft printed it.
        let echo = |set: &str| {
            quoted(&format!(
                "{{'nftables': [{{'rule': {{'table': 'atomos', 'chain': 'forward', 'handle': 75, \
                 'expr': [{{'match': {{'op': '==', 'left': {{'meta': {{'key': 'iifname'}}}}, \
                 'right': 'private'}}}}, {{'match': {{'op': '==', 'left': {{'meta': {{'key': \
                 'oifname'}}}}, 'right': 'uplink'}}}}, {{'match': {{'op': '==', 'left': \
                 {{'payload': {{'protocol': 'ip', 'field': 'saddr'}}}}, 'right': '@{set}'}}}}, \
                 {{'match': {{'op': '==', 'left': {{'payload': {{'protocol': 'icmp', 'field': \
                 'type'}}}}, 'right': 'echo-request'}}}}, {{'accept': null}}]}}}}]}}"
            ))
        };
        let admins = ["group.admins"];
        assert_eq!(
            judged(&echo("group.admins"), &asked(None, &[], &admins)),
            Ok(())
        );
        let said = judged(&echo("group.printers"), &asked(None, &[], &admins))
            .expect_err("another group's");
        assert!(said.contains("rule 75"), "{said}");
        // And it is no port: asked of one, the rule is not about it.
        let said =
            judged(&echo("group.admins"), &asked(Some("tcp/22"), &[], &admins)).expect_err("no");
        assert!(said.starts_with("nothing accepts tcp/22"), "{said}");
    }

    #[test]
    fn an_answer_without_atomos_s_rules_is_no_answer() {
        for answer in [quoted("{'nftables': []}"), quoted("{'other': 1}")] {
            assert!(judged(&answer, &asked(Some("tcp/22"), &[], &["group.admins"])).is_err());
        }
    }

    /// What nftables itself answers, read by this daemon: the ruleset the
    /// firewall module writes for the web for everyone and SSH for the
    /// administrators, loaded in a network namespace of its own.
    #[test]
    #[ignore = "an oracle: needs nftables and unshare, and the mechanism stage runs it"]
    fn nftables_answers_what_the_judge_reads() {
        let ruleset = "flush ruleset\ntable inet atomos {\n\
            \tset group.admins {\n\t\ttype ipv4_addr\n\t\telements = { 192.168.10.60 }\n\t}\n\
            \tset group.admins.bound {\n\t\ttype ether_addr . ipv4_addr\n\
            \t\telements = { aa:bb:cc:dd:ee:ff . 192.168.10.61 }\n\t}\n\
            \tlimit route.private.uplink.for.admins {\n\t\trate over 100/second\n\t}\n\
            \tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\
            \t\tiifname \"private\" oifname \"uplink\" ip saddr @group.admins tcp dport { 22 } \
            limit name \"route.private.uplink.for.admins\" drop\n\
            \t\tiifname \"private\" oifname \"uplink\" ip saddr @group.admins tcp dport { 22 } accept\n\
            \t\tiifname \"private\" oifname \"uplink\" ether saddr . ip saddr @group.admins.bound \
            tcp dport { 22 } accept\n\
            \t\tiifname \"private\" oifname \"uplink\" tcp dport { 80, 443 } accept\n\t}\n}\n";
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-nft-")
            .suffix(".conf")
            .tempfile()
            .expect("a file of the test's own");
        let path = temporary.path();
        std::fs::write(path, ruleset).expect("a writable temporary directory");
        let listed = std::process::Command::new("unshare")
            .args(["--map-root-user", "--net", "/bin/sh", "-c"])
            .arg("PATH=/usr/sbin:/usr/bin:/bin; nft --file \"$1\" && nft -j list ruleset")
            .args(["sh", &path.display().to_string()])
            .output()
            .expect("unshare and nft are installed; the mechanism stage checks for them");
        assert!(
            listed.status.success(),
            "{}",
            String::from_utf8_lossy(&listed.stderr)
        );
        let answer = String::from_utf8(listed.stdout).expect("nft answers in UTF-8");

        let admins = ["group.admins", "group.admins.bound"];
        assert_eq!(
            judged(&answer, &asked(Some("tcp/22"), &[], &admins)),
            Ok(())
        );
        // Every port but the web, which the open entry answers for: only the
        // administrators' SSH is left, and it goes through their sets.
        assert_eq!(
            judged(&answer, &asked(None, &["tcp/80", "tcp/443"], &admins)),
            Ok(())
        );
        // With nothing exempt, the web is a port let through to everyone.
        let said = judged(&answer, &asked(None, &[], &admins)).expect_err("the web");
        assert!(said.contains("from the whole network"), "{said}");
        let said = judged(&answer, &asked(Some("tcp/443"), &[], &admins)).expect_err("open");
        assert!(said.contains("from the whole network"), "{said}");
    }

    #[test]
    fn a_port_is_read_as_the_claim_writes_it() {
        assert_eq!(
            Port::written("tcp/22")
                .map(|port| port.to_string())
                .as_deref(),
            Some("tcp/22")
        );
        assert_eq!(
            Port::written("udp/123")
                .map(|port| port.to_string())
                .as_deref(),
            Some("udp/123")
        );
        for broken in ["sctp/1", "tcp", "tcp/x", "tcp/70000"] {
            assert_eq!(Port::written(broken), None, "{broken}");
        }
    }
}
