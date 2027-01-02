// SPDX-License-Identifier: Apache-2.0

//! What a test and a step among a test's steps both take -- each kind of
//! test, and each field a kind takes beside it -- said once for both: the
//! key, kind, absence and help the two descriptions give the field
//! ([`Said`]), and the key every other spelling of it in the reader names.

use crate::schema::registry::{Absence, Field, Kind};

/// A field a test and a step both take, said once: the words of the row
/// each of their descriptions gives it. Each description binds its own
/// type's field and hands the binding to its own [`Field::of`] -- the
/// conformance rule C-SCHEMA-1 reads a binding described only there --
/// with these words ([`Said::row`]).
#[derive(Debug, Clone, Copy)]
pub(super) struct Said {
    /// The key it is written under.
    pub(super) key: &'static str,
    /// Its kind of the rulebook's.
    pub(super) kind: Kind,
    /// What its absence means.
    pub(super) absence: Absence,
    /// What it is: its one text.
    pub(super) help: &'static str,
    /// What the text it holds is, where it holds text
    /// ([`Field::naming`]).
    pub(super) names: Option<&'static str>,
}

impl Said {
    /// A kind of test, under `key`: a fact, of which a test writes one.
    const fn a_kind(key: &'static str, help: &'static str, names: Option<&'static str>) -> Self {
        Self {
            key,
            kind: Kind::Fact,
            absence: ONE_KIND,
            help,
            names,
        }
    }

    /// `row` -- a test's or a step's [`Field::of`] its binding and these
    /// words -- with what the text it holds is, where it holds text.
    pub(super) const fn row(self, row: Field) -> Field {
        match self.names {
            Some(names) => row.naming(names),
            None => row,
        }
    }
}

/// What leaving out a kind of test means.
const ONE_KIND: Absence =
    Absence::Nothing("none: a test writes one kind or steps, and a step one kind or an act");

/// The keys of `said`, apart by commas, the last by `or`: `file, http or
/// journal`.
pub(super) fn either(said: &[Said]) -> String {
    let keys: Vec<&str> = said.iter().map(|one| one.key).collect();
    match keys.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        _ => keys.concat(),
    }
}

/// Every kind of test, in the order the reader offers them.
pub(super) const KINDS: [Said; 28] = [
    COMMAND, FILE, DIRECTORY, MOUNT, UNIT, PROCESS, SYSCTL, KERNEL, USER, GROUP, PACKAGE, LINK,
    LISTENING, MEMORY, DISK, PORT, ROUTE, PING, RESOLVES, HTTP, TLS, NTP, DHCP, REACHABLE,
    ENCRYPTED, AUDIT, LATENCY, JOURNAL,
];

/// The kind `command`.
pub(super) const COMMAND: Said = Said::a_kind(
    "command",
    "A program by its absolute path, then its arguments, run on the machine with no shell: the \
     test holds where it ends with 0.",
    None,
);

/// The kind `file`.
pub(super) const FILE: Said = Said::a_kind(
    "file",
    "A file on the machine that is there -- holding `contains`, where that is written.",
    Some("an absolute path"),
);

/// The kind `directory`.
pub(super) const DIRECTORY: Said = Said::a_kind(
    "directory",
    "A directory on the machine that is there.",
    Some("an absolute path"),
);

/// The kind `mount`.
pub(super) const MOUNT: Said = Said::a_kind(
    "mount",
    "A path on the machine that something is mounted on.",
    Some("an absolute path"),
);

/// The kind `unit`.
pub(super) const UNIT: Said = Said::a_kind(
    "unit",
    "A systemd unit that is active.",
    Some("a unit's name"),
);

/// The kind `process`.
pub(super) const PROCESS: Said = Said::a_kind(
    "process",
    "A process that runs, by the name the kernel gives it (`comm`).",
    Some("a process name"),
);

/// The kind `sysctl`.
pub(super) const SYSCTL: Said = Said::a_kind(
    "sysctl",
    "A kernel setting, by its `sysctl` name, that holds `value`.",
    Some("a sysctl name"),
);

/// The kind `kernel`.
pub(super) const KERNEL: Said = Said::a_kind(
    "kernel",
    "A kernel module that is loaded.",
    Some("a kernel module's name"),
);

/// The kind `user`.
pub(super) const USER: Said = Said::a_kind(
    "user",
    "An account the machine knows.",
    Some("an account's name"),
);

/// The kind `group`.
pub(super) const GROUP: Said = Said::a_kind(
    "group",
    "A group the machine knows.",
    Some("a group's name"),
);

/// The kind `package`.
pub(super) const PACKAGE: Said = Said::a_kind(
    "package",
    "A Debian package that is installed -- of a `version` beginning so, where that is written.",
    Some("a Debian package's name"),
);

/// The kind `link`.
pub(super) const LINK: Said = Said::a_kind(
    "link",
    "A path that is a symbolic link to where `to` says.",
    Some("an absolute path"),
);

/// The kind `listening`.
pub(super) const LISTENING: Said = Said::a_kind(
    "listening",
    "A port something on the machine listens on, `tcp/22`, asked on the machine itself, \
     whatever the firewall lets through.",
    Some("a port"),
);

/// The kind `memory`.
pub(super) const MEMORY: Said = Said::a_kind(
    "memory",
    "Memory the machine has available, at least: a size, `256MiB`.",
    None,
);

/// The kind `disk`.
pub(super) const DISK: Said = Said::a_kind(
    "disk",
    "A path on a filesystem with `free` space on it, at least.",
    Some("an absolute path"),
);

/// The kind `port`.
pub(super) const PORT: Said = Said::a_kind(
    "port",
    "A port of the machine's that answers, `tcp/22`, asked from `from` -- or, beside `route`, \
     the port a route is asked on.",
    Some("a port"),
);

/// The kind `route`.
pub(super) const ROUTE: Said = Said::a_kind(
    "route",
    "A network that what is sent from `from` reaches, through the machine.",
    Some("a network's name"),
);

/// The kind `ping`.
pub(super) const PING: Said = Said::a_kind(
    "ping",
    "A network on which a host answers an echo sent from `from`, through the machine.",
    Some("a network's name"),
);

/// The kind `resolves`.
pub(super) const RESOLVES: Said = Said::a_kind(
    "resolves",
    "A name the machine's resolver answers with an address, asked from `from` at its address \
     on `network`.",
    Some("a DNS name"),
);

/// The kind `http`.
pub(super) const HTTP: Said = Said::a_kind(
    "http",
    "A page, by its URL, that the machine answers with `status` -- holding `contains`, where \
     that is written -- asked from `from` at its address on `network`.",
    None,
);

/// The kind `tls`.
pub(super) const TLS: Said = Said::a_kind(
    "tls",
    "A name the machine serves a certificate for that the world or the instance trusts -- on \
     443, or on the port after a colon -- asked from `from` at its address on `network`.",
    Some("a host name"),
);

/// The kind `ntp`.
pub(super) const NTP: Said = Said::a_kind(
    "ntp",
    "The network at whose address the machine's clock answers a time request sent from `from`.",
    Some("a network's name"),
);

/// The kind `dhcp`.
pub(super) const DHCP: Said = Said::a_kind(
    "dhcp",
    "Where an address the machine hands a client on `from` is: a run of addresses, \
     `192.168.10.100-192.168.10.200`, as a network's `dhcp` is written, or `any`.",
    Some("a run of addresses"),
);

/// The kind `reachable`.
pub(super) const REACHABLE: Said = Said::a_kind(
    "reachable",
    "The ports that answer at the machine's address on `network`, asked from `from` -- of every \
     TCP port, the UDP ones a scanner can tell, and DHCP's, asked as a client asks where `from` \
     is `network` -- and no others: `[tcp/443]`, or `[]` for none.",
    Some("ports"),
);

/// The kind `encrypted`.
pub(super) const ENCRYPTED: Said = Said::a_kind(
    "encrypted",
    "A TCP port that speaks TLS, `tcp/443`, asked from `from` at the machine's address on \
     `network`.",
    Some("a TCP port"),
);

/// The kind `audit`.
pub(super) const AUDIT: Said = Said::a_kind(
    "audit",
    "What an auditor finds nothing weak in, asked from `from` at the machine's address on \
     `network`: `ssh`, the SSH server, or a TLS server by its name, on 443 or on the port after \
     a colon.",
    Some("ssh or a host name"),
);

/// The kind `latency`.
pub(super) const LATENCY: Said = Said::a_kind(
    "latency",
    "A TCP port of the machine's that answers `within` a time, asked from `from` at its address \
     on `network`: the time a connection takes to be made, the middle of five.",
    Some("a TCP port"),
);

/// The kind `journal`.
pub(super) const JOURNAL: Said = Said::a_kind(
    "journal",
    "A unit whose lines in the journal are asked of -- since the machine started, or, in a step \
     after an act, since just before the act: one holding `contains`, of `message_id`, at \
     `severity` or more severe, every one of those written, on one line.",
    Some("a unit's name"),
);

/// `contains`, beside a `file`, an `http` or a `journal`.
pub(super) const CONTAINS: Said = Said {
    key: "contains",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: whatever the answer holds"),
    help: "What a `file`, a page or a unit's line in its `journal` holds: a line, or a part of \
           one.",
    names: Some("a part of a line"),
};

/// `value`, beside a `sysctl` or a `json`.
pub(super) const VALUE: Said = Said {
    key: "value",
    kind: Kind::Fact,
    absence: Absence::Nothing(
        "none; beside `sysctl`, which needs it, refused without; beside `json`, any node the \
         query selects",
    ),
    help: "What a `sysctl` is set to, or what a node `json` selects is.",
    names: Some("a setting's or a node's value"),
};

/// `method`, beside an `http`.
pub(super) const METHOD: Said = Said {
    key: "method",
    kind: Kind::Tool,
    absence: Absence::Limit("GET: the request curl sends, a page asked for"),
    help: "The method a page is asked with, in capitals as RFC 9110 names it (section 9): `POST`.",
    names: Some("an HTTP method"),
};

/// `body`, beside an `http`.
pub(super) const BODY: Said = Said {
    key: "body",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: the request carries no content"),
    help: "The file a page's request carries as its content, beside a method whose request \
           carries one: a path on the build machine, relative to the file that names it, or \
           absolute. `atomos test` reads it and hands it to the prober alone, never into the \
           image.",
    names: Some("a path on the build machine"),
};

/// `json`, beside an `http`.
pub(super) const JSON: Said = Said {
    key: "json",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: whatever the answer holds"),
    help: "A JSONPath query (RFC 9535) into a page's answer, its patterns I-Regexps (RFC 9485) and \
           never beside `contains`: it holds where it selects a node -- with `value`, a node \
           that is that value.",
    names: Some("a JSONPath query"),
};

/// `valid_for`, beside a `tls`.
pub(super) const VALID_FOR: Said = Said {
    key: "valid_for",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: the certificate is to be valid now"),
    help: "How long a `tls` certificate is to stay valid at least, from the moment it is asked: \
           a duration in whole seconds, `30d`.",
    names: None,
};

/// `message_id`, beside a `journal`.
pub(super) const MESSAGE_ID: Said = Said {
    key: "message_id",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: a line of any message identifier"),
    help: "The identifier a `journal` line carries in its `MESSAGE_ID` field: 128 bits, as 32 \
           hexadecimal digits in lower case, as systemd's catalogue writes them.",
    names: Some("a message identifier"),
};

/// `severity`, beside a `journal`.
pub(super) const SEVERITY: Said = Said {
    key: "severity",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: a line of any severity"),
    help: "The severity a `journal` line is at, or more severe -- its `PRIORITY` field -- by \
           syslog's name: `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info` or \
           `debug`.",
    names: Some("a syslog severity"),
};

/// `version`, beside a `package`.
pub(super) const VERSION: Said = Said {
    key: "version",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: any version installed"),
    help: "What a `package`'s version begins with.",
    names: Some("a version's beginning"),
};

/// `to`, beside a `link`.
pub(super) const TO: Said = Said {
    key: "to",
    kind: Kind::Fact,
    absence: Absence::Nothing("none; beside `link`, which needs it, refused without"),
    help: "Where a `link` points, as it is written.",
    names: Some("a link's target"),
};

/// `free`, beside a `disk`.
pub(super) const FREE: Said = Said {
    key: "free",
    kind: Kind::Fact,
    absence: Absence::Nothing("none; beside `disk`, which needs it, refused without"),
    help: "How much a `disk` has free, at least: a size, `1GiB`.",
    names: None,
};

/// `within`, beside a `latency`.
pub(super) const WITHIN: Said = Said {
    key: "within",
    kind: Kind::Fact,
    absence: Absence::Nothing("none; beside `latency`, which needs it, refused without"),
    help: "How long a `latency` connection takes at most: a duration, `5ms`.",
    names: None,
};

/// `from`, beside a kind asked from outside.
pub(super) const FROM: Said = Said {
    key: "from",
    kind: Kind::Fact,
    absence: Absence::Nothing(
        "none; with a kind asked from outside, which needs it, refused without",
    ),
    help: "The network a kind asked from outside is asked from: where the prober stands.",
    names: Some("a network's name"),
};

/// `network`, beside a kind asked at one of the machine's addresses.
pub(super) const NETWORK: Said = Said {
    key: "network",
    kind: Kind::Fact,
    absence: Absence::Filled("`from`: the machine is asked at its address there"),
    help: "The network at whose address the machine is asked, beside a `port`, `resolves`, \
           `http`, `tls`, `reachable`, `encrypted`, `audit` or `latency`: another than `from` \
           only for a `port` or `reachable` turned round, and for `reachable: []`.",
    names: Some("a network's name"),
};

/// `address`, beside a `resolves`.
pub(super) const ADDRESS: Said = Said {
    key: "address",
    kind: Kind::Fact,
    absence: Absence::Nothing("none: any address it is answered with"),
    help: "An IPv4 address a name `resolves` to, among those it is answered with.",
    names: Some("an IPv4 address"),
};

/// `authenticated`, beside a `resolves`.
pub(super) const AUTHENTICATED: Said = Said {
    key: "authenticated",
    kind: Kind::Fact,
    absence: Absence::Filled("false: any answer, authenticated or not"),
    help: "Whether the answer to a name `resolves` is to be authenticated: the resolver checked \
           its signatures (DNSSEC) and says so.",
    names: None,
};

/// `status`, beside an `http`.
pub(super) const STATUS: Said = Said {
    key: "status",
    kind: Kind::Tool,
    absence: Absence::Limit("200"),
    help: "The HTTP status a page is answered with, 100 to 599.",
    names: None,
};

/// `holds`, beside any kind.
pub(super) const HOLDS: Said = Said {
    key: "holds",
    kind: Kind::Fact,
    absence: Absence::Filled("true"),
    help: "Whether the claim is to hold: `false` turns the kind round -- the file not there, the \
           unit not active.",
    names: None,
};

/// `timeout`, beside a `command` or an `http`.
pub(super) const TIMEOUT: Said = Said {
    key: "timeout",
    kind: Kind::Tool,
    absence: Absence::Limit("10s"),
    help: "A command's or a page's time limit: `30s`, `2min`.",
    names: None,
};

/// `files`, beside a kind the machine asks of itself.
pub(super) const FILES: Said = Said {
    key: "files",
    kind: Kind::List,
    absence: Absence::Nothing("none: the test places no file"),
    help: "The files placed on the machine just before the check is asked, and removed after it.",
    names: None,
};

#[cfg(test)]
mod tests {
    use super::{Field, Kind, ONE_KIND, Said};

    /// Verifies: S-DOC-1. Technique: partition. Oracle: specification.
    ///
    /// A kind said once, built at run time, is a fact of which a test
    /// writes one, with the words it is given; the row it gives a
    /// description names what its text is where it holds text, and names
    /// nothing where it holds none.
    #[test]
    fn a_kind_said_once_gives_each_description_its_words() {
        let said = Said::a_kind("journal", "A unit's journal.", Some("a unit name"));
        assert_eq!(
            (said.key, said.kind, said.absence, said.help),
            ("journal", Kind::Fact, ONE_KIND, "A unit's journal.")
        );
        let row = |said: Said| {
            said.row(Field::of(
                None::<&Option<String>>,
                said.key,
                said.kind,
                said.absence,
                said.help,
            ))
        };
        assert_eq!(row(said).names, Some("a unit name"));
        assert_eq!(
            row(Said {
                names: None,
                ..said
            })
            .names,
            None
        );
    }
}
