// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-VAULT-71, REQ-VAULT-74. Technique: fuzz, property. Oracle: specification.
//!
//! The keyring's table of which unit may have which entry of the vault and
//! which may keep one (Q-115, Q-128): a file of it under
//! `/etc/atomos/credentials.d`, as the keyring reads each at its start
//! (`atomos_keyring::credentials::Table::read`). The build writes the
//! table, and a line it would not write is a fault, so the whole table is
//! refused at its first such line.
//!
//! A table read is held to each of its lines as the module's documentation
//! says them, read apart from the reader: a `give` gives its unit the entry
//! under the credential's name, and an instance of a template's unit too,
//! where no line names the instance, but no instance of another template;
//! a `keep` lets its unit keep the entry, and never an instance by its
//! template's name; a `pool` gives the pool's key as `pool/<pool>`; an
//! `issue` gives a server's certificate and key as
//! `issued/<unit>/<certificate>` and that with `/key` after it, issued from
//! the machine's issuing intermediate (`ca_issuing_`) for the names it
//! lists; a `peer` gives a pair member's certificate, its key and its
//! authority's certificate, issued from the pair's authority (`pair_`).
//! Nothing is given, issued or kept that no line says: the entries given
//! are as many as the lines give, the certificates issued as many as the
//! lines that issue one, no entry of the CA's (`ca_`) is given to any
//! unit, and a table of no such line is empty. Read as two files, its
//! lines split between them, it is the same table. A refusal names the
//! file and a line the text has, the first refused: the lines before it
//! read, and with it they are refused at it.
//!
//! Its seeds are the tables the image's modules write -- the host key's,
//! the time service's, the backup's, an encrypted pool's and the update
//! receiver's as their goldens show them, a router pair's as Kea's module
//! writes its line -- the empty table, and a table refused at each cause:
//! a line of no kind, a field short, the CA's entry given, a credential
//! given twice, a unit with no type, a credential with a slash, an entry
//! and an authority no vault's entry can be called, an issue and a peer
//! from the project's root, a server's name and a pool's that are none.
//!
//! Checksums: none.

use std::collections::{BTreeMap, BTreeSet};

use atomos_keyring::credentials::{Peer, Server, Table};

/// The file a table is read as, for what a refusal says.
const FILE: &str = "/etc/atomos/credentials.d/fuzzed";

/// What the entries of the CA's begin with, which no unit is given.
const CA: &str = "ca_";

/// What the entry of a machine's issuing intermediate begins with.
const ISSUING: &str = "ca_issuing_";

/// What the entry of a router pair's authority begins with.
const PAIR: &str = "pair_";

/// The instance every template's unit is asked for as.
const INSTANCE: &str = "atomos-fuzzed";

/// The first `count` lines of `text`, each with its line break, as `str::lines`
/// reads them: a line's carriage return before its break stays its own.
fn first_lines(text: &str, count: usize) -> String {
    text.split_inclusive('\n').take(count).collect()
}

/// The name and the type of `unit` where it is a template's,
/// `<name>@.<type>`: a name of no `@` and a type of no dot, as the
/// keyring takes an instance's template to be.
fn template(unit: &str) -> Option<(&str, &str)> {
    let (name, kind) = unit.split_once("@.")?;
    (!name.is_empty() && !name.contains('@') && !kind.is_empty() && !kind.contains('.'))
        .then_some((name, kind))
}

/// A table read whole, and what its text names, once.
struct Read<'table, 'text> {
    /// The table.
    table: &'table Table,
    /// Every unit a line of the text names.
    named: BTreeSet<&'text str>,
    /// The servers' certificates it issues, by their entries.
    servers: BTreeMap<&'table str, Server<'table>>,
    /// The pair members' certificates it issues, by their entries.
    peers: BTreeMap<&'table str, Peer<'table>>,
}

impl Read<'_, '_> {
    /// Whether `unit` is given `entry` as its credential `credential`.
    fn given(&self, unit: &str, credential: &str, entry: &str) {
        assert_eq!(
            self.table.given(unit, credential),
            Some(entry),
            "{unit}'s credential {credential} given otherwise"
        );
    }

    /// The table held to `line`, one of its text's: how many entries the
    /// line gives, none for a line for a person.
    fn held_to(&self, line: &str) -> Option<usize> {
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["give", unit, credential, entry] => {
                self.given(unit, credential, entry);
                if let Some((name, kind)) = template(unit) {
                    // An instance is given what its template is, where no
                    // line names the instance itself; an instance of
                    // another template whose name begins as this one's is
                    // given nothing by it.
                    let instance = format!("{name}@{INSTANCE}.{kind}");
                    if !self.named.contains(instance.as_str()) {
                        self.given(&instance, credential, entry);
                    }
                    let other = format!("{name}x@{INSTANCE}.{kind}");
                    let others = format!("{name}x@.{kind}");
                    if !self.named.contains(other.as_str()) && !self.named.contains(others.as_str())
                    {
                        assert_eq!(
                            self.table.given(&other, credential),
                            None,
                            "{other} given what {unit} is"
                        );
                    }
                }
                Some(1)
            }
            ["keep", unit, entry] => {
                assert!(self.table.keeps(unit, entry), "{unit} may not keep {entry}");
                assert!(self.table.kept_entry(entry), "{entry} kept by nobody");
                // An instance keeps by its own name alone, never by its
                // template's.
                if let Some((name, kind)) = template(unit) {
                    let instance = format!("{name}@{INSTANCE}.{kind}");
                    if !self.named.contains(instance.as_str()) {
                        assert!(
                            !self.table.keeps(&instance, entry),
                            "{instance} keeps {entry} by its template's name"
                        );
                    }
                }
                Some(0)
            }
            ["pool", unit, credential, pool] => {
                self.given(unit, credential, &format!("pool/{pool}"));
                Some(1)
            }
            ["issue", unit, certificate, key, issuing, names] => {
                let entry = format!("issued/{unit}/{certificate}");
                self.given(unit, certificate, &entry);
                self.given(unit, key, &format!("{entry}/key"));
                assert!(issuing.starts_with(ISSUING), "issued from {issuing}");
                let names: Vec<String> = names.split(',').map(str::to_owned).collect();
                let server = self.servers.get(entry.as_str());
                assert!(
                    server.is_some_and(|server| server.key == format!("{entry}/key")
                        && server.issuing == *issuing
                        && server.names == names.as_slice()),
                    "{entry} issued otherwise than its line says: {server:?}"
                );
                Some(2)
            }
            ["peer", unit, certificate, key, anchor, authority, names] => {
                let entry = format!("issued/{unit}/{certificate}");
                self.given(unit, certificate, &entry);
                self.given(unit, key, &format!("{entry}/key"));
                self.given(unit, anchor, &format!("{entry}/anchor"));
                assert!(authority.starts_with(PAIR), "a pair's from {authority}");
                let names: Vec<String> = names.split(',').map(str::to_owned).collect();
                let peer = self.peers.get(entry.as_str());
                assert!(
                    peer.is_some_and(|peer| peer.unit == *unit
                        && peer.key == format!("{entry}/key")
                        && peer.anchor == format!("{entry}/anchor")
                        && peer.authority == *authority
                        && peer.names == names.as_slice()),
                    "{entry} issued to a pair's member otherwise than its line says: {peer:?}"
                );
                Some(3)
            }
            _ => {
                assert!(
                    line.is_empty() || line.starts_with('#'),
                    "a line of no kind read: {line:?}"
                );
                None
            }
        }
    }
}

/// One run: the bytes as a table's text, read whole, held to its lines,
/// and read again as two files; or refused at its first line that is none
/// of the forms.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut table = Table::default();
    match table.read(FILE, text) {
        Ok(()) => {
            let read = Read {
                table: &table,
                named: lines
                    .iter()
                    .filter_map(|line| line.split('\t').nth(1))
                    .collect(),
                servers: table
                    .servers()
                    .map(|server| (server.certificate, server))
                    .collect(),
                peers: table.peers().map(|peer| (peer.certificate, peer)).collect(),
            };
            let said: Vec<usize> = lines.iter().filter_map(|line| read.held_to(line)).collect();
            assert_eq!(
                table.is_empty(),
                said.is_empty(),
                "empty, or not, otherwise"
            );
            // Nothing given but what the lines give: the units given an
            // entry are those a line gives one to, each of whose entries
            // `held_to` holds.
            let givers: BTreeSet<&str> = lines
                .iter()
                .filter(|line| matches!(line.split('\t').next(), Some("give" | "issue" | "peer")))
                .filter_map(|line| line.split('\t').nth(1))
                .collect();
            assert_eq!(
                table.units_given(|_| true),
                givers,
                "a unit given an entry no line gives it"
            );
            let kinds = |kind: &str| {
                lines
                    .iter()
                    .filter(|line| line.split('\t').next() == Some(kind))
                    .count()
            };
            assert_eq!(read.servers.len(), kinds("issue"), "servers no line issues");
            assert_eq!(read.peers.len(), kinds("peer"), "members no line issues");
            assert!(
                table.units_given(|entry| entry.starts_with(CA)).is_empty(),
                "an entry of the CA's given to a unit"
            );
            // The same lines as two files, read one after the other.
            let half = lines.len() / 2;
            let first = first_lines(text, half);
            let second = text.get(first.len()..).unwrap_or_default();
            let mut apart = Table::default();
            let twice = apart
                .read("first", &first)
                .and_then(|()| apart.read("second", second));
            assert!(twice.is_ok(), "read whole, refused as two files: {twice:?}");
            assert_eq!(apart, table, "two files read as another table");
        }
        Err(malformed) => {
            assert_eq!(malformed.file, FILE);
            assert!(
                (1..=lines.len()).contains(&malformed.line),
                "a refusal at a line the table does not have: {malformed}"
            );
            // The line it names is the first the table is refused at: the
            // lines before it read, and with it they are refused there.
            let before =
                Table::default().read(FILE, &first_lines(text, malformed.line.saturating_sub(1)));
            assert!(
                before.is_ok(),
                "refused at a later line than its first: {before:?}"
            );
            let with = Table::default().read(FILE, &first_lines(text, malformed.line));
            assert!(
                with.as_ref()
                    .is_err_and(|refused| refused.line == malformed.line),
                "refused at a line that reads: {with:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
