// SPDX-License-Identifier: Apache-2.0

//! The scheduled job `clock-hints` (decision 0207 as amended 2026-12-31;
//! the brief clockhints): the addresses atomos ships beside the names of
//! the time servers it recommends -- the table [`TABLE`], a tracked data
//! file of `atomos-time-interface`'s, which that crate reads -- held to
//! what DNS answers for those names today, and written again where a
//! person asks for it.
//!
//! The names are those of `atomos_cryptography::approved::PUBLIC_TIME`, held
//! equal to `atomos_config::choices::TIME_SERVERS` by that crate's test.
//! Each is resolved through the machine's resolver ([`resolved`], the C
//! library's `getaddrinfo` behind `ToSocketAddrs`, bounded by the
//! resolver's own `timeout` and `attempts` of `resolv.conf(5)`), its
//! addresses ordered IPv4's before IPv6's, each family's in the order DNS
//! gave them, each once ([`ordered`]). The job ([`judged`]) passes where
//! every server's addresses are the table's, in whatever order, and
//! otherwise names each server whose addresses changed, each the table
//! lacks or holds beyond the list, and each whose name gave no address --
//! a server that resolves to nothing keeps its rows: a table never ships a
//! server without an address because one look failed.
//!
//! `cargo xtask schedule run clock-hints --write` ([`written`]) writes
//! the table its findings make into the checkout it runs in, its header
//! kept, by the table's declared columns ([`FORM`]): a changed or new
//! server's rows dated the day it ran, an unchanged server's keeping their
//! day, in the list's order -- a diff for its reader to read before it is
//! committed, whose rows `atomos-time-interface`'s test holds each to an
//! address a host may have. The timer never writes; a hint is resolved
//! here, never while an image is built, which stays reproducible.
//!
//! A hint is a locator, never a proof: the time service's key exchange
//! still proves the server's name, so an address that went stale answers
//! nothing, and the job's verdict says when the table is worth renewing.

use std::fmt;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use atomos_output::Output;
use atomos_tsv::{Form, Refused, Undeclared, Unwritable};
use jiff::civil::Date;

/// The table's file, from the repository's root.
pub const TABLE: &str = "crates/atomos-time-interface/data/hints.tsv";

/// The table's columns, as its header declares them.
pub const FORM: Form<3> = Form::new(["server", "address", "resolved"]);

/// One row of the table: a server, one of its addresses, and the day its
/// addresses were resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The server's name.
    pub server: String,
    /// One of its addresses.
    pub address: IpAddr,
    /// The day, as ISO 8601 writes it.
    pub resolved: String,
}

/// Why the table could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// Its header declares other columns than its reader's.
    #[error("{TABLE} declares other columns than server, address and resolved")]
    Undeclared(#[source] Undeclared),
    /// A line is no row of its columns.
    #[error("{TABLE} holds a line that is no row of it")]
    Row(#[source] Refused),
    /// A row's address is none.
    #[error("{TABLE}, line {line}: {address:?} is no IP address")]
    Address {
        /// The line, counting from one.
        line: usize,
        /// What it holds.
        address: String,
    },
    /// A row cannot be written by the table's columns.
    #[error("a row of {TABLE} cannot be written")]
    Unwritable(#[source] Unwritable),
}

/// Why the job failed: its table found nowhere or unread, unwritten, or
/// held to what the names resolve to and found wanting.
#[derive(Debug, thiserror::Error)]
pub enum Failed {
    /// The addresses shipped beside the recommended time servers' names
    /// are not what their names resolve to.
    #[error(
        "{count} finding(s) of the clock hints, each said above: cargo xtask schedule run clock-hints --write writes the table again in a checkout of its own, its diff read before it is committed (decision 0207)"
    )]
    Unhinted {
        /// How many.
        count: usize,
    },
    /// Names of the recommended time servers gave no address, which
    /// writing the table does not mend.
    #[error(
        "{count} name(s) of the time servers atomos recommends gave no address, each said above: their rows stay; a name gone for good is a change of the servers atomos recommends (decision 0207)"
    )]
    Unresolved {
        /// How many.
        count: usize,
    },
    /// The table is in no directory the job runs in, nor above it: the
    /// job runs in a checkout.
    #[error(
        "{TABLE} is in neither {} nor a directory above it: the clock hints run in a checkout",
        .0.display()
    )]
    Untabled(PathBuf),
    /// The directory the job runs in, or the table, could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// The directory or the table.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The table is no table of its columns.
    #[error("the clock hints' table could not be read")]
    TableUnread(#[source] Unread),
    /// The table could not be written.
    #[error("{} could not be written", path.display())]
    Written {
        /// The table.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The rows of the table `text`, in its order.
///
/// # Errors
///
/// [`Unread`]: the header declares other columns, or a line is no row, or
/// holds no address.
pub fn read(text: &str) -> Result<Vec<Row>, Unread> {
    FORM.declared(text).map_err(Unread::Undeclared)?;
    FORM.rows(text)
        .map(|row| {
            let row = row.map_err(Unread::Row)?;
            let [server, address, resolved] = row.values;
            let address = address.parse().map_err(|_| Unread::Address {
                line: row.line,
                address: address.to_owned(),
            })?;
            Ok(Row {
                server: server.to_owned(),
                address,
                resolved: resolved.to_owned(),
            })
        })
        .collect()
}

/// The table `text` -- its header, every line before its first row, kept
/// -- with `rows` in place of its own.
///
/// # Errors
///
/// [`Unread::Unwritable`]: a row's column holds what no column may.
pub fn written(text: &str, rows: &[Row]) -> Result<String, Unread> {
    let mut out = String::new();
    for line in text
        .lines()
        .take_while(|line| line.starts_with('#') || line.trim().is_empty())
    {
        out.push_str(line);
        out.push('\n');
    }
    for row in rows {
        let address = row.address.to_string();
        let line = FORM
            .write([&row.server, &address, &row.resolved])
            .map_err(Unread::Unwritable)?;
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// What the job found of one server against the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Its addresses are not the table's.
    Changed {
        /// The server.
        server: String,
        /// The table's addresses for it.
        shipped: Vec<IpAddr>,
        /// What its name resolved to.
        resolved: Vec<IpAddr>,
    },
    /// The table holds no row of it.
    Unshipped {
        /// The server.
        server: String,
        /// What its name resolved to.
        resolved: Vec<IpAddr>,
    },
    /// The table holds it, and the list no longer names it.
    Unlisted {
        /// The server.
        server: String,
    },
    /// Its name gave no address: its rows stay.
    Unresolved {
        /// The server.
        server: String,
        /// Why, as the resolver said it, or that it gave none.
        why: String,
    },
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed {
                server,
                shipped,
                resolved,
            } => write!(
                formatter,
                "{server}: shipped {}, resolved now {}",
                listed(shipped),
                listed(resolved)
            ),
            Self::Unshipped { server, resolved } => write!(
                formatter,
                "{server}: no row in {TABLE}, resolved now {}",
                listed(resolved)
            ),
            Self::Unlisted { server } => write!(
                formatter,
                "{server}: rows in {TABLE}, and no longer a server atomos recommends"
            ),
            Self::Unresolved { server, why } => write!(
                formatter,
                "{server}: resolved to no address ({why}); its rows stay"
            ),
        }
    }
}

/// `addresses`, separated by commas.
fn listed(addresses: &[IpAddr]) -> String {
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the job judged: each finding, and the table's rows as they make
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// Each finding, in the list's order, then the servers beyond it.
    pub findings: Vec<Finding>,
    /// The table's rows as the findings make them: what `--write` writes.
    pub rows: Vec<Row>,
}

impl Judged {
    /// How many findings writing the table does not mend: names that gave
    /// no address.
    #[must_use]
    pub fn unresolved(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| matches!(finding, Finding::Unresolved { .. }))
            .count()
    }
}

/// `addresses` as the table holds a server's: IPv4's before IPv6's, each
/// family's in the order given, each once.
#[must_use]
pub fn ordered(addresses: &[IpAddr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for four in [true, false] {
        for address in addresses {
            if address.is_ipv4() == four && !out.contains(address) {
                out.push(*address);
            }
        }
    }
    out
}

/// The time servers atomos recommends
/// (`atomos_cryptography::approved::PUBLIC_TIME`) resolved by `resolve` and
/// held to `shipped`, the table's rows, on `today` ([`judged`]).
pub fn recommended(
    shipped: &[Row],
    resolve: &mut dyn FnMut(&str) -> Result<Vec<IpAddr>, std::io::Error>,
    today: Date,
) -> Judged {
    judged(
        atomos_cryptography::approved::PUBLIC_TIME.servers,
        shipped,
        resolve,
        today,
    )
}

/// Whether `one` and `other` hold the same addresses, in whatever order:
/// each list's addresses are each once ([`ordered`], the table's rule).
fn same(one: &[IpAddr], other: &[IpAddr]) -> bool {
    one.len() == other.len() && one.iter().all(|address| other.contains(address))
}

/// The servers `servers` -- the list's names, in its order -- resolved by
/// `resolve` and held to `shipped`, the table's rows, on `today`: each
/// finding, and the rows they make.
pub fn judged(
    servers: &[&str],
    shipped: &[Row],
    resolve: &mut dyn FnMut(&str) -> Result<Vec<IpAddr>, std::io::Error>,
    today: Date,
) -> Judged {
    let day = today.to_string();
    let mut findings = Vec::new();
    let mut rows: Vec<Row> = Vec::new();
    for server in servers {
        let held: Vec<&Row> = shipped.iter().filter(|row| row.server == *server).collect();
        let shipped_addresses: Vec<IpAddr> = held.iter().map(|row| row.address).collect();
        let resolved = match resolve(server) {
            Ok(given) if given.is_empty() => Err("no address".to_owned()),
            Ok(given) => Ok(ordered(&given)),
            Err(error) => Err(atomos_error::said(&error)),
        };
        match resolved {
            // The same addresses in another order -- DNS's rotation, the C
            // library's sorting -- are no change: the table's order stays.
            Ok(resolved) if same(&resolved, &shipped_addresses) => {
                rows.extend(held.into_iter().cloned());
            }
            Ok(resolved) => {
                rows.extend(resolved.iter().map(|address| Row {
                    server: (*server).to_owned(),
                    address: *address,
                    resolved: day.clone(),
                }));
                findings.push(if held.is_empty() {
                    Finding::Unshipped {
                        server: (*server).to_owned(),
                        resolved,
                    }
                } else {
                    Finding::Changed {
                        server: (*server).to_owned(),
                        shipped: shipped_addresses,
                        resolved,
                    }
                });
            }
            Err(why) => {
                rows.extend(held.into_iter().cloned());
                findings.push(Finding::Unresolved {
                    server: (*server).to_owned(),
                    why,
                });
            }
        }
    }
    let mut beyond: Vec<&str> = Vec::new();
    for row in shipped {
        if !servers.contains(&row.server.as_str()) && !beyond.contains(&row.server.as_str()) {
            beyond.push(&row.server);
            findings.push(Finding::Unlisted {
                server: row.server.clone(),
            });
        }
    }
    Judged { findings, rows }
}

/// How [`crate::schedule::Work::Hints`] resolves a name: the machine's
/// resolver ([`resolved`]) where the job runs, an answer of the test's own
/// where a test runs it. Two are one where they are the same function.
#[derive(Clone, Copy)]
pub struct Resolver(pub fn(&str) -> Result<Vec<IpAddr>, std::io::Error>);

impl PartialEq for Resolver {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::fn_addr_eq(self.0, other.0)
    }
}

impl Eq for Resolver {}

impl fmt::Debug for Resolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Resolver")
    }
}

/// What `name` resolves to through the machine's resolver: the addresses
/// `getaddrinfo` gives for NTS's key exchange's port, in its order.
///
/// # Errors
///
/// What the resolver said where it gave nothing.
pub fn resolved(name: &str) -> Result<Vec<IpAddr>, std::io::Error> {
    let port = atomos_cryptography::approved::PUBLIC_TIME.port;
    Ok((name, port)
        .to_socket_addrs()?
        .map(|address| address.ip())
        .collect())
}

/// The addresses shipped beside the recommended time servers' names held
/// to what `resolve` answers for them today: each
/// finding said, failed where one is; where `write`, the table the
/// findings make written and said, failed then only for a name that gave
/// no address, which writing does not mend. The table is the one in
/// `here` or the nearest directory above it that holds one, the checkout
/// the job runs in.
pub(crate) fn hinted(
    here: &Path,
    write: bool,
    resolve: &mut dyn FnMut(&str) -> Result<Vec<IpAddr>, std::io::Error>,
    output: &Output,
) -> Result<(), Failed> {
    let here = std::fs::canonicalize(here).map_err(|source| Failed::Unread {
        path: here.to_path_buf(),
        source,
    })?;
    let path = here
        .ancestors()
        .map(|at| at.join(TABLE))
        .find(|path| path.exists())
        .ok_or_else(|| Failed::Untabled(here.clone()))?;
    let text = std::fs::read_to_string(&path).map_err(|source| Failed::Unread {
        path: path.clone(),
        source,
    })?;
    let shipped = read(&text).map_err(Failed::TableUnread)?;
    let found = recommended(&shipped, resolve, crate::toolchain::today());
    for finding in &found.findings {
        output.note(&finding.to_string());
    }
    if write {
        let made = written(&text, &found.rows).map_err(Failed::TableUnread)?;
        if made == text {
            output.note(&format!("{TABLE} is what the findings make already"));
        } else {
            std::fs::write(&path, made).map_err(|source| Failed::Written { path, source })?;
            output.note(&format!(
                "{TABLE} written again: read its diff before it is committed"
            ));
        }
        return match found.unresolved() {
            0 => Ok(()),
            count => Err(Failed::Unresolved { count }),
        };
    }
    if found.findings.is_empty() {
        output.note(&format!(
            "every server atomos recommends resolves to the addresses {TABLE} ships"
        ));
        Ok(())
    } else {
        Err(Failed::Unhinted {
            count: found.findings.len(),
        })
    }
}

/// The repository's table, as the checkout the tests run in holds it: the
/// path beneath the root named whole, so that a change to the table tests
/// it (M0.27), and held to [`TABLE`].
#[cfg(test)]
pub(crate) fn checked_in() -> String {
    const CHECKED_IN: &str = "../../crates/atomos-time-interface/data/hints.tsv";
    assert!(CHECKED_IN.ends_with(TABLE), "{CHECKED_IN} names {TABLE}");
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(CHECKED_IN))
        .expect("the table of clock hints")
}

/// The addresses the repository's table ships for `name`, as a resolver
/// answers them: a test's resolver.
#[cfg(test)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "a resolver's signature, which the machine's can fail"
)]
pub(crate) fn shipped_answer(name: &str) -> Result<Vec<IpAddr>, std::io::Error> {
    Ok(read(&checked_in())
        .expect("the table's rows")
        .into_iter()
        .filter(|row| row.server == name)
        .map(|row| row.address)
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    use atomos_output::Output;
    use jiff::civil::date;

    use super::{
        Failed, Finding, Resolver, Row, TABLE, Unread, checked_in, hinted, judged, ordered, read,
        recommended, resolved, shipped_answer, written,
    };
    use crate::schedule::{
        self, CLOCK_HINTS, CLOCK_HINTS_WRITTEN, Command, JOBS, Job, Misused, Place, Schedule,
        USAGE, Work, run, table,
    };
    use crate::snapshot::Places;
    use crate::snapshot::adopted::Given;

    const ONE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const TWO: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const SIX: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

    /// A table's header, as the file's.
    const HEADER: &str = "# A comment.\n# kind: data\n# columns:\tserver\taddress\tresolved\n";

    /// A row of `server` at `address` resolved on `day`.
    fn row(server: &str, address: IpAddr, day: &str) -> Row {
        Row {
            server: server.to_owned(),
            address,
            resolved: day.to_owned(),
        }
    }

    /// The table's rows of two servers, each resolved on 2026-12-01.
    fn shipped() -> Vec<Row> {
        vec![
            row("a.example", ONE, "2026-12-01"),
            row("a.example", SIX, "2026-12-01"),
            row("b.example", TWO, "2026-12-01"),
        ]
    }

    /// A resolver that answers `answers` by name, and fails every other.
    fn resolver(
        answers: &[(&str, &[IpAddr])],
    ) -> impl FnMut(&str) -> Result<Vec<IpAddr>, std::io::Error> {
        let answers: HashMap<String, Vec<IpAddr>> = answers
            .iter()
            .map(|(name, addresses)| ((*name).to_owned(), addresses.to_vec()))
            .collect();
        move |name: &str| {
            answers
                .get(name)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such name"))
        }
    }

    /// Verifies: REQ-CI-6229. Technique: partition. Oracle: specification.
    /// Servers that resolve to their rows, in whatever order, are found well and keep their day;
    /// one address more is a change.
    #[test]
    fn servers_that_resolve_to_their_rows_are_found_well_and_keep_their_day() {
        let found = judged(
            &["a.example", "b.example"],
            &shipped(),
            &mut resolver(&[("a.example", &[SIX, ONE]), ("b.example", &[TWO])]),
            date(2026, 12, 31),
        );
        assert_eq!(found.findings, []);
        assert_eq!(found.rows, shipped());
        assert_eq!(found.unresolved(), 0);
        let grown = judged(
            &["b.example"],
            &shipped()[2..],
            &mut resolver(&[("b.example", &[TWO, ONE])]),
            date(2026, 12, 31),
        );
        assert_eq!(grown.findings.len(), 1);
    }

    /// Verifies: REQ-CI-6229. Technique: fault-injection. Oracle: specification.
    /// A server whose address moved is named, old against new, and its rows are written with the
    /// day it was resolved, the other's day kept.
    #[test]
    fn a_server_whose_address_moved_is_named_and_written_with_today() {
        let found = judged(
            &["a.example", "b.example"],
            &shipped(),
            &mut resolver(&[("a.example", &[ONE, SIX]), ("b.example", &[ONE])]),
            date(2026, 12, 31),
        );
        assert_eq!(
            found.findings,
            [Finding::Changed {
                server: "b.example".to_owned(),
                shipped: vec![TWO],
                resolved: vec![ONE],
            }]
        );
        assert_eq!(
            found.findings[0].to_string(),
            "b.example: shipped 192.0.2.2, resolved now 192.0.2.1"
        );
        let mut expected = shipped();
        expected[2] = row("b.example", ONE, "2026-12-31");
        assert_eq!(found.rows, expected);
    }

    /// Verifies: REQ-CI-6229. Technique: partition. Oracle: specification.
    /// A server the list names that the table lacks, and one the table holds beyond the list, are
    /// both named; the new one written with today, the one beyond the list left out.
    #[test]
    fn a_server_the_table_lacks_or_holds_beyond_the_list_is_named() {
        let found = judged(
            &["a.example", "c.example"],
            &shipped(),
            &mut resolver(&[("a.example", &[ONE, SIX]), ("c.example", &[TWO])]),
            date(2026, 12, 31),
        );
        assert_eq!(
            found.findings,
            [
                Finding::Unshipped {
                    server: "c.example".to_owned(),
                    resolved: vec![TWO],
                },
                Finding::Unlisted {
                    server: "b.example".to_owned(),
                },
            ]
        );
        assert!(found.findings[0].to_string().contains(TABLE));
        assert!(
            found.findings[1]
                .to_string()
                .contains("no longer a server atomos recommends")
        );
        let mut expected = shipped();
        expected[2] = row("c.example", TWO, "2026-12-31");
        assert_eq!(found.rows, expected);
    }

    /// Verifies: REQ-CI-6229. Technique: fault-injection. Oracle: specification.
    /// A name the resolver refuses, and one that gives no address, is named with why, its rows
    /// kept, and counted as what writing does not mend.
    #[test]
    fn a_name_that_gives_no_address_is_named_and_keeps_its_rows() {
        let found = judged(
            &["a.example", "b.example"],
            &shipped(),
            &mut resolver(&[("b.example", &[])]),
            date(2026, 12, 31),
        );
        assert_eq!(found.unresolved(), 2);
        let said: Vec<String> = found.findings.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "a.example: resolved to no address (no such name); its rows stay",
                "b.example: resolved to no address (no address); its rows stay",
            ]
        );
        assert_eq!(found.rows, shipped());
    }

    /// Verifies: REQ-CI-6229. Technique: partition. Oracle: specification.
    /// A server's addresses are ordered IPv4's first, each family's order kept, each once.
    #[test]
    fn a_server_s_addresses_are_ordered_by_family_once_each() {
        assert_eq!(ordered(&[SIX, TWO, ONE, TWO]), [TWO, ONE, SIX]);
        assert_eq!(ordered(&[]), Vec::<IpAddr>::new());
    }

    /// Verifies: REQ-CI-6229. Technique: syntax. Oracle: relation.
    /// The table reads back as it was written, its header kept and its rows replaced; a header of
    /// other columns, a line of too few, an address that is none and a row no column may hold are
    /// each refused.
    #[test]
    fn the_table_reads_back_as_it_is_written_and_refuses_what_is_no_row() {
        let text = written(HEADER, &shipped()).expect("written");
        assert_eq!(
            text,
            format!(
                "{HEADER}a.example\t192.0.2.1\t2026-12-01\na.example\t2001:db8::1\t2026-12-01\n\
                 b.example\t192.0.2.2\t2026-12-01\n"
            )
        );
        assert_eq!(read(&text).expect("read"), shipped());
        assert_eq!(written(&text, &shipped()).expect("written"), text);
        assert!(matches!(
            read("# kind: data\n# columns:\tserver\taddress\n"),
            Err(Unread::Undeclared(_))
        ));
        assert!(matches!(
            read(&format!("{HEADER}a.example\t192.0.2.1\n")),
            Err(Unread::Row(_))
        ));
        let address =
            read(&format!("{HEADER}a.example\tnone\t2026-12-01\n")).expect_err("no address");
        assert_eq!(
            atomos_error::said(&address),
            format!("{TABLE}, line 4: \"none\" is no IP address")
        );
        let tabbed = written(HEADER, &[row("a\texample", ONE, "2026-12-01")])
            .expect_err("a tab in a column");
        assert!(matches!(tabbed, Unread::Unwritable(_)), "{tabbed:?}");
    }

    /// Verifies: REQ-CI-6229. Technique: scenario. Oracle: relation.
    /// The repository's table reads, and judged against its own addresses it writes itself again:
    /// the job's writing and the file never part.
    #[test]
    fn the_repository_s_table_judged_against_itself_is_itself() {
        let text = checked_in();
        let rows = read(&text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut own = |name: &str| {
            Ok::<_, std::io::Error>(
                rows.iter()
                    .filter(|row| row.server == name)
                    .map(|row| row.address)
                    .collect::<Vec<IpAddr>>(),
            )
        };
        let found = recommended(&rows, &mut own, date(2026, 12, 31));
        assert_eq!(found.findings, []);
        assert_eq!(written(&text, &found.rows).expect("written"), text);
    }

    /// Verifies: REQ-CI-6229. Technique: partition. Oracle: specification.
    /// What the C library's resolver gives, asked of no network: a name the machine's own files
    /// answer (`hosts(5)`), and an address's text (`getaddrinfo(3)` of a numeric host).
    #[test]
    fn the_machine_s_resolver_answers_a_name_and_an_address() {
        let local = resolved("localhost").expect("localhost resolves from hosts(5)");
        assert!(local.iter().all(IpAddr::is_loopback), "{local:?}");
        assert_ne!(local.len(), 0);
        assert_eq!(resolved("192.0.2.1").expect("an address"), [ONE]);
    }

    /// What the job's run came to, said as the program says it.
    fn said(result: Result<(), Failed>) -> Result<(), String> {
        result.map_err(|failed| atomos_error::said(&failed))
    }

    /// A checkout of the test's own, holding the table's directory and,
    /// where `holding`, the repository's table: the directory, and the
    /// table's path.
    fn checkout(holding: bool) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let table = directory.path().join(TABLE);
        std::fs::create_dir_all(table.parent().expect("a parent")).expect("made");
        if holding {
            std::fs::write(&table, checked_in()).expect("written");
        }
        (directory, table)
    }

    /// Verifies: REQ-CI-6229. Technique: fault-injection. Oracle:
    /// specification -- no table in or above the directory the job runs
    /// in, a directory that is none, a table that is a directory and one of
    /// other columns are each said, and the repository's table, found from
    /// a directory beneath it, passes.
    #[test]
    fn the_clock_hints_job_finds_its_table_above_it_or_says_why_not() {
        let (output, kept) = Output::kept(false);
        let (directory, table) = checkout(false);
        let root = directory.path();
        let deep = table.parent().expect("a parent");
        // Where no directory holds the table: said so.
        let why = said(hinted(deep, false, &mut shipped_answer, &output)).expect_err("no table");
        assert!(why.starts_with(&format!("{TABLE} is in neither ")), "{why}");
        let why = said(hinted(
            &root.join("nonexistent"),
            false,
            &mut shipped_answer,
            &output,
        ))
        .expect_err("no directory");
        assert!(why.contains("nonexistent could not be read: "), "{why}");
        // A table that is a directory, and one of other columns: said so.
        std::fs::create_dir(&table).expect("made");
        let why = said(hinted(deep, false, &mut shipped_answer, &output)).expect_err("a directory");
        assert!(why.contains("hints.tsv could not be read: "), "{why}");
        std::fs::remove_dir(&table).expect("removed");
        std::fs::write(&table, "# columns:\tserver\n").expect("written");
        let why = said(hinted(deep, false, &mut shipped_answer, &output))
            .expect_err("no table of its columns");
        assert!(
            why.starts_with("the clock hints' table could not be read: "),
            "{why}"
        );
        // The checkout's own table, found from a directory beneath it.
        std::fs::write(&table, checked_in()).expect("written");
        assert_eq!(
            said(hinted(deep, false, &mut shipped_answer, &output)),
            Ok(())
        );
        assert!(
            kept.status().contains(&format!(
                "every server atomos recommends resolves to the addresses {TABLE} ships"
            )),
            "{}",
            kept.status()
        );
    }

    /// Verifies: REQ-CI-6229. Technique: breaker (a server's address
    /// moved), fault injection (no name resolves; a table that cannot be
    /// written) and scenario (written in a checkout of its own). Oracle:
    /// specification -- a moved address fails naming it, a written run
    /// writes the moved server's row with the day and passes, and a name
    /// that gave nothing fails even written.
    #[test]
    fn the_clock_hints_job_fails_on_a_moved_address_and_writes_it_when_asked() {
        use std::os::unix::fs::PermissionsExt as _;

        let (output, kept) = Output::kept(false);
        let (directory, table) = checkout(true);
        let root = directory.path();
        let shipped = checked_in();
        let moved = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let first = atomos_cryptography::approved::PUBLIC_TIME.servers[0];
        let mut moving = |name: &str| {
            if name == first {
                Ok(vec![moved])
            } else {
                shipped_answer(name)
            }
        };
        let why =
            said(hinted(root, false, &mut moving, &output)).expect_err("a moved address fails");
        assert!(
            why.starts_with(
                "1 finding(s) of the clock hints, each said above: cargo xtask schedule run \
                 clock-hints --write writes the table again"
            ),
            "{why}"
        );
        assert!(
            kept.status().contains(&format!("{first}: shipped ")),
            "{}",
            kept.status()
        );
        assert_eq!(std::fs::read_to_string(&table).expect("read"), shipped);
        // Written where the table cannot be: said so, the table as it was.
        std::fs::set_permissions(&table, std::fs::Permissions::from_mode(0o444))
            .expect("read only");
        let why = said(hinted(root, true, &mut moving, &output))
            .expect_err("a table that cannot be written");
        assert!(why.contains("hints.tsv could not be written: "), "{why}");
        std::fs::set_permissions(&table, std::fs::Permissions::from_mode(0o644)).expect("writable");
        // Written: the moved server's row with the day, and the run passes.
        assert_eq!(said(hinted(root, true, &mut moving, &output)), Ok(()));
        let text = std::fs::read_to_string(&table).expect("read");
        assert!(
            text.contains(&format!(
                "\n{first}\t192.0.2.7\t{}\n",
                crate::toolchain::today()
            )),
            "{text}"
        );
        assert!(!text.contains(&format!("\n{first}\t2")), "{text}");
        assert!(kept.status().contains("written again"), "{}", kept.status());
        // Written again with the same answers: nothing to write.
        assert_eq!(said(hinted(root, true, &mut moving, &output)), Ok(()));
        assert!(
            kept.status().contains("is what the findings make already"),
            "{}",
            kept.status()
        );
        // With no name resolving, red even written.
        let mut silent = |_: &str| -> Result<Vec<IpAddr>, std::io::Error> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "none"))
        };
        let servers = atomos_cryptography::approved::PUBLIC_TIME.servers.len();
        assert_eq!(
            said(hinted(root, true, &mut silent, &output)),
            Err(format!(
                "{servers} name(s) of the time servers atomos recommends gave no address, each \
                 said above: their rows stay; a name gone for good is a change of the servers \
                 atomos recommends (decision 0207)"
            ))
        );
        assert_eq!(std::fs::read_to_string(&table).expect("read"), text);
    }

    /// Verifies: REQ-CI-6229. Technique: specification walk of the job's
    /// definition -- its command, its row of the table, its router's units.
    /// Oracle: specification -- the definition and the units say one daily
    /// job, run on the router's VM in a checkout brought to develop first,
    /// never writing, and installed by no gate machine; a person's run with
    /// `--write` is the same job's.
    #[test]
    fn the_clock_hints_job_is_the_router_s_and_its_units_say_it() {
        let job = &CLOCK_HINTS;
        assert_eq!(job.command(), "cargo xtask schedule run clock-hints");
        assert_eq!(
            schedule::read(&["run".to_owned(), job.name.to_owned()]),
            Ok(Command::Run(job, Given::Recorded))
        );
        assert_eq!(
            schedule::read(&["check".to_owned(), job.name.to_owned()]),
            Err(Misused::NoSnapshot(job.name.to_owned()))
        );
        let words = |line: &str| {
            line.split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let written = &CLOCK_HINTS_WRITTEN;
        assert_eq!(
            schedule::read(&words("run clock-hints --write")),
            Ok(Command::Run(written, Given::Recorded))
        );
        assert_eq!(
            written.command(),
            "cargo xtask schedule run clock-hints --write"
        );
        assert_eq!(
            schedule::read(&words("run upstream-watch --write")),
            Err(Misused::NoCommand("run upstream-watch --write".to_owned()))
        );
        assert!(USAGE.contains(&format!("\n  run {} --write\n", job.name)));
        assert!(job.does.contains(&written.command()));
        assert!(JOBS.iter().all(|listed| listed.work != written.work));
        assert!(table().contains(&format!(
            "| {} | `{}`: resolves the names of the time servers atomos recommends",
            job.title,
            job.command()
        )));
        assert!(job.does.contains(TABLE));
        let service = include_str!("../../../ci/jobs/atomos-clock-hints.service");
        let timer = include_str!("../../../ci/jobs/atomos-clock-hints.timer");
        assert!(
            service.contains(&format!("\nExecStart=%h/.cargo/bin/{}\n", job.command())),
            "{service}"
        );
        assert!(
            service.contains(
                "\nWorkingDirectory=%h/atomos-develop/atomos\n\
                 Environment=PATH=%h/.cargo/bin:/usr/local/bin:/usr/bin:/bin\n\
                 ExecStartPre=/usr/bin/git -C %h/atomos-develop/atomos pull --ff-only --quiet \
                 %h/atomos.bundle develop\n"
            ),
            "{service}"
        );
        assert!(!service.contains("--write\n"), "{service}");
        assert!(service.contains("\nTimeoutStartSec=2h\n"), "{service}");
        assert!(job.needs.contains("`~/atomos-develop/atomos`"));
        let calendar = job.schedule.calendar().expect("a job of times");
        assert!(
            timer.contains(&format!("\nOnCalendar={calendar}\n")),
            "{timer}"
        );
        assert_eq!(
            (job.place, job.schedule),
            (Place::RouterVm, Schedule::Every { hours: 24 })
        );
        assert!(
            crate::job_units::installed(Path::new("/l"), Path::new("/u"))
                .expect("the gate machines' units")
                .iter()
                .all(|(path, _)| !path.to_string_lossy().contains(job.name))
        );
    }

    /// Verifies: REQ-CI-6229. Technique: scenario. Oracle: relation -- run
    /// as the job runs, here in the crate's directory of this checkout, its
    /// names answered as the table ships them, it has nothing to say but
    /// that, written or not; and written, the table is what it was.
    #[test]
    fn the_clock_hints_job_run_here_against_its_own_table_passes_and_writes_it_as_it_was() {
        let job = &CLOCK_HINTS;
        let (output, kept) = Output::kept(false);
        for (work, form) in [
            (Work::Hints(Resolver(shipped_answer)), "Hints(Resolver)"),
            (
                Work::HintsWritten(Resolver(shipped_answer)),
                "HintsWritten(Resolver)",
            ),
        ] {
            let answered = Job {
                work,
                ..CLOCK_HINTS
            };
            assert_ne!(answered.work, job.work);
            assert_eq!(format!("{:?}", answered.work), form);
            let ran = run(&answered, &Given::Recorded, &Places::default(), &output);
            assert!(ran.is_ok(), "{ran:?}");
        }
        assert!(
            kept.status().contains("is what the findings make already"),
            "{}",
            kept.status()
        );
    }
}
