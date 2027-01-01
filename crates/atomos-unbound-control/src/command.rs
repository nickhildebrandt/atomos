// SPDX-License-Identifier: Apache-2.0

//! The commands atomos gives Unbound, and each written as the request
//! Unbound reads: the protocol's magic and version, `UBCT1 `, then the
//! command on one line (`daemon/remote.c`, `handle_req`), and for a command
//! that carries records, a line for each and a line of the one byte 0x04,
//! the end of the transmission, as Unbound's own client sends them
//! (`smallapp/unbound-control.c`, `send_eof`).
//!
//! Unbound reads a command line of at most [`LONGEST_LINE`] bytes and a
//! record's line of at most [`LONGEST_RECORD_LINE`], and takes them apart
//! at spaces; a name is read by its text reader (`sldns_str2wire_dname_buf`
//! and its reader of a record), which reads `\DDD` as the byte of that
//! decimal value. So every byte of a name's labels that is no ASCII letter,
//! digit, `-` or `_` is written as `\DDD` -- a dot within a label, a space,
//! a line's end and every byte past ASCII alike -- and a line holds nothing
//! that ends an argument, a field or the line early: one name is one
//! argument, one record one line, whatever their labels hold.
//!
//! No line atomos writes is longer than Unbound reads, by construction: a
//! name is at most 255 bytes on the wire (RFC 1035 section 2.3.4), so its
//! labels hold at most 250 bytes among four labels, written as 1,003
//! characters at the most, every byte escaped, and 1,004 with its final
//! dot. `auth_zone_reload ` and such a name are 1,020 bytes, within
//! [`LONGEST_LINE`]; the longest record, a pointer from such a name to
//! another, `<name>. 4294967295 IN PTR <name>.`, is 2,027, within
//! [`LONGEST_RECORD_LINE`]. A view's zone and the view's name together
//! could be longer, so a zone in a view is made ([`InView::new`]) only
//! where its longest line is within [`LONGEST_LINE`], and so is a record
//! in a view ([`RecordInView::new`]), which Unbound reads on the command's
//! own line; and a view's name, which Unbound reads with no escapes, holds
//! nothing that could end it ([`View`]).
//!
//! A reload is two exchanges for whoever must know it is done: Unbound
//! answers [`Command::Reload`] with `ok` before it reads anything, then
//! leaves its loop; its control socket stays open, and the next command
//! ([`Command::Status`]) is accepted and answered only by the loop that
//! runs with the configuration read again (`daemon/remote.c`, `do_reload`;
//! `daemon/unbound.c`, `run_daemon`).
//!
//! A list of authority zones is the one answer that may be nothing at all:
//! Unbound writes a line for each zone it holds and no `ok` after them
//! (`do_list_auth_zones`), so where it holds none it closes the connection
//! without a byte ([`answers_nothing_where_none`]).

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use atomos_dns::name::Name;

use crate::reply::Reply;

/// The bytes a request begins with: `UBCT`, the protocol's version, 1, and
/// a space, which Unbound reads as six bytes before the command line.
pub const MAGIC: &[u8; 6] = b"UBCT1 ";

/// The longest command line Unbound reads, without its line's end: its
/// buffer's 1,024 bytes (`MAX_CMD_STRLINE`), less the one its end takes.
/// Unbound closes the connection on a longer one without an answer; no
/// command written here is one (the module's paragraph says why).
pub const LONGEST_LINE: usize = 1023;

/// The longest line of a record Unbound reads, without its line's end: its
/// 2,048 bytes for one (`MAX_STDIN_STRLINE`), less the one its end takes.
pub const LONGEST_RECORD_LINE: usize = 2047;

/// The line that ends the records of a command: the byte 0x04, the end of
/// a transmission, and the line's end.
pub const END_OF_RECORDS: &[u8; 2] = b"\x04\n";

/// A command atomos gives Unbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `auth_zone_reload <zone>`: the authority zone read again from its
    /// file, as the threat feeds' loader asks once the fetcher changed it
    /// (decision 0089).
    AuthZoneReload(Name),
    /// `flush <name>`: what Unbound keeps of the name -- its addresses, its
    /// aliases, its mail, service and pointer records, and a failure kept
    /// for it -- forgotten, so that the next question for it is asked of
    /// its servers: a name nobody asked before, as a claim asks it (the
    /// claim `dns:answers_for_the_world`, its check `answers-anew`).
    /// Unbound answers `ok`.
    Flush(Name),
    /// `flush_bogus`: every answer kept that failed validation -- for
    /// `val-bogus-ttl`, a minute -- forgotten, as one whose keys could not
    /// be fetched while the way out was gone fails it. Unbound answers as
    /// to [`Command::FlushNegative`].
    FlushBogus,
    /// `flush_infra all` or `flush_infra <address>`: what Unbound learnt of
    /// the servers it asks -- how long each took to answer, and which it
    /// found out of reach and stopped asking for a while -- forgotten, of
    /// every server or of the one at an address ([`Servers`]), so that a
    /// resolver it found out of reach is asked again at once, as the claim
    /// that nothing leaves in the clear asks once it is done
    /// (`dns:nothing_in_the_clear`). Unbound answers `ok`, and `error
    /// parsing ip addr` to a word that is neither (`do_flush_infra`).
    FlushInfra(Servers),
    /// `flush_negative`: every answer kept that a name does not exist, has
    /// no data or failed -- a `SERVFAIL` is kept five seconds (`NORR_TTL`)
    /// -- and every key the validator could not fetch, forgotten. Unbound
    /// answers `ok removed <n> rrsets, <n> messages and <n> key entries`.
    FlushNegative,
    /// `flush_requestlist`: every question still waiting on a server --
    /// one asked over a way out that is gone, whose connection may wait
    /// minutes for its end -- dropped, so that a question asked again is
    /// asked anew rather than joining it. Unbound answers `ok`.
    FlushRequestlist,
    /// `list_auth_zones`: each authority zone Unbound holds, a line each --
    /// its name, and its serial or that it has none or expired -- which
    /// [`crate::reply::auth_zones`] reads; nothing at all where it holds
    /// none ([`answers_nothing_where_none`]).
    ListAuthZones,
    /// `local_datas`: each record added to what Unbound answers itself, as
    /// the names of the leases are told it (decision 0076). Unbound answers
    /// `added <n> datas`, after a line for each record it refused.
    LocalDatas(Vec<Record>),
    /// `local_datas_remove`: every record of each name taken away again.
    /// Unbound answers `removed <n> datas`, after two lines for each name
    /// it refused: why, and the line it could not read.
    LocalDatasRemove(Vec<Name>),
    /// `reload`: the configuration read again and everything built anew
    /// from it, as its unit's reload asks (decision 0313). Unbound answers
    /// `ok` once it has been told, before it reads anything: it leaves its
    /// loop after the answer (`do_reload`), and a configuration it cannot
    /// read then ends it.
    Reload,
    /// `status`: what Unbound runs as, said in lines (its version, its
    /// threads and modules, how long it has run). Answered only by a loop
    /// that serves: after a [`Command::Reload`], by the one that runs with
    /// the configuration read again.
    Status,
    /// `view_local_data <view> <record>`: the record added to the view's
    /// local zones -- to the view's zone that holds its name, as a breaker
    /// of a name the view answers asks once it made the name a
    /// [`LocalZoneType::Static`] zone of its own (an operator's test of a
    /// name turned round). Unbound reads the rest of the line as the one
    /// record (`do_view_data_add`), and answers `ok`; `no view with name:
    /// <view>` -- which its own client takes for done -- where it has no
    /// such view, and `error in syntax or out of memory, <record>` where it
    /// could not add it.
    ViewLocalData(RecordInView),
    /// `view_local_zone <view> <zone> <type>`: the zone a local zone of the
    /// type given in its view, which answers the view's clients before the
    /// server does, as a breaker of a name the view answers asks (the
    /// neighbours' claims, an operator's test of a name). Unbound answers
    /// `ok`, and `no view with name: <view>` -- which its own client takes
    /// for done -- where it has no such view.
    ViewLocalZone(InView, LocalZoneType),
    /// `view_local_zone_remove <view> <zone>`: the local zone taken out of
    /// its view again. Unbound answers `ok`, also where the view held no
    /// such zone.
    ViewLocalZoneRemove(InView),
}

/// A zone in one of Unbound's views: the two arguments of
/// [`Command::ViewLocalZone`] and [`Command::ViewLocalZoneRemove`], made
/// only where each command's line is within what Unbound reads
/// ([`InView::new`]) -- a name of escaped bytes alone is 1,003 characters,
/// which with the command and a view's name would not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InView {
    view: View,
    zone: Name,
}

atomos_error::error! {
    /// Why a zone in a view is no argument of a line Unbound reads whole.
    #[error(
        "the zone {zone} in the view {view} makes a command line of {length} bytes, longer than the \
         {LONGEST_LINE} Unbound reads"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TooLong {
        /// The view's name.
        pub view: String,
        /// The zone, as it is written.
        pub zone: String,
        /// The longest line it makes.
        pub length: usize,
    }
}

impl InView {
    /// `zone` in `view`, where the longest line it makes -- `view_local_zone`
    /// with the longest type's word -- is within [`LONGEST_LINE`].
    ///
    /// # Errors
    ///
    /// [`TooLong`] where it is not.
    pub fn new(view: View, zone: Name) -> Result<Self, TooLong> {
        let longest_type = LocalZoneType::ALL
            .iter()
            .map(|kind| kind.word().len())
            .max()
            .unwrap_or(0);
        let written = written(&zone);
        let length =
            "view_local_zone ".len() + view.as_str().len() + 1 + written.len() + 1 + longest_type;
        if length > LONGEST_LINE {
            return Err(TooLong {
                view: view.as_str().to_owned(),
                zone: written,
                length,
            });
        }
        Ok(Self { view, zone })
    }

    /// The view.
    #[must_use]
    pub const fn view(&self) -> &View {
        &self.view
    }

    /// The zone.
    #[must_use]
    pub const fn zone(&self) -> &Name {
        &self.zone
    }
}

/// A record in one of Unbound's views: the argument of
/// [`Command::ViewLocalData`], made only where its command's line is within
/// what Unbound reads ([`RecordInView::new`]) -- a record's line alone may
/// be up to 2,027 characters, which Unbound reads as a record carried
/// after a command but not on the command's own line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordInView {
    view: View,
    record: Record,
}

atomos_error::error! {
    /// Why a record in a view is no argument of a line Unbound reads whole.
    #[error(
        "the record {record} in the view {view} makes a command line of {length} bytes, longer than \
         the {LONGEST_LINE} Unbound reads"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RecordTooLong {
        /// The view's name.
        pub view: String,
        /// The record, as it is written.
        pub record: String,
        /// The line it makes.
        pub length: usize,
    }
}

impl RecordInView {
    /// `record` in `view`, where the line it makes -- `view_local_data`, the
    /// view and the record's line -- is within [`LONGEST_LINE`].
    ///
    /// # Errors
    ///
    /// [`RecordTooLong`] where it is not.
    pub fn new(view: View, record: Record) -> Result<Self, RecordTooLong> {
        let written = record_line(&record);
        let length = "view_local_data ".len() + view.as_str().len() + 1 + written.len();
        if length > LONGEST_LINE {
            return Err(RecordTooLong {
                view: view.as_str().to_owned(),
                record: written,
                length,
            });
        }
        Ok(Self { view, record })
    }

    /// The view.
    #[must_use]
    pub const fn view(&self) -> &View {
        &self.view
    }

    /// The record.
    #[must_use]
    pub const fn record(&self) -> &Record {
        &self.record
    }
}

/// The name of one of Unbound's views, as atomos names its views: a
/// network's name, which is one argument of a command line by
/// construction -- ASCII letters, digits, `-`, `_` and `.` alone, at most
/// [`View::LONGEST`] bytes. Unbound reads a view's name up to the first
/// space or tab and with no escapes (`find_arg2`), so a name with any
/// other byte could end it early or name another view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View(String);

atomos_error::error! {
    /// Why a text is no [`View`]'s name.
    #[error("{0:?} is no view's name: 1 to 63 ASCII letters, digits, '-', '_' or '.'")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotAView(pub String);
}

impl View {
    /// The longest view's name: a DNS label's 63 bytes, longer than any
    /// network's name (an interface's, at most 15).
    pub const LONGEST: usize = 63;

    /// `name`, where it is a view's name.
    ///
    /// # Errors
    ///
    /// [`NotAView`]: an empty name, a longer one than [`View::LONGEST`], or
    /// one with a byte other than an ASCII letter, a digit, `-`, `_` or `.`.
    pub fn new(name: &str) -> Result<Self, NotAView> {
        let fits = (1..=Self::LONGEST).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if fits {
            Ok(Self(name.to_owned()))
        } else {
            Err(NotAView(name.to_owned()))
        }
    }

    /// The name, as Unbound reads it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// How a local zone answers, of the types Unbound knows (`local-zone:`):
/// the ones atomos sets over the control socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalZoneType {
    /// `always_nxdomain`: every name in it answered as one that does not
    /// exist, whatever data the view or the server holds.
    AlwaysNxdomain,
    /// `static`: answered from the data the zone is given alone
    /// ([`Command::ViewLocalData`]) -- a name in it that it holds no record
    /// of answered as one that does not exist, and a type of record it holds
    /// none of with no record, whatever the server holds.
    Static,
}

impl LocalZoneType {
    /// Every type atomos sets.
    pub const ALL: [Self; 2] = [Self::AlwaysNxdomain, Self::Static];

    /// The type as Unbound reads it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AlwaysNxdomain => "always_nxdomain",
            Self::Static => "static",
        }
    }
}

/// Whose of what Unbound learnt of the servers it asks
/// [`Command::FlushInfra`] forgets: every server's, or the one's at an
/// address -- an address, never a text, written as [`IpAddr`] writes it,
/// which Unbound reads back with its reader of an address
/// (`ipstrtoaddr`), at DNS's port 53: Unbound forgets what it learnt of a
/// server asked at that address and port alone (`infra_del_host` compares
/// the port too), so a server asked at another port -- DNS over TLS's 853,
/// as a router asks its resolvers -- is forgotten with every server's
/// alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Servers {
    /// `all`: every server's.
    All,
    /// The server's at the address and port 53.
    At(IpAddr),
}

impl Servers {
    /// The argument as Unbound reads it: `all`, or the address.
    #[must_use]
    pub fn word(self) -> String {
        match self {
            Self::All => "all".to_owned(),
            Self::At(address) => address.to_string(),
        }
    }
}

/// A record Unbound answers itself: its name, how long a resolver may keep
/// it, and what it holds -- always of class IN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Whose it is.
    pub name: Name,
    /// For how many seconds it may be kept.
    pub ttl: u32,
    /// What it says.
    pub data: Data,
}

/// What a record says: the types atomos tells Unbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// The name's IPv4 address (type A).
    A(Ipv4Addr),
    /// The name an address's reverse name points to (type PTR).
    Ptr(Name),
}

/// The command line `command` is, without its line's end: what Unbound
/// runs.
#[must_use]
pub fn line(command: &Command) -> String {
    match command {
        Command::AuthZoneReload(zone) => format!("auth_zone_reload {}", written(zone)),
        Command::Flush(name) => format!("flush {}", written(name)),
        Command::FlushBogus => "flush_bogus".to_owned(),
        Command::FlushInfra(servers) => format!("flush_infra {}", servers.word()),
        Command::FlushNegative => "flush_negative".to_owned(),
        Command::FlushRequestlist => "flush_requestlist".to_owned(),
        Command::ListAuthZones => "list_auth_zones".to_owned(),
        Command::LocalDatas(_) => "local_datas".to_owned(),
        Command::LocalDatasRemove(_) => "local_datas_remove".to_owned(),
        Command::Reload => "reload".to_owned(),
        Command::Status => "status".to_owned(),
        Command::ViewLocalData(data) => format!(
            "view_local_data {} {}",
            data.view.as_str(),
            record_line(&data.record)
        ),
        Command::ViewLocalZone(zone, kind) => format!(
            "view_local_zone {} {} {}",
            zone.view.as_str(),
            written(&zone.zone),
            kind.word()
        ),
        Command::ViewLocalZoneRemove(zone) => format!(
            "view_local_zone_remove {} {}",
            zone.view.as_str(),
            written(&zone.zone)
        ),
    }
}

/// The lines `command` carries after its own, each without its line's
/// end: none for a command that carries no records.
#[must_use]
pub fn carried(command: &Command) -> Vec<String> {
    match command {
        Command::AuthZoneReload(_)
        | Command::Flush(_)
        | Command::FlushBogus
        | Command::FlushInfra(_)
        | Command::FlushNegative
        | Command::FlushRequestlist
        | Command::ListAuthZones
        | Command::Reload
        | Command::Status
        | Command::ViewLocalData(_)
        | Command::ViewLocalZone(..)
        | Command::ViewLocalZoneRemove(_) => Vec::new(),
        Command::LocalDatas(records) => records.iter().map(record_line).collect(),
        Command::LocalDatasRemove(names) => names.iter().map(absolute).collect(),
    }
}

/// The request `command` is: [`MAGIC`], its [`line()`] and the line's end;
/// and for a command that carries records, each line it [`carried`] and
/// [`END_OF_RECORDS`].
#[must_use]
pub fn request(command: &Command) -> Vec<u8> {
    let mut request = MAGIC.to_vec();
    request.extend_from_slice(line(command).as_bytes());
    request.push(b'\n');
    if matches!(
        command,
        Command::LocalDatas(_) | Command::LocalDatasRemove(_)
    ) {
        for carried in carried(command) {
            request.extend_from_slice(carried.as_bytes());
            request.push(b'\n');
        }
        request.extend_from_slice(END_OF_RECORDS);
    }
    request
}

/// What `reply` says of `command`, judged by what the command asked: for a
/// command that carries records, done only where Unbound took every one --
/// its answer `added <n> datas` or `removed <n> datas`, `<n>` all it was
/// given, and nothing else; for a reload, a flush of what it learnt of the
/// servers it asks, a view's zone and a record in a view, done only where
/// it answered `ok` --
/// `no view with name: <view>`, which Unbound's own client calls done, is a
/// refusal here; each refused with its whole answer otherwise, whichever
/// line said why. A zone read again, the list of the zones and the status,
/// as Unbound gave them.
///
/// A name forgotten and the waiting questions dropped are done only where
/// Unbound answered `ok`, as a flush of what it learnt of the servers; a
/// flush of answers kept ([`Command::FlushNegative`],
/// [`Command::FlushBogus`]) only where Unbound said what it removed -- one
/// line, `ok removed <n> rrsets, <n> messages and <n> key entries`.
#[must_use]
pub fn judged(command: &Command, reply: Reply) -> Reply {
    let taken = match command {
        Command::AuthZoneReload(_) | Command::ListAuthZones | Command::Status => return reply,
        Command::FlushBogus | Command::FlushNegative => return flushed(reply),
        Command::Flush(_)
        | Command::FlushInfra(_)
        | Command::FlushRequestlist
        | Command::Reload
        | Command::ViewLocalData(_)
        | Command::ViewLocalZone(..)
        | Command::ViewLocalZoneRemove(_) => {
            return match reply {
                Reply::Done => Reply::Done,
                Reply::Said(text) | Reply::Refused(text) => Reply::Refused(text),
            };
        }
        Command::LocalDatas(records) => format!("added {} datas\n", records.len()),
        Command::LocalDatasRemove(names) => format!("removed {} datas\n", names.len()),
    };
    match reply {
        Reply::Said(text) if text == taken => Reply::Done,
        Reply::Said(text) | Reply::Refused(text) => Reply::Refused(text),
        Reply::Done => Reply::Refused("ok\n".to_owned()),
    }
}

/// What a way out's return tells Unbound, in this order: what it learnt of
/// every server first -- all of them, as a resolver asked over TLS is
/// forgotten by no address (`do_flush_infra` reaches port 53 alone) -- so
/// that a question asked again goes out at once; then the questions
/// waiting on the way that was gone; then what it kept of answers that
/// failed while it was (roadmap M5.248). The one list: the Network Manager
/// tells it (`atomos_network_manager::resolver::TOLD`), and the resolver's
/// oracle measures what it does.
pub const WAY_OUT_BACK: [Command; 4] = [
    Command::FlushInfra(Servers::All),
    Command::FlushRequestlist,
    Command::FlushNegative,
    Command::FlushBogus,
];

/// A flush of answers kept, judged: done where Unbound's answer is the one
/// line that says what it removed, refused with its whole answer otherwise.
fn flushed(reply: Reply) -> Reply {
    match reply {
        Reply::Said(text) if is_removal(&text) => Reply::Done,
        Reply::Said(text) | Reply::Refused(text) => Reply::Refused(text),
        Reply::Done => Reply::Refused("ok\n".to_owned()),
    }
}

/// Whether `text` is the one line Unbound says a flush with: `ok removed <n>
/// rrsets, <n> messages and <n> key entries` (`daemon/remote.c`,
/// `do_flush_negative` and `do_flush_bogus`).
fn is_removal(text: &str) -> bool {
    let counted = |words: &str| !words.is_empty() && words.bytes().all(|b| b.is_ascii_digit());
    text.strip_prefix("ok removed ")
        .and_then(|rest| rest.strip_suffix(" key entries\n"))
        .and_then(|rest| rest.split_once(" rrsets, "))
        .and_then(|(rrsets, rest)| {
            rest.split_once(" messages and ")
                .map(|(messages, keys)| [rrsets, messages, keys])
        })
        .is_some_and(|numbers| numbers.into_iter().all(counted))
}

/// Whether Unbound answers `command` with nothing at all where it has
/// nothing to say -- [`Command::ListAuthZones`] where it holds no authority
/// zone, as it writes a line for each zone and no `ok` -- so that an empty
/// answer is the said one of no lines ([`crate::tell`]), and for every
/// other command no answer.
#[must_use]
pub const fn answers_nothing_where_none(command: &Command) -> bool {
    matches!(command, Command::ListAuthZones)
}

/// `record` as the line Unbound reads: `<name>. <ttl> IN <type> <data>`.
#[must_use]
pub fn record_line(record: &Record) -> String {
    let (kind, data) = match &record.data {
        Data::A(address) => ("A", address.to_string()),
        Data::Ptr(target) => ("PTR", absolute(target)),
    };
    format!("{} {} IN {kind} {data}", absolute(&record.name), record.ttl)
}

/// `name` written with its final dot, so that no origin is added to it: the
/// root as `.`.
#[must_use]
pub fn absolute(name: &Name) -> String {
    if name.is_root() {
        return ".".to_owned();
    }
    format!("{}.", written(name))
}

/// `name` as one argument of a command line: its labels joined by dots,
/// each byte that is no ASCII letter, digit, `-` or `_` as `\DDD`; the
/// root as `.`.
#[must_use]
pub fn written(name: &Name) -> String {
    if name.is_root() {
        return ".".to_owned();
    }
    let mut text = String::new();
    for (index, label) in name.labels().enumerate() {
        if index > 0 {
            text.push('.');
        }
        for &byte in label {
            if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' {
                text.push(char::from(byte));
            } else {
                let _ = write!(text, "\\{byte:03}");
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use atomos_dns::name::Name;

    use super::{
        Command, Data, InView, LONGEST_LINE, LONGEST_RECORD_LINE, LocalZoneType, MAGIC, NotAView,
        Record, RecordInView, Servers, View, answers_nothing_where_none, carried, judged, line,
        record_line, request, written,
    };
    use crate::reply::Reply;

    fn named(text: &str) -> Name {
        text.parse().expect("a name")
    }

    /// The longest name: RFC 1035's 255 bytes on the wire, four labels of
    /// 63, 63, 63 and 61 bytes, every one a byte that is escaped.
    fn longest() -> Name {
        Name::from_labels([
            vec![b' '; 63],
            vec![b' '; 63],
            vec![b' '; 63],
            vec![b' '; 61],
        ])
        .expect("the longest name")
    }

    /// A name written as `length` characters: four labels of 190 to 250
    /// bytes in all, as many escaped as the length asks, the rest letters.
    fn labelled(length: usize) -> Name {
        let bytes = (190..=250)
            .rev()
            .find(|bytes| (length - 3 - bytes) % 3 == 0 && (length - 3 - bytes) / 3 <= *bytes)
            .expect("a mix of escaped bytes and letters of that length");
        let escaped = (length - 3 - bytes) / 3;
        let all: Vec<u8> = (0..bytes)
            .map(|at| if at < escaped { b' ' } else { b'z' })
            .collect();
        let labels: Vec<&[u8]> = all.chunks(63).collect();
        Name::from_labels(&labels).expect("a name")
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_reload_is_the_magic_the_command_and_its_zone_on_one_line() {
        assert_eq!(MAGIC, b"UBCT1 ");
        let reload = Command::AuthZoneReload(named("urlhaus.threats.atomos.ts13.de"));
        assert_eq!(
            request(&reload),
            b"UBCT1 auth_zone_reload urlhaus.threats.atomos.ts13.de\n"
        );
        // It carries no records, and so no end of them.
        assert_eq!(carried(&reload), Vec::<String>::new());
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn records_follow_their_command_a_line_each_and_end_with_the_end_of_transmission() {
        let lease = named("laptop.lan.example");
        let added = Command::LocalDatas(vec![
            Record {
                name: lease.clone(),
                ttl: 60,
                data: Data::A("192.168.10.23".parse().expect("an address")),
            },
            Record {
                name: named("23.10.168.192.in-addr.arpa"),
                ttl: 60,
                data: Data::Ptr(lease.clone()),
            },
        ]);
        assert_eq!(
            request(&added),
            b"UBCT1 local_datas\n\
              laptop.lan.example. 60 IN A 192.168.10.23\n\
              23.10.168.192.in-addr.arpa. 60 IN PTR laptop.lan.example.\n\
              \x04\n"
        );
        assert_eq!(
            request(&Command::LocalDatasRemove(vec![lease, Name::root()])),
            b"UBCT1 local_datas_remove\nlaptop.lan.example.\n.\n\x04\n"
        );
        // None at all: the command and its end alone.
        assert_eq!(
            request(&Command::LocalDatas(Vec::new())),
            b"UBCT1 local_datas\n\x04\n"
        );
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_byte_that_could_end_an_argument_is_written_as_its_decimal_escape() {
        // A space, a dot and a backslash within a label, a line's end, a
        // byte past ASCII; and the characters a name's text writes as
        // themselves.
        let name = Name::from_labels([&b"a b"[..], b"c.d", b"e\\f", b"g\nh", b"\xc3\xa9", b"x-_9"])
            .expect("a name");
        assert_eq!(
            written(&name),
            "a\\032b.c\\046d.e\\092f.g\\010h.\\195\\169.x-_9"
        );
        assert_eq!(written(&Name::root()), ".");
        // A record's fields stay apart however its names are made.
        assert_eq!(
            record_line(&Record {
                name: name.clone(),
                ttl: 0,
                data: Data::Ptr(name),
            }),
            "a\\032b.c\\046d.e\\092f.g\\010h.\\195\\169.x-_9. 0 IN PTR \
             a\\032b.c\\046d.e\\092f.g\\010h.\\195\\169.x-_9."
        );
    }

    /// Verifies: REQ-UNBOUND-1. Technique: boundary. Oracle: specification.
    #[test]
    fn the_longest_names_every_byte_escaped_are_lines_unbound_reads_whole() {
        let name = longest();
        assert_eq!(name.wire_length(), 255);
        let command = Command::AuthZoneReload(name.clone());
        assert_eq!(line(&command).len(), 1020);
        assert!(line(&command).len() <= LONGEST_LINE);
        assert_eq!(request(&command).len(), MAGIC.len() + 1020 + 1);
        // The longest record: a pointer from the longest name to another,
        // kept the longest time.
        let pointer = record_line(&Record {
            name: name.clone(),
            ttl: u32::MAX,
            data: Data::Ptr(name),
        });
        assert_eq!(pointer.len(), 2027);
        assert!(pointer.len() <= LONGEST_RECORD_LINE);
        // One byte more is no name.
        let mut labels: Vec<Vec<u8>> = longest().labels().map(<[u8]>::to_vec).collect();
        labels.last_mut().expect("a label").push(b' ');
        assert!(Name::from_labels(&labels).is_err());
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_reload_and_a_status_are_their_word_alone_on_one_line() {
        assert_eq!(request(&Command::Reload), b"UBCT1 reload\n");
        assert_eq!(request(&Command::Status), b"UBCT1 status\n");
        assert_eq!(carried(&Command::Reload), Vec::<String>::new());
        assert_eq!(carried(&Command::Status), Vec::<String>::new());
    }

    /// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-22. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_flush_of_the_servers_names_all_or_an_address_and_a_list_of_zones_is_its_word() {
        assert_eq!(
            request(&Command::FlushInfra(Servers::All)),
            b"UBCT1 flush_infra all\n"
        );
        assert_eq!(
            request(&Command::FlushInfra(Servers::At(
                "192.0.2.53".parse().expect("an address")
            ))),
            b"UBCT1 flush_infra 192.0.2.53\n"
        );
        assert_eq!(
            request(&Command::FlushInfra(Servers::At(
                "2001:db8::53".parse().expect("an address")
            ))),
            b"UBCT1 flush_infra 2001:db8::53\n"
        );
        assert_eq!(request(&Command::ListAuthZones), b"UBCT1 list_auth_zones\n");
        for command in [Command::FlushInfra(Servers::All), Command::ListAuthZones] {
            assert_eq!(carried(&command), Vec::<String>::new());
        }
        // The list alone may be answered with nothing at all.
        assert!(answers_nothing_where_none(&Command::ListAuthZones));
        for command in [
            Command::FlushInfra(Servers::All),
            Command::Status,
            Command::Reload,
            Command::AuthZoneReload(named("a.lan")),
            Command::LocalDatas(Vec::new()),
        ] {
            assert!(!answers_nothing_where_none(&command), "{command:?}");
        }
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_view_s_zone_is_the_view_the_zone_and_its_type_on_one_line() {
        let zone = InView::new(
            View::new("lan").expect("a view"),
            Name::from_labels([&b"printer one"[..], b"club", b"example"]).expect("a name"),
        )
        .expect("within a line");
        assert_eq!(zone.view().as_str(), "lan");
        assert_eq!(written(zone.zone()), "printer\\032one.club.example");
        assert_eq!(
            request(&Command::ViewLocalZone(
                zone.clone(),
                LocalZoneType::AlwaysNxdomain
            )),
            b"UBCT1 view_local_zone lan printer\\032one.club.example always_nxdomain\n"
        );
        assert_eq!(
            request(&Command::ViewLocalZone(zone.clone(), LocalZoneType::Static)),
            b"UBCT1 view_local_zone lan printer\\032one.club.example static\n"
        );
        assert_eq!(
            request(&Command::ViewLocalZoneRemove(zone.clone())),
            b"UBCT1 view_local_zone_remove lan printer\\032one.club.example\n"
        );
        assert_eq!(
            carried(&Command::ViewLocalZoneRemove(zone)),
            Vec::<String>::new()
        );
        assert_eq!(
            LocalZoneType::ALL.map(LocalZoneType::word),
            ["always_nxdomain", "static"]
        );
    }

    /// Verifies: REQ-UNBOUND-1, REQ-UNBOUND-10. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_record_in_a_view_is_the_view_and_the_record_s_line_on_one_line() {
        let record = Record {
            name: Name::from_labels([&b"printer one"[..], b"club", b"example"]).expect("a name"),
            ttl: 300,
            data: Data::A("192.0.2.53".parse().expect("an address")),
        };
        let data =
            RecordInView::new(View::new("lan").expect("a view"), record.clone()).expect("a line");
        assert_eq!(data.view().as_str(), "lan");
        assert_eq!(data.record(), &record);
        let added = Command::ViewLocalData(data);
        // The record on the command's own line, read by Unbound as the
        // rest of it, and nothing carried after it.
        assert_eq!(
            request(&added),
            b"UBCT1 view_local_data lan printer\\032one.club.example. 300 IN A 192.0.2.53\n"
        );
        assert_eq!(carried(&added), Vec::<String>::new());
        assert!(!answers_nothing_where_none(&added));
    }

    /// Verifies: REQ-UNBOUND-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_record_in_a_view_is_made_only_where_its_line_is_one_unbound_reads_whole() {
        // The longest view, and an address of the longest name, kept the
        // longest time: 1,116 characters.
        let view = View::new(&"v".repeat(View::LONGEST)).expect("a view");
        let longest_record = Record {
            name: longest(),
            ttl: u32::MAX,
            data: Data::A("255.255.255.255".parse().expect("an address")),
        };
        let refused =
            RecordInView::new(view.clone(), longest_record.clone()).expect_err("too long");
        assert_eq!(refused.length, 1116);
        assert_eq!(
            refused.to_string(),
            format!(
                "the record {} in the view {} makes a command line of 1116 bytes, longer than \
                 the 1023 Unbound reads",
                record_line(&longest_record),
                view.as_str()
            )
        );
        // A record that makes a line of 1,023 bytes exactly, and one of
        // 1,024: the view, the command, the name's final dot and the rest
        // of the record take 41.
        let lan = View::new("lan").expect("a view");
        let record = |length: usize| Record {
            name: labelled(length),
            ttl: 300,
            data: Data::A("192.0.2.53".parse().expect("an address")),
        };
        let room = LONGEST_LINE - 41;
        let fitting = RecordInView::new(lan.clone(), record(room)).expect("within a line");
        assert_eq!(written(&fitting.record().name).len(), room);
        assert_eq!(line(&Command::ViewLocalData(fitting)).len(), LONGEST_LINE);
        assert_eq!(
            RecordInView::new(lan, record(room + 1))
                .expect_err("one byte too long")
                .length,
            LONGEST_LINE + 1
        );
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_view_s_name_is_one_argument_unbound_reads_with_no_escapes() {
        for name in ["lan", "a", "wg-0", "br_lan.10", &"v".repeat(View::LONGEST)] {
            assert_eq!(
                View::new(name).map(|view| view.as_str().to_owned()),
                Ok(name.to_owned())
            );
        }
        // Empty, one byte too long, and every byte that could end the
        // argument, quote it or be read otherwise.
        let longer = "v".repeat(View::LONGEST + 1);
        for name in [
            "",
            &longer,
            "a b",
            "a\tb",
            "a\nb",
            "\"lan\"",
            "a\\b",
            "caf\u{e9}",
            "a/b",
        ] {
            assert_eq!(View::new(name), Err(NotAView(name.to_owned())), "{name:?}");
        }
        assert_eq!(
            NotAView("a b".to_owned()).to_string(),
            "\"a b\" is no view's name: 1 to 63 ASCII letters, digits, '-', '_' or '.'"
        );
    }

    /// Verifies: REQ-UNBOUND-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_view_s_zone_is_made_only_where_its_longest_line_is_one_unbound_reads_whole() {
        // The longest view and a name of escaped bytes: 1,003 characters,
        // and with the command, the view and the type 1,099.
        let view = View::new(&"v".repeat(View::LONGEST)).expect("a view");
        let refused = InView::new(view.clone(), longest()).expect_err("too long");
        assert_eq!(refused.length, 1099);
        assert_eq!(
            refused.to_string(),
            format!(
                "the zone {} in the view {} makes a command line of 1099 bytes, longer than the \
                 1023 Unbound reads",
                written(&longest()),
                view.as_str()
            )
        );
        // A zone that makes a line of 1,023 bytes exactly, and one of 1,024
        // ([`labelled`]).
        let room = LONGEST_LINE
            - ("view_local_zone ".len() + View::LONGEST + 1 + 1 + "always_nxdomain".len());
        let fitting = labelled(room);
        assert_eq!(written(&fitting).len(), room);
        let zone = InView::new(view.clone(), fitting).expect("within a line");
        assert_eq!(
            line(&Command::ViewLocalZone(
                zone.clone(),
                LocalZoneType::AlwaysNxdomain
            ))
            .len(),
            LONGEST_LINE
        );
        assert!(line(&Command::ViewLocalZoneRemove(zone)).len() < LONGEST_LINE);
        let over = labelled(room + 1);
        assert_eq!(written(&over).len(), room + 1);
        assert_eq!(
            InView::new(view, over)
                .expect_err("one byte too long")
                .length,
            LONGEST_LINE + 1
        );
    }

    /// Verifies: REQ-UNBOUND-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_reload_a_flush_and_a_view_s_zone_are_done_only_where_unbound_said_ok() {
        let zone = InView::new(View::new("lan").expect("a view"), named("a.lan")).expect("a zone");
        let data = RecordInView::new(
            View::new("lan").expect("a view"),
            Record {
                name: named("a.lan"),
                ttl: 300,
                data: Data::A("192.0.2.53".parse().expect("an address")),
            },
        )
        .expect("a record in the view");
        let said = |text: &str| Reply::Said(text.to_owned());
        let refused = |text: &str| Reply::Refused(text.to_owned());
        for command in [
            Command::Reload,
            Command::FlushInfra(Servers::All),
            Command::ViewLocalZone(zone.clone(), LocalZoneType::AlwaysNxdomain),
            Command::ViewLocalZone(zone.clone(), LocalZoneType::Static),
            Command::ViewLocalData(data.clone()),
            Command::ViewLocalZoneRemove(zone),
        ] {
            assert_eq!(judged(&command, Reply::Done), Reply::Done);
            // Said by Unbound where it has no such view, and taken for done
            // by its own client: a refusal here.
            assert_eq!(
                judged(&command, said("no view with name: lan\n")),
                refused("no view with name: lan\n")
            );
            assert_eq!(
                judged(
                    &command,
                    refused("error could not find next argument after lan\n")
                ),
                refused("error could not find next argument after lan\n")
            );
        }
        // A record Unbound could not add: refused with what it said.
        assert_eq!(
            judged(
                &Command::ViewLocalData(data),
                refused("error in syntax or out of memory, a.lan. 300 IN A 192.0.2.53\n")
            ),
            refused("error in syntax or out of memory, a.lan. 300 IN A 192.0.2.53\n")
        );
        // The status and the list of zones as Unbound said them.
        for reply in [said("version: 1.26.3\n"), refused("error x\n"), Reply::Done] {
            assert_eq!(judged(&Command::Status, reply.clone()), reply);
        }
        for reply in [said("a.lan.\tserial 1\n"), said(""), refused("error x\n")] {
            assert_eq!(judged(&Command::ListAuthZones, reply.clone()), reply);
        }
    }

    /// Verifies: REQ-UNBOUND-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn records_are_done_only_where_unbound_took_every_one() {
        let said = |text: &str| Reply::Said(text.to_owned());
        let refused = |text: &str| Reply::Refused(text.to_owned());
        let record = Record {
            name: named("a.lan"),
            ttl: 60,
            data: Data::A("192.168.10.1".parse().expect("an address")),
        };
        let added = Command::LocalDatas(vec![record.clone(), record]);
        let removed = Command::LocalDatasRemove(vec![named("a.lan")]);
        let reload = Command::AuthZoneReload(named("a.lan"));
        for (command, reply, wanted) in [
            (&added, said("added 2 datas\n"), Reply::Done),
            (&added, said("added 1 datas\n"), refused("added 1 datas\n")),
            (
                &added,
                said("thread0 said\nadded 2 datas\n"),
                refused("thread0 said\nadded 2 datas\n"),
            ),
            (
                &added,
                refused("error for line 1: x\nadded 1 datas\n"),
                refused("error for line 1: x\nadded 1 datas\n"),
            ),
            (&added, Reply::Done, refused("ok\n")),
            (&removed, said("removed 1 datas\n"), Reply::Done),
            (
                &removed,
                said("added 1 datas\n"),
                refused("added 1 datas\n"),
            ),
            // A reload's reply is Unbound's.
            (&reload, Reply::Done, Reply::Done),
            (
                &reload,
                said("zone a.lan has no contents\n"),
                said("zone a.lan has no contents\n"),
            ),
            (
                &reload,
                refused("error no auth-zone a.lan\n"),
                refused("error no auth-zone a.lan\n"),
            ),
        ] {
            assert_eq!(
                judged(command, reply.clone()),
                wanted,
                "{command:?} {reply:?}"
            );
        }
    }

    /// Verifies: REQ-UNBOUND-1. Technique: partition. Oracle: specification.
    #[test]
    fn each_flush_is_the_magic_and_its_one_line_with_no_records() {
        for (command, written) in [
            (
                Command::Flush(named("a.root-servers.net")),
                &b"UBCT1 flush a.root-servers.net\n"[..],
            ),
            (
                Command::Flush(Name::from_labels([&b"a b"[..], b"example"]).expect("a name")),
                b"UBCT1 flush a\\032b.example\n",
            ),
            (
                Command::FlushInfra(Servers::All),
                b"UBCT1 flush_infra all\n",
            ),
            (Command::FlushRequestlist, b"UBCT1 flush_requestlist\n"),
            (Command::FlushNegative, b"UBCT1 flush_negative\n"),
            (Command::FlushBogus, b"UBCT1 flush_bogus\n"),
        ] {
            assert_eq!(request(&command), written, "{command:?}");
            assert_eq!(carried(&command), Vec::<String>::new(), "{command:?}");
        }
    }

    /// Verifies: REQ-UNBOUND-2. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_flush_of_answers_kept_is_done_only_where_unbound_said_what_it_removed() {
        let said = |text: &str| Reply::Said(text.to_owned());
        let refused = |text: &str| Reply::Refused(text.to_owned());
        let removed = "ok removed 0 rrsets, 12 messages and 1 key entries\n";
        for command in [Command::FlushNegative, Command::FlushBogus] {
            for (reply, wanted) in [
                (said(removed), Reply::Done),
                (
                    said("ok removed 3 rrsets, 0 messages and 0 key entries\n"),
                    Reply::Done,
                ),
                // Another line beside it, a count that is no number, a
                // count missing, or the line unended: not what it says.
                (
                    said(&format!("thread0 said\n{removed}")),
                    refused(&format!("thread0 said\n{removed}")),
                ),
                (
                    said("ok removed x rrsets, 1 messages and 1 key entries\n"),
                    refused("ok removed x rrsets, 1 messages and 1 key entries\n"),
                ),
                (
                    said("ok removed  rrsets, 1 messages and 1 key entries\n"),
                    refused("ok removed  rrsets, 1 messages and 1 key entries\n"),
                ),
                (
                    said("ok removed 1 rrsets, 1 messages and 1 key entries"),
                    refused("ok removed 1 rrsets, 1 messages and 1 key entries"),
                ),
                (
                    said("ok removed 1 rrsets\n"),
                    refused("ok removed 1 rrsets\n"),
                ),
                (Reply::Done, refused("ok\n")),
                (
                    refused("error unknown command 'flush_bogus'\n"),
                    refused("error unknown command 'flush_bogus'\n"),
                ),
            ] {
                assert_eq!(
                    judged(&command, reply.clone()),
                    wanted,
                    "{command:?} {reply:?}"
                );
            }
        }
        // A name, the infrastructure and the waiting questions are
        // answered `ok`, and done only where Unbound said it.
        for command in [
            Command::Flush(named("a.root-servers.net")),
            Command::FlushInfra(Servers::All),
            Command::FlushRequestlist,
        ] {
            assert_eq!(judged(&command, Reply::Done), Reply::Done);
            assert_eq!(
                judged(&command, refused("error parsing ip addr: 'al'\n")),
                refused("error parsing ip addr: 'al'\n")
            );
            assert_eq!(judged(&command, said("ok\nmore\n")), refused("ok\nmore\n"));
        }
    }

    mod properties {
        use atomos_dns::name::Name;
        use proptest::prelude::*;

        use super::super::{
            Command, Data, InView, LONGEST_LINE, LONGEST_RECORD_LINE, LocalZoneType, MAGIC, Record,
            RecordInView, Servers, View, carried, line, record_line, request, written,
        };

        fn labels() -> impl Strategy<Value = Vec<Vec<u8>>> {
            proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..=20), 0..=8)
        }

        /// Names of every length up to the longest: as many labels as fit
        /// RFC 1035's 255 bytes, the last cut to fit.
        fn names() -> impl Strategy<Value = Name> {
            proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..=63), 0..=8)
                .prop_map(|labels| {
                    let mut wire = 1;
                    let mut fitting: Vec<Vec<u8>> = Vec::new();
                    for mut label in labels {
                        let room = 255_usize.saturating_sub(wire + 1);
                        if room == 0 {
                            break;
                        }
                        label.truncate(room);
                        wire += label.len() + 1;
                        fitting.push(label);
                    }
                    Name::from_labels(&fitting).expect("a name within its bounds")
                })
        }

        fn records() -> impl Strategy<Value = Vec<Record>> {
            let data = prop_oneof![
                any::<[u8; 4]>().prop_map(|octets| Data::A(octets.into())),
                names().prop_map(Data::Ptr),
            ];
            proptest::collection::vec(
                (names(), any::<u32>(), data).prop_map(|(name, ttl, data)| Record {
                    name,
                    ttl,
                    data,
                }),
                0..=4,
            )
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: relation.
            #[test]
            fn any_name_is_one_argument_that_reads_back_as_itself(labels in labels()) {
                let name = Name::from_labels(&labels).expect("a name of short labels");
                let text = written(&name);
                // Printable ASCII alone, no space: one argument.
                prop_assert!(text.bytes().all(|byte| byte.is_ascii_graphic()), "{text:?}");
                let read: Name = text.parse().expect("its own text");
                let read_labels: Vec<&[u8]> = read.labels().collect();
                let wanted: Vec<&[u8]> = name.labels().collect();
                prop_assert_eq!(read_labels, wanted);
            }

            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: invariant.
            #[test]
            fn any_reload_is_the_magic_and_one_line(labels in labels()) {
                let name = Name::from_labels(&labels).expect("a name of short labels");
                let request = request(&Command::AuthZoneReload(name));
                prop_assert!(request.starts_with(MAGIC));
                prop_assert_eq!(request.split(|&byte| byte == b'\n').count(), 2);
                prop_assert_eq!(request.last(), Some(&b'\n'));
                prop_assert_eq!(
                    request.split(|&byte| byte == b' ').count(),
                    3,
                    "the magic's space and the one before the argument"
                );
            }

            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: invariant.
            #[test]
            fn any_record_is_one_line_of_five_fields_within_what_unbound_reads(
                records in records(),
            ) {
                let command = Command::LocalDatas(records.clone());
                let lines = carried(&command);
                prop_assert_eq!(lines.len(), records.len());
                for line in &lines {
                    prop_assert!(line.len() <= LONGEST_RECORD_LINE);
                    prop_assert!(line.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic()));
                    prop_assert_eq!(line.split(' ').count(), 5, "{:?}", line);
                }
                // The request: the command, a line each, and the end, every
                // line ended.
                let request = request(&command);
                prop_assert_eq!(request.split(|&byte| byte == b'\n').count(), records.len() + 3);
                prop_assert!(request.ends_with(b"\n\x04\n"));
            }

            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: invariant.
            #[test]
            fn any_view_s_zone_made_is_lines_unbound_reads_whole_its_arguments_apart(
                view in "[A-Za-z0-9._-]{1,63}",
                zone in names(),
            ) {
                let view = View::new(&view).expect("a view's name");
                let Ok(zone) = InView::new(view.clone(), zone.clone()) else {
                    // Refused only where the line would be too long.
                    prop_assert!(
                        "view_local_zone ".len() + view.as_str().len() + written(&zone).len() + 17
                            > LONGEST_LINE
                    );
                    return Ok(());
                };
                for (command, arguments) in [
                    (Command::ViewLocalZone(zone.clone(), LocalZoneType::AlwaysNxdomain), 4),
                    (Command::ViewLocalZone(zone.clone(), LocalZoneType::Static), 4),
                    (Command::ViewLocalZoneRemove(zone), 3),
                ] {
                    let line = line(&command);
                    prop_assert!(line.len() <= LONGEST_LINE);
                    prop_assert!(line.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic()));
                    let words: Vec<&str> = line.split(' ').collect();
                    prop_assert_eq!(words.len(), arguments, "{:?}", line);
                    prop_assert_eq!(words[1], view.as_str());
                }
            }

            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: invariant.
            #[test]
            fn any_record_in_a_view_made_is_one_line_unbound_reads_whole_its_fields_apart(
                view in "[A-Za-z0-9._-]{1,63}",
                records in records(),
            ) {
                let view = View::new(&view).expect("a view's name");
                for record in records {
                    let written = record_line(&record);
                    let Ok(data) = RecordInView::new(view.clone(), record) else {
                        // Refused only where the line would be too long.
                        prop_assert!(
                            "view_local_data ".len() + view.as_str().len() + 1 + written.len()
                                > LONGEST_LINE
                        );
                        continue;
                    };
                    let command = Command::ViewLocalData(data);
                    let line = line(&command);
                    prop_assert!(line.len() <= LONGEST_LINE);
                    prop_assert!(line.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic()));
                    // The command, the view, and the record's five fields.
                    let words: Vec<&str> = line.split(' ').collect();
                    prop_assert_eq!(words.len(), 7, "{:?}", line);
                    prop_assert_eq!(words[0], "view_local_data");
                    prop_assert_eq!(words[1], view.as_str());
                    prop_assert_eq!(words[2..].join(" "), written);
                    prop_assert_eq!(carried(&command), Vec::<String>::new());
                }
            }

            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: relation.
            #[test]
            fn any_server_s_flush_is_one_argument_that_reads_back_as_its_address(
                address in any::<std::net::IpAddr>(),
            ) {
                let line = line(&Command::FlushInfra(Servers::At(address)));
                let words: Vec<&str> = line.split(' ').collect();
                prop_assert_eq!(words.len(), 2, "{:?}", line);
                prop_assert_eq!(words[0], "flush_infra");
                prop_assert_eq!(words[1].parse::<std::net::IpAddr>().ok(), Some(address));
            }

            /// Verifies: REQ-UNBOUND-1. Technique: property. Oracle: invariant.
            #[test]
            fn any_name_s_line_is_within_what_unbound_reads(name in names()) {
                let reload = Command::AuthZoneReload(name.clone());
                prop_assert!(line(&reload).len() <= LONGEST_LINE);
                for removed in carried(&Command::LocalDatasRemove(vec![name])) {
                    prop_assert!(removed.len() <= LONGEST_RECORD_LINE);
                    prop_assert!(!removed.contains(' '));
                }
            }
        }
    }
}
