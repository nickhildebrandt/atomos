// SPDX-License-Identifier: Apache-2.0

//! The keywords of a flow's state and of an alert's frequency, each read
//! into its typed form and written in one canonical spelling: `flow`,
//! `flowbits`, `xbits`, `flowint`, `stream_size`, `threshold`,
//! `detection_filter`, `tag`, `app-layer-protocol`, `app-layer-event`,
//! `flags` (and its newer name `tcp.flags`), `ip_proto` and `target`.
//! The documentation is the specification (Suricata 8, "Flow Keywords",
//! "Xbits Keyword", "Thresholding Keywords", "Tag", "Generic App Layer
//! Keywords", "IP Keywords" with its TCP keywords, and "Meta Keywords");
//! what it forbids is refused with the reason, and where it is silent the
//! strict reading is taken and said beside the code. The canonical
//! spelling has its parts in one order, each synonym in one word, no space
//! after a comma and no default written; it reads back as the value it
//! was written from.

use std::fmt;

use crate::refusal::Error;

/// A closed set of values, each written as one word of the rule language.
trait Words: Copy + 'static {
    /// Every value, in the order a refusal names them.
    const ALL: &'static [Self];
    /// What a value of the set is, for a refusal.
    const WHAT: &'static str;

    /// The value's one word.
    fn word(self) -> &'static str;

    /// The value `text` names, or why there is none.
    fn read(text: &str) -> Result<Self, Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|value| value.word() == text)
            .ok_or_else(|| {
                let words: Vec<&str> = Self::ALL.iter().copied().map(Self::word).collect();
                Error::Malformed(format!(
                    "{text:?} is no {}: write {}",
                    Self::WHAT,
                    words.join(", ")
                ))
            })
    }
}

/// Implements [`Words`] for an enumeration from its values and their words.
macro_rules! words {
    ($type:ty, $what:literal, $($value:ident => $word:literal),+ $(,)?) => {
        impl Words for $type {
            const ALL: &'static [Self] = &[$(Self::$value),+];
            const WHAT: &'static str = $what;

            fn word(self) -> &'static str {
                match self {
                    $(Self::$value => $word),+
                }
            }
        }
    };
}

/// The parts of a value between its commas, each trimmed: the
/// documentation and ET Open write them with and without a space after
/// the comma.
fn parts(text: &str) -> Vec<&str> {
    text.split(',').map(str::trim).collect()
}

/// Puts `value` into an empty `slot`; a filled one refuses `part` as a
/// second of its `group`.
fn place<T>(slot: &mut Option<T>, value: T, part: &str, group: &str) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Malformed(format!(
            "{part:?} is a second {group}: one is given before it"
        )));
    }
    *slot = Some(value);
    Ok(())
}

/// The value of a part written `key value`, or why the part is not one.
fn keyed<'text>(part: &'text str, key: &str) -> Result<&'text str, Error> {
    match part.split_once(char::is_whitespace) {
        Some((word, value)) if word == key => Ok(value.trim()),
        _ => Err(Error::Malformed(format!(
            "{part:?} is not {key} and its value"
        ))),
    }
}

/// The refusal of a `keyword` that lacks its required `part`.
fn missing(keyword: &str, part: &str) -> Error {
    Error::Malformed(format!("{keyword} has no {part}: it is required"))
}

/// A decimal number at most 32 bits wide.
fn decimal(text: &str) -> Result<u32, Error> {
    // The documentation is silent on a sign, a hexadecimal number or a
    // unit in the older value syntaxes of these keywords; read as decimal
    // digits alone.
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::Malformed(format!(
            "{text:?} is no number: write decimal digits"
        )));
    }
    text.parse()
        .map_err(|_| Error::Malformed(format!("{text} is wider than 32 bits")))
}

/// A decimal number above 0, at most 32 bits wide: a count, a time, a
/// multiplier or an expiry.
fn positive(text: &str, what: &str) -> Result<u32, Error> {
    // The documentation is silent on a count, a time, a multiplier or an
    // expiry of 0; read as refused.
    match decimal(text)? {
        0 => Err(Error::Malformed(format!(
            "the {what} {text:?} is 0: write a number above 0"
        ))),
        value => Ok(value),
    }
}

/// The name of a bit or of an integer variable.
fn name(text: &str) -> Result<String, Error> {
    // The documentation is silent on the characters of a name; read as
    // ASCII letters, digits, `_`, `.` and `-`, the characters of every
    // name ET Open writes, and refused else.
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-');
    if !text.is_empty() && text.bytes().all(allowed) {
        Ok(text.to_owned())
    } else {
        Err(Error::Malformed(format!(
            "{text:?} is no name: a name is ASCII letters, digits, _, . and -"
        )))
    }
}

/// The name of an application-layer protocol.
fn protocol(text: &str) -> Result<String, Error> {
    // The documentation is silent on the characters of a protocol's name;
    // read as a lower-case ASCII letter, then lower-case letters, digits,
    // `-` and `_`, as every protocol it names is written.
    let mut bytes = text.bytes();
    let first = bytes.next().is_some_and(|byte| byte.is_ascii_lowercase());
    let allowed = |byte: u8| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
    };
    if first && bytes.all(allowed) {
        Ok(text.to_owned())
    } else {
        Err(Error::Malformed(format!(
            "{text:?} is no protocol: a protocol is written in lower case, as tls"
        )))
    }
}

/// The first name a list holds twice.
fn first_repeated(names: &[String]) -> Option<&String> {
    names
        .iter()
        .enumerate()
        .find(|&(index, name)| names[..index].contains(name))
        .map(|(_, name)| name)
}

/// How an older operator syntax compares a number with a value: that of
/// `stream_size` and of `flowint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Relation {
    /// Equal to it: `=` in `stream_size`, `==` in `flowint`.
    Equal,
    /// Not equal to it: `!=`.
    NotEqual,
    /// Below it: `<`.
    Less,
    /// At most it: `<=`.
    LessOrEqual,
    /// Above it: `>`.
    Greater,
    /// At least it: `>=`.
    GreaterOrEqual,
}

impl Relation {
    /// Every relation.
    const ALL: [Self; 6] = [
        Self::Equal,
        Self::NotEqual,
        Self::Less,
        Self::LessOrEqual,
        Self::Greater,
        Self::GreaterOrEqual,
    ];

    /// The relation `symbol` writes, equality written `equal`.
    fn read(symbol: &str, equal: &'static str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|relation| relation.symbol(equal) == symbol)
    }

    /// The relation's symbol, equality written `equal`.
    const fn symbol(self, equal: &'static str) -> &'static str {
        match self {
            Self::Equal => equal,
            Self::NotEqual => "!=",
            Self::Less => "<",
            Self::LessOrEqual => "<=",
            Self::Greater => ">",
            Self::GreaterOrEqual => ">=",
        }
    }
}

/// Whether a packet's flow is established: `flow`'s options of state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Establishment {
    /// `established`: of an established connection (TCP after its three-way
    /// handshake, another protocol after traffic from both sides).
    Established,
    /// `not_established`: of a connection not established.
    NotEstablished,
    /// `stateless`: of a flow, whatever its connection's state.
    Stateless,
}

words!(Establishment, "state of a flow",
    Established => "established",
    NotEstablished => "not_established",
    Stateless => "stateless",
);

/// Which way a packet goes in its flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowDirection {
    /// `to_server`, also written `from_client`: from the client to the server.
    ToServer,
    /// `to_client`, also written `from_server`: from the server to the client.
    ToClient,
}

words!(FlowDirection, "direction of a flow", ToServer => "to_server", ToClient => "to_client");

/// Whether a packet is one the stream engine reassembled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamReassembly {
    /// `only_stream`: reassembled by the stream engine.
    Reassembled,
    /// `no_stream`: not reassembled by it.
    NotReassembled,
}

words!(StreamReassembly, "stream option",
    Reassembled => "only_stream",
    NotReassembled => "no_stream",
);

/// Whether a packet is one reassembled from fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FragmentReassembly {
    /// `only_frag`: reassembled from fragments.
    Reassembled,
    /// `no_frag`: not reassembled from fragments.
    NotReassembled,
}

words!(FragmentReassembly, "fragment option",
    Reassembled => "only_frag",
    NotReassembled => "no_frag",
);

/// `flow`: the packet's direction and state in its flow (Suricata 8,
/// "Flow Keywords"). At least one part is given; each is the one of its
/// group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    /// The connection's state, where the rule names one.
    pub establishment: Option<Establishment>,
    /// The packet's direction, where the rule names one.
    pub direction: Option<FlowDirection>,
    /// Whether the packet is a reassembled stream's, where the rule says.
    pub stream: Option<StreamReassembly>,
    /// Whether the packet is reassembled from fragments, where the rule says.
    pub fragments: Option<FragmentReassembly>,
}

impl Flow {
    /// The `flow` value `text` writes: options between commas, at most one
    /// of each group, `from_client` and `from_server` read as `to_server`
    /// and `to_client`.
    ///
    /// # Errors
    ///
    /// An option the keyword does not have, or a second option of a group:
    /// `to_server` with `to_client`, `established` with `not_established`
    /// or `stateless`, the same option twice.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        // The documentation is silent on one option written twice, or with
        // its synonym; read as refused, a second option of its group.
        let mut flow = Self {
            establishment: None,
            direction: None,
            stream: None,
            fragments: None,
        };
        for option in parts(text) {
            let (state, direction) = (&mut flow.establishment, &mut flow.direction);
            match option {
                "established" => place(state, Establishment::Established, option, "state")?,
                "not_established" => place(state, Establishment::NotEstablished, option, "state")?,
                "stateless" => place(state, Establishment::Stateless, option, "state")?,
                "to_server" | "from_client" => {
                    place(direction, FlowDirection::ToServer, option, "direction")?;
                }
                "to_client" | "from_server" => {
                    place(direction, FlowDirection::ToClient, option, "direction")?;
                }
                "only_stream" | "no_stream" => {
                    place(
                        &mut flow.stream,
                        StreamReassembly::read(option)?,
                        option,
                        "stream option",
                    )?;
                }
                "only_frag" | "no_frag" => {
                    let fragments = FragmentReassembly::read(option)?;
                    place(&mut flow.fragments, fragments, option, "fragment option")?;
                }
                _ => {
                    return Err(Error::Malformed(format!(
                        "{option:?} is no option of flow: write established, not_established, \
                         stateless, to_server, to_client, only_stream, no_stream, only_frag or \
                         no_frag"
                    )));
                }
            }
        }
        Ok(flow)
    }
}

impl fmt::Display for Flow {
    /// The options in the order state, direction, stream, fragments.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words: Vec<&str> = [
            self.establishment.map(Establishment::word),
            self.direction.map(FlowDirection::word),
            self.stream.map(StreamReassembly::word),
            self.fragments.map(FragmentReassembly::word),
        ]
        .into_iter()
        .flatten()
        .collect();
        formatter.write_str(&words.join(","))
    }
}

/// What `flowbits` or `xbits` does with a bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitCommand {
    /// `set`: sets the bit.
    Set,
    /// `unset`: clears it.
    Unset,
    /// `toggle`: flips it (deprecated since Suricata 8.0.6 for flowbits).
    Toggle,
    /// `isset`: holds where it is set.
    IsSet,
    /// `isnotset`: holds where it is not set.
    IsNotSet,
}

words!(BitCommand, "command of flowbits or xbits",
    Set => "set",
    Unset => "unset",
    Toggle => "toggle",
    IsSet => "isset",
    IsNotSet => "isnotset",
);

/// `flowbits`: a bit of the flow set, cleared, flipped or tested, or the
/// rule's alert left out (Suricata 8, "Flow Keywords").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Flowbits {
    /// `noalert`: the rule raises no alert; no bit is tested or changed.
    NoAlert,
    /// A command on named bits.
    Command {
        /// What is done with the bits.
        command: BitCommand,
        /// The bits, case-sensitive: one, or for `isset` several joined by
        /// `|`, of which any one set holds.
        names: Vec<String>,
    },
}

impl Flowbits {
    /// The `flowbits` value `text` writes: `noalert`, or a command, a comma
    /// and a name (`isset` takes names joined by `|`).
    ///
    /// # Errors
    ///
    /// An unknown command, a name that is not one, several names after a
    /// command other than `isset`, a name twice, a list joined by `&`.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        if text == "noalert" {
            return Ok(Self::NoAlert);
        }
        let Some((command, names)) = text.split_once(',') else {
            return Err(Error::Malformed(format!(
                "{text:?}: flowbits is noalert, or a command and a name, as \"set,name\""
            )));
        };
        let command = BitCommand::read(command.trim())?;
        let names = names.trim();
        // The documentation names `|` alone between names, an OR, and its
        // one example is of `isset`; it is silent on `&` and on a list
        // after another command; read as refused.
        if names.contains('&') {
            return Err(Error::Malformed(format!(
                "{names:?}: flowbits joins names by | alone, & is not documented"
            )));
        }
        let list = names.split('|').map(name).collect::<Result<Vec<_>, _>>()?;
        if list.len() > 1 && command != BitCommand::IsSet {
            return Err(Error::Malformed(format!(
                "{names:?}: only isset tests several names, any one of them set"
            )));
        }
        if let Some(twice) = first_repeated(&list) {
            return Err(Error::Malformed(format!(
                "{twice:?} is named twice in {names:?}"
            )));
        }
        Ok(Self::Command {
            command,
            names: list,
        })
    }

    /// Whether the instance is `flowbits:noalert`, which means what the
    /// `noalert` keyword means: the rule raises no alert.
    #[must_use]
    pub const fn is_noalert(&self) -> bool {
        matches!(self, Self::NoAlert)
    }
}

impl fmt::Display for Flowbits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAlert => formatter.write_str("noalert"),
            Self::Command { command, names } => {
                write!(formatter, "{},{}", command.word(), names.join("|"))
            }
        }
    }
}

/// What an `xbits` bit is kept for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XbitsTrack {
    /// `ip_src`: the packet's source host.
    Source,
    /// `ip_dst`: its destination host.
    Destination,
    /// `ip_pair`: the pair of its two hosts.
    Pair,
    /// `tx`: the application-layer transaction.
    Transaction,
}

words!(XbitsTrack, "track of xbits",
    Source => "ip_src",
    Destination => "ip_dst",
    Pair => "ip_pair",
    Transaction => "tx",
);

/// `xbits`: a bit kept per host, pair of hosts or transaction, set,
/// cleared, flipped or tested (Suricata 8, "Xbits Keyword").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Xbits {
    /// What is done with the bit.
    pub command: BitCommand,
    /// The bit's name.
    pub name: String,
    /// What the bit is kept for.
    pub track: XbitsTrack,
    /// After how many seconds the bit expires, where the rule says.
    pub expire: Option<u32>,
}

impl Xbits {
    /// The `xbits` value `text` writes: a command, a name, `track` and its
    /// holder, and an optional `expire` and its seconds, in this order.
    ///
    /// # Errors
    ///
    /// A part missing, unknown or extra; `track tx` with a command other
    /// than `set` or `isset`, or with `expire`; `isnotset` with `expire`.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let pieces = parts(text);
        let [command, bit, track, rest @ ..] = pieces.as_slice() else {
            return Err(Error::Malformed(format!(
                "{text:?}: xbits is a command, a name and a track, as \"set,name,track ip_src\""
            )));
        };
        let expire = match rest {
            [] => None,
            [expire] => Some(positive(keyed(expire, "expire")?, "expiry")?),
            _ => {
                return Err(Error::Malformed(format!(
                    "{text:?}: xbits has one part after its track at most, expire"
                )));
            }
        };
        let xbits = Self {
            command: BitCommand::read(command)?,
            name: name(bit)?,
            track: XbitsTrack::read(keyed(track, "track")?)?,
            expire,
        };
        xbits.checked()
    }

    /// The bit where its documented syntax holds its parts together.
    fn checked(self) -> Result<Self, Error> {
        match (self.command, self.track, self.expire) {
            (
                BitCommand::Unset | BitCommand::Toggle | BitCommand::IsNotSet,
                XbitsTrack::Transaction,
                _,
            ) => Err(Error::Malformed(format!(
                "\"{self}\": a transaction's bit is set or tested by isset alone"
            ))),
            (_, XbitsTrack::Transaction, Some(_)) => Err(Error::Malformed(format!(
                "\"{self}\": a transaction's bit has no expire"
            ))),
            (BitCommand::IsNotSet, _, Some(_)) => Err(Error::Malformed(format!(
                "\"{self}\": isnotset takes no expire"
            ))),
            _ => Ok(self),
        }
    }
}

impl fmt::Display for Xbits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (command, track) = (self.command.word(), self.track.word());
        write!(formatter, "{command},{},track {track}", self.name)?;
        match self.expire {
            Some(seconds) => write!(formatter, ",expire {seconds}"),
            None => Ok(()),
        }
    }
}

/// The value a `flowint` operation takes: a number or another variable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FlowintOperand {
    /// An unsigned 32-bit number.
    Number(u32),
    /// The value of the variable of this name.
    Variable(String),
}

impl FlowintOperand {
    /// The operand `text` writes: a number where it begins with a digit,
    /// a variable's name else.
    fn read(text: &str) -> Result<Self, Error> {
        if text.starts_with(|character: char| character.is_ascii_digit()) {
            decimal(text).map(Self::Number)
        } else {
            name(text).map(Self::Variable)
        }
    }
}

impl fmt::Display for FlowintOperand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(number) => write!(formatter, "{number}"),
            Self::Variable(variable) => formatter.write_str(variable),
        }
    }
}

/// What `flowint` does with its variable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FlowintOperation {
    /// `isset`: holds where the variable is set.
    IsSet,
    /// `notset`, also written `isnotset`: holds where it is not set.
    NotSet,
    /// `=`: sets the variable to the operand.
    Assign(FlowintOperand),
    /// `+`: adds the operand, capped at 4294967295.
    Add(FlowintOperand),
    /// `-`: subtracts the operand, floored at 0.
    Subtract(FlowintOperand),
    /// `==`, `!=`, `<`, `<=`, `>`, `>=`: holds where the variable stands in
    /// the relation to the operand.
    Compare(Relation, FlowintOperand),
}

impl FlowintOperation {
    /// The operation `operator` writes on `operand`.
    fn read(operator: &str, operand: &str) -> Result<Self, Error> {
        let operand = FlowintOperand::read(operand)?;
        Ok(match operator {
            "=" => Self::Assign(operand),
            "+" => Self::Add(operand),
            "-" => Self::Subtract(operand),
            _ => {
                let relation = Relation::read(operator, "==").ok_or_else(|| {
                    format!(
                        "{operator:?} is no operator of flowint: write =, +, -, ==, !=, <, <=, > \
                         or >="
                    )
                })?;
                Self::Compare(relation, operand)
            }
        })
    }
}

/// `flowint`: an unsigned 32-bit variable of the flow, set, changed or
/// compared (Suricata 8, "Flow Keywords").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Flowint {
    /// The variable's name.
    pub name: String,
    /// What is done with it.
    pub operation: FlowintOperation,
}

impl Flowint {
    /// The `flowint` value `text` writes: a name and `isset`, `notset` or
    /// `isnotset`; or a name, an operator and a number or a variable.
    ///
    /// # Errors
    ///
    /// Too few or too many parts, a name that is not one, an unknown
    /// operator, a number past 32 bits.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let pieces = parts(text);
        let (variable, operation) = match pieces.as_slice() {
            [variable, "isset"] => (variable, FlowintOperation::IsSet),
            [variable, "notset" | "isnotset"] => (variable, FlowintOperation::NotSet),
            [variable, operator, operand] => (variable, FlowintOperation::read(operator, operand)?),
            _ => {
                return Err(Error::Malformed(format!(
                    "{text:?}: flowint is a name and isset or notset, or a name, an operator and \
                     a value"
                )));
            }
        };
        Ok(Self {
            name: name(variable)?,
            operation,
        })
    }
}

impl fmt::Display for Flowint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = &self.name;
        match &self.operation {
            FlowintOperation::IsSet => write!(formatter, "{name},isset"),
            FlowintOperation::NotSet => write!(formatter, "{name},notset"),
            FlowintOperation::Assign(operand) => write!(formatter, "{name},=,{operand}"),
            FlowintOperation::Add(operand) => write!(formatter, "{name},+,{operand}"),
            FlowintOperation::Subtract(operand) => write!(formatter, "{name},-,{operand}"),
            FlowintOperation::Compare(relation, operand) => {
                write!(formatter, "{name},{},{operand}", relation.symbol("=="))
            }
        }
    }
}

/// Which side's bytes `stream_size` counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamSide {
    /// `server`: the server's.
    Server,
    /// `client`: the client's.
    Client,
    /// `both`: each side's.
    Both,
    /// `either`: one side's at least.
    Either,
}

words!(StreamSide, "side of stream_size",
    Server => "server",
    Client => "client",
    Both => "both",
    Either => "either",
);

/// `stream_size`: the bytes a side sent, by its sequence numbers,
/// compared with a number (Suricata 8, "Flow Keywords").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamSize {
    /// The side counted.
    pub side: StreamSide,
    /// How its bytes compare with the number.
    pub relation: Relation,
    /// The number of bytes.
    pub bytes: u32,
}

impl StreamSize {
    /// The `stream_size` value `text` writes: a side, an operator and a
    /// number, as `server,<,5`.
    ///
    /// # Errors
    ///
    /// Not three parts, an unknown side or operator, no decimal number.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        // The documentation is silent on the number's width; read as 32
        // bits, the width of the sequence numbers it is counted by.
        let pieces = parts(text);
        let [side, relation, bytes] = pieces.as_slice() else {
            return Err(Error::Malformed(format!(
                "{text:?}: stream_size is a side, an operator and a number, as \"server,<,5\""
            )));
        };
        Ok(Self {
            side: StreamSide::read(side)?,
            relation: Relation::read(relation, "=").ok_or_else(|| {
                format!("{relation:?} is no operator of stream_size: write =, !=, <, <=, > or >=")
            })?,
            bytes: decimal(bytes)?,
        })
    }
}

impl fmt::Display for StreamSize {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (side, relation) = (self.side.word(), self.relation.symbol("="));
        write!(formatter, "{side},{relation},{}", self.bytes)
    }
}

/// How `threshold` lets a rule's alerts through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThresholdMode {
    /// `threshold`: an alert at each count-th match.
    Threshold,
    /// `limit`: at most count alerts.
    Limit,
    /// `both`: one alert once count matches are reached.
    Both,
    /// `backoff`: alerts at count, then at count times the multiplier, and
    /// so on.
    Backoff,
}

words!(ThresholdMode, "type of threshold",
    Threshold => "threshold",
    Limit => "limit",
    Both => "both",
    Backoff => "backoff",
);

/// What `threshold` and `detection_filter` count matches by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Track {
    /// `by_src`: the source address.
    Source,
    /// `by_dst`: the destination address.
    Destination,
    /// `by_rule`: the rule.
    Rule,
    /// `by_both`: the pair of source and destination address.
    Both,
    /// `by_flow`: the flow.
    Flow,
}

words!(Track, "track",
    Source => "by_src",
    Destination => "by_dst",
    Rule => "by_rule",
    Both => "by_both",
    Flow => "by_flow",
);

/// What a threshold's count is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThresholdWindow {
    /// `seconds`: a period of this many seconds.
    Seconds(u32),
    /// `multiplier`: the next count is the last times this.
    Multiplier(u32),
}

/// `threshold`: how often a rule's matches become alerts (Suricata 8,
/// "Thresholding Keywords").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Threshold {
    /// How alerts are let through.
    pub mode: ThresholdMode,
    /// What matches are counted by.
    pub track: Track,
    /// The count of matches.
    pub count: u32,
    /// The period or the multiplier the count is measured against.
    pub window: ThresholdWindow,
}

/// The refusal of a part `threshold` does not have.
fn threshold_part(part: &str) -> Error {
    Error::Malformed(format!(
        "{part:?} is no part of threshold: write type, track, count, seconds or multiplier and \
         its value"
    ))
}

impl Threshold {
    /// The `threshold` value `text` writes: `type`, `track`, `count` and
    /// `seconds` or `multiplier`, each with its value, in any order.
    ///
    /// # Errors
    ///
    /// A part missing, unknown or given twice, `seconds` with `multiplier`,
    /// `backoff` with a track other than `by_flow` or with `seconds`, a
    /// multiplier with `threshold` or `limit`.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let (mut mode, mut track, mut count, mut window) = (None, None, None, None);
        for part in parts(text) {
            let Some((key, value)) = part.split_once(char::is_whitespace) else {
                return Err(threshold_part(part));
            };
            let value = value.trim();
            match key {
                "type" => place(&mut mode, ThresholdMode::read(value)?, part, "type")?,
                "track" => place(&mut track, Track::read(value)?, part, "track")?,
                "count" => place(&mut count, positive(value, "count")?, part, "count")?,
                "seconds" => {
                    let seconds = ThresholdWindow::Seconds(positive(value, "seconds")?);
                    place(&mut window, seconds, part, "seconds or multiplier")?;
                }
                "multiplier" => {
                    let multiplier = ThresholdWindow::Multiplier(positive(value, "multiplier")?);
                    place(&mut window, multiplier, part, "seconds or multiplier")?;
                }
                _ => return Err(threshold_part(part)),
            }
        }
        let threshold = Self {
            mode: mode.ok_or_else(|| missing("threshold", "type"))?,
            track: track.ok_or_else(|| missing("threshold", "track"))?,
            count: count.ok_or_else(|| missing("threshold", "count"))?,
            window: window.ok_or_else(|| missing("threshold", "seconds or multiplier"))?,
        };
        threshold.checked()
    }

    /// The threshold where its mode allows its track and window.
    fn checked(self) -> Result<Self, Error> {
        // The documentation writes `multiplier` in the syntax of `backoff`
        // and of `both`, and `seconds` in those of `threshold`, `limit` and
        // `both`; it is silent on the other pairs and on a multiplier of 1,
        // which never moves the next alert on; read as refused.
        match (self.mode, self.window) {
            (ThresholdMode::Backoff, _) if self.track != Track::Flow => {
                Err(Error::Malformed(format!(
                    "\"track {}\": type backoff is tracked by_flow alone",
                    self.track.word()
                )))
            }
            (ThresholdMode::Backoff, ThresholdWindow::Seconds(seconds)) => {
                Err(Error::Malformed(format!(
                    "\"seconds {seconds}\": type backoff counts by a multiplier, not in seconds"
                )))
            }
            (
                ThresholdMode::Threshold | ThresholdMode::Limit,
                ThresholdWindow::Multiplier(multiplier),
            ) => Err(Error::Malformed(format!(
                "\"multiplier {multiplier}\": type {} counts in seconds, a multiplier is of \
                     backoff and both",
                self.mode.word()
            ))),
            (_, ThresholdWindow::Multiplier(1)) => Err(Error::Malformed(
                "\"multiplier 1\": a multiplier below 2 never moves the next alert on".to_owned(),
            )),
            _ => Ok(self),
        }
    }
}

impl fmt::Display for Threshold {
    /// The parts in the documentation's order: type, track, count, window.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (mode, track) = (self.mode.word(), self.track.word());
        write!(formatter, "type {mode},track {track},count {}", self.count)?;
        match self.window {
            ThresholdWindow::Seconds(seconds) => write!(formatter, ",seconds {seconds}"),
            ThresholdWindow::Multiplier(multiplier) => {
                write!(formatter, ",multiplier {multiplier}")
            }
        }
    }
}

/// `detection_filter`: an alert at every match once count matches came
/// within the period (Suricata 8, "Thresholding Keywords").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DetectionFilter {
    /// What matches are counted by.
    pub track: Track,
    /// The count of matches before the first alert.
    pub count: u32,
    /// The period, in seconds.
    pub seconds: u32,
}

impl DetectionFilter {
    /// The `detection_filter` value `text` writes: `track`, `count` and
    /// `seconds`, each with its value, in this order.
    ///
    /// # Errors
    ///
    /// Not three parts, a part out of its place or unknown, a count or a
    /// period of 0.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        // The documentation is silent on these parts in another order than
        // its syntax's (it shows other orders for threshold alone); read as
        // refused.
        let pieces = parts(text);
        let [track, count, seconds] = pieces.as_slice() else {
            return Err(Error::Malformed(format!(
                "{text:?}: detection_filter is \"track <by_...>, count <N>, seconds <T>\", in this \
                 order"
            )));
        };
        Ok(Self {
            track: Track::read(keyed(track, "track")?)?,
            count: positive(keyed(count, "count")?, "count")?,
            seconds: positive(keyed(seconds, "seconds")?, "seconds")?,
        })
    }
}

impl fmt::Display for DetectionFilter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let track = self.track.word();
        write!(
            formatter,
            "track {track},count {},seconds {}",
            self.count, self.seconds
        )
    }
}

/// What `tag` tags packets of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagScope {
    /// `session`: the flow.
    Session,
    /// `host`: a host of the alert.
    Host,
}

words!(TagScope, "scope of tag", Session => "session", Host => "host");

/// What `tag`'s count counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagMetric {
    /// `packets`.
    Packets,
    /// `bytes`.
    Bytes,
    /// `seconds`.
    Seconds,
}

words!(TagMetric, "metric of tag", Packets => "packets", Bytes => "bytes", Seconds => "seconds");

/// Which host of the alert `tag` tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagDirection {
    /// `src`: the source address of the packet that alerted.
    Source,
    /// `dst`: its destination address.
    Destination,
}

words!(TagDirection, "direction of tag", Source => "src", Destination => "dst");

/// The packets `tag` tags where the rule gives no count: 256.
const TAG_PACKETS: u32 = 256;

/// `tag`: the packets after an alert tagged for logging (Suricata 8,
/// "Tag").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag {
    /// What is tagged.
    pub scope: TagScope,
    /// How many of the metric: 256 packets where the rule gives none.
    pub count: u32,
    /// What the count counts.
    pub metric: TagMetric,
    /// Which host is tagged, for the host scope alone: its destination
    /// where the rule gives no count; none where a count is given without
    /// a direction.
    pub direction: Option<TagDirection>,
}

impl Tag {
    /// The `tag` value `text` writes: a scope; then a count and a metric;
    /// then, for `host`, a direction.
    ///
    /// # Errors
    ///
    /// An unknown scope, metric or direction, a count of 0, a count without
    /// a metric, a direction for `session`.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let pieces = parts(text);
        match pieces.as_slice() {
            [scope] => TagScope::read(scope).map(Self::default_of),
            [scope, count, metric] => Self::given(scope, count, metric, None),
            [scope, count, metric, direction] => {
                Self::given(scope, count, metric, Some(*direction))
            }
            _ => Err(Error::Malformed(format!(
                "{text:?}: tag is a scope, then a count and a metric, then for host a direction"
            ))),
        }
    }

    /// The tag of `scope` where the rule gives no count.
    const fn default_of(scope: TagScope) -> Self {
        Self {
            scope,
            count: TAG_PACKETS,
            metric: TagMetric::Packets,
            direction: match scope {
                TagScope::Session => None,
                TagScope::Host => Some(TagDirection::Destination),
            },
        }
    }

    /// The tag of the parts given.
    fn given(
        scope: &str,
        count: &str,
        metric: &str,
        direction: Option<&str>,
    ) -> Result<Self, Error> {
        let scope = TagScope::read(scope)?;
        if let (TagScope::Session, Some(direction)) = (scope, direction) {
            return Err(Error::Malformed(format!(
                "{direction:?}: a direction is given for the host scope alone"
            )));
        }
        Ok(Self {
            scope,
            count: positive(count, "count")?,
            metric: TagMetric::read(metric)?,
            direction: direction.map(TagDirection::read).transpose()?,
        })
    }
}

impl fmt::Display for Tag {
    /// The scope alone where the rest is its default.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scope = self.scope.word();
        if *self == Self::default_of(self.scope) {
            return formatter.write_str(scope);
        }
        write!(formatter, "{scope},{},{}", self.count, self.metric.word())?;
        match self.direction {
            Some(direction) => write!(formatter, ",{}", direction.word()),
            None => Ok(()),
        }
    }
}

/// Which protocol of a flow `app-layer-protocol` compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppLayerMode {
    /// `direction`, the default: recognised in the current packet's
    /// direction.
    Direction,
    /// `to_server`: recognised in the direction to the server.
    ToServer,
    /// `to_client`: recognised in the direction to the client.
    ToClient,
    /// `either`: recognised in either direction.
    Either,
    /// `final`: the protocol Suricata chose for parsing.
    Final,
    /// `original`: the protocol before a change of protocol.
    Original,
}

words!(AppLayerMode, "mode of app-layer-protocol",
    Direction => "direction",
    ToServer => "to_server",
    ToClient => "to_client",
    Either => "either",
    Final => "final",
    Original => "original",
);

/// `app-layer-protocol`: the flow's detected application-layer protocol
/// (Suricata 8, "Generic App Layer Keywords").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppLayerProtocol {
    /// Whether the protocol is none of the list (and known).
    pub negated: bool,
    /// The protocols, any one of which holds, with the special `failed`
    /// and `unknown`.
    pub protocols: Vec<String>,
    /// Which of the flow's protocols is compared.
    pub mode: AppLayerMode,
    /// Whether a protocol matches itself alone, not its related ones.
    pub exact: bool,
}

impl AppLayerProtocol {
    /// The `app-layer-protocol` value `text` writes: an optional `!`,
    /// protocols joined by `|`, then a mode and `exact` in any order.
    ///
    /// # Errors
    ///
    /// A protocol that is not one or named twice, `unknown` negated, an
    /// unknown qualifier, a second mode, `exact` twice, `http` with
    /// `exact` (which never matches).
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let (list, qualifiers) = match text.split_once(',') {
            Some((list, qualifiers)) => (list.trim(), parts(qualifiers)),
            None => (text, Vec::new()),
        };
        let (negated, list) = match list.strip_prefix('!') {
            Some(list) => (true, list),
            None => (false, list),
        };
        // The documentation is silent on a protocol named twice in a list;
        // read as refused.
        let protocols = list
            .split('|')
            .map(protocol)
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(twice) = first_repeated(&protocols) {
            return Err(Error::Malformed(format!(
                "{twice:?} is named twice in {list:?}"
            )));
        }
        let named = |wanted: &str| protocols.iter().any(|named| named.as_str() == wanted);
        if negated && named("unknown") {
            return Err(Error::Malformed(format!(
                "{text:?}: unknown cannot be negated"
            )));
        }
        let (mode, exact) = Self::qualifiers(&qualifiers)?;
        if exact && named("http") {
            return Err(Error::Malformed(format!(
                "{text:?}: http with exact never matches, a flow is http1 or http2"
            )));
        }
        Ok(Self {
            negated,
            protocols,
            mode,
            exact,
        })
    }

    /// The mode and whether `exact` is given, of the qualifiers.
    fn qualifiers(qualifiers: &[&str]) -> Result<(AppLayerMode, bool), Error> {
        // The documentation is silent on `exact` twice; read as refused.
        let (mut mode, mut exact) = (None, false);
        for &qualifier in qualifiers {
            if qualifier == "exact" {
                if exact {
                    return Err(Error::Malformed(format!("{qualifier:?} is given twice")));
                }
                exact = true;
            } else {
                place(&mut mode, AppLayerMode::read(qualifier)?, qualifier, "mode")?;
            }
        }
        Ok((mode.unwrap_or(AppLayerMode::Direction), exact))
    }
}

impl fmt::Display for AppLayerProtocol {
    /// The default mode left out.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            formatter.write_str("!")?;
        }
        formatter.write_str(&self.protocols.join("|"))?;
        if self.mode != AppLayerMode::Direction {
            write!(formatter, ",{}", self.mode.word())?;
        }
        if self.exact {
            formatter.write_str(",exact")?;
        }
        Ok(())
    }
}

/// An event of protocol detection, named without a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolDetectionEvent {
    /// `applayer_mismatch_protocol_both_directions`: the two directions
    /// carry different protocols.
    MismatchProtocolBothDirections,
    /// `applayer_wrong_direction_first_data`: the first data came in the
    /// direction the protocol's parser does not allow first.
    WrongDirectionFirstData,
    /// `applayer_detect_protocol_only_one_direction`: detection succeeded
    /// in one direction alone.
    DetectProtocolOnlyOneDirection,
    /// `applayer_proto_detection_skipped`: detection was skipped by a bail
    /// out condition.
    DetectionSkipped,
}

words!(ProtocolDetectionEvent,
    "event of protocol detection (a parser's event is written <protocol>.<event>)",
    MismatchProtocolBothDirections => "applayer_mismatch_protocol_both_directions",
    WrongDirectionFirstData => "applayer_wrong_direction_first_data",
    DetectProtocolOnlyOneDirection => "applayer_detect_protocol_only_one_direction",
    DetectionSkipped => "applayer_proto_detection_skipped",
);

/// `app-layer-event`: an event of an application-layer parser or of
/// protocol detection (Suricata 8, "Generic App Layer Keywords").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AppLayerEvent {
    /// An event of protocol detection.
    ProtocolDetection(ProtocolDetectionEvent),
    /// An event of a protocol's parser, written `<protocol>.<event>`.
    Parser {
        /// The protocol, as `http`.
        protocol: String,
        /// The event, as `gzip_decompression_failed`.
        event: String,
    },
}

impl AppLayerEvent {
    /// The `app-layer-event` value `text` writes: `<protocol>.<event>`, or
    /// an event of protocol detection.
    ///
    /// # Errors
    ///
    /// A protocol or an event that is not one, a name without a protocol
    /// that is no event of protocol detection.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        // The documentation is silent on the characters of an event's name
        // and lists the events of protocol detection alone; read as lower
        // case ASCII letters, digits and `_`, and the four it lists.
        match text.split_once('.') {
            Some((written, event)) => {
                let allowed =
                    |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_';
                if event.is_empty() || !event.bytes().all(allowed) {
                    return Err(Error::Malformed(format!(
                        "{event:?} is no event: an event is written in lower case"
                    )));
                }
                Ok(Self::Parser {
                    protocol: protocol(written)?,
                    event: event.to_owned(),
                })
            }
            None => ProtocolDetectionEvent::read(text).map(Self::ProtocolDetection),
        }
    }
}

impl fmt::Display for AppLayerEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProtocolDetection(event) => formatter.write_str(event.word()),
            Self::Parser { protocol, event } => write!(formatter, "{protocol}.{event}"),
        }
    }
}

/// The TCP flags by their letters, in the documentation's order, with
/// their bits in the TCP header.
const FLAGS: [(char, u8); 8] = [
    ('F', 0x01),
    ('S', 0x02),
    ('R', 0x04),
    ('P', 0x08),
    ('A', 0x10),
    ('U', 0x20),
    ('C', 0x80),
    ('E', 0x40),
];

/// How `flags` compares the flags it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlagsMatch {
    /// No modifier: the flags set are these exactly.
    Exactly,
    /// `+`: these are set, others may be.
    AtLeast,
    /// `*`: any of these is set.
    AnyOf,
    /// `!`: none of these is set.
    NoneOf,
}

impl FlagsMatch {
    /// The modifier's sign, none for an exact match.
    const fn sign(self) -> &'static str {
        match self {
            Self::Exactly => "",
            Self::AtLeast => "+",
            Self::AnyOf => "*",
            Self::NoneOf => "!",
        }
    }
}

/// The set of flags `text` names, its letters each once; in a mask
/// `1` and `2` are read as `C` and `E`.
fn flag_set(text: &str, mask: bool) -> Result<u8, Error> {
    if text.is_empty() {
        return Err(Error::Malformed(format!("no flag is named in {text:?}")));
    }
    let mut set = 0;
    for letter in text.chars() {
        // The documentation's own examples write the mask `12` (as
        // `flags:S,12`) and say a mask leaves out the reserved bits, which
        // it writes `CE`; read as their older names, `1` for CWR and `2`
        // for ECE, in a mask alone.
        let bit = match letter {
            '1' if mask => Some(0x80),
            '2' if mask => Some(0x40),
            _ => FLAGS
                .iter()
                .find(|&&(flag, _)| flag == letter)
                .map(|&(_, bit)| bit),
        }
        .ok_or_else(|| {
            format!("{letter:?} in {text:?} is no TCP flag: write F, S, R, P, A, U, C or E")
        })?;
        if set & bit != 0 {
            return Err(Error::Malformed(format!("{text:?} names {letter:?} twice")));
        }
        set |= bit;
    }
    Ok(set)
}

/// The letters of the flags of `set`, in the documentation's order.
fn letters_of(set: u8) -> String {
    FLAGS
        .iter()
        .filter(|&&(_, bit)| set & bit != 0)
        .map(|&(letter, _)| letter)
        .collect()
}

/// `flags` and `tcp.flags`: the TCP flags of the packet (Suricata 8, "IP
/// Keywords", section `tcp.flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlags {
    /// How the flags tested are compared.
    pub matching: FlagsMatch,
    /// The flags tested, by their bits in the TCP header (FIN 0x01, SYN
    /// 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20, ECE 0x40, CWR 0x80);
    /// none for `0`, no flag set.
    pub tested: u8,
    /// The flags left out of the comparison, the mask after the comma.
    pub ignored: u8,
}

impl TcpFlags {
    /// The `flags` value `text` writes: an optional modifier `+`, `*` or
    /// `!`, the flags' letters or `0`, and an optional comma and mask.
    ///
    /// # Errors
    ///
    /// No flag, an unknown letter or one twice, `0` with a modifier or
    /// another letter, a flag both tested and ignored.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let (written, mask) = match text.split_once(',') {
            Some((written, mask)) => (written.trim(), Some(mask.trim())),
            None => (text, None),
        };
        let (matching, letters) = [FlagsMatch::AtLeast, FlagsMatch::AnyOf, FlagsMatch::NoneOf]
            .into_iter()
            .find_map(|matching| {
                written
                    .strip_prefix(matching.sign())
                    .map(|rest| (matching, rest))
            })
            .unwrap_or((FlagsMatch::Exactly, written));
        // The documentation is silent on `0` with a modifier or with other
        // flags; read as refused.
        let tested = match (letters, matching) {
            ("0", FlagsMatch::Exactly) => 0,
            ("0", _) => {
                return Err(Error::Malformed(format!(
                    "{written:?}: 0, no flag set, takes no modifier"
                )));
            }
            _ => flag_set(letters, false)?,
        };
        let ignored = match mask {
            Some(mask) => flag_set(mask, true)?,
            None => 0,
        };
        // The documentation is silent on a flag both tested and ignored;
        // read as refused.
        if tested & ignored != 0 {
            return Err(Error::Malformed(format!(
                "{text:?} both tests and ignores {:?}",
                letters_of(tested & ignored)
            )));
        }
        Ok(Self {
            matching,
            tested,
            ignored,
        })
    }
}

impl fmt::Display for TcpFlags {
    /// The letters in the documentation's order, `CE` for the mask `12`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.matching.sign())?;
        if self.tested == 0 {
            formatter.write_str("0")?;
        } else {
            formatter.write_str(&letters_of(self.tested))?;
        }
        if self.ignored != 0 {
            write!(formatter, ",{}", letters_of(self.ignored))?;
        }
        Ok(())
    }
}

/// The protocols `ip_proto` names, as its documentation's table writes
/// them, with their numbers.
const PROTOCOL_NAMES: [(&str, u8); 7] = [
    ("ICMP", 1),
    ("TCP", 6),
    ("UDP", 17),
    ("GRE", 47),
    ("ESP", 50),
    ("AH", 51),
    ("IPv6-ICMP", 58),
];

/// How `ip_proto` compares the packet's protocol with its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtocolMatch {
    /// No sign: the protocol is this one.
    Is,
    /// `!`: it is not.
    IsNot,
    /// `<`: its number is below.
    Below,
    /// `>`: its number is above.
    Above,
}

impl ProtocolMatch {
    /// The comparison's sign, none for `Is`.
    const fn sign(self) -> &'static str {
        match self {
            Self::Is => "",
            Self::IsNot => "!",
            Self::Below => "<",
            Self::Above => ">",
        }
    }
}

/// `ip_proto`: the protocol in the IP header (Suricata 8, "IP Keywords").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpProtocol {
    /// How the protocol is compared.
    pub matching: ProtocolMatch,
    /// The protocol's number, a name read as its number.
    pub number: u8,
}

impl IpProtocol {
    /// The `ip_proto` value `text` writes: an optional `!`, `<` or `>`,
    /// then a number or a name of the documentation's table.
    ///
    /// # Errors
    ///
    /// A number past 255, a name not in the table, a comparison that never
    /// holds (`<0`, `>255`).
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        // The documentation is silent on `!`, `<` and `>` before the
        // protocol; read as not, below and above it, as the rule language
        // writes them before the other header numbers. It names its table's
        // protocols alone and refers to IANA's list for the rest; read as
        // the table's names, written as it writes them, and any number.
        let (matching, written) = [
            ProtocolMatch::IsNot,
            ProtocolMatch::Below,
            ProtocolMatch::Above,
        ]
        .into_iter()
        .find_map(|matching| {
            text.strip_prefix(matching.sign())
                .map(|rest| (matching, rest))
        })
        .unwrap_or((ProtocolMatch::Is, text));
        let number = if written.starts_with(|character: char| character.is_ascii_digit()) {
            u8::try_from(decimal(written)?).map_err(|_| {
                format!("{written} is no IP protocol: a protocol's number is at most 255")
            })?
        } else {
            PROTOCOL_NAMES
                .iter()
                .find(|&&(name, _)| name == written)
                .map(|&(_, number)| number)
                .ok_or_else(|| {
                    format!(
                        "{written:?} is no IP protocol: write its number, or ICMP, TCP, UDP, GRE, \
                         ESP, AH or IPv6-ICMP"
                    )
                })?
        };
        match (matching, number) {
            (ProtocolMatch::Below, 0) | (ProtocolMatch::Above, u8::MAX) => {
                Err(Error::Malformed(format!("{text:?} never holds")))
            }
            _ => Ok(Self { matching, number }),
        }
    }
}

impl fmt::Display for IpProtocol {
    /// The number, a name written as its number.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}{}", self.matching.sign(), self.number)
    }
}

/// `target`: which side of an alert is the target of the attack (Suricata
/// 8, "Meta Keywords").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// `src_ip`: the source address.
    Source,
    /// `dest_ip`: the destination address.
    Destination,
}

words!(Target, "target", Source => "src_ip", Destination => "dest_ip");

impl Target {
    /// The `target` value `text` writes: `src_ip` or `dest_ip`.
    ///
    /// # Errors
    ///
    /// Another word.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        <Self as Words>::read(text)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{Debug, Display};

    use super::{
        AppLayerEvent, AppLayerMode, AppLayerProtocol, BitCommand, DetectionFilter, Establishment,
        FlagsMatch, Flow, FlowDirection, Flowbits, Flowint, FlowintOperand, FlowintOperation,
        FragmentReassembly, IpProtocol, ProtocolDetectionEvent, ProtocolMatch, Relation,
        StreamReassembly, StreamSide, StreamSize, Tag, TagDirection, TagMetric, TagScope, Target,
        TcpFlags, Threshold, ThresholdMode, ThresholdWindow, Track, Xbits, XbitsTrack,
    };
    use crate::refusal::Error;

    /// Reads each text into its wanted value, and the value's canonical
    /// spelling back into itself.
    fn reads<T: Debug + Display + PartialEq>(
        read: fn(&str) -> Result<T, Error>,
        cases: impl IntoIterator<Item = (&'static str, T)>,
    ) {
        for (text, wanted) in cases {
            assert_eq!(read(text).as_ref(), Ok(&wanted), "{text}");
            assert_eq!(read(&wanted.to_string()), Ok(wanted), "{text}");
        }
    }

    /// Refuses each text with a reason that quotes the part named.
    fn refuses<T: Debug>(read: fn(&str) -> Result<T, Error>, cases: &[(&str, &str)]) {
        for &(text, part) in cases {
            let error = read(text).expect_err(text);
            let why = error.why();
            assert!(why.contains(part), "{text}: {why}");
        }
    }

    /// Writes each text's value in its canonical spelling.
    fn spells<T: Debug + Display>(read: fn(&str) -> Result<T, Error>, cases: &[(&str, &str)]) {
        for &(text, canonical) in cases {
            assert_eq!(read(text).expect(text).to_string(), canonical, "{text}");
        }
    }

    /// The flow of the four groups' options.
    fn flow(
        establishment: Option<Establishment>,
        direction: Option<FlowDirection>,
        stream: Option<StreamReassembly>,
        fragments: Option<FragmentReassembly>,
    ) -> Flow {
        Flow {
            establishment,
            direction,
            stream,
            fragments,
        }
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every option of flow and ET Open's forms read, synonyms into one
    /// form (Suricata 8, "Flow Keywords").
    #[test]
    fn every_flow_option_reads_into_its_group() {
        let established = Some(Establishment::Established);
        let (server, client) = (Some(FlowDirection::ToServer), Some(FlowDirection::ToClient));
        reads(
            Flow::read,
            [
                (
                    "established,to_server",
                    flow(established, server, None, None),
                ),
                (
                    "established, to_client",
                    flow(established, client, None, None),
                ),
                (
                    "from_server,established",
                    flow(established, client, None, None),
                ),
                ("from_client", flow(None, server, None, None)),
                (
                    "stateless,to_server",
                    flow(Some(Establishment::Stateless), server, None, None),
                ),
                (
                    "not_established",
                    flow(Some(Establishment::NotEstablished), None, None, None),
                ),
                (
                    "established,to_server, only_stream",
                    flow(
                        established,
                        server,
                        Some(StreamReassembly::Reassembled),
                        None,
                    ),
                ),
                (
                    "established,to_client,no_stream",
                    flow(
                        established,
                        client,
                        Some(StreamReassembly::NotReassembled),
                        None,
                    ),
                ),
                (
                    "to_server, not_established, no_frag",
                    flow(
                        Some(Establishment::NotEstablished),
                        server,
                        None,
                        Some(FragmentReassembly::NotReassembled),
                    ),
                ),
                (
                    "only_frag",
                    flow(None, None, None, Some(FragmentReassembly::Reassembled)),
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-8. Technique: partition. Oracle: relation.
    /// A flow is written in one order with one word per synonym (Suricata
    /// 8, "Flow Keywords").
    #[test]
    fn a_flow_is_written_in_one_order_and_spelling() {
        spells(
            Flow::read,
            &[
                ("from_server,established", "established,to_client"),
                (
                    "no_frag, only_stream, from_client, stateless",
                    "stateless,to_server,only_stream,no_frag",
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// Two options of one group, or an unknown one, refuse the flow
    /// (Suricata 8, "Flow Keywords").
    #[test]
    fn a_flow_with_two_options_of_a_group_is_refused() {
        refuses(
            Flow::read,
            &[
                ("", "\"\" is no option"),
                ("establish", "establish"),
                ("to_server,to_client", "\"to_client\" is a second direction"),
                ("to_server,from_client", "\"from_client\""),
                (
                    "established,not_established",
                    "\"not_established\" is a second state",
                ),
                ("established,stateless", "\"stateless\""),
                ("stateless,stateless", "second state"),
                (
                    "only_stream,no_stream",
                    "\"no_stream\" is a second stream option",
                ),
                (
                    "only_frag,no_frag",
                    "\"no_frag\" is a second fragment option",
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every command of flowbits reads, with ET Open's forms and the OR of
    /// isset (Suricata 8, "Flow Keywords").
    #[test]
    fn every_flowbits_command_reads() {
        let command = |command: BitCommand, names: &[&str]| Flowbits::Command {
            command,
            names: names.iter().copied().map(str::to_owned).collect(),
        };
        reads(
            Flowbits::read,
            [
                ("noalert", Flowbits::NoAlert),
                ("set,ET.TorIP", command(BitCommand::Set, &["ET.TorIP"])),
                (
                    "set, mystic_stealer_conn_init",
                    command(BitCommand::Set, &["mystic_stealer_conn_init"]),
                ),
                (
                    "isset,ET.CVE-2025-34028",
                    command(BitCommand::IsSet, &["ET.CVE-2025-34028"]),
                ),
                (
                    "isset,user1|user2",
                    command(BitCommand::IsSet, &["user1", "user2"]),
                ),
                (
                    "isnotset,ET.http.javaclient",
                    command(BitCommand::IsNotSet, &["ET.http.javaclient"]),
                ),
                ("unset,a", command(BitCommand::Unset, &["a"])),
                ("toggle,a", command(BitCommand::Toggle, &["a"])),
            ],
        );
        assert!(Flowbits::NoAlert.is_noalert());
        assert!(!command(BitCommand::IsSet, &["a"]).is_noalert());
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// An unknown command, a name that is not one or a list where the
    /// documentation has none refuses flowbits (Suricata 8, "Flow Keywords").
    #[test]
    fn a_flowbits_outside_its_syntax_is_refused() {
        refuses(
            Flowbits::read,
            &[
                ("set", "\"set\": flowbits is noalert"),
                ("sett,a", "\"sett\" is no command"),
                ("noalert,a", "\"noalert\" is no command"),
                ("isset,a&b", "& is not documented"),
                ("set,a|b", "only isset"),
                ("isnotset,a|b", "only isset"),
                ("isset,a|a", "\"a\" is named twice"),
                ("set,a b", "\"a b\" is no name"),
                ("set,", "\"\" is no name"),
                ("isset,a|", "\"\" is no name"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every command and track of xbits reads, with and without expire, in
    /// ET Open's spacings (Suricata 8, "Xbits Keyword").
    #[test]
    fn every_xbits_form_reads() {
        let xbits = |command, name: &str, track, expire| Xbits {
            command,
            name: name.to_owned(),
            track,
            expire,
        };
        reads(
            Xbits::read,
            [
                (
                    "isset,ET.PackClient_RAT, track ip_pair",
                    xbits(
                        BitCommand::IsSet,
                        "ET.PackClient_RAT",
                        XbitsTrack::Pair,
                        None,
                    ),
                ),
                (
                    "set,ET.infostealer.pattern.1,track ip_src,expire 15",
                    xbits(
                        BitCommand::Set,
                        "ET.infostealer.pattern.1",
                        XbitsTrack::Source,
                        Some(15),
                    ),
                ),
                (
                    "isset, ET.PROPFIND,track ip_dst",
                    xbits(
                        BitCommand::IsSet,
                        "ET.PROPFIND",
                        XbitsTrack::Destination,
                        None,
                    ),
                ),
                (
                    "set, ET.PROPFIND, track ip_src, expire 360",
                    xbits(
                        BitCommand::Set,
                        "ET.PROPFIND",
                        XbitsTrack::Source,
                        Some(360),
                    ),
                ),
                (
                    "unset,ET.2021.42321.1,track ip_src,expire 30",
                    xbits(
                        BitCommand::Unset,
                        "ET.2021.42321.1",
                        XbitsTrack::Source,
                        Some(30),
                    ),
                ),
                (
                    "toggle,a,track ip_pair",
                    xbits(BitCommand::Toggle, "a", XbitsTrack::Pair, None),
                ),
                (
                    "isnotset,a,track ip_src",
                    xbits(BitCommand::IsNotSet, "a", XbitsTrack::Source, None),
                ),
                (
                    "set,a,track tx",
                    xbits(BitCommand::Set, "a", XbitsTrack::Transaction, None),
                ),
                (
                    "isset,a,track tx",
                    xbits(BitCommand::IsSet, "a", XbitsTrack::Transaction, None),
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: specification.
    /// A part missing, unknown or extra, and the commands and expiries the
    /// syntax of a track does not hold, refuse xbits (Suricata 8, "Xbits
    /// Keyword").
    #[test]
    fn an_xbits_outside_its_syntax_is_refused() {
        refuses(
            Xbits::read,
            &[
                ("set,a", "\"set,a\": xbits is"),
                ("set,a,track ip_src,expire 5,x", "one part after its track"),
                (
                    "set,a,track ip_src,expires 5",
                    "\"expires 5\" is not expire",
                ),
                ("set,a,track ip_src,expire 0", "is 0"),
                ("set,a,track host", "\"host\" is no track of xbits"),
                ("set,a,trackip_src", "\"trackip_src\" is not track"),
                ("noalert,a,track ip_src", "\"noalert\" is no command"),
                ("set,a|b,track ip_src", "\"a|b\" is no name"),
                ("unset,a,track tx", "isset alone"),
                ("toggle,a,track tx", "isset alone"),
                ("set,a,track tx,expire 5", "has no expire"),
                (
                    "isnotset,a,track ip_src,expire 5",
                    "isnotset takes no expire",
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every operation and comparison of flowint reads, with a number or a
    /// variable, isnotset as notset (Suricata 8, "Flow Keywords").
    #[test]
    fn every_flowint_operation_reads() {
        let flowint = |name: &str, operation| Flowint {
            name: name.to_owned(),
            operation,
        };
        let one = || FlowintOperand::Number(1);
        reads(
            Flowint::read,
            [
                (
                    "ET.infostealer.dll.download, +, 1",
                    flowint("ET.infostealer.dll.download", FlowintOperation::Add(one())),
                ),
                (
                    "http.anomaly.count,+,1",
                    flowint("http.anomaly.count", FlowintOperation::Add(one())),
                ),
                (
                    "usernamecount, -, 1",
                    flowint("usernamecount", FlowintOperation::Subtract(one())),
                ),
                (
                    "loginfail, =, 1",
                    flowint("loginfail", FlowintOperation::Assign(one())),
                ),
                (
                    "loginfail, isset",
                    flowint("loginfail", FlowintOperation::IsSet),
                ),
                (
                    "loginfail, notset",
                    flowint("loginfail", FlowintOperation::NotSet),
                ),
                (
                    "loginfail,isnotset",
                    flowint("loginfail", FlowintOperation::NotSet),
                ),
                (
                    "usernamecount, >, 5",
                    flowint(
                        "usernamecount",
                        FlowintOperation::Compare(Relation::Greater, FlowintOperand::Number(5)),
                    ),
                ),
                (
                    "cntpackets, ==, maxvar",
                    flowint(
                        "cntpackets",
                        FlowintOperation::Compare(
                            Relation::Equal,
                            FlowintOperand::Variable("maxvar".to_owned()),
                        ),
                    ),
                ),
                (
                    "x,!=,1",
                    flowint("x", FlowintOperation::Compare(Relation::NotEqual, one())),
                ),
                (
                    "x,<,1",
                    flowint("x", FlowintOperation::Compare(Relation::Less, one())),
                ),
                (
                    "x,<=,1",
                    flowint("x", FlowintOperation::Compare(Relation::LessOrEqual, one())),
                ),
                (
                    "x,>=,4294967295",
                    flowint(
                        "x",
                        FlowintOperation::Compare(
                            Relation::GreaterOrEqual,
                            FlowintOperand::Number(u32::MAX),
                        ),
                    ),
                ),
            ],
        );
        spells(
            Flowint::read,
            &[
                ("loginfail,isnotset", "loginfail,notset"),
                ("myvar, ==, 3", "myvar,==,3"),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// Too few or too many parts, an unknown operator, a name or a number
    /// that is none refuse flowint (Suricata 8, "Flow Keywords").
    #[test]
    fn a_flowint_outside_its_syntax_is_refused() {
        refuses(
            Flowint::read,
            &[
                ("x", "\"x\": flowint is"),
                ("x,+", "\"x,+\": flowint is"),
                ("x,+,1,2", "flowint is"),
                ("x,=>,1", "\"=>\" is no operator"),
                ("x,isset,1", "\"isset\" is no operator"),
                ("x,+,1a", "\"1a\" is no number"),
                ("x,+,4294967296", "4294967296 is wider than 32 bits"),
                ("x y,isset", "\"x y\" is no name"),
                ("x,+,a b", "\"a b\" is no name"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every side and operator of `stream_size` reads, in ET Open's spacings
    /// (Suricata 8, "Flow Keywords").
    #[test]
    fn every_stream_size_form_reads() {
        let size = |side, relation, bytes| StreamSize {
            side,
            relation,
            bytes,
        };
        reads(
            StreamSize::read,
            [
                ("server,<,5", size(StreamSide::Server, Relation::Less, 5)),
                ("server, =, 1", size(StreamSide::Server, Relation::Equal, 1)),
                ("server,=, 1", size(StreamSide::Server, Relation::Equal, 1)),
                (
                    "client, <, 5000",
                    size(StreamSide::Client, Relation::Less, 5000),
                ),
                (
                    "client,>,200",
                    size(StreamSide::Client, Relation::Greater, 200),
                ),
                (
                    "both, >, 5000",
                    size(StreamSide::Both, Relation::Greater, 5000),
                ),
                (
                    "either,!=,1",
                    size(StreamSide::Either, Relation::NotEqual, 1),
                ),
                (
                    "server,<=,0",
                    size(StreamSide::Server, Relation::LessOrEqual, 0),
                ),
                (
                    "client,>=,4294967295",
                    size(StreamSide::Client, Relation::GreaterOrEqual, u32::MAX),
                ),
            ],
        );
        spells(StreamSize::read, &[("client, =, 4", "client,=,4")]);
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// Not three parts, an unknown side or operator, or no decimal number
    /// refuse `stream_size` (Suricata 8, "Flow Keywords").
    #[test]
    fn a_stream_size_outside_its_syntax_is_refused() {
        refuses(
            StreamSize::read,
            &[
                ("server,<", "\"server,<\": stream_size is"),
                ("all,<,5", "\"all\" is no side of stream_size"),
                ("server,==,5", "\"==\" is no operator of stream_size"),
                ("server,<,5kb", "\"5kb\" is no number"),
                ("server,<,-5", "\"-5\" is no number"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: combinatorial. Oracle: specification.
    /// Every mode and track of threshold reads, its parts in ET Open's many
    /// orders and spacings (Suricata 8, "Thresholding Keywords").
    #[test]
    fn every_threshold_form_reads_in_any_order() {
        let threshold = |mode, track, count, window| Threshold {
            mode,
            track,
            count,
            window,
        };
        let seconds = ThresholdWindow::Seconds;
        reads(
            Threshold::read,
            [
                (
                    "type limit, track by_src, seconds 60, count 1",
                    threshold(ThresholdMode::Limit, Track::Source, 1, seconds(60)),
                ),
                (
                    "type limit,count 1,seconds 300,track by_src",
                    threshold(ThresholdMode::Limit, Track::Source, 1, seconds(300)),
                ),
                (
                    "type both, count 1, seconds 600, track by_src",
                    threshold(ThresholdMode::Both, Track::Source, 1, seconds(600)),
                ),
                (
                    "type both, track  by_src, count 5, seconds 90",
                    threshold(ThresholdMode::Both, Track::Source, 5, seconds(90)),
                ),
                (
                    "seconds 60, count 10, track by_dst, type threshold",
                    threshold(
                        ThresholdMode::Threshold,
                        Track::Destination,
                        10,
                        seconds(60),
                    ),
                ),
                (
                    "type limit, track by_both, count 1, seconds 60",
                    threshold(ThresholdMode::Limit, Track::Both, 1, seconds(60)),
                ),
                (
                    "type threshold, track by_rule, count 1, seconds 1",
                    threshold(ThresholdMode::Threshold, Track::Rule, 1, seconds(1)),
                ),
                (
                    "type backoff, track by_flow, count 1, multiplier 10",
                    threshold(
                        ThresholdMode::Backoff,
                        Track::Flow,
                        1,
                        ThresholdWindow::Multiplier(10),
                    ),
                ),
                (
                    "type both, track by_flow, count 5, multiplier 5",
                    threshold(
                        ThresholdMode::Both,
                        Track::Flow,
                        5,
                        ThresholdWindow::Multiplier(5),
                    ),
                ),
            ],
        );
        spells(
            Threshold::read,
            &[(
                "type limit,seconds 300,count 1,track by_src",
                "type limit,track by_src,count 1,seconds 300",
            )],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: specification.
    /// A part missing, unknown or twice, and a mode with a track or window
    /// its syntax does not hold, refuse threshold (Suricata 8,
    /// "Thresholding Keywords").
    #[test]
    fn a_threshold_missing_or_repeating_a_part_is_refused() {
        refuses(
            Threshold::read,
            &[
                ("track by_src, count 1, seconds 60", "threshold has no type"),
                ("type limit, count 1, seconds 60", "threshold has no track"),
                (
                    "type limit, track by_src, seconds 60",
                    "threshold has no count",
                ),
                (
                    "type limit, track by_src, count 1",
                    "threshold has no seconds or multiplier",
                ),
                (
                    "type limit, type both, track by_src, count 1, seconds 60",
                    "\"type both\" is a second type",
                ),
                (
                    "type limit,track by_src,track by_dst,count 1,seconds 60",
                    "\"track by_dst\" is a second",
                ),
                (
                    "type limit,track by_src,count 1,count 2,seconds 60",
                    "\"count 2\" is a second",
                ),
                (
                    "type both,track by_src,count 1,seconds 60,multiplier 2",
                    "\"multiplier 2\" is a second",
                ),
                (
                    "type limit,track by_src,count 1,seconds 60,expire 5",
                    "\"expire 5\" is no part",
                ),
                (
                    "type limit,track by_src,count1,seconds 60",
                    "\"count1\" is no part",
                ),
                (
                    "type maximum,track by_src,count 1,seconds 60",
                    "\"maximum\" is no type",
                ),
                (
                    "type limit,track by_host,count 1,seconds 60",
                    "\"by_host\" is no track",
                ),
                ("type limit,track by_src,count 0,seconds 60", "is 0"),
                (
                    "type limit,track by_src,count 1,seconds x",
                    "\"x\" is no number",
                ),
                (
                    "type backoff,track by_src,count 1,multiplier 10",
                    "\"track by_src\": type backoff",
                ),
                (
                    "type backoff,track by_flow,count 1,seconds 10",
                    "\"seconds 10\": type backoff",
                ),
                (
                    "type limit,track by_src,count 1,multiplier 10",
                    "\"multiplier 10\": type limit",
                ),
                (
                    "type backoff,track by_flow,count 1,multiplier 1",
                    "\"multiplier 1\"",
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every track of `detection_filter` reads, in ET Open's spacings
    /// (Suricata 8, "Thresholding Keywords").
    #[test]
    fn every_detection_filter_form_reads() {
        let filter = |track, count, seconds| DetectionFilter {
            track,
            count,
            seconds,
        };
        reads(
            DetectionFilter::read,
            [
                (
                    "track by_src,count 15,seconds 2",
                    filter(Track::Source, 15, 2),
                ),
                (
                    "track by_src, count 4, seconds 1",
                    filter(Track::Source, 4, 1),
                ),
                (
                    "track by_dst, count 4, seconds 20",
                    filter(Track::Destination, 4, 20),
                ),
                ("track by_flow,count 1,seconds 1", filter(Track::Flow, 1, 1)),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// A part missing, out of its place, unknown or 0 refuses
    /// `detection_filter` (Suricata 8, "Thresholding Keywords").
    #[test]
    fn a_detection_filter_outside_its_syntax_is_refused() {
        refuses(
            DetectionFilter::read,
            &[
                ("track by_src,count 15", "detection_filter is"),
                (
                    "count 15,track by_src,seconds 2",
                    "\"count 15\" is not track",
                ),
                (
                    "track by_src,seconds 2,count 15",
                    "\"seconds 2\" is not count",
                ),
                ("track by_src,count 15,seconds 0", "is 0"),
                ("track by_any,count 1,seconds 1", "\"by_any\" is no track"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every documented form of tag reads, the defaults filled in
    /// (Suricata 8, "Tag").
    #[test]
    fn every_tag_form_reads_with_its_defaults() {
        let tag = |scope, count, metric, direction| Tag {
            scope,
            count,
            metric,
            direction,
        };
        reads(
            Tag::read,
            [
                (
                    "session",
                    tag(TagScope::Session, 256, TagMetric::Packets, None),
                ),
                (
                    "host",
                    tag(
                        TagScope::Host,
                        256,
                        TagMetric::Packets,
                        Some(TagDirection::Destination),
                    ),
                ),
                (
                    "session,5,packets",
                    tag(TagScope::Session, 5, TagMetric::Packets, None),
                ),
                (
                    "session,300,seconds",
                    tag(TagScope::Session, 300, TagMetric::Seconds, None),
                ),
                (
                    "host,100,packets,src",
                    tag(
                        TagScope::Host,
                        100,
                        TagMetric::Packets,
                        Some(TagDirection::Source),
                    ),
                ),
                (
                    "host, 3600, seconds, dst",
                    tag(
                        TagScope::Host,
                        3600,
                        TagMetric::Seconds,
                        Some(TagDirection::Destination),
                    ),
                ),
                (
                    "host,10,bytes",
                    tag(TagScope::Host, 10, TagMetric::Bytes, None),
                ),
            ],
        );
        spells(
            Tag::read,
            &[
                ("session,256,packets", "session"),
                ("host,256,packets,dst", "host"),
                ("host,256,packets", "host,256,packets"),
                ("host,256,packets,src", "host,256,packets,src"),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// An unknown scope, metric or direction, a count alone or of 0, and a
    /// direction of a session refuse tag (Suricata 8, "Tag").
    #[test]
    fn a_tag_outside_its_syntax_is_refused() {
        refuses(
            Tag::read,
            &[
                ("flow", "\"flow\" is no scope"),
                ("session,5", "\"session,5\": tag is"),
                ("host,5,packets,src,x", "tag is"),
                (
                    "session,5,packets,src",
                    "\"src\": a direction is given for the host scope alone",
                ),
                ("host,5,frames", "\"frames\" is no metric"),
                ("host,0,packets", "is 0"),
                ("host,5,packets,both", "\"both\" is no direction"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every documented form of app-layer-protocol and ET Open's read, the
    /// default mode left out when written (Suricata 8, "Generic App Layer
    /// Keywords").
    #[test]
    fn every_app_layer_protocol_form_reads() {
        let protocol = |negated, protocols: &[&str], mode, exact| AppLayerProtocol {
            negated,
            protocols: protocols.iter().copied().map(str::to_owned).collect(),
            mode,
            exact,
        };
        let direction = AppLayerMode::Direction;
        reads(
            AppLayerProtocol::read,
            [
                ("!tls", protocol(true, &["tls"], direction, false)),
                ("telnet", protocol(false, &["telnet"], direction, false)),
                ("failed", protocol(false, &["failed"], direction, false)),
                (
                    "!http,final",
                    protocol(true, &["http"], AppLayerMode::Final, false),
                ),
                (
                    "http,to_server",
                    protocol(false, &["http"], AppLayerMode::ToServer, false),
                ),
                (
                    "tls,to_client",
                    protocol(false, &["tls"], AppLayerMode::ToClient, false),
                ),
                (
                    "http1,original",
                    protocol(false, &["http1"], AppLayerMode::Original, false),
                ),
                (
                    "unknown|tls|http",
                    protocol(false, &["unknown", "tls", "http"], direction, false),
                ),
                (
                    "!tls|http",
                    protocol(true, &["tls", "http"], direction, false),
                ),
                (
                    "tls|http,either",
                    protocol(false, &["tls", "http"], AppLayerMode::Either, false),
                ),
                ("dns,exact", protocol(false, &["dns"], direction, true)),
                (
                    "tls|dns, exact, either",
                    protocol(false, &["tls", "dns"], AppLayerMode::Either, true),
                ),
                (
                    "bittorrent-dht",
                    protocol(false, &["bittorrent-dht"], direction, false),
                ),
            ],
        );
        spells(
            AppLayerProtocol::read,
            &[
                ("dns,direction", "dns"),
                ("dns,exact,either", "dns,either,exact"),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// unknown negated, http with exact, a second mode and what is no
    /// protocol refuse app-layer-protocol (Suricata 8, "Generic App Layer
    /// Keywords").
    #[test]
    fn an_app_layer_protocol_the_documentation_rejects_is_refused() {
        refuses(
            AppLayerProtocol::read,
            &[
                ("!unknown", "unknown cannot be negated"),
                ("!unknown|tls", "unknown cannot be negated"),
                ("http,exact", "http with exact never matches"),
                ("tls,final,either", "\"either\" is a second mode"),
                ("tls,exact,exact", "\"exact\" is given twice"),
                ("tls,sideways", "\"sideways\" is no mode"),
                ("tls|tls", "\"tls\" is named twice"),
                ("TLS", "\"TLS\" is no protocol"),
                ("", "\"\" is no protocol"),
                ("tls|", "\"\" is no protocol"),
                ("! tls", "\" tls\" is no protocol"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// A parser's event and every event of protocol detection read
    /// (Suricata 8, "Generic App Layer Keywords").
    #[test]
    fn every_app_layer_event_form_reads() {
        let parser = |protocol: &str, event: &str| AppLayerEvent::Parser {
            protocol: protocol.to_owned(),
            event: event.to_owned(),
        };
        let detection = AppLayerEvent::ProtocolDetection;
        reads(
            AppLayerEvent::read,
            [
                (
                    "http.invalid_request_chunk_len",
                    parser("http", "invalid_request_chunk_len"),
                ),
                (
                    "http.request_auth_unrecognized",
                    parser("http", "request_auth_unrecognized"),
                ),
                (
                    "http.invalid_transfer_encoding_value_in_request",
                    parser("http", "invalid_transfer_encoding_value_in_request"),
                ),
                (
                    "http2.gzip_decompression_failed",
                    parser("http2", "gzip_decompression_failed"),
                ),
                (
                    "applayer_mismatch_protocol_both_directions",
                    detection(ProtocolDetectionEvent::MismatchProtocolBothDirections),
                ),
                (
                    "applayer_wrong_direction_first_data",
                    detection(ProtocolDetectionEvent::WrongDirectionFirstData),
                ),
                (
                    "applayer_detect_protocol_only_one_direction",
                    detection(ProtocolDetectionEvent::DetectProtocolOnlyOneDirection),
                ),
                (
                    "applayer_proto_detection_skipped",
                    detection(ProtocolDetectionEvent::DetectionSkipped),
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// A name without a protocol that is no event of protocol detection,
    /// and a protocol or an event that is none, refuse app-layer-event
    /// (Suricata 8, "Generic App Layer Keywords").
    #[test]
    fn an_app_layer_event_outside_its_syntax_is_refused() {
        refuses(
            AppLayerEvent::read,
            &[
                (
                    "applayer_unknown",
                    "\"applayer_unknown\" is no event of protocol detection",
                ),
                ("HTTP.gzip", "\"HTTP\" is no protocol"),
                ("http.Gzip", "\"Gzip\" is no event"),
                ("http.", "\"\" is no event"),
                ("http.a.b", "\"a.b\" is no event"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: syntax. Oracle: specification.
    /// Every modifier, the flags' letters, 0 and the mask read, the mask
    /// 12 as CE (Suricata 8, "IP Keywords", section tcp.flags).
    #[test]
    fn every_tcp_flags_form_reads() {
        let flags = |matching, tested, ignored| TcpFlags {
            matching,
            tested,
            ignored,
        };
        let exactly = FlagsMatch::Exactly;
        reads(
            TcpFlags::read,
            [
                ("S,12", flags(exactly, 0x02, 0xc0)),
                ("S", flags(exactly, 0x02, 0)),
                ("PA", flags(exactly, 0x18, 0)),
                ("SA", flags(exactly, 0x12, 0)),
                ("AP,12", flags(exactly, 0x18, 0xc0)),
                ("FPU,CE", flags(exactly, 0x29, 0xc0)),
                ("0", flags(exactly, 0, 0)),
                ("0,CE", flags(exactly, 0, 0xc0)),
                ("SRCE", flags(exactly, 0xc6, 0)),
                ("+S", flags(FlagsMatch::AtLeast, 0x02, 0)),
                ("*SA", flags(FlagsMatch::AnyOf, 0x12, 0)),
                ("!R", flags(FlagsMatch::NoneOf, 0x04, 0)),
                ("S, 2", flags(exactly, 0x02, 0x40)),
            ],
        );
        spells(
            TcpFlags::read,
            &[
                ("S,12", "S,CE"),
                ("AP,12", "PA,CE"),
                ("EC", "CE"),
                ("S, 21", "S,CE"),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: syntax. Oracle: specification.
    /// No flag, an unknown letter or one twice, 0 with a modifier or a
    /// letter, and a flag tested and ignored refuse flags (Suricata 8, "IP
    /// Keywords", section tcp.flags).
    #[test]
    fn a_tcp_flags_outside_its_syntax_is_refused() {
        refuses(
            TcpFlags::read,
            &[
                ("", "no flag is named"),
                ("+", "no flag is named"),
                ("S,", "no flag is named"),
                ("SS", "names 'S' twice"),
                ("X", "'X' in \"X\" is no TCP flag"),
                ("s", "'s' in \"s\" is no TCP flag"),
                ("+0", "\"+0\": 0, no flag set, takes no modifier"),
                ("0S", "'0' in \"0S\" is no TCP flag"),
                ("1", "'1' in \"1\" is no TCP flag"),
                ("S,0", "'0' in \"0\" is no TCP flag"),
                ("S,1C", "names 'C' twice"),
                ("SC,12", "both tests and ignores \"C\""),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: boundary. Oracle: specification.
    /// A number, a name of the documentation's table and the comparisons
    /// read, a name written as its number (Suricata 8, "IP Keywords").
    #[test]
    fn every_ip_protocol_form_reads() {
        let protocol = |matching, number| IpProtocol { matching, number };
        reads(
            IpProtocol::read,
            [
                ("41", protocol(ProtocolMatch::Is, 41)),
                ("132", protocol(ProtocolMatch::Is, 132)),
                ("0", protocol(ProtocolMatch::Is, 0)),
                ("255", protocol(ProtocolMatch::Is, 255)),
                ("ICMP", protocol(ProtocolMatch::Is, 1)),
                ("IPv6-ICMP", protocol(ProtocolMatch::Is, 58)),
                ("!6", protocol(ProtocolMatch::IsNot, 6)),
                ("!TCP", protocol(ProtocolMatch::IsNot, 6)),
                ("<1", protocol(ProtocolMatch::Below, 1)),
                (">254", protocol(ProtocolMatch::Above, 254)),
            ],
        );
        spells(
            IpProtocol::read,
            &[
                ("ICMP", "1"),
                ("UDP", "17"),
                ("!GRE", "!47"),
                (">ESP", ">50"),
                ("<AH", "<51"),
            ],
        );
    }

    /// Verifies: REQ-IDS-5. Technique: boundary. Oracle: specification.
    /// A number past 255 or none, a name outside the table and a
    /// comparison that never holds refuse `ip_proto` (Suricata 8, "IP
    /// Keywords").
    #[test]
    fn an_ip_protocol_outside_its_syntax_is_refused() {
        refuses(
            IpProtocol::read,
            &[
                ("256", "256 is no IP protocol"),
                ("4294967296", "4294967296 is wider than 32 bits"),
                ("6x", "\"6x\" is no number"),
                ("tcp", "\"tcp\" is no IP protocol"),
                ("", "\"\" is no IP protocol"),
                ("<0", "\"<0\" never holds"),
                (">255", "\">255\" never holds"),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Both values of target read and another word is refused (Suricata 8,
    /// "Meta Keywords").
    #[test]
    fn both_targets_read_and_no_other() {
        reads(
            Target::read,
            [("src_ip", Target::Source), ("dest_ip", Target::Destination)],
        );
        refuses(
            Target::read,
            &[("dst_ip", "\"dst_ip\" is no target: write src_ip, dest_ip")],
        );
    }

    /// Verifies: REQ-IDS-8. Technique: property. Oracle: relation.
    /// Every value of every operator written by `stream_size` reads back as
    /// itself, its equality written = there and == in flowint (Suricata 8,
    /// "Flow Keywords").
    #[test]
    fn every_relation_reads_back_in_both_syntaxes() {
        for relation in [
            Relation::Equal,
            Relation::NotEqual,
            Relation::Less,
            Relation::LessOrEqual,
            Relation::Greater,
            Relation::GreaterOrEqual,
        ] {
            let size = StreamSize {
                side: StreamSide::Both,
                relation,
                bytes: 7,
            };
            assert_eq!(StreamSize::read(&size.to_string()), Ok(size));
            let flowint = Flowint {
                name: "n".to_owned(),
                operation: FlowintOperation::Compare(relation, FlowintOperand::Number(7)),
            };
            assert_eq!(Flowint::read(&flowint.to_string()), Ok(flowint));
        }
    }
}
