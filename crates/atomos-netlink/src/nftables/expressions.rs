// SPDX-License-Identifier: Apache-2.0

//! A rule's expressions (`linux/netfilter/nf_tables.h`, `NFTA_EXPR_*` and
//! each expression's `NFTA_<NAME>_*`), as close to the kernel as the
//! kernel evaluates them: a value loaded into a register, compared,
//! masked, looked up in a set, counted, limited, logged; and a verdict.
//! What the firewall's owner sends (roadmap M21.57) is these, in order,
//! and what a dump of its rules says is read back as the same, so that
//! the kernel's read-back is held to what was sent expression by
//! expression.
//!
//! **Registers.** The kernel keeps its data in sixteen 32-bit registers
//! (`NFT_REG32_00` to `_15`, numbered from 8), four of which are also one
//! of the four 128-bit registers of the older numbering (`NFT_REG_1` to
//! `_4`); a value longer than four bytes -- an interface's name, an IPv6
//! address -- runs on into the registers after its first. The kernel
//! says a register in a dump by its 128-bit number where one names it
//! (`nft_dump_register`), so a [`Register`] is held in that form whatever
//! number wrote it: the one register has one name.
//!
//! **Data.** A compared value, a mask, a range's ends are bytes as the
//! register holds them: a field of the packet in network byte order, a
//! number the kernel loads itself (a connection's state, a mark, an
//! interface's index) in the host's order, an interface's name padded
//! with nought to sixteen bytes -- or shorter, where only its first bytes
//! are compared (nft's `"veth*"`).
//!
//! **Said as nft says them.** [`Expression`]'s `Display` is the line
//! `nft --debug=netlink` prints for it (libnftnl's form, a value as its
//! 32-bit words in the host's order), so that what atomos would send is
//! held to what nft compiles for the same rule by the real program's
//! output (`tests/nft_netlink.rs`); a set of a rule's own is said by the
//! name nft gives it in its batch, `__set%d` or `__map%d`.
//!
//! **Read whole or named foreign.** An expression of a dump whose
//! attributes are of the wrong size refuses the dump
//! ([`Malformed`]); one atomos does not write -- another expression, a
//! key, a base or an operation it has no word for -- is read as
//! [`Expression::Foreign`], named, never as one it might be mistaken for.

use std::fmt;
use std::time::Duration;

use super::sets::{Element, Field, Key};
use crate::attributes::{self, Malformed, Writer};

/// `NFTA_LIST_ELEM`: one expression of a rule's list, or one of a
/// dynamic set's.
pub(crate) const LIST_ELEMENT: u16 = 1;

/// `NFTA_EXPR_NAME` and `NFTA_EXPR_DATA`.
const EXPRESSION_NAME: u16 = 1;
const EXPRESSION_DATA: u16 = 2;

/// `NFTA_DATA_VALUE` and `NFTA_DATA_VERDICT`; `NFTA_VERDICT_CODE` and
/// `NFTA_VERDICT_CHAIN` within the latter.
const DATA_VALUE: u16 = 1;
const DATA_VERDICT: u16 = 2;
const VERDICT_CODE: u16 = 1;
const VERDICT_CHAIN: u16 = 2;

/// `NFT_REG_VERDICT`, `NFT_REG_1` and `NFT_REG32_00`.
const VERDICT_REGISTER: u32 = 0;
const FIRST_WIDE: u32 = 1;
const FIRST_WORD: u32 = 8;

/// The 32-bit registers a wide register spans (`NFT_REG_SIZE /
/// NFT_REG32_SIZE`), and the words of data there are (`NFT_REG32_COUNT`).
const WORDS_A_WIDE: u32 = 4;
const WORDS: u32 = 16;

/// A register, by the number the kernel says it by: the verdict's, or a
/// 32-bit register of data, named by its 128-bit register where it is the
/// first of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Register(u32);

impl Register {
    /// The verdict's register, `NFT_REG_VERDICT`.
    pub const VERDICT: Self = Self(VERDICT_REGISTER);

    /// The first register of data, `NFT_REG_1`: where nft loads what a
    /// rule compares.
    pub const FIRST: Self = Self(FIRST_WIDE);

    /// The `index`th 32-bit register of data, from nought (`NFT_REG32_00`
    /// and on); none beyond the sixteenth.
    #[must_use]
    pub fn word(index: u32) -> Option<Self> {
        (index < WORDS).then(|| {
            if index.is_multiple_of(WORDS_A_WIDE) {
                Self(FIRST_WIDE + index / WORDS_A_WIDE)
            } else {
                Self(FIRST_WORD + index)
            }
        })
    }

    /// The register the kernel's `number` says, in either numbering; none
    /// for a number no register has.
    #[must_use]
    pub fn of(number: u32) -> Option<Self> {
        match number {
            VERDICT_REGISTER => Some(Self::VERDICT),
            1..=4 => Self::word((number - FIRST_WIDE) * WORDS_A_WIDE),
            FIRST_WORD.. => Self::word(number - FIRST_WORD),
            _ => None,
        }
    }

    /// Its number, as the kernel says it.
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }
}

impl fmt::Display for Register {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "reg {}", self.0)
    }
}

/// Where a payload is loaded from (`enum nft_payload_bases`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Header {
    /// The link layer's header, `NFT_PAYLOAD_LL_HEADER`.
    Link,
    /// The network layer's, `NFT_PAYLOAD_NETWORK_HEADER`.
    Network,
    /// The transport layer's, `NFT_PAYLOAD_TRANSPORT_HEADER`.
    Transport,
}

/// What the packet or its way says of itself (`enum nft_meta_keys`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetaKey {
    /// Its mark, `NFT_META_MARK`, four bytes in the host's order.
    Mark,
    /// The index of the interface it came in on, `NFT_META_IIF`.
    InputIndex,
    /// The index of the interface it leaves by, `NFT_META_OIF`.
    OutputIndex,
    /// The name of the interface it came in on, `NFT_META_IIFNAME`,
    /// sixteen bytes.
    InputName,
    /// The name of the interface it leaves by, `NFT_META_OIFNAME`.
    OutputName,
    /// The hardware type of the interface it came in on,
    /// `NFT_META_IIFTYPE` (`ARPHRD_*`).
    InputType,
    /// The user of the socket it leaves by, `NFT_META_SKUID`.
    SocketUser,
    /// Its address family, `NFT_META_NFPROTO` (`NFPROTO_*`), one byte.
    Family,
    /// Its transport protocol, `NFT_META_L4PROTO`, one byte.
    Protocol,
}

/// What a connection the tracker follows says (`enum nft_ct_keys`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CtKey {
    /// Its state's bit, `NFT_CT_STATE`, four bytes in the host's order.
    State,
    /// The packet's direction in it, `NFT_CT_DIRECTION`, one byte.
    Direction,
    /// A direction's destination port, `NFT_CT_PROTO_DST`.
    DestinationPort,
    /// Its mark, `NFT_CT_MARK`, four bytes in the host's order.
    Mark,
    /// The milliseconds it has left to live, `NFT_CT_EXPIRATION`, four
    /// bytes in the host's order.
    Expiration,
}

/// A direction of a connection (`enum ip_conntrack_dir`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// The way it began, `IP_CT_DIR_ORIGINAL`.
    Original,
    /// The way back, `IP_CT_DIR_REPLY`.
    Reply,
}

/// What a comparison asks (`enum nft_cmp_ops`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Comparison {
    /// `NFT_CMP_EQ`.
    Equal,
    /// `NFT_CMP_NEQ`.
    NotEqual,
    /// `NFT_CMP_LT`.
    Less,
    /// `NFT_CMP_LTE`.
    LessOrEqual,
    /// `NFT_CMP_GT`.
    Greater,
    /// `NFT_CMP_GTE`.
    GreaterOrEqual,
}

/// Which address the routing table is asked about (`NFTA_FIB_F_SADDR`,
/// `NFTA_FIB_F_DADDR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FibAddress {
    /// The source's.
    Source,
    /// The destination's.
    Destination,
}

/// What the routing table answers (`enum nft_fib_result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FibResult {
    /// The index of the interface the route leaves by,
    /// `NFT_FIB_RESULT_OIF`.
    OutputIndex,
    /// Its name, `NFT_FIB_RESULT_OIFNAME`.
    OutputName,
    /// The address's type (`RTN_*`), `NFT_FIB_RESULT_ADDRTYPE`.
    AddressType,
}

/// A question to the routing table (the `fib` expression): of which
/// address, with the packet's mark and the interface it came in on or
/// leaves by where they are part of it, what it answers, and whether only
/// whether there is an answer is loaded (`NFTA_FIB_F_PRESENT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four of the kernel's flags of the question, each on or off on its own (NFTA_FIB_F_*)"
)]
pub struct Fib {
    /// The address asked about.
    pub address: FibAddress,
    /// Whether the packet's mark is part of the question.
    pub mark: bool,
    /// Whether the interface it came in on is.
    pub input: bool,
    /// Whether the interface it leaves by is.
    pub output: bool,
    /// What is answered.
    pub result: FibResult,
    /// Whether only whether there is an answer is loaded: nought for none.
    pub present: bool,
    /// Where the answer is loaded.
    pub destination: Register,
}

/// The window a limit's rate counts over (`NFTA_LIMIT_UNIT`, seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Unit {
    /// A second.
    Second,
    /// A minute.
    Minute,
    /// An hour.
    Hour,
    /// A day.
    Day,
    /// A week.
    Week,
}

impl Unit {
    /// Its seconds.
    #[must_use]
    pub fn seconds(self) -> u64 {
        match self {
            Self::Second => 1,
            Self::Minute => 60,
            Self::Hour => 3_600,
            Self::Day => 86_400,
            Self::Week => 604_800,
        }
    }

    /// The unit of `seconds`; none for another.
    #[must_use]
    pub fn of(seconds: u64) -> Option<Self> {
        [
            Self::Second,
            Self::Minute,
            Self::Hour,
            Self::Day,
            Self::Week,
        ]
        .into_iter()
        .find(|unit| unit.seconds() == seconds)
    }

    /// Its word, as nft says a rate.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Second => "second",
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
        }
    }
}

/// A rate limit (the `limit` expression and the limit object): `rate`
/// packets or bytes a `unit`, `burst` beyond it; where it is `over`, it
/// matches what goes over the rate (`NFT_LIMIT_F_INV`), and otherwise
/// what stays within it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Limit {
    /// How many a unit.
    pub rate: u64,
    /// The unit.
    pub unit: Unit,
    /// How many beyond the rate are let through at once.
    pub burst: u32,
    /// Whether it counts bytes (`NFT_LIMIT_PKT_BYTES`) rather than packets
    /// (`NFT_LIMIT_PKTS`).
    pub bytes: bool,
    /// Whether it matches what goes over the rate.
    pub over: bool,
}

/// `NFTA_LIMIT_RATE`, `_UNIT`, `_BURST`, `_TYPE` and `_FLAGS`.
const LIMIT_RATE: u16 = 1;
const LIMIT_UNIT: u16 = 2;
const LIMIT_BURST: u16 = 3;
const LIMIT_TYPE: u16 = 4;
const LIMIT_FLAGS: u16 = 5;

/// `NFT_LIMIT_PKT_BYTES` and `NFT_LIMIT_F_INV`.
const LIMIT_BYTES: u32 = 1;
const LIMIT_OVER: u32 = 1;

impl Limit {
    /// Its attributes, as the expression's data and the object's take
    /// them.
    pub(crate) fn write(&self, writer: &mut Writer) {
        writer
            .put(LIMIT_RATE, &self.rate.to_be_bytes())
            .put(LIMIT_UNIT, &self.unit.seconds().to_be_bytes())
            .u32_network(LIMIT_BURST, self.burst)
            .u32_network(LIMIT_TYPE, if self.bytes { LIMIT_BYTES } else { 0 })
            .u32_network(LIMIT_FLAGS, if self.over { LIMIT_OVER } else { 0 });
    }

    /// The limit `data` says; none for a unit, a type or a flag atomos
    /// does not write.
    pub(crate) fn read(data: &Said<'_>) -> Result<Option<Self>, Malformed> {
        let kind = data.u32_or(LIMIT_TYPE, 0)?;
        let flags = data.u32_or(LIMIT_FLAGS, 0)?;
        let unit = Unit::of(data.u64(LIMIT_UNIT)?);
        Ok(match unit {
            Some(unit) if kind <= LIMIT_BYTES && flags & !LIMIT_OVER == 0 => Some(Self {
                rate: data.u64(LIMIT_RATE)?,
                unit,
                burst: data.u32_or(LIMIT_BURST, 0)?,
                bytes: kind == LIMIT_BYTES,
                over: flags & LIMIT_OVER != 0,
            }),
            _ => None,
        })
    }
}

impl fmt::Display for Limit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "limit rate {}/{} burst {} type {} flags 0x{:x}",
            self.rate,
            self.unit.word(),
            self.burst,
            if self.bytes { "bytes" } else { "packets" },
            u32::from(self.over)
        )
    }
}

/// A verdict: how a rule ends a packet's way through its chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// `NF_ACCEPT`.
    Accept,
    /// `NF_DROP`.
    Drop,
    /// On to the next rule, `NFT_CONTINUE`.
    Continue,
    /// Back to the chain that jumped, `NFT_RETURN`.
    Return,
    /// Into a chain, and back after it, `NFT_JUMP`.
    Jump(String),
    /// Into a chain, not back, `NFT_GOTO`.
    Goto(String),
}

/// `NF_DROP`, `NF_ACCEPT`, `NFT_CONTINUE`, `NFT_JUMP`, `NFT_GOTO` and
/// `NFT_RETURN`.
const DROP: i32 = 0;
const ACCEPT: i32 = 1;
const CONTINUE: i32 = -1;
const JUMP: i32 = -3;
const GOTO: i32 = -4;
const RETURN: i32 = -5;

impl Verdict {
    /// Its attributes within `NFTA_DATA_VERDICT`.
    fn write(&self, writer: &mut Writer) {
        let (code, chain) = match self {
            Self::Accept => (ACCEPT, None),
            Self::Drop => (DROP, None),
            Self::Continue => (CONTINUE, None),
            Self::Return => (RETURN, None),
            Self::Jump(chain) => (JUMP, Some(chain)),
            Self::Goto(chain) => (GOTO, Some(chain)),
        };
        writer.put(VERDICT_CODE, &code.to_be_bytes());
        if let Some(chain) = chain {
            writer.string(VERDICT_CHAIN, chain);
        }
    }

    /// The verdict `bytes` of `NFTA_DATA_VERDICT` say; none for a code
    /// atomos does not write.
    fn read(bytes: &[u8]) -> Result<Option<Self>, Malformed> {
        let said = attributes::by_kind(bytes)?;
        let code = said.get(&VERDICT_CODE).ok_or(Malformed)?;
        let code = i32::from_be_bytes(<[u8; 4]>::try_from(*code).map_err(|_| Malformed)?);
        let chain = || -> Result<String, Malformed> {
            attributes::string_of(said.get(&VERDICT_CHAIN).ok_or(Malformed)?)
        };
        Ok(match code {
            ACCEPT => Some(Self::Accept),
            DROP => Some(Self::Drop),
            CONTINUE => Some(Self::Continue),
            RETURN => Some(Self::Return),
            JUMP => Some(Self::Jump(chain()?)),
            GOTO => Some(Self::Goto(chain()?)),
            _ => None,
        })
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => formatter.write_str("accept"),
            Self::Drop => formatter.write_str("drop"),
            Self::Continue => formatter.write_str("continue"),
            Self::Return => formatter.write_str("return"),
            Self::Jump(chain) => write!(formatter, "jump -> {chain}"),
            Self::Goto(chain) => write!(formatter, "goto -> {chain}"),
        }
    }
}

/// What an immediate expression loads: a verdict into the verdict's
/// register, or a value into a register of data.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Immediate {
    /// A verdict.
    Verdict(Verdict),
    /// A value's bytes.
    Value(Vec<u8>),
}

/// The set a lookup asks: one of the table's, by its name, or one of the
/// rule's own, declared with the rule in its transaction
/// ([`super::batch::Batch::rule`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SetReference {
    /// A named set of the table -- or, read back from a dump, a rule's own
    /// set by the name the kernel gave it (`__set` and a number).
    Named(String),
    /// A set of the rule's own, as it is sent.
    Anonymous(Anonymous),
}

/// A set of a rule's own (`NFT_SET_ANONYMOUS`), its elements fixed
/// (`NFT_SET_CONSTANT`): nft's `{ ... }` after a field. It goes with the
/// rule that refers to it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Anonymous {
    /// Its key.
    pub key: Key,
    /// Whether its elements are ranges (`NFT_SET_INTERVAL`), written as
    /// [`super::sets::intervals`] writes them.
    pub interval: bool,
    /// For a map (`NFT_SET_MAP`): what each element's data is, which the
    /// lookup loads into its destination.
    pub data: Option<Field>,
    /// Its elements, each with its data where it is a map's.
    pub elements: Vec<Element>,
}

impl Anonymous {
    /// The name nft gives it in its batch, which the kernel numbers.
    #[must_use]
    pub fn name(&self) -> &'static str {
        if self.data.is_some() {
            "__map%d"
        } else {
            "__set%d"
        }
    }
}

impl SetReference {
    /// Its name, as a lookup names it.
    fn name(&self) -> &str {
        match self {
            Self::Named(name) => name,
            Self::Anonymous(set) => set.name(),
        }
    }
}

/// What a dynamic set's expression does with the key (`enum
/// nft_dynset_ops`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dynamic {
    /// Adds it where it is not there, `NFT_DYNSET_OP_ADD`.
    Add,
    /// Adds it, or renews its timeout where it is, `NFT_DYNSET_OP_UPDATE`.
    Update,
    /// Takes it away, `NFT_DYNSET_OP_DELETE`.
    Delete,
}

/// How an extension header is reached (`enum nft_exthdr_op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Extension {
    /// An IPv6 extension header, `NFT_EXTHDR_OP_IPV6`.
    Ipv6,
    /// A TCP option, `NFT_EXTHDR_OP_TCPOPT`.
    TcpOption,
}

/// What an extension header's expression does with its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Access {
    /// Loads them into `destination` -- or, `present`, whether the header
    /// is there at all (`NFT_EXTHDR_F_PRESENT`).
    Load {
        /// Where.
        destination: Register,
        /// Whether only its presence is loaded.
        present: bool,
    },
    /// Writes the register `source`'s bytes over them.
    Write {
        /// Whose bytes.
        source: Register,
    },
}

/// A stateful object a rule refers to by name (`NFT_OBJECT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    /// A counter, `NFT_OBJECT_COUNTER`.
    Counter,
    /// A rate limit, `NFT_OBJECT_LIMIT`.
    Limit,
    /// A connection's timeouts, `NFT_OBJECT_CT_TIMEOUT`.
    CtTimeout,
}

impl ObjectKind {
    /// The kernel's number for it.
    #[must_use]
    pub fn number(self) -> u32 {
        match self {
            Self::Counter => 1,
            Self::Limit => 4,
            Self::CtTimeout => 7,
        }
    }

    /// The kind of the kernel's `number`; none for one atomos does not
    /// write.
    #[must_use]
    pub fn of(number: u32) -> Option<Self> {
        [Self::Counter, Self::Limit, Self::CtTimeout]
            .into_iter()
            .find(|kind| kind.number() == number)
    }
}

/// `NF_SYNPROXY_OPT_MSS`, `_WSCALE`, `_SACK_PERM` and `_TIMESTAMP`: the
/// TCP options the SYN proxy answers with.
pub mod synproxy {
    /// The segment size.
    pub const MSS: u32 = 0x1;
    /// The window's scale.
    pub const WINDOW_SCALE: u32 = 0x2;
    /// Selective acknowledgements.
    pub const SACK: u32 = 0x4;
    /// Timestamps.
    pub const TIMESTAMP: u32 = 0x8;
}

/// One expression of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Expression {
    /// `length` bytes at `offset` of a header loaded (`payload`).
    Payload {
        /// The header.
        header: Header,
        /// Where in it, in bytes.
        offset: u32,
        /// How many bytes.
        length: u32,
        /// Where they are loaded.
        destination: Register,
    },
    /// What the packet says of itself loaded (`meta`).
    Meta {
        /// What.
        key: MetaKey,
        /// Where.
        destination: Register,
    },
    /// What the packet says of itself set from a register (`meta` with
    /// `NFTA_META_SREG`).
    SetMeta {
        /// What.
        key: MetaKey,
        /// From where.
        source: Register,
    },
    /// A register compared with `data` (`cmp`): the rule goes on where
    /// it holds.
    Compare {
        /// The register.
        source: Register,
        /// What is asked.
        comparison: Comparison,
        /// The value, as long as what is compared.
        data: Vec<u8>,
    },
    /// A register's `length` bytes and `mask`, then exclusive-or `xor`,
    /// into `destination` (`bitwise`, `NFT_BITWISE_MASK_XOR`).
    Bitwise {
        /// From where.
        source: Register,
        /// Where to.
        destination: Register,
        /// How many bytes.
        length: u32,
        /// The mask.
        mask: Vec<u8>,
        /// What is exclusive-ored after it.
        xor: Vec<u8>,
    },
    /// A register within `from` to `to`, both counted, or -- `outside` --
    /// not (`range`).
    Range {
        /// The register.
        source: Register,
        /// Whether it asks that the value is outside (`NFT_RANGE_NEQ`).
        outside: bool,
        /// The first value within.
        from: Vec<u8>,
        /// The last.
        to: Vec<u8>,
    },
    /// A register looked up in a set (`lookup`): the rule goes on where
    /// it is in it -- or, `inverted`, where it is not (`NFT_LOOKUP_F_INV`);
    /// a map's data loaded into `destination`.
    Lookup {
        /// The register.
        source: Register,
        /// The set.
        set: SetReference,
        /// Where a map's data goes.
        destination: Option<Register>,
        /// Whether it asks that the key is not in the set.
        inverted: bool,
    },
    /// A verdict or a value loaded (`immediate`).
    Immediate {
        /// Where: the verdict's register for a verdict.
        destination: Register,
        /// What.
        data: Immediate,
    },
    /// What the connection tracker says loaded (`ct`).
    Ct {
        /// What.
        key: CtKey,
        /// Where.
        destination: Register,
        /// Of which direction, where the key is one's.
        direction: Option<Direction>,
    },
    /// What the connection tracker keeps of the connection set from a
    /// register (`ct` with `NFTA_CT_SREG`): its mark, the one key atomos
    /// sets.
    SetCt {
        /// What.
        key: CtKey,
        /// From where.
        source: Register,
    },
    /// The routing table asked (`fib`).
    Fib(Fib),
    /// A rate limit (`limit`).
    Limit(Limit),
    /// The packets and bytes that reach it counted (`counter`); the counts
    /// a dump says are passed over.
    Counter,
    /// A named object of the table applied (`objref`).
    Object {
        /// Its kind.
        kind: ObjectKind,
        /// Its name.
        name: String,
    },
    /// The packet logged (`log`) at a syslog `level`, with its `prefix`.
    Log {
        /// What the line begins with.
        prefix: Option<String>,
        /// The level, syslog's number.
        level: u32,
    },
    /// A key added to a named set, or its timeout renewed, as packets
    /// pass (`dynset`), with the expressions each element runs -- a
    /// limit, a counter, a count of connections -- which decide whether
    /// the rule goes on.
    Dynamic {
        /// What is done with the key.
        operation: Dynamic,
        /// The set's name.
        set: String,
        /// The key's register.
        key: Register,
        /// The element's timeout, where it is not the set's.
        timeout: Option<Duration>,
        /// The element's expressions.
        expressions: Vec<Expression>,
    },
    /// The connections of a key counted (`connlimit`): matches where they
    /// are more than `count` -- `over` -- or not.
    Connections {
        /// The count.
        count: u32,
        /// Whether it matches above the count (`NFT_CONNLIMIT_F_INV`).
        over: bool,
    },
    /// An extension header's or a TCP option's bytes read or written
    /// (`exthdr`).
    Extension {
        /// How it is reached.
        extension: Extension,
        /// Its type: the IPv6 header's number, the TCP option's kind.
        kind: u8,
        /// Where in it, in bytes.
        offset: u32,
        /// How many bytes.
        length: u32,
        /// What is done.
        access: Access,
    },
    /// The route's segment size for TCP loaded (`rt`, `NFT_RT_TCPMSS`).
    RouteSegment {
        /// Where.
        destination: Register,
    },
    /// A register's `length` bytes, in words of `size`, turned into the
    /// network's order -- or, `to_host`, the host's (`byteorder`).
    ByteOrder {
        /// From where.
        source: Register,
        /// Where to.
        destination: Register,
        /// Whether to the host's order (`NFT_BYTEORDER_NTOH`).
        to_host: bool,
        /// How many bytes.
        length: u32,
        /// The size of each word.
        size: u32,
    },
    /// What leaves takes the address of the interface it leaves by
    /// (`masq`).
    Masquerade,
    /// What comes in is addressed to the machine's own address on the
    /// interface it came in by, its port kept (`redir`, no attribute).
    Redirect,
    /// A SYN answered by the SYN proxy (`synproxy`) with the segment size
    /// `mss`, the window's scale and the options of [`synproxy`].
    Synproxy {
        /// The segment size answered.
        mss: u16,
        /// The window's scale answered.
        window_scale: u8,
        /// The options answered.
        flags: u32,
    },
    /// The packet kept from the connection tracker (`notrack`).
    Notrack,
    /// A TCP segment answered by a reset and dropped (`reject`,
    /// `NFT_REJECT_TCP_RST`, code 0): `reject with tcp reset`.
    TcpReset,
    /// A register's `length` bytes written at `offset` of a header, the
    /// transport's checksum at `checksum` mended for them as the Internet
    /// checksum (`payload` with `NFTA_PAYLOAD_SREG`,
    /// `NFT_PAYLOAD_CSUM_INET`).
    SetPayload {
        /// The header.
        header: Header,
        /// Where in it, in bytes.
        offset: u32,
        /// How many bytes.
        length: u32,
        /// From where.
        source: Register,
        /// Where the checksum lies in the header, in bytes.
        checksum: u32,
    },
    /// An expression atomos does not write, by its name, read from a
    /// dump: never one it might be mistaken for.
    Foreign(String),
}

/// An expression's attributes, read: each by its kind, the last kept.
pub(crate) struct Said<'a>(std::collections::BTreeMap<u16, &'a [u8]>);

impl<'a> Said<'a> {
    /// The attributes of `bytes`.
    pub(crate) fn of(bytes: &'a [u8]) -> Result<Self, Malformed> {
        Ok(Self(attributes::by_kind(bytes)?))
    }

    /// The value of `kind`.
    fn get(&self, kind: u16) -> Result<&'a [u8], Malformed> {
        self.0.get(&kind).copied().ok_or(Malformed)
    }

    /// The value of `kind`, as it is: a nest's attributes, a number to be
    /// read by its own width.
    pub(crate) fn nested(&self, kind: u16) -> Result<&'a [u8], Malformed> {
        self.get(kind)
    }

    /// Whether `kind` is said.
    pub(crate) fn has(&self, kind: u16) -> bool {
        self.0.contains_key(&kind)
    }

    /// The 32-bit number of `kind`, in network byte order.
    pub(crate) fn u32(&self, kind: u16) -> Result<u32, Malformed> {
        attributes::u32_network(self.get(kind)?)
    }

    /// The 32-bit number of `kind`, or `or` where it is not said.
    pub(crate) fn u32_or(&self, kind: u16, or: u32) -> Result<u32, Malformed> {
        self.0
            .get(&kind)
            .map_or(Ok(or), |value| attributes::u32_network(value))
    }

    /// The 64-bit number of `kind`, in network byte order.
    pub(crate) fn u64(&self, kind: u16) -> Result<u64, Malformed> {
        attributes::u64_network(self.get(kind)?)
    }

    /// The string of `kind`.
    pub(crate) fn string(&self, kind: u16) -> Result<String, Malformed> {
        attributes::string_of(self.get(kind)?)
    }

    /// The register of `kind`; none for a number no register has.
    fn register(&self, kind: u16) -> Result<Option<Register>, Malformed> {
        Ok(Register::of(self.u32(kind)?))
    }

    /// The value `NFTA_DATA_VALUE` holds within `kind`.
    fn value(&self, kind: u16) -> Result<Vec<u8>, Malformed> {
        let data = Said::of(self.get(kind)?)?;
        Ok(data.get(DATA_VALUE)?.to_vec())
    }
}

/// An expression's data read into `Some` where atomos writes it, `None`
/// where it is foreign.
type Read = Result<Option<Expression>, Malformed>;

impl Expression {
    /// Its name, `NFTA_EXPR_NAME`.
    fn name(&self) -> &str {
        match self {
            Self::Payload { .. } | Self::SetPayload { .. } => "payload",
            Self::Meta { .. } | Self::SetMeta { .. } => "meta",
            Self::Compare { .. } => "cmp",
            Self::Bitwise { .. } => "bitwise",
            Self::Range { .. } => "range",
            Self::Lookup { .. } => "lookup",
            Self::Immediate { .. } => "immediate",
            Self::Ct { .. } | Self::SetCt { .. } => "ct",
            Self::Fib(_) => "fib",
            Self::Limit(_) => "limit",
            Self::Counter => "counter",
            Self::Object { .. } => "objref",
            Self::Log { .. } => "log",
            Self::Dynamic { .. } => "dynset",
            Self::Connections { .. } => "connlimit",
            Self::Extension { .. } => "exthdr",
            Self::RouteSegment { .. } => "rt",
            Self::ByteOrder { .. } => "byteorder",
            Self::Masquerade => "masq",
            Self::Redirect => "redir",
            Self::Synproxy { .. } => "synproxy",
            Self::Notrack => "notrack",
            Self::TcpReset => "reject",
            Self::Foreign(name) => name,
        }
    }

    /// It written as one element of a list (`NFTA_LIST_ELEM`). `set_id`
    /// is the number its transaction names the rule's own set by, where it
    /// looks one up.
    pub(crate) fn write(&self, writer: &mut Writer, set_id: Option<u32>) {
        writer.nest(LIST_ELEMENT, |element| self.write_element(element, set_id));
    }

    /// Its name and its data (`NFTA_EXPR_NAME`, `NFTA_EXPR_DATA`), as a
    /// list's element holds them and a dynamic set's one expression.
    fn write_element(&self, writer: &mut Writer, set_id: Option<u32>) {
        writer
            .string(EXPRESSION_NAME, self.name())
            .nest(EXPRESSION_DATA, |data| self.write_data(data, set_id));
    }

    /// Its data's attributes.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per expression, each its kernel's attributes; split, it would be read in pieces"
    )]
    fn write_data(&self, writer: &mut Writer, set_id: Option<u32>) {
        match self {
            Self::Payload {
                header,
                offset,
                length,
                destination,
            } => {
                writer
                    .u32_network(1, destination.0)
                    .u32_network(2, header.number())
                    .u32_network(3, *offset)
                    .u32_network(4, *length);
            }
            Self::Meta { key, destination } => {
                writer
                    .u32_network(1, destination.0)
                    .u32_network(2, key.number());
            }
            Self::SetMeta { key, source } => {
                writer.u32_network(2, key.number()).u32_network(3, source.0);
            }
            Self::Compare {
                source,
                comparison,
                data,
            } => {
                writer
                    .u32_network(1, source.0)
                    .u32_network(2, comparison.number());
                value(writer, 3, data);
            }
            Self::Bitwise {
                source,
                destination,
                length,
                mask,
                xor,
            } => {
                writer
                    .u32_network(1, source.0)
                    .u32_network(2, destination.0)
                    .u32_network(3, *length);
                value(writer, 4, mask);
                value(writer, 5, xor);
            }
            Self::Range {
                source,
                outside,
                from,
                to,
            } => {
                writer
                    .u32_network(1, source.0)
                    .u32_network(2, u32::from(*outside));
                value(writer, 3, from);
                value(writer, 4, to);
            }
            Self::Lookup {
                source,
                set,
                destination,
                inverted,
            } => {
                writer.string(1, set.name()).u32_network(2, source.0);
                if let Some(destination) = destination {
                    writer.u32_network(3, destination.0);
                }
                if let (SetReference::Anonymous(_), Some(id)) = (set, set_id) {
                    writer.u32_network(4, id);
                }
                if *inverted {
                    writer.u32_network(5, 1);
                }
            }
            Self::Immediate { destination, data } => {
                writer.u32_network(1, destination.0);
                writer.nest(2, |inner| match data {
                    Immediate::Verdict(verdict) => {
                        inner.nest(DATA_VERDICT, |code| verdict.write(code));
                    }
                    Immediate::Value(bytes) => {
                        inner.put(DATA_VALUE, bytes);
                    }
                });
            }
            Self::Ct {
                key,
                destination,
                direction,
            } => {
                writer
                    .u32_network(1, destination.0)
                    .u32_network(2, key.number());
                if let Some(direction) = direction {
                    writer.u8(3, direction.number());
                }
            }
            Self::SetCt { key, source } => {
                writer.u32_network(2, key.number()).u32_network(4, source.0);
            }
            Self::TcpReset => {
                writer.u32_network(1, REJECT_TCP_RST).u8(2, 0);
            }
            Self::SetPayload {
                header,
                offset,
                length,
                source,
                checksum,
            } => {
                writer
                    .u32_network(2, header.number())
                    .u32_network(3, *offset)
                    .u32_network(4, *length)
                    .u32_network(5, source.0)
                    .u32_network(6, PAYLOAD_CSUM_INET)
                    .u32_network(7, *checksum)
                    .u32_network(8, 0);
            }
            Self::Fib(fib) => {
                writer
                    .u32_network(1, fib.destination.0)
                    .u32_network(2, fib.result.number())
                    .u32_network(3, fib.flags());
            }
            Self::Limit(limit) => limit.write(writer),
            Self::Counter
            | Self::Masquerade
            | Self::Redirect
            | Self::Notrack
            | Self::Foreign(_) => {}
            Self::Object { kind, name } => {
                writer.u32_network(1, kind.number()).string(2, name);
            }
            Self::Log { prefix, level } => {
                if let Some(prefix) = prefix {
                    writer.string(2, prefix);
                }
                writer.u32_network(5, *level);
            }
            Self::Dynamic {
                operation,
                set,
                key,
                timeout,
                expressions,
            } => {
                writer
                    .string(1, set)
                    .u32_network(3, operation.number())
                    .u32_network(4, key.0);
                if let Some(timeout) = timeout {
                    writer.put(6, &milliseconds(*timeout).to_be_bytes());
                }
                match expressions.as_slice() {
                    [] => {}
                    [only] => {
                        // One expression goes as `NFTA_DYNSET_EXPR`, as the
                        // kernel says one back.
                        writer.nest(7, |inner| only.write_element(inner, None));
                    }
                    several => {
                        writer.u32_network(9, DYNSET_EXPRESSIONS);
                        writer.nest(10, |list| {
                            for expression in several {
                                expression.write(list, None);
                            }
                        });
                    }
                }
            }
            Self::Connections { count, over } => {
                writer
                    .u32_network(1, *count)
                    .u32_network(2, u32::from(*over));
            }
            Self::Extension {
                extension,
                kind,
                offset,
                length,
                access,
            } => {
                writer
                    .u8(2, *kind)
                    .u32_network(3, *offset)
                    .u32_network(4, *length)
                    .u32_network(6, extension.number());
                match access {
                    Access::Load {
                        destination,
                        present,
                    } => {
                        writer.u32_network(1, destination.0);
                        if *present {
                            writer.u32_network(5, EXTHDR_PRESENT);
                        }
                    }
                    Access::Write { source } => {
                        writer.u32_network(7, source.0);
                    }
                }
            }
            Self::RouteSegment { destination } => {
                writer
                    .u32_network(1, destination.0)
                    .u32_network(2, RT_TCPMSS);
            }
            Self::ByteOrder {
                source,
                destination,
                to_host,
                length,
                size,
            } => {
                writer
                    .u32_network(1, source.0)
                    .u32_network(2, destination.0)
                    .u32_network(3, u32::from(!*to_host))
                    .u32_network(4, *length)
                    .u32_network(5, *size);
            }
            Self::Synproxy {
                mss,
                window_scale,
                flags,
            } => {
                writer
                    .put(1, &mss.to_be_bytes())
                    .u8(2, *window_scale)
                    .u32_network(3, *flags);
            }
        }
    }

    /// The expression one element of a dump's list says (`NFTA_LIST_ELEM`'s
    /// value): one atomos writes, or [`Expression::Foreign`] by its name.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for attributes of the wrong size, or no name.
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let said = Said::of(bytes)?;
        let name = said.string(EXPRESSION_NAME)?;
        let empty = Said(std::collections::BTreeMap::new());
        let data = match said.0.get(&EXPRESSION_DATA) {
            Some(data) => Said::of(data)?,
            None => empty,
        };
        let read = match name.as_str() {
            "payload" => payload(&data),
            "meta" => meta(&data),
            "cmp" => compare(&data),
            "bitwise" => bitwise(&data),
            "range" => range(&data),
            "lookup" => lookup(&data),
            "immediate" => immediate(&data),
            "ct" => ct(&data),
            "fib" => fib(&data),
            "limit" => Limit::read(&data).map(|limit| limit.map(Self::Limit)),
            "counter" => Ok(Some(Self::Counter)),
            "objref" => object(&data),
            "log" => log(&data),
            "dynset" => dynamic(&data),
            "connlimit" => connections(&data),
            "exthdr" => extension(&data),
            "rt" => route(&data),
            "byteorder" => byte_order(&data),
            "masq" => Ok((data.u32_or(1, 0)? == 0 && !data.has(2) && !data.has(3))
                .then_some(Self::Masquerade)),
            // The one form atomos writes: no port and no flag.
            "redir" => Ok((!data.has(1) && !data.has(2) && !data.has(3)).then_some(Self::Redirect)),
            "synproxy" => synproxy(&data),
            "notrack" => Ok(Some(Self::Notrack)),
            "reject" => reject(&data),
            _ => Ok(None),
        }?;
        Ok(read.unwrap_or(Self::Foreign(name)))
    }
}

/// `NFT_DYNSET_F_EXPR`: the element's expressions are a list.
const DYNSET_EXPRESSIONS: u32 = 0x2;

/// `NFT_EXTHDR_F_PRESENT`.
const EXTHDR_PRESENT: u32 = 0x1;

/// `NFT_RT_TCPMSS`.
const RT_TCPMSS: u32 = 3;

/// `NFT_REJECT_TCP_RST`.
const REJECT_TCP_RST: u32 = 1;

/// `NFT_PAYLOAD_CSUM_INET`.
const PAYLOAD_CSUM_INET: u32 = 1;

/// `value` written as `NFTA_DATA_VALUE` within `kind`.
fn value(writer: &mut Writer, kind: u16, value: &[u8]) {
    writer.nest(kind, |inner| {
        inner.put(DATA_VALUE, value);
    });
}

/// `duration` in whole milliseconds, as `nf_tables` counts a timeout.
fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn payload(data: &Said<'_>) -> Read {
    if data.has(5) {
        return written_payload(data);
    }
    let header = Header::of(data.u32(2)?);
    let destination = data.register(1)?;
    let offset = data.u32(3)?;
    let length = data.u32(4)?;
    Ok(header
        .zip(destination)
        .filter(|_| !data.has(5))
        .map(|(header, destination)| Expression::Payload {
            header,
            offset,
            length,
            destination,
        }))
}

/// A payload written from a register: the one form atomos writes, the
/// Internet checksum mended and no flag.
fn written_payload(data: &Said<'_>) -> Read {
    let header = Header::of(data.u32(2)?);
    let offset = data.u32(3)?;
    let length = data.u32(4)?;
    let source = data.register(5)?;
    let checksum = data.u32_or(7, 0)?;
    let inet = data.u32_or(6, 0)? == PAYLOAD_CSUM_INET && data.u32_or(8, 0)? == 0;
    Ok(header
        .zip(source)
        .filter(|_| inet && !data.has(1))
        .map(|(header, source)| Expression::SetPayload {
            header,
            offset,
            length,
            source,
            checksum,
        }))
}

/// A reject: the one atomos writes, a TCP reset of code 0.
fn reject(data: &Said<'_>) -> Read {
    let code = data
        .0
        .get(&2)
        .map_or(Ok(0), |value| attributes::u8_of(value))?;
    Ok((data.u32(1)? == REJECT_TCP_RST && code == 0).then_some(Expression::TcpReset))
}

fn meta(data: &Said<'_>) -> Read {
    let Some(key) = MetaKey::of(data.u32(2)?) else {
        return Ok(None);
    };
    if data.has(1) {
        Ok(data
            .register(1)?
            .map(|destination| Expression::Meta { key, destination }))
    } else {
        Ok(data
            .register(3)?
            .map(|source| Expression::SetMeta { key, source }))
    }
}

fn compare(data: &Said<'_>) -> Read {
    let comparison = Comparison::of(data.u32(2)?);
    let source = data.register(1)?;
    let bytes = data.value(3)?;
    Ok(source
        .zip(comparison)
        .map(|(source, comparison)| Expression::Compare {
            source,
            comparison,
            data: bytes,
        }))
}

fn bitwise(data: &Said<'_>) -> Read {
    // `NFTA_BITWISE_OP`: mask and exclusive-or, the one operation atomos
    // writes, where it is said at all.
    if data.u32_or(6, 0)? != 0 {
        return Ok(None);
    }
    let source = data.register(1)?;
    let destination = data.register(2)?;
    let length = data.u32(3)?;
    let mask = data.value(4)?;
    let xor = data.value(5)?;
    Ok(source
        .zip(destination)
        .map(|(source, destination)| Expression::Bitwise {
            source,
            destination,
            length,
            mask,
            xor,
        }))
}

fn range(data: &Said<'_>) -> Read {
    let operation = data.u32(2)?;
    let source = data.register(1)?;
    let from = data.value(3)?;
    let to = data.value(4)?;
    Ok(source
        .filter(|_| operation <= 1)
        .map(|source| Expression::Range {
            source,
            outside: operation == 1,
            from,
            to,
        }))
}

fn lookup(data: &Said<'_>) -> Read {
    let set = data.string(1)?;
    let source = data.register(2)?;
    let destination = if data.has(3) {
        match data.register(3)? {
            Some(register) => Some(register),
            None => return Ok(None),
        }
    } else {
        None
    };
    let flags = data.u32_or(5, 0)?;
    Ok(source
        .filter(|_| flags & !1 == 0)
        .map(|source| Expression::Lookup {
            source,
            set: SetReference::Named(set),
            destination,
            inverted: flags & 1 != 0,
        }))
}

fn immediate(data: &Said<'_>) -> Read {
    let destination = data.register(1)?;
    let inner = Said::of(data.get(2)?)?;
    let immediate = if inner.has(DATA_VERDICT) {
        Verdict::read(inner.get(DATA_VERDICT)?)?.map(Immediate::Verdict)
    } else {
        Some(Immediate::Value(inner.get(DATA_VALUE)?.to_vec()))
    };
    Ok(destination
        .zip(immediate)
        .map(|(destination, data)| Expression::Immediate { destination, data }))
}

fn ct(data: &Said<'_>) -> Read {
    let key = CtKey::of(data.u32(2)?);
    if data.has(4) {
        return Ok(key
            .zip(data.register(4)?)
            .filter(|_| !data.has(1) && !data.has(3))
            .map(|(key, source)| Expression::SetCt { key, source }));
    }
    let destination = data.register(1)?;
    let direction = match data.0.get(&3) {
        Some(value) => match Direction::of(attributes::u8_of(value)?) {
            Some(direction) => Some(direction),
            None => return Ok(None),
        },
        None => None,
    };
    Ok(key
        .zip(destination)
        .filter(|_| !data.has(4))
        .map(|(key, destination)| Expression::Ct {
            key,
            destination,
            direction,
        }))
}

fn fib(data: &Said<'_>) -> Read {
    let destination = data.register(1)?;
    let result = FibResult::of(data.u32(2)?);
    let flags = data.u32(3)?;
    Ok(destination
        .zip(result)
        .and_then(|(destination, result)| Fib::of(flags, result, destination))
        .map(Expression::Fib))
}

fn object(data: &Said<'_>) -> Read {
    let kind = ObjectKind::of(data.u32(1)?);
    let name = data.string(2)?;
    Ok(kind.map(|kind| Expression::Object { kind, name }))
}

fn log(data: &Said<'_>) -> Read {
    // A group, a snapshot's length, a queue's threshold or flags are of a
    // log atomos does not write.
    if data.has(1) || data.has(3) || data.has(4) || data.u32_or(6, 0)? != 0 {
        return Ok(None);
    }
    let prefix = if data.has(2) {
        Some(data.string(2)?)
    } else {
        None
    };
    Ok(Some(Expression::Log {
        prefix,
        level: data.u32_or(5, 4)?,
    }))
}

fn dynamic(data: &Said<'_>) -> Read {
    let set = data.string(1)?;
    let operation = Dynamic::of(data.u32(3)?);
    let key = data.register(4)?;
    let timeout = match data.0.get(&6) {
        Some(value) => Some(attributes::u64_network(value)?)
            .filter(|milliseconds| *milliseconds != 0)
            .map(Duration::from_millis),
        None => None,
    };
    // `NFT_DYNSET_F_INV` and data of a map are of a dynamic set atomos does
    // not write.
    if data.u32_or(9, 0)? & !DYNSET_EXPRESSIONS != 0 || data.has(5) {
        return Ok(None);
    }
    let mut expressions = Vec::new();
    if data.has(7) {
        expressions.push(Expression::read(data.get(7)?)?);
    }
    if data.has(10) {
        for element in attributes::read(data.get(10)?)? {
            if element.kind != LIST_ELEMENT {
                return Err(Malformed);
            }
            expressions.push(Expression::read(element.value)?);
        }
    }
    Ok(operation
        .zip(key)
        .map(|(operation, key)| Expression::Dynamic {
            operation,
            set,
            key,
            timeout,
            expressions,
        }))
}

fn connections(data: &Said<'_>) -> Read {
    let count = data.u32(1)?;
    let flags = data.u32_or(2, 0)?;
    Ok((flags & !1 == 0).then_some(Expression::Connections {
        count,
        over: flags & 1 != 0,
    }))
}

fn extension(data: &Said<'_>) -> Read {
    let extension = Extension::of(data.u32_or(6, 0)?);
    let kind = attributes::u8_of(data.get(2)?)?;
    let offset = data.u32(3)?;
    let length = data.u32(4)?;
    let flags = data.u32_or(5, 0)?;
    let access = if data.has(7) {
        data.register(7)?
            .filter(|_| flags == 0 && !data.has(1))
            .map(|source| Access::Write { source })
    } else {
        data.register(1)?
            .filter(|_| flags & !EXTHDR_PRESENT == 0)
            .map(|destination| Access::Load {
                destination,
                present: flags & EXTHDR_PRESENT != 0,
            })
    };
    Ok(extension
        .zip(access)
        .map(|(extension, access)| Expression::Extension {
            extension,
            kind,
            offset,
            length,
            access,
        }))
}

fn route(data: &Said<'_>) -> Read {
    let key = data.u32(2)?;
    Ok(data
        .register(1)?
        .filter(|_| key == RT_TCPMSS)
        .map(|destination| Expression::RouteSegment { destination }))
}

fn byte_order(data: &Said<'_>) -> Read {
    let source = data.register(1)?;
    let destination = data.register(2)?;
    let operation = data.u32(3)?;
    let length = data.u32(4)?;
    let size = data.u32(5)?;
    Ok(source
        .zip(destination)
        .filter(|_| operation <= 1)
        .map(|(source, destination)| Expression::ByteOrder {
            source,
            destination,
            to_host: operation == 0,
            length,
            size,
        }))
}

fn synproxy(data: &Said<'_>) -> Read {
    let mss = u16::from_be_bytes(data.get(1)?.try_into().map_err(|_| Malformed)?);
    let window_scale = attributes::u8_of(data.get(2)?)?;
    let flags = data.u32_or(3, 0)?;
    Ok(Some(Expression::Synproxy {
        mss,
        window_scale,
        flags,
    }))
}

impl Header {
    fn number(self) -> u32 {
        match self {
            Self::Link => 0,
            Self::Network => 1,
            Self::Transport => 2,
        }
    }

    fn of(number: u32) -> Option<Self> {
        [Self::Link, Self::Network, Self::Transport]
            .into_iter()
            .find(|header| header.number() == number)
    }

    fn word(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Network => "network",
            Self::Transport => "transport",
        }
    }
}

impl MetaKey {
    const ALL: [Self; 9] = [
        Self::Mark,
        Self::InputIndex,
        Self::OutputIndex,
        Self::InputName,
        Self::OutputName,
        Self::InputType,
        Self::SocketUser,
        Self::Family,
        Self::Protocol,
    ];

    fn number(self) -> u32 {
        match self {
            Self::Mark => 3,
            Self::InputIndex => 4,
            Self::OutputIndex => 5,
            Self::InputName => 6,
            Self::OutputName => 7,
            Self::InputType => 8,
            Self::SocketUser => 10,
            Self::Family => 15,
            Self::Protocol => 16,
        }
    }

    fn of(number: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.number() == number)
    }

    fn word(self) -> &'static str {
        match self {
            Self::Mark => "mark",
            Self::InputIndex => "iif",
            Self::OutputIndex => "oif",
            Self::InputName => "iifname",
            Self::OutputName => "oifname",
            Self::InputType => "iiftype",
            Self::SocketUser => "skuid",
            Self::Family => "nfproto",
            Self::Protocol => "l4proto",
        }
    }
}

impl CtKey {
    fn number(self) -> u32 {
        match self {
            Self::State => 0,
            Self::Direction => 1,
            Self::Mark => 3,
            Self::Expiration => 5,
            Self::DestinationPort => 12,
        }
    }

    fn of(number: u32) -> Option<Self> {
        [
            Self::State,
            Self::Direction,
            Self::Mark,
            Self::Expiration,
            Self::DestinationPort,
        ]
        .into_iter()
        .find(|key| key.number() == number)
    }

    fn word(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Direction => "direction",
            Self::Mark => "mark",
            Self::Expiration => "expiration",
            Self::DestinationPort => "proto_dst",
        }
    }
}

impl Direction {
    fn number(self) -> u8 {
        match self {
            Self::Original => 0,
            Self::Reply => 1,
        }
    }

    fn of(number: u8) -> Option<Self> {
        match number {
            0 => Some(Self::Original),
            1 => Some(Self::Reply),
            _ => None,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Reply => "reply",
        }
    }
}

impl Comparison {
    const ALL: [Self; 6] = [
        Self::Equal,
        Self::NotEqual,
        Self::Less,
        Self::LessOrEqual,
        Self::Greater,
        Self::GreaterOrEqual,
    ];

    fn number(self) -> u32 {
        match self {
            Self::Equal => 0,
            Self::NotEqual => 1,
            Self::Less => 2,
            Self::LessOrEqual => 3,
            Self::Greater => 4,
            Self::GreaterOrEqual => 5,
        }
    }

    fn of(number: u32) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.number() == number)
    }

    fn word(self) -> &'static str {
        match self {
            Self::Equal => "eq",
            Self::NotEqual => "neq",
            Self::Less => "lt",
            Self::LessOrEqual => "lte",
            Self::Greater => "gt",
            Self::GreaterOrEqual => "gte",
        }
    }
}

/// `NFTA_FIB_F_SADDR`, `_DADDR`, `_MARK`, `_IIF`, `_OIF` and `_PRESENT`.
const FIB_SOURCE: u32 = 1 << 0;
const FIB_DESTINATION: u32 = 1 << 1;
const FIB_MARK: u32 = 1 << 2;
const FIB_INPUT: u32 = 1 << 3;
const FIB_OUTPUT: u32 = 1 << 4;
const FIB_PRESENT: u32 = 1 << 5;

impl Fib {
    /// The kernel's flags of the question.
    fn flags(&self) -> u32 {
        let address = match self.address {
            FibAddress::Source => FIB_SOURCE,
            FibAddress::Destination => FIB_DESTINATION,
        };
        [
            (self.mark, FIB_MARK),
            (self.input, FIB_INPUT),
            (self.output, FIB_OUTPUT),
            (self.present, FIB_PRESENT),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .fold(address, |flags, (_, flag)| flags | flag)
    }

    /// The question `flags` ask; none for both addresses, neither, or a
    /// flag atomos does not write.
    fn of(flags: u32, result: FibResult, destination: Register) -> Option<Self> {
        let known = FIB_SOURCE | FIB_DESTINATION | FIB_MARK | FIB_INPUT | FIB_OUTPUT | FIB_PRESENT;
        let address = match flags & (FIB_SOURCE | FIB_DESTINATION) {
            FIB_SOURCE => FibAddress::Source,
            FIB_DESTINATION => FibAddress::Destination,
            _ => return None,
        };
        (flags & !known == 0).then_some(Self {
            address,
            mark: flags & FIB_MARK != 0,
            input: flags & FIB_INPUT != 0,
            output: flags & FIB_OUTPUT != 0,
            result,
            present: flags & FIB_PRESENT != 0,
            destination,
        })
    }
}

impl FibResult {
    fn number(self) -> u32 {
        match self {
            Self::OutputIndex => 1,
            Self::OutputName => 2,
            Self::AddressType => 3,
        }
    }

    fn of(number: u32) -> Option<Self> {
        [Self::OutputIndex, Self::OutputName, Self::AddressType]
            .into_iter()
            .find(|result| result.number() == number)
    }

    fn word(self) -> &'static str {
        match self {
            Self::OutputIndex => "oif",
            Self::OutputName => "oifname",
            Self::AddressType => "type",
        }
    }
}

impl Dynamic {
    fn number(self) -> u32 {
        match self {
            Self::Add => 0,
            Self::Update => 1,
            Self::Delete => 2,
        }
    }

    fn of(number: u32) -> Option<Self> {
        [Self::Add, Self::Update, Self::Delete]
            .into_iter()
            .find(|operation| operation.number() == number)
    }

    fn word(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

impl Extension {
    fn number(self) -> u32 {
        match self {
            Self::Ipv6 => 0,
            Self::TcpOption => 1,
        }
    }

    fn of(number: u32) -> Option<Self> {
        match number {
            0 => Some(Self::Ipv6),
            1 => Some(Self::TcpOption),
            _ => None,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Ipv6 => "ipv6",
            Self::TcpOption => "tcpopt",
        }
    }
}

/// `bytes` as nft says a value: each four bytes a 32-bit number in the
/// host's order, in eight hexadecimal digits, the last four filled with
/// nought.
#[must_use]
pub fn words(bytes: &[u8]) -> String {
    bytes
        .chunks(4)
        .map(|chunk| {
            let mut word = [0; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            format!("0x{:08x}", u32::from_le_bytes(word))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

impl fmt::Display for Expression {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per expression, each nft's line for it"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Payload {
                header,
                offset,
                length,
                destination,
            } => write!(
                formatter,
                "payload load {length}b @ {} header + {offset} => {destination}",
                header.word()
            ),
            Self::Meta { key, destination } => {
                write!(formatter, "meta load {} => {destination}", key.word())
            }
            Self::SetMeta { key, source } => {
                write!(formatter, "meta set {} with {source}", key.word())
            }
            Self::Compare {
                source,
                comparison,
                data,
            } => write!(
                formatter,
                "cmp {} {source} {}",
                comparison.word(),
                words(data)
            ),
            Self::Bitwise {
                source,
                destination,
                mask,
                xor,
                ..
            } => write!(
                formatter,
                "bitwise {destination} = ( {source} & {} ) ^ {}",
                words(mask),
                words(xor)
            ),
            Self::Range {
                source,
                outside,
                from,
                to,
            } => write!(
                formatter,
                "range {} {source} {} {}",
                if *outside { "neq" } else { "eq" },
                words(from),
                words(to)
            ),
            Self::Lookup {
                source,
                set,
                destination,
                inverted,
            } => {
                write!(formatter, "lookup {source} set {}", set.name())?;
                if let Some(destination) = destination {
                    write!(formatter, " d{destination}")?;
                }
                if *inverted {
                    formatter.write_str(" 0x1")?;
                }
                Ok(())
            }
            Self::Immediate { destination, data } => match data {
                Immediate::Verdict(verdict) => {
                    write!(formatter, "immediate {destination} {verdict}")
                }
                Immediate::Value(bytes) => {
                    write!(formatter, "immediate {destination} {}", words(bytes))
                }
            },
            Self::Ct {
                key,
                destination,
                direction,
            } => {
                write!(formatter, "ct load {} => {destination}", key.word())?;
                if let Some(direction) = direction {
                    write!(formatter, " , dir {}", direction.word())?;
                }
                Ok(())
            }
            Self::SetCt { key, source } => {
                write!(formatter, "ct set {} with {source}", key.word())
            }
            Self::TcpReset => write!(formatter, "reject type {REJECT_TCP_RST} code 0"),
            Self::SetPayload {
                header,
                offset,
                length,
                source,
                checksum,
            } => write!(
                formatter,
                "payload write {source} => {length}b @ {} header + {offset} csum_type \
                 {PAYLOAD_CSUM_INET} csum_off {checksum} csum_flags 0x0",
                header.word()
            ),
            Self::Fib(fib) => {
                let mut asked = vec![match fib.address {
                    FibAddress::Source => "saddr",
                    FibAddress::Destination => "daddr",
                }];
                for (on, word) in [(fib.mark, "mark"), (fib.input, "iif"), (fib.output, "oif")] {
                    if on {
                        asked.push(word);
                    }
                }
                write!(
                    formatter,
                    "fib {} {}{} => {}",
                    asked.join(" . "),
                    fib.result.word(),
                    if fib.present { " present" } else { "" },
                    fib.destination
                )
            }
            Self::Limit(limit) => limit.fmt(formatter),
            Self::Counter => formatter.write_str("counter pkts 0 bytes 0"),
            Self::Object { kind, name } => {
                write!(formatter, "objref type {} name {name}", kind.number())
            }
            Self::Log { prefix, level } => {
                formatter.write_str("log ")?;
                if let Some(prefix) = prefix {
                    write!(formatter, "prefix {prefix} ")?;
                }
                write!(formatter, "level {level}")
            }
            Self::Dynamic {
                operation,
                set,
                key,
                timeout,
                expressions,
            } => {
                write!(
                    formatter,
                    "dynset {} reg_key {} set {set}",
                    operation.word(),
                    key.0
                )?;
                if let Some(timeout) = timeout {
                    write!(formatter, " timeout {}ms", milliseconds(*timeout))?;
                }
                for expression in expressions {
                    write!(formatter, " expr [ {expression} ]")?;
                }
                Ok(())
            }
            Self::Connections { count, over } => {
                write!(
                    formatter,
                    "connlimit count {count} flags {}",
                    u32::from(*over)
                )
            }
            Self::Extension {
                extension,
                kind,
                offset,
                length,
                access,
            } => match access {
                Access::Load {
                    destination,
                    present,
                } => write!(
                    formatter,
                    "exthdr load {} {length}b @ {kind} + {offset}{} => {destination}",
                    extension.word(),
                    if *present { " present" } else { "" }
                ),
                Access::Write { source } => write!(
                    formatter,
                    "exthdr write {} {source} => {length}b @ {kind} + {offset}",
                    extension.word()
                ),
            },
            Self::RouteSegment { destination } => {
                write!(formatter, "rt load tcpmss => {destination}")
            }
            Self::ByteOrder {
                source,
                destination,
                to_host,
                length,
                size,
            } => write!(
                formatter,
                "byteorder {destination} = {}({source}, {size}, {length})",
                if *to_host { "ntoh" } else { "hton" }
            ),
            Self::Masquerade => formatter.write_str("masq"),
            Self::Redirect => formatter.write_str("redir"),
            Self::Synproxy {
                mss, window_scale, ..
            } => write!(formatter, "synproxy mss {mss} wscale {window_scale}"),
            Self::Notrack => formatter.write_str("notrack"),
            Self::Foreign(name) => write!(formatter, "{name} (foreign)"),
        }
    }
}

/// The expressions a rule's `NFTA_RULE_EXPRESSIONS` holds, in order.
///
/// # Errors
///
/// [`Malformed`] for an element that is no `NFTA_LIST_ELEM`, or an
/// expression's attributes of the wrong size.
pub(crate) fn read_list(bytes: &[u8]) -> Result<Vec<Expression>, Malformed> {
    attributes::read(bytes)?
        .into_iter()
        .map(|element| {
            if element.kind != LIST_ELEMENT {
                return Err(Malformed);
            }
            Expression::read(element.value)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::{any, proptest};

    use super::{
        Access, Anonymous, Comparison, CtKey, Direction, Dynamic, Expression, Extension, Fib,
        FibAddress, FibResult, Header, Immediate, Limit, MetaKey, ObjectKind, Register,
        SetReference, Unit, Verdict, read_list, words,
    };
    use crate::attributes::{Malformed, Writer};
    use crate::nftables::sets::{Element, Field, Key, Value};

    /// A minute, in the milliseconds the kernel's attributes say a dynamic
    /// set update's timeout in.
    const MINUTE: u64 = 60_000;

    fn reg(index: u32) -> Register {
        Register::word(index).expect("a register")
    }

    /// One expression of every kind, each with the fields it has set
    /// otherwise than its least.
    fn every() -> Vec<Expression> {
        let mut every = loads_and_verdicts();
        every.extend(stateful_and_others());
        every
    }

    /// The expressions that load, compare and decide, of [`every`].
    fn loads_and_verdicts() -> Vec<Expression> {
        vec![
            Expression::Payload {
                header: Header::Link,
                offset: 6,
                length: 6,
                destination: reg(5),
            },
            Expression::Meta {
                key: MetaKey::SocketUser,
                destination: reg(0),
            },
            Expression::SetMeta {
                key: MetaKey::Mark,
                source: reg(1),
            },
            Expression::Compare {
                source: reg(2),
                comparison: Comparison::GreaterOrEqual,
                data: vec![1, 2, 3],
            },
            Expression::Bitwise {
                source: reg(0),
                destination: reg(4),
                length: 2,
                mask: vec![0x3f, 0xff],
                xor: vec![0, 1],
            },
            Expression::Range {
                source: reg(0),
                outside: true,
                from: vec![0, 1],
                to: vec![0, 9],
            },
            Expression::Lookup {
                source: reg(0),
                set: SetReference::Named("bogons".to_owned()),
                destination: Some(reg(8)),
                inverted: true,
            },
            Expression::Immediate {
                destination: Register::VERDICT,
                data: Immediate::Verdict(Verdict::Goto("early".to_owned())),
            },
            Expression::Immediate {
                destination: Register::VERDICT,
                data: Immediate::Verdict(Verdict::Jump("late".to_owned())),
            },
            Expression::Immediate {
                destination: Register::VERDICT,
                data: Immediate::Verdict(Verdict::Return),
            },
            Expression::Immediate {
                destination: Register::VERDICT,
                data: Immediate::Verdict(Verdict::Continue),
            },
            Expression::Immediate {
                destination: reg(0),
                data: Immediate::Value(vec![0x65, 0, 0, 0]),
            },
            Expression::Ct {
                key: CtKey::DestinationPort,
                destination: reg(0),
                direction: Some(Direction::Reply),
            },
            Expression::Fib(Fib {
                address: FibAddress::Destination,
                mark: true,
                input: false,
                output: true,
                result: FibResult::OutputName,
                present: false,
                destination: reg(0),
            }),
        ]
    }

    /// The stateful expressions and those that change the packet, of
    /// [`every`].
    fn stateful_and_others() -> Vec<Expression> {
        let limit = Limit {
            rate: 1_280_000,
            unit: Unit::Week,
            burst: 131_072,
            bytes: true,
            over: true,
        };
        vec![
            Expression::Limit(limit),
            Expression::Counter,
            Expression::Object {
                kind: ObjectKind::CtTimeout,
                name: "translated".to_owned(),
            },
            Expression::Log {
                prefix: None,
                level: 7,
            },
            Expression::Dynamic {
                operation: Dynamic::Delete,
                set: "seen".to_owned(),
                key: reg(0),
                timeout: Some(Duration::from_millis(MINUTE)),
                expressions: vec![Expression::Limit(limit), Expression::Counter],
            },
            Expression::Dynamic {
                operation: Dynamic::Add,
                set: "many".to_owned(),
                key: reg(0),
                timeout: None,
                expressions: vec![Expression::Connections {
                    count: 8,
                    over: false,
                }],
            },
            Expression::Extension {
                extension: Extension::Ipv6,
                kind: 44,
                offset: 2,
                length: 2,
                access: Access::Load {
                    destination: reg(0),
                    present: false,
                },
            },
            Expression::Extension {
                extension: Extension::TcpOption,
                kind: 2,
                offset: 2,
                length: 2,
                access: Access::Write { source: reg(0) },
            },
            Expression::RouteSegment {
                destination: reg(0),
            },
            Expression::ByteOrder {
                source: reg(0),
                destination: reg(1),
                to_host: true,
                length: 4,
                size: 2,
            },
            Expression::Masquerade,
            Expression::Redirect,
            Expression::Synproxy {
                mss: 1460,
                window_scale: 7,
                flags: super::synproxy::SACK,
            },
            Expression::Notrack,
        ]
    }

    /// `expressions` written as a rule's list, with `id` for a set of its
    /// own.
    fn written(expressions: &[Expression], id: Option<u32>) -> Vec<u8> {
        let mut writer = Writer::new();
        for expression in expressions {
            expression.write(&mut writer, id);
        }
        writer.bytes().expect("written").into_vec()
    }

    /// One element of a list: `name` and the attributes `data` writes.
    fn element(name: &str, data: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.nest(1, |inner| {
            inner.string(1, name).nest(2, data);
        });
        writer.bytes().expect("written").into_vec()
    }

    /// Verifies: REQ-NETLINK-47. Technique: partition, every expression.
    /// Oracle: relation (written, then read back).
    /// Every expression atomos writes is read back from its attributes as
    /// the same expression.
    #[test]
    fn every_expression_is_read_back_as_written() {
        let every = every();
        assert_eq!(read_list(&written(&every, None)), Ok(every));
    }

    /// Verifies: REQ-NETLINK-47. Technique: partition. Oracle:
    /// specification, `NFTA_LOOKUP_SET_ID`.
    /// A lookup in a set of the rule's own names it by nft's name for it
    /// and the number its transaction gives it; read back, it is the set of
    /// that name.
    #[test]
    fn a_set_of_the_rule_s_own_is_looked_up_by_its_number() {
        let own = |data| {
            SetReference::Anonymous(Anonymous {
                key: Key::of(Field::Interface),
                interval: false,
                data,
                elements: vec![
                    Element::of(
                        &Key::of(Field::Interface),
                        &[Value::interface("lo").expect("a name")],
                    )
                    .expect("an element"),
                ],
            })
        };
        let lookup = |set| Expression::Lookup {
            source: reg(0),
            set,
            destination: None,
            inverted: false,
        };
        let bytes = written(&[lookup(own(None))], Some(7));
        assert!(
            bytes
                .windows(8)
                .any(|window| window == [8, 0, 4, 0x40, 0, 0, 0, 7]),
            "NFTA_LOOKUP_SET_ID 7"
        );
        assert_eq!(
            read_list(&bytes),
            Ok(vec![lookup(SetReference::Named("__set%d".to_owned()))])
        );
        assert_eq!(
            lookup(own(Some(Field::Mark))).to_string(),
            "lookup reg 1 set __map%d"
        );
        let unnumbered = written(&[lookup(own(None))], None);
        assert!(
            !unnumbered
                .windows(4)
                .any(|window| window == [8, 0, 4, 0x40])
        );
    }

    /// Verifies: REQ-NETLINK-47. Technique: boundary. Oracle:
    /// specification, `nft_dump_register`.
    /// A 32-bit register is said by the 128-bit register it begins where
    /// it begins one, by its own number otherwise; either number reads as
    /// the one register; a number no register has is none.
    #[test]
    fn a_register_is_said_by_the_number_the_kernel_says_it_by() {
        assert_eq!(Register::word(0).map(Register::number), Some(1));
        assert_eq!(Register::word(4).map(Register::number), Some(2));
        assert_eq!(Register::word(5).map(Register::number), Some(13));
        assert_eq!(Register::word(12).map(Register::number), Some(4));
        assert_eq!(Register::word(15).map(Register::number), Some(23));
        assert_eq!(Register::word(16), None);
        assert_eq!(Register::of(8), Register::of(1));
        assert_eq!(Register::of(12), Register::of(2));
        assert_eq!(Register::of(9).map(Register::number), Some(9));
        assert_eq!(Register::of(0), Some(Register::VERDICT));
        for none in [5, 6, 7, 24, u32::MAX] {
            assert_eq!(Register::of(none), None, "{none}");
        }
        assert_eq!(Register::VERDICT.to_string(), "reg 0");
    }

    /// Verifies: REQ-NETLINK-47. Technique: partition, each thing atomos
    /// does not write. Oracle: specification.
    /// An expression atomos does not write -- another name, a meta key, a
    /// comparison, a header, a base's flags, a unit, a shift, a verdict's
    /// code, a log's group, an inverted or mapping dynamic set, a write of
    /// a checksum -- is read as foreign by its name.
    #[test]
    fn what_atomos_does_not_write_is_read_as_foreign() {
        let foreign: Vec<(&str, Vec<u8>)> = vec![
            ("quota", element("quota", |_| {})),
            (
                "meta",
                element("meta", |data| {
                    data.u32_network(1, 1).u32_network(2, 99);
                }),
            ),
            (
                "cmp",
                element("cmp", |data| {
                    data.u32_network(1, 1).u32_network(2, 9);
                    super::value(data, 3, &[1]);
                }),
            ),
            (
                "payload",
                element("payload", |data| {
                    data.u32_network(1, 1)
                        .u32_network(2, 3)
                        .u32_network(3, 0)
                        .u32_network(4, 1);
                }),
            ),
            (
                "fib",
                element("fib", |data| {
                    data.u32_network(1, 1).u32_network(2, 1).u32_network(3, 3);
                }),
            ),
            (
                "limit",
                element("limit", |data| {
                    data.put(1, &1_u64.to_be_bytes())
                        .put(2, &7_u64.to_be_bytes());
                }),
            ),
            (
                "bitwise",
                element("bitwise", |data| {
                    data.u32_network(6, 1);
                }),
            ),
            (
                "immediate",
                element("immediate", |data| {
                    data.u32_network(1, 0).nest(2, |inner| {
                        inner.nest(2, |verdict| {
                            verdict.put(1, &(-2_i32).to_be_bytes());
                        });
                    });
                }),
            ),
            (
                "log",
                element("log", |data| {
                    data.u32_network(1, 5);
                }),
            ),
            (
                "dynset",
                element("dynset", |data| {
                    data.string(1, "seen")
                        .u32_network(3, 1)
                        .u32_network(4, 1)
                        .u32_network(9, 1);
                }),
            ),
            (
                "payload",
                element("payload", |data| {
                    data.u32_network(1, 1)
                        .u32_network(2, 1)
                        .u32_network(3, 0)
                        .u32_network(4, 1)
                        .u32_network(5, 1);
                }),
            ),
            (
                "masq",
                element("masq", |data| {
                    data.u32_network(1, 4);
                }),
            ),
        ];
        for (name, bytes) in foreign {
            assert_eq!(
                read_list(&bytes),
                Ok(vec![Expression::Foreign(name.to_owned())]),
                "{name}"
            );
            assert_eq!(
                Expression::Foreign(name.to_owned()).to_string(),
                format!("{name} (foreign)")
            );
        }
    }

    /// Verifies: REQ-NETLINK-47. Technique: partition -- a value of each
    /// kind no rule of atomos's holds. Oracle: specification
    /// (`NFTA_LOOKUP_DREG`, `NFTA_CT_DIRECTION`, `NFTA_EXTHDR_OP`,
    /// `NFTA_DYNSET_EXPRESSIONS`).
    /// A lookup into no register, a connection's direction of neither way
    /// and an extension header of no kind atomos writes are read as
    /// foreign; a dynamic set's expressions holding another element than a
    /// list's refuse the list; a foreign expression is written by its name
    /// and read back as foreign.
    #[test]
    fn a_value_of_no_kind_atomos_writes_is_foreign_and_a_foreign_one_keeps_its_name() {
        let foreign = [
            (
                "lookup",
                element("lookup", |data| {
                    data.string(1, "bogons").u32_network(2, 1).u32_network(3, 5);
                }),
            ),
            (
                "ct",
                element("ct", |data| {
                    data.u32_network(1, 1).u32_network(2, 12).put(3, &[5]);
                }),
            ),
            (
                "exthdr",
                element("exthdr", |data| {
                    data.u32_network(1, 1)
                        .put(2, &[44])
                        .u32_network(3, 0)
                        .u32_network(4, 2)
                        .u32_network(6, 5);
                }),
            ),
        ];
        for (name, bytes) in foreign {
            assert_eq!(
                read_list(&bytes),
                Ok(vec![Expression::Foreign(name.to_owned())]),
                "{name}"
            );
        }
        let listed = element("dynset", |data| {
            data.string(1, "seen")
                .u32_network(3, 1)
                .u32_network(4, 1)
                .u32_network(9, super::DYNSET_EXPRESSIONS)
                .nest(10, |list| {
                    list.nest(2, |_| {});
                });
        });
        assert_eq!(read_list(&listed), Err(Malformed));
        let quota = vec![Expression::Foreign("quota".to_owned())];
        assert_eq!(read_list(&written(&quota, None)), Ok(quota));
    }

    /// Verifies: REQ-NETLINK-47. Technique: partition -- the words no
    /// expression of `every` says. Oracle: the real program, libnftnl's
    /// words.
    /// A rate per hour and per day, the outgoing interface's index and
    /// every comparison are said in nft's words.
    #[test]
    fn every_unit_key_and_comparison_is_said_in_nft_s_word() {
        for (unit, word) in [(Unit::Hour, "hour"), (Unit::Day, "day")] {
            let limit = Limit {
                rate: 10,
                unit,
                burst: 0,
                bytes: false,
                over: false,
            };
            assert_eq!(
                limit.to_string(),
                format!("limit rate 10/{word} burst 0 type packets flags 0x0")
            );
        }
        let oif = Expression::Meta {
            key: MetaKey::OutputIndex,
            destination: reg(1),
        };
        assert!(oif.to_string().starts_with("meta load oif => "), "{oif}");
        for (comparison, word) in [
            (Comparison::Equal, "eq"),
            (Comparison::NotEqual, "neq"),
            (Comparison::Less, "lt"),
            (Comparison::LessOrEqual, "lte"),
            (Comparison::Greater, "gt"),
            (Comparison::GreaterOrEqual, "gte"),
        ] {
            let compare = Expression::Compare {
                source: reg(1),
                comparison,
                data: vec![1],
            };
            assert!(
                compare.to_string().starts_with(&format!("cmp {word} ")),
                "{compare}"
            );
        }
    }

    /// Verifies: REQ-NETLINK-47, REQ-NETLINK-4. Technique: partition.
    /// Oracle: specification.
    /// An expression with no name, a number of the wrong size, an element
    /// of another kind in the list refuses the list.
    #[test]
    fn an_expression_of_the_wrong_size_refuses_the_list() {
        assert_eq!(read_list(&[]), Ok(Vec::new()));
        assert_eq!(read_list(&element("counter", |_| {})[..6]), Err(Malformed));
        let mut writer = Writer::new();
        writer.nest(1, |inner| {
            inner.u32_network(2, 1);
        });
        assert_eq!(read_list(&writer.bytes().expect("written")), Err(Malformed));
        let short = element("cmp", |data| {
            data.put(1, &[1, 0]);
        });
        assert_eq!(read_list(&short), Err(Malformed));
        let mut writer = Writer::new();
        writer.nest(2, |inner| {
            inner.string(1, "counter");
        });
        assert_eq!(read_list(&writer.bytes().expect("written")), Err(Malformed));
    }

    /// Verifies: REQ-NETLINK-47. Technique: partition. Oracle: the real
    /// program, libnftnl's lines as `nft --debug=netlink` prints them.
    /// Each expression is said in nft's one line for it, a value as its
    /// 32-bit words in the host's order.
    #[test]
    fn each_expression_is_said_as_nft_says_it() {
        assert_eq!(words(&[0x6c, 0x6f]), "0x00006f6c");
        assert_eq!(words(&[1, 2, 3, 4, 5]), "0x04030201 0x00000005");
        let said: Vec<String> = every().iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "payload load 6b @ link header + 6 => reg 13",
                "meta load skuid => reg 1",
                "meta set mark with reg 9",
                "cmp gte reg 10 0x00030201",
                "bitwise reg 2 = ( reg 1 & 0x0000ff3f ) ^ 0x00000100",
                "range neq reg 1 0x00000100 0x00000900",
                "lookup reg 1 set bogons dreg 3 0x1",
                "immediate reg 0 goto -> early",
                "immediate reg 0 jump -> late",
                "immediate reg 0 return",
                "immediate reg 0 continue",
                "immediate reg 1 0x00000065",
                "ct load proto_dst => reg 1 , dir reply",
                "fib daddr . mark . oif oifname => reg 1",
                "limit rate 1280000/week burst 131072 type bytes flags 0x1",
                "counter pkts 0 bytes 0",
                "objref type 7 name translated",
                "log level 7",
                "dynset delete reg_key 1 set seen timeout 60000ms expr [ limit rate \
                 1280000/week burst 131072 type bytes flags 0x1 ] expr [ counter pkts 0 bytes 0 ]",
                "dynset add reg_key 1 set many expr [ connlimit count 8 flags 0 ]",
                "exthdr load ipv6 2b @ 44 + 2 => reg 1",
                "exthdr write tcpopt reg 1 => 2b @ 2 + 2",
                "rt load tcpmss => reg 1",
                "byteorder reg 9 = ntoh(reg 1, 2, 4)",
                "masq",
                "redir",
                "synproxy mss 1460 wscale 7",
                "notrack",
            ]
        );
        for unit in [
            Unit::Second,
            Unit::Minute,
            Unit::Hour,
            Unit::Day,
            Unit::Week,
        ] {
            assert_eq!(Unit::of(unit.seconds()), Some(unit));
        }
        assert_eq!(Unit::of(2), None);
        for kind in [
            ObjectKind::Counter,
            ObjectKind::Limit,
            ObjectKind::CtTimeout,
        ] {
            assert_eq!(ObjectKind::of(kind.number()), Some(kind));
        }
        assert_eq!(ObjectKind::of(2), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-47. Technique: property. Oracle: relation.
        /// Property: a comparison of any register, any comparison and any
        /// value of up to 64 bytes is read back as written.
        #[test]
        fn comparisons_are_read_back_as_written(
            index in 0_u32..16,
            comparison in 0_u32..6,
            data in proptest::collection::vec(any::<u8>(), 1..64),
        ) {
            let compare = Expression::Compare {
                source: reg(index),
                comparison: Comparison::of(comparison).expect("a comparison"),
                data,
            };
            proptest::prop_assert_eq!(
                read_list(&written(std::slice::from_ref(&compare), None)),
                Ok(vec![compare])
            );
        }

        /// Verifies: REQ-NETLINK-47, REQ-NETLINK-4. Technique: property.
        /// Oracle: invariant.
        /// Property: any bytes are read as expressions or refused, never a
        /// panic.
        #[test]
        fn any_bytes_are_read_as_expressions_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = read_list(&bytes);
            let _ = Expression::read(&bytes);
        }
    }
}
