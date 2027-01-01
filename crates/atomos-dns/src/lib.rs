// SPDX-License-Identifier: Apache-2.0

//! DNS's wire format, read and written once (decision 0271; RFC 1035
//! section 4).
//!
//! - [`name`]: a domain name -- its labels, the bounds RFC 1035 sets them,
//!   its text and its order -- the one reader of a name compressed by
//!   pointers, and the one rule of a host name's text (RFC 1123) and of a
//!   name of the project's.
//! - [`message`]: a message's header, its questions and its records, read
//!   from any bytes and written with their names compressed, and the
//!   reply to a query.
//! - [`writer`]: a message written record by record, each name a pointer
//!   back to where it, or a suffix of it, stands earlier in the same
//!   message (RFC 1035 section 4.1.4), by unicast DNS's rules or multicast
//!   DNS's; a question or a record left out whole where it would pass a
//!   size limit.
//! - [`edns`]: what a message says in EDNS's OPT record (RFC 6891), its
//!   Extended DNS Errors among it (RFC 8914).
//! - [`dnssec`]: DNSSEC's records -- a zone's key and its tag, a signature
//!   over a set and what it is computed over, the proof of what is not
//!   there (RFC 4034) -- the signing and verifying the caller's.
//! - [`presentation`]: a record as the line a zone file holds (RFC 1035
//!   section 5.1), as Unbound's `local-data` reads it.
//! - [`tsig`]: a transaction signature's framing (RFC 8945): the record
//!   split off a message, what its MAC is computed over, and a message
//!   signed with one -- the MAC itself is the caller's.
//! - [`tcp`]: a message on a stream after its two octets of length (RFC
//!   1035 section 4.2.2), as DNS over TCP and DNS over TLS carry it.
//! - [`svcb`]: a service binding's parameters (RFC 9460 section 2.2), read
//!   and written once, for an SVCB record and for the encrypted resolvers
//!   DHCP and IPv6's router advertisements name (RFC 9463).
//!
//! Every byte a reader here is handed may come from anyone on a network: a
//! resolver's answer, a zone's primary server, a printer on the link, a
//! DHCP server's search list. So a reader is total -- it ends in a value or
//! an [`Error`] that says where the bytes broke which rule, never in a
//! panic or a loop -- and nothing it reads is believed of a length it says.
//! A compression pointer points strictly back, before where the name, or
//! the part the last pointer reached, began (RFC 9267 section 2); a name
//! follows at most [`name::MOST_POINTERS`] of them and is at most 255
//! bytes on the wire, a label at most 63.
//!
//! The crate opens nothing and holds no state: an exchange with a server
//! over a socket is `atomos-dns-exchange`'s, above it -- the time
//! service's, the threat feeds', the dynamic DNS client's and the
//! configuration's probe's -- and mDNS's browse, DHCP's option 119, the
//! test daemon's resolvers and provider and the engine's test world each
//! open their own socket and hand it bytes -- or, for [`tcp`]'s framing,
//! the stream, which it reads and writes and does nothing else with.

#![forbid(unsafe_code)]

pub mod dnssec;
pub mod edns;
pub mod message;
pub mod name;
pub mod presentation;
pub mod svcb;
pub mod tcp;
pub mod tsig;
pub mod writer;

/// The port DNS is asked on, over UDP and TCP alike (RFC 1035 section 4.2).
pub const PORT: u16 = 53;

/// The port DNS over TLS is asked on (RFC 7858 section 3.1).
pub const TLS_PORT: u16 = 853;

atomos_error::error! {
    /// Why bytes or text are no DNS message or name, or a value is none a
    /// message carries: the rule broken, and the byte it was found at -- of the
    /// message or text read, or of the message being written.
    #[error("{fault} at byte {at}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// Where.
        pub at: usize,
        /// What.
        pub fault: Fault,
    }
}

impl Error {
    /// `fault`, found at `at`.
    #[must_use]
    pub const fn new(at: usize, fault: Fault) -> Self {
        Self { at, fault }
    }
}

atomos_error::error! {
    /// A rule of DNS's wire format or text broken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// Fewer bytes than the twelve of a header.
        #[error("a message shorter than its header")]
        HeaderCutShort,
        /// More bytes than any transport carries in one message: UDP's and
        /// TCP's two bytes of length both end at 65,535 (RFC 1035 section
        /// 4.2).
        #[error("a message longer than 65,535 bytes")]
        MessageTooLong,
        /// A name whose next length byte lies past the end.
        #[error("a name that runs past the end")]
        NamePastEnd,
        /// A label whose bytes run past the end.
        #[error("a label that runs past the end")]
        LabelPastEnd,
        /// A compression pointer of one byte (RFC 1035 section 4.1.4).
        #[error("a compression pointer cut short")]
        PointerCutShort,
        /// A compression pointer before the first byte a name may begin at: a
        /// message's header.
        #[error("a compression pointer before where names begin")]
        PointerBeforeNames,
        /// A compression pointer that does not point before where the name, or
        /// the part of it the last pointer reached, began: one that could loop
        /// (RFC 9267 section 2).
        #[error("a compression pointer that does not point back")]
        PointerNotBackward,
        /// More compression pointers than a name of 255 bytes may have labels.
        #[error("a name that follows more compression pointers than it may have labels")]
        TooManyPointers,
        /// A length byte of the two kinds DNS reserves, `01` and `10` in its top
        /// bits (RFC 6891 section 5).
        #[error("a label of a type DNS reserves")]
        ReservedLabelType,
        /// A name longer than 255 bytes on the wire (RFC 1035 section 2.3.4).
        #[error("a name longer than 255 bytes")]
        NameTooLong,
        /// An empty label anywhere but as the root's.
        #[error("an empty label")]
        EmptyLabel,
        /// A label longer than 63 bytes (RFC 1035 section 2.3.4).
        #[error("a label longer than 63 bytes")]
        LabelTooLong,
        /// A character a host name has none of: letters, digits and hyphens
        /// alone, apart by dots (RFC 1123 section 2.1).
        #[error("a character no host name has")]
        HostCharacter,
        /// A host name's label that begins or ends with a hyphen (RFC 952).
        #[error("a host name's label that begins or ends with a hyphen")]
        HyphenAtLabelEdge,
        /// A host name whose last label is a number as `inet_aton(3)` reads
        /// one, which no top-level domain is (RFC 1123 section 2.1, RFC 3696
        /// section 2): `127.1` is an address, never a host's name.
        #[error("a host name whose last label is a number")]
        NumberAsTopLabel,
        /// A backslash in a name's text followed by neither a character nor
        /// three digits.
        #[error("a backslash that escapes nothing")]
        EscapeOfNothing,
        /// A backslash followed by fewer than three digits.
        #[error("an escape of fewer than three digits")]
        EscapeCutShort,
        /// A backslash and three digits above 255.
        #[error("an escape above 255")]
        EscapeAboveByte,
        /// A question's or a record's fixed fields past the end.
        #[error("a field that runs past the end")]
        FieldPastEnd,
        /// A record's data said longer than the message holds.
        #[error("a record's data that runs past the end")]
        DataPastEnd,
        /// A record's data of a length its type cannot have: an A of other than
        /// four bytes, an AAAA of other than sixteen.
        #[error("a record's data of a length its type does not have")]
        DataLength,
        /// A record's data that its fields do not fill exactly: a name or a
        /// field that ends before its data does, or runs on past it.
        #[error("a record's data that its fields do not fill")]
        DataNotFilled,
        /// A TXT record's string said longer than the record's data.
        #[error("a text string that runs past its record's data")]
        TextPastData,
        /// Bytes after the last record a header counts.
        #[error("bytes after the last record")]
        TrailingBytes,
        /// A transaction signature anywhere but as the last additional record
        /// (RFC 8945 section 5.1).
        #[error("a transaction signature that is not the message's last record")]
        SignatureNotLast,
        /// A transaction signature of a class other than ANY, or a time to live
        /// other than none (RFC 8945 section 4.2).
        #[error("a transaction signature of a class other than ANY or kept for a time")]
        SignatureClass,
        /// A name compressed in the data of a type that allows none: a
        /// transaction signature's algorithm (RFC 8945 section 4.2, RFC 3597
        /// section 4).
        #[error("a compressed name where its record's type allows none")]
        NameCompressed,
        /// A section of more entries than a header's count can say.
        #[error("a section of more than 65,535 entries")]
        SectionTooLong,
        /// A question written after a record, or a record after one of a later
        /// section: a message's parts lie in their order (RFC 1035 section
        /// 4.1).
        #[error("a question or record written after a later part of its message")]
        SectionOutOfOrder,
        /// A text string longer than its length byte can say.
        #[error("a text string longer than 255 bytes")]
        TextStringTooLong,
        /// A record's data, or a field of it, longer than its length can say.
        #[error("a record's data longer than 65,535 bytes")]
        DataTooLong,
        /// A transaction signature's time beyond its 48 bits (RFC 8945 section
        /// 4.2).
        #[error("a signing time beyond 48 bits")]
        TimeBeyond48Bits,
        /// A service parameter whose key and length, or whose value, run past
        /// the end (RFC 9460 section 2.2).
        #[error("a service parameter that runs past the end")]
        ParamPastEnd,
        /// A service parameter's key not above the one before it: the keys are
        /// strictly increasing, so no key is there twice (RFC 9460 section
        /// 2.2).
        #[error("a service parameter's key not above the one before it")]
        KeysNotIncreasing,
        /// A service parameter's value of a length its key does not have: an
        /// empty `mandatory`, `alpn`, `ipv4hint` or `ipv6hint`, a `mandatory` of
        /// an odd length, addresses that end within one, a `port` of other than
        /// two bytes, a `no-default-alpn` that is not empty (RFC 9460 sections
        /// 7 and 8).
        #[error("a service parameter's value of a length its key does not have")]
        ParamValueLength,
        /// An `alpn` protocol identifier of no bytes (RFC 9460 section 7.1.1).
        #[error("an empty protocol identifier")]
        AlpnIdEmpty,
        /// An `alpn` protocol identifier said longer than the rest of its
        /// value.
        #[error("a protocol identifier that runs past its parameter's value")]
        AlpnIdPastValue,
        /// A protocol identifier longer than its length byte can say.
        #[error("a protocol identifier longer than 255 bytes")]
        AlpnIdTooLong,
        /// A `mandatory` list that lists `mandatory` itself (RFC 9460 section
        /// 8).
        #[error("a mandatory list that lists itself")]
        MandatoryListsItself,
        /// A key of a `mandatory` list not above the one before it (RFC 9460
        /// section 8).
        #[error("a mandatory key not above the one before it")]
        MandatoryNotIncreasing,
        /// A key a `mandatory` list names that no parameter has (RFC 9460
        /// section 8).
        #[error("a mandatory key with no parameter of its own")]
        MandatoryKeyAbsent,
        /// `no-default-alpn` without `alpn` (RFC 9460 section 7.1.1).
        #[error("no-default-alpn without alpn")]
        NoDefaultAlpnAlone,
        /// A DNS over HTTPS path that is no UTF-8 (RFC 9461 section 5).
        #[error("a DoH path that is no UTF-8")]
        PathNotUtf8,
        /// A service parameter's value longer than its two bytes of length can
        /// say.
        #[error("a service parameter's value longer than 65,535 bytes")]
        ParamTooLong,
        /// A message with more than one OPT record, which a server answers
        /// FORMERR (RFC 6891 section 6.1.1).
        #[error("a message with more than one OPT record")]
        OptTwice,
        /// A record of another type read as EDNS's OPT.
        #[error("a record that is no OPT read as one")]
        NoOpt,
        /// An EDNS attribute whose code, length or value runs past its
        /// record's data (RFC 6891 section 6.1.2), or an Extended DNS Error
        /// shorter than its info code (RFC 8914 section 2).
        #[error("an EDNS attribute that runs past its record's data")]
        AttributePastData,
        /// An Extended DNS Error's text that is no UTF-8 (RFC 8914 section 2).
        #[error("an Extended DNS Error's text that is no UTF-8")]
        TextNotUtf8,
        /// A type bitmap whose windows are out of order, empty, longer than 32
        /// octets, past the data's end or ending in a zero octet (RFC 4034
        /// section 4.1.2).
        #[error("a type bitmap that breaks RFC 4034's rules")]
        TypeBitmap,
        /// A record handed for a signature over a set it is not of: another
        /// type than the signature covers, an owner of fewer labels than it
        /// says (RFC 4034 section 3.1.3), or another owner or class than the
        /// set's other records.
        #[error("a record of another set than its signature covers")]
        NotTheSet,
        /// A record of a type whose data holds names DNSSEC's canonical form
        /// writes in lower case (RFC 4034 section 6.2) and this crate does not
        /// read.
        #[error("a record whose canonical form this crate cannot write")]
        CanonicalFormUnread,
    }
}

impl Fault {
    /// Whether it says the bytes ended within a question or a record: a
    /// name, a field or a record's data that ran on past the last byte.
    pub(crate) const fn runs_past_the_end(self) -> bool {
        matches!(
            self,
            Self::NamePastEnd
                | Self::LabelPastEnd
                | Self::PointerCutShort
                | Self::FieldPastEnd
                | Self::DataPastEnd
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Fault};

    #[test]
    fn an_error_says_its_rule_and_where() {
        assert_eq!(
            Error::new(19, Fault::PointerNotBackward).to_string(),
            "a compression pointer that does not point back at byte 19"
        );
    }
}
