// SPDX-License-Identifier: Apache-2.0

//! DHCP's options by their codes (RFC 2132 and the RFCs after it), and what
//! the bytes of each kind mean: one reader of each kind, which says why bytes
//! are not one, and one writer.
//!
//! An option is read only when a reader asks it, so that one nobody uses
//! cannot refuse a message (`crate::message`); what a reader then does with
//! a malformed one is its own business: the lease policy leaves a malformed
//! optional option out and says so, and refuses a lease whose required one
//! is malformed (`crate::lease`).

use std::net::{IpAddr, Ipv4Addr};

use atomos_ip_address::Prefix;

use crate::name::DomainName;

/// Padding, which has no length (RFC 2132, section 3.1).
pub const PAD: u8 = 0;
/// The subnet mask (section 3.3).
pub const SUBNET_MASK: u8 = 1;
/// The routers on the client's subnet, in order of preference (section 3.5).
pub const ROUTER: u8 = 3;
/// The name servers (section 3.8).
pub const DOMAIN_NAME_SERVER: u8 = 6;
/// The client's host name (section 3.14).
pub const HOST_NAME: u8 = 12;
/// The domain the client's names are under (section 3.17).
pub const DOMAIN_NAME: u8 = 15;
/// The interface's MTU (section 5.1).
pub const INTERFACE_MTU: u8 = 26;
/// The subnet's broadcast address (section 5.3).
pub const BROADCAST_ADDRESS: u8 = 28;
/// Static routes, by the classful networks of their destinations (section
/// 5.8): never asked for, and never applied.
pub const STATIC_ROUTE: u8 = 33;
/// NTP's servers (section 8.3).
pub const NTP_SERVERS: u8 = 42;
/// What the vendor specifies (section 8.4): where an Android hotspot says it
/// is metered.
pub const VENDOR_SPECIFIC: u8 = 43;
/// The address a client asks for (section 9.1).
pub const REQUESTED_ADDRESS: u8 = 50;
/// How long the lease lasts (section 9.2).
pub const LEASE_TIME: u8 = 51;
/// Which of the fixed fields carry options (section 9.3).
pub const OVERLOAD: u8 = 52;
/// What the message is (section 9.6).
pub const MESSAGE_TYPE: u8 = 53;
/// The server's identifier (section 9.7).
pub const SERVER_IDENTIFIER: u8 = 54;
/// The options a client asks for (section 9.8).
pub const PARAMETER_REQUEST_LIST: u8 = 55;
/// A server's or a client's text, saying why (section 9.9).
pub const MESSAGE: u8 = 56;
/// The longest message a client takes (section 9.10).
pub const MAXIMUM_MESSAGE_SIZE: u8 = 57;
/// When the client renews (T1, section 9.11).
pub const RENEWAL_TIME: u8 = 58;
/// When the client rebinds (T2, section 9.12).
pub const REBINDING_TIME: u8 = 59;
/// The client's vendor and configuration (section 9.13): never sent.
pub const VENDOR_CLASS_IDENTIFIER: u8 = 60;
/// The client's identifier (section 9.14; RFC 4361).
pub const CLIENT_IDENTIFIER: u8 = 61;
/// Rapid Commit (RFC 4039): a lease in two messages rather than four.
pub const RAPID_COMMIT: u8 = 80;
/// The client's fully qualified name (RFC 4702).
pub const CLIENT_FQDN: u8 = 81;
/// IPv6-only preferred (RFC 8925): asked for only where the link runs
/// CLAT, which atomos does not yet.
pub const IPV6_ONLY_PREFERRED: u8 = 108;
/// The captive portal's API (RFC 8910).
pub const CAPTIVE_PORTAL: u8 = 114;
/// The domains names are searched under (RFC 3397).
pub const DOMAIN_SEARCH: u8 = 119;
/// Classless static routes (RFC 3442).
pub const CLASSLESS_STATIC_ROUTE: u8 = 121;
/// The network's encrypted DNS resolvers (RFC 9463 section 5.1), read and
/// written by [`crate::dnr`].
pub const ENCRYPTED_DNS: u8 = 162;
/// Microsoft's classless static routes, the same as 121 by an older code.
pub const MICROSOFT_CLASSLESS_STATIC_ROUTE: u8 = 249;
/// The web proxy's auto-discovery (WPAD, an expired draft): never asked
/// for, and ignored, a classic way to read a client's traffic.
pub const WEB_PROXY_AUTO_DISCOVERY: u8 = 252;
/// The end of the options (section 3.2).
pub const END: u8 = 255;

atomos_error::error! {
    /// Why an option's bytes do not say what its code does.
    #[error("option {code} is malformed: {reason}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// The option's code; nought where the reader was not told it.
        pub code: u8,
        /// What its bytes are not.
        pub reason: &'static str,
    }
}

/// A malformation of an option whose code its reader is not told.
const fn malformed(reason: &'static str) -> Error {
    Error { code: 0, reason }
}

/// One address.
///
/// # Errors
///
/// Where `value` is not four bytes.
pub fn address(value: &[u8]) -> Result<Ipv4Addr, Error> {
    <[u8; 4]>::try_from(value)
        .map(Ipv4Addr::from)
        .map_err(|_| malformed("not one address of four bytes"))
}

/// One address or more, in order.
///
/// # Errors
///
/// Where `value` is empty or not a multiple of four bytes.
pub fn addresses(value: &[u8]) -> Result<Vec<Ipv4Addr>, Error> {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return Err(malformed("not one address or more of four bytes each"));
    }
    Ok(value
        .as_chunks::<4>()
        .0
        .iter()
        .map(|four| Ipv4Addr::from(*four))
        .collect())
}

/// A number of seconds, or of anything else four bytes count.
///
/// # Errors
///
/// Where `value` is not four bytes.
pub fn seconds(value: &[u8]) -> Result<u32, Error> {
    <[u8; 4]>::try_from(value)
        .map(u32::from_be_bytes)
        .map_err(|_| malformed("not a number of four bytes"))
}

/// A number of two bytes: an MTU, a message's size.
///
/// # Errors
///
/// Where `value` is not two bytes.
pub fn short(value: &[u8]) -> Result<u16, Error> {
    <[u8; 2]>::try_from(value)
        .map(u16::from_be_bytes)
        .map_err(|_| malformed("not a number of two bytes"))
}

/// A subnet mask as the length of its prefix.
///
/// # Errors
///
/// Where `value` is not four bytes, or a mask whose ones are not all before
/// its noughts.
pub fn prefix_length(value: &[u8]) -> Result<u8, Error> {
    let mask = seconds(value).map_err(|_| malformed("not a mask of four bytes"))?;
    let mask = IpAddr::from(mask.to_be_bytes());
    Prefix::of_mask(mask, mask)
        .map(Prefix::length)
        .ok_or(malformed(
            "a mask whose ones are not all before its noughts",
        ))
}

/// The mask of a prefix `length` long, on the wire.
#[must_use]
pub fn mask(length: u8) -> [u8; 4] {
    atomos_ip_address::ipv4_mask(length).to_be_bytes()
}

/// Text of NVT ASCII (RFC 2132, section 2): printable, with the noughts some
/// servers end it with taken away.
///
/// # Errors
///
/// Where `value` is empty, or holds a byte that is no printable ASCII.
pub fn text(value: &[u8]) -> Result<String, Error> {
    let end = value
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |last| last + 1);
    let text = &value[..end];
    if text.is_empty() {
        return Err(malformed("empty text"));
    }
    if !text.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return Err(malformed("text that is not printable ASCII"));
    }
    Ok(String::from_utf8_lossy(text).into_owned())
}

/// A domain's name, as text (option 15).
///
/// # Errors
///
/// Where `value` is no text, or no name [`DomainName`] takes.
pub fn domain_name(value: &[u8]) -> Result<DomainName, Error> {
    let text = text(value)?;
    text.parse::<DomainName>()
        .map_err(|_| malformed("no domain's name of letters, digits and hyphens"))
}

/// A route of option 121 (RFC 3442): its destination's network and the
/// router it goes through, the unspecified address for one on the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClasslessRoute {
    /// The destination's network, its bits past `length` noughts.
    pub destination: Ipv4Addr,
    /// The length of its prefix, nought to 32.
    pub length: u8,
    /// The router; the unspecified address where the destination is on the
    /// link itself.
    pub router: Ipv4Addr,
}

/// The classless static routes of option 121 or 249, in order. A destination
/// is written in as few bytes as its prefix needs ("Classless Route Option
/// Format"); bits past its prefix are taken away, as the destination is a
/// network.
///
/// # Errors
///
/// Where `value` is empty, a prefix is longer than 32, or a route runs past
/// the option's end: the whole option is then discarded, as RFC 3442 says a
/// client must.
pub fn classless_routes(value: &[u8]) -> Result<Vec<ClasslessRoute>, Error> {
    if value.is_empty() {
        return Err(malformed("no route"));
    }
    let mut taken = Vec::new();
    let mut at = 0;
    while let Some(&length) = value.get(at) {
        if length > 32 {
            return Err(malformed("a prefix longer than 32 bits"));
        }
        let significant = usize::from(length.div_ceil(8));
        let destination = value
            .get(at + 1..at + 1 + significant)
            .ok_or(malformed("a route that runs past the option's end"))?;
        let router = value
            .get(at + 1 + significant..at + 5 + significant)
            .ok_or(malformed("a route that runs past the option's end"))?;
        let mut network = [0u8; 4];
        network[..significant].copy_from_slice(destination);
        let network = u32::from_be_bytes(network) & u32::from_be_bytes(mask(length));
        taken.push(ClasslessRoute {
            destination: Ipv4Addr::from(network),
            length,
            router: address(router)?,
        });
        at += 5 + significant;
    }
    Ok(taken)
}

/// Routes as option 121 writes them.
#[must_use]
pub fn classless_routes_bytes(routes: &[ClasslessRoute]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for route in routes {
        let length = route.length.min(32);
        bytes.push(length);
        bytes.extend_from_slice(&route.destination.octets()[..usize::from(length.div_ceil(8))]);
        bytes.extend_from_slice(&route.router.octets());
    }
    bytes
}

/// The captive portal's API (RFC 8910, section 2), or that the network has
/// none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptivePortal {
    /// No portal: the URN RFC 8910 names for it.
    Unrestricted,
    /// The API's URI (RFC 8908), an `https` one.
    Api(String),
}

/// The URN that says a network has no captive portal (RFC 8910, section 2).
const UNRESTRICTED: &str = "urn:ietf:params:capport:unrestricted";

/// The captive portal of option 114.
///
/// # Errors
///
/// Where `value` is no text, is no URI -- read by atomos-uri's one reader
/// of URI references (RFC 3986) -- is neither the URN of no portal nor an
/// `https` URI (RFC 8908, section 2: the API is reached over TLS alone),
/// or is an `https` URI without a host. [`Error`]'s reason is static, so
/// atomos-uri's own refusal is not said with it.
pub fn captive_portal(value: &[u8]) -> Result<CaptivePortal, Error> {
    let text = text(value)?;
    if text == UNRESTRICTED {
        return Ok(CaptivePortal::Unrestricted);
    }
    let reference = atomos_uri::Reference::read(&text)
        .map_err(|_| malformed("text that is no URI by RFC 3986's grammar"))?;
    if reference.scheme() != Some("https") {
        return Err(malformed("neither the URN of no portal nor an https URI"));
    }
    if reference
        .authority()
        .and_then(atomos_uri::Authority::host)
        .is_none()
    {
        return Err(malformed("an https URI without a host"));
    }
    Ok(CaptivePortal::Api(text))
}

/// Whether the vendor's bytes of option 43 say the network is metered, as an
/// Android hotspot says it: the text `ANDROID_METERED` among them.
#[must_use]
pub fn metered(value: &[u8]) -> bool {
    const METERED: &[u8] = b"ANDROID_METERED";
    value.windows(METERED.len()).any(|window| window == METERED)
}
