// SPDX-License-Identifier: Apache-2.0

//! An address with its prefix length, the one shape a plan writes an
//! address, a destination or a set's element in: `192.0.2.1/24`,
//! `2001:db8::1/64`. Its family is its address's, so no value of a plan is
//! of a family by assumption.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// An address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl Family {
    /// The family of an address.
    #[must_use]
    pub fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }

    /// The longest prefix of the family: 32 bits, or 128.
    #[must_use]
    pub fn bits(self) -> u8 {
        match self {
            Self::Ipv4 => 32,
            Self::Ipv6 => 128,
        }
    }

    /// The metric the kernel holds a route of the family at, asked with
    /// `metric`: an IPv6 route asked with none has the user's default, 1024
    /// (`IP6_RT_PRIO_USER`); every other as it was asked.
    #[must_use]
    pub fn held_metric(self, metric: u32) -> u32 {
        match (self, metric) {
            (Self::Ipv6, 0) => 1024,
            _ => metric,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        })
    }
}

/// An address and its prefix length, written `<address>/<length>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

impl Prefix {
    /// The prefix of `length` bits at `address`.
    ///
    /// # Errors
    ///
    /// [`Unprefixed`] where the length is longer than the family's address.
    pub fn new(address: IpAddr, length: u8) -> Result<Self, Unprefixed> {
        if length > Family::of(address).bits() {
            return Err(Unprefixed {
                text: format!("{address}/{length}"),
            });
        }
        Ok(Self { address, length })
    }

    /// The prefix of a single address: `/32`, or `/128`.
    #[must_use]
    pub fn host(address: IpAddr) -> Self {
        Self {
            address,
            length: Family::of(address).bits(),
        }
    }

    /// The prefix of every address of a family: `0.0.0.0/0`, or `::/0`,
    /// a default route's destination.
    #[must_use]
    pub fn every(family: Family) -> Self {
        let address = match family {
            Family::Ipv4 => IpAddr::from([0u8; 4]),
            Family::Ipv6 => IpAddr::from([0u8; 16]),
        };
        Self { address, length: 0 }
    }

    /// The address, as written: a host's on its network, or a network's.
    #[must_use]
    pub fn address(self) -> IpAddr {
        self.address
    }

    /// The prefix length, in bits.
    #[must_use]
    pub fn length(self) -> u8 {
        self.length
    }

    /// The family.
    #[must_use]
    pub fn family(self) -> Family {
        Family::of(self.address)
    }

    /// The network the prefix is in: its address with every bit past the
    /// prefix length cleared.
    #[must_use]
    pub fn network(self) -> Self {
        let address = match self.address {
            IpAddr::V4(address) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.length))
                    .unwrap_or(0);
                IpAddr::from((u32::from(address) & mask).to_be_bytes())
            }
            IpAddr::V6(address) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.length))
                    .unwrap_or(0);
                IpAddr::from((u128::from(address) & mask).to_be_bytes())
            }
        };
        Self {
            address,
            length: self.length,
        }
    }

    /// Whether `address` is in the network of this prefix.
    #[must_use]
    pub fn contains(self, address: IpAddr) -> bool {
        Family::of(address) == self.family()
            && Self {
                address,
                length: self.length,
            }
            .network()
                == self.network()
    }
}

/// Why a text is no prefix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{text:?} is no address with its prefix length: write `192.0.2.1/24` or `2001:db8::1/64`, \
     the length at most 32 for IPv4 and 128 for IPv6"
)]
pub struct Unprefixed {
    /// The text as it was given.
    pub text: String,
}

impl FromStr for Prefix {
    type Err = Unprefixed;

    fn from_str(text: &str) -> Result<Self, Unprefixed> {
        let refused = || Unprefixed {
            text: text.to_owned(),
        };
        let (address, length) = text.split_once('/').ok_or_else(refused)?;
        let address: IpAddr = address.parse().map_err(|_| refused())?;
        // Digits alone, as an address's length is written: no sign, no
        // leading zero a reader could take for an octal number.
        if length.is_empty()
            || !length.bytes().all(|byte| byte.is_ascii_digit())
            || (length.len() > 1 && length.starts_with('0'))
        {
            return Err(refused());
        }
        let length: u8 = length.parse().map_err(|_| refused())?;
        Self::new(address, length).map_err(|_| refused())
    }
}

impl TryFrom<String> for Prefix {
    type Error = Unprefixed;

    fn try_from(text: String) -> Result<Self, Unprefixed> {
        text.parse()
    }
}

impl From<Prefix> for String {
    fn from(prefix: Prefix) -> Self {
        prefix.to_string()
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.length)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::{any, proptest};

    use super::{Family, Prefix};

    #[test]
    fn a_prefix_is_read_and_written_with_its_family() {
        let four: Prefix = "192.0.2.1/24".parse().expect("a prefix");
        assert_eq!(four.address(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(four.length(), 24);
        assert_eq!(four.family(), Family::Ipv4);
        assert_eq!(four.to_string(), "192.0.2.1/24");
        assert_eq!(String::from(four), "192.0.2.1/24");
        let six: Prefix = "2001:db8::1/64".parse().expect("a prefix");
        assert_eq!(six.family(), Family::Ipv6);
        assert_eq!(six.family().bits(), 128);
        assert_eq!(four.family().to_string(), "IPv4");
        assert_eq!(six.family().to_string(), "IPv6");
        assert_eq!(six.to_string(), "2001:db8::1/64");
    }

    #[test]
    fn a_text_that_is_no_prefix_is_refused_whole() {
        for bad in [
            "192.0.2.1",
            "192.0.2.1/",
            "192.0.2.1/33",
            "2001:db8::1/129",
            "192.0.2.1/+4",
            "192.0.2.1/024",
            "192.0.2/24",
            "/24",
            "192.0.2.1/2x",
            "192.0.2.1/300",
        ] {
            let refused = bad.parse::<Prefix>().expect_err(bad);
            assert_eq!(refused.text, bad);
            assert!(refused.to_string().contains("prefix length"));
        }
        assert!(Prefix::try_from("10.0.0.0/8".to_owned()).is_ok());
        assert!(Prefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33).is_err());
    }

    #[test]
    fn a_prefix_knows_its_network_and_what_is_in_it() {
        let lan: Prefix = "192.168.10.1/24".parse().expect("a prefix");
        assert_eq!(lan.network().to_string(), "192.168.10.0/24");
        assert!(lan.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 200))));
        assert!(!lan.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 11, 1))));
        assert!(!lan.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        let everything: Prefix = "0.0.0.0/0".parse().expect("a prefix");
        assert_eq!(Prefix::every(Family::Ipv4), everything);
        assert_eq!(Prefix::every(Family::Ipv6).to_string(), "::/0");
        assert!(everything.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
        let six: Prefix = "2001:db8::77/64".parse().expect("a prefix");
        assert_eq!(six.network().to_string(), "2001:db8::/64");
        assert_eq!(
            Prefix::host(IpAddr::V6(Ipv6Addr::LOCALHOST)).to_string(),
            "::1/128"
        );
        assert_eq!(
            Prefix::host(IpAddr::V4(Ipv4Addr::LOCALHOST)).to_string(),
            "127.0.0.1/32"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_prefix_reads_back_as_it_was_written(
            address in any::<IpAddr>(),
            length in 0u8..=128,
        ) {
            if let Ok(prefix) = Prefix::new(address, length) {
                let read: Prefix = prefix.to_string().parse().expect("written, read");
                assert_eq!(read, prefix);
                assert!(prefix.contains(address));
                assert_eq!(prefix.network().network(), prefix.network());
            } else {
                assert!(length > Family::of(address).bits());
            }
        }
    }
}
