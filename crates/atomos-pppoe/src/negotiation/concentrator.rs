// SPDX-License-Identifier: Apache-2.0

//! The access concentrator's end of LCP and IPCP: the [`Options`] it runs
//! RFC 1661's automaton with, the other end of the line from the client's,
//! so that one automaton and one vocabulary of options serve both (decision
//! 0145, roadmap M21.34). What a concentrator does differently is data,
//! never a second path: the method it asks for first and the methods it
//! verifies ([`Link`]), the MRU it asks for and the most it sends, the
//! address it hands out and the name servers it has ([`Addressing`]) --
//! where it has none, it refuses to name one, the provider quirk Q-8 is
//! about.
//!
//! **LCP.** The concentrator asks the peer to prove who it is, by the
//! method it asks for first; a Configure-Nak that suggests a method it
//! verifies moves it there, one that declines a method it does not verify
//! for one it does not verify either moves it to the first it verifies, and
//! otherwise it asks for its method again, as RFC 1661 section 5.3 leaves
//! to the sender -- the automaton bounds how often. A Configure-Reject of
//! the method is the peer's refusal to prove who it is: the method is not
//! asked for again (section 5.4), and none is agreed. Of the peer's own
//! options it takes the MRU within its bounds and a magic number not its
//! own; everything else -- the asynchronous control character map, the
//! compressions RFC 2516 forbids over PPPoE, a method the peer would have
//! the concentrator prove itself by -- it Rejects.
//!
//! **IPCP.** It asks for its own address to be known, and Naks the peer's
//! request to the address it hands out and the name servers it has;
//! everything else, Van Jacobson's compression among it, it Rejects.

use std::net::Ipv4Addr;

use super::{Options, Verdict};
use crate::ppp::Method;
use crate::ppp::lcp::DEFAULT_MRU;
use crate::ppp::options::{self, ConfigurationOption};
use crate::ppp::{ipcp, lcp};

/// What a concentrator negotiates LCP on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The method it asks for first.
    pub method: Method,
    /// The methods it verifies, in the order it falls back to them where
    /// the peer declines one it does not verify.
    pub verified: Vec<Method>,
    /// The MRU it asks for: none, where it asks for none and receives
    /// PPP's default.
    pub mru: Option<u16>,
    /// The largest payload the line carries either way: a larger MRU of
    /// the peer's is Naked to it, and a larger one suggested for its own is
    /// not taken -- [`lcp::PPPOE_MRU`] without RFC 4638.
    pub payload: u16,
    /// Its magic number: nought for none.
    pub magic: u32,
}

/// A concentrator's LCP options in one session.
#[derive(Debug)]
pub struct LinkOptions {
    link: Link,
    /// Whether the peer Configure-Rejected the method: refused to prove
    /// who it is.
    unauthenticated: bool,
    /// The MRU the peer asked for, as agreed: what the concentrator may
    /// send.
    peer_mru: Option<u16>,
}

impl LinkOptions {
    /// The options of a session on `link`.
    #[must_use]
    pub fn new(link: Link) -> Self {
        Self {
            link,
            unauthenticated: false,
            peer_mru: None,
        }
    }

    /// The method the request asks for -- the one agreed, once the
    /// request is acknowledged -- or none, where the peer refused to prove
    /// who it is.
    #[must_use]
    pub fn method(&self) -> Option<Method> {
        (!self.unauthenticated).then_some(self.link.method)
    }

    /// The method asked for, whether or not the peer refused it.
    #[must_use]
    pub fn asked(&self) -> Method {
        self.link.method
    }

    /// Whether the concentrator verifies `method`.
    #[must_use]
    pub fn verifies(&self, method: Method) -> bool {
        self.link.verified.contains(&method)
    }

    /// Its magic number: nought where the peer rejected it.
    #[must_use]
    pub fn magic(&self) -> u32 {
        self.link.magic
    }

    /// The most it may send: the peer's MRU, PPP's 1500 where it asked for
    /// none, and never more than the line carries.
    #[must_use]
    pub fn mtu(&self) -> u16 {
        self.peer_mru.unwrap_or(DEFAULT_MRU).min(self.link.payload)
    }

    /// The method asked for next after the peer suggested `suggested`: a
    /// method verified, where it suggested one; the first verified, where
    /// it declined one that is not; and the same again otherwise.
    fn next(&self, suggested: Option<Method>) -> Method {
        match suggested.filter(|method| self.verifies(*method)) {
            Some(method) => method,
            None if !self.verifies(self.link.method) => self
                .link
                .verified
                .first()
                .copied()
                .unwrap_or(self.link.method),
            None => self.link.method,
        }
    }
}

/// Another magic number than `magic`, never nought: what a Configure-Nak
/// suggests, and what is asked for after one (RFC 1661 section 6.4).
fn another_magic(magic: u32) -> u32 {
    magic.wrapping_add(1).max(1)
}

impl Options for LinkOptions {
    fn request(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        if let Some(mru) = self.link.mru {
            data.extend(options::write(
                lcp::MRU,
                options::Value::fixed(&mru.to_be_bytes()),
            ));
        }
        if !self.unauthenticated {
            data.extend(options::write(
                lcp::AUTHENTICATION,
                self.link.method.value().borrowed(),
            ));
        }
        if self.link.magic != 0 {
            data.extend(options::write(
                lcp::MAGIC,
                options::Value::fixed(&self.link.magic.to_be_bytes()),
            ));
        }
        data
    }

    fn judge(&mut self, requested: &[ConfigurationOption<'_>], refusing: bool) -> Verdict {
        let mut naked = Vec::new();
        let mut rejected = Vec::new();
        let mut agreed = None;
        for option in requested {
            let whole = || options::write(option.kind, option.value);
            match (option.kind, option.value.slice()) {
                (lcp::MRU, &[high, low]) => {
                    let mru = u16::from_be_bytes([high, low]);
                    let fitted = lcp::fitting(mru, self.link.payload);
                    if fitted == mru {
                        agreed = Some(mru);
                    } else {
                        naked.push((
                            whole(),
                            options::write(lcp::MRU, options::Value::fixed(&fitted.to_be_bytes())),
                        ));
                    }
                }
                (lcp::MAGIC, &[a, b, c, d]) => {
                    let magic = u32::from_be_bytes([a, b, c, d]);
                    if magic == 0 || magic == self.link.magic {
                        let other = another_magic(self.link.magic);
                        naked.push((
                            whole(),
                            options::write(lcp::MAGIC, options::Value::fixed(&other.to_be_bytes())),
                        ));
                    }
                }
                _ => rejected.extend(whole()),
            }
        }
        let verdict = Verdict::of(rejected, naked, refusing);
        if verdict == Verdict::Ack {
            self.peer_mru = agreed;
        }
        verdict
    }

    fn naked(&mut self, suggested: &[ConfigurationOption<'_>]) {
        for option in suggested {
            match (option.kind, option.value.slice()) {
                (lcp::MRU, &[high, low]) => {
                    let mru = u16::from_be_bytes([high, low]);
                    if self.link.mru.is_some() && lcp::fitting(mru, self.link.payload) == mru {
                        self.link.mru = Some(mru);
                    }
                }
                (lcp::AUTHENTICATION, value) => {
                    self.link.method = self.next(Method::of(value));
                }
                (lcp::MAGIC, _) if self.link.magic != 0 => {
                    self.link.magic = another_magic(self.link.magic);
                }
                _ => {}
            }
        }
    }

    fn rejected(&mut self, refused: &[ConfigurationOption<'_>]) {
        for option in refused {
            match option.kind {
                lcp::MRU => self.link.mru = None,
                lcp::AUTHENTICATION => self.unauthenticated = true,
                lcp::MAGIC => self.link.magic = 0,
                // The automaton hands over Rejects of what was asked alone.
                _ => {}
            }
        }
    }

    fn renegotiated(&mut self) {
        self.peer_mru = None;
    }
}

/// What a concentrator negotiates IPCP on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addressing {
    /// Its own address, which it asks the peer to know.
    pub local: Ipv4Addr,
    /// The address it hands the peer.
    pub handed: Ipv4Addr,
    /// The name servers it hands out, primary and secondary: where it has
    /// none, it refuses to name one (quirk Q-8).
    pub name_servers: [Option<Ipv4Addr>; 2],
}

/// A concentrator's IPCP options in one session.
#[derive(Debug)]
pub struct AddressOptions {
    addressing: Addressing,
    /// Whether its own address is still asked to be known: not once the
    /// peer rejected it.
    telling: bool,
}

impl AddressOptions {
    /// The options of a session on `addressing`.
    #[must_use]
    pub fn new(addressing: Addressing) -> Self {
        Self {
            addressing,
            telling: true,
        }
    }

    /// The address it hands the peer.
    #[must_use]
    pub fn handed(&self) -> Ipv4Addr {
        self.addressing.handed
    }
}

impl Options for AddressOptions {
    fn request(&mut self) -> Vec<u8> {
        if !self.telling {
            return Vec::new();
        }
        options::write(
            ipcp::ADDRESS,
            options::Value::fixed(&self.addressing.local.octets()),
        )
    }

    fn judge(&mut self, requested: &[ConfigurationOption<'_>], refusing: bool) -> Verdict {
        let [primary, secondary] = self.addressing.name_servers;
        let mut naked = Vec::new();
        let mut rejected = Vec::new();
        for option in requested {
            let wanted = match option.kind {
                ipcp::ADDRESS => Some(self.addressing.handed),
                ipcp::PRIMARY_DNS => primary,
                ipcp::SECONDARY_DNS => secondary,
                _ => None,
            };
            let whole = options::write(option.kind, option.value);
            match wanted {
                None => rejected.extend(whole),
                Some(wanted) if option.value.slice() != wanted.octets() => {
                    naked.push((
                        whole,
                        options::write(option.kind, options::Value::fixed(&wanted.octets())),
                    ));
                }
                Some(_) => {}
            }
        }
        Verdict::of(rejected, naked, refusing)
    }

    /// A concentrator's address is its own: a Nak suggesting another
    /// changes nothing, and the request is made again as it was.
    fn naked(&mut self, _suggested: &[ConfigurationOption<'_>]) {}

    fn rejected(&mut self, refused: &[ConfigurationOption<'_>]) {
        if refused.iter().any(|option| option.kind == ipcp::ADDRESS) {
            self.telling = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use proptest::collection::vec;
    use proptest::num::u8 as byte;

    use super::{AddressOptions, Addressing, Link, LinkOptions};
    use crate::negotiation::{Options, Verdict};
    use crate::ppp::options::{self, ConfigurationOption};
    use crate::ppp::{Method, ipcp, lcp};

    const MAGIC: u32 = 0x4154_4f4d;

    /// The option `kind` of `value`'s bytes, as the codec writes it.
    fn written(kind: u8, value: &[u8]) -> Vec<u8> {
        options::write(kind, options::Value::new(value).expect("an option's value"))
    }

    fn link(method: Method, verified: &[Method]) -> LinkOptions {
        LinkOptions::new(Link {
            method,
            verified: verified.to_vec(),
            mru: None,
            payload: lcp::PPPOE_MRU,
            magic: MAGIC,
        })
    }

    /// A concentrator's LCP that verifies CHAP and PAP, asking for `method`
    /// first.
    fn provider_s(method: Method) -> LinkOptions {
        link(method, &[Method::ChapMd5, Method::Pap])
    }

    /// The options `data` lists, as kind and value.
    fn listed(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
        options::read(data)
            .expect("options")
            .into_iter()
            .map(|option| (option.kind, option.value.slice().to_vec()))
            .collect()
    }

    /// `options` judged, written as a peer sends them.
    fn judged(options: &mut impl Options, written: &[u8], refusing: bool) -> Verdict {
        let read = options::read(written).expect("options");
        options.judge(&read, refusing)
    }

    fn mru(value: u16) -> Vec<u8> {
        written(lcp::MRU, &value.to_be_bytes())
    }

    fn magic(value: u32) -> Vec<u8> {
        written(lcp::MAGIC, &value.to_be_bytes())
    }

    fn method(method: Method) -> Vec<u8> {
        written(lcp::AUTHENTICATION, method.value().borrowed().slice())
    }

    /// Verifies: REQ-PPPOE-1, REQ-PPPOE-4. Technique: partition. Oracle: specification.
    /// A concentrator asks for its MRU where it has one, its method and its
    /// magic number, and asks no more for what the peer rejected. Its inputs:
    /// partition (each option rejected in turn, and one never asked for);
    /// decided by RFC 1661 section 5.4; asked by RFC 1661 sections 5.4 and 6.
    #[test]
    fn the_request_names_the_mru_the_method_and_the_magic_and_drops_what_was_rejected() {
        let mut options = LinkOptions::new(Link {
            method: Method::Pap,
            verified: vec![Method::Pap],
            mru: Some(1400),
            payload: lcp::PPPOE_MRU,
            magic: MAGIC,
        });
        assert_eq!(
            options.request(),
            [mru(1400), method(Method::Pap), magic(MAGIC)].concat()
        );
        // A Reject of what was never asked: the automaton passes none, and
        // one changes nothing.
        options.rejected(&[ConfigurationOption {
            kind: 2,
            value: options::Value::fixed(&[0; 4]),
        }]);
        assert_eq!(options.request().len(), 4 + 4 + 6);
        for (rejected, left) in [
            (mru(1400), [method(Method::Pap), magic(MAGIC)].concat()),
            (method(Method::Pap), magic(MAGIC)),
            (magic(MAGIC), Vec::new()),
        ] {
            options.rejected(&options::read(&rejected).expect("an option"));
            assert_eq!(options.request(), left);
        }
        assert_eq!((options.method(), options.asked()), (None, Method::Pap));
        assert_eq!(options.magic(), 0);
    }

    /// Verifies: REQ-PPPOE-2. Technique: boundary. Oracle: specification.
    /// The peer's MRU is taken between the least an IPv4 host accepts and what
    /// the line carries, and Naked to the nearer bound outside them; what the
    /// concentrator sends follows it. Its inputs: boundary (575, 576, 1492,
    /// 1493; none); decided by those sections; asked by RFC 1661 section 6.1,
    /// RFC 1122 section 3.3.3, RFC 2516 section 7.
    #[test]
    fn the_peer_s_mru_is_taken_within_its_bounds_and_naked_to_them_outside() {
        for (asked, verdict, sent) in [
            (575, Verdict::Nak(mru(576)), None),
            (576, Verdict::Ack, Some(576)),
            (1492, Verdict::Ack, Some(1492)),
            (1493, Verdict::Nak(mru(1492)), None),
        ] {
            let mut options = provider_s(Method::ChapMd5);
            assert_eq!(judged(&mut options, &mru(asked), false), verdict, "{asked}");
            assert_eq!(options.mtu(), sent.unwrap_or(1492), "{asked}");
        }
        // No MRU asked: PPP's 1500, no more than the line carries -- which
        // is 1500 under RFC 4638.
        let mut options = provider_s(Method::ChapMd5);
        assert_eq!(judged(&mut options, &magic(1), false), Verdict::Ack);
        assert_eq!(options.mtu(), lcp::PPPOE_MRU);
        let mut larger = LinkOptions::new(Link {
            method: Method::ChapMd5,
            verified: Vec::new(),
            mru: None,
            payload: lcp::DEFAULT_MRU,
            magic: MAGIC,
        });
        assert_eq!(larger.mtu(), lcp::DEFAULT_MRU);
        // What was agreed is forgotten when the layer negotiates again.
        let mut options = provider_s(Method::ChapMd5);
        judged(&mut options, &mru(1000), false);
        assert_eq!(options.mtu(), 1000);
        options.renegotiated();
        assert_eq!(options.mtu(), lcp::PPPOE_MRU);
        assert_eq!(judged(&mut larger, &mru(1500), false), Verdict::Ack);
        // A line that carries less than an IPv4 host must take: what it
        // carries, whatever is asked.
        let mut narrow = LinkOptions::new(Link {
            method: Method::ChapMd5,
            verified: Vec::new(),
            mru: None,
            payload: 500,
            magic: MAGIC,
        });
        for asked in [499, 500, 576, 1492] {
            let verdict = (asked != 500).then(|| Verdict::Nak(mru(500)));
            assert_eq!(
                judged(&mut narrow, &mru(asked), false),
                verdict.unwrap_or(Verdict::Ack),
                "{asked}"
            );
        }
    }

    /// Verifies: REQ-PPPOE-3. Technique: boundary. Oracle: specification.
    /// A magic number of nought, or the concentrator's own, is Naked to
    /// another, never nought. Its inputs: boundary (nought, its own, the
    /// largest, any other); decided by RFC 1661 section 6.4; asked by RFC 1661
    /// section 6.4.
    #[test]
    fn a_magic_number_of_nought_or_the_concentrator_s_own_is_naked_to_another() {
        let mut options = provider_s(Method::ChapMd5);
        for (theirs, verdict) in [
            (0, Verdict::Nak(magic(MAGIC + 1))),
            (MAGIC, Verdict::Nak(magic(MAGIC + 1))),
            (7, Verdict::Ack),
        ] {
            assert_eq!(judged(&mut options, &magic(theirs), false), verdict);
        }
        let mut naked = link(Method::Pap, &[Method::Pap]);
        naked.naked(&options::read(&magic(9)).expect("an option"));
        assert_eq!(naked.magic(), MAGIC + 1, "a Nak of ours: another");
        let mut wrapped = LinkOptions::new(Link {
            method: Method::Pap,
            verified: Vec::new(),
            mru: None,
            payload: lcp::PPPOE_MRU,
            magic: u32::MAX,
        });
        assert_eq!(
            judged(&mut wrapped, &magic(u32::MAX), false),
            Verdict::Nak(magic(1))
        );
        // Without one of its own, a Nak of it changes nothing.
        wrapped.rejected(&options::read(&magic(u32::MAX)).expect("an option"));
        wrapped.naked(&options::read(&magic(9)).expect("an option"));
        assert_eq!(wrapped.magic(), 0);
    }

    /// Verifies: REQ-PPPOE-4. Technique: partition. Oracle: specification.
    /// Every option a concentrator does not take is Rejected as it came, a
    /// Reject goes before a Nak, and refusing turns Naks into Rejects. Its
    /// inputs: partition (the asynchronous map, the compressions, a method
    /// asked of the concentrator, a malformed MRU; with a Nak; refusing);
    /// decided by RFC 1661 sections 4.6 and 5.4, RFC 2516 section 7; asked by
    /// RFC 2516 section 7, RFC 1661 sections 4.6 and 5.4.
    #[test]
    fn what_a_concentrator_does_not_take_is_rejected_and_refusing_turns_naks_into_rejects() {
        let mut options = provider_s(Method::ChapMd5);
        for refused in [
            written(2, &[0; 4]),
            written(7, &[]),
            written(8, &[]),
            method(Method::Pap),
            written(lcp::MRU, &[5]),
            written(lcp::MAGIC, &[1, 2, 3]),
        ] {
            let asked = [mru(100), refused.clone()].concat();
            assert_eq!(
                judged(&mut options, &asked, false),
                Verdict::Reject(refused)
            );
        }
        assert_eq!(
            judged(&mut options, &[mru(100), magic(0)].concat(), true),
            Verdict::Reject([mru(100), magic(0)].concat())
        );
    }

    /// Verifies: REQ-PPPOE-5. Technique: decision-table. Oracle: specification.
    /// A Nak moves the concentrator to the method the peer suggests where it
    /// verifies that one; declining one it does not verify for one it does not
    /// either, to the first it verifies; and otherwise it asks for the same
    /// again. Its inputs: decision table (asked verified or not; suggestion
    /// verified, not, unreadable, absent; no method verified at all); decided
    /// by RFC 1661 section 5.3, the module's documentation; asked by A-7,
    /// decision 0145.
    #[test]
    fn a_nak_moves_the_method_by_what_the_concentrator_verifies() {
        let verified = [Method::ChapMd5, Method::Pap];
        for (asked, verifies, suggested, next) in [
            (
                Method::Pap,
                &verified[..],
                method(Method::ChapMd5),
                Method::ChapMd5,
            ),
            (Method::Pap, &verified, method(Method::Pap), Method::Pap),
            (
                Method::Pap,
                &verified,
                method(Method::MsChapV2),
                Method::Pap,
            ),
            (
                Method::Pap,
                &[Method::Pap],
                method(Method::ChapMd5),
                Method::Pap,
            ),
            (
                Method::MsChapV1,
                &verified,
                method(Method::Pap),
                Method::Pap,
            ),
            (
                Method::MsChapV1,
                &verified,
                method(Method::MsChapV2),
                Method::ChapMd5,
            ),
            (
                Method::Eap,
                &verified,
                written(lcp::AUTHENTICATION, &[1]),
                Method::ChapMd5,
            ),
            (Method::Eap, &[], method(Method::MsChapV2), Method::Eap),
        ] {
            let mut options = link(asked, verifies);
            options.naked(&options::read(&suggested).expect("an option"));
            assert_eq!(options.asked(), next, "{asked} {suggested:?}");
            assert_eq!(options.method(), Some(next));
        }
        // A Nak without the method leaves it asked for.
        let mut options = provider_s(Method::Pap);
        options.naked(&options::read(&mru(1400)).expect("an option"));
        assert_eq!(options.asked(), Method::Pap);
        assert!(options.verifies(Method::Pap));
        assert!(!options.verifies(Method::Eap));
    }

    /// Verifies: REQ-PPPOE-2. Technique: boundary. Oracle: specification.
    /// A Nak of the concentrator's MRU is taken where it asks for one and the
    /// value is within what the line carries. Its inputs: boundary; decided by
    /// RFC 1661 section 6.1; asked by RFC 1661 section 5.3.
    #[test]
    fn a_nak_of_the_concentrator_s_mru_is_taken_within_what_the_line_carries() {
        let mut options = LinkOptions::new(Link {
            method: Method::ChapMd5,
            verified: vec![Method::ChapMd5],
            mru: Some(1492),
            payload: lcp::PPPOE_MRU,
            magic: MAGIC,
        });
        for (suggested, taken) in [(575, 1492_u16), (1493, 1492), (576, 576), (1492, 1492)] {
            options.naked(&options::read(&mru(suggested)).expect("an option"));
            assert_eq!(
                listed(&options.request())[0],
                (lcp::MRU, taken.to_be_bytes().to_vec())
            );
        }
        let mut unasked = provider_s(Method::ChapMd5);
        unasked.naked(&options::read(&mru(1400)).expect("an option"));
        assert_eq!(listed(&unasked.request())[0].0, lcp::AUTHENTICATION);
    }

    fn addressing(name_servers: [Option<Ipv4Addr>; 2]) -> AddressOptions {
        AddressOptions::new(Addressing {
            local: Ipv4Addr::new(203, 0, 113, 1),
            handed: Ipv4Addr::new(203, 0, 113, 2),
            name_servers,
        })
    }

    fn address(kind: u8, address: [u8; 4]) -> Vec<u8> {
        written(kind, &address)
    }

    /// Verifies: REQ-PPPOE-6. Technique: partition. Oracle: specification.
    /// IPCP Naks the peer to the address the concentrator hands out and to its
    /// name servers, Rejects everything else and a name server it has none of
    /// (quirk Q-8), and refusing turns its Naks into Rejects. Its inputs:
    /// partition; decided by RFC 1332 section 3, RFC 1877 section 1, RFC 1661
    /// section 4.6; asked by RFC 1332 section 3.3, RFC 1877.
    #[test]
    fn ipcp_naks_to_the_address_handed_and_the_name_servers_and_rejects_the_rest() {
        let beyond = Ipv4Addr::new(203, 0, 113, 254);
        let mut options = addressing([Some(beyond), Some(beyond)]);
        assert_eq!(options.handed(), Ipv4Addr::new(203, 0, 113, 2));
        let unspecified = [
            address(ipcp::ADDRESS, [0; 4]),
            address(ipcp::PRIMARY_DNS, [0; 4]),
            address(ipcp::SECONDARY_DNS, [0; 4]),
        ]
        .concat();
        let right = [
            address(ipcp::ADDRESS, [203, 0, 113, 2]),
            address(ipcp::PRIMARY_DNS, beyond.octets()),
            address(ipcp::SECONDARY_DNS, beyond.octets()),
        ]
        .concat();
        assert_eq!(
            judged(&mut options, &unspecified, false),
            Verdict::Nak(right.clone())
        );
        assert_eq!(judged(&mut options, &right, false), Verdict::Ack);
        assert_eq!(
            judged(&mut options, &unspecified, true),
            Verdict::Reject(unspecified.clone())
        );
        // IP-Compression-Protocol (RFC 1332 section 3.2, type 2): Van
        // Jacobson's, which neither end of atomos's speaks.
        let compression = written(2, &[0x00, 0x2d, 0x0f, 0x01]);
        assert_eq!(
            judged(
                &mut options,
                &[unspecified.clone(), compression.clone()].concat(),
                false
            ),
            Verdict::Reject(compression)
        );
        // Without name servers (quirk Q-8): asked for, Rejected.
        let mut without = addressing([None, Some(beyond)]);
        assert_eq!(
            judged(&mut without, &right, false),
            Verdict::Reject(address(ipcp::PRIMARY_DNS, beyond.octets()))
        );
    }

    /// Verifies: REQ-PPPOE-6. Technique: state-transition. Oracle: specification.
    /// The concentrator's own address is its own: a Nak of it changes nothing,
    /// a Reject has it asked no more, and a Reject of another changes nothing.
    /// Its inputs: state transition; decided by RFC 1661 sections 5.3 and 5.4;
    /// asked by RFC 1332 section 3.3, RFC 1661 section 5.4.
    #[test]
    fn the_concentrator_s_own_address_is_naked_in_vain_and_rejected_for_good() {
        let mut options = addressing([None, None]);
        let own = address(ipcp::ADDRESS, [203, 0, 113, 1]);
        assert_eq!(options.request(), own);
        options.naked(&options::read(&address(ipcp::ADDRESS, [10, 0, 0, 1])).expect("one"));
        assert_eq!(options.request(), own);
        options.rejected(&options::read(&address(ipcp::PRIMARY_DNS, [0; 4])).expect("one"));
        assert_eq!(options.request(), own);
        options.rejected(&options::read(&own).expect("one"));
        assert_eq!(options.request(), Vec::<u8>::new());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PPPOE-2, REQ-PPPOE-3, REQ-PPPOE-6. Technique: property. Oracle: relation.
        /// A Configure-Nak lists values the sender would accept: whatever MRU,
        /// magic number, address and name servers a peer asks for, the request
        /// rewritten with the concentrator's Nak is acknowledged. Its inputs:
        /// property; decided by RFC 1661 section 5.3; asked by RFC 1661 section
        /// 5.3.
        #[test]
        fn a_request_rewritten_with_the_concentrator_s_nak_is_acknowledged(
            mru_asked in 0..=u16::MAX,
            magic_asked in 0..=u32::MAX,
            asked in vec(byte::ANY, 12),
            servers in 0..4_u8,
        ) {
            let mut link = provider_s(Method::ChapMd5);
            let request = [mru(mru_asked), magic(magic_asked)].concat();
            let rewritten = match judged(&mut link, &request, false) {
                Verdict::Ack => request,
                Verdict::Nak(suggested) => rewrite(&request, &suggested),
                Verdict::Reject(rejected) => panic!("{rejected:?}"),
            };
            proptest::prop_assert_eq!(judged(&mut link, &rewritten, false), Verdict::Ack);

            let server = |bit: u8| (servers & bit != 0).then_some(Ipv4Addr::new(9, 9, 9, bit));
            let mut addressing = addressing([server(1), server(2)]);
            let request: Vec<u8> = [
                (ipcp::ADDRESS, true),
                (ipcp::PRIMARY_DNS, server(1).is_some()),
                (ipcp::SECONDARY_DNS, server(2).is_some()),
            ]
            .iter()
            .zip(asked.chunks(4))
            .filter(|((_, asked), _)| *asked)
            .flat_map(|((kind, _), value)| written(*kind, value))
            .collect();
            let rewritten = match judged(&mut addressing, &request, false) {
                Verdict::Ack => request,
                Verdict::Nak(suggested) => rewrite(&request, &suggested),
                Verdict::Reject(rejected) => panic!("{rejected:?}"),
            };
            proptest::prop_assert_eq!(judged(&mut addressing, &rewritten, false), Verdict::Ack);
        }

        /// Verifies: REQ-PPPOE-4, REQ-PPPOE-5. Technique: property. Oracle: invariant.
        /// Whatever a peer sends, the concentrator's options judge it and take
        /// its answers without a panic; a Reject lists only what was asked, as
        /// it came; a Nak of the method leaves a method the concentrator
        /// verifies asked for; and what the peer Rejected is asked for no more.
        /// Its inputs: property (random option lists); decided by RFC 1661
        /// sections 5.3 and 5.4; asked by M0.17.
        #[test]
        fn whatever_a_peer_sends_is_judged_and_answered_as_it_asked(
            sent in vec((byte::ANY, vec(byte::ANY, 0..8)), 0..6),
            refusing in proptest::bool::ANY,
        ) {
            let written: Vec<u8> = sent
                .iter()
                .flat_map(|(kind, value)| written(*kind, value))
                .collect();
            let read = options::read(&written).expect("written");
            for verdict in [
                provider_s(Method::Pap).judge(&read, refusing),
                addressing([None, None]).judge(&read, refusing),
            ] {
                if let Verdict::Reject(rejected) = verdict {
                    for option in options::read(&rejected).expect("written") {
                        proptest::prop_assert!(read.contains(&option));
                    }
                }
            }
            let kinds: Vec<u8> = read.iter().map(|option| option.kind).collect();
            // Asking for a method it does not verify, as a provider that
            // offers one first does.
            let mut link = provider_s(Method::MsChapV1);
            link.naked(&read);
            if kinds.contains(&lcp::AUTHENTICATION) {
                proptest::prop_assert!(link.verifies(link.asked()), "{:?}", link.asked());
            } else {
                proptest::prop_assert_eq!(link.asked(), Method::MsChapV1);
            }
            link.rejected(&read);
            for option in options::read(&link.request()).expect("written") {
                proptest::prop_assert!(!kinds.contains(&option.kind), "{}", option.kind);
            }
            let mut addressing = addressing([None, None]);
            addressing.naked(&read);
            proptest::prop_assert_eq!(
                listed(&addressing.request()),
                [(ipcp::ADDRESS, vec![203, 0, 113, 1])]
            );
            addressing.rejected(&read);
            proptest::prop_assert_eq!(
                addressing.request().is_empty(),
                kinds.contains(&ipcp::ADDRESS)
            );
        }
    }

    /// `request` with each option `suggested` names in place of its own.
    fn rewrite(request: &[u8], suggested: &[u8]) -> Vec<u8> {
        let suggested = options::read(suggested).expect("a Nak");
        options::read(request)
            .expect("a request")
            .into_iter()
            .map(|option| {
                suggested
                    .iter()
                    .find(|nak| nak.kind == option.kind)
                    .copied()
                    .unwrap_or(option)
            })
            .flat_map(|option| written(option.kind, option.value.slice()))
            .collect()
    }
}
