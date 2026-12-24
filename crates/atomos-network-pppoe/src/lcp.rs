// SPDX-License-Identifier: Apache-2.0

//! LCP's options, as a PPPoE client negotiates them (RFC 1661 section 6,
//! RFC 2516 section 7, RFC 4638): the MRU each side receives, the magic
//! number a looped-back link is found by, and the method the concentrator
//! asks to be proved to -- judged by the owner's policy
//! ([`super::authentication`]). Everything else is Rejected: RFC 2516
//! forbids the asynchronous control character map, protocol and address
//! field compression and FCS alternatives over PPPoE, and quality
//! reports, callback and multilink are not spoken.

use atomos_pppoe::negotiation::{Options, Verdict};
use atomos_pppoe::ppp::Method;
use atomos_pppoe::ppp::options::{self, ConfigurationOption};

use crate::authentication::{Answer, Policy};
use crate::{Randomness, drawn};

/// The MRU where both sides indicated PPP-Max-Payload (RFC 4638): what
/// atomos asks for when its parent link carries 1508 bytes.
pub(crate) const LARGER_MRU: u16 = 1500;

/// The least MRU a peer may ask to be sent: the datagram every IPv4 host
/// must accept (RFC 791, RFC 1122 section 3.3.3), below which the session
/// would be no use.
pub(crate) const LEAST_MRU: u16 = 576;

/// Magic numbers that were the peer's own in a row, after which the link
/// is taken to be looped back (RFC 1661 section 6.4).
pub(crate) const LOOPBACK_LIMIT: u8 = 5;

/// The options' types (RFC 1661 section 6).
mod kind {
    /// Maximum-Receive-Unit.
    pub(super) const MRU: u8 = 1;
    /// Authentication-Protocol.
    pub(super) const AUTHENTICATION: u8 = 3;
    /// Magic-Number.
    pub(super) const MAGIC: u8 = 5;
}

/// LCP's options of one session: ours, the concentrator's as agreed, and
/// the policy that judges the method it asks for.
#[derive(Debug)]
pub(crate) struct LinkOptions {
    /// The most we may receive, and therefore ask for:
    /// [`atomos_pppoe::ppp::PPPOE_MRU`], or [`LARGER_MRU`] where RFC 4638
    /// was agreed in discovery.
    limit: u16,
    /// The MRU we ask for: `None` once the concentrator rejected it.
    mru: Option<u16>,
    /// Our magic number: nought once the concentrator rejected it.
    magic: u32,
    /// The MRU the concentrator asked for: what we may send.
    peer_mru: Option<u16>,
    /// The method agreed: `None` where it asked for none.
    method: Option<Method>,
    policy: Policy,
    /// Magic numbers that were our own, in a row.
    loops: u8,
    /// Two magic numbers drawn for the packet about to be judged: ours,
    /// should ours come back, and one to suggest to a concentrator whose
    /// own is ours or nought.
    fresh: [u32; 2],
}

impl LinkOptions {
    /// The options of a session whose MRU may be up to `limit`, judging
    /// the method by `policy`, our magic number drawn from `random`.
    pub(crate) fn new(limit: u16, policy: Policy, random: &mut dyn Randomness) -> Self {
        let mut options = Self {
            limit,
            mru: Some(limit),
            magic: drawn::magic(random),
            peer_mru: None,
            method: None,
            policy,
            loops: 0,
            fresh: [1, 1],
        };
        options.draw(random);
        options
    }

    /// Fresh magic numbers drawn from `random` for the packet about to be
    /// judged, should it need them.
    pub(crate) fn draw(&mut self, random: &mut dyn Randomness) {
        self.fresh = [drawn::magic(random), drawn::magic(random)];
    }

    /// Our magic number, nought where none was agreed.
    pub(crate) fn magic(&self) -> u32 {
        self.magic
    }

    /// The method agreed.
    pub(crate) fn method(&self) -> Option<Method> {
        self.method
    }

    /// The policy, for what it refused.
    pub(crate) fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The MRU agreed: what we receive -- PPP's 1500 where the concentrator
    /// rejected the option.
    pub(crate) fn mru(&self) -> u16 {
        self.mru.unwrap_or(LARGER_MRU)
    }

    /// The MTU: what we may send, the concentrator's MRU, and no more than
    /// a PPPoE link carries.
    pub(crate) fn mtu(&self) -> u16 {
        self.peer_mru.unwrap_or(LARGER_MRU).min(self.limit)
    }

    /// Whether the link was found looped back: our own magic number came
    /// back [`LOOPBACK_LIMIT`] times in a row.
    pub(crate) fn looped(&self) -> bool {
        self.loops >= LOOPBACK_LIMIT
    }

    /// One more sign the link is looped back: a fresh magic number of ours.
    pub(crate) fn loop_seen(&mut self) {
        self.loops = self.loops.saturating_add(1);
        self.magic = drawn::other_than(self.fresh[0], self.magic);
    }
}

impl Options for LinkOptions {
    fn request(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        if let Some(mru) = self.mru {
            data.extend(options::write(
                kind::MRU,
                options::Value::fixed(&mru.to_be_bytes()),
            ));
        }
        if self.magic != 0 {
            data.extend(options::write(
                kind::MAGIC,
                options::Value::fixed(&self.magic.to_be_bytes()),
            ));
        }
        data
    }

    fn judge(&mut self, requested: &[ConfigurationOption<'_>], refusing: bool) -> Verdict {
        let mut naked = Vec::new();
        let mut rejected = Vec::new();
        let mut agreed = Agreed::default();
        for option in requested {
            let whole = || options::write(option.kind, option.value);
            match (option.kind, option.value.slice()) {
                (kind::MRU, &[high, low]) => {
                    let mru = u16::from_be_bytes([high, low]);
                    let fitting = mru.clamp(LEAST_MRU, self.limit);
                    if fitting == mru {
                        agreed.mru = Some(mru);
                    } else {
                        naked.push((
                            whole(),
                            options::write(
                                kind::MRU,
                                options::Value::fixed(&fitting.to_be_bytes()),
                            ),
                        ));
                    }
                }
                (kind::AUTHENTICATION, value) => match Method::of(value) {
                    Some(method) => match self.policy.answer(method) {
                        // Of two methods agreed in one request, CHAP with
                        // MD5: a concentrator that takes either gets CHAP.
                        Answer::Agree if agreed.method == Some(Method::ChapMd5) => {}
                        Answer::Agree => agreed.method = Some(method),
                        Answer::Suggest => naked.push((
                            whole(),
                            options::write(
                                kind::AUTHENTICATION,
                                Method::ChapMd5.value().borrowed(),
                            ),
                        )),
                    },
                    None => rejected.extend(whole()),
                },
                (kind::MAGIC, &[a, b, c, d]) => {
                    let magic = u32::from_be_bytes([a, b, c, d]);
                    if magic == 0 || magic == self.magic {
                        if magic != 0 {
                            self.loop_seen();
                        }
                        let fresh = drawn::other_than(self.fresh[1], self.magic);
                        naked.push((
                            whole(),
                            options::write(
                                kind::MAGIC,
                                options::Value::fixed(&fresh.to_be_bytes()),
                            ),
                        ));
                    } else {
                        self.loops = 0;
                    }
                }
                _ => rejected.extend(whole()),
            }
        }
        if !rejected.is_empty() {
            return Verdict::Reject(rejected);
        }
        if refusing && !naked.is_empty() {
            return Verdict::Reject(naked.into_iter().flat_map(|(whole, _)| whole).collect());
        }
        if !naked.is_empty() {
            if requested.iter().any(|option| {
                option.kind == kind::AUTHENTICATION
                    && Method::of(option.value.slice()) == Some(Method::Pap)
            }) {
                self.policy.pap_naked();
            }
            return Verdict::Nak(naked.into_iter().flat_map(|(_, nak)| nak).collect());
        }
        self.peer_mru = agreed.mru;
        self.method = agreed.method;
        Verdict::Ack
    }

    fn naked(&mut self, suggested: &[ConfigurationOption<'_>]) {
        for option in suggested {
            match (option.kind, option.value.slice()) {
                (kind::MRU, &[high, low]) => {
                    let mru = u16::from_be_bytes([high, low]);
                    // No more than the session carries and no less than a
                    // link can use: taken (quirk Q-2, an MRU 1500 Naked to
                    // 1492).
                    if self.mru.is_some() && (LEAST_MRU..=self.limit).contains(&mru) {
                        self.mru = Some(mru);
                    }
                }
                // A Nak of our magic number: the concentrator saw its own,
                // or wants another; a fresh one, and one more sign of a loop
                // (RFC 1661 section 6.4).
                (kind::MAGIC, _) if self.magic != 0 => self.loop_seen(),
                _ => {}
            }
        }
    }

    fn rejected(&mut self, refused: &[ConfigurationOption<'_>]) {
        // Only what we asked for is Rejected: the MRU and the magic number.
        for option in refused {
            if option.kind == kind::MRU {
                self.mru = None;
            } else {
                self.magic = 0;
            }
        }
    }

    fn renegotiated(&mut self) {
        self.peer_mru = None;
        self.method = None;
        self.policy.restart();
    }
}

/// What a request agrees, kept until every option of it is judged.
#[derive(Debug, Default)]
struct Agreed {
    mru: Option<u16>,
    method: Option<Method>,
}
