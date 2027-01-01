// SPDX-License-Identifier: Apache-2.0

//! The states of an account, an order, an authorization and a challenge,
//! and every transition between them, as RFC 8555 section 7.1.6 draws them:
//! each transition a function from a state to a state or a refusal, so
//! that no state is reached but along the diagrams.
//!
//! What a client does moves a state by an event of its own -- a challenge
//! answered, an order finalised, an authorization deactivated -- and so
//! does what the server's caller settles: a
//! challenge validated, a certificate issued. An authorization's and an
//! order's state otherwise follow from what they hold and the time
//! ([`AuthorizationStatus::derived`], [`OrderStatus::derived`]): the
//! server derives them whenever it reads them, so that no stale state is
//! ever shown.

use serde::{Deserialize, Serialize};

atomos_error::error! {
    /// A transition the diagrams do not draw: the state it was asked of.
    #[error("no transition from `{from}` by {event}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Undrawn {
        /// The state it was asked of.
        pub from: &'static str,
        /// The event: "an answer", "finalization".
        pub event: &'static str,
    }
}

/// An account's state (RFC 8555 section 7.1.6, the account's diagram).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    /// It may act.
    Valid,
    /// Its holder ended it.
    Deactivated,
    /// The server ended it.
    Revoked,
}

impl AccountStatus {
    /// Its word, as the object writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Deactivated => "deactivated",
            Self::Revoked => "revoked",
        }
    }
}

/// A challenge's state (the challenge's diagram).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChallengeStatus {
    /// Waiting for its answer.
    Pending,
    /// Answered, being validated.
    Processing,
    /// Validated.
    Valid,
    /// Validation failed.
    Invalid,
}

impl ChallengeStatus {
    /// Its word, as the object writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }

    /// Answered by the client: only a pending challenge, which is then
    /// processing.
    ///
    /// # Errors
    ///
    /// [`Undrawn`] from any other state.
    pub const fn answered(self) -> Result<Self, Undrawn> {
        match self {
            Self::Pending => Ok(Self::Processing),
            Self::Processing | Self::Valid | Self::Invalid => Err(Undrawn {
                from: self.word(),
                event: "an answer",
            }),
        }
    }

    /// Validated (`valid` true) or not: only a challenge being processed.
    ///
    /// # Errors
    ///
    /// [`Undrawn`] from any other state.
    pub const fn settled(self, valid: bool) -> Result<Self, Undrawn> {
        match (self, valid) {
            (Self::Processing, true) => Ok(Self::Valid),
            (Self::Processing, false) => Ok(Self::Invalid),
            _ => Err(Undrawn {
                from: self.word(),
                event: "a validation",
            }),
        }
    }
}

/// An authorization's state (the authorization's diagram).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorizationStatus {
    /// No challenge of it validated yet.
    Pending,
    /// A challenge of it validated.
    Valid,
    /// A challenge of it failed.
    Invalid,
    /// Its account ended it.
    Deactivated,
    /// Its time ran out.
    Expired,
    /// The server ended it.
    Revoked,
}

impl AuthorizationStatus {
    /// Its word, as the object writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Deactivated => "deactivated",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    /// The state that follows from `self`, its challenges' states and
    /// whether its time has run out: a final state stays; a pending or
    /// valid one whose time ran out is expired; a pending one is valid
    /// once a challenge is valid, and invalid once one is invalid (RFC 8555
    /// section 7.1.6: "If one of the challenges listed in the authorization
    /// transitions to the 'valid' state, then the authorization also
    /// changes to the 'valid' state. If the client attempts to fulfill a
    /// challenge and fails ... the authorization transitions to the
    /// 'invalid' state").
    #[must_use]
    pub fn derived(self, challenges: &[ChallengeStatus], expired: bool) -> Self {
        match self {
            Self::Invalid | Self::Deactivated | Self::Expired | Self::Revoked => self,
            Self::Pending | Self::Valid if expired => Self::Expired,
            Self::Valid => Self::Valid,
            Self::Pending => {
                if challenges.contains(&ChallengeStatus::Valid) {
                    Self::Valid
                } else if challenges.contains(&ChallengeStatus::Invalid) {
                    Self::Invalid
                } else {
                    Self::Pending
                }
            }
        }
    }

    /// Deactivated by its account: only a pending or a valid one.
    ///
    /// # Errors
    ///
    /// [`Undrawn`] from any other state.
    pub const fn deactivated(self) -> Result<Self, Undrawn> {
        match self {
            Self::Pending | Self::Valid => Ok(Self::Deactivated),
            Self::Invalid | Self::Deactivated | Self::Expired | Self::Revoked => Err(Undrawn {
                from: self.word(),
                event: "deactivation",
            }),
        }
    }

    /// Revoked by the server: only a pending or a valid one. The CA's own
    /// transition of RFC 8555 section 7.1.6's diagram, which no request
    /// draws: the CA (M18.7) takes it when it withdraws what it granted.
    ///
    /// # Errors
    ///
    /// [`Undrawn`] from any other state.
    pub const fn revoked(self) -> Result<Self, Undrawn> {
        match self {
            Self::Pending | Self::Valid => Ok(Self::Revoked),
            Self::Invalid | Self::Deactivated | Self::Expired | Self::Revoked => Err(Undrawn {
                from: self.word(),
                event: "revocation",
            }),
        }
    }
}

/// An order's state (the order's diagram).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrderStatus {
    /// Its authorizations are not all valid yet.
    Pending,
    /// Every authorization is valid: it may be finalised.
    Ready,
    /// Finalized, its certificate being issued.
    Processing,
    /// Its certificate is issued.
    Valid,
    /// An authorization failed, its time ran out, or issuance failed.
    Invalid,
}

impl OrderStatus {
    /// Its word, as the object writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Ready => "ready",
            Self::Processing => "processing",
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }

    /// The state that follows from `self`, its authorizations' states and
    /// whether its time has run out: a pending or ready order whose time
    /// ran out, or one of whose authorizations is neither pending nor
    /// valid, is invalid; a pending one whose authorizations are all valid
    /// is ready; every other state stays (RFC 8555 section 7.1.6: "If any
    /// of the authorizations ... are invalid, expired, deactivated or
    /// revoked, the order becomes invalid").
    #[must_use]
    pub fn derived(self, authorizations: &[AuthorizationStatus], expired: bool) -> Self {
        let failed = authorizations.iter().any(|status| {
            !matches!(
                status,
                AuthorizationStatus::Pending | AuthorizationStatus::Valid
            )
        });
        match self {
            Self::Pending | Self::Ready if expired || failed => Self::Invalid,
            Self::Pending
                if authorizations
                    .iter()
                    .all(|status| *status == AuthorizationStatus::Valid) =>
            {
                Self::Ready
            }
            Self::Pending | Self::Ready | Self::Processing | Self::Valid | Self::Invalid => self,
        }
    }

    /// Finalized by its account: only a ready order, which is then
    /// processing; any other answers `orderNotReady` (RFC 8555 section
    /// 7.4).
    ///
    /// # Errors
    ///
    /// [`Undrawn`] from any other state.
    pub const fn finalised(self) -> Result<Self, Undrawn> {
        match self {
            Self::Ready => Ok(Self::Processing),
            Self::Pending | Self::Processing | Self::Valid | Self::Invalid => Err(Undrawn {
                from: self.word(),
                event: "finalization",
            }),
        }
    }

    /// Issued (`issued` true) or failed: only an order being processed.
    ///
    /// # Errors
    ///
    /// [`Undrawn`] from any other state.
    pub const fn settled(self, issued: bool) -> Result<Self, Undrawn> {
        match (self, issued) {
            (Self::Processing, true) => Ok(Self::Valid),
            (Self::Processing, false) => Ok(Self::Invalid),
            _ => Err(Undrawn {
                from: self.word(),
                event: "an issuance",
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AccountStatus, AuthorizationStatus, ChallengeStatus, OrderStatus, Undrawn};

    /// Verifies: REQ-ACME-13. Technique: state-transition, exhaustive. Oracle: specification.
    #[test]
    fn a_challenge_moves_only_along_rfc_8555_s_diagram() {
        use ChallengeStatus::{Invalid, Pending, Processing, Valid};
        let all = [Pending, Processing, Valid, Invalid];
        for state in all {
            assert_eq!(
                state.answered(),
                if state == Pending {
                    Ok(Processing)
                } else {
                    Err(Undrawn {
                        from: state.word(),
                        event: "an answer",
                    })
                }
            );
            for valid in [true, false] {
                let expected = match (state, valid) {
                    (Processing, true) => Ok(Valid),
                    (Processing, false) => Ok(Invalid),
                    _ => Err(Undrawn {
                        from: state.word(),
                        event: "a validation",
                    }),
                };
                assert_eq!(state.settled(valid), expected);
            }
        }
    }

    /// Verifies: REQ-ACME-12. Technique: state-transition, decision-table. Oracle: specification.
    #[test]
    fn an_authorization_follows_its_challenges_and_its_time() {
        use AuthorizationStatus::{Deactivated, Expired, Invalid, Pending, Revoked, Valid};
        let pending = [ChallengeStatus::Pending, ChallengeStatus::Processing];
        let one_valid = [ChallengeStatus::Invalid, ChallengeStatus::Valid];
        let one_invalid = [ChallengeStatus::Pending, ChallengeStatus::Invalid];
        assert_eq!(Pending.derived(&pending, false), Pending);
        assert_eq!(Pending.derived(&one_valid, false), Valid);
        assert_eq!(Pending.derived(&one_invalid, false), Invalid);
        assert_eq!(Pending.derived(&one_valid, true), Expired);
        assert_eq!(Valid.derived(&pending, false), Valid);
        assert_eq!(Valid.derived(&pending, true), Expired);
        for last in [Invalid, Deactivated, Expired, Revoked] {
            assert_eq!(last.derived(&one_valid, false), last);
            assert_eq!(last.derived(&one_valid, true), last);
            assert!(last.deactivated().is_err());
            assert!(last.revoked().is_err());
        }
        for live in [Pending, Valid] {
            assert_eq!(live.deactivated(), Ok(Deactivated));
            assert_eq!(live.revoked(), Ok(Revoked));
        }
        let words: Vec<_> = [Pending, Valid, Invalid, Deactivated, Expired, Revoked]
            .map(AuthorizationStatus::word)
            .into();
        assert_eq!(
            words,
            [
                "pending",
                "valid",
                "invalid",
                "deactivated",
                "expired",
                "revoked"
            ]
        );
    }

    /// Verifies: REQ-ACME-11, REQ-ACME-14. Technique: state-transition, decision-table. Oracle: specification.
    #[test]
    fn an_order_is_ready_only_when_every_authorization_is_valid() {
        use AuthorizationStatus as A;
        use OrderStatus::{Invalid, Pending, Processing, Ready, Valid};
        assert_eq!(Pending.derived(&[A::Valid, A::Pending], false), Pending);
        assert_eq!(Pending.derived(&[A::Valid, A::Valid], false), Ready);
        assert_eq!(Pending.derived(&[A::Valid, A::Valid], true), Invalid);
        for failed in [A::Invalid, A::Deactivated, A::Expired, A::Revoked] {
            assert_eq!(Pending.derived(&[A::Valid, failed], false), Invalid);
            assert_eq!(Ready.derived(&[A::Valid, failed], false), Invalid);
        }
        assert_eq!(Ready.derived(&[A::Valid], false), Ready);
        assert_eq!(Ready.derived(&[A::Valid], true), Invalid);
        for later in [Processing, Valid, Invalid] {
            assert_eq!(later.derived(&[A::Expired], true), later);
        }
        assert_eq!(Ready.finalised(), Ok(Processing));
        for state in [Pending, Processing, Valid, Invalid] {
            assert_eq!(
                state.finalised(),
                Err(Undrawn {
                    from: state.word(),
                    event: "finalization",
                })
            );
            assert!(state.settled(true).is_err() || state == Processing);
        }
        assert_eq!(Processing.settled(true), Ok(Valid));
        assert_eq!(Processing.settled(false), Ok(Invalid));
        assert_eq!(
            Ready.settled(true).map_err(|undrawn| undrawn.to_string()),
            Err("no transition from `ready` by an issuance".to_owned())
        );
    }

    /// Verifies: REQ-ACME-10. Technique: exhaustive. Oracle: specification.
    #[test]
    fn an_account_s_states_are_written_by_rfc_8555_s_words() {
        let words = [
            AccountStatus::Valid,
            AccountStatus::Deactivated,
            AccountStatus::Revoked,
        ]
        .map(AccountStatus::word);
        assert_eq!(words, ["valid", "deactivated", "revoked"]);
        for (status, word) in [
            AccountStatus::Valid,
            AccountStatus::Deactivated,
            AccountStatus::Revoked,
        ]
        .into_iter()
        .zip(words)
        {
            assert_eq!(
                crate::json::write(&status),
                format!("\"{word}\"").into_bytes()
            );
        }
    }
}
