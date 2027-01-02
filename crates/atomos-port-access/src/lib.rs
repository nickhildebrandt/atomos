// SPDX-License-Identifier: Apache-2.0

//! Port-based network access control as an atomos router's port
//! authenticates the stations on its link (decision 0433; IEEE 802.1X):
//! the authenticator is atomos's own, and passes EAP through to RADIUS.
//!
//! - [`eapol`]: EAPOL's PDUs, read from any station and
//!   written.
//! - [`eap`]: EAP's packets as an authenticator in pass-through reads them
//!   (RFC 3748, section 4) -- their header and a Response/Identity's
//!   identity -- and the one it writes itself, the Request/Identity.
//! - [`authenticator`]: the authenticator of one port, a state machine
//!   that decides and does nothing.
//!
//! ## What it is not
//!
//! **No key is derived and no EAP method is spoken.** The method -- EAP-TLS
//! alone, roadmap M18.16 -- runs between the supplicant and the RADIUS
//! server; the authenticator passes each packet on, the server's Success
//! or Failure among them, and acts on the server's verdict. A wired port
//! of atomos's agrees no key with a station: `MACsec` between atomos's
//! machines is `wpa_supplicant`'s MKA with a pre-shared key (Q-560), never
//! this crate's. So the crate holds no cryptography at all, and no
//! EAPOL-Key or EAPOL-MKA PDU is acted on.
//!
//! ## Why it does nothing
//!
//! Every octet it reads comes from whoever plugs into a port, before
//! anything is known of them. It is read here, in one place, fuzzed, by a
//! process that holds no capability; the program that runs it hands it what
//! a port heard, what the server answered and the time on the boot clock,
//! and does what it answers: sends a PDU, asks the server, opens or closes
//! the port to a station, wakes it. No socket, no clock and no RADIUS of
//! its own -- the server's side is RFC 4137's AAA interface, which the
//! program speaks to RADIUS/1.1 through `atomos-radius` -- so every rule
//! decision 0433 sets is tested without a network, and whatever drives
//! it, the decisions are these.
//!
//! A port's link comes up, a station asks to be authenticated, and the
//! authenticator asks it for its identity:
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_port_access::authenticator::{Configuration, Input, Output, Port};
//! use atomos_port_access::eap;
//! use atomos_port_access::eapol::{self, Kind, Pdu, Station};
//!
//! let station = Station([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
//! let mut port = Port::new(Configuration::default());
//! port.step(Duration::ZERO, Input::Enabled);
//! let start = eapol::write(Kind::Start, &[])?;
//! let out = port.step(Duration::ZERO, Input::Received { from: station, octets: &start });
//! let Some(Output::Transmit { to, pdu }) = out.first() else {
//!     unreachable!("a Start is answered by a request");
//! };
//! assert_eq!(*to, station);
//! let request = eap::Packet::read(Pdu::read(pdu)?.body())?;
//! assert_eq!(request.kind(), Some(eap::IDENTITY));
//! assert!(!port.authorised(station), "opened by the server's Accept alone");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod authenticator;
pub mod eap;
pub mod eapol;
