# 0390 -- atomos RADIUS: EAP-TLS alone over RADIUS/TLS 1.3 with RADIUS/1.1

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25, within the owner's
Q-348 (EAP-TLS alone, a host service of one fixed placement), as Q-448 and
Q-487 amended it, and the cryptography standard's O9 and its RADIUS row
(RADIUS over TLS 1.3 alone with RADIUS/1.1, UDP RADIUS not offered); the
crates, the listener and the bounds the builder's (roadmap M18.16, part 1
of 2) · **Builds on:**
[0074](0074-the-cryptography-crate.md),
[0256](0256-one-standard-of-logging-and-diagnosis.md),
[0346](0346-certificate-profiles-one-encoder-the-profile-chosen-by-purpose.md)
· **Paragraphs:** §4, §5, §5d, §12, §14

## Context

Wired 802.1X is in 1.0 (Q-448): a switch, or atomos's own hostapd as the
wired authenticator, asks a RADIUS server whether the device at a port may
in, and the device proves itself by its certificate of the project's CA,
EAP-TLS (RFC 5216, RFC 9190). RADIUS works without atomos Identity and is
a host service of one fixed placement (Q-348, Q-344); a device's network
follows from its certificate or its port (Q-487).

RADIUS as RFC 2865 has it travels over UDP with a shared secret, and
protects its packets by MD5: the Response Authenticator, the
Message-Authenticator's HMAC-MD5, the hiding of User-Password and of the
tunnel and MPPE keys. Blast-RADIUS (CVE-2024-3596) forged a server's
answer by an MD5 chosen-prefix collision. RADIUS over TLS (RFC 6614, now
draft-ietf-radext-radiusdtls-bis) puts the packets inside TLS, but keeps
MD5 inside it; RADIUS/1.1 (RFC 9765), agreed by ALPN, removes it: a packet
carries a Token in place of its Identifier and Authenticator, the
Message-Authenticator is never sent, and the attributes once obfuscated
are carried as they are, TLS protecting them.

The cryptography standard's O9 says what atomos provides speaks only its
most secure form: TLS 1.3 alone, 256-bit suites, hybrid key agreement
alone; its RADIUS row names RADIUS over TLS 1.3 with RADIUS/1.1, mutual
authentication by internal-CA certificates, and UDP RADIUS not offered.

## Decision

1. **RADIUS/TLS on TCP port 2083 alone, with RADIUS/1.1 alone.** The
   server agrees the ALPN protocol `radius/1.1` and no other -- the
   version "1.1" alone, RFC 9765 section 3.3 -- over TLS 1.3 alone, with
   the policy's groups and suites (`atomos_cryptography::tls::RadiusServer`,
   the one place atomos's code chooses TLS, decision 0074). A client that
   offers other protocols is refused with `no_application_protocol`; one
   that offers none completes the handshake and is closed unread
   ("Close-S" of the RFC's table 2), without the Protocol-Error the RFC
   allows: nothing of a client that did not agree RADIUS/1.1 is read or
   answered. No session is resumed.

2. **Mutual authentication by the project's certificates.** Every client
   is asked for a certificate and refused without one. Its chain is
   verified to the project's root alone, `clientAuth` through it, and its
   leaf must be issued by the project's authority for authenticators --
   the intermediate the server is handed as a credential and pins by its
   whole certificate -- and by no other authority of the root's: a
   machine's own client certificate, under the clients' intermediate, is
   no authenticator's. The judgement is made inside the handshake, so
   nothing a client sends is read before its certificate held. That
   authority is **to be made**: atomos-pki has no authenticators' profile
   yet (its usages are serving, peering and client), and the profile, its
   issuing and the intermediate's renewal without locking a switch out --
   two pinned at once while one replaces the other -- are M18.16's second
   part. The server's own certificate is a service certificate over a key
   of the service's, never the device identity key (the deviceidentity
   brief's record, proposed, not yet in this tree).

3. **One codec, `atomos-radius`, pure.** RADIUS/1.1's packets and the
   attributes atomos reads and sends -- RFC 2865's, RFC 3579's EAP-Message
   (consecutive, each piece up to 253 bytes, EAP-Start of none), RFC 5997's Status-Server,
   RFC 7930's 4096-byte bound, RFC 5176's Error-Cause -- typed; every
   other attribute kept opaque and written back as it came. The reader is
   total, bounded by the Length, and fuzzed (`read_radius_packet`,
   `read_radius_stream`). It computes no MD5: a Message-Authenticator or
   an Original-Packet-Code received is an invalid attribute, kept apart
   and never answered (RFC 9765 section 5.2, RFC 6929 section 2.8), and
   none can be made. It does no input or output and no cryptography.

4. **One server, `atomos-radiusd`, of its own.** It is started by
   systemd's sockets -- unprivileged and with no capability by a unit
   still **owed** by M18.16's second part, which also opens port 2083 to
   the authenticators' networks alone, with a rate per source -- and takes its
   certificate, key, root and authority for authenticators as systemd's
   credentials. Its type holds TCP sockets alone: a datagram socket, a
   local one or SCTP's handed to it is refused at its start, so no RADIUS
   over UDP is ever read. Synchronous threads, each bounded (§14): at most 64
   connections at once and half of them, 32, of one address -- the
   authenticators of a house or an office behind one router share its
   one address, and a few would shut out all but the first -- the
   handshake within 10 s,
   15 minutes for the next packet (bis-18 section 3.10's ten to fifteen);
   each packet read whole by its Length, answered in order before the
   next is read. A Length no packet has, attributes that do not fill a
   packet, an attribute of a Length below 2 or a stream cut inside a
   packet end the connection; a packet of an unknown code, or a response,
   is discarded and the connection kept (bis-18 section 3.12). Every
   refusal is said with its address and why, each line of the server's
   held to the journal's limit of a line (decision 0256), the count of
   those left out said, so a flood fills no journal and silences no other
   line.

5. **What it answers.** Status-Server with Access-Accept (RFC 5997);
   Access-Request with the verdict of the authentication it is built with,
   a typed interface (`atomos_radiusd::answering::Authentication`) that
   EAP-TLS (M18.16's second part) implements; Accounting-Request, CoA and
   Disconnect requests with Protocol-Error, Error-Cause 406 (bis-18
   section 3.7); an answer too long for a packet with Protocol-Error 506.
   Proxy-State is copied in order (RFC 2865).

### Deliberately not offered

- **RADIUS over UDP** (RFC 2865's transport, ports 1812/1813) and RADIUS
  over DTLS: no listener of the server's type can be one.
- **RADIUS/TLS without RADIUS/1.1** -- the historic RadSec, MD5 inside
  TLS -- and TLS 1.2.
- **PAP, CHAP, MS-CHAPv2**, and **PEAP and EAP-TTLS** on the server's
  side: EAP-TLS alone (Q-348). A password never reaches the server.
- **Accounting and dynamic authorisation** (RFC 5176) are answered as
  unsupported until a roadmap row asks for them (M17.20 reads accounting
  where 802.1X runs).

## Standards, pinned

RFC 9765 (RADIUS/1.1); RFC 6614 and its successor
draft-ietf-radext-radiusdtls-bis, revision **-18** (September 2026, in the
RFC Editor's queue), read at that revision; RFC 2865, RFC 3579, RFC 5997,
RFC 6929 section 2.8, RFC 7930, RFC 5176 (the Error-Cause values); RFC 7301
(ALPN); RFC 8446 (TLS 1.3). EAP-TLS: RFC 5216 and RFC 9190, part 2.

## Consequences

- Two new crates, each for a responsibility of its own (CONTRIBUTING §5):
  `atomos-radius`, a leaf of formats like `atomos-dns` (decision 0271),
  and `atomos-radiusd`, the one process that reads what every
  authenticator of a site sends, holding no key but its own service key.
  Neither adds a dependency from outside the workspace.
- RADIUS/1.1 is young: Debian 13's FreeRADIUS (3.2.7) and radsecproxy
  (1.11.2) do not speak it, and neither does hostapd 2.11's RadSec.
  No switch and no program checked speaks it, so none can ask the server
  directly: an atomos RADIUS/1.1 hop beside the authenticator is owed
  (roadmap M5.72). Nothing independent has checked the RADIUS/1.1 header
  yet: RFC 9765 prints no packet, so the tests hold it to the RFCs' own
  examples where they print any (RFC 2865 section 7.1, RFC 5997 section 6,
  RFC 9765 section 10's ALPN sequence), and the TLS to OpenSSL's own
  client as the reference (ALPN `radius/1.1`, TLS 1.3, a client
  certificate).
- A connection takes its slot at accept, before its handshake: a few
  addresses that stall handshakes could hold every slot. The unit owed
  opens port 2083 to the authenticators' networks alone, with a rate per
  source; until then the unit is in no image.
- The server is not yet laid on any machine: the second part of M18.16
  builds EAP-TLS behind the interface, the authenticators' profile, and
  the unit that places the server on the plane's CA hosts (Q-511). Until then the program refuses
  every Access-Request (`Refusing`) and is not carried in any image.

## Alternatives considered

- **FreeRADIUS** with its RadSec listener: a large C server whose TLS and
  configuration are its own, with no RADIUS/1.1 in Debian's version, and
  every insecure method a configuration away. Rejected for O9 and §4.
- **RADIUS/TLS with RADIUS/1.0 inside, Message-Authenticator on every
  packet**: interoperates with today's switches, keeps MD5 inside TLS.
  Not offered (O9, the RADIUS row); left to the owner as a declared
  exception should a site's switches need it.
- **One crate for codec and server**: the fuzz targets and every later
  speaker of RADIUS would link a server. Rejected.
