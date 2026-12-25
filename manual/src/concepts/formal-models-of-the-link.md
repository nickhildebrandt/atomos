---
type: explanation
area: security
---

# Formal models of the link

Two machines of one project that meet over the Internet prove to each
other who they are before they share a WireGuard tunnel: the **link
attestation**. Each end shows its TPM's quote of what it booted, bound to
the session and to its WireGuard key, and a post-quantum signature beside
the quote. The design is decided and not built yet. It composes standard
parts in a way of atomos's own, and a composition of standard parts can
fail where none of its parts does. So the design is proven before it is
built: by four formal models that the CI proves again whenever they or the
design change. This page says what each model proves, what it leaves out
and what remains for an outside review.

## How a model proves, and how it is held to it

A model describes the protocol's parties as processes, and an attacker
who controls the network: it reads, drops, replays and forges every
message it can build from what it knows. The tool, ProVerif, then proves
each property for every run of the protocol, however many sessions run
side by side, or it shows a run in which the property fails. A property
says, for example, that a machine accepts another's identity only where
that other machine proved it in this session, once.

Two mistakes make such a proof worthless, and the CI checks for both:

- **A model that never runs.** If an honest machine can never reach the
  end of the protocol, every property holds, because nothing happens. Each
  model therefore asks whether the honest run reaches its end, and the CI
  fails a model in which it does not. This check caught two drafts of these
  models that proved everything and ran nothing.
- **A property that holds for the wrong reason.** Each property names the
  lines of the model it rests on, its **guard**, and each guard has a
  **breaker**: the same model with that check removed. The CI runs the
  model once as written and once without each guard, and the property must
  turn false without it, with the attack the tool finds. A property its
  breaker does not break is no proof.

The models live in `models/link/` of atomos's repository. CONTRIBUTING §7
sets out their form, and the CI's `models` stage runs them.

## The tool

ProVerif and Tamarin are the two provers in wide use for protocols like
this one; both prove properties for unboundedly many sessions. They were
compared on December 24, 2026, on a build machine, on the composition
reduced to its core -- one exporter, one quote each way -- and on the same
model without the exporter in the quote. Both proved the agreement and
both found the relay attack once the exporter was gone. ProVerif took
0.05 s and 16 MiB to prove and 0.22 s to find the attack; Tamarin took
2.4 s and 294 MiB to prove and 4.4 s, 20.8 s of the processor, to find
it. Neither is packaged by Debian. ProVerif was chosen: an order of
magnitude faster on the same model, its typed language closer to the
design's messages, and one tool for all four models.

## The composition

The first model is the whole exchange. TLS 1.3 runs with a preshared key
and a fresh Diffie-Hellman exchange, keyed by the project's contact key,
which every machine of the project holds. Three exporters of the TLS
session give the evidence's binding, the WireGuard preshared key and the
confirmation. Each end's quote covers a value
q = H(nonce, evidence exporter, H(WireGuard public key)). The machine that
starts shows its evidence first; the answering machine lets its TPM act
only after it accepted that evidence. The WireGuard preshared key is
derived from the second exporter and from the Diffie-Hellman secret of the
two WireGuard keys, and each end confirms it with a tag derived from the
third exporter.

The attacker holds the contact key: it can be either end of TLS towards
any machine and sit between any two. Besides that, one machine is
compromised -- its link service quotes anything it is asked to, and its
WireGuard key confirms anything -- and the WireGuard private key of a
fourth machine is copied, while its TPM is not.

| Property | Proven | Its guard |
| --- | --- | --- |
| Each end accepts the other's identity, state, WireGuard key and session only where the other proved them in that session: no relay | yes, both ends | the exporter in q |
| Each acceptance is its own proof's, once: no replay | yes, both ends | each end's fresh key and nonces |
| A rerouted answer is refused: the starter accepts only the machine it meant | yes | the rerouting check |
| No machine accepts itself | yes | the selfie check |
| An end enters the link only where the holder of the other's WireGuard private key confirmed it | yes | the confirmation |
| Both ends agree on the WireGuard preshared key, once per session | yes | the confirmation |
| The preshared key of a link between honest machines stays secret | yes | the two Diffie-Hellman secrets together |
| The answering machine shows its evidence only after it accepted the starter's | yes | the order |

One result is a finding rather than a property: **the starting machine
shows its evidence to whoever answers**, the attacker in the middle among
them. A keyholder learns what the starter booted; it cannot use it, since
every quote is bound to its own session. The answering machine's evidence
reaches no one but a starter it accepted.

The secrecy of the preshared key rests on two secrets: the TLS session's
fresh Diffie-Hellman secret, and the WireGuard keys' one. The breaker
removes both, and the attack it then finds shows that the secrecy rests
on them. Whether either alone would keep it is not checked by any run.

## The keyed Initial

The second model is the gate before TLS. The link speaks a QUIC version of
the project's own: its version number, its Initial salt and its Retry key
are derived from the contact key. Before the QUIC stack sees a datagram,
the service checks it in steps: a datagram for a live connection goes to
that connection (step 0); a foreign version is dropped, with no Version
Negotiation (step 1); an Initial whose payload does not open under the
project's salt is dropped, unanswered (step 2); a keyed Initial without a
valid token gets a Retry and nothing else (step 3); every other packet of
no live connection is dropped, with no stateless reset (steps 4 and 5).

Here the attacker does not hold the contact key: it is everyone outside
the project. It sees every datagram on the path and can send from any
address.

| Property | Proven | Its guard |
| --- | --- | --- |
| Without the contact key no datagram passes step 2 | yes | steps 1 and 2 |
| A handshake starts only on an Initial with a token, made by a holder of the key | yes | steps 1 and 2 |
| The token binds the address: a handshake goes only to an address the service sent a Retry | yes | the token's address |
| A Retry the starter accepts came from a service of the project | yes | the Retry key |
| No Version Negotiation and no stateless reset is ever sent | yes | each its own |
| The starter completes its first flight | runs | step 0 |

The model found what the design claimed too strongly. The design said that
a captured genuine Initial, replayed, gets at most one Retry and never a
handshake. **A replay can get one handshake**: an observer on the path
replays the starter's first Initial to a service from an address of its
own, passes the Retry it gets to the starter, which then sends its second
Initial with a token for the observer's address; the observer sends that
on, and the service starts a handshake towards it. The observer cannot go
further without the contact key, and the cost to the service is one
handshake's first flight for each genuine start it saw. The model states
this as a finding.

### Why a secret salt authenticates

The model treats the Initial's protection as ideal: no one without the
salt can make a payload that opens. That rests on two standard results,
and on nothing of atomos's own.

1. The Initial secret is HKDF-Extract(salt, destination ID), which is
   HMAC-SHA-256 keyed by the salt (RFC 5869 §2.2). HMAC is a pseudo-random
   function of its key where SHA-256's compression function is one, as
   Mihir Bellare proved without assuming collision resistance (*New
   Proofs for NMAC and HMAC*, CRYPTO 2006). RFC 5869 §3.1 notes that a
   secret salt gives HKDF an even stronger security guarantee, and Hugo
   Krawczyk's analysis of HKDF (*Cryptographic Extraction and Key
   Derivation*, CRYPTO 2010) treats the salt as the key of a pseudo-random
   function. The salt is 20 bytes expanded by HKDF from the
   project's 32-byte contact key. So the Initial secret of each
   destination ID, which the sender chooses, is indistinguishable from
   random to whoever lacks the salt, and so are the AEAD key, its IV and
   the header protection key that RFC 9001 §5.2 expands from it.
2. The payload is sealed with AES-128-GCM under that key, its header as
   associated data. Under a key the attacker does not know, GCM's
   integrity bound (McGrew and Viega, *The Security and Performance of
   the Galois/Counter Mode of Operation*, INDOCRYPT 2004; corrected by Iwata,
   Ohashi and Minematsu, CRYPTO 2012; NIST SP 800-38D) makes each forged
   packet of l blocks succeed with a probability of about l / 2^128, plus
   AES's distance from a random permutation.

So an attacker without the contact key who sends n forged Initials passes
step 2 with a probability of about n times l / 2^128, plus the advantages
against HMAC and AES. What RFC 9001 never promised -- Initial protection
as authentication -- holds here because the salt is secret, which is the
mechanism RFC 9369 uses to give a version its own salt. Replay is not
covered by this argument; it is the model's, in the preceding section.

## The admission and its activation

The third model is how a machine's TPM keys come to be trusted. The
administrator signs an admission act naming the TPM's endorsement key,
certified by the TPM's maker, and its attestation key. At the first proof
a judge activates the act: it encrypts a secret to the endorsement key,
bound to the attestation key's name, and the TPM releases it only if it
holds that key. The attacker can have an act signed over anything it puts
before the administrator.

| Property | Proven | Its guard |
| --- | --- | --- |
| A judge accepts a quote as a TPM's only where that TPM's attestation key made it | yes | the activation, and the maker's certificate |

## The dual signature

The fourth model is the post-quantum half. The attacker has a quantum
computer: it holds every TPM's classical private keys, so it can forge any
quote. Every quote travels with an ML-DSA-87 signature of the machine's
post-quantum key over a message the machine's signer builds itself: a
prefix, the label `atomos-attestation-pq`, the quote and q. At a re-key
the old post-quantum key signs the new one.

| Property | Proven | Its guard |
| --- | --- | --- |
| A judge accepts a quote of a machine only where its signer signed it with its post-quantum key | yes | the judge's check, the message's form, the key chain, an act the attacker cannot forge |
| A new post-quantum key is accepted only through its chain from the act's key, never on the TPM's certification alone | yes | the key chain, the message's form |

Two results qualify this:

- **The act must be post-quantum too.** While the administrator's act is
  signed with Ed25519 alone, the quantum attacker forges an act naming a
  post-quantum key of its own, and the dual signature protects nothing.
  The breaker "an act the attacker can forge" shows exactly that attack.
  The post-quantum half protects an identity once the act is signed by the
  composite (roadmap M4.20).
- **The label alone is not what separates the messages.** Removed alone,
  in a run of December 24, 2026 that the CI does not repeat, it broke
  nothing: the signer builds every message itself from a quote it has
  just obtained, and a quote can never read as a key. The label is
  defence in depth. Removed together with that construction, so that the
  signer signs what it is given, a signature over a quote becomes a
  signature over a new key, and both properties fail.

## What the models leave out

A model proves the design, not the code. Left out, and so left to tests,
reviews and the outside review the project plans before 1.0:

- **OpenSSL's code and atomos-quic's.** TLS 1.3 is one key schedule over
  the transcript; QUIC's packets, its record layer and its state machines
  are not modelled. A bug in either is outside every model.
- **The cryptography.** Signatures, encryption, hashes and the
  Diffie-Hellman group are ideal: no collisions, no forgeries, no
  small-subgroup tricks. The hybrid combiner, how ML-DSA-87 and the TPM's
  ECDSA are joined, is two separate ideal signatures. Only the keyed
  Initial has its computational argument, in its section.
- **Side channels and time.** Timing, power, the Retry token's lifetime,
  the rate limits and budgets of step 6, and denial of service are not
  modelled.
- **The TPM.** It is a key that never leaves its machine. Its policies,
  its sessions and the ways a TPM itself can fail are not modelled.

## Related

- [Security model and hardening](security-model.md)
- [Trust and keys](trust-and-keys.md)
- [The network and its protection](the-network-and-its-protection.md)
