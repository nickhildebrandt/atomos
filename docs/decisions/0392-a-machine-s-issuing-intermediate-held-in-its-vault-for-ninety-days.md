# 0392 -- A machine's issuing intermediate: held in its vault for ninety days, a named debt

**Date:** 2026-12-25 · **Status:** amended; accepted 2026-12-25 by the
coordinator's rulings on the independent review of block caroot (findings 1
and 2, both (a)), told to the owner as ca-2; the proof of cluster 10.2 (b)
failed and goes back to the owner; **amended 2027-01-01** by the
coordinator's ruling D-20261231-2226; point 4's twin for names added
2027-01-01 by the coordinator's rulings on clientdns · **Amended by:**
D-20261231-2226 (the coordinator, 2027-01-01: point 2, the resolver's front
for DNS over TLS the intermediate's second user, only on a machine that
carries it for its clock already); the coordinator's rulings on clientdns
(2027-01-01: point 5, what a network lives through when its router was not
updated for ninety days) · **Paragraphs:** §12f · roadmap M4.59, M4.207, M18.2 ·
**Builds on:** [0128](0128-a-router-pair-shares-its-leases-through-kea.md)
(the pair's own authority), [0207](0207-the-time-service.md) (the time
server), [0268](0268-ssh-host-certificates-from-the-project-s-vault.md) (a
validity sized to the update rhythm) · [the keyring](../boot/atomos-keyring.md#the-machines-issuing-intermediate)

## Context

Q-485 keeps the project's CA root offline, in the administrators' vault,
and wants its issuers to be keys born in TPMs; Q-343 admits no key held in
software where a TPM could hold it; Q-489 keeps every private key of a
project in a compartment of its vault and, on a machine, under the TPM.
Until block caroot, develop kept the root's key itself in the vault of
every machine that serves NTS (REQ-VAULT-139), and the keyring issued from
it at every start.

Block caroot takes the root off the machines: the build issues each
NTS-serving machine an intermediate of its own, `ca_issuing_<machine>`,
name-constrained to the project's domain, and the keyring issues the time
server's certificate from it. The intermediate's key is made by the build
and carried in the machine's vault -- sealed by its TPM where the TPM opens
the vault, but not born in it. A key born in the TPM needs the TPM's own
keys (block 04-hostkeytpm1) and the attestation that proves one to the
issuer (block 47-attestation); neither has landed. Cluster 10.1 refused an
interim through a vault key for a TPM-born one.

The review asked two more things: how long such an intermediate lasts --
the policy's year outlived any reason to trust a machine that was not
updated -- and whether the router pair's anchor (cluster 10.2 (b)) can be
an intermediate of the project's root instead of the pair's own root.

## Decision

1. **The vault-held intermediate lands as a named debt, not an exception.**
   It lands because it takes the root's key off the machines, where develop
   kept it. It is a debt against Q-343 and Q-489, and roadmap M4.207
   removes it -- the intermediate's key born in the machine's TPM, issued
   against its attestation -- once 04-hostkeytpm1 and 47-attestation have
   landed. The roadmap's row, this record and the keyring's page each name
   it. The debt keeps that one end for both of point 2's users: the
   TPM-born key (block 06-issuingkey) ends it for the time server and the
   resolver's front alike.
2. **Nothing new uses a vault-held intermediate, and its second user is
   bordered** (amended 2027-01-01, D-20261231-2226). Its users are the time
   server's NTS key exchange and the resolver's front for DNS over TLS
   (Q-634), and no third. The front is its second user only on a machine
   that carries the intermediate for the time server already: the
   configuration names the entry only from the providing network of a
   machine whose clock serves under a certified name
   (`atomos_config::schema::vault::carries_issuing`, the one answer the
   reference, the refusal below and the resolver's step each ask), and no
   machine gets an intermediate it does not have today. A machine that
   would serve DNS over TLS and carries none -- a provider whose networks
   all leave the time out, `without: [ntp]` -- is refused by
   `atomos validate` at that `without`, naming both ways out: serve the
   clock there too, or leave the names out as well (REQ-VAULT-365). The
   front's certificate is under the same constraints as the time server's: the
   project's domain by the intermediate's name constraint, the
   intermediate's ninety days, issued again with sixty left (point 3). The
   time module's and the resolver's `issue` lines are the only ones
   written from it. The test
   `every_example_machine_s_vault_holds_intermediates_for_nts_and_dns_over_tls_alone_and_never_the_root`
   (atomos-cli `derived`) reads the users from the steps the modules plan
   of every example machine, holds them to those two and no third, holds a
   machine to carry the intermediate exactly where it has a user, and fails
   for a machine that serves DNS over TLS and carries none
   (REQ-VAULT-364).
3. **Ninety days, issued again with sixty left.** The intermediate lasts
   `INTERNAL_CERTIFICATES.issuing_days` (90) from an hour before the build
   issued it, never past the root, and a build issues another in its last
   `issuing_again_days` (60) -- so every monthly build issues another, and a
   machine updated each month never comes near the end. The keyring's watch
   says its end every day from thirty days before it, a month after the
   build would have issued another (REQ-VAULT-337).
4. **The border: a machine not updated for ninety days serves the time
   plain, and says so.** Its intermediate has ended; the keyring issues the
   time server no certificate and says so every day as critical; the time
   server, started with its certificate not given, serves as one whose
   vault did not open (Q-499): NTP plain, a request over NTS with the
   negative acknowledgement alone, and the key exchange refused at once,
   so that a client falls back to plain NTP (Q-263's fallback) at once
   rather than when it gives up waiting. A certificate given that cannot
   be served ends the server with a failure, never served plain. The next
   image brings another intermediate, and the keyring's start a
   certificate. The keyring's test
   `a_machine_started_with_an_intermediate_that_ended_says_so_every_day`
   and the time server's
   `a_server_whose_certificate_was_not_given_closes_the_key_exchange_and_answers_ntp`
   and `a_server_given_a_certificate_it_cannot_serve_ends_and_serves_nothing`
   hold the border (REQ-VAULT-339).
5. **The border for names: a network whose router was not updated for
   ninety days is answered no name over TLS, and is told why** (added
   2027-01-01 by the coordinator's rulings on clientdns). The router's
   front for DNS over TLS serves under the same intermediate (point 2), and
   every machine behind the router asks its names of that front over TLS
   alone, never in the clear (D-20261224-0545): the intermediate's end takes
   the network's names with it. What the network lives through:
   - *The front.* It serves no certificate outside its time: it stays up,
     closes each connection before its handshake, and says so once at
     critical, and once again when it serves again (REQ-NET-881,
     REQ-NET-882).
   - *The machines.* Each looks once a day at the chain of each of the
     project's resolvers it asks -- the front's own certificate's end and
     its issuing intermediate's, the handshake alone -- and says it, from
     thirty days before the earlier of the two, every day at warning with
     both days and the update the router needs; after it, every day at
     critical, that no name is answered over TLS until the router is
     updated; and a key exchange whose server's name could not be asked
     for that says the same why (REQ-TIME-287, REQ-TIME-288). The time
     service's synchroniser runs the look -- the one process of every
     machine that holds the project's resolvers and their root already --
     until block 01-dnsservice2's resolver stands and takes it over; it
     keeps its last good look's two days in its memory alone.
   - *The administrators.* The risk analysis of every `atomos validate`
     and `atomos build` of a machine of the project says each machine whose
     intermediate, as its newest build left it beside the project's keys,
     ends within thirty days (`issuing-intermediate-ending`), and the
     stronger finding once it ended (`issuing-intermediate-ended`;
     REQ-VAULT-366); and the router's own keyring line of every day (point
     3, REQ-VAULT-337) reaches them where the project configures telemetry,
     which ships the journal.
   - *The limits, recorded.* The risk analysis reads the newest
     intermediate a build made: it sees a router not built, never one built
     and not delivered. No receiver alerts on a shipped line before roadmap
     M7.6. The machines' look sees only what it reaches: a machine away
     from its router's network says nothing of it. A front that closes
     before its handshake is said as not answered -- a router whose vault
     is still shut answers so too -- and as ended only where this machine's
     last good look saw its certificate and that end has passed: one
     restarted after the front closed says only that it is not answered,
     until 04-namesafterend keeps the last good look across a restart. No
     time is waited out in place of that event.
   - *Names after day ninety.* The project's machines switch, for names
     outside the project alone, to an encrypted, checked way of their own:
     block 04-namesafterend carries it, a condition of 1.0, on five
     conditions -- a narrow trigger, the end its last good look kept having
     passed; always encrypted, to the project's upstreams by their
     `tls_name`, with DNSSEC, never in the clear nor to the resolver DHCP
     names; the filter never vanishing silently; back to the router at the
     first good look; and every case where it cannot work a finding of the
     build. Until it lands, a machine behind such a router answers no name,
     and says why.
   - *A site cut off.* Updates keep its routers inside their ninety days
     as long as a release reaches the site's plane -- by a medium where the
     names are gone.

   The synchroniser's tests
   `a_chain_is_said_from_thirty_days_before_its_end_and_on_its_last_day`,
   `the_day_after_the_end_is_said_at_critical_and_a_start_ahead_claims_nothing`
   and `a_front_that_closes_is_said_by_its_last_good_look_or_as_never_seen`
   (atomos-time `synchronise::looked`) and the risk analysis's
   `a_machine_s_intermediate_is_said_from_thirty_days_before_and_once_it_ended`
   (atomos-config `risk`) hold the border.
6. **The router pair keeps its own authority.** Cluster 10.2 (b) asked for
   the proof that Kea takes a name-constrained intermediate of the project's
   root as its only trust anchor. It does not: Kea 2.6.3, given such an
   intermediate alone as its anchor, refuses its partner's certificate
   ("certificate verify failed"; the partner sees "tlsv1 alert unknown
   ca"), though `openssl verify -partial_chain` accepts the same chain --
   Kea does not take a partial chain. The oracle test
   `a_pair_s_kea_given_an_intermediate_of_the_project_root_alone_as_its_anchor_refuses_its_partner`
   (atomos-modules `pair`) holds the proof. 10.2 (b) goes back to the owner;
   decision 0128's pair authority stands.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Keep the root's key on the machines until the TPM-born key lands | The root's key on every NTS machine is the larger debt: one machine's compromise issues for the whole project |
| The intermediate's key born in the TPM now | Needs 04-hostkeytpm1's keys and 47-attestation's proof; cluster 10.1 refused an interim through a vault key |
| A year's intermediate | Outlives the update rhythm: a machine nobody updated for months keeps vouching for itself |
| No time at all once the intermediate ended | A router's clients lose their clock with it; plain NTP beside NTS is Q-263's fallback, and the critical line says what is missing |
| The front's key pinned by its clients (RFC 7858 section 4.2), so that names outlive the intermediate | Not now: Unbound 1.26.3 pins no key for `forward-tls-upstream`, and a router nobody updated would vouch for itself without limit; possibly as an end state |
| An intermediate renewed on the site (M4.207, M18.7) | Online only: no answer for a site cut off, which is where a router goes unupdated |
| Plain DNS after day ninety | Refused by D-20261224-0545: names are asked over TLS alone, and none in the clear instead |

## Consequences

- A machine not updated for ninety days loses NTS but not the time; the
  console and the journal say why every day from thirty days before.
- A network whose router was not updated for ninety days loses its names
  over TLS until 04-namesafterend lands; its machines say it every day from
  thirty days before, and every build and check of the project says it to
  the administrators.
- `atomos key rotate ca-root` and every build's derivation issue the
  intermediates again; nothing is renewed by hand.
- M4.207 owes the TPM-born intermediate; until it lands, any third use of a
  vault-held intermediate is refused in review and by the test above.
