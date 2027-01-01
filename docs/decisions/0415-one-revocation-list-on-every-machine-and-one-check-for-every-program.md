# 0415 -- One revocation list on every machine: Mozilla's CRLite and OneCRL, verified by Mozilla's own signature, and the register's standing, asked by one check for every program

**Date:** 2026-12-28 · **Status:** amended (2026-12-31 by the block
47-registeranswer, item 6; below); accepted; the aim the owner's (web-2,
2026-12-27 15:55, D-20261227-1555-6: "das ist ja keine Browser-Sache ...
zentral ... vielleicht sogar auf den Images ... dass wir mit diesen
Servern keine Verbindung eingehen ... fuer unsere Zertifikatsverwaltung
auf jedem System"), the form this record's on the study
certificaterevocation (2026-12-27); where machines fetch the list the
coordinator's ruling of 2026-12-27 (archreview-r88, R88-5); items 6 and 7
as the coordinator ruled on 2026-12-28 (D-20261228-0255, on the review
coretech-r38 of 0379 beside this record); the owner's questions cr-2
(item 3), cr-3 (item 5) and cr-4 (item 4) open; M4.268 built
2026-12-28 (B1); M4.296 built 2026-12-29 (B5, the one check), turned
2026-12-30 (item 5: the check in atomos-cryptography, the source above
it); the fetcher's code of items 3 and 4 built 2026-12-29 (B4), its
collections withheld until Mozilla states its terms, its unit and the
image's floor not built; item 4 amended 2026-12-29 (two directories, each
its one writer); the other blocks not built ·
**Paragraphs:** §4, §5d, §11, §11e, §12, §12f ·
**Builds on:**
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(its items 6 to 9; the amendment of its item 9 -- TLS an enforcing point of
the register for devices' and service certificates, by the table of
standing of item 6 below, every issuer and RADIUS reading a subject's
standing from that table -- is written into 0379 by 47-registeranswer,
the block that compiles the table, as the study's build order B6 and the
coordinator's ruling D-20261228-0255 give it) · **Amended by:** the
coordinator's K21 on the coldstart study (rulings-1229-2332), his r29 L4
(b) and L2 on simpler-r30, D-20261230-0023, his ruling of 2026-12-29
23:52 (the table's place), his ruling 1 on the block's review of
2026-12-31 (kept across starts, compiled entry by entry), simpler-r53's
finding 7 (the receiver's key) and acts-r20 (a revoke without a plane),
written 2026-12-31 by the block 47-registeranswer (item 6: the table's
form, its one list of locked keys, its place, and a project without a
plane carrying it in its image) ·
**Amends:**
[decision 0094](0094-one-state-model.md) (the table of standing a kept
place, on the ESP where no pool is; 2026-12-31) ·
**Research:** the
study certificaterevocation's report (`certificaterevocation-report.md`,
sections 3 to 8), kept in the coordination

## Context

A certificate whose key was stolen stays valid until it expires unless the
client learns that it was revoked. OCSP is over for the public web: the CA/B
Forum made it optional and CRLs mandatory (SC-063, from 2024-03-15), Let's
Encrypt switched its responders off on 2025-08-06, and an OCSP request tells
the CA which site a person opens. What every CA must publish now is CRLs --
24,952 distinct CRL addresses disclosed for the 2,172 live TLS intermediates
in CCADB on 2026-12-27 -- far too much for each machine to fetch.

Two compressed forms exist. Google's CRLSet (Chrome) is a curated exact
list: 426,570 serials, 8.0 MB, about 7 % of the roughly 6.1 million active
revocations, none with "no reason", "superseded" or "cessationOfOperation"
(measured 2026-12-27). Mozilla's CRLite (Firefox, enforced on desktop since
Firefox 142, 2025-08) encodes every revocation of every CT-logged,
unexpired server certificate of an issuer in Mozilla's root program as a
"clubcard" filter with no false positives by construction: a 7.1 MB
snapshot every 45 days and two deltas a day of about 220 KB each, published
on Mozilla's Remote Settings and signed there (ECDSA P-384 content
signature). Intermediates are revoked by Mozilla's OneCRL, signed the same
way. In Firefox's field telemetry CRLite answered 87.6 % of checks; the
rest were certificates newer than the filter (11.3 %) or clients without a
filter (1.1 %).

OpenSSL checks no revocation unless told to; nothing in atomos checks a
public certificate's revocation today. atomos's own authority revokes by its
admission register (0379), whose enforcing points name WireGuard, SSH,
RADIUS, the plane instances in the trust store, the updater and dbx, but no
TLS check of devices' and service certificates.

The browser was to have its own list: the block 04-webrevocation fetched
Google's CRLSet by a release service, re-signed it and fed it to the
browser alone (browserdesign §4.3, its question 2). It needed a daily key
the owner ruled out (D-20261227-1526-9) and covered one program; it is
withdrawn, and this record takes the place of its revocation part. It was
a block, not a record, so no relation field names it.

The study certificaterevocation proposed a mirror job of atomos's copying
Mozilla's files to atomos's web space (its block B3, its question cr-1
(a)). The coordinator ruled on 2026-12-27 (archreview-r88, R88-5) that no
such job is built: a project's router fetches Mozilla's files, and a
machine outside any project fetches them from Mozilla itself (item 3).

Block B1 measures the layout of the machine's list on a build VM -- the
filters deserialised into each process against a query in place over a
read-only mapping, by the memory each process holds and the time of a
query -- and records the measurement here:

Measured 2026-12-28 on atomos-build16 (AMD EPYC 9V45, the workspace's
release profile and processor level), over Mozilla's `default` channel of
that day: the full filter of 2026-12-02 (7.13 MB) and its 52 deltas
(11.69 MB), each read as a whole, and 1,000,025 keys asked -- real
issuers and serials, at moments their logs cover -- of three layouts:
(A) the filters deserialised into each process by clubcard-crlite 0.6.2
as Mozilla's own reader does; (B) the filters read in place from the
file's bytes held in the process's memory; (C) the same read in place
over a read-only mapping of the file. The build VMs were loaded by other
work, so times are medians of repeated runs and instructions are counted
beside them.

| | A deserialised | B in place, read | C in place, mapped |
| --- | --- | --- | --- |
| reading the list (median) | 18.9 ms, 136 M instructions | 5.8 ms, 36 M | 4.6 ms, 35 M |
| one key against all 53 filters (median) | 7.5 µs, 62.5 k instructions | 8.1 µs, 29.0 k | 9.0 µs, 29.0 k |
| one key against the full filter alone | 125 ns | 123 ns | 123 ns |
| memory of each of eight processes at once (PSS) | 26.3 to 28.1 MB | 21.1 MB | 5.0 MB |
| of it the process's own (private dirty) | 26.3 to 28.0 MB | 21.1 MB | 2.7 MB |

B and C answered all 1,000,025 keys as A did. Asked in place, a key costs
less than half A's instructions; its time is the same within the VMs'
noise. Reading in place takes a quarter of deserialising, and a mapping
shares the list's 18 MB among every process through the page cache
instead of each holding its own copy. The layout is therefore the list's
bytes asked in place (`atomos_revocation::list::List`, over any bytes
the caller holds). Mapping the file asks one `unsafe` primitive atomos
does not yet have (a read-only `mmap`, CONTRIBUTING §3): until its
owner grants it, a program reads the file into its memory (B), and
`List` is asked of a mapping unchanged once it exists.

The same files showed what the reader is held to: 85 logs, none twice;
971 to 982 issuers a filter, their keys of 32 bytes and in increasing
order; columns of differing lengths; 25 exceptions, all in the full
filter, the longest 18 bytes; 44 inverted and 283 empty blocks; no bytes
after the end. In two files one block's exact part reaches one or two
bits past the exact column: clubcard's builder drops a column's last
words where they are nought, and its query reads every bit past a column
as nought. The reader admits a block reaching up to one equation's 256
bits past its column -- an empty block laid after such an end begins
past it -- and refuses one reaching further. OneCRL
held 947 records, 938 by issuer and serial and 9 by subject and key; the
longest issuer's name was 272 bytes, the longest serial 21.

## Decision

1. **One source for the public web: Mozilla's CRLite (`default` channel,
   every revocation) and OneCRL.** Not Google's CRLSet (a curated 7 %, no
   signature of its own, Google's servers), not Apple's or Microsoft's
   lists, not a CRL crawler of our own (Mozilla-scale infrastructure for
   the same data), and never OCSP or an online CRL fetch for a public
   certificate (it tells the CA what a person opens). The root program
   behind CRLite is the one atomos's roots come from (Mozilla's
   `certdata.txt`, 04-rootstore).

2. **Verified by Mozilla's own signature on every machine; nobody between
   holds a key.** A machine accepts a changeset only where Mozilla's
   content signature verifies: ECDSA P-384 over `"Content-Signature:\x00"`
   and the canonical JSON of the records and their `last_modified`, its
   chain's leaf named for the signer, its root the one whose SHA-256 the
   image carries (Firefox's production content-signature root); each
   filter file by the SHA-256 and size its signed record names. A
   changeset older than the one held is refused (no rollback); one dated
   more than an hour past the clock dates nothing
   ([decision 0147](0147-a-feed-is-current-by-its-content.md)). atomos
   signs nothing for it, so no key beyond the owner's release key exists
   for it (D-20261227-1526-9). What a machine is served are Mozilla's
   files byte for byte, whoever serves them; a server between can
   withhold, never forge, and withholding shows as age.

3. **Where a machine fetches it** (the coordinator, 2026-12-27,
   archreview-r88 R88-5). No mirror job of atomos's and no web space of
   atomos's carry the list. A project's router fetches Mozilla's signed
   files -- CRLite and OneCRL from Remote Settings, the filter files from
   its CDN -- verifies them as item 2 says, and serves them, unchanged, to
   its project's machines. A machine outside any project fetches them from
   Mozilla itself. Every machine checks Mozilla's own content signature,
   whoever served the files. The owner's words "dass wir mit diesen
   Servern keine Verbindung eingehen" (D-20261227-1555-6) are met by a
   project's machines: they never contact Mozilla for the list, their
   router does. A machine outside any project contacts Mozilla's servers
   (Remote Settings and its CDN) for this list alone, as the coordinator
   ruled (R88-5). No machine contacts Google for it. Remote Settings'
   specification asks new clients to consult its team first; whether a
   short note goes to Mozilla before machines fetch, prepared for the
   owner to send, is the owner's question cr-2, open.

4. **The list lives on the machine.** The image carries the newest verified
   state at its build, pinned by digest as DB-IP's floor is
   ([decision 0092](0092-ip-reputation-and-country-narrowing.md); the
   owner's question cr-4); a fetcher -- a feed of atomos-feeds, the network
   alone, writing only its state directory -- fetches from the source item
   3 names shortly after each of Mozilla's two publications a day,
   honouring Remote Settings' backoff, keeps the last good state, and
   writes the machine's list, written, synced and renamed. Programs learn
   of a new list by the file system's own event (inotify on the directory)
   and read it in the layout the measurement in this record's Context
   chose. Nothing is asked over the network while a connection is
   verified.

   **Amended 2026-12-29** (the coordinator's ruling C on the review of
   04-revocationfetch, finding 10): the list and the register's table of
   standing lie in two directories, each written by its one writer -- the
   list in `/var/lib/atomos/revocation` by the list's fetcher, the table
   in a directory of its own by the register's writer -- so that the
   fetcher, which reads the public web, can neither replace nor plant the
   table, and the register's writer not the list. Every program's reader
   watches both directories (04-revocationcheck).

   As built (B4, 2026-12-29; the coordinator's rulings A, B and C on its
   review): the fetcher is a row of the one form every program's data
   takes (record [0428](0428-a-program-s-data-fetched-by-the-router-and-compiled-on-the-machine.md)),
   not a second fetch path: `atomos-feeds data revocation`, Mozilla's two
   collections two rows of the catalogue of the kind of signed changesets,
   asked of the project's router where a run is given one (`--from`,
   `ROUTED_DATA`) and of Mozilla where not, through the one conditional
   fetch, kept as served in the program's set of
   `/var/lib/atomos-feeds/data/revocation`, swapped whole, and the list
   written to `/var/lib/atomos/revocation/list`. A run asks only where a
   publication is due -- the newest changeset held 12 hours old and
   nothing asked within the hour, or nothing asked within 12 hours -- each
   by a conditional request; what the set holds is verified again as it
   is read, held to the list's and the floor's moments, so that a set put
   back older is not taken. Both rows are withheld (record 0428 point 2):
   Mozilla states no terms for the collections' data, and a project's
   router passes them on; the question whether it may, and under which
   terms, is put to Mozilla in the owner's note (cr-2), and until Mozilla
   answers in writing no machine asks them. The fetcher's unit, its
   confinement, its claims, its metrics and status and its state's place
   on the pool are the program-data module's (04-programdata, after
   M15.79's executor); the image's floor is 04-revocationfloor's; a
   router's serving is 06-edge's route.

5. **One check for every program.** `atomos_cryptography::tls` asks the
   list in OpenSSL's verify callback for every chain it verifies -- every
   client, the product's servers that ask for a client certificate, the
   mutual TLS of pushes, the non-blocking and QUIC clients, NTS -- through
   one function: the leaf by CRLite (its issuer's SPKI hash, its serial,
   the SCTs its certificate embeds, read through OpenSSL), the
   intermediates by OneCRL, and every certificate of a chain to the
   project's root by the register's standing (item 6). A revoked
   certificate ends the handshake with TLS's `certificate_revoked` alert
   and an error naming the source and its moment. The browser's engine
   asks the same list through a `CertVerifierService` of the engine host's,
   which forwards to Chromium's own and checks its verified chain, without
   a patch of Chromium (D-20261224-0138-2; its entry point is the owner's
   question cr-3). The mail relay, the ACME and OCI clients and every
   other program on atomos-https are covered by the check itself.

   Every hash the reader asks by -- CRLite's key (SHA-256 of the issuer's
   SPKI, then SHA-256 of that and the serial), OneCRL's key hashes, the
   register table's SPKI hashes -- is computed by atomos-cryptography's
   digest over atomos-openssl and handed to the reader as bytes; the
   reader computes no hash
   ([decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md),
   D-20261227-1526-10).

   **A server's own chain** (the coordinator's ruling of 2026-12-29 19:15,
   on revocationcheck's review) is judged by the same function, at the
   server's load and at each change of the list or the table, and each
   change of how it stands is said once in the journal and in the
   machine's status. The server goes on serving a revoked chain: refusing
   would take its service from every client at once, and its clients
   refuse it by themselves.

   **Where the check and the reading stand** (the coordinator's brief
   revocationturned, 2026-12-30, and his rulings on it that day). The
   check stays in `atomos_cryptography::tls::revocation`: the chain's
   description, the verify callback, the refusal that fails closed and
   the verdict's types. It asks a source through a trait of its own,
   `Revocation` -- a chain's judgement and a key's standing -- and reads
   nothing itself. The source is atomos-revocation's
   (`atomos_revocation::machine`): the files, the bounded reader, the
   directories' watch and a server's own chain, above the cryptography
   crate, which so depends on no reader and no system call it did not
   before. Every constructor of a client, of a server that asks for a
   client's certificate, of an update receiver and of a pinned client
   takes `Checked::By` a source or `Checked::Not` with a reason of a
   closed list (`Unchecked`, each with its sentence: today a world a test
   stands up itself, and nothing else); none has a default. A server that
   asks for no certificate and a device's client
   ([decision 0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md))
   take none: they verify no chain a list could name -- nothing to check,
   not a check left out. Each program makes its source once in its main,
   and every client and server of the program asks it: renewed on a
   thread of its own that waits on the parts' directories, or, where the
   program has an event loop, by that loop, which waits on the source's
   descriptor beside its own. A judgement reads no whole file and waits
   for no lock a reader holds while it reads: it takes the parts last
   published -- the list's file, kept open from its reading on (the
   fetcher renames a new list over the old and never writes one in
   place), OneCRL's two tables and where each filter's parts lie, in
   memory, with one table of the issuers all filters name, which tells
   each filter's block of an issuer without a read -- and copies out by
   position, from the page cache every program shares, the few bytes it
   asks: of each filter that covers one of the leaf's moments, the
   issuer's block's fields in one read, one window of each column the
   block is asked in, and the exceptions whose length is the serial's
   (the form the coordinator named D; no program holds a copy of the
   filters, and no mapping is needed). Mozilla's filters each cover every
   log over the same span, so a leaf's moments choose none out: every
   filter is asked (measured on the channel of 2026-12-30). Its cost is
   bounded by the chain's certificates, the filters, and the block's rank
   and exceptions, each read once. Conformance holds the form to every
   program (C-CRYPTO-4, REQ-REVOCATION-30): one that hands a verifying
   constructor a judgement makes the source itself, and no product's
   code names a reason a chain goes unjudged. The file is checked once,
   at its reading, and asked for days after: the source stamps it then
   (its length and the kernel's moments of its change) and asks the stamp
   again at each question, and holds each block it reads to the layout
   its reading found; a file cut short or written over in place since, or
   a read that fails, answers not known for that reason (`Unreadable`) --
   never not revoked, what OneCRL lists in memory staying revoked -- and
   is said once (`revocation-list-unreadable`), as a missing list is; a
   list renamed over it is taken at the next renewal, the old file closed
   once no judgement holds it (the coordinator's ruling on form D,
   2026-12-30; REQ-REVOCATION-31). Where the
   list is missing or late the source judges by what it has, refuses
   nothing for want of a list (item 7), and says it once in the journal
   with the way out; so it never cuts a machine off from the server it
   fetches newer lists from.

6. **The project's own authority, by the same call** (the enforcing point
   this record adds to 0379 item 9). The register's answers
   (47-registeranswer) compile, beside the SSH table, a table of standing
   for TLS: the SPKI hashes of every subject the register holds admitted
   and unlocked (devices, service certificates, issuing authorities, plane
   instances, and administrators' keys and receivers' pins, as amended
   below), with its moment, written, synced and renamed, never
   shortened to nothing. A chain to the project's root holding a
   certificate whose key the table does not hold is refused; a locked
   device's certificate is refused everywhere but at the certificate
   authority's lost-mode endpoint. At each new table that takes standing
   away, connections already open are judged again and those to a subject
   no longer standing are closed (0379 item 6). In a project without a
   plane the table comes with each push, as 47-registeranswer carries the
   SSH table there. 0379's CRL stays a rendering for relying parties
   outside atomos.

   - **A router cut off** (the coordinator's ruling of 2026-12-28,
     D-20261228-0255). A router cut off from the majority answers from
     the last table of standing that reached it. That table can be up to
     90 seconds older than the cut (0379 item 7's ask), and this is said,
     not hidden (0379 item 8, amended 2026-12-28); the one exception is a
     failed compile, which keeps the last good table: it is said in the
     status and raised as staleness is, with the table's age and the
     compile's reason (the coordinator, 2026-12-28 03:15).
   - **Entries carried in by hand** (the coordinator's ruling of
     2026-12-28, D-20261228-0255). An entry carried in by hand acts at
     once where it restricts; a grant in it waits until the site is
     connected again (0379 item 6). The reader keeps the two apart by
     comparing each new table with the table it holds. What a table
     compiled from carried entries takes away applies at once, and
     connections already open are judged again. What it adds waits for a
     table compiled after the site is connected again. A carried
     checkpoint brings news, never freshness (0379 item 7); whether the
     site is connected again is 0379 item 7's freshness (the writer's
     heartbeat), and the reader adds no field of its own to the table.
     The comparison is built in atomos-revocation, as part of the one
     reader; the check (04-revocationcheck) and every other caller take
     its verdict and never compare tables themselves. No marker (the
     coordinator's answer 5 of 2026-12-28 03:15): the table carries no
     sign of where its entries came from, since a second sign could
     contradict freshness; the reader tells a carried table from a
     connected one by its moment alone. The table's moment is the time of
     the last register state received, never the compile's time, so a
     carried entry never makes the table look fresh (47-registeranswer
     writes it so). A table whose moment is later than that of the last
     table taken whole is connected and taken whole; any other is carried,
     and the subjects standing become those both tables hold: a
     restriction a carried table makes holds until a connected table --
     one whose moment is later than that of the last table taken whole,
     and so made after the carried moment -- leaves the subject out or
     lets it in. The reader relies on the writer for the
     rest (the coordinator's ruling of 2026-12-28 13:05, on block B1's
     review): 47-registeranswer keeps every grant carried in by hand out
     of every table it writes until the site is connected again, and
     writes every restriction in at once. Without that, a grant carried in
     by hand would stand at once wherever a carried table is taken whole
     -- by a program whose first table it is (a server or RADIUS
     restarted while the router is cut off), and by one that held an
     older table and saw only the carried one after the last connected
     table, whose moment the carried table keeps -- since the moment
     alone cannot tell such a table from a connected one. The reader
     stays pure and reads no file; it keeps no state file of the last
     connected table. (As amended 2026-12-30: the reader -- the judging
     over parts already read -- stays pure; atomos-revocation's machine
     source beside it reads the files, item 5.)
   - **Every issuer** (the coordinator's ruling of 2026-12-28,
     D-20261228-0255). Every issuer -- the site's certificate authority,
     and a router's own leaves included -- reads the same table before it
     issues or renews: a revoked subject gets nothing.
   - **RADIUS** (the coordinator's ruling of 2026-12-28,
     D-20261228-0255). RADIUS reads whether a subject is revoked from this
     table, for TLS and non-TLS ports alike. Which port or network a
     device belongs to is another fact and stays in RADIUS's own
     projection, which carries no standing.
   - **Administrators' keys and receivers' pins** (the coordinator's
     ruling of 2026-12-29 19:15, on revocationcheck's review). The table
     also holds the key of every administrator the register holds admitted
     and the pinned key of every machine's update receiver, before any
     table ships: a receiver judges the administrator who issued a
     pushing client's certificate by it, and a pinned client the
     receiver's key (`atomos_cryptography::tls::mutual`). 47-registeranswer
     writes them. Until a table is there, an absent table and an absent
     row are two answers: no table is "not known" and admits, as for every
     chain; a table without an administrator's row refuses that
     administrator alone. Neither locks every administrator out.

   > **Amended 2026-12-31** (simpler-r14's addendum item 2 to 47-registeranswer; the coldstart
   > study's K21, whose amendment of this item the coordinator accepted, rulings-1229-2332.md;
   > his r29 L4 (b) and L2 on simpler-r30; D-20261230-0023; written by the block
   > 47-registeranswer): **one table of standing per machine**, the file
   > `atomos-revocation-project`, which every reader of standing reads -- TLS, every issuer,
   > RADIUS, the SSH door, the link agent, the updater -- and none compiles a second. Its form
   > (`atomos_revocation::standing`): its moment; **its rows**, the SHA-256 of each
   > `SubjectPublicKeyInfo` of the issuers and long-lived subject keys the register holds
   > admitted and unlocked -- devices, guests, foreign devices, plane instances, issuing
   > authorities, services --, each with its subject's kind and role and, where the register
   > names it, its public key (a foreign device's `WireGuard` key); and **its one list of
   > locked keys**, every key the register withdrew -- each key of a subject of those kinds
   > locked, revoked, wiped, suspended or superseded, which its issuer would otherwise still
   > vouch for -- and the digest of every leaf key the register holds locked, suspended or
   > removed -- a person's SSH key, an administrator's key, a backup's client key, each by the
   > SHA-256 of its public encoding in its own form --, each with the act that last decided it. The list
   > grants nothing; issuers stay rows, so the table of revoked keys this record's Alternatives
   > refuse is not made. **A leaf stands by its issuer's standing and its own validity and is
   > never a row**: a chain to the project's root holding a key the list holds is refused, and
   > one whose issuer is no row; its leaf stands as a row of its own or by its issuer, whose
   > chain's verification judged its validity. No administrator's key is ever a row
   > (D-20261230-0023): an administrator is judged by the chain of the credential an act carries
   > to the project's root, and refused where the list holds its key. A table holds a row or a
   > locked key at least: it is never shortened to nothing. **In a project without a plane** the
   > table no longer comes with each push (no version is pushed and no machine listens for
   > updates, D-20261229-2152-3, D-20261230-0028): the command line compiles the table from the
   > register's logged entries as it builds every image, and the image carries the table -- never
   > the register's log, whose grants name the administrators' keys --; every start of the
   > machine installs it, never over a table of a later moment, the last good table kept where
   > it is not installed ([0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md) items 9 and 15 as amended on 2026-12-31). A format changed
   > before 1.0 needs no migration (decision 0082). **Where it lies** (the coordinator's ruling
   > of 2026-12-29 23:52; his ruling 1 (a) on the block's review, 2026-12-31): at
   > `/var/lib/atomos/standing/project` (`atomos_revocation::standing::{DIRECTORY, PATH}`), a
   > directory of its own the image lays, its writer's, which no list's fetcher writes; kept
   > across starts -- a dataset of the state model on a machine with a pool; where it has none, a
   > copy on its ESP, which nothing signs and so only ever restricts the image's table at a start
   > (the rows both hold, the keys either locks, the image's own locks held first) --, so that a
   > fallback to an older version keeps what the later table locked and the last good one
   > outlives a restart; a table planted on the ESP lifts nothing, but withholds the image's rows
   > until it is taken away by hand, and every start it restricts says so (`standing-restricted`). **Entry by entry** (his ruling 1
   > on the review, item 3): an entry of the register's log that does not read or that its rule
   > refuses grants nothing, locks its subject's keys, and is named in what the build says.
   > **The receiver's key** (simpler-r53's finding 7): the key each machine's update receiver is
   > taken by is a row beside its device's where the device stands, for each machine without a
   > plane whose receiver stands, locked where the register withdrew the device -- no row of a
   > class's device until the coordinator rules (06-classhandin) --; the read door's key is that
   > same row. **A revoke without a plane** (acts-r20, on the coordinator's ruling of 2026-12-31
   > 12:2x, archreview-r160-7 (c)): where a plane serves the table, the register's revoke of a
   > device refuses its project peer at once on every router of the project, as D-20261231-0645
   > says; without a plane the router's table comes with the image, so a revoke there takes
   > effect with the next version, which is a security-critical version and so enforces its
   > restart within the project's time frame (D-20261229-2152-4).

7. **Late or missing is said, never passed in silence, and never enforced**
   (D-20261223-0423-2, "detect and warn"; 0379 item 8). Every verdict
   carries its source and moment: revoked; not revoked as of the list's
   moment; or not known, with its reason (not covered: no SCT, a log or
   moment outside the filter's coverage, an issuer not enrolled; a private
   anchor without a list; no list). The fetcher says once, in the journal,
   in `atomos status` and in the device's report to the plane, when the
   list is late (its newest signed moment, the filters', more than 36
   hours old: three publications missed; OneCRL's moment changes only
   when its records do and says nothing of lateness), and when it is
   current again; a clock fault is said as such. A late list is still
   used: what it lists stays revoked.

   The coordinator's ruling of 2026-12-28 (D-20261228-0255): the late list
   of this item (its newest signed moment more than 36 hours old) is a
   list: Mozilla's CRLite and OneCRL. It is never the table of standing,
   whose staleness is 0379's (items 7 and 8: asked again after 90 seconds,
   said after fifteen minutes). Neither is enforced.

8. **The limit, named.** Foreign programs -- the makers' images in
   containers, Kea's high-availability TLS (no CRL, no OCSP:
   [decision 0128](0128-a-router-pair-shares-its-leases-through-kea.md)),
   Chromium as the measuring reference -- verify with their own stacks and
   do not ask the list. A computer that is not atomos (the
   administrator's, running the command line) has no list and says so.
   Client certificates of public CAs and private PKIs are not covered by
   CRLite. An organisation's own root is covered only where its CRLs are
   configured; they are read through atomos's one CRL reader, never
   through this record's list opener (its own block,
   05-privaterevocation).

9. **The reader's two crates** (block B1, roadmap M4.268).
   `atomos-revocation`, atomos's own: the bounded reader of Mozilla's
   CRLite encoding 3 without bincode, OneCRL's table, the register's table
   of standing and its comparison of tables (item 6), the machine's list
   file and its query in place, and the verdict types -- which moved, as
   amended 2026-12-30, into `atomos_cryptography::tls::revocation`, the
   one vocabulary of the check and its source (item 5); the crate gained
   the machine's source. `atomos-clubcard`:
   clubcard's and clubcard-crlite's query adopted file by file, MPL-2.0
   kept on those files (any open licence is fine and the best solution is
   taken: the owner, 2026-12-23 08:09, D-20261223-0809-6); MPL-2.0 is
   copyleft by file and a crate carries one licence, so the adopted files
   are a crate of their own
   (CONTRIBUTING §11). Its three formats -- Mozilla's filters, the
   machine's list `atomos-revocation-list` and the table of standing
   `atomos-revocation-project` -- are each fuzzed, and the reader and the
   adopted query are held to clubcard-crlite 0.6.2 itself, unchanged and
   without its default features, a development dependency of
   `atomos-revocation` alone, in a differential test, and to a filter
   clubcard-crlite's own writer made in encoding 3 with the answers it
   gave, a committed fixture with its generator. Before it was staged the
   reader read every file of Mozilla's two channels of 2026-12-28 (the
   full filter of 2026-12-02 and 52 deltas each, 106 files) and answered
   2,000,025 keys asked through the list, and 106,001,325 asked of the
   files one by one, as clubcard-crlite answered them, on a build VM.

## Alternatives

- **Google's CRLSet for the browser, fetched by a release service and
  re-signed** (04-webrevocation): a curated 7 % of revocations; a second
  list beside the one for every other program; a daily key the owner ruled
  out (D-20261227-1526-9). Rejected; the block is withdrawn.
- **A complete CRLSet of our own for Chromium**: about 150 MB to load and
  185-500 MB of memory per browser, no deltas, and a CRL crawler of our own.
  Rejected.
- **upki's mirror and format** (rustls, Canonical): the same Mozilla data,
  but re-encoded and unsigned ("nothing in the on-disk format signs or
  otherwise authenticates the filter files"), its mirror trusting TLS to
  Mozilla alone. Rejected for the end-to-end signature above; its OpenSSL
  callback is the same seam atomos uses in its own crate.
- **A mirror job of atomos's** (the study's B3, its question cr-1 (a)): a
  timer on the release host copying Mozilla's files to atomos's web space
  with an upload-only right, so that no machine contacts Mozilla. A job
  and a credential of atomos's for every machine's list. Not built (the
  coordinator, 2026-12-27, R88-5); a project's router fetches for its
  machines instead.
- **Every machine of a project fetching from Mozilla itself**: no router
  between, but Mozilla sees every machine of the project, against the
  owner's words. Rejected; the router fetches for them.
- **The list only with each image**: revocations reach a machine weeks
  late. Rejected; the image's copy is the floor.
- **A table of revoked keys for the project's part**: a certificate the
  register never admitted -- issued with a stolen intermediate's key,
  0379 item 12 -- would pass. Rejected for the table of standing.
- **A marker of carried entries in the table of standing**: a second sign
  beside the table's moment, which could contradict freshness. Rejected
  (the coordinator, 2026-12-28 03:15); the moment alone tells.
- **Refusing every public connection while the list is late**: blinds a
  machine that was offline, and a late list is still right about what it
  lists. Rejected by the owner's "detect and warn".

## Consequences

- Every TLS connection of atomos's programs refuses a revoked certificate
  of the public web and of the project's own authority, from one list on
  the machine, with nothing asked over the network while a connection is
  verified.
- About 440 KB a day per machine, a 7 MB snapshot every 45 days; with the
  floor the image grows by 7 to 22 MB over the 45-day cycle.
- No job and no web space of atomos's for the list. A project's router
  contacts Mozilla's Remote Settings and its CDN about twice a day, and so
  does each machine outside any project: Mozilla sees those addresses,
  said plainly. A project's other machines contact only their router.
- The browser's seam needs content's `SetCertVerifierServiceFactoryForTesting`
  (a test-named public entry point) until Chromium offers embedders a
  production one (the owner's question cr-3).
- 04-webrevocation is withdrawn; browserdesign §4.3's CRLSet line and the
  0404 draft's CRLSet clause go; Chromium's CT log list and PKI metadata
  stay their own questions (Google's terms, browserdesign §4.8; the
  browser's roots, 04-rootstore).
