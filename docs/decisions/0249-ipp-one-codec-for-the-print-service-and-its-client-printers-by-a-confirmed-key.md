# 0249 -- IPP: one codec for the print service and its client, printers reached over IPPS by a confirmed key

**Date:** 2026-12-21 · **Status:** amended; accepted for the crate slice -- the
codec, the client and DNS-SD (roadmap M12.2, first slice; Q-366, Q-487);
the print service's local socket and its server role **settled** by the
coordinator's disposition of 2026-12-22: "IPPS only" governs what crosses
a network, and the local socket is no network; **amended 2026-12-23**
for the GTK-4-only base (below), the print service built (roadmap M12.72,
its first part); **amended 2026-12-30** for a job printed once (below,
roadmap M12.122) ·
**Paragraphs:** §4, §5, §7, §12 · **Amends:** nothing ·
**Amended by:** [0423](0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md),
2026-12-27: what a printer receives -- raster drawn by the service on the
processor, never PDF

**Amended 2026-12-23 -- no CUPS on the machine** (the owner, voice,
2026-12-23 02:29, D-20261223-0229-4: the base has no GTK 2 or 3 and no
CUPS; archreview-r24 R24-1). This decision's local design served the
machine's libcups programs -- GTK's CUPS backend, the stock portal, GTK 3,
Firefox, Chromium, LibreOffice -- on `/run/cups/cups.sock`. After 02:29
the machine has none of them: GTK 4 is built without its CUPS backend, and
GTK 3 is gone. So:

- **The service's one local socket speaks IPP** (RFC 8011 over HTTP, RFC
  8010 section 4), at `/run/atomos-printd/ipp`, every person's programs'
  to connect to; the kernel names the caller (`SO_PEERCRED`) and the print
  rights judge it. Nothing binds `/run/cups` on the machine.
- **CUPS's subset stays, for a person's dev environments alone** (02:29:
  development happens in environments of Debian stable, where apt brings
  libcups): CUPS-Get-Printers, CUPS-Get-Default, `printer-type`,
  `auth-info-required`, a 404 for a PPD, `localhost` URIs. The
  environment binds the service's socket at the path its libcups asks,
  `/run/cups/cups.sock`, inside the environment only (devenvs'
  23-envdesktop) -- never on the machine. **The environment maps its
  person one to one** (keep-id: the person's own number inside is the
  same number outside), so that the kernel names the caller as the
  person's account and the print rights judge it; a number of the
  person's subordinate range is no account, and is refused. 23-envdesktop
  takes this as its condition; `tests/libcups.rs` holds the service to it
  with Debian's `lp` and `lpstat` in a container so mapped.
- **The machine's own dialogs reach the service through CPDB**: GTK 4's
  `cpdb` print backend and Chromium's dialog talk to a CPDB backend that
  serves the service's printers and hands each job to this socket
  (debianexit's 05-printdialogs, roadmap M24.26). Nothing of a dialog is
  this decision's. The Print portal's back end (M22.44) hands its jobs over
  the same way. "A CPDB backend is not taken" (below) was written for
  trixie's GTK, which disables CPDB; on atomos's own GTK 4 it is the one
  path a dialog has, and it reaches this service, not a second one.
- **The printers are the device directory's** (Q-487): each by its name on
  the machine, its UUID -- which it advertises under DNS-SD and is found
  by wherever it moved -- and the key confirmed for it; the service lists
  and prints to those alone. **The print rights** (Q-366) say which
  accounts may print to which printer; no line, no right. Until the
  directory and the runtime data's mechanism (M18.14, M12.5) deliver them,
  the service reads both as two files in its state directory, which it
  never writes.
- **A printer that takes no PDF is refused, saying why** -- a named state
  of the service (`Standing::RasterOnly`), deleted when the service renders
  pages with the one PDF engine (roadmap M12.74, 07-printraster).
- **Each job's outcome is said on the journal** once it is over: one line
  of named fields -- the job's UUID, the account the kernel named, the
  printer, the format, the impressions its printer counted, the final
  state and why -- which become the journal's own fields once the one
  logging standard (roadmap M0.112) is on a live head.
- **The queue**: one worker a printer, one job at a time in the order they
  came; a busy or absent printer waited out with pauses doubling from 5 s
  to 5 min for an hour, a stopped one for a day, then the job aborted and
  said; a job its printer took asked after until it is over, for 30 min at
  most. A job its owner cancels is cancelled at its printer.
- **Its bounds**, so that no caller starves the others: 32 connections at
  once, 8 of one account's and 8 of all users no account names together
  (a container's range of users counts as one person); a request's head
  and attributes whole within 60 s; a document of 256 MiB at most, and the
  documents of jobs not over within 2 GiB, an account's within a quarter
  of it; a job created whose document does not come within 5 min aborted
  (RFC 8011 `multiple-operation-time-out`, action `abort-job`).

**Amended 2026-12-27 -- what a printer receives** (the owner, 2026-12-27
about 21:00 and 21:02, D-20261227-2100 and D-20261227-2102; recorded in
[0423](0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)
point 6). This decision sent a printer the PDF a job carried, for the
printer's own interpreter to draw, because the service drew nothing
itself; and it refused a printer that takes no PDF, saying why, as a
named state (`Standing::RasterOnly`) until the service could rasterise
(roadmap M12.74). The owner's experience is that a printer reads some
PDFs and not others, so that none can be relied on to read them; IPP
Everywhere 1.1 requires PWG Raster of every printer and only recommends
PDF (PWG 5100.14-2020 §6). So:

- **Every printer receives raster, never PDF:** Apple Raster or PWG
  Raster (PWG 5102.4), by one rule of choice, in sGray, sRGB, device CMYK
  or 1-bit black as the printer takes it, streamed page by page.
- **The service draws every page on the processor,** whether its machine
  has a graphics card or not: the document helper interprets each sheet
  side with purpose print, and the print drawer -- confined, no files,
  no network, no device -- draws its tile programs with
  `atomos-tile-raster` (0423 point 6; block 07-printraster and those
  before it).
- **The PDF sent to printers and the refusal of a printer that takes no
  PDF end** with 07-printraster, `Standing::RasterOnly` deleted with them;
  until it lands, the service behaves as this record describes. Which
  printers "every printer" reaches beyond those that take Apple or PWG
  Raster is the owner's question prd-1, open.
- The Consequences' "a printer that does not take PDF needs the service
  to rasterise" (M12.74) is now every printer, and the IPP Everywhere
  suite (M12.76) meets raster as the service's one output.

**Amended 2026-12-30 -- a job is printed once** (block printonce, roadmap
M12.122; foldtrainb6's finding: the worker sent a job again by Print-Job
after its answer came late or its connection dropped after a `200` head,
and a printer that had taken the first sending printed the job twice).
Nothing is sent a second time by guess:

- **Create-Job and Send-Document where a printer lists both**, as every
  IPP Everywhere printer must (PWG 5100.14-2020 section 5.2, which gives
  this reason: "reliable Job management ... during Print Job
  submission"). A Create-Job whose answer is lost leaves at most a job
  with no document, which prints nothing and which the printer ends by its
  `multiple-operation-time-out` (RFC 8011 section 4.2.4): it is made
  again. A Send-Document whose answer is lost leaves the printer's number
  of the job, by which the job is asked after (Get-Job-Attributes).
  Print-Job stays for a printer that lists Print-Job alone.
- **Every sending of a job goes under a name of its own**: in brackets
  the last twelve hexadecimal digits of its UUID, which are random, and
  the sending's number, then its name -- the tag first, so that a printer
  that keeps less of a long name keeps the tag, by which alone a name is
  matched (`job-name`, RFC 8011 section 5.3.5; IPP has no identifier a
  client gives a job, and PWG 5100.13 section 6.4.5 forbids a client to
  supply `job-uuid`). By it a job sent by Print-Job is looked for among its
  owner's jobs at the printer, the completed among them (Get-Jobs,
  `my-jobs`), a job asked after by its number is told from another job a
  restarted printer gave the same number, and a sending from the earlier
  sendings of the same job -- one printed before its owner printed it
  again speaks for none after it.
- **A job whose answer was lost is doubted** -- the client says whether a
  request can have reached the printer (`Error::took_nothing`: never sent,
  or refused by the printer's own answer); every other failure, once a
  byte of the request's message left, may have been acted on -- and
  nothing more is sent to that printer, later jobs waiting behind it,
  until the printer says what it has of the job (`atomos_printd::doubt`,
  read by RFC 8011 sections 5.3.7, 5.3.8 and 5.3.14.2): its document
  whole or printed, it is followed; waiting for a document it has not
  begun to process, it is cancelled there, which prints nothing, and
  asked after again, as it may have begun between; ended before it began
  (`time-at-processing` `no-value`), it is sent again; cancelled at the
  device or by its operator, it ends so; ended after it began,
  ended without saying whether it began, or not known to the printer at
  all, it is **held** for its owner, and so is a job whose printer could
  not be asked for as long as the service waits for a printer (an hour).
  A job its owner cancels meanwhile ends cancelled at the step that would
  have sent it again, held it or asked again, judged under the lock the
  cancel takes. A document that cannot be read from the spool is never
  sent whole: its job is aborted, never doubted.
- **A held job's owner is told in one sentence naming both acts** -- the
  job's `job-state-message`, `pending-held` with
  `submission-interrupted`, and a warning on the journal -- and prints it
  again by Release-Job, whole and as a new job, or drops it by
  Cancel-Job. The service answers **Hold-Job and Release-Job** (RFC 8011
  sections 4.3.5 and 4.3.6, which require both where either is
  answered), by their tables 5 and 6. Its `job-hold-until` (section
  5.2.2) is `no-hold` or `indefinite`, in a job's creation and in
  Hold-Job alike -- section 4.3.5.1 asks a printer of Hold-Job to create
  a job held. A period it does not have, of the day or the week, is
  ignored and said so: in Hold-Job the job is held until released, as
  section 4.3.5.1 says; in a job's creation the attribute counts as not
  given, and the job is not held (section 4.1.7). A job whose document
  has not come is held once it comes.
- **A job held for a doubt is held as long as the service waits for a
  stopped printer** (`Patience::stopped`, a day): one its owner neither
  prints again nor drops by then is aborted, its outcome saying that its
  printer may have printed it and that it was not sent again. It never
  prints twice, it leaves the account's sixteen jobs (REQ-PRINT-99), and
  the service may go idle (the coordinator, 2026-12-30 21:10).
- The first slice's 07-printendtoend and 05-printrelease texts say a job
  a printer lost with its power is "sent again whole once": a printer
  that knows no job of the person's cannot say whether it printed it
  before it lost it, so such a job is held, not sent again; this
  amendment governs.

## Context

M12.2 asks for printing as client and server, over IPPS alone. Q-366
replaced CUPS by a print service of atomos's own, configured in the
project, authenticated, its jobs logged, print rights runtime data; Q-487
made printers runtime devices of the directory, named in the YAML only
where the print service refers to them. atomos runs no avahi-daemon
(Q-574).

The research behind this decision (`research/print-service.md` in the
coordination folder) read trixie's GTK 4.18.6, libcups2 2.4.10 and the
print portals as installed:

- trixie's GTK 4 has two print backends, CUPS and file; Debian disables
  the CPDB backend.
- Since GTK 4.17 every GTK 4 app, unsandboxed ones too, prints through
  `org.freedesktop.portal.Print`, and GNOME's portal implementation runs
  GTK's own dialog with the same CUPS backend.
- GTK 3, Firefox, Chromium and LibreOffice call libcups2 directly.
- libcups2 2.4.10 verifies no server certificate at all: an app pointed
  at a remote IPPS server through it is encrypted but not authenticated.

Every path an app takes today ends at CUPS's interface, and none of them
may cross the network.

## Decision

**One print service, one IPP implementation.** The print service is an
IPP printer to whoever calls it and an IPP client to the next hop, and
both sides speak through one crate, `atomos-ipp`. *Whether a local Unix
socket, its caller judged by its peer credentials, fits "IPPS only"
(M12.2) was settled by the coordinator on 2026-12-22 as this decision
recommended: "IPPS only" governs what crosses a network, and a local
socket is no network; it follows from Q-366, which replaced CUPS by this
service, so it was not the owner's to answer. No CUPS daemon ships: the
socket is the print service's own.*

- *Locally* (roadmap M12.72): a Unix socket at `/run/cups/cups.sock`
  answers the CUPS subset libcups2 callers need -- CUPS-Get-Printers,
  CUPS-Get-Default, `printer-type`, `auth-info-required`, a 404 for a
  PPD -- the caller known by `SO_PEERCRED`, so no app asks for a password
  and the stock portal keeps working unchanged.
  *(Amended 2026-12-23, above: the socket is `/run/atomos-printd/ipp`,
  and `/run/cups/cups.sock` exists inside a dev environment alone.)*
- *Onward:* IPPS alone, to a printer by the key a person confirmed, or to
  the organisation's print service.
- *As a server:* the same program with an IPPS listener whose callers
  present client certificates.
- atomos's own portal front end (M22.44) is a dialog on top of the same
  service, not a second route. A CPDB backend is not taken: Debian
  disables it, and its interface is versioned only by a beta library.

**`atomos-ipp`, this decision's first slice.** It reaches nothing of this
project but `atomos-mdns`, whose browse it reads; HTTP and TLS are the one
HTTPS client's (`atomos-https`, Q-237), handed in as an agent.

- `message` -- RFC 8010's encoding, read and written by one module.
  - Every value kind of RFC 8010 and RFC 8011 is a variant of `Value`,
    collections included, and an unknown tag is kept as `Value::Other`,
    so a message read is written back as the same message; only an
    out-of-band value's octets, which RFC 8010 section 3.8 says a
    recipient ignores, are not kept.
  - The reader is bounded: 4 MiB of attributes, 65,536 values,
    collections 8 deep, a field 32,767 bytes. It refuses a truncated
    field, a value without a name at a group's start, malformed text,
    language tags, dates, ranges and booleans, an extension tag (0x7F),
    and a collection's member outside its collection.
  - The writer writes a message only where the reader reads it back as
    itself, judged by the reader's own functions -- each value, then the
    whole for the reader's bounds (the request's number, the values in
    all, the depth, the length): one rule of validity, not two. A request
    the encoding does not hold is the client's `Error::Unwritable`, never
    blamed on the printer.
- `printer` -- a printer's description, read from a Get-Printer-Attributes
  answer. The attributes a client needs to reach it and to judge a job are
  required, and their counts must agree (`printer-uri-supported`,
  `uri-security-supported`, `uri-authentication-supported`).
- `job` -- a job's identity and state, read from the answers of
  Print-Job, Get-Job-Attributes and Cancel-Job; the attributes a printer
  ignored are taken from the Unsupported group. *(Amended 2026-12-30:
  also of Create-Job, Send-Document and Get-Jobs, with its name and
  whether it began to be processed.)*
- `ticket` -- what a person asks of a job: name, format, copies, sides,
  colour mode, media. `Ticket::held_to` holds it to what the description
  says the printer supports, so that a job the printer would refuse or
  silently alter is refused before a byte is sent. The caller holds the
  description and calls it -- the print service, before it queues a job
  -- and the printer judges what it is sent all the same.
- `client` -- the printer asked: Get-Printer-Attributes, Validate-Job,
  Print-Job, Get-Job-Attributes and Cancel-Job. *(Amended 2026-12-30:
  Create-Job, Send-Document and Get-Jobs besides, and a request sent
  nothing told from one whose answer was lost.)* *Amended 2027-01-01*
  (testsalonegone3; the coordinator's ruling of 2026-12-29 19:05, code
  comes with what calls it): Validate-Job is asked by no caller and left
  the client with its tests; the ticket is held to the description
  before a job is sent (`Ticket::held_to`), and the printer judges a
  Print-Job all the same. The print service still answers Validate-Job.
  - An `ipp://` URI is refused (`Error::Unencrypted`). An `ipps://` URI
    is reached over the client `atomos_https::Client::for_device` made for
    the key a person confirmed (`tls::Device`, decision 0224): TLS 1.3,
    the key compared as shown, a changed key refused before a byte of IPP
    is sent. The URI's host, port and path are taken whole or not at
    all: a query, a fragment, user information, an empty or zero port
    and an unbracketed IPv6 address are refused, so that the address
    posted to is the one named.
  - The target attributes are third and fourth, `printer-uri` and, for a
    job's operation, `job-id` (RFC 8011 section 4.1.5); requests are
    numbered 1 to 2^31 - 1 and round again.
  - The document is streamed from the caller's reader as a chunked body,
    never held whole. Its own read error is told apart from the
    network's (`Error::Document`).
  - Each answer is bounded to 4 MiB and 30 s (a document to 10 minutes),
    and its request-id is checked against the one asked.
  - A refusal is returned with its status. `Status::is_temporary` says
    which pass by themselves -- the service unavailable, a temporary
    error, busy (0x0502, 0x0505, 0x0507) -- and which wait for a person:
    a printer not accepting jobs (0x0506) is stopped until someone starts
    it. Retrying belongs to the print service, which holds the queue, not
    to the client.
- `dnssd` -- the printers a DNS-SD browse of `_ipps._tcp` and `_ipp._tcp`
  found, read as PWG 5100.14 §4.2 and Apple's Bonjour Printing
  Specification write their TXT records.
  - One device is one printer, by its UUID, or by its instance's name
    where it gives none.
  - `_ipps` is preferred. A printer under `_ipp` alone is listed as not
    secure, so that the Printers page (M22.18) can say why it is not used.
  - A resource path that is not one (`..`, empty segments, characters
    outside a path's, each also percent-encoded) is passed over.
  - A device may advertise another's UUID or instance name and be listed
    in its place, whichever answered first. Listing is not trusting: the
    key a person confirmed is what a printer is reached by, so such a
    device can hide a printer from the list, not take its jobs; the
    service says a conflict where two keys answer for one id (M12.72).

**Which addresses may be reached is decided once, in `atomos-mdns`**
(roadmap M12.75, built 2026-12-23): `admission::admits` takes the local
network's addresses alone and never this machine's own;
`admission::reachable` picks one of an instance's addresses, IPv4 first
and never an IPv6 link-local one, whose interface no `ipps` URI can
carry. The scan service and `dnssd::printers` are both held to it. A
printer with no admitted address is not listed, and `Advertised::address`
is the address it is reached at. The print service's unit holds the same
ranges in the kernel (`IPAddressAllow=`).

**The test printer is independent of the codec.**
`atomos_testkit::ipp` is an IPP Everywhere printer simulator over HTTP
and TLS with its own encoding of IPP, written apart from `atomos-ipp`, so
that a mistake shared by a reader and a writer of one crate cannot pass
its own tests.

- It checks what a printer checks: the version, `attributes-charset` and
  `attributes-natural-language` first and of their tags, `printer-uri`
  third and its own, `job-id` fourth for a job's operation, and it lists
  only the operations it answers.
- It answers each fault a printer shows: busy for a number of jobs,
  stopped, a format refused, attributes ignored, a job aborted, a status
  forced, an answer of another request-id, cut, not IPP, or none.
- The HTTP device server beneath it was taken out of the eSCL scanner
  simulator into `http_device`, one server for both, and learned chunked
  request bodies.

**Not taken.**

- *A crate per role* (client, service): the codec, descriptions and jobs
  are one vocabulary both sides read and write; splitting it would put
  one encoding in two places.
- *A tree of attributes keyed by name*: a group keeps its attributes in
  the order received, as RFC 8010 requires the first two operation
  attributes to come first.
- *A crate of crates.io's for IPP*: the encoding is a parser of what the
  network sends, which the project holds to bounds of its own and fuzzes
  (§7); the codec is some 1,100 lines, and a crate's client would bring an
  HTTP client of its own beside the one HTTPS client (Q-237). Which
  crates exist and how they bound their reading was not checked in this
  block (no web).

## Consequences

- No program prints yet. The print service, its units, the local socket's
  CUPS subset and a QEMU step printing a PDF from a GTK 4 app and a
  libcups2 caller to the simulator are roadmap M12.72. The QEMU step the
  block's brief asked for waits for that program: the crate alone has
  nothing for an image to start.
  *(Amended 2026-12-23: `atomos-printd` and its units are built; a GTK 4
  app prints through 05-printdialogs, a libcups caller from a dev
  environment.)*
- TLS 1.2 printers are not reached until the declared exception scanning
  has (M22.97) is taken for printers too: roadmap M12.73.
- IPP Everywhere 1.0 requires only JPEG and PWG Raster; PDF is optional.
  A printer that does not take PDF needs the service to rasterise:
  roadmap M12.74.
- An oracle -- CUPS's `ipptool` with its IPP Everywhere suite against the
  simulator and, later, the service -- needs `cups-ipp-utils` on the build
  machines: roadmap M12.76. *(Amended 2026-12-23: `ipptool` runs RFC
  8011's suite and CUPS's standard tests against the simulator and the
  service, both passing; the IPP Everywhere suite waits for raster
  formats and operations neither has, as M12.76 names them.)*
- The share of printers that speak IPPS, and the TLS versions vendors
  ship, could not be measured in this block: roadmap M12.77.
- Tested:
  - the codec by a round trip of every value kind and by property tests
    (any message written reads back equal; any bytes read without a
    panic; a cut message refused);
  - the readers by their refusals;
  - the client end to end against the simulator over TLS: a page
    printed, cancelled, an unconfirmed key and an impostor refused,
    `ipp://` refused, busy then retried, a stopped printer, a format
    refused, attributes ignored, a job aborted, 401, not IPP, a request-id
    mismatched, an answer cut, a silent printer, a failing document;
  - DNS-SD by answers written and read back through `atomos-mdns`;
  - five afl targets (`read_ipp_message`, `read_ipp_answer`,
    `read_ipp_advertisement`, and the service's `read_print_request` and
    `read_print_directory`).
