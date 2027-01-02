# 0350 -- Where a function several programs need lives, and the one start of a confined helper

**Date:** 2026-12-29 · **Status:** accepted (the coordinator's intake of
the study sharedservices, 2026-12-24, D-20261224-1414-2; written by the
block helperstart, which builds its parent's side) · **Builds on:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (the confined
helper), [0262](0262-apps-contribute-to-the-shell-as-declared-providers.md) (a declared provider),
[0335](0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md)
(long work in the operations service) · **Amends:**
[0139](0139-the-desktop-s-helpers-confine-themselves.md) (the parent's
side of a helper),
[0247](0247-the-decode-helper.md) §2 (the datagrams replaced by the one
channel),
[0335](0335-every-app-s-long-work-runs-in-one-operations-service-of-the-person-s.md)
(the service's helper started as every helper) · **Paragraphs:**
CONTRIBUTING §3 (a helper of the atomos Desktop's), §5 (the direction
table's row of `atomos-confinement`) · roadmap M22

## Context

Two or more programs of the atomos Desktop need the same functions: a
picture decoded, an archive read, a document's page drawn, a file copied
beyond the app that asked, a sum answered for the shell's search. The
study sharedservices (2026-12-24) took stock of where each one lives and
found the forms right but the helper's start written four times above one
launcher: the picture client, Files' thumbnails, the archive reader's
session and the operations service each made their own channel -- three
kinds of socket and four framings --, their own map of descriptors, their
own deadline turned into a poll's timeout, their own error type with the
same variants, their own "the channel closed, so end the helper and say
how it ended"; the helpers each copied `given`, `confine`, `work` and
`main`. Every planned helper -- the document renderer, the metadata
helper, the media worker, the picture encoder, the archive packer -- would
have been a fifth copy (the study's §3).

## Decision

1. **A function two or more programs need is written once, in one of five
   forms, chosen in this order:**
   1. **A service** where it holds what may have only one owner: a
      device, a privilege, a queue across programs, an index, work that
      must outlive its caller.
   2. **A portal method** where it crosses an app's confinement and needs
      the person's choice. Its dialog is drawn by the program that owns
      that view.
   3. **A confined helper** (decision 0139) where it reads bytes from
      outside, or encodes a conversion's output. There is one program per
      kind of input. Every caller reaches it through **one client crate**,
      so that a new caller adds a request kind, never a decoder.
   4. **A declared provider** (decision 0262) where it is one app's
      capability that a person working in another program wants.
   5. **A leaf crate** for computation over data the program trusts, one
      per format or kind of data.
2. **Where code lives and where it runs.** A leaf that parses outside
   bytes is linked only into its helper. A function may take several
   forms, each written once. Conversion is the example: its plans are a
   leaf, decoding and encoding are helpers, long work is the operations
   service, and "Convert…" is a provider.
3. **View work and long work.** View work starts its helper itself and
   ends with its view ([decision
   0140](0140-long-work-is-one-kit-operation-and-writes-outlive-the-window.md)). Long work goes to the operations
   service (D-20261224-0145-2; [decision
   0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
   point 3), which starts the
   same helper through the same client.
4. **Chaining.** A helper never starts a helper. A parent chains two, with
   a sealed memory file between them. For long work, that parent is the
   service.
5. **Lifetime.** A helper is started per task, or kept across the inputs
   of one origin only and ended after an idle time its client crate
   states, counted from its last request (`atomos_confinement::parent::Kept`):
   it is never asked for another origin's request, so that one a file
   took over reads nothing of another file after it. Measurement is to
   choose which. What is measured so far is a start alone: a helper is
   started, confined and answering 0.55 ms after its parent asked
   ([measurement 0128](../measurements/0128-the-start-of-a-helper.md)),
   1.8 to 2.7 ms in confinereview1's run; no measurement yet compares a
   start per request against a kept helper. So the decode helper is kept
   for its `Loader`'s life, as before this decision, and 24-picturehelper2
   measures whether an idle time ends it; the Calculator's answers helper
   is kept 30 seconds after its last question, a choice of the search's
   length that waits for the same measurement; the archive reader lives
   as long as its archive is open; the copy's helper is one per job. A helper
   that ended unasked -- the kernel's out-of-memory killer, a crash -- is
   replaced at the next request. A service that has nothing to hold ends.
6. **The one start of a confined helper** is `atomos-confinement`'s, in
   three parts:
   - **The channel** (`atomos_confinement::channel`): a `SOCK_SEQPACKET`
     pair, a message one record whole. Each helper's messages are a type
     of the `Messages` trait, with a total reader and the longest a
     message of each direction may be; a message's kind says how many
     descriptors come beside it by `SCM_RIGHTS`, and of which type,
     checked by `fstat(2)` before the message is believed. A message over
     the bound, a cut control part, a descriptor too many or too few or
     of another type is a breach of the channel; a message that does not
     read is a breach of the helper's protocol. No send of the channel
     sends an empty record. Read by a parent, one is a breach from a
     helper still there, told from the helper's end by the socket's
     state; read by a helper on the end its parent handed it at its start
     (`channel::Handed`, made from descriptor 1 alone), it is the parent's
     end, unasked, as a helper's list holds no `poll(2)` and its parent
     sends none. A helper sends what it sends -- never a descriptor --
     by `send(2)`, so that its list of system calls holds `sendto` alone,
     never `sendmsg`, and its filter ends a helper taken over at a
     descriptor it would hand on (decision 0247 §3).
   - **The parent's side** (`atomos_confinement::parent`): one value per
     helper, `Started`, started from a row of the programs table
     (`atomos-programs`) with **one map of descriptors** -- 0 the
     helper's input (a file the parent opened with its bound, or a sealed
     memory file; the null device where there is none), 1 its end of the
     channel, 2 the parent's standard error, 3 and on further typed inputs
     counted in `ATOMOS_HANDED` -- and the environment written once.
     **One wait** over the channel, the helper's pidfd and the caller's
     cancel (an `eventfd(2)`, `Cancel`): a helper that sent its last
     message and ended between the two looks of one poll has its message
     read first; a wait a signal interrupts is asked again with what is
     left of its deadline, never its whole time again. Deadlines are per
     request, absolute or idle (`Deadline`), or none for a helper whose
     request runs as long as its work and reports as it goes -- whose
     caller's `Wake` ends the wait and keeps the helper, so that a
     person's cancel or the session's stop is handed on at once
     (`Started::heard`). **One failure type**, `Failure`, each variant
     naming its helper: the start, the channel, the deadline, the end
     with its status -- `SIGSYS` said as the helper's filter's end --, the
     cancel, a breach of the channel or of the helper's protocol. Every
     failure but a send the kernel refused ends the helper and empties the
     channel of what it left; dropping a `Started` ends its helper and
     waits for it.
   - **The helper's side** (`atomos_confinement::helper`): `given` takes
     descriptors 0 and 1 and the further inputs it counts; `main` takes
     them, has the helper confine itself, serves its requests by `serve`
     -- one message read and answered after another -- and, once its work
     ended, says why on standard error and exits, a call off its list at
     which its filter ends it: a helper never ends by itself otherwise
     (decision 0139). The copy's helper, which runs one job and reports
     as it goes, takes its descriptors by `given` and reads its orders by
     `serve` beneath threads of its own.
7. **Held by construction.**
   - `atomos_confinement::launch::Helper::start` is a row of the owners
     table (`ci/owners.tsv`, Clippy's `disallowed-methods`): the parent's
     side calls it, and **the bus's launcher** is its one other caller in
     a product -- the broker is the bus's supervised child, no helper, and
     the bus starts and watches it on its own terms. Files' thumbnail
     model starts its helper by the launcher until 24-picturehelper2 moves
     it onto the decode helper; tests that start a probe or the broker
     with descriptors of their choosing are granted, each saying why.
   - A crate reaches `atomos-confinement` only by a row of §5's direction
     table that names it, reviewed as the start of programs it allows.
   - A helper's path is a row of the programs table, never a string in an
     app.

## Consequences

- The picture client and the decode helper, the archive reader's session
  and the reader, the Calculator's answerer and its answers helper, and
  the operations service's copy helper stand on the one channel, the one
  start, wait and failure, and the one helper's side; their own copies are
  gone. Files' thumbnailer is not ported: 24-picturehelper2 moves its
  decoding onto the decode helper.
- A request that does not read, or brings the wrong descriptors, now ends
  the helper's work unanswered, where the decode helper answered
  `Refusal::Request` and the Calculator's helper an `Invalid` answer: the
  program sent it, so the program is broken, and nothing it says next is
  to be believed. `Refusal::Request` is gone from the picture protocol,
  and its code 1 reads as no answer; Files' thumbnailer answers with a
  refusal of its own protocol (`atomos_files_model::thumbnail`), not
  this one.
- The archive reader's cancel no longer waits for a 50 ms tick, and the
  operations service no longer looks at a cancel or a stop every 100 ms:
  each rings the wait.
- The calculator's answers helper takes its channel at descriptor 1, as
  every helper does, where it took it at 0.
- The planned helpers -- the document renderer (04-pdfviewer), the
  metadata helper (04-metadatawrite), the media worker, the picture
  encoder, the archive packer -- are built on these parts, with a
  `Messages` type of their own and nothing else of the start.
- 2026-12-31 (the coordinator, 2026-12-31 11:14): laid on cut 5, the
  block met the channel the browser's seam (roadmap M22.701) had brought
  to the same module, and the two are one: the typed layer here
  (`Messages`, `Frame::read`, `Fault`, `Received`) stands on that
  `Channel`, its bounds, its one reader and its end told by `POLLRDHUP`,
  with one `Breach` of both; the channel gained, for every user, a send
  at once, a record without descriptors sent by `send(2)`, and a peer
  that closed with a record unread (`ECONNRESET`) read as its end; and
  the helper's handed end alone reads an empty record as the end without
  asking (REQ-WEBPROTOCOL-8's scope line).
- The sealed frame -- `atomos-picture-loader`'s `memory.rs` and the
  client's seal check -- stays where it is: one sealed-frame transport in
  `atomos-confinement` is 01-paint's, and a sealed memory file is made by
  05-sealedmemfd's one function once it lands.

## Alternatives

- **Each helper's own protocol on the launcher** (as it was): five copies
  of a wait, a failure type and an ending, each with its own mistakes --
  three socket kinds, a cancel polled every 50 ms, a deadline asked anew
  after a signal. Refused: one way, written once.
- **A datagram pair for every channel** (the decode helper's): a
  datagram's peer never says its end, so a helper's end is found by the
  pidfd alone, and a stream's framing needs a reader of its own. A
  `SOCK_SEQPACKET` pair keeps records whole and says the end.
- **varlink or D-Bus between parent and helper:** a broker or a parser of
  its own in a confined helper that holds one channel to one parent.
  Refused.
- **The helper's start inside each client crate, the channel shared:**
  leaves the wait, the failure and the ending written per client, which
  is what the study found copied.

## Amendments

### 2026-12-30 (picturehelper2): Files's thumbnails on the decode helper; the idle time measured

- §5's "24-picturehelper2 measures whether an idle time ends it":
  measured, and it does not (decision 0247 as amended today). A kept idle
  decode helper holds 14 to 31 MB resident; started again, its first
  frame costs 8 to 28 ms more than a kept helper's frame. Files, the
  Document Scanner and the Settings start one helper a picture and end
  it with its answer, as §5's second way has it, so no program keeps one
  idle today.
- §7's "Files' thumbnail model starts its helper by the launcher until
  24-picturehelper2 moves it onto the decode helper" and the
  Consequences' "Files' thumbnailer is not ported" and "Files'
  thumbnailer answers with a refusal of its own protocol": done. Files's
  model asks the decode helper through the picture client, one helper a
  picture (decision 0235 as amended today); the thumbnailer, its
  protocol and its rows of the owners table are gone, and the parent's
  side and the bus's launcher are `Helper::start`'s only callers in a
  product.
- The Document Scanner decodes its pages through the same client, one
  helper a page, of a sealed copy (decision 0246 as amended today).
