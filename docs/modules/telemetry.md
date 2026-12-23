# telemetry

## Summary

Every machine of a project that names a receiver keeps its journal and ships
it there as well: OpenTelemetry's logs over HTTPS with mutual TLS, by
`atomos-node ship-journal`, the agent every machine runs (Q-366,
[decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md)).
The journal itself is the buffer: the program reads journald's own files
where they lie and keeps a cursor -- how many entries of each file were
shipped -- which moves only once the receiver took them. A receiver that is
away misses nothing journald still keeps.

```text
  journald                    atomos-node ship-journal             the receiver
  /var/log/journal/<id>/  -->  read by the one reader     -- OTLP/HTTP, mTLS -->  /v1/logs
  (or /run/log/journal)       of the format; selection;       the machine's
                              cursor kept after a 2xx          certificate shown
```

What the build writes for it:

- **Its settings**, `/etc/atomos/telemetry`, by the program's own writer: the
  receiver, and the directory journald keeps the journal in -- on the pool
  where the machine keeps it there, in memory otherwise. Names only. A line
  ends at its line feed alone, as the writer ends it, and a line that holds
  a control character -- a carriage return among them -- is refused there,
  so that the program never reads an address other than the build wrote it.
- **Its unit**, `atomos-node-journal.service`, through
  [`systemd-unit`](systemd-unit.md): an account of its own, `atomos-node`, in
  the journal's group, the journal's directory read-only beside what the
  baseline lets every unit read, the internet,
  its cursor in a state directory that shares the journal's fate (kept on the
  pool where the journal is, decision 0094), started once journald moved what
  it kept in memory to the pool, once there is a way out and once the
  keyring answers.
- **The keyring's table** for it, `/etc/atomos/credentials.d/telemetry`: the
  credential `telemetry-client` is the machine's own entry of the project's
  vault, `telemetry_<machine>` -- its certificate, the chain above it and its
  key -- and nothing else is given it.
- **Debian's libraries and certificates**: OpenSSL, Zstandard and XZ (journald
  compresses a long field with one of them), and the authorities a receiver
  outside the project is checked against.

The program is one atomos ships beside `atomos-keyring`, put into the image
with the vault it needs -- beside the `atomos` binary in a release, or named
with `atomos build --node` ([the CLI](../cli.md)).

## Parameters

The block is the project file's
([And shipped to the project's receiver](../schema/README.md#and-shipped-to-the-projects-receiver)):

| Field | Type | Default | Meaning |
| --- | --- | --- | --- |
| `telemetry.to` | `https://` URL | required in the block | The receiver: its host, its port where it is not 443, a path where it is under one; `/v1/logs` follows it |

Decided here and not offered:

- **Every machine of the project ships**, as each keeps its journal: a server
  is no different from a desk.
- **A person's entries leave the machine only from a warning up.** An entry of
  an account systemd counts as a person's (UIDs 1000 to 60513) -- its
  processes, its session, its own services -- is shipped at `PRIORITY` 4 or
  lower; the system's entries
  are shipped in full. What a person ran stays on the machine -- data
  protection's minimisation, and what a works council asks of a system that
  could watch how people work. An entry is selected by its small fields --
  its account, its unit, its priority -- before anything larger of it is
  read: a person's line kept on the machine costs a few kilobytes of
  reading, however large its message. One with a small field that could
  not be read counts as a person's: that field could have said so. The kernel's own
  lines and the audit records carry no session's account, so one that
  names a person's program -- a crash, an out-of-memory kill -- is shipped
  as the system's event it is.
- **At least once.** A batch the receiver took whose cursor a crash kept from
  being written is sent again; each record carries `log.record.uid`, the
  entry's sequence and number, so a receiver knows it for one.
- **A round reads 16 MiB at most** (twice what a request carries), what it
  passes over counted with what it ships, and the cursor moves after each:
  a journal long behind, or one a person filled with what nobody ships, is
  read a round at a time, and systemd is told the shipper is alive within
  a round too. No local user can stall what the system ships.
- **The certificate's end is said** as the shipper starts, warned of from
  30 days before it (when a build issues it anew), and said at error once
  it has passed.
- **The receiver's answers**: 2xx moves the cursor, and so does a 400 in
  the request's encoding, protocol buffers (said at error) -- a 400 in
  anything else, such as a TLS front's page, keeps it; 413 halves the batch, down to one entry, and
  one entry still too large is passed over, said; every other answer, or
  none, keeps the cursor and asks again after a wait that doubles from 1 s
  to 5 min, or the `Retry-After` of a 429, 502, 503 or 504 where that is
  longer. A redirect is not followed.
- **HTTPS only**, checked against the machine's own trust store, which holds
  the project's root; the machine shows the certificate the project's CA
  issued it, which the build issues anew within 30 days of its end.
- **What the stores keep, and for how long**, is the receiver's: retention
  lives with VictoriaLogs (roadmap M7.6).

## Prerequisites

- **Declares** [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md),
  [`apt`](apt.md) and [`account`](account.md).
- **Needs** the project's `domain` -- the machine's certificate is for
  `<machine>.<domain>` -- and a vault that opens at boot, which the keyring
  gives the certificate from.
- **Nothing** without a `telemetry` block, on a class's machine, or where the
  vault is opened by the TPM, which the installer seals and is not built: the
  warning [`unbuilt-telemetry`](../warnings/unbuilt-telemetry.md) says so, and
  per-device certificates end it (roadmap M18.7, M18.10).

## Declared ports

None. The program answers nothing: it asks the receiver, and the firewall
lets out what the machine starts.

## Hardening

- **Its own unit under the baseline**: an account of its own, no capability,
  the file system read-only but its state directory and the journal's
  directory read-only, no privilege to gain. `systemd-analyze security`
  scores it 1.7, the journal in memory and on a pool alike; it is held under
  2.0 (`hardening:confined/atomos-node-journal.service`).
- **The key on no disk.** systemd asks the keyring for the credential as the
  unit starts, into its own credential directory, in memory; OpenSSL holds the
  key from then on, and wipes it when it goes.
- **The journal read, never written**: in `systemd-journal`'s group, the
  directory read-only.
- **Every receiver checked**: no switch turns the check off, and no
  certificate is accepted that the trust store does not vouch for.

## Cut to atomos

**Checked:** 2026-12-20

A program of atomos's own, so the cut is what it was written to: OTLP/HTTP's
logs (`ExportLogsServiceRequest` in protocol buffers' binary encoding, the
specification's "Failures" and "Throttling"), the logs data model's syslog
severity mapping, and journald's file format as systemd documents it
(`JOURNAL_FILE_FORMAT`).

| For | Decision | Why |
| --- | --- | --- |
| Security | The machine's certificate a credential the keyring gives the unit | No file on the machine holds the key, and no other unit can ask for it |
| Security | A person's entries only from a warning up | What people do stays on the machine; what is wrong with it leaves |
| Stability | The journal is the buffer, the cursor written atomically and moved only past what was answered or passed over: a 2xx, a 400 in protocol buffers, a single entry too large, entries the selection keeps or that never mend | Nothing is lost while the receiver is away, and nothing is kept twice on the machine |
| Stability | A round bound to what it reads, those passed over counted; systemd told within it | A person's flood of what nobody ships cannot stall the system's lines, nor the watchdog end the shipper |
| Stability | A file the cursor names forgotten only when two looks in a row miss it | A file journald renames while the directory is listed is neither said lost nor shipped again |
| Stability | The cursor shares the journal's fate | A kept journal is not shipped again at every start, and a fresh one is not skipped |
| Stability | 401, 403 and 404 asked again, not given up | A receiver set up wrongly is mended; what it missed meanwhile still arrives |
| Speed | Woken by inotify on the journal's directory, then a second's wait | A burst of lines goes as one request; nothing runs while nothing is said |
| Speed | Read by `pread`, an object at a time; the entry array of the last entry read kept, its place across looks | A file of hundreds of megabytes is not read into memory, nor its chain of arrays followed from the head at each look |

## Tests

**The program** (`crates/atomos-node`): the journal reader against the
testkit's journald fixtures and, as an oracle, against a real journald in a
namespace of its own and `journalctl -o export` -- compact and 64-bit files,
Zstandard and XZ unpacked, and an entry with a field compressed with LZ4,
which nothing here unpacks, shipped without that field and said; the OTLP
writer against Debian's `protoc`, Google's own protobuf runtime, over
opentelemetry-proto's schema pinned by hash (an oracle: decoded field by
field, encoded again to the same bytes, read without a schema to the same
numbers); a round's cost against a person's flood of large fields; the readers fuzzed (`read_journal_entries`, `read_otlp_request`,
`read_otlp_answer`, `read_shipper_state`); every answer of a receiver and what
it means; and the rounds end to end against a receiver of the test's on the
loopback that asks every client for a certificate: every entry arrives once
though the receiver went away and answered 503, and a shipper without the
project's certificate, with another project's or with a server's is refused.

**Mechanism (L1).** `crates/atomos-modules/tests/telemetry.rs`:

| Assertion | Why it is there |
| --- | --- |
| The settings the build writes are what the program's own reader reads | One format, both sides |
| The unit runs the program, reads the journal's directory, keeps its cursor beside it, is given the credential, and is watched | What it needs, and only where it needs it |
| The cursor is kept on the pool where the journal is, and in memory where it is | The cursor shares the journal's fate |
| The keyring's table gives the unit the machine's own entry and nothing else, root's alone | The one secret, to the one unit |
| The libraries the program links, and the authorities, are installed | What `linked.rs` reads from its ELF |
| A machine that ships nothing has none of it; a step without what it names is refused | Nothing without the block |

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `telemetry:reads/to` | L3 | What the shipper says it ships to as it starts, in its journal: the receiver `telemetry.to` names |
| `telemetry:given` | L3 | The unit holds a certificate in its credential directory -- which only the keyring can have given it |
| `hardening:confined/atomos-node-journal.service`, `hardening:running/atomos-node-journal.service` | L3 | It runs, under its ceiling |

**Booted** (`crates/atomos-cli/tests/qemu.rs`,
`a_machine_ships_its_journal_and_loses_no_line_while_its_receiver_is_away`):
a machine of a project whose receiver is the harness's, on the host. First
the receiver asks for another project's certificates and refuses the
machine's, taking nothing; then it asks for the project's on the same port
and takes the journal from its first entry; then it goes away for 40 s while
the machine writes on (its cable pulled for 3 s), and comes back. The
machine's journal, read back as root, is held to what arrived: every entry
the shipper's own selection lets leave the machine taken exactly once, none
it keeps, none the journal does not hold. Measured on the build VM
(2026-12-20): refused 9.5 s after QEMU started, booted after 69 s, the
journal caught up 18 s after the receiver came back, 1381 entries taken,
164.8 s for the test.

## Pitfalls

**The receiver must ask for the project's certificates.** VictoriaLogs' and
vmauth's open-source editions verify no client certificate; the front that
terminates mutual TLS is roadmap M7.6's.

**A receiver away longer than the journal is kept loses what journald
removed.** The shipper says how many entries of which file, at error;
`journal.keep` and journald's size bound decide how long it can wait.

**A class's machines ship nothing yet**: their certificates come with the
per-device certificates.

## Example

```yaml
# atomos.project.yaml
name: office
domain: office.example.com
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
networks:
  - name: lan
    range: 192.168.10.0/24
    internet: none
machines:
  - name: gw01
    instances: one
telemetry:
  to: https://telemetry.office.example.com:4318
```

```yaml
# gw01.atomos.yaml
networks:
  - network: lan
    socket: pci-0000:00:10.0
    tagged: false
    address: 192.168.10.2
vault:
  unlock: passphrase
```

The build issues `gw01`'s certificate into the project's vault as
`telemetry_gw01` and the keyring gives it to the shipper at every start.

## See also

- [journal](journal.md) -- what the machine keeps, and for how long
- [keyring](keyring.md) -- what gives the shipper its certificate
- [systemd-unit](systemd-unit.md) -- the baseline its unit is written under
- [decision 0122](../decisions/0122-the-journal-shipped-by-atomos-node.md) -- the design, and what it is held to
