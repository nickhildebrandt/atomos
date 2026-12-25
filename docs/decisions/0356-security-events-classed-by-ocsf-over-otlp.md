# 0356 -- Security events classed by OCSF over OTLP, and the project's one security receiver

**Date:** 2026-12-24 · **Status:** accepted 2026-12-24: OTLP alone, one
further receiver for security events alone, its retention weighed under
0160, by the owner's answer Q6 (a) as the coordinator put it to him on
2026-12-22 (the evening list, item 4.6, "decided as recommended"); the
classes, the table and the
receiver's form the builder's, within it (roadmap M7.55) · **Builds on:**
[0122](0122-the-journal-shipped-by-atomos-node.md),
[0160](0160-three-retention-classes.md),
[0256](0256-one-standard-of-logging-and-diagnosis.md),
[0154](0154-one-taxonomy-of-findings.md) · **Paragraphs:** §5d, §6a, §7,
§12f · [the module](../modules/telemetry.md#the-security-receiver)

## Context

Every machine ships its journal to the project's receiver over OTLP/HTTP
with mutual TLS (decision 0122); the receiver is the project's own stores
(roadmap M7.6), which keep it by the project's `retention` (decision 0160).
An organisation with a SIEM wants the security events among those entries
-- who logged on, which attempt failed, later what was contained or
detected -- in the SIEM, classed so that it can correlate them with every
other source's without a parser of atomos's words. The owner's note of
2026-12-05 named "a standard OTLP / Prometheus remote-write / syslog-style
endpoint"; the securityinterfaces study (2026-12-22, its Q6) asked which,
and how many receivers. The answer, (a): OTLP alone, for logs, security
events and metrics; a second receiver may be declared for security events
alone; a receiver outside the project's retention control is a held
finding the project acknowledges with its reason (0160). A SIEM that reads
syslog takes OTLP through the OpenTelemetry Collector on its own side.

The vendor-neutral schema for security events is the Open Cybersecurity
Schema Framework, OCSF; its current release is 1.10.0 (2026-11-20, the tag
`1.10` of `ocsf/ocsf-schema`). Decision 0256 gives every entry that matters
an identity, `MESSAGE_ID`, which a reader matches instead of prose.

## Decision

1. **A security event is a row of one table of data**,
   `atomos_node::security::TABLE`: an entry's `MESSAGE_ID` and the system
   unit that says it, mapped to an OCSF class (its category's number and its
   own), an activity, an outcome (`status_id`) and the entry's fields that
   carry the class's attributes, each with its path (`USER_ID` to
   `user.name`). Its rows today are authentication outcomes:
   systemd-logind's `SESSION_START` and `SESSION_STOP`, which every machine
   says -- OCSF's Authentication (3002), Logon and Logoff, which OCSF
   defines as "a new logon session was requested" and "a logon session was
   terminated" -- and the login daemon's own messages of the catalogue
   (0256) that it records each attempt's outcome as: `login-authenticated`,
   and the failures `login-guess-failed`, `login-refused` and
   `login-failed-closed`, its account, its caller and, where it failed,
   PAM's verdict in fields of their own. No machine runs the login daemon
   yet (its carrier is M22.16's): its rows name its unit as the catalogue
   does, `atomos-login.service` (`atomos_journal::message::login::UNIT`,
   the name its carrier writes it by), and match nothing until it runs. Every row names
   the machine as the endpoint the event is to (`dst_endpoint.hostname`,
   journald's `_HOSTNAME`), which OCSF's Authentication asks of every
   event. The brief named findings, detections and containment levels too
   (Detection Finding 2004, Compliance Finding 2003, Vulnerability Finding
   2002): no atomos program says one yet -- a containment level (M5.127),
   an intrusion detected (M5.78), a finding of the machine's checks
   (M7.16) -- and a row with no message to match would be a claim nothing
   holds to; the block that makes each adds its catalogue message and its
   row.
2. **Who said it is journald's word.** An entry is a row's event only where
   journald's trusted `_SYSTEMD_UNIT`, which it takes from the sender's
   cgroup and no program writes, names the row's unit. Any process may write
   any `MESSAGE_ID`; a person who forges a logon in their own session sends a
   SIEM nothing. An entry journald could not attribute is no event.
3. **Carried as OTLP log attributes**, on every record that is an event,
   to every receiver: `ocsf.` and the attribute's path in its class --
   `ocsf.class_uid`, `ocsf.category_uid`, `ocsf.activity_id`,
   `ocsf.type_uid` (the class's times a hundred and the activity, as OCSF's
   dictionary says a producer must compute it), `ocsf.severity_id` (the
   entry's priority by the one pairing of the journal's priorities with
   OCSF's severities, `atomos_journal::Priority::ocsf_severity`, which the
   scan's ratings read as well),
   `ocsf.status_id`, `ocsf.time` (milliseconds, as OCSF's timestamps are),
   `ocsf.metadata.version` (`1.10.0`), `ocsf.metadata.product.name` and
   `.version`, `ocsf.metadata.uid` (the entry's `log.record.uid`), and the
   class's own from the row's fields. Numbers are OTLP integers
   (`int_value`, which the writer and both readers now hold), text is text:
   a SIEM reads the class without a parser of atomos's words, and the
   entry's own fields stay beside it.
4. **Held to OCSF's schema.** A test checks every row against the schema's
   published files at the tag, pinned by SHA-256 (Apache-2.0, unchanged):
   the class's number from its category's, the activity among its class's,
   the severity and status among their enums, every attribute path one of
   its object's through what it extends, every required attribute and every
   "at least one of" met, each value of its type -- and is shown to fail an
   event broken each way.
5. **One security receiver, `telemetry.security`**, in the words the
   journal's receiver is named in (`to`, and `authority` outside the
   domain, checked as `telemetry.to` and `telemetry.authority` are; never the
   journal's receiver again, which is sent every event already). Every
   machine that ships its journal sends it the security events alone, by
   `atomos-node ship-security` in a unit of its own,
   `atomos-node-security.service`: the same program, account, machine's
   certificate and mutual TLS as 0122's, its own settings file and its own
   cursor in the one state directory, so that a receiver that is away holds
   back nothing the other takes. A person's own lines keep 0122's floor
   (item 6) towards it too.
6. **Its retention is held.** The security receiver is a system of its own,
   which keeps what it is sent by its own rules: the held finding
   `receiver-outside-retention` (security, low) names it and the security
   evidence's period -- the class the events are of (0160) -- at its line,
   raised for the receiver and the period, so that an acknowledgement
   lapses when either changes. The journal's receiver is the project's own
   stores, which keep by `retention` (0122's consequences, M7.6), and raises
   none.

## Alternatives

- **syslog (RFC 5424/5425), CEF or Prometheus remote-write beside OTLP**:
  second ways to say one thing, which a collector on the receiving side
  provides; the owner chose OTLP alone (Q6 (a)).
- **The OCSF event as the record's body, JSON**: one more format on the
  wire, the entry's message lost as the body, and a parser on the SIEM's
  side for what OTLP's typed attributes already carry.
- **The class as a field of every catalogue message**: systemd's own
  messages, logind's logons among them, are no message of atomos's
  catalogue, and a security event is a property of a message and its
  sayer together (point 2), not of the message alone.
- **Matching by `MESSAGE_ID` alone**: any person could send a SIEM forged
  logons through journald's socket.
- **Both receivers in one process**: one watchdog over two receivers'
  backoffs, so that a receiver that hangs hides from systemd behind the
  other's beats.
- **The finding for the journal's receiver too**: the journal's receiver is
  the project's stores, whose retention is the project's by 0122 and M7.6;
  raising it there would ask every project to acknowledge its own stores.

## Consequences

- A SIEM receives logons, logoffs and every failed authentication of the
  login daemon, classed, from every machine; the journal's receiver gets the
  same attributes on the same entries.
- The QEMU test logs root in over SSH on a machine whose project names both
  receivers: the security receiver takes the logind session's start as an
  OCSF Authentication logon and nothing that is no event, while the
  journal's receiver goes on taking the whole journal. It is a logon, not
  the containment event the brief named, because no machine says one yet
  (item 1).
- What the owner may still want: syslog for an older SIEM would be a second
  wire (Q6 (b), not chosen); a project that wants a SIEM and no stores of
  its own names the journal's receiver all the same (`telemetry.to` stays
  required).
- The table grows with every security event atomos learns to say; its test
  holds each new row to the schema it names, and moving to a newer OCSF
  release is the pin and the version together.
