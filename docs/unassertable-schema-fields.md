# Schema fields without a derived expectation

Every field in the configuration schema must produce at least one derived
expectation about the finished system (CONTRIBUTING.md §7, master prompt
section 23). This file is the only exception, and it is reviewed: a field listed
here is one we have decided cannot be asserted, with the reason written down.

The `contract` stage fails the build when a schema field appears neither in the
derivation nor in this table. That is the point of the file — not to collect
exemptions, but to make each one a visible, argued diff rather than a silent
gap.

## What does not count as a reason

- "It is hard to test." That is an argument for effort, not for exemption.
- "It is obviously correct." Silent regressions are precisely the ones nobody
  expected.
- "It is only metadata." If it changes the image, it can be observed in the
  image.

A field belongs here when observing it is **impossible**, not when it is
inconvenient. In practice that is three cases:

- it affects only build-time behaviour and leaves no trace in the artefact;
- it is documentation for a human reader;
- it is a **container** whose children carry every claim, so asserting the
  container would only assert that its children exist.

## The list

| Field | Reason it cannot be asserted |
| --- | --- |
| `schema` | A directive to the parser. It selects how the rest of the file is read and leaves nothing behind in the artefact, so there is nothing in the finished system that could be observed to differ. The check that it is honoured is that a wrong value fails the parse, which is a validation test rather than an expectation. |
| `users` | A container, not a setting. The list itself carries no value; every claim comes from the accounts in it, each of which is asserted to exist, to have the right shell and groups, to hold the declared keys, and — the one that matters — to have no usable password. |
| `networks` | A container, not a setting. The list carries no value; every claim comes from the networks in it, each of which is asserted to be configured, to hold the declared address, and — for a participant — to serve nothing. |
| `files` | A container, not a setting. Every claim comes from the copies in it: each is asserted to exist, to hold what its source holds, and to carry the declared mode, owner and group. |
| `dns` | A container, not a setting. It holds only `upstream`, and every claim comes from the resolvers in it — each written down, each reached, and that the machine asks nowhere else. |
| `firewall` | A container, not a setting. Every claim comes from the rules in it — and from the pairs no rule mentions, since everything not written is denied and that is checked too. |
| `clients` | A container, not a setting. Every claim comes from the clients in it — each address, and each hardware address where one is given. |
| `wlan` | A container, not a setting. Its two fields carry the claims: the SSID the connection joins, and — the one that matters — that the passphrase never became a literal anywhere in the image. |
| `storage` | A container, not a setting. It holds only `pools`, and every claim comes from the pools and their subvolumes. |
| `pools` | A container, as above: the list carries no value of its own. |
| `subvolumes` | A container, as above. |
| `system` | A container, not a setting. It carries no value of its own; every claim comes from the four fields inside it, each of which is asserted twice — once against the file and once against the running system. Asserting the block itself would mean asserting that its children exist, which is what they already do. |
| `services` | A container, not a setting. The list carries no value; every claim comes from the services in it — that the unit exists and carries the command that was written, that the service is running, that it keeps state where it said it would, and that it is reachable from exactly the networks it named and from no others. |
| `variables` | Resolved before anything is built and gone by the time there is an image (§14b). What a variable *did* is asserted where it was used: it filled a field, and that field carries its own claim — a variable in `description` is checked as the `PRETTY_NAME` in `os-release`. A claim about the block itself could only repeat the value the build already substituted, which is asserting our own arithmetic. |
| `value` | The literal half of a variable, and unassertable for the same reason: the trace it leaves is whatever field it filled. |
| `file` | Where a variable's value is read from **on the build machine**. That file is not in the image and does not exist on the target, so nothing in the finished system could be observed to differ; what the value became is asserted wherever it was used. |
| `working_directory` | Where a variable's command runs on the build machine. Build-time behaviour with no trace in the artefact: two directories that produce the same value produce the same image, and the value itself is claimed where it was used. It is in the build log because that is where a person traces it. |
| `parse` | How a variable's output is read on the build machine. Like the rest of a variable it is gone by the time there is an image; what the value became is claimed wherever it was used. |
