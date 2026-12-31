# issuing-intermediate-ending

**A machine's issuing intermediate ends within thirty days.** · Category:
security · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged. It goes when the machine is built again, and no
configuration decides the day.

## What it says

A machine of the project's issuing intermediate -- its certificate kept
beside the project's keys, `ca-issuing-<machine>.crt` -- ends within thirty
days: the machine, the day it ends and the days left. Said by `atomos
validate` and `atomos build` of every machine of the project, from that
certificate and without a passphrase, so that it reaches the administrators
and not the machine's own journal alone (decision 0392, REQ-VAULT-366).

## Why it warns

A machine that serves its clock over NTS carries an intermediate of its own,
which the build issues for ninety days and issues again in its last sixty
([decision 0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)):
the keyring issues its time server's certificate from it, and its resolver's
front for DNS over TLS where it serves one. On the day it ends both stop:
the time is served plain, and the front serves no certificate -- the
machines behind a router are answered no name over TLS, and ask none in the
clear instead. Thirty days before is a month after a build would have issued
another, the day the machine's own keyring begins to say the same every day
([the keyring](../boot/atomos-keyring.md#the-expiry-watch)), and the day the
machines behind it begin to say it of their resolver.

What it sees, and what not: the file holds the newest intermediate a build
of the machine made, so it sees a machine not built for two months -- and
never one built and never delivered, whose image still holds the
intermediate before. The machine's own daily line in its journal, shipped
where the project configures telemetry, sees both; no receiver alerts on it
before roadmap M7.6.

## What to do

Build the machine where the project's vault is, which issues another
intermediate, and deliver the update -- by a medium where its site is cut
off -- before the day.
