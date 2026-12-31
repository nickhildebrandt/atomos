# issuing-intermediate-ended

**A machine's issuing intermediate has ended.** · Category: security · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged. It goes when the machine is built again; the stronger finding
of [`issuing-intermediate-ending`](issuing-intermediate-ending.md).

## What it says

A machine of the project's issuing intermediate -- its certificate kept
beside the project's keys, `ca-issuing-<machine>.crt` -- has ended: the
machine and the day it ended. Said by `atomos validate` and `atomos build` of
every machine of the project, from that certificate and without a
passphrase (decision 0392, REQ-VAULT-366).

## Why it warns

The machine's keyring issues its time server and its resolver's front for
DNS over TLS no certificate from an intermediate that ended
([decision 0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)):
the time is served plain, the key exchange of NTS refused at once, and the
front serves no certificate. The machines that ask it their names over TLS
-- every machine behind a router -- are answered no name, and ask none in
the clear instead (D-20261224-0545); each says why every day.

As with [`issuing-intermediate-ending`](issuing-intermediate-ending.md), the
file holds the newest intermediate a build made: it sees a machine not built
for ninety days, never one built and never delivered.

## What to do

Build the machine where the project's vault is, which issues another
intermediate, and deliver the update -- by a medium where its site is cut
off, as its names are gone. It serves NTS and DNS over TLS again from its
next start.
