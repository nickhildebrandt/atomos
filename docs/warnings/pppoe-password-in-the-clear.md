# pppoe-password-in-the-clear

**A PPPoE session may send its password in the clear.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the network as its subject.

## What it says

A network's `pppoe` block writes `authentication: pap`: its session admits
PAP (RFC 1334) beside CHAP with MD5 (RFC 1994), so that wherever the
provider's access concentrator insists on PAP, the session sends the
account's password over the line in the clear. It is said at the session's
`authentication`, naming the network, once for the network.

Left out, a session proves itself by CHAP alone, atomos's standard (A-7,
the owner's decision of 2026-12-18), and `authentication: chap` is refused as
the standard written. MS-CHAPv1 and EAP are never admitted (M4.29, the
cryptography standard of 2026-12-13), and MS-CHAPv2 is not either until a
provider that needs it is named ([Q-547](../QUESTIONS.md#settled)'s answer):
each is refused at its line.

## Why it is held

PPPoE's discovery is not authenticated (RFC 2516): whoever answers the
line's PADI first is the session's concentrator. On a line others share --
a building's network, a provider's access network a device on it reaches,
a cable to a modem anybody can unplug -- that may be a device that only asks
for PAP and keeps what it is sent. With PAP the password itself crosses the
line, and whoever reads it logs in as this machine's account wherever the
provider takes it. With CHAP the password is not sent: the machine answers
the concentrator's challenge with MD5 over its identifier, the password and
the challenge (RFC 1994 sections 2.1 and 4.1). That answer protects the
password only as far as it cannot be guessed: the device that answered the
PADI first is the authenticator under CHAP too, picks the challenge and
receives the answer, and can try candidate passwords against it offline
(RFC 1994 section 2.3 asks a secret as unguessable as a well-chosen
password for that reason). The provider's own PAP leaves the password
readable to everything between the line and its concentrator.

`pap` is written, and so it is a weakening the file chose
([decision 0100](../decisions/0100-no-implicit-choices.md)), held until
the configuration says why.

## What to do

Leave `authentication` out: nearly every provider's concentrator takes
CHAP. Where the provider's takes PAP alone -- its documentation says so, or
the session never comes up and its provider confirms PAP is all it takes
-- acknowledge the warning in the configuration, naming the network, with
the reason:

```yaml
acknowledge:
  - warning: pppoe-password-in-the-clear
    subject: fibre
    digest: 1064f2d310109cb70d50fd4d5c1e729bbe59464b56b2eca61a27a45b5b59a049
    because: the fibre provider's concentrator takes PAP alone, and its line is its own
```

With PAP admitted, NetworkManager's pppd, which dials every session today,
agrees to PAP as soon as the concentrator asks for it, even one that would
take CHAP; atomos's own client, once it replaces pppd, declines PAP once
and suggests CHAP, so that a concentrator that takes either gets CHAP. The
[internet uplinks](../../manual/src/foundations/networking/internet-uplinks.md)
page compares the two.
