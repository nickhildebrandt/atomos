# contradiction

**Declarations contradict each other.** · Category: configuration sense ·
Kind: [refused](README.md#four-kinds) -- an error, never acknowledged.

## What it says

Two or more declarations are each valid on their own terms and cannot all
hold: a desktop session beside a kiosk, DynDNS with nothing that says
where the public address comes from, an acknowledgement of a finding with
a digest that is no digest. Said as an error at the declaration reported
first, then every line it disagrees with -- in its own file, where that is
another -- each shown with its values masked and what it contributes, and
what to do (D-20261225-0413-6):

```text
error[contradiction]: 192.168.10.1 is the address of two hosts on "private": the provider gw01 and the machine files
  --> ./files.atomos.yaml:10:14
   |
10 |     address: ************
   |              ^^^^^^^^^^^^ networks.address: files's address on "private"
  ::: ./atomos.project.yaml:21:12
   |
21 |     range: ***************
   |            --------------- networks.range: its first host is gw01's address: gw01 provides "private" and writes none
   = help: the provider's address -- its range's first host unless its file writes one -- is the gateway, resolver and clock every client on the network is told: give the other machine an address of its own, or `address: dhcp`
```

Where the other half is an absence -- something the file does not say --
there is no second line to point at, and the error says what is missing.
It is one of the kinds of refusal every configuration error is ([decision
0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
E1: "contradiction, naming every line").

A conflict between what the configuration adds and what atomos holds where
only one of the two can work is this contradiction too ([decision
0276](../decisions/0276-conflicts-one-judgement-over-claimed-objects.md),
CD-F1 (a)): said with its why-path -- each holder with the field and line
that make it, and the object it claims -- and its ways out, in one text
whichever check says it: a service on a port atomos's resolver answers on
reads

```text
the service names and the resolver this machine runs both claim listen:inet:host:udp/53:[::], and only one of the two can hold it: the order they start in would pick which -- why: the service names (services.name, line 7) claims listen:inet:host:udp/53:[::], and the resolver this machine runs (networks.role, line 5) claims listen:inet:host:udp/53:[::]
```

with the check's remedy and the ways out as its help. The build
raises it from its tree where a copy takes over a file of the locked core
(`replaces_atomos` over the time service's configuration, say), which
nothing displaces.

## Why it is refused

What contradicts itself has no machine to build: whichever half atomos
took, the other would be a line the file says and the machine does not
keep. A contradiction has no single line at fault, so the error names
every one of them rather than send the reader to a line that is very
likely correct.

## What to do

Read the lines the error names together and change the one that says what
is not meant; the error's last line says what would make them agree.
