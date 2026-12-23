# contradiction

**Declarations contradict each other.** · Category: configuration sense ·
Kind: [refused](README.md#four-kinds) -- an error, never acknowledged.

## What it says

Two or more declarations are each valid on their own terms and cannot all
hold: a desktop session beside a kiosk, DynDNS with nothing that says
where the public address comes from, an acknowledgement of a finding with
a digest that is no digest. Said as an error at the declaration reported
first, then every line it disagrees with, each with what it contributes,
and what to do:

```text
error[contradiction]: desk.atomos.yaml:14:1: a desktop session beside a kiosk
  line 14: desktop: people sit at the machine and use it
  line 9: kiosk: and the screen shows one thing, to whoever walks past
  a machine's screen is a kiosk's or a desktop's: keep `kiosk` for a machine that shows one thing, or `desktop` for one people work at
```

Where the other half is an absence -- something the file does not say --
there is no second line to point at, and the error says what is missing.
It is one of the kinds of refusal every configuration error is ([decision
0282](../decisions/0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md),
E1: "contradiction, naming every line").

## Why it is refused

What contradicts itself has no machine to build: whichever half atomos
took, the other would be a line the file says and the machine does not
keep. A contradiction has no single line at fault, so the error names
every one of them rather than send the reader to a line that is very
likely correct.

## What to do

Read the lines the error names together and change the one that says what
is not meant; the error's last line says what would make them agree.
