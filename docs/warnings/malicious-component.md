# malicious-component

**The image holds malicious code.** · Category: security · Kind:
[refused](README.md#four-kinds) -- an error, never acknowledged.

## What it says

The finished image holds a component an advisory database names malicious
code: OpenSSF's record of it (`MAL-...`), or one RustSec files as
`malicious` -- a package published to attack whoever builds with it or
runs it ([decision 0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)):

```text
error[malicious-component]: gw: the crate rustdecimal <version> is malicious code, MAL-2022-1: take it out of the image
```

## Why it is refused

The component itself is the attack: no reason makes it right, and no
distribution's word on its build outweighs it. The software-advisory step
holds the image back whatever the machine's file says (Q-479's error; the
coordinator's ruling on the security interfaces, told to the owner, evening
item 4.9), and an
acknowledgement of it is refused at its line, as one of any finding that is
not held.

## What to do

Take the component out of the image: build it again without whatever
brought it in. A crate of atomos's own programs that an advisory names
malicious is a fault of atomos's -- report it.
