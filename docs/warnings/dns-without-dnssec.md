# dns-without-dnssec

**Names are passed on without their signatures checked.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

The machine runs the resolver for the networks it serves, and the
configuration turns its checking off: `dns.dnssec: false`. A weakening the
file writes, it is held on every machine that writes it.

## Why it is held

Without the check, the resolver passes on whatever answer reaches it first.
Anybody who can answer in the upstream resolver's place — a network on the
way, a resolver that lies, a poisoned cache — hands this machine and every
client it serves a forged address for a name, as if it were the true one: a
bank's, an update server's, the vault's provider's. With the check, an
answer for a signed name that does not carry its zone's signature is refused
before anybody sees it ([Q-151](../QUESTIONS.md#settled), the
[owner's line](../../CONTRIBUTING.md#forbidden-or-warned)).

A client that checks for itself is not protected by this machine either way;
most do not.

## What to do

Find what the checking broke — a resolver upstream that strips the
signatures, a name whose zone is signed wrongly — and fix it there, then drop
`dnssec: false`. Where that cannot be had, acknowledge the warning with that
reason in the configuration.
