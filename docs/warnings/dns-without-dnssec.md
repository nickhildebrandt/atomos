# dns-without-dnssec

**Names are passed on without their signatures checked.** · Category:
security · Acknowledgeable: Yes, with a reason, and a build error until it is — [settings
that weaken the machine](README.md#settings-that-weaken-the-machine).

## How much it weighs here

Weighed by the factors on its own path (Q-338, M3.30), never by the
machine's level: whether the machine resolves for others -- a network it serves, one -- and how it is reached: a service the internet reaches two, WireGuard alone one. Where they add up to two or more, it is a
build error until it is acknowledged; below, a warning. It says which, by
which factors -- and an acknowledgement the weighing no longer asks for is
said to be no longer needed.

## What it says

The machine runs the resolver for the networks it serves, and the
configuration turns its checking off: `dns.dnssec: false`.

## Why it warns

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
