# time-without-nts

**The clock is kept over plain NTP, which anybody on the path can answer.** ·
Category: security · Acknowledgeable: Yes, with a reason, and a build error until it is — [settings
that weaken the machine](README.md#settings-that-weaken-the-machine).

## What it says

The configuration names its own time servers, `time.servers`, and says they
speak plain NTP: `time.nts: false`.

## Why it warns

Plain NTP proves nothing about who answered. Anybody on the path between the
machine and its servers — a network on the way, a host on the same wire — can
answer in their place and set the clock to whatever they like. A clock set
back makes an expired or revoked certificate valid again, a clock set forward
makes every valid one expire, and a journal written under a clock somebody
moved cannot be put in order afterwards. NTS (RFC 8915) proves who answered
with TLS, and without this field every server a machine keeps time from is
asked over it ([Q-150](../QUESTIONS.md#settled), the
[owner's line](../../CONTRIBUTING.md#forbidden-or-warned)).

The claim that the clock follows a server is made all the same, without
asking how the server proved who it is.

## What to do

Ask the servers' operator for NTS — chrony, NTPsec and many appliances speak
it — and drop `nts: false`. Where that cannot be had, keep the path between
the machine and its servers one nobody else is on, and acknowledge the
warning with that reason in the configuration.
