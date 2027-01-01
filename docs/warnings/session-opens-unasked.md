# session-opens-unasked

**A person's desktop session opens at boot with nothing asked.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file.

## What it says

The machine's `desktop` block names a person, and the machine opens that
person's session as it starts, asking nobody who sits at it. Said once for
the machine, at the line of `desktop.users` that names the person, naming
them: the person is among the finding's facts, so that an acknowledgement
given for one person's session answers no other's.

## Why it is held

Whoever holds the machine is its person. Everything the session opens with
is open to anyone who switches the machine on: the person's files, the
sessions their browser keeps signed in, and the passwords their Secret
Service keeps, which opens with the session. A stolen laptop, or a desk in
a room others walk through, gives all of it away without a word typed.

It is raised on every machine where a session opens so, whatever else its
configuration says: weaker than the standard, which asks who sits at the
machine before it opens anyone's session, it is a finding wherever it is
(Q-338 as confirmed by Q-479). No other field of the configuration decides
it; a machine kept where only its person reaches it says so in the
acknowledgement's reason.

## What to do

Keep the machine where only its person reaches it -- a laptop with its
person, a desk in a room nobody else enters -- and acknowledge the warning
with that reason, in the machine's file; it is said with it, as
acknowledged, at every build:

```yaml
acknowledge:
  - warning: session-opens-unasked
    digest: <the digest its refusal says>
    because: the laptop stays with its one person, who locks it away when it is not with her
```

A machine whose screen is for nobody in particular writes no `desktop`: a
[kiosk](../modules/kiosk.md) shows one program under an account of its own,
which holds no person's data.
