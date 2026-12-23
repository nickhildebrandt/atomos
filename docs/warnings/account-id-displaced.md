# account-id-displaced

**An account has another id than its name leads to.** · Category:
configuration sense · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the account as its subject.

## What it says

Two declared accounts' names lead to the same id, and the one later by name
has another ([Q-125](../QUESTIONS.md#settled)). It is said once for that
account, naming it.

## Where it is raised

Only on a machine with a pool, where the files an account owns outlive the
image. On a machine without one, nothing an account owns is kept from one
version to the next, and an id that changes leaves nothing behind: it is not
raised there.

## Why it is held

It keeps the id it was given only while the other account is declared. If that
one goes, it moves to its own -- and the files it owns on a pool belong to a
number nobody has.

## What to do

Rename one of the two accounts, or acknowledge the warning with the reason it
is fine -- the account owns nothing on the pool, say -- naming the account as
its subject:

```yaml
acknowledge:
  - warning: account-id-displaced
    subject: scanner
    digest: <the digest its refusal says>
    because: the scanner account writes nothing to the pool, only to memory
```
