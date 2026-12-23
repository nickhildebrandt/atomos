# passwords-below-standard

**A person's password may be shorter than the standard's fifteen
characters.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the project's file.

## What it says

The project's `passwords` block writes a `minimum_length` below 15
([decision 0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md)).
Said at the field's line, naming the minimum written, by every command
that reads a machine of the project.

## Why it is held

NIST SP 800-63B-4 asks fifteen characters of a password that is the only
factor of a login, and allows eight only where every login also asks a
second factor. Every other rule of the policy -- the list of compromised
passwords, the growing wait after failed attempts -- stays as it is; a
shorter password is still found sooner by a guesser who has the list and
the time.

## What to do

Leave the field out: fifteen characters are a few words, easier to
remember than a short password with symbols. Where every login of the
project's persons does ask a second factor, acknowledge the warning in the
project's `acknowledge` with that reason; it is said with it, as
acknowledged, at every build:

```yaml
acknowledge:
  - warning: passwords-below-standard
    digest: <the digest its refusal says>
    because: every person signs in with a security key as the second factor
```
