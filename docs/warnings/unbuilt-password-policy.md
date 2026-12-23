# unbuilt-password-policy

**The project's password policy is not held on the machine yet.** ·
Category: not built yet · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding).

## What it says

The project writes a `passwords` block -- a minimum length of its own --
and nothing on this machine holds it: the field changes nothing there yet.

## Why it is held

The password policy is held where a person's password is set or judged
([decision 0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md)):
by the login daemon, for the greeter, a lock screen, the console and
polkit alike, and by every program that sets a password. No image lays the
login daemon yet, nor any way to set a person's password -- every account's
password is locked -- until the login's wiring (roadmap M22.16, with the
policy's own stacks and claims in M6.29). A minimum written and then not
held is a decision made silently unless it is said.

## What to do

Acknowledge it in the project's file, once, for every machine: nobody logs
in with a password on an atomos machine until the login's wiring is built,
and the minimum written is held from then on. Or take the `passwords`
block out, for the standard's fifteen characters.

```yaml
# atomos.project.yaml
acknowledge:
  - warning: unbuilt-password-policy
    digest: <the digest its refusal says>
    because: the minimum is held once the login daemon is in the images (M6.29)
```
