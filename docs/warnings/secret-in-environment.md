# secret-in-environment

**A workload's variable holds a secret's value.** · Category: security ·
Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A workload writes a variable whose source is `secret: vault:<entry>`: the
program finds the secret's value itself in that variable, where
`secret_file: vault:<entry>` would give it the path of a file under
`/run/secrets` holding it. It is raised at the first such variable, about
the workload, which the acknowledgement names as its `subject`; its facts
name each variable and the entry it holds.

## Why it is held

A file under `/run/secrets` is read by the program alone, through a mount
of the workload's one Secret whose files are mode `0440`, owned by root and
readable by the pod's group. A variable's value is inherited by every
process the program starts, is shown by `/proc/<pid>/environ` to whatever
may read it, and is written out by many programs' error pages, crash
reports and debug dumps. The file is the stronger way, and atomos takes it
wherever the program can.

The operator writes the workload's configuration and can choose the file:
a program that reads its secret from a file at a path a variable names is
given `secret_file`. A program that reads the value from its environment
alone is given `secret`, and the weakening is acknowledged once, with its
reason, rather than taken silently. In development, by contrast, atomos
does not change a program's configuration -- the developer's tools give
the variable as the program asks for it, without this finding -- because
there the program and its secrets are the developer's own and no server's.

## What to do

Read the secret from the file: write `secret_file: vault:<entry>` and let
the program read the path the variable holds. Where the program takes the
value from its environment alone, acknowledge it in the project's file with
the reason:

```yaml
acknowledge:
  - warning: secret-in-environment
    subject: shop
    digest: <the digest its refusal says>
    because: the payment library reads STRIPE_SECRET_KEY from the environment alone
```
