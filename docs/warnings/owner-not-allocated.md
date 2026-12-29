# owner-not-allocated

**A program action left a file whose owner no account is.** · Category:
security · Kind: [refused](README.md#four-kinds) -- an error, never
acknowledged.

## What it says

A program the build ran for an action left a file or a directory owned by a
user or group identifier that no account or group of the image has, the
action's own among them:

```text
error[owner-not-allocated]: /opt/example/bin/example is owned by 1001:1001, an identifier no account or group of the image has, which the first account made later would own (decision 0326 point 18)
```

## Why it is refused

An identifier nobody has is the identifier of whoever is given it next: the
first account the machine makes later would own the file
(decision 0326 point 18, the study `foreignsoftware`'s D-34 and its
security review's S-15; the study's lab found an archive's files owned by
`1001:1001`). A file the action owns is root's, or an account's the
accounts' owner gives its identifier: an account the action made is lifted
as a contribution to the accounts, and its files are kept by its name.

## What to do

Have the program lay its files as root, or as an account the action makes
or the configuration declares; an archive unpacked keeps the owners its
maker had unless it is told not to (`tar --no-same-owner`).
