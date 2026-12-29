# generated-secret

**A program action left a key or a secret's bytes in the tree.** ·
Category: security · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

A program the build ran for an action -- a project's command, a recipe's
tools -- left in its layer a file that every machine of the image would
share and none may: a private key in a text form keys are kept in, a
keystore (Java's JKS or JCEKS, PKCS #12, a Lucene codec's keystore), one of
OpenSSH's host keys, or the bytes of a secret the action was granted --
as they are, in base64, standard or URL-safe, or in hexadecimal. It names
the path and what it found there, never the bytes:

```text
error[generated-secret]: /etc/example/certs/http.p12 holds a keystore (PKCS #12): every machine of the image would share it (decision 0326 point 14)
error[generated-secret]: /opt/example/licence.log holds the bytes of the secret vendor-licence, in base64: a secret granted to an action never reaches its results (decision 0326 point 9)
```

## Why it is refused

A key made in the build is the same key on every machine built from the
configuration, and whoever reads one image holds it for all of them; a
granted secret that reaches the tree reaches every machine of the project
(decision 0326 points 9 and 14, the study `foreignsoftware`'s D-13 and
§4.2, where an installer's script made a CA's key, a keystore and a
password inside the build). Lifting reads every file the action left
([lifting](../build/sandbox.md#what-an-action-left-lifted)) and searches it for these forms and for
each granted secret's bytes -- a log or a cache the image drops too, for a
granted secret: the action wrote it out; what the search cannot see -- a hash of the
secret, a ciphertext, a compressed member -- is why a secret's grant taints
the action's results too (point 10).

## What to do

Make the key where it belongs: on the machine, at its first start, by the
service that uses it -- `keys: [generate]` hands a key the configuration
needs to its operator ([decision 0013](../decisions/0013-generated-key-material.md)),
and the vault holds a secret a machine is given. Where the program wrote a
secret it was given into a log or a file it keeps, change its switches so
that it does not; a secret is handed to a command as a file to read, never
to keep.
