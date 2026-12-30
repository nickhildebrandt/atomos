# secret-in-public-variable

**A workload's secret goes under a name its framework makes public.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A workload gives a secret -- `secret_file` or `secret` -- under a variable
whose name begins with a prefix a web framework reserves for values it
writes into the pages it serves: `VITE_` (Vite), `NEXT_PUBLIC_` (Next.js),
`REACT_APP_` (Create React App), `PUBLIC_` (SvelteKit), `NUXT_PUBLIC_`
(Nuxt) or `EXPO_PUBLIC_` (Expo). It is raised at the first such
variable, about the workload, which the acknowledgement names as its
`subject`; its facts name each such variable and the entry it holds.

## Why it is held

A framework copies a variable under such a prefix into the code it sends
every visitor's browser, where anyone reads it. A secret given under it is
published to the world at the next build of the program's pages. The one
table of prefixes is atomos's own and is shared with the development tools'
check of the same kind.

It is held at High, not only said: the C7 addendum to the brief of roadmap
M5.37 wrote that `validate` warns of it, and the coordinator ruled on
2026-12-30 to hold it as built -- a secret a framework publishes by design
is a disclosure, which a build stops before an image carries it.

## What to do

Give the secret under a name without the prefix and read it on the server
alone. Where the name is the program's and the value is meant to be public
after all -- a key a payment provider publishes for browsers -- keep it out
of the vault, or acknowledge it in the project's file with the reason:

```yaml
acknowledge:
  - warning: secret-in-public-variable
    subject: shop
    digest: <the digest its refusal says>
    because: VITE_MAPS_KEY is the map service's browser key, restricted to our domain
```
