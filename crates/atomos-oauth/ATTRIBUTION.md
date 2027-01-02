# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| kanidm | git+https://github.com/kanidm/kanidm | v1.12.4 | - | MPL-2.0 |

This crate, OAuth 2.0 and OpenID Connect as atomos speaks them (decision
0280 section 3), is written new from the specifications: RFC 6749, RFC
7636, RFC 7009, RFC 7662, RFC 8414, RFC 7591, RFC 7523 as RFC 10070
updates it, RFC 8628, RFC 8705, RFC 9126, RFC 9207, RFC 8252 and RFC
9700, and OpenID Connect Core, Discovery, Back-Channel Logout and
RP-Initiated Logout 1.0. **Kanidm** 1.12.4's wire types of its provider,
`proto/src/oauth2.rs` (repository <https://github.com/kanidm/kanidm>),
are named here as the checklist of the messages a provider's endpoints
carry, as decision 0280 section 2 maps it; no line of it is translated,
and the crate's types are cut by the specifications, not by it.

| Upstream file | What is followed | atomos file |
| --- | --- | --- |
| kanidm `proto/src/oauth2.rs` | the list of messages a provider reads and writes: the authorisation request and response, the token request by its grants and its response, introspection, revocation, the device authorisation, the provider's metadata and the error response | `src/authorisation.rs`, `src/token.rs`, `src/introspection.rs`, `src/revocation.rs`, `src/device.rs`, `src/provider.rs`, `src/error_response.rs` |

Where the crate departs from what a provider may take, the specifications'
floor decides (RFC 9700; decision 0280 section 6): PKCE by `S256` in every
authorisation request, the authorisation code the one response type, no
implicit and no password grant, the issuer in every authorisation
response, and a client assertion's audience the provider's issuer
identifier alone (RFC 10070 section 4) -- none of them a switch.

## Licence

This crate is Apache-2.0, as atomos's own crates are. It holds no code of
Kanidm's, so its licence binds none of it; Kanidm is named here for what
was learned from it.
