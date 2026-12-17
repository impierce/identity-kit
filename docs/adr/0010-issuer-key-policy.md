# ADR 0010: The verifier holds each Issuer to the key resolution mechanisms and trust anchors its policy allows, through a resolver that is told the Issuer

- Status: accepted
- Date: 2026-12-17

## Context

ADR 0008 made the verifier's resolvers the policy that picks a key resolution mechanism:
`KeyReference::candidates` lists every reference a token makes (a DID URL `kid`, an `x5c` chain,
a `kid` in the key set of an HTTPS `iss`, a `jwk`, a `jku`), and a validator takes the first one
its resolver handles. That choice is per verifier, not per Issuer. With both `JwksResolver` and
`X509Resolver` configured, a token with `iss: https://bank.example` is accepted when either holds:

- it is signed by a key in the key set `bank.example` publishes, or
- it carries a chain under any configured trust anchor whose leaf has the DNS name
  `bank.example`.

An Issuer that publishes only a key set can therefore be impersonated by whoever obtains a
certificate for its host name from any trust anchor the verifier configured, and the token
picks the route by carrying `x5c` or not. SD-JWT VC forbids this (Security Considerations): "A
Verifier MUST ensure that for any given Issuer, an attacker cannot influence the type of
verification process used." §3.5 also validates a chain "against a trust anchor permitted for
the Issuer according to policy", which `X509Resolver` cannot express: every anchor speaks for
every Issuer.

Until now the documentation of `X509Resolver` and ADR 0008 told such a verifier to validate
with one resolver per mechanism, which leaves the application to route tokens before it has
validated them (#175).

Three facts about the code shape the design:

- Every validator that resolves a key from a token's header goes through one function,
  `resolver::resolve_header_key(resolver, header, iss, role, now)` (`resolve_jws_key` for a
  compact JWS): `JwtValidator`, the JWT and SD-JWT credential validators (and so the
  presentation validators that use them), and `StatusListCheck`. It is the one place that sees
  the Issuer and every candidate together.
- `KeyResolver` has three ways in, none of which sees the Issuer: `resolve_key(key, role)`,
  `resolve_key_at(key, role, now)` (ADR 0008, decision 4) and
  `resolve_key_and_path_at(key, role, now)`, which also returns the issuer path of a chain
  (ADR 0014) and is the one the validators call. A `KeyReference::Jwks` carries its Issuer; an
  `X509Chain`, a `DidUrl` or a `Jwk` does not.
- Each of those methods was added for one more piece of context, and each addition had to be
  forwarded by `&T`, `Box<T>`, `Arc<T>`, `CompositeKeyResolver` and every wrapper an
  application writes.

## Decision

1. **The resolver is told the Issuer, through one provided method that takes a request.**
   `KeyResolver` gains

   ```rust
   async fn resolve_key_for(&self, request: &KeyRequest<'_>) -> Result<ResolvedKey, KeyResolutionError> {
       self.resolve_key_and_path_at(request.key, request.role, request.now).await
   }

   #[non_exhaustive]
   pub struct KeyRequest<'a> {
       pub key: &'a KeyReference,
       pub role: KeyRole,
       pub now: i64,
       pub issuer: Option<&'a str>,
   }
   ```

   `resolve_header_key` calls it with the `iss` of the token, or `None` when the token has
   none; the SD-JWT VC validator calls it for the holder key of a `cnf` claim, with no Issuer.
   It becomes the method the validators call. Existing resolvers compile and behave unchanged,
   as with `resolve_key_at`. `&T`, `Box<T>`, `Arc<T>` (the `forward_key_resolver!` macro,
   whose `clippy::missing_trait_methods` makes the omission an error) and
   `CompositeKeyResolver` forward it, the composite to each resolver it tries, with the
   Issuer.

   The request is `#[non_exhaustive]`, built with `KeyRequest::new(key, role, now)` and
   `with_issuer`, so the next thing a validator knows about a token reaches the resolvers as a
   field, not as a fourth method that every wrapper must forward. `resolve_key_and_path_at`
   keeps its signature: it is the default of the new method, and changing it would break
   whoever implements it once it is released.

2. **The policy is a trait that picks a resolver per request.**

   ```rust
   pub trait IssuerKeyPolicy: Send + Sync {
       fn resolver_for(&self, request: &KeyRequest<'_>) -> Result<&dyn KeyResolver, PolicyRefusal>;
   }

   pub struct PolicyKeyResolver<P> { .. }   // new(policy); implements KeyResolver
   ```

   `PolicyKeyResolver` implements `resolve_key_for` by asking the policy and handing the
   request to the resolver it returns, so the issuer path of an `X509Resolver` comes through.
   A refusal becomes a new `KeyResolutionError::Refused(PolicyRefusal)`. `resolve_header_key`
   moves on from it to the next candidate, as from a mechanism the verifier lacks, and reports
   it in preference to a plain `Unsupported` when no candidate resolves. A token from an
   Issuer held to its key set that carries only `x5c` is then rejected with "the key
   resolution policy refuses an `x5c` chain for `https://bank.example`, which it holds to
   others", and one that carries `x5c` beside a `kid` validates through the key set, as SD-JWT
   VC requires.

   The other three methods, which carry no Issuer, consult the policy with `None`, and so does
   a wrapper that does not forward `resolve_key_for` (one written before this ADR). The
   policy then goes by the Issuer the reference names: `IssuerPolicy` holds a key set to the
   entry of the Issuer URL it carries, a verification method to the entry of its DID, and a
   chain to the entry its certificate names (decision 5). A listed Issuer keeps its rules
   without its `iss`: an Issuer held to chains is not accepted through its key set by a
   fallback that resolves key sets. Only a key by value or a `jku`, which name no Issuer, go
   to the fallback, and are refused without one.

   The policy is a trait, like the other extension points (ADR 0006): an application writes
   its rules over its own configuration. It is synchronous: a policy reads configuration the
   application has loaded, and the resolver it returns does the fetching.

3. **The crate ships a table, `IssuerPolicy`.** A verifier states the common rules without
   implementing the trait:

   | Method | Issuer | Reference it allows |
   |---|---|---|
   | `with_key_set(issuer: Url, resolver)` | HTTPS | `KeyReference::Jwks` |
   | `with_chains(issuer: Url, resolver)` (feature `x509`) | HTTPS | `KeyReference::X509Chain` |
   | `with_did(issuer: &Did, resolver)` | DID | `KeyReference::DidUrl` |

   Any other reference for a listed Issuer is refused. An Issuer it does not list goes to
   `with_fallback(resolver)`, refused without one. The Issuers are parsed values, `Url` and
   `Did`, so a table cannot hold an entry it would never match and building it cannot fail.

   The Issuer of a token is its `iss` as written, looked up after an `iss` written as a URL
   that a URL parser would write otherwise is refused. `binds_to` reads Issuers two ways: a
   key set binds an `iss` compared as a parsed URL, so `https://Bank.example/` binds the key
   set of `https://bank.example`, while a chain binds only the form a parser writes back (ADR
   0008, decision 5). Looking up the string alone would let `https://Bank.example` miss the
   entry that holds `https://bank.example` to chains and reach a fallback that resolves key
   sets, which would bind it. So `IssuerPolicy` refuses an `iss` that a URL parser rewrites
   (case, a default port, percent-encoding), with the rule of `X509Certificate::binds`:
   `https://bank.example` and `https://bank.example/` are one Issuer. A DID is compared as
   written; DID syntax has one form.

4. **Trust anchors per Issuer are a resolver per Issuer.** The policy restricts trust anchors
   by returning, for an Issuer's chains, an `X509Resolver` built with the anchors permitted
   for that Issuer. `X509Resolver` is unchanged and keeps validating against all its anchors;
   anchors shared by several Issuers are shared by putting one resolver behind an `Arc` in
   each of their entries. The alternative, anchors scoped to Issuers inside `X509Resolver`,
   would put the policy in one mechanism's resolver when the same question (which key set,
   which DID method, which anchors) arises for every mechanism.

5. **A token without `iss` is placed by its certificate.** An SD-JWT VC or a Status List
   Token signed under a chain may have no `iss`; its Issuer is the subject of the leaf
   certificate (ADR 0008, decision 5). The policy then receives `None` and the chain.
   `IssuerPolicy` reads the leaf and finds the listed Issuers whose host it names as a
   `dNSName` (`X509Certificate::binds`, as an `iss` would bind):

   - one, held to chains: that Issuer's resolver, which still validates the chain under that
     Issuer's anchors;
   - one, not held to chains: refused, whatever the fallback, since that is the impersonation
     of the Context with the `iss` left out;
   - two or more: refused, since their anchors and mechanisms may differ and nothing but the
     certificate would choose between them;
   - none: the fallback.

   A leaf that does not parse is refused. Placing selects a resolver and nothing else: the
   credential's Issuer is still the subject of the leaf, and for an SD-JWT with several
   signatures their certificates must still have one subject along one issuer path
   (ADR 0014). A key set or a verification method in a token without an Issuer is held to
   the entry of the Issuer it names (decision 2); a key by value or a `jku` goes to the
   fallback.

6. **Holder keys are not Issuer keys.** The policy receives the `KeyRole`. `IssuerPolicy`
   resolves `KeyRole::Subject` (a presentation's holder, a key binding JWT whose `cnf` names
   a `kid`) with `with_subject_keys(resolver)`, whatever the Issuer, and refuses holder keys
   without one: the table has no resolver of its own to default to, and a policy that
   resolved holder keys with an Issuer's resolver would let an Issuer's mechanism decide a
   holder's.

7. **No policy, no change.** A verifier that does not wrap its resolver in a
   `PolicyKeyResolver` resolves keys exactly as before: the default `resolve_key_for` drops
   the Issuer. The documentation that told a verifier to configure one resolver per
   mechanism now points here.

## Alternatives

- **`resolve_issuer_key_at(issuer, key, role, now)`**, the Issuer as one more parameter, as
  the first draft of this ADR had it. It was written before `resolve_key_and_path_at`
  existed; with it, the trait would have four ways in, and the next piece of context a fifth.
- **Adding the Issuer to `resolve_key_and_path_at`.** It is the method the validators called,
  but changing it breaks every implementation once it is released.
- **The policy as a parameter of each validator** (`with_key_policy(policy)` on
  `JwtValidator`, the credential, presentation and SD-JWT validators and `StatusListCheck`),
  consulted by `resolve_header_key` for each candidate before resolving it. It needs no trait
  method, but every validator gains a builder method and a field, and a policy configured on
  one and forgotten on another leaves that path open. With the policy in the resolver, the one
  object a verifier already hands every validator carries it.
- **The Issuer in the reference**, adding it to `KeyReference::X509Chain` and `Jwk`. It
  changes a public enum that ADR 0006 made part of the extension point, and the reference
  would then claim an Issuer that nothing has checked yet.
- **Anchors scoped to Issuers in `X509Resolver`**: decision 4.

## Consequences

- `KeyResolver` gains a provided method; implementations compile unchanged. A wrapper resolver
  outside the crate that forwards `resolve_key_and_path_at` should forward `resolve_key_for`
  too, or a policy behind it sees no Issuer; the trait documentation says so.
- `KeyResolutionError` gains a variant, behind `#[non_exhaustive]`.
- `CompositeKeyResolver` forwards the Issuer. A refusal is an answer, not `Unsupported`: a
  `PolicyKeyResolver` inside a composite ends its search for what the policy refuses, and the
  resolvers after it are not asked. The documentation recommends the policy outermost.
- `linked_vp`'s check that a presentation's key belongs to the DID it is linked from reads the
  candidates itself and is not affected.
- The acceptance criteria of #175 are tests over `PolicyKeyResolver` with `JwksResolver` and
  `X509Resolver` (`tests/issuer_key_policy.rs`): an Issuer held to its key set rejects a valid
  chain for its host name and accepts its key set; the reverse; an Issuer's chains validate
  under its anchors only; a spelling of a listed `iss` that a parser rewrites is refused
  rather than reaching the fallback; a chain without `iss` is placed by its certificate; no
  policy accepts what was accepted before; and `JwtValidator`, the credential and
  presentation validators, the SD-JWT VC validator and `StatusListCheck` each apply it.
- `DESIGN.md`, `FEATURES.md`, the `X509Resolver` documentation and ADR 0008, decision 6, point
  here.
