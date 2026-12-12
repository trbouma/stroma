# Optional NIP-42 relay authentication

Stroma supports connection-scoped NIP-42 authentication for classical Nostr
queries and publications. It does not implement relay membership policy,
author-restricted kinds, Acorn key management or post-quantum AUTH.

## Private record queries

Supply an application-owned signer and explicitly require authentication when
an incomplete public view would be unsafe:

```python
from stroma import BasicKeySigner, RelayClient

# wallet_keys is the application's existing Keys object; never log its secret.
client = RelayClient(
    "wss://private-relay.example/",
    signer=BasicKeySigner(wallet_keys),
    require_auth=True,
    timeout=10,
)
records = await client.query({
    "kinds": [37375],
    "authors": [wallet_keys.public_key_hex()],
})
```

`require_auth=True` waits for the relay's challenge and successful AUTH
acknowledgement before sending the operation. The relay must send a challenge
without first receiving a REQ/EVENT; this matches NIP-42's requirement when a
relay advertises `auth_required=true`. Missing challenges or acknowledgements
fail within the operation deadline, never as an empty result. Stroma does not
fetch NIP-11 automatically. Applications choose this mode for protected relays.

With `signer` but without `require_auth`, Stroma sends the operation normally and
responds if challenged. Following a successful AUTH, an in-progress query is
reissued with a fresh subscription ID so a pre-authentication view is not treated
as complete. A relay that finishes a public query before offering any challenge
cannot be detected as incomplete: use required mode for confidential state.

Without a signer, public-relay behavior is retained: optional challenges are
ignored, but an explicit authentication requirement raises an error.

## Signing, retries and lifecycle

The proof is a signed kind-22242 event containing the configured relay URL and
the exact connection challenge. It travels as `AUTH`, not `EVENT`, and contains
no private key. Stroma verifies the returned proof locally. Configure a relay
URL accepted by that relay; Stroma does not guess aliases or rewrite authority.
Authenticated operations reject WebSocket redirects to another URL.

Each operation opens a fresh connection and authenticates independently. There
is no cached authentication across queries, publications, wallets or reconnects.
`probe()` and compatibility `wait_connect()` check reachability only; they do
not establish authorization for later operations. Long-lived subscriptions
remain outside the compatibility API.

One operation permits at most one AUTH proof and one operation retry. Duplicate
identical challenges do not trigger more signing; a changed challenge fails
explicitly. A new application attempt opens a fresh connection. Signing, receives
and retries share one wall-clock deadline; cancellation closes owned resources.

Publications resend the **same signed event** only after explicit
`auth-required:` rejection and successful authentication. They are not retried
after ambiguous disconnects, timeouts or ordinary denials. Stroma does not repeat
application actions such as mint swaps or payments. Applications must reconcile
ambiguous outcomes rather than blindly repeat them.

## Errors and pools

- `RelayAuthenticationError`: missing signer for a required operation, rejected
  or malformed AUTH, authentication deadline, or exhausted authentication retry.
- `RelayAuthorizationError`: the relay returned `restricted:` for the operation.
- `RelayRejectedError`: another explicit operation rejection, including CLOSED.
- `RelayError`: transport/protocol failure or operation timeout.

All are subclasses of `RelayError`. Do not turn these into “no records.”

`RelayPool`, `Client` and `ClientPool` accept `signer` and `require_auth` too.
A pool applies one signer to **every configured relay**: use separate pools for
different wallets or trust scopes. AUTH discloses the signer's public identity;
never automatically authenticate to arbitrary relay URLs from untrusted input.
The legacy `on_auth` callback is not dispatched; passing it emits a deprecation
warning. Use the explicit signer API instead.

Pool queries propagate any authentication/authorization failure even if another
relay returned an empty or successful result. Other transport failures retain
the existing best-effort merge behavior; success is not a completeness guarantee
across unavailable relays. For authoritative wallet reads use the designated home
relay. Pool publication retains its requested acknowledgement threshold: if met,
it returns accepted results; otherwise an access failure retains its typed error.
A failed pool publication may still have succeeded on some destinations.

## Consumer rollout

This is library support, **not an Acorn or Spurline rollout**. Consumers must
update their tested Stroma revision, supply the correct wallet signer throughout
their foreground and worker paths, and preserve access errors. No stored event
or encryption format changes. Test wallet loading, record lifecycle, recovery,
copying and payment reconciliation before enabling relay enforcement.

See [NIP-42](https://github.com/nostr-protocol/nips/blob/master/42.md) for protocol
messages and [the Acorn boundary](acorn-boundary.md) for component responsibilities.
