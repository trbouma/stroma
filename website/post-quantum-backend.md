# Optional Post Quantum Backend

Stroma offers experimental ML-DSA-44/65/87 signatures and ML-KEM-768 key establishment
through `stroma.pq`. This is a primitive adapter, not the proposed HPKE envelope
or a production security certification. Existing Nostr features are unchanged.

## Installation

The distribution is `stroma-nostr`; the Python import is `stroma`.

```sh
pip install stroma-nostr
pip install 'stroma-nostr[pq]'
```

For repository versions, replace `COMMIT_SHA` with a full reviewed commit:

```sh
pip install 'stroma-nostr @ git+https://github.com/trbouma/stroma.git@COMMIT_SHA'
pip install 'stroma-nostr[pq] @ git+https://github.com/trbouma/stroma.git@COMMIT_SHA'
```

The default install has no PQ dependency. The extra pins `liboqs-python` to
**0.16.0.2**, also used for compatibility testing. Provision native **liboqs 0.16.0**
separately with ML-DSA-44 and ML-KEM-768 enabled. Keep other applications' native
installations separate unless their compatibility has been checked.

The adapter checks the extra's package version but deliberately does **not** import
`oqs`: upstream's loader can install native code on import. Stroma instead binds
only the required C functions using `ctypes` and an absolute library path. There
is no automatic search, download, build, algorithm fallback or global loader patch.
This narrow binding is part of the code requiring independent review.

Importing `stroma` or `stroma.pq` never loads liboqs. Construction raises
`PQBackendUnavailable` for absent/mismatched dependencies, unloadable libraries or
missing algorithm symbols. Only use operator-controlled paths: loading native
code executes it before its version can be checked.

## Primitive API

```python
from stroma.pq import PQBackend

pq = PQBackend('/absolute/path/to/liboqs.dylib')  # .so or .dll on other platforms
signing = pq.generate_signing_keypair()
signature = pq.sign(b'example', signing.secret_key, context=b'my-app-v1')
assert pq.verify(b'example', signature, signing.public_key, context=b'my-app-v1')

recipient = pq.generate_kem_keypair()
encapsulation, sender_secret = pq.encapsulate(recipient.public_key)
recipient_secret = pq.decapsulate(encapsulation, recipient.secret_key)
assert sender_secret == recipient_secret
```

Signing uses randomized ordinary ML-DSA, not prehash mode. Context is mandatory
as a keyword, may be empty, and is limited to 255 bytes. Messages are limited to
1 MiB at this primitive layer. Inputs must be `bytes` with exact fixed key,
signature and encapsulation lengths. Malformed inputs raise `TypeError` or
`ValueError`; invalid signatures return `False`; native failures raise
`PQOperationError`. The default signing scheme remains ML-DSA-44. Select another
explicitly with `PQBackend(path, algorithm="ML-DSA-87")` or
`pq.for_algorithm("ML-DSA-65")`; missing native symbols fail without fallback.
Build additional schemes with
`OQS_MINIMAL_BUILD=SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87;KEM_ml_kem_768`.

## Signed event algorithm selection

`stroma.event_algorithms.select_algorithm(pubkey, tags)` implements the NIP-PQ
draft rule shared by PQRelay and Spurline. With no `alg` tag, only exact 32-byte
Schnorr and 1,312-byte ML-DSA-44 public keys are inferred. A present tag must be
exactly `["alg", name]`, occur once, and name `schnorr`, `ML-DSA-44`,
`ML-DSA-65`, or `ML-DSA-87`. Its key/signature sizes must match. No fallback is
allowed for unknown, malformed, duplicate or mismatched declarations.

`validate_signature_shape(pubkey, sig, tags)` additionally checks signature
encoding and size. These helpers do not verify cryptographic signatures or
authorize a key. Event adapters must recompute the event ID and verify the
selected signature over its raw bytes with an empty ML-DSA context. The tag
is covered by the unchanged canonical event serialization. Existing untagged
events and IDs remain valid; do not rewrite stored events to add tags.

Default `Event.sign()` and validation remain Schnorr-only. Generic PQ event
construction and verification are now public opt-in APIs, separate from the
proposed encrypted envelope. An existing application that used `alg` for
unrelated data must account for the reserved tag behavior.

## Public event API

```python
from stroma import Event, sign_pq_event, validate_signed_event
from stroma.pq import PQBackend

backend = PQBackend('/absolute/path/to/liboqs.so', algorithm='ML-DSA-44')
keys = backend.generate_signing_keypair()
record = sign_pq_event(
    {'kind': 1, 'created_at': 1796600000, 'tags': [], 'content': 'Example'},
    public_key=keys.public_key.hex(), secret_key=keys.secret_key, backend=backend,
)
algorithm = validate_signed_event(record, pq_backend=backend)
event = Event.load(record, validate=True, pq_backend=backend)
assert event is not None and event.is_valid(pq_backend=backend)
```

`sign_pq_event` returns a new dictionary and never mutates its input. Public keys
are lowercase hex, private keys are bytes, and the explicitly supplied backend
selects the signing algorithm. Untagged ML-DSA-44 remains untagged. ML-DSA-65/87
get their required tag when none is present. Existing tags are never rewritten;
conflicting or malformed declarations fail. The generated signature is verified
before return, catching mismatched public/private keys.

`validate_signed_event` checks raw fields, canonical ID, declared algorithm and
signature, returning the algorithm name or raising `EventError`. It accepts
classical events without a PQ backend. No supplied backend means PQ rejection,
never automatic library discovery. It imposes wire kind bounds (0..65535) and
nonnegative signed-64-bit timestamp bounds, but no wall-clock arrival policy.
Consumers still own input byte limits, rate limits, payload semantics and trust.

For mutable event objects, `event.sign_pq(public_key=..., secret_key=..., backend=...)`
updates the event and returns its signature. `Event.load(..., validate=True,
pq_backend=...)` validates raw input before constructor coercion and returns
`None` for invalid events. `is_valid(pq_backend=...)` returns a boolean.
Do not use unvalidated `Event.load()` constructor coercions as a substitute for
raw wire validation. Existing default `Event` behavior remains compatible.

No receipt, witness authorization, key persistence or encryption policy is
included. Spurline and PQRelay use these event APIs and retain their respective
relay policies and storage adapters. Importing the public API does not load
native PQ code or install anything.

ML-KEM implicit rejection can return a different secret for an invalid
encapsulation without raising an error. Decapsulation alone is not authentication.
Never use the raw secret directly as an encryption key: use a reviewed protocol
with KDF, authenticated encryption and sender authentication. The proposed Stroma
envelope has not yet been implemented or independently validated.

## Key handling and concurrency

Key pairs contain raw public and secret bytes. Secret fields are excluded from
their representation; callers must still prevent logging and provide secure
storage, rotation and recovery. Temporary native secret buffers are cleared, but
Python immutable byte copies cannot be reliably erased.

Calls are synchronous and serialized within the adapter. Async applications can
use `asyncio.to_thread` with their own queue limits. Do not share the process with
code that overrides liboqs's global RNG or calls global teardown during operations.
The adapter does not expose deterministic key generation or configure a test RNG.

## Installation tests

Run the ordinary suite without PQ installed. Native tests are explicitly opt-in:

```sh
STROMA_TEST_LIBOQS=/absolute/path/to/liboqs.dylib \
  python -m pytest tests/test_pq_backend.py
```

Native tests check public disposable fixtures, fresh key generation, signature
and context tampering, and KEM implicit rejection. They use no wallet keys,
relays or network services. The initial native build was tested on macOS arm64;
other platforms still need qualification. Independent cryptographic review and
full HPKE interoperability remain release gates.
