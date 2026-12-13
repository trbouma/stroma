# Optional Post Quantum Backend

Stroma offers experimental ML-DSA-44/65/87 and SLH-DSA signatures and ML-KEM-768 key establishment
through `stroma.pq`. This is a primitive adapter, not the proposed HPKE envelope
or a production security certification. Existing Nostr features are unchanged.

## Installation

For archived evidence, `RelayClient.query_unverified(filters, limit=100)`
returns untrusted dictionaries, including conflicting copies. Verify each
before use. Only for such historical checks, `validate_signed_event` accepts
`allow_historical=True` for tagged Schnorr, untagged ML-DSA-44 and tagged
unmarked SLH-DSA-128. This verifies the original bytes; ordinary queries,
signing and strict verification are unchanged.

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

Signing uses randomized ordinary ML-DSA or pure SLH-DSA, not prehash mode. Context is mandatory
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
draft rule used by event adapters. With no `alg` tag, only exact 32-byte
Schnorr wire keys are accepted. Schnorr events must not carry `alg`.
A PQ tag must be exactly `["alg", name]`, occur once, and name `ML-DSA-44`,
`ML-DSA-65`, `ML-DSA-87`, or an SLH-DSA name below. Its key/signature sizes must match. No fallback is
allowed for unknown, malformed, duplicate or mismatched declarations.

`validate_signature_shape(pubkey, sig, tags)` additionally checks signature
encoding and size. These helpers do not verify cryptographic signatures or
authorize a key. Event adapters must recompute the event ID and verify the
selected signature over its raw bytes with an empty context. The tag
is covered by the canonical event serialization. Earlier untagged ML-DSA-44,
tagged Schnorr and unmarked SLH-DSA-128 experimental events are not accepted
under this revision. Do not rewrite stored events to add tags or key markers.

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
selects the signing algorithm. All PQ profiles get their required tag when none
is present. The input public key is raw; SLH-DSA-128 gains its `00` wire marker
before event hashing. Existing tags are never rewritten;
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

## SLH-DSA event profiles

The experimental extension supports all twelve pure FIPS 205 parameter sets:
`SLH-DSA-SHA2-{128s,128f,192s,192f,256s,256f}` and
`SLH-DSA-SHAKE-{128s,128f,192s,192f,256s,256f}`. Names are case-sensitive;
for example, `SLH-DSA-SHA2-128f`. Legacy SPHINCS+ and HashSLH-DSA are not aliases.
See [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) and
[liboqs algorithm details](https://openquantumsafe.org/liboqs/algorithms/sig/slh-dsa.html).

| Parameter (SHA2 or SHAKE) | Public key bytes | Secret key bytes | Signature bytes |
| --- | ---: | ---: | ---: |
| 128s | 32 | 64 | 7,856 |
| 128f | 32 | 64 | 17,088 |
| 192s | 48 | 96 | 16,224 |
| 192f | 48 | 96 | 35,664 |
| 256s | 64 | 128 | 29,792 |
| 256f | 64 | 128 | 49,856 |

Every SLH-DSA event MUST carry exactly one `alg` tag. A 32-byte untagged public
key still selects Schnorr; signature size does not override this rule. The
unchanged canonical event ID includes the tag. Sign its raw 32 digest bytes
with pure SLH-DSA and an empty context, not the hexadecimal ID, serialized JSON,
HashSLH-DSA, or an application-selected context. Verification follows the same
profile. The size table above describes primitive keys. On the event wire all
four 128-bit SLH-DSA profiles use a 33-byte key: `00` followed by the raw 32-byte
key. Hash the marked key as part of the event, removing its marker only for
cryptographic verification. The 192/256 profiles keep their raw wire sizes.

Public `encode_event_public_key(raw_hex, algorithm)` and
`decode_event_public_key(wire_hex, algorithm)` provide strict conversions;
the decoder returns raw bytes. Key generation and primitive signing/verification
continue to use raw keys. No key material or signed historical event is migrated.

```python
backend = PQBackend('/absolute/path/to/liboqs.dylib', algorithm='SLH-DSA-SHA2-128f')
```

Use the existing `sign_pq_event` / `validate_signed_event` APIs. For native builds,
append `SIG_slh_dsa_pure_sha2_128f` to `OQS_MINIMAL_BUILD` (and the corresponding
lowercase name for each additional parameter set). Retain ML-KEM-768, required
by this primitive adapter, and ML-DSA-44 for existing consumers' default backend.
Only selected native symbols are loaded; missing schemes fail closed rather
than falling back. Existing ML-DSA-only builds continue to work for ML-DSA.

SLH-DSA is opt-in, not a replacement for existing deployed keys. Signatures
are substantially larger and signing can be slower, particularly the `s`
variants. Hex encoding doubles signature wire size. Bound relay message sizes,
queues, and concurrency; qualify performance on target hardware before enabling
high-volume witness issuance. This is experimental integration, not a claim of
independent audit, side-channel assurance, or FIPS module certification.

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
