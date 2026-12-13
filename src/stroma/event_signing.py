"""Explicit NIP-PQ event signing/verification; no native loading or app policy."""
from copy import deepcopy
import hashlib
import json

from coincurve import PublicKeyXOnly

from .errors import EventError
from .event_algorithms import (ALGORITHMS, select_algorithm, validate_signature_shape,
                               encode_event_public_key, decode_event_public_key)


def _payload(event, *, legacy=False):
    if not isinstance(event, dict):
        raise EventError('event must be an object')
    for name, maximum in [('kind', 65535), ('created_at', 2**63 - 1)]:
        if not isinstance(event.get(name), int) or isinstance(event[name], bool) or not 0 <= event[name] <= maximum:
            raise EventError(f'invalid {name}')
    if not isinstance(event.get('content'), str):
        raise EventError('content must be a string')
    if not legacy:
        select_algorithm(event.get('pubkey'), event.get('tags'))
    return json.dumps([0, event['pubkey'], event['created_at'], event['kind'],
                       event['tags'], event['content']], ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def _backend(backend, algorithm):
    if backend is None:
        raise EventError('PQ signatures require an explicit PQ backend')
    selected = backend if backend.algorithm == algorithm else backend.for_algorithm(algorithm)
    if selected.algorithm != algorithm:
        raise EventError('PQ backend does not match event algorithm')
    return selected


def _historical_algorithm(event):
    tags, key = event.get('tags'), event.get('pubkey')
    if not isinstance(key, str) or not isinstance(tags, list) or any(
            not isinstance(tag, list) or not all(isinstance(v, str) for v in tag) for tag in tags):
        return None
    declarations = [tag for tag in tags if tag and tag[0] == 'alg']
    if not declarations and len(key) == 2624:
        return 'ML-DSA-44'
    if len(key) == 64 and len(declarations) == 1 and len(declarations[0]) == 2:
        name = declarations[0][1]
        if name in ALGORITHMS and ALGORITHMS[name].public_bytes == 32:
            return name
    return None


def validate_signed_event(event, *, pq_backend=None, allow_historical=False):
    """Verify a raw signed event and return its algorithm, or raise EventError.

    No time-of-arrival, payload meaning, trust, or relay acceptance policy is
    applied. PQ verification requires an explicitly provisioned backend.
    Historical verification permits retired encodings only for archived evidence.
    """
    try:
        historical = _historical_algorithm(event) if allow_historical and isinstance(event, dict) else None
        payload = _payload(event, legacy=bool(historical))
        if historical:
            algorithm = historical
            # Validate shape with current helpers, but hash the original signed bytes.
            wire = encode_event_public_key(event['pubkey'], algorithm)
            tags = [] if algorithm == 'schnorr' else [['alg', algorithm]]
            validate_signature_shape(wire, event.get('sig'), tags)
        else:
            algorithm = validate_signature_shape(event.get('pubkey'), event.get('sig'), event.get('tags'))
            wire = event['pubkey']
        digest = hashlib.sha256(payload).hexdigest()
        if event.get('id') != digest:
            raise EventError('id does not match serialized event')
        message, signature, public = bytes.fromhex(digest), bytes.fromhex(event['sig']), decode_event_public_key(wire, algorithm)
        if algorithm == 'schnorr':
            valid = PublicKeyXOnly(public).verify(signature, message)
        else:
            valid = _backend(pq_backend, algorithm).verify(message, signature, public, context=b'')
        if not valid:
            raise EventError('signature verification failed')
        return algorithm
    except EventError:
        raise
    except (ValueError, TypeError, KeyError, RuntimeError, AttributeError) as exc:
        raise EventError('invalid event or unavailable signature backend') from exc


def sign_pq_event(event, *, public_key, secret_key, backend):
    """Return a signed copy using backend.algorithm; inputs are never mutated.

    Input public keys are raw lowercase hex; secrets are bytes. SLH-DSA-128
    gains its wire marker. All PQ algorithms get a tag when none exists.
    Existing declarations are authoritative and never rewritten or downgraded.
    """
    try:
        algorithm = backend.algorithm
        if algorithm not in ALGORITHMS or algorithm == 'schnorr':
            raise EventError('unsupported PQ signing algorithm')
        if not isinstance(secret_key, bytes) or len(secret_key) != ALGORITHMS[algorithm].secret_bytes:
            raise EventError('secret key size does not match signing algorithm')
        if not isinstance(event, dict):
            raise EventError('event must be an object')
        data = deepcopy(event)
        data['pubkey'] = encode_event_public_key(public_key, algorithm)
        tags = data.get('tags')
        if (not isinstance(tags, list) or any(not isinstance(tag, list)
                or any(not isinstance(value, str) for value in tag) for tag in tags)):
            raise EventError('tags must be arrays of strings')
        if not any(tag and tag[0] == 'alg' for tag in tags):
            tags.append(['alg', algorithm])
        if select_algorithm(data['pubkey'], tags) != algorithm:
            raise EventError('alg tag does not match signing algorithm')
        data['id'] = hashlib.sha256(_payload(data)).hexdigest()
        data['sig'] = backend.sign(bytes.fromhex(data['id']), secret_key, context=b'').hex()
        validate_signed_event(data, pq_backend=backend)
        return data
    except EventError:
        raise
    except (ValueError, TypeError, KeyError, RuntimeError, AttributeError) as exc:
        raise EventError('invalid event or PQ signing failed') from exc
