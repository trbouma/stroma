"""Explicit NIP-PQ event signing/verification; no native loading or app policy."""
from copy import deepcopy
import hashlib
import json

from coincurve import PublicKeyXOnly

from .errors import EventError
from .event_algorithms import (ALGORITHMS, select_algorithm, validate_signature_shape,
                               encode_event_public_key, decode_event_public_key)


def _payload(event):
    if not isinstance(event, dict):
        raise EventError('event must be an object')
    for name, maximum in [('kind', 65535), ('created_at', 2**63 - 1)]:
        if not isinstance(event.get(name), int) or isinstance(event[name], bool) or not 0 <= event[name] <= maximum:
            raise EventError(f'invalid {name}')
    if not isinstance(event.get('content'), str):
        raise EventError('content must be a string')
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


def validate_signed_event(event, *, pq_backend=None):
    """Verify a raw signed event and return its algorithm, or raise EventError.

    No time-of-arrival, payload meaning, trust, or relay acceptance policy is
    applied. PQ verification requires an explicitly provisioned backend.
    """
    try:
        payload = _payload(event)
        algorithm = validate_signature_shape(event.get('pubkey'), event.get('sig'), event.get('tags'))
        digest = hashlib.sha256(payload).hexdigest()
        if event.get('id') != digest:
            raise EventError('id does not match serialized event')
        message, signature, public = bytes.fromhex(digest), bytes.fromhex(event['sig']), decode_event_public_key(event['pubkey'], algorithm)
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
