import copy
import os
import subprocess
import sys

import pytest

from stroma import Event, EventError, Keys, sign_pq_event, validate_signed_event
from stroma.event_algorithms import ALGORITHMS


@pytest.mark.parametrize('name', ['schnorr', 'ML-DSA-44', 'SLH-DSA-SHA2-128f'])
def test_historical_verification_is_explicit(name):
    backend = None
    tags = [] if name == 'ML-DSA-44' else [['alg', name]]
    if name == 'schnorr':
        keys = Keys()
        public = keys.public_key_hex()
        sign = keys.private_key.sign_schnorr
    else:
        from stroma.pq import PQBackend
        if not os.getenv('STROMA_TEST_LIBOQS'):
            pytest.skip('Native backend not configured')
        backend = PQBackend(os.environ['STROMA_TEST_LIBOQS'], algorithm=name)
        pair = backend.generate_signing_keypair()
        public = pair.public_key.hex()
        def sign(message):
            return backend.sign(message, pair.secret_key, context=b'')
    event = Event(kind=1418, tags=tags, pub_key=public, content='archive')
    event.sig = sign(bytes.fromhex(event.id)).hex()
    with pytest.raises(EventError):
        validate_signed_event(event.data(), pq_backend=backend)
    assert validate_signed_event(event.data(), pq_backend=backend, allow_historical=True) == name
    event.sig = '0' * len(event.sig)
    with pytest.raises(EventError):
        validate_signed_event(event.data(), pq_backend=backend, allow_historical=True)


def test_public_import_does_not_load_pq():
    subprocess.run([sys.executable, '-c',
        'import sys; import stroma; assert "stroma.pq" not in sys.modules; assert "oqs" not in sys.modules'], check=True)


def test_signing_requires_explicit_backend():
    with pytest.raises(EventError):
        sign_pq_event({}, public_key='', secret_key=b'', backend=None)


def test_classical_public_validation():
    event = Event(content='classical', created_at=123)
    event.sign(Keys())
    assert validate_signed_event(event.data()) == 'schnorr'
    for update in ({'kind': True}, {'created_at': False}, {'kind': 65536},
                   {'content': None}, {'id': '00' * 32}, {'tags': [['alg', 'unknown']]}):
        with pytest.raises(EventError):
            validate_signed_event(dict(event.data(), **update))


@pytest.fixture(params=[name for name in ALGORITHMS if name != 'schnorr'])
def backend(request):
    path = os.getenv('STROMA_TEST_LIBOQS')
    if not path:
        pytest.skip('Set STROMA_TEST_LIBOQS for native event tests')
    from stroma.pq import PQBackend
    return PQBackend(path, algorithm=request.param)


def test_native_pq_event_round_trip(backend):
    pair = backend.generate_signing_keypair()
    fields = dict(kind=1415, created_at=123, content='Unicode: café', tags=[['t', 'test']])
    original = copy.deepcopy(fields)
    event = sign_pq_event(fields, public_key=pair.public_key.hex(), secret_key=pair.secret_key, backend=backend)
    assert fields == original
    assert validate_signed_event(event, pq_backend=backend) == backend.algorithm
    assert validate_signed_event(event, pq_backend=backend.for_algorithm('ML-DSA-44')) == backend.algorithm
    assert Event.load(event, validate=True) is None
    loaded = Event.load(event, validate=True, pq_backend=backend)
    assert loaded.data() == event
    assert loaded.is_valid(pq_backend=backend)
    assert not loaded.is_valid()
    assert loaded.calculate_id() == event['id']
    assert event['tags'][-1] == ['alg', backend.algorithm]
    with pytest.raises(EventError):
        validate_signed_event(dict(event, tags=original['tags']), pq_backend=backend)
    if backend.algorithm.startswith('SLH-DSA-') and len(pair.public_key) == 32:
        assert event['pubkey'] == '00' + pair.public_key.hex()
        for public in (pair.public_key.hex(), '01' + pair.public_key.hex()):
            with pytest.raises(EventError):
                validate_signed_event(dict(event, pubkey=public), pq_backend=backend)
    with pytest.raises(EventError):
        validate_signed_event(event)
    for update in ({'content': 'tampered'}, {'sig': '00' * (len(event['sig']) // 2)},
                   {'tags': [['alg', 'unknown']]}, {'tags': [['alg', backend.algorithm]] * 2},
                   {'id': '00' * 32}, {'pubkey': event['pubkey'].upper()}, {'created_at': True}):
        invalid = dict(event, **update)
        with pytest.raises(EventError):
            validate_signed_event(invalid, pq_backend=backend)
        assert Event.load(invalid, validate=True, pq_backend=backend) is None
    missing_id = Event.load(event)
    missing_id.id = None
    assert not missing_id.is_valid(pq_backend=backend)
    wrapped = Event(kind=1416, created_at=123, content='API')
    wrapped.sign_pq(public_key=pair.public_key.hex(), secret_key=pair.secret_key, backend=backend)
    assert wrapped.is_valid(pq_backend=backend)


def test_explicit_tags_and_wrong_keys(backend):
    pair = backend.generate_signing_keypair()
    fields = dict(kind=1, created_at=123, content='', tags=[['alg', backend.algorithm]])
    signed = sign_pq_event(fields, public_key=pair.public_key.hex(), secret_key=pair.secret_key, backend=backend)
    assert signed['tags'] == fields['tags']
    for tags in ([['alg', 'schnorr']], [['alg']], [['alg', backend.algorithm]] * 2, [123]):
        with pytest.raises(EventError):
            sign_pq_event(dict(fields, tags=tags), public_key=pair.public_key.hex(), secret_key=pair.secret_key, backend=backend)
    wrong = backend.generate_signing_keypair()
    with pytest.raises(EventError):
        sign_pq_event(fields, public_key=wrong.public_key.hex(), secret_key=pair.secret_key, backend=backend)
    for context, message in ((b'wrong-context', bytes.fromhex(signed['id'])), (b'', signed['id'].encode())):
        bad = dict(signed, sig=backend.sign(message, pair.secret_key, context=context).hex())
        with pytest.raises(EventError):
            validate_signed_event(bad, pq_backend=backend)


def test_slh_native_symbols_are_explicit():
    from stroma.pq import PQBackend, PQBackendUnavailable
    path = os.getenv('STROMA_TEST_LEGACY_LIBOQS')
    if not path:
        pytest.skip('Set STROMA_TEST_LEGACY_LIBOQS to an ML-DSA-only build')
    backend = PQBackend(path)
    with pytest.raises(PQBackendUnavailable):
        backend.for_algorithm('SLH-DSA-SHA2-128f')
    assert backend.algorithm == 'ML-DSA-44'
