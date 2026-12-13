import pytest
from stroma import Event, Keys
from stroma.errors import EventError
from stroma.event_algorithms import ALGORITHMS, select_algorithm, validate_signature_shape, encode_event_public_key, decode_event_public_key


@pytest.mark.parametrize('name', list(ALGORITHMS))
def test_explicit_selection_and_sizes(name):
    sizes = ALGORITHMS[name]
    public, signature = 'ab' * sizes.public_bytes, 'cd' * sizes.signature_bytes
    public = encode_event_public_key(public, name)
    tags = [] if name == 'schnorr' else [['alg', name]]
    assert validate_signature_shape(public, signature, tags) == name
    assert decode_event_public_key(public, name) == bytes.fromhex('ab' * sizes.public_bytes)
    with pytest.raises(ValueError):
        validate_signature_shape(public, signature[:-2], [['alg', name]])
    if name == 'schnorr':
        assert select_algorithm(public, []) == name
    else:
        with pytest.raises(ValueError):
            select_algorithm(public, [])


@pytest.mark.parametrize('tags', [
    [['alg']], [['alg', '']], [['alg', 'unknown']], [['alg', 'Schnorr']],
    [['alg', 'schnorr', 'extra']], [['alg', 'schnorr'], ['alg', 'schnorr']],
    [['alg', 'ML-DSA-44']], [['alg', 44]], ['alg'],
])
def test_malformed_and_mismatch_never_fall_back(tags):
    with pytest.raises(ValueError):
        select_algorithm('aa' * 32, tags)


@pytest.mark.parametrize('name', [name for name in ALGORITHMS if name.startswith('SLH-DSA-') and '128' in name])
def test_marker_is_required_and_cannot_be_used_for_schnorr(name):
    raw = 'ab' * 32
    marked = encode_event_public_key(raw, name)
    assert marked == '00' + raw
    assert ALGORITHMS[name].wire_public_bytes == 33
    for key, tags in ((raw, [['alg', name]]), ('01' + raw, [['alg', name]]),
                      (marked, []), (marked, [['alg', 'schnorr']])):
        with pytest.raises(ValueError):
            select_algorithm(key, tags)


def test_ml_requires_declaration_and_schnorr_forbids_it():
    with pytest.raises(ValueError):
        select_algorithm('ab' * 1312, [])
    with pytest.raises(ValueError):
        select_algorithm('ab' * 32, [['alg', 'schnorr']])


def test_classical_signing_obeys_declaration():
    key = Keys()
    plain = Event(kind=1, content='legacy')
    plain.sign(key)
    assert plain.is_valid()
    explicit = Event(kind=1, content='explicit', tags=[['alg', 'schnorr']])
    with pytest.raises(EventError):
        explicit.sign(key)
    for tags in ([['alg', 'unknown']], [['alg', 'ML-DSA-87']], [['alg', 'schnorr'], ['alg', 'schnorr']]):
        event = Event(kind=1, content='bad', tags=tags)
        with pytest.raises(EventError):
            event.sign(key)
        # Even a cryptographically correct Schnorr signature cannot override alg.
        event.pub_key = key.public_key_hex()
        event.id = event.calculate_id()
        event.sig = key.private_key.sign_schnorr(bytes.fromhex(event.id)).hex()
        assert not event.is_valid()
    data = plain.data()
    data['tags'] = [['alg', 'schnorr']]
    assert not Event.load(data).is_valid()
