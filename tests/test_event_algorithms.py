import pytest
from stroma import Event, Keys
from stroma.errors import EventError
from stroma.event_algorithms import ALGORITHMS, select_algorithm, validate_signature_shape


@pytest.mark.parametrize('name', list(ALGORITHMS))
def test_explicit_selection_and_sizes(name):
    sizes = ALGORITHMS[name]
    public, signature = 'ab' * sizes.public_bytes, 'cd' * sizes.signature_bytes
    assert validate_signature_shape(public, signature, [['alg', name]]) == name
    with pytest.raises(ValueError):
        validate_signature_shape(public, signature[:-2], [['alg', name]])
    if name in ('schnorr', 'ML-DSA-44'):
        assert select_algorithm(public, []) == name
    elif sizes.public_bytes == 32:
        assert select_algorithm(public, []) == 'schnorr'
        with pytest.raises(ValueError):
            validate_signature_shape(public, signature, [])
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


def test_classical_signing_obeys_declaration():
    key = Keys()
    plain = Event(kind=1, content='legacy')
    plain.sign(key)
    assert plain.is_valid()
    explicit = Event(kind=1, content='explicit', tags=[['alg', 'schnorr']])
    explicit.sign(key)
    assert explicit.is_valid()
    for tags in ([['alg', 'unknown']], [['alg', 'ML-DSA-87']], [['alg', 'schnorr'], ['alg', 'schnorr']]):
        event = Event(kind=1, content='bad', tags=tags)
        with pytest.raises(EventError):
            event.sign(key)
        # Even a cryptographically correct Schnorr signature cannot override alg.
        event.pub_key = key.public_key_hex()
        event.id = event.calculate_id()
        event.sig = key.private_key.sign_schnorr(bytes.fromhex(event.id)).hex()
        assert not event.is_valid()
    data = explicit.data()
    data['tags'] = []
    assert not Event.load(data).is_valid()
