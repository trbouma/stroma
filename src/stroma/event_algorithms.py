"""NIP-PQ draft signature selection. No cryptography or native loading."""
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class SignatureAlgorithm:
    public_bytes: int
    secret_bytes: int
    signature_bytes: int

    @property
    def wire_public_bytes(self):
        return 33 if self.public_bytes == 32 and self.signature_bytes != 64 else self.public_bytes


ALGORITHMS = MappingProxyType({
    "schnorr": SignatureAlgorithm(32, 32, 64),
    "ML-DSA-44": SignatureAlgorithm(1312, 2560, 2420),
    "ML-DSA-65": SignatureAlgorithm(1952, 4032, 3309),
    "ML-DSA-87": SignatureAlgorithm(2592, 4896, 4627),
    **{f"SLH-DSA-{hash_name}-{parameter}": SignatureAlgorithm(public, public * 2, signature)
       for hash_name in ("SHA2", "SHAKE")
       for parameter, public, signature in (
           ("128s", 32, 7856), ("128f", 32, 17088),
           ("192s", 48, 16224), ("192f", 48, 35664),
           ("256s", 64, 29792), ("256f", 64, 49856))},
})


def encode_event_public_key(public_key: str, algorithm: str) -> str:
    """Encode a raw cryptographic key as a NIP-PQ wire key (lowercase hex)."""
    profile = ALGORITHMS[algorithm]
    if (not isinstance(public_key, str) or len(public_key) != profile.public_bytes * 2
            or any(c not in '0123456789abcdef' for c in public_key)):
        raise ValueError('invalid raw public key')
    return '00' + public_key if profile.wire_public_bytes != profile.public_bytes else public_key


def decode_event_public_key(public_key: str, algorithm: str) -> bytes:
    """Validate the wire encoding and return the raw verification key."""
    profile = ALGORITHMS[algorithm]
    if (not isinstance(public_key, str) or len(public_key) != profile.wire_public_bytes * 2
            or any(c not in '0123456789abcdef' for c in public_key)):
        raise ValueError('invalid wire public key')
    if profile.wire_public_bytes != profile.public_bytes:
        if not public_key.startswith('00'):
            raise ValueError('SLH-DSA-128 wire key requires the 00 marker')
        public_key = public_key[2:]
    return bytes.fromhex(public_key)


def select_algorithm(pubkey: str, tags: list[list[str]]) -> str:
    """32-byte wire keys are Schnorr; PQ keys require a signed declaration."""
    if (not isinstance(tags, list) or any(not isinstance(tag, list)
            or any(not isinstance(value, str) for value in tag) for tag in tags)):
        raise ValueError("tags must be arrays of strings")
    declarations = [tag for tag in tags if tag and tag[0] == "alg"]
    if isinstance(pubkey, str) and len(pubkey) == 64 and declarations:
        raise ValueError('32-byte wire keys must not carry alg')
    if declarations:
        if len(declarations) != 1 or len(declarations[0]) != 2:
            raise ValueError("exactly one two-element alg tag is required")
        algorithm = declarations[0][1]
        if algorithm not in ALGORITHMS or algorithm == 'schnorr':
            raise ValueError("unsupported signature algorithm")
    else:
        algorithm = {64: "schnorr"}.get(len(pubkey) if isinstance(pubkey, str) else 0)
        if algorithm is None:
            raise ValueError("unsupported untagged public key length")
    decode_event_public_key(pubkey, algorithm)
    return algorithm


def validate_signature_shape(pubkey: str, signature: str, tags: list[list[str]]) -> str:
    algorithm = select_algorithm(pubkey, tags)
    if (not isinstance(signature, str) or len(signature) != ALGORITHMS[algorithm].signature_bytes * 2
            or any(c not in "0123456789abcdef" for c in signature)):
        raise ValueError("signature encoding or length does not match alg")
    return algorithm
