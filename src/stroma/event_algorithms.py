"""NIP-PQ draft signature selection. No cryptography or native loading."""
from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class SignatureAlgorithm:
    public_bytes: int
    secret_bytes: int
    signature_bytes: int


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


def select_algorithm(pubkey: str, tags: list[list[str]]) -> str:
    """An alg tag is authoritative; only untagged 32/1312-byte keys infer."""
    if (not isinstance(tags, list) or any(not isinstance(tag, list)
            or any(not isinstance(value, str) for value in tag) for tag in tags)):
        raise ValueError("tags must be arrays of strings")
    declarations = [tag for tag in tags if tag and tag[0] == "alg"]
    if declarations:
        if len(declarations) != 1 or len(declarations[0]) != 2:
            raise ValueError("exactly one two-element alg tag is required")
        algorithm = declarations[0][1]
        if algorithm not in ALGORITHMS:
            raise ValueError("unsupported signature algorithm")
    else:
        algorithm = {64: "schnorr", 2624: "ML-DSA-44"}.get(len(pubkey) if isinstance(pubkey, str) else 0)
        if algorithm is None:
            raise ValueError("unsupported untagged public key length")
    if (not isinstance(pubkey, str) or len(pubkey) != ALGORITHMS[algorithm].public_bytes * 2
            or any(c not in "0123456789abcdef" for c in pubkey)):
        raise ValueError("public key encoding or length does not match alg")
    return algorithm


def validate_signature_shape(pubkey: str, signature: str, tags: list[list[str]]) -> str:
    algorithm = select_algorithm(pubkey, tags)
    if (not isinstance(signature, str) or len(signature) != ALGORITHMS[algorithm].signature_bytes * 2
            or any(c not in "0123456789abcdef" for c in signature)):
        raise ValueError("signature encoding or length does not match alg")
    return algorithm
