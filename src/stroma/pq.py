"""Experimental ML-DSA, SLH-DSA and ML-KEM primitives; no key storage.

Importing this module never imports oqs or loads a native library. Construction
requires an explicit trusted library path. The narrow C binding deliberately
bypasses liboqs-python's import-time installer and global library discovery.
"""
from __future__ import annotations

import ctypes as ct
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from threading import RLock

from .errors import StromaError
from .event_algorithms import ALGORITHMS

WRAPPER_VERSION = "0.16.0.2"
NATIVE_VERSION = "0.16.0"
MAX_MESSAGE_BYTES = 1024 * 1024
_LOCK = RLock()


class PQBackendUnavailable(StromaError, RuntimeError):
    """The explicitly requested optional backend is unavailable or incompatible."""


class PQOperationError(StromaError, RuntimeError):
    """The native backend could not complete an operation."""


@dataclass(frozen=True)
class PQKeyPair:
    """Raw public/secret bytes; callers own secure storage and key lifecycle.

    Python immutable bytes cannot be reliably zeroized. Never log secret_key.
    """

    public_key: bytes
    secret_key: bytes = field(repr=False)


def _bytes(value: bytes, name: str, length: int | None = None) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes")
    if length is not None and len(value) != length:
        raise ValueError(f"{name} must be exactly {length} bytes")
    return value


def _message_context(message: bytes, context: bytes) -> None:
    _bytes(message, "message")
    _bytes(context, "context")
    if len(message) > MAX_MESSAGE_BYTES:
        raise ValueError("message exceeds 1 MiB primitive limit")
    if len(context) > 255:
        raise ValueError("signature context exceeds 255 bytes")


class PQBackend:
    """ML-DSA, pure SLH-DSA and ML-KEM-768, using liboqs 0.16.0.

    Install stroma-nostr[pq] and provision liboqs separately. library_path must
    be an absolute path to trusted native code, never a value from a peer.
    Calls are synchronous and serialized; async callers should offload them.
    This adapter does not change liboqs's process-global RNG configuration.
    Do not share a process with software that overrides that RNG.
    """

    def __init__(self, library_path: str | Path, *, algorithm: str = "ML-DSA-44"):
        if algorithm not in ALGORITHMS or algorithm == "schnorr":
            raise ValueError("unsupported PQ signing algorithm")
        self.algorithm = algorithm
        self._sizes = ALGORITHMS[algorithm]
        self._prefix = "OQS_SIG_" + algorithm.lower().replace('-', '_')
        if algorithm.startswith('SLH-DSA-'):
            self._prefix = self._prefix.replace('slh_dsa_', 'slh_dsa_pure_', 1)
        self._backends = {}
        try:
            version = metadata.version("liboqs-python")
        except metadata.PackageNotFoundError:
            raise PQBackendUnavailable("Install stroma-nostr[pq] to enable PQ support") from None
        if version != WRAPPER_VERSION:
            raise PQBackendUnavailable(f"PQ support requires liboqs-python {WRAPPER_VERSION}")
        path = Path(library_path)
        if not path.is_absolute():
            raise PQBackendUnavailable("liboqs requires an explicit absolute library path")
        try:
            path = path.resolve(strict=True)
            with _LOCK:
                lib = ct.CDLL(str(path))
                lib.OQS_version.argtypes = []
                lib.OQS_version.restype = ct.c_char_p
                if lib.OQS_version() != NATIVE_VERSION.encode():
                    raise PQBackendUnavailable(f"PQ support requires native liboqs {NATIVE_VERSION}")
                p, n = ct.c_void_p, ct.c_size_t
                signatures = {
                    self._prefix + "_keypair": [p, p],
                    self._prefix + "_sign_with_ctx_str": [p, ct.POINTER(n), p, n, p, n, p],
                    self._prefix + "_verify_with_ctx_str": [p, n, p, n, p, n, p],
                    "OQS_KEM_ml_kem_768_keypair": [p, p],
                    "OQS_KEM_ml_kem_768_encaps": [p, p, p],
                    "OQS_KEM_ml_kem_768_decaps": [p, p, p],
                }
                for name, args in signatures.items():
                    fn = getattr(lib, name)
                    fn.argtypes, fn.restype = args, ct.c_int
                lib.OQS_init.argtypes, lib.OQS_init.restype = [], None
                lib.OQS_init()
        except (OSError, AttributeError) as exc:
            raise PQBackendUnavailable(
                f"Cannot load the requested liboqs with {algorithm} and ML-KEM-768 enabled"
            ) from exc
        self._lib = lib
        self.library_path = path

    def for_algorithm(self, algorithm: str) -> PQBackend:
        """Select only a known scheme, using the same trusted native library."""
        if algorithm == self.algorithm:
            return self
        with _LOCK:
            if algorithm not in self._backends:
                self._backends[algorithm] = PQBackend(self.library_path, algorithm=algorithm)
            return self._backends[algorithm]

    def _call(self, name: str, *args) -> None:
        if getattr(self._lib, name)(*args) != 0:
            raise PQOperationError("PQ native operation failed")

    def _keypair(self, name: str, public_size: int, secret_size: int) -> PQKeyPair:
        public, secret = ct.create_string_buffer(public_size), ct.create_string_buffer(secret_size)
        try:
            with _LOCK:
                self._call(name, public, secret)
            return PQKeyPair(public.raw, secret.raw)
        finally:
            ct.memset(secret, 0, secret_size)

    def generate_signing_keypair(self) -> PQKeyPair:
        return self._keypair(self._prefix + "_keypair", self._sizes.public_bytes, self._sizes.secret_bytes)

    def generate_kem_keypair(self) -> PQKeyPair:
        return self._keypair("OQS_KEM_ml_kem_768_keypair", 1184, 2400)

    def sign(self, message: bytes, secret_key: bytes, *, context: bytes) -> bytes:
        """Randomized pure signature scheme; explicit context, not prehash mode."""
        _message_context(message, context)
        sizes = self._sizes
        _bytes(secret_key, "secret_key", sizes.secret_bytes)
        secret = ct.create_string_buffer(secret_key, sizes.secret_bytes)
        signature, size = ct.create_string_buffer(sizes.signature_bytes), ct.c_size_t()
        try:
            with _LOCK:
                self._call(self._prefix + "_sign_with_ctx_str", signature, ct.byref(size),
                           message, len(message), context, len(context), secret)
            if size.value != sizes.signature_bytes:
                raise PQOperationError("Unexpected ML-DSA signature size")
            return signature.raw
        finally:
            ct.memset(secret, 0, sizes.secret_bytes)

    def verify(self, message: bytes, signature: bytes, public_key: bytes, *, context: bytes) -> bool:
        """Return False for invalid signatures; reject malformed inputs first."""
        _message_context(message, context)
        sizes = self._sizes
        _bytes(signature, "signature", sizes.signature_bytes)
        _bytes(public_key, "public_key", sizes.public_bytes)
        with _LOCK:
            return getattr(self._lib, self._prefix + "_verify_with_ctx_str")(
                message, len(message), signature, len(signature), context, len(context), public_key
            ) == 0

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return (encapsulation, shared_secret); apply a protocol KDF before use."""
        _bytes(public_key, "public_key", 1184)
        enc, shared = ct.create_string_buffer(1088), ct.create_string_buffer(32)
        try:
            with _LOCK:
                self._call("OQS_KEM_ml_kem_768_encaps", enc, shared, public_key)
            return enc.raw, shared.raw
        finally:
            ct.memset(shared, 0, 32)

    def decapsulate(self, encapsulation: bytes, secret_key: bytes) -> bytes:
        """Implicit rejection returns a different secret, NOT an authenticity flag.

        Callers must authenticate the enclosing protocol (e.g. AEAD plus signature).
        """
        _bytes(encapsulation, "encapsulation", 1088)
        _bytes(secret_key, "secret_key", 2400)
        secret, shared = ct.create_string_buffer(secret_key, 2400), ct.create_string_buffer(32)
        try:
            with _LOCK:
                self._call("OQS_KEM_ml_kem_768_decaps", shared, encapsulation, secret)
            return shared.raw
        finally:
            ct.memset(secret, 0, 2400)
            ct.memset(shared, 0, 32)
