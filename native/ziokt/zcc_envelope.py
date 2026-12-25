"""Explicitly bound ZCC application-envelope ABI for Python."""
from .capacity import capacity, RPC_BYTES, pages as capacity_pages
import ctypes
from pathlib import Path

OVERHEAD = 1154
MAX_DATA = capacity("ZCC_ENVELOPE_MAX_DATA", 65 * 1024 * 1024)
MAX_KEY = 32768
MAX_CONTEXT = 16384
CAP_HYBRID_SIGNATURE = 1
CAP_ENVELOPE = 2


class EnvelopeError(ValueError):
    """The requested ZCC operation failed."""


class ZccEnvelope:
    def __init__(self, library):
        path = Path(library)
        if not path.is_absolute():
            raise ValueError("use an absolute path to the trusted ZCC shared library")
        self._lib = ctypes.CDLL(str(path))
        self._lib.ziokt_zcc_envelope_abi.argtypes = []
        self._lib.ziokt_zcc_envelope_abi.restype = ctypes.c_uint32
        if self._lib.ziokt_zcc_envelope_abi() != 1:
            raise RuntimeError("unsupported ZCC envelope ABI")
        buf, count = ctypes.c_char_p, ctypes.c_size_t
        self._lib.ziokt_zcc_seal_v1.argtypes = [buf, count, buf, buf, count, buf, count, buf, count]
        self._lib.ziokt_zcc_open_v1.argtypes = [buf, count, buf, count, buf, count, buf, count]
        self._lib.ziokt_zcc_seal_v1.restype = ctypes.c_int
        self._lib.ziokt_zcc_open_v1.restype = ctypes.c_int

    def provider_capabilities(self):
        """Read the provider bitmask from a ZCC 0.3 or newer library."""
        try:
            probe = self._lib.ziokt_zcc_provider_capabilities
        except AttributeError as exc:
            raise EnvelopeError("provider capability probe requires ZCC 0.3 or newer") from exc
        probe.argtypes = []
        probe.restype = ctypes.c_uint32
        return probe()

    @staticmethod
    def _inputs(pem, context, payload):
        if not all(isinstance(value, bytes) for value in (pem, context, payload)):
            raise TypeError("PEM, context, and payload must be bytes")
        if not 1 <= len(pem) <= MAX_KEY or not 1 <= len(context) <= MAX_CONTEXT:
            raise EnvelopeError("PEM or context outside ZCC limits")

    def seal(self, public_pem, pin, context, payload):
        self._inputs(public_pem, context, payload)
        if not isinstance(pin, bytes) or len(pin) != 32 or len(payload) > MAX_DATA:
            raise EnvelopeError("invalid pin or payload size")
        size = len(payload) + OVERHEAD
        output = ctypes.create_string_buffer(size)
        if self._lib.ziokt_zcc_seal_v1(
            public_pem, len(public_pem), pin, context, len(context), payload, len(payload), output, size
        ) != 1:
            raise EnvelopeError("ZCC seal failed")
        return output.raw

    def open(self, private_pem, context, envelope):
        self._inputs(private_pem, context, envelope)
        if not OVERHEAD <= len(envelope) <= MAX_DATA + OVERHEAD:
            raise EnvelopeError("invalid envelope size")
        size = len(envelope) - OVERHEAD
        output = ctypes.create_string_buffer(max(1, size))
        try:
            if self._lib.ziokt_zcc_open_v1(
                private_pem, len(private_pem), context, len(context), envelope, len(envelope), output, size
            ) != 1:
                raise EnvelopeError("ZCC open failed")
            return ctypes.string_at(output, size)
        finally:
            ctypes.memset(output, 0, ctypes.sizeof(output))
