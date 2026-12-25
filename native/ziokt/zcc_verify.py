"""Optional in-process verifier for the existing, validated Ziokt/Flasher statements."""
import ctypes
from functools import lru_cache
import os
from pathlib import Path


@lru_cache(maxsize=1)
def _load(path):
    target = Path(path)
    if not target.is_absolute() or not target.is_file():
        raise ValueError("ZIOKT_ZCC_LIBRARY requires an absolute path to an installed library")
    verify = ctypes.CDLL(str(target)).ziokt_zcc_verify_mldsa_v1
    verify.argtypes = [
        ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ]
    verify.restype = ctypes.c_int
    return verify


def verify_if_configured(public, fingerprint, statement, signature):
    """Return False only when the backend has not been configured."""
    if "ZIOKT_ZCC_LIBRARY" not in os.environ:
        return False
    path = os.environ["ZIOKT_ZCC_LIBRARY"]
    pin = bytes.fromhex(fingerprint)
    if len(pin) != 32:
        raise ValueError("invalid SPKI fingerprint")
    try:
        verify = _load(path)
    except (OSError, AttributeError) as error:
        raise ValueError("configured ZCC library could not be loaded") from error
    if verify(public, len(public), pin, statement, len(statement), signature, len(signature)) != 1:
        raise ValueError("ZCC rejected the ML-DSA signature or key")
    return True
