"""RFC 9474 RSABSSA-SHA384-PSS-Randomized for dedicated ballot keys."""

import hashlib
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .protocol import make_private

KEY_SIZES = (3072, 4096)
EXPONENT = 65537
HASH_SIZE = 48
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=HASH_SIZE)


def canonical_hex(value: str, size: int, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != size * 2 or not re.fullmatch('[0-9a-f]+', value):
        raise ValueError(f'{field} must be {size} bytes of canonical hex')
    return bytes.fromhex(value)


def issuer_public_key(private_key: rsa.RSAPrivateKey) -> str:
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError('a dedicated RSA ballot issuer key is required')
    numbers = _public_numbers(private_key.public_key())
    return numbers.n.to_bytes(private_key.key_size // 8, 'big').hex()


def load_issuer_public_key(modulus_hex: str) -> rsa.RSAPublicKey:
    if not isinstance(modulus_hex, str) or len(modulus_hex) * 4 not in KEY_SIZES:
        raise ValueError('anonymous ballot RSA modulus must be 3072 or 4096 bits')
    modulus = int.from_bytes(canonical_hex(modulus_hex, len(modulus_hex) // 2, 'issuer modulus'), 'big')
    key = rsa.RSAPublicNumbers(EXPONENT, modulus).public_key()
    _public_numbers(key)
    return key


def _public_numbers(key: rsa.RSAPublicKey) -> rsa.RSAPublicNumbers:
    numbers = key.public_numbers()
    if key.key_size not in KEY_SIZES or numbers.e != EXPONENT or numbers.n % 2 == 0:
        raise ValueError('anonymous ballot requires an odd 3072/4096-bit RSA modulus and e=65537')
    return numbers


def _pss_encode(message: bytes, em_bits: int, salt: bytes) -> bytes:
    """RFC 8017 EMSA-PSS encoding with SHA-384 and a 48-byte salt."""
    hashed = hashlib.sha384(b'\0' * 8 + hashlib.sha384(message).digest() + salt).digest()
    em_len = (em_bits + 7) // 8
    mask_size = em_len - HASH_SIZE - 1
    data = b'\0' * (mask_size - HASH_SIZE - 1) + b'\x01' + salt
    mask = b''.join(
        hashlib.sha384(hashed + counter.to_bytes(4, 'big')).digest()
        for counter in range((mask_size + HASH_SIZE - 1) // HASH_SIZE)
    )
    masked = bytearray(a ^ b for a, b in zip(data, mask))
    masked[0] &= 0xFF >> (em_len * 8 - em_bits)
    return bytes(masked) + hashed + b'\xbc'


def blind_message(public_key: rsa.RSAPublicKey, prepared: bytes) -> tuple[bytes, bytes]:
    numbers = _public_numbers(public_key)
    size = public_key.key_size // 8
    representative = int.from_bytes(_pss_encode(prepared, public_key.key_size - 1, secrets.token_bytes(HASH_SIZE)), 'big')
    if math.gcd(representative, numbers.n) != 1:
        raise ValueError('invalid RSA message representative')
    factor = secrets.randbelow(numbers.n - 1) + 1
    inverse = pow(factor, -1, numbers.n)
    blinded = (representative * pow(factor, numbers.e, numbers.n)) % numbers.n
    return blinded.to_bytes(size, 'big'), inverse.to_bytes(size, 'big')


def require_issuer_backend() -> str:
    executable = shutil.which('openssl')
    if executable is None:
        raise ValueError('ballot credential issuance requires the OpenSSL pkeyutl executable')
    return str(Path(executable).resolve())


def sign_blinded(private_key: rsa.RSAPrivateKey, blinded: bytes) -> bytes:
    """Use OpenSSL for the RSA private operation and verify its output before release."""
    public_key = private_key.public_key()
    numbers = _public_numbers(public_key)
    size = public_key.key_size // 8
    representative = int.from_bytes(blinded, 'big')
    if len(blinded) != size or not 0 < representative < numbers.n or math.gcd(representative, numbers.n) != 1:
        raise ValueError('invalid blinded ballot credential')
    executable = require_issuer_backend()
    pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    command = [executable, 'pkeyutl', '-decrypt', '-pkeyopt', 'rsa_padding_mode:none']
    try:
        with tempfile.TemporaryDirectory(prefix='ziokt-blind-') as directory:
            if os.name == 'posix' and Path('/dev/stdin').exists():
                # The private key travels in a pipe. The blinded representative is public data.
                path = Path(directory) / 'blinded'
                path.write_bytes(blinded)
                args = ['-inkey', '/dev/stdin', '-in', str(path)]
                result = subprocess.run(command + args, input=pem, capture_output=True, timeout=10, check=True)
            else:
                path = Path(directory) / 'issuer.pem'
                path.touch(mode=0o600, exist_ok=False)
                make_private(path)
                path.write_bytes(pem)
                result = subprocess.run(
                    command + ['-inkey', str(path)], input=blinded, capture_output=True, timeout=10, check=True,
                )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError('anonymous ballot blind signing failed') from exc
    signature = result.stdout
    signed = int.from_bytes(signature, 'big')
    if len(signature) != size or signed >= numbers.n or pow(signed, numbers.e, numbers.n) != representative:
        raise ValueError('anonymous ballot blind signing failed verification')
    return signature


def verify_signature(public_key: rsa.RSAPublicKey, prepared: bytes, signature: bytes) -> None:
    try:
        public_key.verify(signature, prepared, PSS, hashes.SHA384())
    except InvalidSignature as exc:
        raise ValueError('invalid anonymous ballot credential signature') from exc


def finalize_signature(
    public_key: rsa.RSAPublicKey, prepared: bytes, blinded_signature: bytes, inverse: bytes,
) -> bytes:
    size = public_key.key_size // 8
    modulus = _public_numbers(public_key).n
    signed = int.from_bytes(blinded_signature, 'big')
    unblinder = int.from_bytes(inverse, 'big')
    if len(blinded_signature) != size or len(inverse) != size or not 0 < signed < modulus or not 0 < unblinder < modulus:
        raise ValueError('invalid blind signature response or client state')
    signature = (signed * unblinder % modulus).to_bytes(size, 'big')
    verify_signature(public_key, prepared, signature)
    return signature
