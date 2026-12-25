"""Pure-Python GF(2^8) Systematic Reed-Solomon Erasure Coding for Elephant Cold Redundancy.

Splits arbitrary payloads into k data shards + m parity shards (default RS(4, 2)) so
ANY k valid shards out of (k + m) reconstruct the exact original bytes byte-for-byte.
Zero compiled C dependencies (100% symmetric across Linux, Windows, macOS, and BSD),
with optional detection of GitHub's `reedsolo` package for ecosystem reporting.
"""
import hashlib

# Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d) — standard AES/RS GF(256)
_PRIM = 0x11D
_EXP = [0] * 512
_LOG = [0] * 256

def _init_tables():
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= _PRIM
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]

_init_tables()

# Precomputed multiplication tables: _MUL_TABLE[a][b] = a * b in GF(2^8)
_MUL_TABLE = [bytes([0] * 256)] + [
    bytes([0] + [_EXP[_LOG[a] + _LOG[b]] for b in range(1, 256)])
    for a in range(1, 256)
]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError('GF(2^8) zero has no multiplicative inverse')
    return _EXP[255 - _LOG[a]]


def _build_cauchy_parity_matrix(k: int, m: int):
    """Build an m x k Cauchy matrix over GF(2^8): every square submatrix is guaranteed invertible."""
    if k < 1 or m < 1 or k + m > 255:
        raise ValueError('RS(k, m) requires k >= 1, m >= 1, and k + m <= 255')
    # Distinct x_i = k + i (for i in 0..m-1) and y_j = j (for j in 0..k-1) -> x_i ^ y_j != 0 always
    return [[_gf_inv((k + i) ^ j) for j in range(k)] for i in range(m)]


def _invert_matrix(mat):
    """Invert an n x n matrix over GF(2^8) via Gauss-Jordan elimination."""
    n = len(mat)
    aug = [list(row) + [1 if i == j else 0 for j in range(n)] for i, row in enumerate(mat)]
    for col in range(n):
        pivot = None
        for r in range(col, n):
            if aug[r][col] != 0:
                pivot = r
                break
        if pivot is None:
            raise ValueError('singular matrix over GF(2^8)')
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
        inv_p = _gf_inv(aug[col][col])
        if inv_p != 1:
            row_c = aug[col]
            mul_p = _MUL_TABLE[inv_p]
            aug[col] = [mul_p[v] for v in row_c]
        row_c = aug[col]
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0:
                mul_f = _MUL_TABLE[factor]
                row_r = aug[r]
                aug[r] = [row_r[c] ^ mul_f[row_c[c]] for c in range(2 * n)]
    return [row[n:] for row in aug]


def _linear_combine(coeffs, shards, shard_len):
    """Compute sum_j coeffs[j] * shards[j] over GF(2^8) across shard_len bytes."""
    out = bytearray(shard_len)
    for coeff, shard in zip(coeffs, shards):
        if coeff == 0:
            continue
        if coeff == 1:
            for idx in range(shard_len):
                out[idx] ^= shard[idx]
        else:
            tbl = _MUL_TABLE[coeff]
            for idx in range(shard_len):
                out[idx] ^= tbl[shard[idx]]
    return bytes(out)


def encode(data: bytes, k: int = 4, m: int = 2):
    """Encode data into k equal-length systematic data shards + m Cauchy parity shards."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError('bytes required')
    if k < 1 or m < 1 or k + m > 255:
        raise ValueError('invalid RS parameters')
    orig_size = len(data)
    shard_len = max(1, (orig_size + k - 1) // k)
    padded = bytes(data) + b'\x00' * (shard_len * k - orig_size)
    data_shards = [padded[i * shard_len:(i + 1) * shard_len] for i in range(k)]
    parity_mat = _build_cauchy_parity_matrix(k, m)
    parity_shards = [_linear_combine(row, data_shards, shard_len) for row in parity_mat]
    return data_shards + parity_shards, shard_len, orig_size


def decode(available_shards: dict, k: int, m: int, orig_size: int) -> bytes:
    """Reconstruct exact original bytes from ANY k shards indexed in 0..(k+m-1)."""
    if len(available_shards) < k:
        raise ValueError(f'need at least {k} shards to reconstruct, got {len(available_shards)}')
    selected = sorted(available_shards.items())[:k]
    shard_len = len(selected[0][1])
    if any(len(s) != shard_len for _, s in selected):
        raise ValueError('inconsistent shard lengths')

    # Fast path: all k data shards present
    if all(idx in available_shards for idx in range(k)):
        raw = b''.join(available_shards[i] for i in range(k))
        return raw[:orig_size]

    # Build full (k + m) x k encoding matrix: [Identity_k ; Cauchy_{m x k}]
    parity_mat = _build_cauchy_parity_matrix(k, m)
    full_mat = [[1 if i == j else 0 for j in range(k)] for i in range(k)] + parity_mat
    sub_mat = [full_mat[idx] for idx, _ in selected]
    inv_mat = _invert_matrix(sub_mat)
    sub_shards = [s for _, s in selected]

    recovered = [_linear_combine(inv_mat[row_i], sub_shards, shard_len) for row_i in range(k)]
    return b''.join(recovered)[:orig_size]


def has_reedsolo() -> bool:
    try:
        import reedsolo  # noqa: F401
        return True
    except Exception:
        return False


def stripe_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
