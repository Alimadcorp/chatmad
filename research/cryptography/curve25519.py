import hashlib
import os
# pyright: reportImplicitRelativeImport=false
# pyright: reportConstantRedefinition=false
# pyright: reportMissingTypeArgument=false
# pyright: reportUnknownParameterType=false
# pyright: reportUnknownMemberType=false
# pyright: reportUnknownVariableType=false
# pyright: reportUnknownArgumentType=false
# pyright: reportUnnecessaryComparison=false
# pyright: reportUnreachable=false

# HI THIS WAS WRITTEN BY AI (GEMINI) FOR MY UNDERSTANDING
# -ali

# ============================================================================
# 1. Curve25519 / Ed25519 Constants
# ============================================================================
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493

# Twisted Edwards curve parameters: -x^2 + y^2 = 1 + d * x^2 * y^2
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)  # sqrt(-1) mod P

# Base point B on Ed25519
BY = (4 * pow(5, P - 2, P)) % P
BX = None  # Computed below


def recover_x(y: int, sign: int = 0) -> int:
    """Recover x coordinate from y and sign bit on Ed25519."""
    if y >= P:
        raise ValueError("Invalid y coordinate")
    # x^2 = (y^2 - 1) / (d * y^2 + 1)
    y2 = (y * y) % P
    num = (y2 - 1) % P
    den = (D * y2 + 1) % P
    x2 = (num * pow(den, P - 2, P)) % P
    if x2 == 0:
        if sign:
            raise ValueError("Invalid sign bit for x = 0")
        return 0

    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * I) % P
    if (x * x - x2) % P != 0:
        raise ValueError("Point is not on curve")

    if (x & 1) != sign:
        x = P - x
    return x


BX = recover_x(BY, 0)
# Extended coordinates: (X, Y, Z, T) where x = X/Z, y = Y/Z, x*y = T/Z
BASE_POINT = (BX, BY, 1, (BX * BY) % P)
IDENTITY = (0, 1, 1, 0)


# ============================================================================
# 2. Twisted Edwards Curve Arithmetic (Extended Coordinates)
# ============================================================================
def point_add(P1: tuple, P2: tuple) -> tuple:
    """Unified point addition on Ed25519 in extended coordinates."""
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2

    A = ((Y1 - X1) * (Y2 - X2)) % P
    B = ((Y1 + X1) * (Y2 + X2)) % P
    C = (2 * D * T1 * T2) % P
    D_val = (2 * Z1 * Z2) % P
    E = (B - A) % P
    F = (D_val - C) % P
    G = (D_val + C) % P
    H = (B + A) % P

    X3 = (E * F) % P
    Y3 = (G * H) % P
    T3 = (E * H) % P
    Z3 = (F * G) % P
    return (X3, Y3, Z3, T3)


def point_negate(Pt: tuple) -> tuple:
    """Negate a point on Ed25519: -(x, y) = (-x, y)."""
    X, Y, Z, T = Pt
    return ((-X) % P, Y, Z, (-T) % P)


def scalar_mult(k: int, Pt: tuple) -> tuple:
    """Double-and-add scalar multiplication."""
    acc = IDENTITY
    addend = Pt
    while k > 0:
        if k & 1:
            acc = point_add(acc, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return acc


def point_encode(Pt: tuple) -> bytes:
    """Encode an Ed25519 point to 32 bytes (little-endian y + sign bit of x)."""
    X, Y, Z, _ = Pt
    z_inv = pow(Z, P - 2, P)
    x = (X * z_inv) % P
    y = (Y * z_inv) % P
    encoded = bytearray(y.to_bytes(32, "little"))
    encoded[31] |= (x & 1) << 7
    return bytes(encoded)


def point_decode(data: bytes) -> tuple:
    """Decode 32 bytes into an extended Ed25519 point."""
    if len(data) != 32:
        raise ValueError("Encoded point must be 32 bytes")
    y_bytes = bytearray(data)
    sign = (y_bytes[31] >> 7) & 1
    y_bytes[31] &= 0x7F
    y = int.from_bytes(y_bytes, "little")
    x = recover_x(y, sign)
    return (x, y, 1, (x * y) % P)


def point_equal(P1: tuple, P2: tuple) -> bool:
    """Check equality of two points in projective/extended coordinates."""
    X1, Y1, Z1, _ = P1
    X2, Y2, Z2, _ = P2
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


# ============================================================================
# 3. X25519 & Birational Mapping (Montgomery <-> Edwards)
# ============================================================================
def clamp_scalar(k_bytes: bytes) -> int:
    """Clamp a 32-byte private key per RFC 7748."""
    k = bytearray(k_bytes)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519_public_key(private_key: bytes) -> bytes:
    """Derive 32-byte Curve25519 (Montgomery u) public key from private key."""
    k = clamp_scalar(private_key)
    # Compute k * B on Edwards, then map y -> u = (1 + y) / (1 - y)
    Pt = scalar_mult(k, BASE_POINT)
    _, Y, Z, _ = Pt
    u = ((Z + Y) * pow(Z - Y, P - 2, P)) % P
    return u.to_bytes(32, "little")


def montgomery_u_to_edwards(u_bytes: bytes) -> tuple:
    """
    Convert a Curve25519 Montgomery u-coordinate to an Ed25519 point
    with the sign bit of x forced to 0 (per XEdDSA spec).
    """
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    # y = (u - 1) / (u + 1) mod P
    y = ((u - 1) * pow(u + 1, P - 2, P)) % P
    x = recover_x(y, sign=0)
    return (x, y, 1, (x * y) % P)


# ============================================================================
# 4. XEdDSA Signing and Verification (Signal Specification)
# ============================================================================
def hash_i(i: int, data: bytes) -> bytes:
    """
    Domain-separated SHA-512 hash defined in XEdDSA:
    prefix = 32 bytes where first 31 bytes are 0xFF and last byte is (0xFF - i)
    """
    prefix = b"\xff" * 31 + bytes([0xFF - i])
    return hashlib.sha512(prefix + data).digest()


def calculate_key_pair(k_bytes: bytes) -> tuple[bytes, int]:
    """
    Convert a Curve25519 private key k into an Ed25519 public key A (encoded)
    and adjusted private scalar a such that A = a * B and sign_bit(A) == 0.
    """
    k = clamp_scalar(k_bytes)
    E = scalar_mult(k, BASE_POINT)
    A_bytes = point_encode(E)

    # Check the sign bit (MSB of byte 31). If 1, negate the scalar mod L.
    if (A_bytes[31] >> 7) & 1:
        a = (-k) % L
        A_neg = point_negate(E)
        A_bytes = point_encode(A_neg)
    else:
        a = k % L

    return A_bytes, a


def xeddsa_sign(private_key: bytes, message: bytes, random_bytes: bytes | None = None) -> bytes:
    """
    Sign a message using a 32-byte Curve25519 private key.
    Returns a 64-byte signature (R || s).
    """
    if len(private_key) != 32:
        raise ValueError("Private key must be 32 bytes")
    if random_bytes is None:
        random_bytes = os.urandom(64)
    if len(random_bytes) != 64:
        raise ValueError("Random padding Z must be 64 bytes")

    A_bytes, a = calculate_key_pair(private_key)
    a_bytes = a.to_bytes(32, "little")

    # Deterministic + randomized nonce r = hash_1(a || M || Z) mod L
    r_hash = hash_i(1, a_bytes + message + random_bytes)
    r = int.from_bytes(r_hash, "little") % L

    # R = r * B
    R_point = scalar_mult(r, BASE_POINT)
    R_bytes = point_encode(R_point)

    # h = hash(R || A || M) mod L
    h_hash = hashlib.sha512(R_bytes + A_bytes + message).digest()
    h = int.from_bytes(h_hash, "little") % L

    # s = (r + h * a) mod L
    s = (r + h * a) % L
    s_bytes = s.to_bytes(32, "little")

    return R_bytes + s_bytes


def xeddsa_verify(public_key_u: bytes, message: bytes, signature: bytes) -> bool:
    """
    Verify a 64-byte XEdDSA signature against a 32-byte Curve25519 public key (u).
    """
    if len(public_key_u) != 32 or len(signature) != 64:
        return False

    u = int.from_bytes(public_key_u, "little") & ((1 << 255) - 1)
    if u >= P:
        return False

    try:
        # Map Montgomery public key u to Edwards point A (with sign bit = 0)
        A_point = montgomery_u_to_edwards(public_key_u)
        A_bytes = point_encode(A_point)

        R_bytes = signature[:32]
        s_bytes = signature[32:]

        R_point = point_decode(R_bytes)
        s = int.from_bytes(s_bytes, "little")
        if s >= L:
            return False

        # h = hash(R || A || M) mod L
        h_hash = hashlib.sha512(R_bytes + A_bytes + message).digest()
        h = int.from_bytes(h_hash, "little") % L

        # Verify: s * B == R + h * A
        lhs = scalar_mult(s, BASE_POINT)
        rhs = point_add(R_point, scalar_mult(h, A_point))

        return point_equal(lhs, rhs)
    except ValueError:
        return False


# ============================================================================
# 5. Example Usage & Self-Test
# ============================================================================
if __name__ == "__main__":
    # 1. Generate a standard X25519 key pair
    priv_key = os.urandom(32)
    pub_key_u = x25519_public_key(priv_key)

    msg = b"Hello XEdDSA! Signing with an X25519 key pair."

    # 2. Sign with the X25519 private key
    sig = xeddsa_sign(priv_key, msg)

    # 3. Verify using ONLY the X25519 Montgomery public key (u)
    is_valid = xeddsa_verify(pub_key_u, msg, sig)
    is_tampered_valid = xeddsa_verify(pub_key_u, msg + b"!", sig)

    print(f"X25519 Public Key (u): {pub_key_u.hex()}")
    print(f"Signature (64 bytes):  {sig.hex()}")
    print(f"Valid signature:       {is_valid}")
    print(f"Tampered message:      {is_tampered_valid}")
