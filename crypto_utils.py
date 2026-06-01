"""
SM2 / SM3 / SM4 cryptographic primitives.

Key format convention:
  - Private key : 64-char hex string (256-bit integer)
  - Public key  : '04' + 128-char hex string (uncompressed EC point)
  - CryptSM2 internally receives the key WITHOUT the '04' prefix.
"""
import secrets
from gmssl import sm2, sm3, sm4
from gmssl.func import bytes_to_list

# --------------------------------------------------------------------------- #
# SM2 curve parameters (GB/T 32918)
# --------------------------------------------------------------------------- #
_P  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
_A  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
_N  = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123


def _pt_add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % _P == 0:
            return None
        lam = (3 * P[0] * P[0] + _A) * pow(2 * P[1], -1, _P) % _P
    else:
        lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, _P) % _P
    x = (lam * lam - P[0] - Q[0]) % _P
    y = (lam * (P[0] - x) - P[1]) % _P
    return (x, y)


def _pt_mul(k, P):
    R, Q = None, P
    while k:
        if k & 1:
            R = _pt_add(R, Q)
        Q = _pt_add(Q, Q)
        k >>= 1
    return R


# --------------------------------------------------------------------------- #
# Key generation
# --------------------------------------------------------------------------- #

def generate_keypair() -> tuple[str, str]:
    """Return (private_key_hex, public_key_hex) for SM2.

    private_key_hex : 64 hex chars
    public_key_hex  : '04' + 128 hex chars (uncompressed)
    """
    G = (_GX, _GY)
    while True:
        d = secrets.randbelow(_N - 1) + 1
        Q = _pt_mul(d, G)
        if Q is not None:
            priv = format(d, '064x')
            pub  = '04' + format(Q[0], '064x') + format(Q[1], '064x')
            return priv, pub


# --------------------------------------------------------------------------- #
# Internal helper
# --------------------------------------------------------------------------- #

def _sm2_ctx(pub_hex: str, priv_hex: str = '') -> sm2.CryptSM2:
    """Create CryptSM2 instance, stripping '04' prefix from public key."""
    pub = pub_hex[2:] if pub_hex.startswith('04') else pub_hex
    return sm2.CryptSM2(public_key=pub, private_key=priv_hex)


# --------------------------------------------------------------------------- #
# SM3
# --------------------------------------------------------------------------- #

def sm3_hash(data: bytes) -> bytes:
    """SM3 digest, returns 32 bytes."""
    return bytes.fromhex(sm3.sm3_hash(bytes_to_list(data)))


def hmac_sm3(key: bytes, data: bytes) -> bytes:
    """HMAC-SM3, returns 32 bytes."""
    block = 64
    if len(key) > block:
        key = sm3_hash(key)
    key = key.ljust(block, b'\x00')
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return sm3_hash(opad + sm3_hash(ipad + data))


# --------------------------------------------------------------------------- #
# SM4-CBC
# --------------------------------------------------------------------------- #

def sm4_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """SM4-CBC encryption with PKCS#7 padding."""
    c = sm4.CryptSM4()
    c.set_key(key, sm4.SM4_ENCRYPT)
    return c.crypt_cbc(iv, plaintext)


def sm4_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """SM4-CBC decryption with PKCS#7 unpadding."""
    c = sm4.CryptSM4()
    c.set_key(key, sm4.SM4_DECRYPT)
    return c.crypt_cbc(iv, ciphertext)


# --------------------------------------------------------------------------- #
# SM2 sign / verify / encrypt / decrypt
# --------------------------------------------------------------------------- #

def sm2_sign(priv_hex: str, pub_hex: str, data: bytes) -> str:
    """SM2withSM3 signature. Returns hex string."""
    return _sm2_ctx(pub_hex, priv_hex).sign_with_sm3(data)


def sm2_verify(pub_hex: str, sig_hex: str, data: bytes) -> bool:
    """SM2withSM3 verification."""
    return _sm2_ctx(pub_hex).verify_with_sm3(sig_hex, data)


def sm2_encrypt(pub_hex: str, plaintext: bytes) -> bytes:
    """SM2 public-key encryption. Returns ciphertext bytes."""
    return _sm2_ctx(pub_hex).encrypt(plaintext)


def sm2_decrypt(priv_hex: str, pub_hex: str, ciphertext: bytes) -> bytes:
    """SM2 private-key decryption. Returns plaintext bytes."""
    return _sm2_ctx(pub_hex, priv_hex).decrypt(ciphertext)


# --------------------------------------------------------------------------- #
# Session key derivation
# --------------------------------------------------------------------------- #

def derive_session_keys(pre_master: bytes,
                        c_nonce: bytes,
                        s_nonce: bytes) -> tuple[bytes, bytes]:
    """Derive SM4 encryption key (16 B) and HMAC-SM3 key (32 B)."""
    seed = pre_master + c_nonce + s_nonce
    enc_key = sm3_hash(b'sm4-enc-key' + seed)[:16]
    mac_key = sm3_hash(b'hmac-sm3-key' + seed)
    return enc_key, mac_key
