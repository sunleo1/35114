"""
JSON-based X.509-like certificate using SM2withSM3.

Certificate structure:
  {
    "tbs": {               # To-Be-Signed fields
      "version"   : 1,
      "serial"    : hex,
      "subject"   : "CN=...,O=...",
      "issuer"    : "CN=...,O=...",
      "not_before": unix_timestamp,
      "not_after" : unix_timestamp,
      "public_key": "04" + 128 hex chars,
      "is_ca"     : bool
    },
    "sig_alg"  : "SM2withSM3",
    "signature": hex       # SM2withSM3 over canonical JSON of tbs
  }
"""
import json
import secrets
import time
from crypto_utils import sm2_sign, sm2_verify


def _tbs_canonical(tbs: dict) -> bytes:
    """Deterministic JSON encoding of TBS for signing."""
    return json.dumps(tbs, sort_keys=True, separators=(',', ':')).encode()


def sign_cert(tbs: dict,
              issuer_priv: str,
              issuer_pub: str) -> dict:
    """Sign a TBS dict and return a complete certificate dict."""
    sig = sm2_sign(issuer_priv, issuer_pub, _tbs_canonical(tbs))
    return {'tbs': tbs, 'sig_alg': 'SM2withSM3', 'signature': sig}


def make_cert(subject: str,
              subject_pub: str,
              issuer: str,
              issuer_priv: str,
              issuer_pub: str,
              validity_days: int = 365,
              is_ca: bool = False) -> dict:
    """Create and sign a certificate."""
    now = int(time.time())
    tbs = {
        'version'   : 1,
        'serial'    : secrets.token_hex(16),
        'subject'   : subject,
        'issuer'    : issuer,
        'not_before': now,
        'not_after' : now + validity_days * 86400,
        'public_key': subject_pub,
        'is_ca'     : is_ca,
    }
    return sign_cert(tbs, issuer_priv, issuer_pub)


def make_ca_cert(subject: str,
                 ca_priv: str,
                 ca_pub: str,
                 validity_days: int = 3650) -> dict:
    """Create a self-signed CA certificate."""
    return make_cert(subject, ca_pub, subject,
                     ca_priv, ca_pub, validity_days, is_ca=True)


def verify_cert(cert: dict, ca_pub: str) -> bool:
    """Verify certificate signature against a CA public key."""
    return sm2_verify(ca_pub, cert['signature'], _tbs_canonical(cert['tbs']))


def cert_time_ok(cert: dict) -> bool:
    """Return True if the certificate is within its validity window."""
    now = int(time.time())
    return cert['tbs']['not_before'] <= now <= cert['tbs']['not_after']


def cert_pub(cert: dict) -> str:
    return cert['tbs']['public_key']


def cert_subject(cert: dict) -> str:
    return cert['tbs']['subject']
