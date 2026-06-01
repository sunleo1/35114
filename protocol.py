"""
Mutual-authentication handshake and secure session over TCP.

Handshake flow (TLS-like):
  Client                               Server
    |                                    |
    |--- [01] ClientHello (c_nonce) ---> |
    |                                    |
    | <-- [02] ServerHello ------------- |
    |          (s_nonce + srv_cert)      |
    |                                    |
    | [verify srv_cert with CA pubkey]   |
    |                                    |
    |--- [03] ClientAuth -------------> |
    |   (cli_cert                        |
    |    + SM2_enc(pre_master)           |  pre_master encrypted with srv pubkey
    |    + SM2_sign(SM3(transcript)))    |  proves client owns private key
    |                                    |
    |          [verify cli_cert]         |
    |          [verify handshake sig]    |
    |          [decrypt pre_master]      |
    |          [derive session keys]     |
    |                                    |
    | <-- [04] ServerFinished ---------- |  SM4_enc(SM3("srv-fin" | transcript))
    |                                    |
    |--- [05] ClientFinished ----------> |  SM4_enc(SM3("cli-fin" | transcript))
    |                                    |
    |=== [06] SM4-CBC + HMAC-SM3 ======= |  application data

Session keys derived as:
    master  = SM3("master" | pre_master | c_nonce | s_nonce)
    enc_key = SM3("sm4-enc-key"  | master)[:16]
    mac_key = SM3("hmac-sm3-key" | master)
"""
import json
import secrets
import struct

from crypto_utils import (
    sm3_hash, hmac_sm3,
    sm4_encrypt, sm4_decrypt,
    sm2_sign, sm2_verify,
    sm2_encrypt, sm2_decrypt,
    derive_session_keys,
)
from certificate import verify_cert, cert_time_ok, cert_pub, cert_subject

# ------------------------------------------------------------------ #
# Message type constants
# ------------------------------------------------------------------ #
MSG_CLIENT_HELLO  = 0x01
MSG_SERVER_HELLO  = 0x02
MSG_CLIENT_AUTH   = 0x03
MSG_SERVER_FINISH = 0x04
MSG_CLIENT_FINISH = 0x05
MSG_APP_DATA      = 0x06
MSG_ALERT         = 0xFF


# ------------------------------------------------------------------ #
# Wire framing: [4B total_len][1B type][JSON bytes]
# ------------------------------------------------------------------ #

def _send(sock, msg_type: int, payload: dict) -> bytes:
    """Serialize payload, send over sock, return the JSON bytes (for transcript)."""
    body = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()
    sock.sendall(struct.pack('>IB', len(body) + 1, msg_type) + body)
    return body


def _recv(sock) -> tuple[int, dict, bytes]:
    """Receive one message. Returns (msg_type, payload_dict, raw_json_bytes)."""
    hdr = _recv_exact(sock, 5)
    total_len, msg_type = struct.unpack('>IB', hdr)
    body = _recv_exact(sock, total_len - 1)
    return msg_type, json.loads(body), body


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('Connection closed unexpectedly')
        buf.extend(chunk)
    return bytes(buf)


def _alert(sock, reason: str):
    _send(sock, MSG_ALERT, {'reason': reason})


# ------------------------------------------------------------------ #
# Secure session (post-handshake)
# ------------------------------------------------------------------ #

class SecureSession:
    """Bidirectional SM4-CBC + HMAC-SM3 channel."""

    def __init__(self, sock, enc_key: bytes, mac_key: bytes,
                 peer_subject: str):
        self._sock      = sock
        self._enc_key   = enc_key
        self._mac_key   = mac_key
        self.peer       = peer_subject

    def send(self, data: bytes):
        iv  = secrets.token_bytes(16)
        ct  = sm4_encrypt(self._enc_key, iv, data)
        mac = hmac_sm3(self._mac_key, iv + ct)
        _send(self._sock, MSG_APP_DATA, {
            'iv' : iv.hex(),
            'ct' : ct.hex(),
            'mac': mac.hex(),
        })

    def recv(self) -> bytes:
        mt, payload, _ = _recv(self._sock)
        if mt == MSG_ALERT:
            raise RuntimeError(f'Remote alert: {payload.get("reason")}')
        if mt != MSG_APP_DATA:
            raise RuntimeError(f'Expected APP_DATA, got 0x{mt:02x}')
        iv  = bytes.fromhex(payload['iv'])
        ct  = bytes.fromhex(payload['ct'])
        mac = bytes.fromhex(payload['mac'])
        if hmac_sm3(self._mac_key, iv + ct) != mac:
            raise RuntimeError('HMAC-SM3 verification failed — message tampered')
        return sm4_decrypt(self._enc_key, iv, ct)

    def close(self):
        self._sock.close()


# ------------------------------------------------------------------ #
# Handshake — server side
# ------------------------------------------------------------------ #

def server_handshake(sock,
                     srv_cert: dict,
                     srv_priv: str,
                     srv_pub: str,
                     ca_pub: str) -> SecureSession:
    """Perform server-side mutual auth handshake. Returns SecureSession."""
    transcript: list[bytes] = []

    # 1. Receive ClientHello
    mt, ch, raw = _recv(sock)
    _expect(mt, MSG_CLIENT_HELLO, 'ClientHello')
    c_nonce = bytes.fromhex(ch['nonce'])
    transcript.append(raw)

    # 2. Send ServerHello + server certificate
    s_nonce = secrets.token_bytes(32)
    sh_body = _send(sock, MSG_SERVER_HELLO, {
        'nonce'      : s_nonce.hex(),
        'certificate': srv_cert,
    })
    transcript.append(sh_body)

    # 3. Receive ClientAuth
    mt, ca_msg, raw = _recv(sock)
    _expect(mt, MSG_CLIENT_AUTH, 'ClientAuth')

    cli_cert = ca_msg['certificate']

    # Verify client certificate chain
    if not verify_cert(cli_cert, ca_pub):
        _alert(sock, 'invalid client certificate signature')
        raise RuntimeError('Client certificate signature invalid')
    if not cert_time_ok(cli_cert):
        _alert(sock, 'client certificate expired or not yet valid')
        raise RuntimeError('Client certificate not time-valid')

    cli_pub = cert_pub(cli_cert)

    # Verify client's handshake signature (proves ownership of private key)
    prev_transcript = sm3_hash(b''.join(transcript))
    if not sm2_verify(cli_pub, ca_msg['hs_sig'], prev_transcript):
        _alert(sock, 'invalid handshake signature')
        raise RuntimeError('Client handshake signature invalid')

    # Decrypt pre-master secret
    pre_master = sm2_decrypt(srv_priv, srv_pub,
                              bytes.fromhex(ca_msg['pre_master']))
    transcript.append(raw)

    enc_key, mac_key = derive_session_keys(pre_master, c_nonce, s_nonce)
    full_transcript   = sm3_hash(b''.join(transcript))

    # 4. Send ServerFinished
    sv_data = sm3_hash(b'server-finished' + full_transcript)
    iv      = secrets.token_bytes(16)
    _send(sock, MSG_SERVER_FINISH, {
        'iv'    : iv.hex(),
        'verify': sm4_encrypt(enc_key, iv, sv_data).hex(),
    })

    # 5. Receive ClientFinished
    mt, cf, _ = _recv(sock)
    _expect(mt, MSG_CLIENT_FINISH, 'ClientFinished')
    cf_iv      = bytes.fromhex(cf['iv'])
    cf_verify  = sm4_decrypt(enc_key, cf_iv, bytes.fromhex(cf['verify']))
    expected   = sm3_hash(b'client-finished' + full_transcript)
    if cf_verify != expected:
        raise RuntimeError('ClientFinished verification failed')

    return SecureSession(sock, enc_key, mac_key, cert_subject(cli_cert))


# ------------------------------------------------------------------ #
# Handshake — client side
# ------------------------------------------------------------------ #

def client_handshake(sock,
                     cli_cert: dict,
                     cli_priv: str,
                     cli_pub: str,
                     ca_pub: str) -> SecureSession:
    """Perform client-side mutual auth handshake. Returns SecureSession."""
    transcript: list[bytes] = []

    # 1. Send ClientHello
    c_nonce  = secrets.token_bytes(32)
    ch_body  = _send(sock, MSG_CLIENT_HELLO, {'nonce': c_nonce.hex()})
    transcript.append(ch_body)

    # 2. Receive ServerHello + server certificate
    mt, sh, raw = _recv(sock)
    _expect(mt, MSG_SERVER_HELLO, 'ServerHello')
    srv_cert = sh['certificate']
    s_nonce  = bytes.fromhex(sh['nonce'])
    transcript.append(raw)

    # Verify server certificate chain
    if not verify_cert(srv_cert, ca_pub):
        raise RuntimeError('Server certificate signature invalid')
    if not cert_time_ok(srv_cert):
        raise RuntimeError('Server certificate not time-valid')

    srv_pub = cert_pub(srv_cert)

    # 3. Send ClientAuth
    pre_master   = secrets.token_bytes(48)
    encrypted_pm = sm2_encrypt(srv_pub, pre_master)
    hs_sig       = sm2_sign(cli_priv, cli_pub,
                             sm3_hash(b''.join(transcript)))
    ca_body = _send(sock, MSG_CLIENT_AUTH, {
        'certificate': cli_cert,
        'pre_master' : encrypted_pm.hex(),
        'hs_sig'     : hs_sig,
    })
    transcript.append(ca_body)

    enc_key, mac_key = derive_session_keys(pre_master, c_nonce, s_nonce)
    full_transcript   = sm3_hash(b''.join(transcript))

    # 4. Receive ServerFinished
    mt, sf, _ = _recv(sock)
    _expect(mt, MSG_SERVER_FINISH, 'ServerFinished')
    sf_iv     = bytes.fromhex(sf['iv'])
    sf_verify = sm4_decrypt(enc_key, sf_iv, bytes.fromhex(sf['verify']))
    expected  = sm3_hash(b'server-finished' + full_transcript)
    if sf_verify != expected:
        raise RuntimeError('ServerFinished verification failed')

    # 5. Send ClientFinished
    cli_data = sm3_hash(b'client-finished' + full_transcript)
    iv       = secrets.token_bytes(16)
    _send(sock, MSG_CLIENT_FINISH, {
        'iv'    : iv.hex(),
        'verify': sm4_encrypt(enc_key, iv, cli_data).hex(),
    })

    return SecureSession(sock, enc_key, mac_key, cert_subject(srv_cert))


def _expect(actual: int, expected: int, name: str):
    if actual == MSG_ALERT:
        raise RuntimeError(f'Received ALERT while expecting {name}')
    if actual != expected:
        raise RuntimeError(f'Expected {name} (0x{expected:02x}), got 0x{actual:02x}')
