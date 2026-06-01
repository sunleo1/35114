#!/usr/bin/env python3
"""
Secure client — SM2/SM3/SM4 mutual CA authentication.

Usage:
    python3 client.py [host] [port]

Defaults: 127.0.0.1:9443

Sends a few test messages then disconnects.  Modify _messages to suit.
"""
import json
import socket
import sys

from protocol import client_handshake, SecureSession


def _load(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


_messages = [
    'Hello, secure server!',
    '国密算法 SM2/SM3/SM4 双向认证测试',
    '这是加密传输的第三条消息',
    'bye',
]


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 9443

    key      = _load('certs/client.key.json')
    cert     = _load('certs/client.cert.json')
    ca_cert  = _load('certs/ca.cert.json')
    ca_pub   = ca_cert['tbs']['public_key']
    cli_priv = key['private_key']
    cli_pub  = key['public_key']

    print(f'Client certificate: {cert["tbs"]["subject"]}')
    print(f'Connecting to {host}:{port} ...\n')

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((host, port))

        session: SecureSession = client_handshake(
            sock, cert, cli_priv, cli_pub, ca_pub)
        print(f'Handshake OK  server="{session.peer}"\n')

        for msg in _messages:
            print(f'>> {msg}')
            session.send(msg.encode('utf-8'))
            reply = session.recv()
            print(f'<< {reply.decode("utf-8")}\n')
            if msg.strip().lower() == 'bye':
                break


if __name__ == '__main__':
    main()
