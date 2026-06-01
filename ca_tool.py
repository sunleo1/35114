#!/usr/bin/env python3
"""
CA initialization tool.

Usage:
    python3 ca_tool.py

Generates certs/ directory containing:
    ca.key.json      CA private + public key
    ca.cert.json     Self-signed CA certificate
    server.key.json  Server key pair
    server.cert.json Server certificate signed by CA
    client.key.json  Client key pair
    client.cert.json Client certificate signed by CA
"""
import json
import os
import sys

from crypto_utils import generate_keypair
from certificate import make_ca_cert, make_cert, verify_cert

CERTS_DIR = 'certs'


def _save(name: str, data: dict):
    path = os.path.join(CERTS_DIR, name)
    with open(path, 'w') as f:
        json.dump(data, f, indent=2)
    print(f'  saved {path}')


def _load(name: str) -> dict:
    with open(os.path.join(CERTS_DIR, name)) as f:
        return json.load(f)


def main():
    if os.path.exists(CERTS_DIR) and os.listdir(CERTS_DIR):
        ans = input(f"'{CERTS_DIR}' already exists. Overwrite? [y/N] ").strip().lower()
        if ans != 'y':
            print('Aborted.')
            sys.exit(0)

    os.makedirs(CERTS_DIR, exist_ok=True)

    # ------------------------------------------------------------------ #
    # 1. CA
    # ------------------------------------------------------------------ #
    print('\n[1/3] Generating CA key pair and self-signed certificate...')
    ca_priv, ca_pub = generate_keypair()
    ca_cert = make_ca_cert('CN=TestCA,O=TestOrg', ca_priv, ca_pub)
    _save('ca.key.json',  {'private_key': ca_priv, 'public_key': ca_pub})
    _save('ca.cert.json', ca_cert)

    # ------------------------------------------------------------------ #
    # 2. Server
    # ------------------------------------------------------------------ #
    print('\n[2/3] Generating Server key pair and CA-signed certificate...')
    srv_priv, srv_pub = generate_keypair()
    srv_cert = make_cert('CN=Server,O=TestOrg', srv_pub,
                         'CN=TestCA,O=TestOrg', ca_priv, ca_pub)
    _save('server.key.json',  {'private_key': srv_priv, 'public_key': srv_pub})
    _save('server.cert.json', srv_cert)

    # ------------------------------------------------------------------ #
    # 3. Client
    # ------------------------------------------------------------------ #
    print('\n[3/3] Generating Client key pair and CA-signed certificate...')
    cli_priv, cli_pub = generate_keypair()
    cli_cert = make_cert('CN=Client,O=TestOrg', cli_pub,
                         'CN=TestCA,O=TestOrg', ca_priv, ca_pub)
    _save('client.key.json',  {'private_key': cli_priv, 'public_key': cli_pub})
    _save('client.cert.json', cli_cert)

    # ------------------------------------------------------------------ #
    # Verify all certificates
    # ------------------------------------------------------------------ #
    print('\n[Verify] Checking certificate signatures...')
    assert verify_cert(ca_cert, ca_pub),   'CA cert self-signature FAILED'
    assert verify_cert(srv_cert, ca_pub),  'Server cert signature FAILED'
    assert verify_cert(cli_cert, ca_pub),  'Client cert signature FAILED'
    print('  All certificates verified OK.')

    print('\nDone. Certificate summary:')
    for cert_name in ('ca.cert.json', 'server.cert.json', 'client.cert.json'):
        c = _load(cert_name)
        tbs = c['tbs']
        print(f'  {cert_name}: subject="{tbs["subject"]}" '
              f'serial={tbs["serial"][:12]}...')


if __name__ == '__main__':
    main()
