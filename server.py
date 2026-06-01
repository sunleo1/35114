#!/usr/bin/env python3
"""
Secure server — SM2/SM3/SM4 mutual CA authentication.

Usage:
    python3 server.py [host] [port]

Defaults: 127.0.0.1:9443

Run ca_tool.py first to generate certs/.
"""
import json
import socket
import sys
import threading

from protocol import server_handshake, SecureSession


def _load(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def _handle(conn: socket.socket, addr, srv_cert, srv_priv, srv_pub, ca_pub):
    peer = str(addr)
    print(f'[{peer}] Connected')
    try:
        session: SecureSession = server_handshake(
            conn, srv_cert, srv_priv, srv_pub, ca_pub)
        print(f'[{peer}] Handshake OK  peer="{session.peer}"')

        while True:
            data = session.recv()
            text = data.decode('utf-8')
            print(f'[{peer}] >> {text}')

            if text.strip().lower() == 'bye':
                session.send(b'Goodbye.')
                break

            reply = f'[echo] {text}'
            session.send(reply.encode('utf-8'))
            print(f'[{peer}] << {reply}')

    except ConnectionError:
        pass
    except Exception as exc:
        print(f'[{peer}] ERROR: {exc}')
    finally:
        conn.close()
        print(f'[{peer}] Disconnected')


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 9443

    key      = _load('certs/server.key.json')
    cert     = _load('certs/server.cert.json')
    ca_cert  = _load('certs/ca.cert.json')
    ca_pub   = ca_cert['tbs']['public_key']
    srv_priv = key['private_key']
    srv_pub  = key['public_key']

    print(f'Server certificate: {cert["tbs"]["subject"]}')
    print(f'CA:                 {ca_cert["tbs"]["subject"]}')

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(8)
        print(f'Listening on {host}:{port}  (Ctrl-C to stop)\n')

        while True:
            conn, addr = srv.accept()
            t = threading.Thread(
                target=_handle,
                args=(conn, addr, cert, srv_priv, srv_pub, ca_pub),
                daemon=True,
            )
            t.start()


if __name__ == '__main__':
    main()
