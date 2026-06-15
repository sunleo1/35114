"""A real TCP listener that enforces firewall rules on incoming connections.

Any TCP client that connects to the configured port is evaluated against
the firewall rule engine using its source IP and the listener's port as the
destination port. Connections that are denied are closed immediately;
allowed connections receive a short banner from a demo "protected service"
and are then echoed back until the client disconnects.
"""
import socket
import threading
import time

from eventbus import bus


class FirewallProxy:
    def __init__(self, engine, port=8888):
        self.engine = engine
        self.port = port
        self._server = None
        self._thread = None
        self._running = False

    def start(self):
        if self._running:
            return
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind(("0.0.0.0", self.port))
        self._server.listen(50)
        self._server.settimeout(1.0)
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._server:
            try:
                self._server.close()
            except OSError:
                pass

    def restart(self, port=None):
        self.stop()
        if self._thread:
            self._thread.join(timeout=2)
        if port is not None:
            self.port = port
        self.start()

    def _accept_loop(self):
        while self._running:
            try:
                client, addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client, addr), daemon=True).start()

    def _handle_client(self, client, addr):
        src_ip, src_port = addr
        action, rule = self.engine.evaluate("tcp", src_ip, self.port)
        bus.publish({
            "ts": time.time(),
            "source": "real",
            "src_ip": src_ip,
            "src_port": src_port,
            "protocol": "tcp",
            "dst_port": self.port,
            "action": action,
            "rule": rule.name if rule else "默认策略",
        })
        try:
            if action == "deny":
                try:
                    client.sendall(b"Connection blocked by firewall.\r\n")
                except OSError:
                    pass
                client.close()
                return
            client.sendall(b"Connection allowed by firewall. Demo echo service ready.\r\n")
            client.settimeout(30)
            while True:
                data = client.recv(4096)
                if not data:
                    break
                client.sendall(data)
        except OSError:
            pass
        finally:
            client.close()
