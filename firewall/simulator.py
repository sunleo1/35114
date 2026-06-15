"""Background traffic simulator: generates fake connection attempts so the
dashboard has continuous activity to demonstrate the rule engine even when
no real traffic hits the proxy."""
import random
import threading
import time

from eventbus import bus

PROTOCOLS = ["tcp", "udp"]

COMMON_PORTS = [22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080, 8888]

SAMPLE_SOURCES = [
    "127.0.0.1",
    "192.168.1.10",
    "192.168.50.23",
    "10.0.0.66",
    "10.0.0.5",
    "172.16.4.4",
    "203.0.113.7",
    "198.51.100.42",
    "8.8.8.8",
    "45.33.32.156",
]


class TrafficSimulator:
    def __init__(self, engine, interval=2.0):
        self.engine = engine
        self.interval = interval
        self._running = False
        self._thread = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def is_running(self):
        return self._running

    def _loop(self):
        while self._running:
            time.sleep(self.interval + random.random())
            if not self._running:
                break
            src_ip = random.choice(SAMPLE_SOURCES)
            protocol = random.choice(PROTOCOLS)
            dst_port = random.choice(COMMON_PORTS)
            src_port = random.randint(1024, 65535)

            action, rule = self.engine.evaluate(protocol, src_ip, dst_port)
            bus.publish({
                "ts": time.time(),
                "source": "simulated",
                "src_ip": src_ip,
                "src_port": src_port,
                "protocol": protocol,
                "dst_port": dst_port,
                "action": action,
                "rule": rule.name if rule else "默认策略",
            })
