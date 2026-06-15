"""Simple JSON-file persistence for firewall rules and settings."""
import json
import os
import threading

from engine import Rule

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
RULES_FILE = os.path.join(DATA_DIR, "rules.json")

_lock = threading.Lock()

DEFAULT_RULES = [
    {"name": "允许本机回环", "action": "allow", "protocol": "any", "src": "127.0.0.1/32", "dst_port": "any", "enabled": True},
    {"name": "允许内网访问 Web 服务", "action": "allow", "protocol": "tcp", "src": "192.168.0.0/16", "dst_port": "80-443", "enabled": True},
    {"name": "封禁 Telnet", "action": "deny", "protocol": "tcp", "src": "any", "dst_port": "23", "enabled": True},
    {"name": "禁止单个恶意 IP", "action": "deny", "protocol": "any", "src": "10.0.0.66/32", "dst_port": "any", "enabled": True},
]

DEFAULT_SETTINGS = {
    "default_action": "deny",
    "proxy_port": 8888,
    "simulator_enabled": True,
}


def load():
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.exists(RULES_FILE):
        data = {"rules": DEFAULT_RULES, "settings": DEFAULT_SETTINGS}
        save(data)
        return data
    with _lock:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    data.setdefault("settings", DEFAULT_SETTINGS)
    return data


def save(data):
    os.makedirs(DATA_DIR, exist_ok=True)
    with _lock:
        with open(RULES_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)


def persist(engine, settings):
    data = {
        "rules": engine.list_rules(),
        "settings": settings,
    }
    save(data)


def build_engine_from_data(data):
    from engine import FirewallEngine
    rules = [Rule.from_dict(r) for r in data.get("rules", [])]
    engine = FirewallEngine(rules=rules, default_action=data.get("settings", {}).get("default_action", "deny"))
    return engine
