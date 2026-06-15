"""Core firewall rule engine: rule matching and evaluation."""
import ipaddress
import threading
import itertools

_id_counter = itertools.count(1)


def _next_id():
    return next(_id_counter)


def _parse_port(value):
    """Parse a port spec: 'any', '80', or '1000-2000' -> (low, high) or None for any."""
    value = str(value).strip().lower()
    if value in ("", "any", "*"):
        return None
    if "-" in value:
        lo, hi = value.split("-", 1)
        return (int(lo), int(hi))
    port = int(value)
    return (port, port)


def _parse_network(value):
    """Parse a source spec: 'any' or an IP/CIDR -> ip_network or None for any."""
    value = str(value).strip().lower()
    if value in ("", "any", "*"):
        return None
    if "/" not in value:
        value = value + "/32"
    return ipaddress.ip_network(value, strict=False)


class Rule:
    def __init__(self, name, action, protocol="any", src="any", dst_port="any",
                 enabled=True, rule_id=None):
        self.id = rule_id if rule_id is not None else _next_id()
        self.name = name
        self.action = action.lower()  # "allow" or "deny"
        self.protocol = protocol.lower()  # "tcp", "udp", "any"
        self.src = src
        self.dst_port = dst_port
        self.enabled = bool(enabled)

        self._network = _parse_network(src)
        self._port_range = _parse_port(dst_port)

    def matches(self, protocol, src_ip, dst_port):
        if self.protocol != "any" and self.protocol != protocol.lower():
            return False
        if self._network is not None:
            try:
                if ipaddress.ip_address(src_ip) not in self._network:
                    return False
            except ValueError:
                return False
        if self._port_range is not None:
            lo, hi = self._port_range
            if not (lo <= int(dst_port) <= hi):
                return False
        return True

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "action": self.action,
            "protocol": self.protocol,
            "src": self.src,
            "dst_port": self.dst_port,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, d):
        return cls(
            name=d["name"],
            action=d["action"],
            protocol=d.get("protocol", "any"),
            src=d.get("src", "any"),
            dst_port=d.get("dst_port", "any"),
            enabled=d.get("enabled", True),
            rule_id=d.get("id"),
        )


class FirewallEngine:
    """Holds an ordered list of rules and evaluates traffic against them."""

    def __init__(self, rules=None, default_action="deny"):
        self._lock = threading.RLock()
        self.rules = rules or []
        self.default_action = default_action.lower()

    def evaluate(self, protocol, src_ip, dst_port):
        """Return (action, matched_rule_or_none)."""
        with self._lock:
            for rule in self.rules:
                if not rule.enabled:
                    continue
                if rule.matches(protocol, src_ip, dst_port):
                    return rule.action, rule
            return self.default_action, None

    def list_rules(self):
        with self._lock:
            return [r.to_dict() for r in self.rules]

    def add_rule(self, data):
        with self._lock:
            rule = Rule.from_dict({**data, "id": None})
            self.rules.append(rule)
            return rule.to_dict()

    def update_rule(self, rule_id, data):
        with self._lock:
            for i, r in enumerate(self.rules):
                if r.id == rule_id:
                    merged = r.to_dict()
                    merged.update(data)
                    merged["id"] = rule_id
                    self.rules[i] = Rule.from_dict(merged)
                    return self.rules[i].to_dict()
        return None

    def delete_rule(self, rule_id):
        with self._lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r.id != rule_id]
            return len(self.rules) != before

    def reorder(self, ordered_ids):
        with self._lock:
            by_id = {r.id: r for r in self.rules}
            new_rules = [by_id[i] for i in ordered_ids if i in by_id]
            remaining = [r for r in self.rules if r.id not in ordered_ids]
            self.rules = new_rules + remaining
            return self.list_rules()

    def set_default_action(self, action):
        with self._lock:
            self.default_action = action.lower()

    def get_default_action(self):
        with self._lock:
            return self.default_action

    def replace_rules(self, rules):
        with self._lock:
            self.rules = rules
