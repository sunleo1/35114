"""Flask web application for the demo firewall: REST API + SSE log stream
and a single-page management UI."""
import time

from flask import Flask, jsonify, request, Response, render_template

import storage
from eventbus import bus
from proxy import FirewallProxy
from simulator import TrafficSimulator

app = Flask(__name__)

_data = storage.load()
engine = storage.build_engine_from_data(_data)
settings = _data["settings"]

proxy = FirewallProxy(engine, port=settings.get("proxy_port", 8888))
proxy.start()

simulator = TrafficSimulator(engine)
if settings.get("simulator_enabled", True):
    simulator.start()


def _persist():
    settings["default_action"] = engine.get_default_action()
    settings["proxy_port"] = proxy.port
    settings["simulator_enabled"] = simulator.is_running()
    storage.persist(engine, settings)


@app.route("/")
def index():
    return render_template("index.html")


# ---- Rules CRUD -----------------------------------------------------------

@app.route("/api/rules", methods=["GET"])
def get_rules():
    return jsonify({
        "rules": engine.list_rules(),
        "default_action": engine.get_default_action(),
    })


@app.route("/api/rules", methods=["POST"])
def add_rule():
    data = request.get_json(force=True)
    try:
        rule = engine.add_rule(data)
    except (ValueError, KeyError) as e:
        return jsonify({"error": str(e)}), 400
    _persist()
    return jsonify(rule), 201


@app.route("/api/rules/<int:rule_id>", methods=["PUT"])
def update_rule(rule_id):
    data = request.get_json(force=True)
    try:
        rule = engine.update_rule(rule_id, data)
    except (ValueError, KeyError) as e:
        return jsonify({"error": str(e)}), 400
    if rule is None:
        return jsonify({"error": "rule not found"}), 404
    _persist()
    return jsonify(rule)


@app.route("/api/rules/<int:rule_id>", methods=["DELETE"])
def delete_rule(rule_id):
    if not engine.delete_rule(rule_id):
        return jsonify({"error": "rule not found"}), 404
    _persist()
    return jsonify({"ok": True})


@app.route("/api/rules/reorder", methods=["POST"])
def reorder_rules():
    data = request.get_json(force=True)
    ordered_ids = data.get("order", [])
    rules = engine.reorder(ordered_ids)
    _persist()
    return jsonify({"rules": rules})


# ---- Settings ---------------------------------------------------------------

@app.route("/api/settings", methods=["GET"])
def get_settings():
    return jsonify({
        "default_action": engine.get_default_action(),
        "proxy_port": proxy.port,
        "simulator_enabled": simulator.is_running(),
    })


@app.route("/api/settings", methods=["POST"])
def update_settings():
    data = request.get_json(force=True)

    if "default_action" in data:
        action = data["default_action"].lower()
        if action not in ("allow", "deny"):
            return jsonify({"error": "default_action must be 'allow' or 'deny'"}), 400
        engine.set_default_action(action)

    if "proxy_port" in data:
        try:
            port = int(data["proxy_port"])
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            return jsonify({"error": "proxy_port must be 1-65535"}), 400
        if port != proxy.port:
            proxy.restart(port=port)

    if "simulator_enabled" in data:
        if data["simulator_enabled"]:
            simulator.start()
        else:
            simulator.stop()

    _persist()
    return jsonify({
        "default_action": engine.get_default_action(),
        "proxy_port": proxy.port,
        "simulator_enabled": simulator.is_running(),
    })


# ---- Logs / stats / streaming ----------------------------------------------

@app.route("/api/logs")
def get_logs():
    limit = request.args.get("limit", 100, type=int)
    return jsonify({"logs": bus.recent(limit), "stats": bus.get_stats()})


@app.route("/api/stats")
def get_stats():
    return jsonify(bus.get_stats())


@app.route("/api/stream")
def stream():
    q = bus.subscribe()

    def gen():
        try:
            while True:
                try:
                    payload = q.get(timeout=15)
                    yield f"data: {payload}\n\n"
                except Exception:
                    yield ": keep-alive\n\n"
        finally:
            bus.unsubscribe(q)

    return Response(gen(), mimetype="text/event-stream")


# ---- Manual packet tester ----------------------------------------------------

@app.route("/api/test", methods=["POST"])
def test_packet():
    data = request.get_json(force=True)
    protocol = data.get("protocol", "tcp")
    src_ip = data.get("src_ip", "0.0.0.0")
    dst_port = int(data.get("dst_port", 0))
    action, rule = engine.evaluate(protocol, src_ip, dst_port)
    result = {
        "action": action,
        "rule": rule.to_dict() if rule else None,
    }
    bus.publish({
        "ts": time.time(),
        "source": "manual",
        "src_ip": src_ip,
        "src_port": 0,
        "protocol": protocol,
        "dst_port": dst_port,
        "action": action,
        "rule": rule.name if rule else "默认策略",
    })
    return jsonify(result)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
