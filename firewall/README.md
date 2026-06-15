# 模拟防火墙 (Demo Firewall)

一个用于教学/演示的防火墙：包含真实可用的规则引擎、一个会真正按规则放行/拦截 TCP 连接的代理监听端口，以及一个 Web 管理界面。

## 运行

```bash
cd firewall
pip install -r requirements.txt
python3 app.py
```

打开浏览器访问 `http://127.0.0.1:5000`。

## 功能

- **规则引擎**：按优先级顺序匹配规则（协议、来源 IP/CIDR、目的端口），命中则执行 allow/deny，否则使用默认策略。
- **真实 TCP 代理**：默认监听 `8888` 端口，任何连接都会经过规则引擎判定。可在浏览器中用 `nc 127.0.0.1 8888` 测试。
- **流量模拟器**：后台持续生成模拟连接事件，便于在没有真实流量时观察效果（可在 UI 中关闭）。
- **Web UI**：
  - 规则的增删改查、启用/禁用、排序
  - 默认策略切换（默认允许/默认拒绝）
  - 实时连接日志（SSE 推送）与统计
  - 规则测试器：输入虚拟连接参数，查看命中结果

## 目录结构

- `engine.py` 规则匹配与评估引擎
- `proxy.py` 真实 TCP 监听代理
- `simulator.py` 后台流量模拟器
- `eventbus.py` 日志缓冲 + SSE 推送
- `storage.py` 规则/配置持久化 (`data/rules.json`)
- `app.py` Flask 应用与 REST API
- `templates/`, `static/` 前端页面
