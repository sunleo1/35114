"""In-memory log buffer + pub/sub for Server-Sent Events."""
import json
import queue
import threading
import time
from collections import deque

MAX_LOG_ENTRIES = 500


class EventBus:
    def __init__(self):
        self._lock = threading.Lock()
        self._log = deque(maxlen=MAX_LOG_ENTRIES)
        self._subscribers = []
        self.stats = {"allowed": 0, "denied": 0}

    def publish(self, entry):
        entry["time"] = time.strftime("%H:%M:%S", time.localtime(entry.get("ts", time.time())))
        with self._lock:
            self._log.appendleft(entry)
            if entry["action"] == "allow":
                self.stats["allowed"] += 1
            else:
                self.stats["denied"] += 1
            subs = list(self._subscribers)
        payload = json.dumps(entry, ensure_ascii=False)
        for q in subs:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass

    def recent(self, limit=100):
        with self._lock:
            return list(itertools_islice(self._log, limit))

    def get_stats(self):
        with self._lock:
            return dict(self.stats)

    def subscribe(self):
        q = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)


def itertools_islice(d, limit):
    out = []
    for i, item in enumerate(d):
        if i >= limit:
            break
        out.append(item)
    return out


bus = EventBus()
