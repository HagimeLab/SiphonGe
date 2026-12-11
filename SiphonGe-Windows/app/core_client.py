"""SiphonGe 控制面客户端。

只依赖标准库：内核的 REST 面就是 Clash 兼容协议，没有引入 requests 的必要。
所有方法都在后台线程调用；失败一律转成 ApiError，不往上抛裸 URLError。
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable


class ApiError(RuntimeError):
    pass


@dataclass
class ConnPage:
    conns: list[Conn] = field(default_factory=list)
    up_total: int = 0
    down_total: int = 0


@dataclass
class Conn:
    id: str = ""
    host: str = ""
    network: str = ""
    dest: str = ""
    rule: str = ""
    chains: list[str] = field(default_factory=list)
    upload: int = 0
    download: int = 0


class CoreClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 19190, secret: str = ""):
        self.base = f"http://{host}:{port}"
        self.secret = secret
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    # ---------- 基础 ----------

    def _req(self, path: str, method: str = "GET", body: dict | None = None, timeout: float = 3.0):
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raise ApiError(f"{method} {path} -> {e.code} {e.reason}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise ApiError(f"{method} {path} -> {e}") from None
        except json.JSONDecodeError:
            return {}

    def alive(self) -> bool:
        try:
            self._req("/version", timeout=1.2)
            return True
        except ApiError:
            return False

    # ---------- 读 ----------

    def configs(self) -> dict[str, Any]:
        return self._req("/configs")

    def proxies(self) -> dict[str, Any]:
        return self._req("/proxies").get("proxies", {})

    def connections(self, limit: int = 400) -> ConnPage:
        raw = self._req("/connections")
        items = raw.get("connections") or []
        out: list[Conn] = []
        for c in items[:limit]:
            md = c.get("metadata") or {}
            dest = md.get("host") or md.get("destinationIP") or ""
            port = md.get("destinationPort")
            out.append(
                Conn(
                    id=str(c.get("id", ""))[:8],
                    host=dest,
                    network=md.get("network", ""),
                    dest=f"{dest}:{port}" if port else dest,
                    rule=",".join(filter(None, [c.get("rule", ""), c.get("rulePayload", "")])),
                    chains=list(c.get("chains") or []),
                    upload=int(c.get("upload") or 0),
                    download=int(c.get("download") or 0),
                )
            )
        return ConnPage(
            conns=out,
            up_total=int(raw.get("uploadTotal") or 0),
            down_total=int(raw.get("downloadTotal") or 0),
        )

    def close_connection(self, cid: str) -> None:
        self._req(f"/connections/{cid}", method="DELETE")

    # ---------- 写 ----------

    def set_mode(self, mode: str) -> None:
        self._req("/configs", method="PATCH", body={"mode": mode})

    def set_tun(self, enable: bool) -> None:
        self._req("/configs", method="PATCH", body={"tun": {"enable": enable}})

    def select_proxy(self, group: str, name: str) -> None:
        self._req(f"/proxies/{urllib.parse.quote(group)}", method="PUT", body={"name": name})

    def network_reset(self) -> dict:
        return self._req("/network/reset", method="POST", body={})

    # ---------- SSE ----------

    def _stream(self, path: str, on_event: Callable[[dict], None]) -> None:
        """/traffic 与 /logs 都是 chunked NDJSON（不是 SSE）：每行一个 JSON 对象。

        /traffic 的 up/down 是"这一秒的增量"，不是累计值；累计要看 /connections
        的 uploadTotal / downloadTotal。搞错这两个会得到一个永远 0 的曲线。
        """
        headers = {"Accept": "application/json"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        req = urllib.request.Request(self.base + path, headers=headers)
        while not self._stop.is_set():
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    for raw in resp:
                        if self._stop.is_set():
                            return
                        line = raw.decode(errors="replace").strip()
                        if not line:
                            continue
                        try:
                            on_event(json.loads(line))
                        except (json.JSONDecodeError, TypeError):
                            continue
            except Exception:
                time.sleep(1.0)  # 内核重启期间静默重连

    def start_streams(self, on_traffic: Callable[[dict], None], on_log: Callable[[dict], None]) -> None:
        for path, cb in (("/traffic", on_traffic), ("/logs?level=info", on_log)):
            t = threading.Thread(target=self._stream, args=(path, cb), daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
