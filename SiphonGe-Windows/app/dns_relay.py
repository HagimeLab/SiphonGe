"""SiphonGe 本地 DNS 中继（反污染）

背景：部分网络会把 UDP:53 与境外 DoH 全部拦截/伪造，内核经系统 DNS 拿到的
是污染结果，导致按 IP 拨号必然失败。本中继把查询经 SOCKS5（内核 socks-port）
送到上游 8.8.8.8:53（TCP），拿到的是落地侧的真实应答。

用法：python dns_relay.py [--listen 127.0.0.1:5353] [--socks 127.0.0.1:17891]
      [--upstream 8.8.8.8:53]
"""

from __future__ import annotations

import argparse
import socket
import struct
import threading
import time

CACHE: dict[bytes, tuple[float, bytes]] = {}
CACHE_TTL = 300.0
LOCK = threading.Lock()


def socks5_connect(socks_host: str, socks_port: int, dst: str, port: int, timeout: float = 6.0) -> socket.socket:
    s = socket.create_connection((socks_host, socks_port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("socks5 握手被拒绝")
    host = dst.encode("idna") if not _is_ip(dst) else None
    if host is None:
        req = b"\x05\x01\x00\x01" + socket.inet_aton(dst) + struct.pack("!H", port)
    else:
        req = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", port)
    s.sendall(req)
    rep = s.recv(4)
    if len(rep) < 4 or rep[1] != 0:
        s.close()
        raise OSError(f"socks5 CONNECT 失败: {rep!r}")
    atyp = rep[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 3:
        n = s.recv(1)[0]
        s.recv(n + 2)
    else:
        s.recv(16 + 2)
    return s


def _is_ip(h: str) -> bool:
    try:
        socket.inet_aton(h)
        return True
    except OSError:
        return False


def query_upstream(payload: bytes, socks: tuple[str, int], upstream: tuple[str, int]) -> bytes:
    s = socks5_connect(socks[0], socks[1], upstream[0], upstream[1])
    try:
        s.sendall(struct.pack("!H", len(payload)) + payload)
        head = _recv_exact(s, 2)
        length = struct.unpack("!H", head)[0]
        return _recv_exact(s, length)
    finally:
        s.close()


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("上游提前关闭")
        buf += chunk
    return buf


def cache_key(q: bytes) -> bytes:
    # 只取 question 段做键，忽略 ID 与标志位
    return q[2:]


def handle(data: bytes, addr, sock: socket.socket, socks, upstream) -> None:
    key = cache_key(data)
    now = time.time()
    with LOCK:
        hit = CACHE.get(key)
        if hit and hit[0] > now:
            ans = bytearray(hit[1])
            ans[0:2] = data[0:2]  # 还原客户端 ID
            sock.sendto(bytes(ans), addr)
            return
    try:
        resp = query_upstream(data, socks, upstream)
    except Exception as exc:  # noqa: BLE001 - 中继失败要回 SERVFAIL 而不是静默丢弃
        print(f"[dns_relay] 查询失败 {addr}: {exc}", flush=True)
        # SERVFAIL：复制请求头，rcode=2
        fail = bytearray(data)
        fail[2] = 0x80 | (data[2] & 0x01)
        fail[3] = 0x02
        sock.sendto(bytes(fail[: len(data)]), addr)
        return
    with LOCK:
        CACHE[key] = (now + CACHE_TTL, resp)
        if len(CACHE) > 4096:
            CACHE.clear()
    out = bytearray(resp)
    out[0:2] = data[0:2]
    sock.sendto(bytes(out), addr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:5353")
    ap.add_argument("--socks", default="127.0.0.1:17891")
    ap.add_argument("--upstream", default="8.8.8.8:53")
    args = ap.parse_args()

    lh, lp = args.listen.rsplit(":", 1)
    sh, sp = args.socks.rsplit(":", 1)
    uh, up = args.upstream.rsplit(":", 1)
    socks = (sh, int(sp))
    upstream = (uh, int(up))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((lh, int(lp)))
    print(f"[dns_relay] 监听 {args.listen} → socks {args.socks} → {args.upstream}", flush=True)

    while True:
        data, addr = sock.recvfrom(4096)
        threading.Thread(target=handle, args=(data, addr, sock, socks, upstream), daemon=True).start()


if __name__ == "__main__":
    main()
