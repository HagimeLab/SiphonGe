"""SiphonGe 稳定性监控：内存曲线 + 长跑存活。

每 SAMPLE_SECONDS 采一次：
  - 内核 / 宿主进程的 WorkingSet / PrivateBytes / CPU 累计（经 Win32 API）
  - 内核控制面 /api/memory（goroutines / inuse / sys）与活跃连接数
  - 一次真实外网探测（TUN 直连 https://www.gstatic.com/generate_204）
每 LOAD_SECONDS 额外拉 1MB 流量，制造内存抖动，验证 GC 能回收。

用法：
  python app/monitor_stability.py                 # 前台跑，Ctrl-C 结束
  python app/monitor_stability.py --duration 3600 # 跑一小时后自动退出
输出：docs/monitor/stability-YYYYMMDD-HHMMSS.csv
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.wintypes as wt
import json
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "monitor"
HOST = "http://127.0.0.1:17999"
HEADERS = {"X-Siphon-UI": "1"}
PROBE_URL = "https://www.gstatic.com/generate_204"
LOAD_URL = "https://speed.cloudflare.com/__down?bytes=1000000"

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000  # 内核是提权进程，普通权限只能用这个拿内存/CPU
PROCESS_VM_READ = 0x0010


class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("PageFaultCount", wt.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


def proc_mem(pid: int) -> tuple[float, float]:
    """返回 (WorkingSetMB, PrivateMB)，进程不在时返回 (0, 0)。"""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    for access in (PROCESS_QUERY_LIMITED_INFORMATION,
                   PROCESS_QUERY_INFORMATION | PROCESS_VM_READ):
        handle = k32.OpenProcess(access, False, pid)
        if handle:
            break
    if not handle:
        return 0.0, 0.0
    try:
        counters = PROCESS_MEMORY_COUNTERS_EX()
        counters.cb = ctypes.sizeof(counters)
        # 注意：GetProcessMemoryInfo 在 psapi.dll 里，kernel32 只导出 K32 前缀版本
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return 0.0, 0.0
        return counters.WorkingSetSize / 1048576, counters.PrivateUsage / 1048576
    finally:
        k32.CloseHandle(handle)


def proc_cpu(pid: int) -> float:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return 0.0
    try:
        creation, exit_, kernel, user = (wt.FILETIME() for _ in range(4))
        if not k32.GetProcessTimes(handle, ctypes.byref(creation), ctypes.byref(exit_),
                                  ctypes.byref(kernel), ctypes.byref(user)):
            return 0.0
        to_int = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime  # noqa: E731
        return (to_int(kernel) + to_int(user)) / 1e7
    finally:
        k32.CloseHandle(handle)


def api(path: str, timeout: float = 6.0):
    req = urllib.request.Request(HOST + path, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def probe() -> tuple[str, float]:
    """返回 (http_code 或 err, 耗时秒)。"""
    t0 = time.time()
    try:
        out = subprocess.run(
            ["curl.exe", "-s", "--ssl-no-revoke", "-o", "NUL", "-w", "%{http_code}",
             "--max-time", "10", PROBE_URL],
            capture_output=True, text=True, timeout=15,
        )
        return (out.stdout.strip() or "err"), round(time.time() - t0, 2)
    except Exception as exc:  # noqa: BLE001
        return f"err:{type(exc).__name__}", round(time.time() - t0, 2)


def pull_load() -> None:
    try:
        subprocess.run(
            ["curl.exe", "-s", "--ssl-no-revoke", "-o", "NUL", "--max-time", "20", LOAD_URL],
            capture_output=True, timeout=25,
        )
    except Exception:  # noqa: BLE001 - 压测失败不影响采样
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=int, default=15)
    ap.add_argument("--load-every", type=int, default=60)
    ap.add_argument("--duration", type=int, default=0, help="0 = 一直跑")
    args = ap.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / f"stability-{datetime.now():%Y%m%d-%H%M%S}.csv"
    fields = ["time", "uptime_s", "kernel_pid", "k_ws_mb", "k_priv_mb", "k_cpu_s",
              "goroutines", "api_inuse", "api_sys", "conns", "probe", "probe_s", "note"]

    started = time.time()
    last_kernel = None
    last_load = 0.0
    print(f"[monitor] 写入 {path}", flush=True)

    with path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        while True:
            now = time.time()
            if args.duration and now - started >= args.duration:
                break
            note = ""
            try:
                info = api("/host/info")
                kpid = int(info.get("corePid") or 0)
            except Exception as exc:  # noqa: BLE001
                kpid = 0
                note = f"host_api_fail:{type(exc).__name__}"
            if kpid and last_kernel and kpid != last_kernel:
                note += f"kernel_restarted({last_kernel}->{kpid})"
            if kpid:
                last_kernel = kpid

            kws, kpriv = proc_mem(kpid) if kpid else (0.0, 0.0)
            kcpu = proc_cpu(kpid) if kpid else 0.0

            gor = inuse = asys = conns = -1
            try:
                mem = api("/api/memory")
                gor = int(mem.get("goroutines", -1))
                inuse = int(mem.get("inuse", -1))
                asys = int(mem.get("sys", -1))
                conns = len(api("/api/connections").get("connections") or [])
            except Exception as exc:  # noqa: BLE001
                note += f" api_fail:{type(exc).__name__}"

            code, cost = probe()
            if code != "204":
                note += f" probe={code}"

            if now - last_load >= args.load_every:
                last_load = now
                pull_load()

            row = {
                "time": datetime.now().strftime("%H:%M:%S"),
                "uptime_s": int(now - started),
                "kernel_pid": kpid,
                "k_ws_mb": round(kws, 1),
                "k_priv_mb": round(kpriv, 1),
                "k_cpu_s": round(kcpu, 1),
                "goroutines": gor,
                "api_inuse": inuse,
                "api_sys": asys,
                "conns": conns,
                "probe": code,
                "probe_s": cost,
                "note": note.strip(),
            }
            writer.writerow(row)
            fh.flush()
            print(f"[monitor] {row['time']} ws={row['k_ws_mb']}MB gor={gor} conns={conns} "
                  f"probe={code} {cost}s {note}", flush=True)
            time.sleep(max(1, args.interval))
    print(f"[monitor] 结束，CSV: {path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
