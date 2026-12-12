//! 命名管道客户端：直连 `\\.\pipe\SiphonGe\Control`，在上面跑一条 HTTP/1.1 请求。
//!
//! 为什么不用 `-ctl` 子进程：每次调用都要 CreateProcess（SYSTEM 服务的控制面上
//! 百毫秒起），面板轮询会把 CPU 打满；管道是常驻的、带对端 SID 校验的正规接口。
//! `-ctl` 保留为兜底（管道不可用时只读诊断用）。
//!
//! 两个细节必须对：
//!   1. 句柄用 FILE_FLAG_OVERLAPPED + 每次 IO 独立 OVERLAPPED：阻塞式 ReadFile
//!      没有超时，服务一卡宿主线程就永久挂住（面板随后全部"请求超时"）。
//!   2. 请求带 `Connection: close`：服务端是 net/http，默认 keep-alive，
//!      不带这个头我们就得自己按 Content-Length 截断，容易读串包。

#![cfg(windows)]

use std::time::{Duration, Instant};

use serde_json::Value;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

pub const DEFAULT_PIPE: &str = r"\\.\pipe\SiphonGe\Control";

/// 管道调用的分级超时：状态查询要快（面板 2.5s 轮询），事务类要给足时间。
pub fn timeout_for(path: &str) -> Duration {
    if path.starts_with("/core/tun/safe") {
        // 事务 = 开 TUN（建网卡/路由）+ 10s 验证（可能重试）+ 回滚。
        // 实测一次完整回滚 17s，但建卡偶发慢，45s 曾撞线导致 UI 只看到"管道 IO 超时"，
        // 看不到真实回滚原因；给到 75s，超时也另有 /tun/transaction 兜底。
        Duration::from_secs(75)
    } else if path.starts_with("/config/transaction") {
        Duration::from_secs(45)
    } else if path.starts_with("/config/rollback") || path.starts_with("/core/restart") {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(2)
    }
}

pub struct PipeClient {
    path: String,
}

impl PipeClient {
    pub fn new(path: impl Into<String>) -> Self {
        let mut p = path.into();
        if p.is_empty() {
            p = DEFAULT_PIPE.to_string();
        }
        PipeClient { path: p }
    }

    /// 供 /host/info 展示：让界面看到实际连的是哪条管道，而不是写死的老 socket 路径。
    pub fn describe(&self) -> &str {
        &self.path
    }

    /// 发一条请求并解析 JSON 响应；非 2xx 也把 body 带回来（错误原因在 body 里）。
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
        let timeout = timeout_for(path);
        let body_bytes = body
            .map(|v| serde_json::to_vec(v).unwrap_or_default())
            .unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: siphon-svc\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if !body_bytes.is_empty() || method != "GET" {
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("\r\n");

        let mut payload = Vec::with_capacity(req.len() + body_bytes.len());
        payload.extend_from_slice(req.as_bytes());
        payload.extend_from_slice(&body_bytes);

        let h = open_pipe(&self.path, timeout)?;
        let raw = (|| -> Result<Vec<u8>, String> {
            write_all(h, &mut payload, timeout)?;
            read_to_end(h, timeout, 16 * 1024 * 1024)
        })();
        unsafe { CloseHandle(h) };
        let raw = raw?;
        parse_response(&raw)
    }
}

/// 打开管道：文件不存在/全部实例忙时按剩余预算重试（服务重启期间很常见）。
fn open_pipe(path: &str, timeout: Duration) -> Result<HANDLE, String> {
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let deadline = Instant::now() + timeout;
    loop {
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            return Ok(h);
        }
        let e = unsafe { GetLastError() };
        let retryable = e == ERROR_FILE_NOT_FOUND || e == ERROR_PIPE_BUSY;
        if !retryable || Instant::now() >= deadline {
            return Err(format!(
                "连不上命名管道 {path}（错误码 {e}）：服务可能未运行或当前用户无权访问"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn write_all(h: HANDLE, data: &mut [u8], timeout: Duration) -> Result<(), String> {
    let mut off = 0usize;
    let deadline = Instant::now() + timeout;
    while off < data.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("写管道超时".into());
        }
        let n = overlapped_io(h, &mut data[off..], true, left)?;
        if n == 0 {
            return Err("写管道返回 0 字节".into());
        }
        off += n;
    }
    Ok(())
}

fn read_to_end(h: HANDLE, timeout: Duration, cap: usize) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::with_capacity(8192);
    let mut buf = vec![0u8; 65536];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("读管道超时（已收 {} 字节）", out.len()));
        }
        match overlapped_io(h, &mut buf, false, left) {
            Ok(0) => return Ok(out), // 对端关闭 = 响应结束
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > cap {
                    return Err("响应体过大".into());
                }
            }
            Err(e) if e == "broken_pipe" => return Ok(out),
            Err(e) => return Err(e),
        }
    }
}

/// 一次 OVERLAPPED 读写：CreateEventW + 等待 + GetOverlappedResult。
fn overlapped_io(h: HANDLE, buf: &mut [u8], is_write: bool, timeout: Duration) -> Result<usize, String> {
    let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if ev.is_null() || ev == INVALID_HANDLE_VALUE {
        return Err("CreateEventW 失败".into());
    }
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = ev;
    let mut done = 0u32;

    let started = unsafe {
        if is_write {
            WriteFile(
                h,
                buf.as_ptr() as *const _,
                buf.len() as u32,
                &mut done,
                &mut ov,
            )
        } else {
            ReadFile(
                h,
                buf.as_mut_ptr() as *mut _,
                buf.len() as u32,
                &mut done,
                &mut ov,
            )
        }
    };
    if started == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING && err != ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(ev) };
            if err == 109 {
                // ERROR_BROKEN_PIPE：对端正常关闭
                return Err("broken_pipe".into());
            }
            return Err(format!("管道 IO 失败（错误码 {err}）"));
        }
    }

    let wait = unsafe { WaitForSingleObject(ev, timeout.as_millis().min(u32::MAX as u128) as u32) };
    let mut n = 0u32;
    let ok = unsafe { GetOverlappedResult(h, &mut ov, &mut n, 0) };
    let final_err = unsafe { GetLastError() };
    if wait == WAIT_TIMEOUT {
        unsafe {
            CancelIoEx(h, &mut ov);
            // 取消后必须等这次 IO 真正收尾，再释放 OVERLAPPED/事件：
            // 内核还在往里写就释放 = use-after-free。
            GetOverlappedResult(h, &mut ov, &mut n, 1);
            CloseHandle(ev);
        }
        return Err("管道 IO 超时".into());
    }
    unsafe { CloseHandle(ev) };
    if wait != WAIT_OBJECT_0 {
        return Err("等待管道 IO 完成失败".into());
    }
    if ok == 0 {
        if final_err == 109 {
            return Err("broken_pipe".into());
        }
        return Err(format!("管道 IO 未完成（错误码 {final_err}）"));
    }
    Ok(n as usize)
}

fn parse_response(raw: &[u8]) -> Result<(u16, Value), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "服务响应缺少头部结束标记".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let code: u16 = status
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("服务响应状态行非法：{status}"))?;
    let mut clen: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                clen = v.parse().ok();
            } else if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
        }
    }
    let body: Vec<u8> = if chunked {
        dechunk(body)?
    } else if let Some(n) = clen {
        body[..n.min(body.len())].to_vec()
    } else {
        body.to_vec()
    };
    if body.is_empty() {
        return Ok((code, Value::Null));
    }
    let v: Value = serde_json::from_slice(&body)
        .map_err(|e| format!("服务响应不是 JSON（HTTP {code}）：{e}"))?;
    Ok((code, v))
}

/// net/http 在大响应上会用 chunked：不解码会得到带十六进制前缀的垃圾。
fn dechunk(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0usize;
    loop {
        let line_end = body[i..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "chunked 响应截断".to_string())?
            + i;
        let size_str = String::from_utf8_lossy(&body[i..line_end]).to_string();
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|e| format!("chunked 长度非法（{size_str}）：{e}"))?;
        i = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        let end = (i + size).min(body.len());
        out.extend_from_slice(&body[i..end]);
        i = end + 2; // 跳过 chunk 结尾的 CRLF
        if i >= body.len() {
            return Ok(out);
        }
    }
}
