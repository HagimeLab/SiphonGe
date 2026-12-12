//! 最小本地 HTTP 宿主：静态 WebUI + /api 反向代理 + /host 只读桥。
//!
//! 与 SiphonGe-Windows/app/webui_host.py 保持同一套对外契约：
//!   - 只监听 127.0.0.1（随机端口）
//!   - /api/*     要求 X-Siphon-UI: 1，服务端注入 Bearer secret 后转发到内核控制面
//!   - /host/*    GET 只读；写操作要求 X-Siphon-Token（index.html meta 里注入的实例令牌）
//!   - 未实现的宿主写能力一律 501 失败关闭，不给"看起来成功"的假动作

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::ctl::{self, ApiCfg};

const TOKEN_PLACEHOLDER: &[u8] = b"__SG_HOST_TOKEN__";

pub struct HostCtx {
    pub token: String,
    pub webui: PathBuf,
    pub api: ApiCfg,
    pub svc_exe: PathBuf,
    pub config_path: PathBuf,
    pub log_path: PathBuf,
    status_cache: Mutex<Option<(Instant, Value)>>,
    log_lock: Mutex<()>,
}

impl HostCtx {
    pub fn new(
        token: String,
        webui: PathBuf,
        api: ApiCfg,
        svc_exe: PathBuf,
        config_path: PathBuf,
        log_path: PathBuf,
    ) -> Self {
        HostCtx {
            token,
            webui,
            api,
            svc_exe,
            config_path,
            log_path,
            status_cache: Mutex::new(None),
            log_lock: Mutex::new(()),
        }
    }

    pub fn log(&self, msg: &str) {
        let _g = self.log_lock.lock();
        let line = format!("[{}] {}\n", iso_now(), msg);
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let _ = f.write_all(line.as_bytes());
        }
        eprintln!("{}", line.trim_end());
    }

    /// `-ctl status` 结果缓存 2s：页面 2.5s 轮询，避免每次都起子进程。
    pub fn status(&self, ttl: Duration) -> Result<Value, String> {
        if let Ok(g) = self.status_cache.lock() {
            if let Some((at, v)) = g.as_ref() {
                if at.elapsed() < ttl {
                    return Ok(v.clone());
                }
            }
        }
        let v = ctl::ctl(&self.svc_exe, "status", Duration::from_secs(6))?;
        if let Ok(mut g) = self.status_cache.lock() {
            *g = Some((Instant::now(), v.clone()));
        }
        Ok(v)
    }

    pub fn invalidate_status(&self) {
        if let Ok(mut g) = self.status_cache.lock() {
            *g = None;
        }
    }
}

pub fn start(ctx: Arc<HostCtx>, fixed_port: Option<u16>) -> std::io::Result<u16> {
    let port = match fixed_port {
        Some(p) => p,
        None => 0,
    };
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            match conn {
                Ok(s) => {
                    let c = ctx.clone();
                    std::thread::spawn(move || {
                        let _ = handle(s, c);
                    });
                }
                Err(_) => {}
            }
        }
    });
    Ok(port)
}

fn handle(mut s: TcpStream, ctx: Arc<HostCtx>) -> std::io::Result<()> {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let (method, target, headers, body) = match read_request(&mut s) {
        Ok(v) => v,
        Err(_) => return Ok(()),
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    let ui_ok = headers
        .get("x-siphon-ui")
        .map(|v| v == "1")
        .unwrap_or(false);

    if path.starts_with("/api/") {
        if !ui_ok {
            return json_resp(&mut s, 403, &json!({"message": "缺少本地 UI 标头"}));
        }
        ctx.log(&format!("api {} {}", method, target));
        return proxy(&mut s, &method, &target, &headers, &body, &ctx);
    }

    if path.starts_with("/host/") {
        if !ui_ok {
            return json_resp(&mut s, 403, &json!({"message": "缺少本地 UI 标头"}));
        }
        if method != "GET" {
            let got = headers.get("x-siphon-token").cloned().unwrap_or_default();
            if got.is_empty() || !const_eq(got.as_bytes(), ctx.token.as_bytes()) {
                ctx.log(&format!("host DENY {} {}（令牌缺失/不匹配）", method, path));
                return json_resp(
                    &mut s,
                    403,
                    &json!({"message": "缺少实例令牌（只允许当前控制台窗口操作）"}),
                );
            }
        }
        ctx.log(&format!("host {} {}", method, path));
        return host_route(&mut s, &method, &path, &body, &ctx);
    }

    if method != "GET" {
        return json_resp(&mut s, 405, &json!({"message": "method not allowed"}));
    }
    serve_static(&mut s, &path, &ctx)
}

// ---------------- 请求解析 ----------------

type Headers = HashMap<String, String>;

fn read_request(s: &mut TcpStream) -> std::io::Result<(String, String, Headers, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut one = [0u8; 1];
    loop {
        let n = s.read(&mut one)?;
        if n == 0 {
            break;
        }
        buf.push(one[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = Headers::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let n: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; n.min(16 * 1024 * 1024)];
    if !body.is_empty() {
        s.read_exact(&mut body)?;
    }
    Ok((method, target, headers, body))
}

// ---------------- 静态资源 ----------------

fn serve_static(s: &mut TcpStream, path: &str, ctx: &HostCtx) -> std::io::Result<()> {
    let decoded = percent_decode(path);
    let rel = decoded.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let root = fs::canonicalize(&ctx.webui).unwrap_or_else(|_| ctx.webui.clone());
    let target = match fs::canonicalize(root.join(rel)) {
        Ok(t) => t,
        Err(_) => return json_resp(s, 404, &json!({"message": "not found"})),
    };
    if target != root && !target.starts_with(&root) {
        return json_resp(s, 403, &json!({"message": "forbidden"}));
    }
    if !target.is_file() {
        return json_resp(s, 404, &json!({"message": "not found"}));
    }
    let mut data = match fs::read(&target) {
        Ok(d) => d,
        Err(_) => return json_resp(s, 500, &json!({"message": "read failed"})),
    };
    if target.file_name().map(|n| n == "index.html").unwrap_or(false) {
        data = replace_bytes(&data, TOKEN_PLACEHOLDER, ctx.token.as_bytes());
    }
    let ctype = mime_for(&target);
    let head = format!(
        "HTTP/1.0 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n",
        ctype,
        data.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(&data)
}

fn mime_for(p: &Path) -> &'static str {
    match p
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "map" => "application/json; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let h = (b[i + 1] as char).to_digit(16);
            let l = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn replace_bytes(data: &[u8], pat: &[u8], with: &[u8]) -> Vec<u8> {
    if pat.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if i + pat.len() <= data.len() && &data[i..i + pat.len()] == pat {
            out.extend_from_slice(with);
            i += pat.len();
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

// ---------------- /api 反向代理 ----------------

fn proxy(
    s: &mut TcpStream,
    method: &str,
    target: &str,
    headers: &Headers,
    body: &[u8],
    ctx: &HostCtx,
) -> std::io::Result<()> {
    let upstream_path = &target[4..];
    let upstream_path = if upstream_path.starts_with('/') {
        upstream_path.to_string()
    } else {
        format!("/{upstream_path}")
    };
    let addr: SocketAddr = match format!("{}:{}", ctx.api.host, ctx.api.port).parse() {
        Ok(a) => a,
        Err(_) => {
            return json_resp(
                s,
                502,
                &json!({"message": format!("内核地址无法解析：{}:{}", ctx.api.host, ctx.api.port)}),
            )
        }
    };
    let mut up = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(c) => c,
        Err(e) => {
            return json_resp(
                s,
                502,
                &json!({"message": format!("内核未运行或不可达（{}）：{}", addr, e)}),
            )
        }
    };
    let _ = up.set_nodelay(true);
    let _ = up.set_read_timeout(Some(Duration::from_secs(120)));

    let mut req = format!(
        "{} {} HTTP/1.0\r\nHost: {}\r\nAccept: application/json\r\n",
        method, upstream_path, addr
    );
    if let Some(ct) = headers.get("content-type") {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if !ctx.api.secret.is_empty() {
        req.push_str(&format!("Authorization: Bearer {}\r\n", ctx.api.secret));
    }
    if !body.is_empty() || method != "GET" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    if let Err(e) = up.write_all(req.as_bytes()).and_then(|_| up.write_all(body)) {
        return json_resp(s, 502, &json!({"message": format!("写入内核请求失败：{e}")}));
    }

    // 逐行读上游响应头（上游是 HTTP/1.0 语义，body 以连接关闭为边界）
    let mut reader = std::io::BufReader::new(match up.try_clone() {
        Ok(c) => c,
        Err(e) => return json_resp(s, 502, &json!({"message": format!("复制内核连接失败：{e}")})),
    });
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.is_empty() {
        return json_resp(s, 502, &json!({"message": "内核没有返回响应"}));
    }
    let status_line = line.trim_end().to_string();
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    let mut ctype = String::from("application/json");
    let mut clen: Option<usize> = None;
    loop {
        let mut h = String::new();
        match reader.read_line(&mut h) {
            Ok(0) => break,
            Ok(_) => {
                let t = h.trim_end();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':') {
                    let k = k.trim().to_ascii_lowercase();
                    let v = v.trim();
                    if k == "content-type" {
                        ctype = v.to_string();
                    } else if k == "content-length" {
                        clen = v.parse().ok();
                    }
                }
            }
            Err(_) => break,
        }
    }
    let mut head = format!(
        "HTTP/1.0 {} {}\r\nContent-Type: {}\r\nCache-Control: no-store\r\n",
        code,
        status_line
            .split_whitespace()
            .skip(2)
            .collect::<Vec<_>>()
            .join(" "),
        ctype
    );
    if let Some(n) = clen {
        head.push_str(&format!("Content-Length: {n}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())?;

    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if s.write_all(&buf[..n]).is_err() {
                    break; // 页面刷新/切页主动断开长轮询，属正常
                }
                let _ = s.flush();
            }
            Err(_) => break,
        }
    }
    Ok(())
}

// ---------------- /host 路由 ----------------

fn host_route(
    s: &mut TcpStream,
    method: &str,
    path: &str,
    body: &[u8],
    ctx: &HostCtx,
) -> std::io::Result<()> {
    match (method, path) {
        ("GET", "/host/ping") => json_ok(
            s,
            json!({"app": "siphon-shell", "shell": "webview2-rust", "pid": std::process::id()}),
        ),
        ("GET", "/host/info") => {
            let st = ctx.status(Duration::from_secs(2)).unwrap_or(Value::Null);
            let core = &st["core"];
            let svc = &st["service"];
            let tun = ctl::read_tun(&ctx.config_path);
            let kernel = ctx
                .config_path
                .parent()
                .map(|p| p.join("siphonge-core.exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            json_ok(
                s,
                json!({
                    "version": core["version"].as_str().unwrap_or("unknown"),
                    "configName": ctx.config_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                    "configPath": ctx.config_path.display().to_string(),
                    "kernelPath": kernel,
                    "apiAddr": format!("{}:{}", ctx.api.host, ctx.api.port),
                    "secretSet": !ctx.api.secret.is_empty(),
                    "corePid": core["pid"].as_u64().unwrap_or(0),
                    "tun": tun,
                    "service": {
                        "installed": !ctx.svc_exe.as_os_str().is_empty(),
                        "reachable": svc["running"].as_bool().unwrap_or(false),
                        "socket": "C:\\ProgramData\\SiphonGe\\ipc\\control.sock",
                        "mode": svc["mode"].clone(),
                    },
                    "shell": {"name": "siphon-shell", "kind": "webview2-rust", "version": env!("CARGO_PKG_VERSION")}
                }),
            )
        }
        ("GET", "/host/status") => match ctx.status(Duration::from_secs(2)) {
            Ok(st) => {
                let core = &st["core"];
                let svc = &st["service"];
                json_ok(
                    s,
                    json!({
                        "running": core["running"].as_bool().unwrap_or(false),
                        "pid": core["pid"].as_u64().unwrap_or(0),
                        "apiAlive": core["reachable"].as_bool().unwrap_or(false),
                        "service": {
                            "reachable": svc["running"].as_bool().unwrap_or(false),
                            "mode": svc["mode"].clone(),
                            "mixedPort": core["mixed_port"].clone(),
                            "tun": core["tun"].clone(),
                        },
                        "readiness": st["readiness"].clone(),
                        "egress": st["egress"].clone(),
                        "shell": "webview2-rust"
                    }),
                )
            }
            Err(e) => json_ok(
                s,
                json!({
                    "running": false,
                    "pid": 0,
                    "apiAlive": false,
                    "service": {"reachable": false, "installed": ctx.svc_exe.is_file()},
                    "readiness": {},
                    "egress": {},
                    "error": e,
                    "shell": "webview2-rust"
                }),
            ),
        },
        ("GET", "/host/metrics") => json_ok(
            s,
            json!({"core": {}, "host": {"pid": std::process::id()}, "ts": now_ms(), "shell": "webview2-rust"}),
        ),
        ("GET", "/host/sysproxy") => match ctx.status(Duration::from_secs(2)) {
            Ok(st) => {
                let sp = &st["sysproxy"];
                let core = &st["core"];
                json_ok(
                    s,
                    json!({
                        "enabled": sp["enable"].as_i64().unwrap_or(0) == 1 || sp["enable"].as_bool().unwrap_or(false),
                        "server": sp["server"].clone(),
                        "override": "",
                        "port": core["mixed_port"].as_u64().unwrap_or(0),
                        "ours": sp["ours"].as_bool().unwrap_or(false),
                        "backup": true,
                        "owner": "service",
                        "shell": "webview2-rust"
                    }),
                )
            }
            Err(e) => json_ok(
                s,
                json!({
                    "enabled": false, "server": "", "override": "", "port": 0,
                    "ours": false, "backup": false, "owner": "unknown",
                    "error": e, "shell": "webview2-rust"
                }),
            ),
        },
        ("POST", "/host/egress") => {
            let _ = body;
            match ctl::ctl(&ctx.svc_exe, "egress-check", Duration::from_secs(16)) {
                Ok(v) => {
                    ctx.invalidate_status();
                    json_ok(s, v)
                }
                Err(e) => json_resp(s, 502, &json!({"message": e, "shell": "webview2-rust"})),
            }
        }
        ("GET", "/host/subscription") => {
            let p = ctx
                .config_path
                .parent()
                .map(|d| d.join("subscription.json"))
                .unwrap_or_default();
            match fs::read_to_string(&p)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
            {
                Some(mut v) => {
                    v["configured"] = json!(true);
                    json_ok(s, v)
                }
                None => json_ok(
                    s,
                    json!({"configured": false, "url": "", "importedAt": "", "nodes": 0}),
                ),
            }
        }
        ("GET", "/host/config/state") => {
            let st = ctx.status(Duration::from_secs(2)).unwrap_or(Value::Null);
            let paths = st["paths"].clone();
            let recovery = st["recovery"].clone();
            let last_tx = ctl::ctl(&ctx.svc_exe, "config-last", Duration::from_secs(10))
                .unwrap_or(Value::Null);
            let backups = ctl::ctl(&ctx.svc_exe, "config-backups", Duration::from_secs(10))
                .unwrap_or_else(|_| json!([]));
            let last_good_path = paths["last_good"].as_str().unwrap_or("").to_string();
            let mut lg = json!({"path": last_good_path, "exists": false});
            if !last_good_path.is_empty() {
                if let Ok(md) = fs::metadata(&last_good_path) {
                    if md.is_file() {
                        lg["exists"] = json!(true);
                        lg["bytes"] = json!(md.len());
                        lg["mtime"] = json!(fmt_mtime(md.modified().ok()));
                    }
                }
            }
            json_ok(
                s,
                json!({
                    "service_up": !st.is_null(),
                    "recovery": {
                        "blocked": recovery["blocked"].as_bool().unwrap_or(false),
                        "reason": recovery["reason"].as_str().unwrap_or("")
                    },
                    "paths": paths,
                    "last_tx": last_tx,
                    "backups": backups,
                    "last_good": lg,
                    "busy": false,
                    "shell": "webview2-rust"
                }),
            )
        }
        _ => json_resp(
            s,
            501,
            &json!({
                "message": format!(
                    "WebView2 最小壳（验证阶段）未实现 {} {}：系统代理写入、订阅导入、配置提交等写操作仍由 PyQt6 主机承担",
                    method, path
                ),
                "shell": "webview2-rust"
            }),
        ),
    }
}

// ---------------- 工具 ----------------

fn json_ok(s: &mut TcpStream, v: Value) -> std::io::Result<()> {
    json_resp(s, 200, &v)
}

fn json_resp(s: &mut TcpStream, code: u16, v: &Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(v).unwrap_or_else(|_| b"{\"message\":\"encode failed\"}".to_vec());
    let head = format!(
        "HTTP/1.0 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\r\n",
        code,
        status_text(code),
        body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(&body)
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 秒级时间戳 → 本地（UTC+8）"YYYY-MM-DD HH:MM:SS"
fn fmt_secs(secs: u64) -> String {
    let local = secs + 8 * 3600;
    let days = local / 86400;
    let rem = local % 86400;
    let (h, mi, se) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{se:02}")
}

fn fmt_mtime(t: Option<SystemTime>) -> String {
    match t.and_then(|t| t.duration_since(UNIX_EPOCH).ok()) {
        Some(d) => fmt_secs(d.as_secs()),
        None => String::new(),
    }
}

fn iso_now() -> String {
    now_ms().to_string()
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
