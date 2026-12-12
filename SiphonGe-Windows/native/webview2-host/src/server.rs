//! 最小本地 HTTP 宿主：静态 WebUI + /api 反向代理 + /host 只读桥。
//!
//! 与 SiphonGe-Windows/app/webui_host.py 保持同一套对外契约：
//!   - 只监听 127.0.0.1（随机端口）
//!   - /api/*     要求 X-Siphon-UI: 1，服务端注入 Bearer secret 后转发到内核控制面
//!   - /host/*    GET 只读；写操作要求 X-Siphon-Token（index.html meta 里注入的实例令牌）
//!   - 系统级写操作（系统代理/网卡/进程）全部经命名管道交给 SYSTEM 服务，宿主不越权
//!   - 未知路由一律 404 失败关闭，不给"看起来成功"的假动作

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::ctl::{self, ApiCfg};
use crate::host_ops;
use crate::pipe_client::PipeClient;

const TOKEN_PLACEHOLDER: &[u8] = b"__SG_HOST_TOKEN__";

/// 单请求体上限：配置导入最大 8 MiB、其余请求远小于此；超限直接 413，绝不截断后继续解析。
const MAX_BODY: usize = 16 * 1024 * 1024;
/// 固定工作线程数：WebUI 只有一个页面，32 路并发足够；超过就丢弃，避免被打成线程炸弹。
const WORKERS: usize = 32;

pub struct HostCtx {
    pub token: String,
    pub webui: PathBuf,
    pub api: ApiCfg,
    pub svc_exe: PathBuf,
    pub pipe: PipeClient,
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
        pipe_path: String,
        config_path: PathBuf,
        log_path: PathBuf,
    ) -> Self {
        HostCtx {
            token,
            webui,
            api,
            svc_exe,
            pipe: PipeClient::new(pipe_path),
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
        // 有界池：队列 128 + 固定 WORKERS 个线程。连接洪峰时宁可丢掉新连接，
        // 也不能让 page 的轮询把进程堆成上千线程。
        let (tx, rx) = std::sync::mpsc::sync_channel::<TcpStream>(128);
        let rx = Arc::new(Mutex::new(rx));
        for _ in 0..WORKERS {
            let rx = rx.clone();
            let c = ctx.clone();
            std::thread::spawn(move || loop {
                let job = {
                    match rx.lock() {
                        Ok(g) => g.recv(),
                        Err(_) => return,
                    }
                };
                match job {
                    Ok(s) => {
                        let _ = handle(s, c.clone());
                    }
                    Err(_) => return,
                }
            });
        }
        for conn in listener.incoming() {
            if let Ok(s) = conn {
                if tx.try_send(s).is_err() {
                    // 队列满：直接断开，静默失败比无限排队更可控
                }
            }
        }
    });
    Ok(port)
}

/// 请求解析失败的两条出路：413（超限）或直接断开（网络/畸形请求）。
enum ReadErr {
    TooLarge,
    Io,
}

fn handle(mut s: TcpStream, ctx: Arc<HostCtx>) -> std::io::Result<()> {
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let (method, target, headers, body) = match read_request(&mut s) {
        Ok(v) => v,
        Err(ReadErr::TooLarge) => {
            ctx.log("请求体超过上限，回 413");
            return json_resp(&mut s, 413, &json!({"message": "请求体超过 16 MiB 上限"}));
        }
        Err(ReadErr::Io) => return Ok(()),
    };
    let path = target.split('?').next().unwrap_or("/").to_string();
    let query = target.split_once('?').map(|(_, q)| q.to_string()).unwrap_or_default();
    let ui_ok = headers
        .get("x-siphon-ui")
        .map(|v| v == "1")
        .unwrap_or(false);

    if path.starts_with("/api/") {
        if !ui_ok {
            return json_resp(&mut s, 403, &json!({"message": "缺少本地 UI 标头"}));
        }
        // /api 会把 Bearer secret 转发给内核控制面：读接口泄露等于泄露控制权，
        // 因此除 GET 之外，PATCH/PUT/DELETE 这些"能改状态"的方法同样必须带实例令牌。
        if method != "GET" && !token_ok(&headers, &ctx) {
            ctx.log(&format!("api DENY {} {}（令牌缺失/不匹配）", method, path));
            return json_resp(
                &mut s,
                403,
                &json!({"message": "缺少实例令牌（只允许当前控制台窗口操作）"}),
            );
        }
        ctx.log(&format!("api {} {}", method, target));
        return proxy(&mut s, &method, &target, &headers, &body, &ctx);
    }

    if path.starts_with("/host/") {
        if !ui_ok {
            return json_resp(&mut s, 403, &json!({"message": "缺少本地 UI 标头"}));
        }
        if !host_readonly(&method, &path) && !token_ok(&headers, &ctx) {
            ctx.log(&format!("host DENY {} {}（令牌缺失/不匹配）", method, path));
            return json_resp(
                &mut s,
                403,
                &json!({"message": "缺少实例令牌（只允许当前控制台窗口操作）"}),
            );
        }
        ctx.log(&format!("host {} {}", method, path));
        return host_route(&mut s, &method, &path, &query, &body, &ctx);
    }

    if method != "GET" {
        return json_resp(&mut s, 405, &json!({"message": "method not allowed"}));
    }
    serve_static(&mut s, &path, &ctx)
}

fn token_ok(headers: &Headers, ctx: &HostCtx) -> bool {
    let got = headers.get("x-siphon-token").cloned().unwrap_or_default();
    !got.is_empty() && const_eq(got.as_bytes(), ctx.token.as_bytes())
}

/// 只读白名单：仅这些 /host 读接口允许不带令牌（页面首屏渲染前就要用）。
fn host_readonly(method: &str, path: &str) -> bool {
    method == "GET"
        && matches!(
            path,
            "/host/ping" | "/host/info" | "/host/status" | "/host/metrics" | "/host/sysproxy"
                | "/host/ipinfo"
        )
}

// ---------------- 请求解析 ----------------

type Headers = HashMap<String, String>;

fn read_request(s: &mut TcpStream) -> Result<(String, String, Headers, Vec<u8>), ReadErr> {
    let mut buf = Vec::with_capacity(2048);
    let mut one = [0u8; 1];
    loop {
        let n = s.read(&mut one).map_err(|_| ReadErr::Io)?;
        if n == 0 {
            break;
        }
        buf.push(one[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(ReadErr::Io);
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
    // 超限直接 413：截断后继续解析会把半截 YAML/JSON 当合法输入，比拒绝更危险。
    if n > MAX_BODY {
        return Err(ReadErr::TooLarge);
    }
    let mut body = vec![0u8; n];
    if !body.is_empty() {
        s.read_exact(&mut body).map_err(|_| ReadErr::Io)?;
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
    query: &str,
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
                        "socket": ctx.pipe.describe(),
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
        ("GET", "/host/sysproxy") => json_ok(s, sysproxy_json(ctx)),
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
            let p = user_data_dir("subscriptions").join("subscription.json");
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
        // ---- 系统级写操作：全部交给 SYSTEM 服务（宿主不直接碰系统代理/网卡/进程） ----
        ("POST", "/host/kernel/start") => pipe_json(s, ctx, "POST", "/core/start", Some(json!({}))),
        ("POST", "/host/kernel/stop") => pipe_json(s, ctx, "POST", "/core/stop", Some(json!({}))),
        ("POST", "/host/kernel/restart") => {
            pipe_json(s, ctx, "POST", "/core/restart", Some(json!({})))
        }
        ("POST", "/host/kernel/tun") => {
            let v = body_json(body);
            if v["enable"].is_null() {
                return json_resp(s, 400, &json!({"message": "缺少 enable 字段"}));
            }
            pipe_json(s, ctx, "POST", "/core/tun", Some(v))
        }
        ("POST", "/host/tun/safe") => {
            let v = body_json(body);
            if v["enable"].as_bool() != Some(true) {
                return json_resp(s, 400, &json!({"message": "安全开启只接受 enable=true"}));
            }
            // 事务本身有"开启 + 10s 验证 + 可能回滚"，管道层可能先到超时。
            // 这时不能只回一句"管道 IO 超时"——用户看不到回滚原因。
            // 兜底去读一次 /tun/transaction，把真实结果与原因带回去。
            match ctx.pipe.call("POST", "/core/tun/safe", Some(&v)) {
                Ok((code, resp)) => json_resp(s, code, &resp),
                Err(e) => {
                    let tx = ctx.pipe.call("GET", "/tun/transaction", None).ok();
                    let tx = tx.map(|(_, b)| b).unwrap_or(Value::Null);
                    let reason = tx["error"]
                        .as_str()
                        .or_else(|| tx["result"].as_str())
                        .unwrap_or("");
                    let msg = if reason.is_empty() {
                        format!("TUN 安全事务无响应：{e}")
                    } else {
                        format!("TUN 安全事务未完成（{}）：{}", tx["result"].as_str().unwrap_or("unknown"), reason)
                    };
                    json_resp(
                        s,
                        502,
                        &json!({"message": msg, "error": e, "tx": tx, "shell": "webview2-rust"}),
                    )
                }
            }
        }
        ("POST", "/host/sysproxy") => {
            let v = body_json(body);
            let enable = match v["enable"].as_bool() {
                Some(b) => b,
                None => return json_resp(s, 400, &json!({"message": "缺少 enable 字段"})),
            };
            let verb = if enable { "/sysproxy/enable" } else { "/sysproxy/disable" };
            let payload = json!({});
            match ctx.pipe.call("POST", verb, Some(&payload)) {
                // 服务端这两个动作回 204 No Content，不是 200
                Ok((code, _)) if code == 200 || code == 204 => {
                    ctx.invalidate_status();
                    // 动作成功必须回"动作之后"的真实状态：只回 null 的话页面拿不到
                    // ours/port，开关会立刻弹回去，看起来就是"点了没反应"。
                    json_ok(s, sysproxy_json(ctx))
                }
                Ok((code, v)) => json_resp(
                    s,
                    if code >= 400 { code } else { 502 },
                    &json!({"message": format!("服务返回 {code}"), "detail": v}),
                ),
                Err(e) => json_resp(s, 502, &json!({"message": e})),
            }
        }
        ("GET", "/host/ipinfo") => ipinfo(s, ctx),
        ("POST", "/host/config/apply") => {
            let v = body_json(body);
            let sha = v["sha256"].as_str().unwrap_or("");
            if v["path"].as_str().unwrap_or("").is_empty() || sha.len() != 64 {
                return json_resp(
                    s,
                    400,
                    &json!({"message": "config/apply 需要 path 与 64 位 sha256"}),
                );
            }
            let mut req = v.clone();
            if req["verify_seconds"].is_null() {
                req["verify_seconds"] = json!(10);
            }
            if req["dry_run"].is_null() {
                req["dry_run"] = json!(false);
            }
            pipe_json(s, ctx, "POST", "/config/transaction", Some(req))
        }
        ("POST", "/host/config/rollback") => {
            pipe_json(s, ctx, "POST", "/config/rollback", Some(body_json(body)))
        }
        ("GET", "/host/config/diagnostics") => {
            let p = query_param(query, "path").unwrap_or_default();
            let q = if p.is_empty() {
                "/config/diagnostics".to_string()
            } else {
                format!("/config/diagnostics?path={}", pct(&p))
            };
            pipe_json(s, ctx, "GET", &q, None)
        }
        ("POST", "/host/subscription/import") => import_subscription(s, ctx, body),
        ("GET", "/host/autostart") => json_ok(
            s,
            json!({"enabled": host_ops::autostart_get(), "shell": "webview2-rust"}),
        ),
        ("POST", "/host/autostart") => {
            let v = body_json(body);
            let enable = match v["enable"].as_bool() {
                Some(b) => b,
                None => return json_resp(s, 400, &json!({"message": "缺少 enable 字段"})),
            };
            let minimized = v["minimized"].as_bool().unwrap_or(true);
            match host_ops::autostart_set(enable, minimized) {
                Ok(()) => {
                    ctx.log(&format!("autostart set enable={enable} minimized={minimized}"));
                    json_ok(
                        s,
                        json!({"ok": true, "enabled": host_ops::autostart_get(), "minimized": minimized}),
                    )
                }
                Err(e) => json_resp(s, 500, &json!({"message": e})),
            }
        }
        ("POST", "/host/diagnostics/export") => export_diagnostics(s, ctx),
        _ => json_resp(
            s,
            404,
            &json!({
                "message": format!("未知宿主接口 {method} {path}"),
                "shell": "webview2-rust"
            }),
        ),
    }
}

// ---------------- /host 写操作实现 ----------------

fn body_json(body: &[u8]) -> Value {
    if body.is_empty() {
        return json!({});
    }
    serde_json::from_slice(body).unwrap_or(Value::Null)
}

/// 转发到 SYSTEM 服务的命名管道：服务侧的状态码原样回传，宿主不"猜测成功"。
fn pipe_json(
    s: &mut TcpStream,
    ctx: &HostCtx,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> std::io::Result<()> {
    match ctx.pipe.call(method, path, body.as_ref()) {
        Ok((code, v)) => {
            ctx.invalidate_status();
            if (200..300).contains(&code) {
                json_ok(s, v)
            } else {
                json_resp(s, code.clamp(400, 599) as u16, &v)
            }
        }
        Err(e) => {
            ctx.log(&format!("pipe {method} {path} 失败：{e}"));
            json_resp(
                s,
                503,
                &json!({"message": format!("SiphonGe 服务不可达：{e}"), "shell": "webview2-rust"}),
            )
        }
    }
}

/// 系统代理状态：GET 与 POST 共用一份，POST 必须回"动作之后"的状态。
fn sysproxy_json(ctx: &HostCtx) -> Value {
    match ctx.status(Duration::from_secs(2)) {
        Ok(st) => {
            let sp = &st["sysproxy"];
            let core = &st["core"];
            json!({
                "enabled": sp["enable"].as_i64().unwrap_or(0) == 1
                    || sp["enable"].as_bool().unwrap_or(false),
                "server": sp["server"].clone(),
                "override": "",
                "port": core["mixed_port"].as_u64().unwrap_or(0),
                "ours": sp["ours"].as_bool().unwrap_or(false),
                "backup": true,
                "owner": "service",
                "shell": "webview2-rust"
            })
        }
        Err(e) => json!({
            "enabled": false, "server": "", "override": "", "port": 0,
            "ours": false, "backup": false, "owner": "unknown",
            "error": e, "shell": "webview2-rust"
        }),
    }
}

/// 出口 IP 情报：从宿主自己经内核 mixed-port 去问，不依赖内核是否有这个接口。
///
/// 只做"是什么、在哪、谁家的"，不做纯净度评分——那种分数没有可靠数据源，
/// 编一个数字比不显示更糟。
fn ipinfo(s: &mut TcpStream, ctx: &HostCtx) -> std::io::Result<()> {
    let port = ctx
        .status(Duration::from_secs(2))
        .ok()
        .and_then(|st| st["core"]["mixed_port"].as_u64())
        .filter(|p| *p > 0)
        .unwrap_or(17890);
    let proxy = format!("127.0.0.1:{port}");
    let started = std::time::Instant::now();

    let mut errs: Vec<String> = Vec::new();
    for (url, name) in [
        ("https://ipwho.is/", "ipwho.is"),
        (
            "http://ip-api.com/json/?lang=zh-CN&fields=status,country,regionName,city,isp,as,query",
            "ip-api",
        ),
        ("https://api.ip.sb/geoip", "ip.sb"),
    ] {
        match crate::host_ops::http_get_via(url, Some(&proxy), 64 * 1024, 6) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let v: Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        errs.push(format!("{name} 返回非 JSON：{e}"));
                        continue;
                    }
                };
                let ip = v["query"].as_str().or(v["ip"].as_str()).unwrap_or("");
                if ip.is_empty() {
                    errs.push(format!("{name} 没有返回 IP"));
                    continue;
                }
                let country = v["country"].as_str().unwrap_or("");
                let region = v["regionName"]
                    .as_str()
                    .or(v["region"].as_str())
                    .unwrap_or("");
                let city = v["city"].as_str().unwrap_or("");
                let isp = v["isp"]
                    .as_str()
                    .or(v["connection"]["isp"].as_str())
                    .or(v["organization"].as_str())
                    .or(v["asn_organization"].as_str())
                    .unwrap_or("");
                let asn = v["as"]
                    .as_str()
                    .map(|a| a.to_string())
                    .or_else(|| {
                        v["connection"]["asn"]
                            .as_u64()
                            .or(v["asn"].as_u64())
                            .map(|n| format!("AS{n}"))
                    })
                    .unwrap_or_default();
                return json_ok(
                    s,
                    json!({
                        "ok": true,
                        "ip": ip,
                        "country": country,
                        "region": region,
                        "city": city,
                        "isp": isp,
                        "asn": asn,
                        "source": name,
                        "via": proxy,
                        "latency_ms": started.elapsed().as_millis() as u64,
                        "ts": now_ms(),
                    }),
                );
            }
            Err(e) => errs.push(format!("{name}：{e}")),
        }
    }
    let last_err = errs.join("；");
    ctx.log(&format!("ipinfo 失败：{last_err}"));
    json_resp(
        s,
        502,
        &json!({"ok": false, "message": format!("出口 IP 查询失败：{last_err}"), "via": proxy}),
    )
}

/// 订阅导入：下载 → 落候选 → 事务验证 → 记订阅。
///
/// 下载期间把内核切到 direct：订阅服务器往往就在"被规则代理"的域名里，
/// 不切的话会出现 core 通过自己的代理去下载自己的配置这种套娃。
fn import_subscription(s: &mut TcpStream, ctx: &HostCtx, body: &[u8]) -> std::io::Result<()> {
    let v = body_json(body);
    let raw = v["url"].as_str().unwrap_or("").trim().to_string();
    if raw.is_empty() {
        return json_resp(s, 400, &json!({"message": "缺少订阅 URL"}));
    }
    let parsed = match url::Url::parse(&raw) {
        Ok(u) => u,
        Err(e) => return json_resp(s, 400, &json!({"message": format!("订阅 URL 无效：{e}")})),
    };
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return json_resp(s, 400, &json!({"message": "订阅只支持 http/https 绝对地址"}));
    }

    const LIMIT: usize = 8 * 1024 * 1024;
    let old_mode = ctx
        .pipe
        .call("GET", "/configs", None)
        .ok()
        .and_then(|(_, cfg)| cfg["mode"].as_str().map(|m| m.to_string()));
    let mut switched = false;
    if old_mode.as_deref() != Some("direct") {
        switched = ctx
            .pipe
            .call("PATCH", "/configs", Some(&json!({"mode": "direct"})))
            .is_ok();
    }
    ctx.log(&format!("订阅下载开始（direct 切换={switched}）：{}", redact_url(&raw)));
    let got = host_ops::http_get(&raw, LIMIT, 25);
    if let Some(m) = old_mode {
        let _ = ctx.pipe.call("PATCH", "/configs", Some(&json!({"mode": m})));
    }
    let data = match got {
        Ok(d) => d,
        Err(e) => {
            ctx.log(&format!("订阅下载失败：{e}"));
            return json_resp(s, 502, &json!({"message": e}));
        }
    };
    let text = match String::from_utf8(data) {
        Ok(t) => t,
        Err(_) => return json_resp(s, 502, &json!({"message": "订阅内容不是 UTF-8 文本"})),
    };

    // 候选配置与订阅记录统一定 %ProgramData%\SiphonGe 下：
    // 安装到 %ProgramFiles% 后程序目录对普通用户只读，宿主（非提权）不能往里写；
    // 而 ProgramData 根允许 Users 建子目录，安装器预建并只给 candidates/subscriptions 写权限，
    // state\ 与 config\ 仍是 SYSTEM/Administrators 全权 —— 低权限进程改不了 tun.state / last-good。
    let dir = user_data_dir("candidates");
    let (cand, sha, nodes) = match host_ops::write_candidate(&dir, &text) {
        Ok(v) => v,
        Err(e) => return json_resp(s, 422, &json!({"message": e})),
    };
    let req = json!({
        "path": cand.display().to_string(),
        "sha256": sha,
        "verify_seconds": 10,
        "dry_run": false
    });
    match ctx.pipe.call("POST", "/config/transaction", Some(&req)) {
        Ok((code, resp)) if (200..300).contains(&code) => {
            ctx.invalidate_status();
            let sub = json!({
                "url": redact_url(&raw),
                // urlRaw 只落在本机 ProgramData 的 subscription.json：
                // "刷新订阅"必须用原始地址，而界面/日志/诊断包一律只看脱敏后的 url。
                "urlRaw": raw,
                "importedAt": iso_now(),
                "nodes": nodes,
                "path": cand.display().to_string(),
                "sha256": sha
            });
            let sub_dir = user_data_dir("subscriptions");
            let _ = fs::write(
                sub_dir.join("subscription.json"),
                serde_json::to_vec_pretty(&sub).unwrap_or_default(),
            );
            ctx.log(&format!("订阅导入成功：{nodes} 个节点，sha256={sha}"));
            json_ok(
                s,
                json!({
                    "ok": true,
                    "nodes": nodes,
                    "reloaded": true,
                    "path": cand.display().to_string(),
                    "sha256": sha,
                    "transaction": resp,
                    "shell": "webview2-rust"
                }),
            )
        }
        Ok((code, resp)) => {
            ctx.log(&format!("订阅配置事务未通过：{code} {resp}"));
            json_resp(
                s,
                502,
                &json!({"message": "订阅配置未通过事务验证，已丢弃", "detail": resp, "nodes": nodes}),
            )
        }
        Err(e) => json_resp(
            s,
            503,
            &json!({"message": format!("提交配置事务失败：{e}"), "nodes": nodes}),
        ),
    }
}

/// 导出诊断包：日志 + 脱敏配置 + 状态快照，打包成 zip 返回路径。
fn export_diagnostics(s: &mut TcpStream, ctx: &HostCtx) -> std::io::Result<()> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    if let Ok(txt) = fs::read_to_string(&ctx.config_path) {
        entries.push(("config.yaml（已脱敏）".into(), host_ops::redact_config(&txt).into_bytes()));
    }
    if let Ok(txt) = fs::read_to_string(&ctx.log_path) {
        entries.push(("shell.log".into(), txt.into_bytes()));
    }
    if let Ok((_, st)) = ctx.pipe.call("GET", "/status", None) {
        entries.push(("status.json".into(), serde_json::to_vec_pretty(&st).unwrap_or_default()));
    }
    if let Some(base) = ctx.config_path.parent().and_then(|d| d.parent()) {
        for sub in ["logs", "state"] {
            let dir = base.join(sub);
            if let Ok(rd) = fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_file() {
                        if let Ok(md) = e.metadata() {
                            if md.len() > 8 * 1024 * 1024 {
                                continue;
                            }
                        }
                        if let Ok(data) = fs::read(&p) {
                            let name = p
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default();
                            entries.push((format!("{sub}/{name}"), data));
                        }
                    }
                }
            }
        }
    }
    if entries.is_empty() {
        return json_resp(s, 404, &json!({"message": "没有可导出的诊断材料（路径可能不存在）"}));
    }
    let out_dir = ctx
        .config_path
        .parent()
        .map(|d| d.join("diag"))
        .unwrap_or_else(std::env::temp_dir);
    match host_ops::export_diagnostics(&entries, &out_dir) {
        Ok(p) => {
            ctx.log(&format!("诊断包已导出：{}", p.display()));
            json_ok(
                s,
                json!({"ok": true, "path": p.display().to_string(), "files": entries.len()}),
            )
        }
        Err(e) => json_resp(s, 500, &json!({"message": e})),
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=')?;
        if k == key {
            return Some(percent_decode(v));
        }
    }
    None
}

fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' | b'/' | b'\\' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 日志里出现订阅地址时只留主机名：链接本身常常就是凭据。
fn redact_url(u: &str) -> String {
    match url::Url::parse(u) {
        Ok(p) => format!("{}://{}/***", p.scheme(), p.host_str().unwrap_or("?")),
        Err(_) => "***".into(),
    }
}

/// 宿主自己的可写目录（候选配置 / 订阅记录）。
///
/// 为什么不是 config 同级：装到 %ProgramFiles% 后程序目录对普通用户只读，
/// 宿主非提权写不进去。ProgramData 根允许 Users 建子目录，安装器再只把
/// `candidates`、`subscriptions` 标成 users-modify，`state`、`config` 保持只读，
/// 这样"能导入订阅"和"低权限进程改不了 tun.state/last-good"两件事同时成立。
fn user_data_dir(sub: &str) -> PathBuf {
    let root = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."));
    let p = root.join("SiphonGe").join(sub);
    let _ = fs::create_dir_all(&p);
    p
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
