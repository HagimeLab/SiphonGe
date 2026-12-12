//! siphonge-svc.exe -ctl 调用封装 + config.yaml 最小解析。
//!
//! 与 SiphonGe-Windows/app/service_client.py 走同一条路径：不自己连 AF_UNIX，
//! 不新增权限面，复用服务端已有的白名单动词。

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug)]
pub struct ApiCfg {
    pub host: String,
    pub port: u16,
    pub secret: String,
}

/// 只认第 0 列的 `external-controller:` / `secret:`，够用且不会误伤嵌套块。
pub fn read_api(cfg: &Path) -> ApiCfg {
    let mut host = String::from("127.0.0.1");
    let mut port: u16 = 19190;
    let mut secret = String::new();
    if let Ok(text) = std::fs::read_to_string(cfg) {
        for line in text.lines() {
            let s = line.trim();
            if s.starts_with("external-controller:") {
                let v = s
                    .split_once(':')
                    .map(|(_, r)| r.trim().trim_matches(|c| c == '\'' || c == '"'))
                    .unwrap_or("");
                let v = v.trim_end_matches('/');
                if let Some((h, p)) = v.rsplit_once(':') {
                    let h = h.trim().trim_matches(|c| c == '[' || c == ']');
                    if !h.is_empty() {
                        host = h.to_string();
                    }
                    if let Ok(n) = p.parse::<u16>() {
                        port = n;
                    }
                } else if let Ok(n) = v.parse::<u16>() {
                    port = n;
                }
            } else if s.starts_with("secret:") {
                secret = s
                    .split_once(':')
                    .map(|(_, r)| r.trim().trim_matches(|c| c == '\'' || c == '"'))
                    .unwrap_or("")
                    .to_string();
            }
        }
    }
    if host.is_empty() || host == "*" || host == "0.0.0.0" || host == "::" {
        host = "127.0.0.1".into();
    }
    ApiCfg { host, port, secret }
}

/// config.yaml 同目录的 siphonge-svc.exe；开发布局里 bin/ 只有 core，回退到 dist。
pub fn svc_exe(cfg: &Path) -> PathBuf {
    let dir = cfg.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let candidates = [
        dir.join("siphonge-svc.exe"),
        dir.join("../dist/SiphonGe/bin/siphonge-svc.exe"),
        dir.join("../../dist/SiphonGe/bin/siphonge-svc.exe"),
        dir.join("../../../SiphonGe-Windows/dist/SiphonGe/bin/siphonge-svc.exe"),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("siphonge-svc.exe")))
            .unwrap_or_default(),
    ];
    for c in candidates {
        if c.is_file() {
            return c;
        }
    }
    dir.join("siphonge-svc.exe")
}

/// 调 `-ctl <verb>`，解析 stdout JSON。失败返回中文原因（页面直接展示）。
///
/// stdout/stderr 必须由独立线程吃掉：`-ctl config-diagnostics` 这类命令会输出
/// 几十 KB，管道缓冲区（约 4KB）写满后子进程就卡在 write 上，而主线程在
/// `try_wait` 里等它退出 —— 双方互等，最终表现为"每次都超时"。
pub fn ctl(exe: &Path, verb: &str, timeout: Duration) -> Result<Value, String> {
    if !exe.is_file() {
        return Err(format!("缺少服务二进制：{}", exe.display()));
    }
    let mut cmd = Command::new(exe);
    cmd.arg("-ctl").arg(verb);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd.spawn().map_err(|e| format!("启动 -ctl 失败：{e}"))?;
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_h = std::thread::spawn(move || drain(out_pipe));
    let err_h = std::thread::spawn(move || drain(err_pipe));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(format!("-ctl {verb} 等待失败：{e}"));
            }
        }
    }
    // 子进程已退出/被杀，读取线程会读到 EOF 并返回；这里必须有界，避免残留句柄。
    let stdout = out_h.join().unwrap_or_default();
    let stderr = err_h.join().unwrap_or_default();
    if timed_out {
        return Err(format!("-ctl {verb} 超时（{}s）", timeout.as_secs()));
    }

    let text = String::from_utf8_lossy(&stdout).trim().to_string();
    let status_ok = child
        .try_wait()
        .ok()
        .flatten()
        .map(|s| s.success())
        .unwrap_or(false);
    if !status_ok {
        let err = String::from_utf8_lossy(&stderr).trim().to_string();
        let msg = if err.is_empty() { text } else { err };
        return Err(format!("-ctl {verb} 失败：{}", truncate(&msg, 400)));
    }
    if text.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| format!("-ctl {verb} 输出不是 JSON：{e}"))
}

fn drain<R: std::io::Read>(pipe: Option<R>) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(mut p) = pipe {
        let _ = std::io::Read::read_to_end(&mut p, &mut buf);
    }
    buf
}

/// 从 config.yaml 的 `tun:` 块取 device/mtu/stack（只按缩进认，够用）。
pub fn read_tun(cfg: &Path) -> Value {
    let mut device = String::new();
    let mut mtu: u64 = 0;
    let mut stack = String::new();
    if let Ok(text) = std::fs::read_to_string(cfg) {
        let mut inside = false;
        for line in text.lines() {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if indent == 0 {
                inside = line.trim() == "tun:";
                continue;
            }
            if !inside {
                continue;
            }
            let s = line.trim();
            if let Some((k, v)) = s.split_once(':') {
                let v = v.trim().trim_matches(|c| c == '\'' || c == '"');
                match k.trim() {
                    "device" => device = v.to_string(),
                    "mtu" => mtu = v.parse().unwrap_or(0),
                    "stack" => stack = v.to_string(),
                    _ => {}
                }
            }
        }
    }
    serde_json::json!({"device": device, "mtu": mtu, "stack": stack})
}

pub fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        return s.to_string();
    }
    let cut: String = s.chars().take(n).collect();
    format!("{cut}…")
}
