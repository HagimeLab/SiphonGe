//! 宿主侧的"系统动作"实现：订阅下载（WinHTTP）、开机自启（注册表）、诊断打包（zip）。
//!
//! 归属原则：这些都是**用户态**动作（下载、写 HKCU、读日志打包），不碰系统代理、
//! 不建网卡、不杀内核——那些必须走命名管道交给 SYSTEM 服务（见 server.rs /host/* 写路由）。
//!
//! 不引入 TLS/zip 依赖的原因：宿主是单文件桌面程序，WinHTTP 与"仅存储"的 zip
//! 写起来都只有几十行，而 rustls/zip 会带来一串传递依赖与体积。

#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

// ---------------- 订阅下载 ----------------

/// WinHTTP 下载：跟随系统代理设置、支持 https、带总大小上限。
pub fn http_get(url: &str, limit: usize, timeout_secs: u32) -> Result<Vec<u8>, String> {
    http_get_via(url, None, limit, timeout_secs)
}

/// 同一个 GET，但可以显式指定代理（`127.0.0.1:17890`）。
///
/// 出口 IP 探测必须走内核 mixed-port：系统代理关着、或者只开了 TUN 的时候，
/// "跟随系统代理"会绕开代理直连，量到的是本机 IP 而不是节点出口。
#[allow(unused_assignments)] // result 在读取循环里分支赋值后 break，初始值只为类型标注
pub fn http_get_via(
    url: &str,
    proxy: Option<&str>,
    limit: usize,
    timeout_secs: u32,
) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    use windows_sys::Win32::Foundation::GetLastError;

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let url_w = wide(url);
    let proxy_w = proxy.map(|p| wide(p));

    unsafe {
        let session = WinHttpOpen(
            wide("SiphonGe/0.2").as_ptr(),
            match proxy_w {
                Some(_) => WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                None => WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            },
            proxy_w.as_ref().map(|p| p.as_ptr()).unwrap_or(std::ptr::null()),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err(format!("WinHttpOpen 失败（错误码 {}）", GetLastError()));
        }
        let _ = WinHttpSetTimeouts(session, timeout_secs as i32 * 1000, timeout_secs as i32 * 1000, timeout_secs as i32 * 1000, timeout_secs as i32 * 1000);

        // 先解析 URL 拿到 host/port/path：WinHttpCrackUrl 会填好各段指针。
        let mut comps: URL_COMPONENTS = std::mem::zeroed();
        comps.dwStructSize = std::mem::size_of::<URL_COMPONENTS>() as u32;
        let mut host_buf = vec![0u16; 256];
        let mut path_buf = vec![0u16; 4096];
        let mut extra_buf = vec![0u16; 512];
        comps.lpszHostName = host_buf.as_mut_ptr();
        comps.dwHostNameLength = host_buf.len() as u32;
        comps.lpszUrlPath = path_buf.as_mut_ptr();
        comps.dwUrlPathLength = path_buf.len() as u32;
        comps.lpszExtraInfo = extra_buf.as_mut_ptr();
        comps.dwExtraInfoLength = extra_buf.len() as u32;
        if WinHttpCrackUrl(url_w.as_ptr(), 0, 0, &mut comps) == 0 {
            WinHttpCloseHandle(session);
            return Err(format!("URL 无法解析：{url}"));
        }
        let host = String::from_utf16_lossy(&host_buf[..comps.dwHostNameLength as usize]);
        let mut path = String::from_utf16_lossy(&path_buf[..comps.dwUrlPathLength as usize]);
        if comps.dwExtraInfoLength > 0 {
            path.push_str(&String::from_utf16_lossy(
                &extra_buf[..comps.dwExtraInfoLength as usize],
            ));
        }
        // INTERNET_SCHEME_HTTP=1 / HTTPS=2。之前写成 `== 1`，
        // 结果 https 不加 SECURE（明文打到 443，被回
        // "The plain HTTP request was sent to HTTPS port"），
        // http 反而去 TLS 握手（12002 超时）——订阅下载同样受影响。
        let https = comps.nScheme == 2;

        let conn = WinHttpConnect(
            session,
            wide(&host).as_ptr(),
            comps.nPort as u16,
            0,
        );
        if conn.is_null() {
            WinHttpCloseHandle(session);
            return Err(format!("连接主机失败：{host}"));
        }
        let flags = if https { WINHTTP_FLAG_SECURE } else { 0 };
        let req = WinHttpOpenRequest(
            conn,
            wide("GET").as_ptr(),
            wide(&path).as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        );
        if req.is_null() {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err("创建请求失败".into());
        }
        // 只认普通响应：禁用自动跳转可以避免"跳到内网地址"这类 SSRF 变体。
        let mut redirect = 0u32;
        WinHttpSetOption(
            req,
            WINHTTP_OPTION_REDIRECT_POLICY,
            &mut redirect as *mut _ as *mut _,
            4,
        );
        // 有些 IP 情报站对 WinHTTP 默认 UA / 缺 Accept 会直接回 400，
        // 这里显式带上浏览器同款头，既提高兼容性也避免被当成脚本流量。
        let extra = wide("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) SiphonGe/0.2\r\nAccept: application/json, text/plain, */*\r\n");
        let extra_len = (extra.len() - 1) as u32;
        let mut result: Result<Vec<u8>, String> = Err("未执行".into());
        if WinHttpSendRequest(req, extra.as_ptr(), extra_len, std::ptr::null_mut(), 0, 0, 0) != 0
            && WinHttpReceiveResponse(req, std::ptr::null_mut()) != 0
        {
            let mut status = 0u32;
            let mut len = 4u32;
            WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                &mut status as *mut _ as *mut _,
                &mut len,
                std::ptr::null_mut(),
            );
            if status == 200 {
                let mut out = Vec::new();
                let mut buf = vec![0u8; 65536];
                loop {
                    let mut got = 0u32;
                    if WinHttpReadData(req, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut got) == 0 {
                        result = Err(format!("读取响应失败（错误码 {}）", GetLastError()));
                        break;
                    }
                    if got == 0 {
                        result = Ok(out);
                        break;
                    }
                    out.extend_from_slice(&buf[..got as usize]);
                    if out.len() > limit {
                        result = Err(format!("响应超过 {} MiB 上限", limit / 1024 / 1024));
                        break;
                    }
                }
            } else {
                // 把响应体前 160 字节带出来：400/403 到底是代理拒的、还是站点拒的，
                // 只有看 body 才能分辨。
                let mut snippet = String::new();
                let mut buf = vec![0u8; 4096];
                let mut got = 0u32;
                while snippet.len() < 160
                    && WinHttpReadData(req, buf.as_mut_ptr() as *mut _, buf.len() as u32, &mut got) != 0
                    && got > 0
                {
                    snippet.push_str(&String::from_utf8_lossy(&buf[..got as usize]));
                }
                let snippet: String = snippet.trim().chars().take(160).collect();
                result = Err(if snippet.is_empty() {
                    format!("HTTP {status}")
                } else {
                    format!("HTTP {status}：{snippet}")
                });
            }
        } else {
            result = Err(format!("请求失败（错误码 {}）", GetLastError()));
        }
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        result
    }
}

// ---------------- 候选配置 ----------------

/// 把订阅内容落到候选目录：返回 (路径, sha256, 节点数)。
///
/// 只接受"完整 Clash 配置"（含顶层 `proxies:`）：把任意文本写进候选目录等于
/// 让内核去解析垃圾，事务验证只会把好好的配置回滚掉。节点数按 `  - name:`
/// 风格统计（比完整 YAML 解析便宜，且只用于界面展示）。
pub fn write_candidate(dir: &Path, body: &str) -> Result<(PathBuf, String, usize), String> {
    if !body.contains("\nproxies:") && !body.starts_with("proxies:") {
        return Err("订阅内容不是 Clash 配置（缺少顶层 proxies:）".into());
    }
    fs::create_dir_all(dir).map_err(|e| format!("创建候选目录失败：{e}"))?;
    let name = format!("candidate-{}.yaml", unix_now());
    let path = dir.join(name);
    fs::write(&path, body).map_err(|e| format!("写候选配置失败：{e}"))?;
    let sha = sha256_hex(body.as_bytes());
    Ok((path, sha, count_nodes(body)))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn count_nodes(body: &str) -> usize {
    let mut inside = false;
    let mut n = 0usize;
    for line in body.lines() {
        if line.starts_with("proxies:") {
            inside = true;
            continue;
        }
        if inside {
            if line.starts_with("proxy-groups:") || (!line.starts_with(' ') && !line.trim().is_empty()) {
                break;
            }
            let t = line.trim_start();
            if t.starts_with("- name:") || t.starts_with("- {name:") {
                n += 1;
            }
        }
    }
    n
}

// ---------------- 开机自启 ----------------

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "SiphonGe";

pub fn autostart_set(enable: bool, minimized: bool) -> Result<(), String> {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let key_w = wide(RUN_KEY);
    let val_w = wide(RUN_VALUE);
    unsafe {
        let mut key: HKEY = std::mem::zeroed();
        let rc = RegOpenKeyExW(HKEY_CURRENT_USER, key_w.as_ptr(), 0, KEY_SET_VALUE, &mut key);
        if rc != ERROR_SUCCESS {
            return Err(format!("打开 HKCU Run 失败（错误码 {rc}）"));
        }
        let out = if enable {
            let exe = std::env::current_exe().map_err(|e| format!("定位自身路径失败：{e}"))?;
            let mut cmdline = format!("\"{}\"", exe.display());
            if minimized {
                cmdline.push_str(" --minimized");
            }
            let data = wide(&cmdline);
            let bytes = (data.len() - 1) * 2; // 不含结尾 NUL
            let rc = RegSetValueExW(
                key,
                val_w.as_ptr(),
                0,
                REG_SZ,
                data.as_ptr() as *const u8,
                bytes as u32,
            );
            if rc == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(format!("写 HKCU Run 失败（错误码 {rc}）"))
            }
        } else {
            let rc = RegDeleteValueW(key, val_w.as_ptr());
            if rc == ERROR_SUCCESS || rc == 2 {
                Ok(()) // 2 = ERROR_FILE_NOT_FOUND，本来就没开
            } else {
                Err(format!("删除 HKCU Run 失败（错误码 {rc}）"))
            }
        };
        RegCloseKey(key);
        out
    }
}

pub fn autostart_get() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
    };
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    unsafe {
        let mut key: HKEY = std::mem::zeroed();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide(RUN_KEY).as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        ) != 0
        {
            return false;
        }
        let mut buf = vec![0u8; 2048];
        let mut len = buf.len() as u32;
        let rc = RegQueryValueExW(
            key,
            wide(RUN_VALUE).as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            &mut len,
        );
        RegCloseKey(key);
        rc == 0 && len > 2
    }
}

// ---------------- 诊断导出 ----------------

/// 打包诊断信息成 .zip（仅存储，不压 deflate：日志本来就压不动，省一个依赖）。
///
/// 配置必须脱敏：secret、节点密码/UUID、订阅 URL 的 token 段都擦掉，
/// 否则"导出发给客服"等于把整份凭据送出去。
pub fn export_diagnostics(entries: &[(String, Vec<u8>)], out_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("创建导出目录失败：{e}"))?;
    let path = out_dir.join(format!("siphonge-diag-{}.zip", unix_now()));
    let mut zip = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let crc = crc32(data);
        let off = zip.len() as u32;
        let name_b = name.as_bytes();
        // local file header
        zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 flag
        zip.extend_from_slice(&0u16.to_le_bytes()); // store
        zip.extend_from_slice(&0u16.to_le_bytes()); // time
        zip.extend_from_slice(&0u16.to_le_bytes()); // date
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(name_b);
        zip.extend_from_slice(data);
        // central directory entry
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&off.to_le_bytes());
        central.extend_from_slice(name_b);
    }
    let cd_off = zip.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    zip.extend_from_slice(&central);
    zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_off.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    fs::write(&path, &zip).map_err(|e| format!("写诊断包失败：{e}"))?;
    Ok(path)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// 脱敏：保留结构，值一律换成 `***`；订阅链接只留主机名。
pub fn redact_config(text: &str) -> String {
    let secret_keys = [
        "secret:", "password:", "uuid:", "auth:", "token:", "private-key:", "psk:",
        "public-key:", "servername:",
    ];
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let t = line.trim_start();
        let mut replaced = false;
        for k in secret_keys {
            if t.starts_with(k) && t.len() > k.len() {
                let indent = &line[..line.len() - t.len()];
                out.push_str(&format!("{indent}{k} \"***\"\n"));
                replaced = true;
                break;
            }
        }
        if replaced {
            continue;
        }
        if t.starts_with("url:") && (t.contains("http://") || t.contains("https://")) {
            let indent = &line[..line.len() - t.len()];
            let host = t
                .split("://")
                .nth(1)
                .and_then(|s| s.split(['/', '?']).next())
                .unwrap_or("***");
            out.push_str(&format!("{indent}url: \"https://{host}/***\"\n"));
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_hides_secrets_and_urls() {
        let src = "mixed-port: 7890\nsecret: abc123\nproxies:\n  - name: n1\n    password: p@ss\nuuid: 1111-2222\nurl: \"https://sub.example.com/api/v1/client?token=deadbeef\"\n";
        let out = redact_config(src);
        assert!(!out.contains("abc123"), "secret 未脱敏: {out}");
        assert!(!out.contains("p@ss"), "节点密码未脱敏: {out}");
        assert!(!out.contains("1111-2222"), "uuid 未脱敏: {out}");
        assert!(!out.contains("deadbeef"), "订阅 token 未脱敏: {out}");
        assert!(out.contains("mixed-port: 7890"), "非敏感字段不能被改: {out}");
        assert!(out.contains("sub.example.com"), "订阅主机名应保留用于定位: {out}");
    }

    #[test]
    fn candidate_requires_proxies_block() {
        let dir = std::env::temp_dir().join("sg-cand-test");
        assert!(write_candidate(&dir, "hello world").is_err());
        let (p, sha, n) = write_candidate(&dir, "port: 7890\nproxies:\n  - name: a\n  - name: b\nproxy-groups: []\n").unwrap();
        assert_eq!(n, 2);
        assert_eq!(sha.len(), 64);
        assert!(p.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zip_has_valid_signature() {
        let dir = std::env::temp_dir().join("sg-diag-test");
        let p = export_diagnostics(&[("a.log".into(), b"hello".to_vec())], &dir).unwrap();
        let b = std::fs::read(&p).unwrap();
        assert_eq!(&b[..4], b"PK\x03\x04");
        assert_eq!(&b[b.len() - 22..b.len() - 18], b"PK\x05\x06");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

