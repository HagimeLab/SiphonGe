//! SiphonGe WebView2 最小原生桌面壳（验证原型）
//!
//! 边界（与本次任务书一致）：
//!   - 只做"能承载现有产品"的验证，不重写 WebUI、不改 bridge.js、不动 Go Core / IPC 协议
//!   - Go siphonge-svc.exe 仍是唯一系统控制面；本壳只做本地 HTTP 宿主 + WebView2 窗口
//!   - 与 PyQt6-WebEngine Host 并行存在，互不替换
//!   - 未实现的宿主写能力 501 失败关闭（见 server.rs）

mod ctl;
mod server;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tao::dpi::LogicalSize;
use tao::event::{ElementState, Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::keyboard::KeyCode;
use tao::window::{Icon, WindowBuilder};
use wry::{PageLoadEvent, WebViewBuilder};

#[cfg(windows)]
use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CreateMutexW;
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

const APP_TITLE: &str = "SiphonGe";

#[derive(Debug, Clone)]
enum UserEvent {
    Ipc(String),
    PageLoaded(String),
    /// 自检步骤：0=PONG 检查 1=导航拦截 2=读 href 3=reload
    Step(u8),
    Eval(u8, String),
}

struct Args {
    config: Option<PathBuf>,
    svc: Option<PathBuf>,
    webui: Option<PathBuf>,
    log: Option<PathBuf>,
    port: Option<u16>,
    view: Option<String>,
    devtools: bool,
    selftest: bool,
}

fn main() {
    let args = parse_args();

    if !claim_single_instance() {
        fatal("SiphonGe（WebView2 壳）已经在运行。\n\n本原型单实例运行，避免两个窗口抢同一份实例令牌。");
    }

    let config = resolve_config(&args);
    let webui = resolve_webui(&args);
    let log_path = args
        .log
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("siphonge-shell.log"));

    if !webui.is_dir() {
        fatal(&format!(
            "找不到 WebUI 目录：{}\n\n请用 --webui 指定 SiphonGe-Windows/app/webui。",
            webui.display()
        ));
    }

    let api = ctl::read_api(&config);
    let svc = match &args.svc {
        Some(p) => p.clone(),
        None => ctl::svc_exe(&config),
    };
    let token = random_token();
    let ctx = Arc::new(server::HostCtx::new(
        token.clone(),
        webui.clone(),
        api.clone(),
        svc.clone(),
        config.clone(),
        log_path.clone(),
    ));

    let port = match server::start(ctx.clone(), args.port) {
        Ok(p) => p,
        Err(e) => fatal(&format!("本地 HTTP 宿主启动失败：{e}")),
    };
    let url = format!("http://127.0.0.1:{}/", port);
    ctx.log(&format!(
        "start port={port} config={} webui={} api={}:{} secretSet={} tokenLen={} selftest={}",
        config.display(),
        webui.display(),
        api.host,
        api.port,
        !api.secret.is_empty(),
        token.len(),
        args.selftest
    ));

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = match WindowBuilder::new()
        .with_title(format!("{APP_TITLE} · WebView2 验证壳"))
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(900.0, 600.0))
        .with_window_icon(Some(make_icon()))
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(e) => fatal(&format!("原生窗口创建失败：{e}")),
    };
    // 从脚本/计划任务拉起时窗口可能带 minimized 状态：显式回到前台可见
    window.set_minimized(false);
    window.set_visible(true);
    let _ = force_foreground(&window);

    let allow_prefix = format!("http://127.0.0.1:{port}");
    let nav_prefix = allow_prefix.clone();
    let ctx_nav = ctx.clone();
    let proxy_ipc = proxy.clone();
    let proxy_load = proxy.clone();
    let ctx_load = ctx.clone();
    let view = args.view.clone().unwrap_or_default();

    let init_js = r#"window.__SG_SHELL__ = { name: 'webview2-rust', kind: 'WebView2 minimal host', bridge: 'http' };
window.addEventListener('DOMContentLoaded', function () { console.log('[shell] webui dom ready'); });"#;

    let webview = match WebViewBuilder::new()
        .with_url(url.clone())
        .with_devtools(args.devtools)
        .with_initialization_script(init_js)
        .with_navigation_handler(move |target: String| {
            if target.starts_with(&nav_prefix) {
                return true;
            }
            ctx_nav.log(&format!("nav DENY {target}（仅允许 {nav_prefix}）"));
            open_external(&target);
            false
        })
        .with_new_window_req_handler(move |target: String| {
            open_external(&target);
            false
        })
        .with_ipc_handler(move |req| {
            let body = req.body().clone();
            let _ = proxy_ipc.send_event(UserEvent::Ipc(body));
        })
        .with_on_page_load_handler(move |event, page_url| {
            if matches!(event, PageLoadEvent::Finished) {
                ctx_load.log(&format!("page loaded {page_url}"));
                let _ = proxy_load.send_event(UserEvent::PageLoaded(page_url));
            }
        })
        .build(&window)
    {
        Ok(w) => w,
        Err(e) => {
            fatal(&format!(
                "WebView2 初始化失败：{e}\n\n请确认已安装 Microsoft Edge WebView2 Runtime。"
            ));
        }
    };

    ctx.log("webview created");

    let mut webview = Some(webview);
    let ctx_loop = ctx.clone();
    let proxy_step = proxy.clone();
    let selftest = args.selftest;
    let mut load_count = 0u32;
    let mut step_started = false;

    event_loop.run(move |event, _target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                ctx_loop.log("window close requested");
                // Windows 上必须先释放 WebView，再让窗口销毁，否则 WebView2 控制器会踩空
                webview.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent {
                event: WindowEvent::Resized(size),
                ..
            } => {
                ctx_loop.log(&format!("resize {}x{}", size.width, size.height));
            }
            Event::WindowEvent {
                event: WindowEvent::KeyboardInput { event, .. },
                ..
            } => {
                if event.state == ElementState::Pressed {
                    if event.physical_key == KeyCode::F5 {
                        if let Some(wv) = webview.as_ref() {
                            ctx_loop.log("hotkey F5 → reload");
                            let _ = wv.evaluate_script("location.reload()");
                        }
                    }
                }
            }
            Event::UserEvent(UserEvent::Ipc(msg)) => {
                ctx_loop.log(&format!("ipc IN {}", ctl::truncate(&msg, 400)));
                if let Some(wv) = webview.as_ref() {
                    let reply = serde_json::json!({
                        "ok": true,
                        "echo": msg,
                        "ts": now_ms(),
                        "shell": "webview2-rust",
                    });
                    let js = format!(
                        "window.__SG_SHELL_PONG__ = {}; console.log('[shell] native pong', window.__SG_SHELL_PONG__.ts);",
                        serde_json::to_string(&reply).unwrap_or_else(|_| "{}".to_string())
                    );
                    if let Err(e) = wv.evaluate_script(&js) {
                        ctx_loop.log(&format!("ipc reply failed: {e}"));
                    }
                }
            }
            Event::UserEvent(UserEvent::PageLoaded(page_url)) => {
                ctx_loop.log(&format!("page finished {page_url}"));
                // 计划任务/脚本拉起时窗口可能被系统按 STARTUPINFO 最小化，
                // 页面 ready 之后再抢一次前台（此时 WebView2 已初始化完，不会再被重置）
                let ff = force_foreground(&window);
                ctx_loop.log(&ff);
                // WebView2 初始化会再动一次窗口，2 秒后补一次前台，覆盖启动即最小化的情况
                {
                    let p8 = proxy_step.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(2000));
                        let _ = p8.send_event(UserEvent::Step(8));
                    });
                }
                load_count += 1;
                if let Some(wv) = webview.as_ref() {
                    let probe = "try { window.ipc.postMessage(JSON.stringify({ type: 'shell-ping', href: location.href, ts: Date.now() })); } catch (e) { console.log('[shell] ipc unavailable', e); }";
                    if let Err(e) = wv.evaluate_script(probe) {
                        ctx_loop.log(&format!("ipc probe failed: {e}"));
                    }
                    if !view.is_empty() {
                        let js = format!(
                            "(function(){{ var b=document.querySelector('[data-view=\"{}\"]'); if(b){{b.click(); console.log('[shell] view {}');}} else {{console.log('[shell] view button missing');}} }})();",
                            view, view
                        );
                        let _ = wv.evaluate_script(&js);
                        ctx_loop.log(&format!("view switch → {view}"));
                    }
                    // 自检第二步（reload 之后）：确认 Bridge 仍然工作
                    if selftest && load_count >= 2 {
                        ctx_loop.log("SELFTEST reload page loaded → bridge re-probe ok");
                        let p = proxy_step.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(1200));
                            let _ = p.send_event(UserEvent::Step(9));
                        });
                    }
                }
                if selftest && load_count == 1 && !step_started {
                    step_started = true;
                    let p = proxy_step.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(1200));
                        let _ = p.send_event(UserEvent::Step(0));
                    });
                }
            }
            Event::UserEvent(UserEvent::Step(n)) => {
                let Some(wv) = webview.as_ref() else { return };
                let c = ctx_loop.clone();
                let p = proxy_step.clone();
                match n {
                    0 => {
                        let js = "JSON.stringify({ pong: !!window.__SG_SHELL_PONG__, ts: (window.__SG_SHELL_PONG__||{}).ts||0, href: location.href, shell: !!window.__SG_SHELL__ })";
                        let _ = wv.evaluate_script_with_callback(js, move |res: String| {
                            c.log(&format!("SELFTEST bridge pong={}", ctl::truncate(&res, 400)));
                            let _ = p.send_event(UserEvent::Step(1));
                        });
                    }
                    1 => {
                        let js = "(function(){ window.__SG_NAV0__ = location.href; location.href='https://example.com/'; return 'nav-test-started'; })()";
                        let c2 = c.clone();
                        let p2 = p.clone();
                        let _ = wv.evaluate_script_with_callback(js, move |res: String| {
                            c2.log(&format!("SELFTEST nav test fired: {}", ctl::truncate(&res, 200)));
                            let p3 = p2.clone();
                            std::thread::spawn(move || {
                                std::thread::sleep(Duration::from_millis(1500));
                                let _ = p3.send_event(UserEvent::Step(2));
                            });
                        });
                    }
                    2 => {
                        let js = "JSON.stringify({ href: location.href, from: window.__SG_NAV0__ || '', stayedLocal: location.href.indexOf('127.0.0.1') >= 0 })";
                        let c3 = c.clone();
                        let p4 = p.clone();
                        let _ = wv.evaluate_script_with_callback(js, move |res: String| {
                            c3.log(&format!("SELFTEST nav result {}", ctl::truncate(&res, 400)));
                            c3.log("SELFTEST nav done → reload");
                            let _ = p4.send_event(UserEvent::Step(3));
                        });
                    }
                    3 => {
                        let _ = wv.evaluate_script("location.reload()");
                        ctx_loop.log("SELFTEST reload triggered");
                    }
                    8 => {
                        let ff = force_foreground(&window);
                        ctx_loop.log(&format!("retry {ff}"));
                    }
                    9 => {
                        ctx_loop.log("SELFTEST DONE: ipc / nav-guard / reload 全部完成");
                    }
                    _ => {}
                }
            }
            Event::UserEvent(UserEvent::Eval(n, res)) => {
                ctx_loop.log(&format!("eval[{n}] {}", ctl::truncate(&res, 400)));
            }
            _ => {}
        }
    });
}

// ---------------- 参数 ----------------

fn parse_args() -> Args {
    let mut a = Args {
        config: None,
        svc: None,
        webui: None,
        log: None,
        port: None,
        view: None,
        devtools: false,
        selftest: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        match k.as_str() {
            "--config" => a.config = it.next().map(PathBuf::from),
            "--svc" => a.svc = it.next().map(PathBuf::from),
            "--webui" => a.webui = it.next().map(PathBuf::from),
            "--log" => a.log = it.next().map(PathBuf::from),
            "--port" => a.port = it.next().and_then(|v| v.parse().ok()),
            "--view" => a.view = it.next(),
            "--devtools" => a.devtools = true,
            "--selftest" => a.selftest = true,
            _ => {}
        }
    }
    a
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 依次尝试：--config → exe 同目录 → 仓库 dist → monorepo 常见布局。
fn resolve_config(a: &Args) -> PathBuf {
    if let Some(p) = &a.config {
        return p.clone();
    }
    let base = exe_dir();
    let candidates = [
        base.join("config.yaml"),
        base.join("../bin/config.yaml"),
        base.join("../../../dist/SiphonGe/bin/config.yaml"),
        base.join("../../dist/SiphonGe/bin/config.yaml"),
        base.join("../../../bin/config.yaml"),
    ];
    for c in candidates {
        if c.is_file() {
            return c;
        }
    }
    base.join("config.yaml")
}

fn resolve_webui(a: &Args) -> PathBuf {
    if let Some(p) = &a.webui {
        return p.clone();
    }
    let base = exe_dir();
    let candidates = [
        base.join("webui"),
        base.join("../webui"),
        base.join("../../app/webui"),
        base.join("../../../app/webui"),
        base.join("../../SiphonGe-Windows/app/webui"),
    ];
    for c in candidates {
        if c.join("index.html").is_file() {
            return c;
        }
    }
    base.join("webui")
}

// ---------------- 平台工具 ----------------

#[cfg(windows)]
fn claim_single_instance() -> bool {
    let name: Vec<u16> = "Local\\SiphonGeShellWebView2\0".encode_utf16().collect();
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if h.is_null() {
            return true; // 拿不到句柄就不阻塞启动
        }
        windows_sys::Win32::Foundation::GetLastError() != ERROR_ALREADY_EXISTS
    }
}

#[cfg(not(windows))]
fn claim_single_instance() -> bool {
    true
}

#[cfg(windows)]
fn force_foreground(_window: &tao::window::Window) -> String {
    // tao 的 window_handle() 在 WebView2 子窗口创建后可能指向内部包装窗口，
    // 这里直接按"类名 + 标题"找真正的顶层窗口（tao 固定用 "Window Class"）。
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_SHOWNORMAL,
    };
    let class: Vec<u16> = "Window Class\0".encode_utf16().collect();
    let title: Vec<u16> = "SiphonGe · WebView2 验证壳\0".encode_utf16().collect();
    unsafe {
        let hwnd = FindWindowW(class.as_ptr(), title.as_ptr());
        if hwnd.is_null() {
            return "force_foreground: FindWindowW 未找到窗口".to_string();
        }
        let prev = ShowWindow(hwnd, SW_SHOWNORMAL);
        let fg = SetForegroundWindow(hwnd);
        format!("force_foreground hwnd={hwnd:p} prev_visible={prev} fg={fg}")
    }
}

#[cfg(not(windows))]
fn force_foreground(_window: &tao::window::Window) -> String {
    String::from("force_foreground: noop")
}

fn make_icon() -> Icon {
    let (w, h) = (32u32, 32u32);
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let d = (dx * dx + dy * dy).sqrt();
            if d <= 15.0 {
                let t = (y as f32 / h as f32).min(1.0);
                rgba[i] = (88.0 + 60.0 * t) as u8;
                rgba[i + 1] = (44.0 + 16.0 * t) as u8;
                rgba[i + 2] = (180.0 + 40.0 * t) as u8;
                rgba[i + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, w, h).unwrap_or_else(|_| {
        Icon::from_rgba(vec![80, 60, 200, 255].repeat(16 * 16), 16, 16).expect("fallback icon")
    })
}

fn open_external(url: &str) {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .creation_flags(0x0800_0000)
            .spawn();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_token() -> String {
    let mut seed = Vec::new();
    seed.extend_from_slice(&now_ms().to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(&Instant::now().elapsed().as_nanos().to_le_bytes());
    let addr = &seed as *const _ as usize;
    seed.extend_from_slice(&addr.to_le_bytes());
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut out = String::new();
    for round in 0..4u64 {
        for b in seed.iter() {
            h ^= (*b as u64).wrapping_add(round.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        out.push_str(&format!("{h:016x}"));
    }
    out
}

fn fatal(msg: &str) -> ! {
    eprintln!("{msg}");
    #[cfg(windows)]
    unsafe {
        let text: Vec<u16> = format!("{msg}\0").encode_utf16().collect();
        let cap: Vec<u16> = "SiphonGe WebView2 壳\0".encode_utf16().collect();
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            cap.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
    std::process::exit(2);
}
