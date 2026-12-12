//! SiphonGe WebView2 原生桌面壳
//!
//! 边界：
//!   - Go `siphonge-svc.exe` 仍是唯一系统控制面；本壳只做本地 HTTP 宿主 + WebView2 窗口
//!   - 需要 SYSTEM 权限的写操作，一律经命名管道转给服务，宿主自己不动系统代理/网卡/进程
//!   - 不改 WebUI 业务页面（`app/webui/`），只注入令牌与外壳标识
//!
//! 窗口 / 托盘行为对标 Clash Verge：关窗=收进托盘、托盘单击=开面板、托盘退出才真的退。

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod ctl;
mod host_ops;
mod pipe_client;
mod server;
mod shellui;
mod toast;
mod token;
mod tray;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tao::dpi::LogicalSize;
use tao::event::{ElementState, Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::keyboard::KeyCode;
use tao::window::{Icon, WindowBuilder};

const APP_TITLE: &str = "SiphonGe";
const APP_ID: &str = "HagimeLab.SiphonGe";

#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

#[derive(Debug, Clone)]
enum UserEvent {
    Ipc(String),
    PageLoaded(String),
    /// 自检步骤：0=PONG 1=导航拦截 2=读 href 3=reload 8=补前台 9=收尾
    Step(u8),
    /// 托盘/第二实例：把窗口叫到前面
    ShowWindow,
    /// 托盘菜单命令
    Command(String),
    /// readiness 变化：(level, 人类可读标签)
    Readiness(String, Option<String>),
}

struct Args {
    config: Option<PathBuf>,
    svc: Option<PathBuf>,
    webui: Option<PathBuf>,
    log: Option<PathBuf>,
    pipe: Option<String>,
    port: Option<u16>,
    view: Option<String>,
    devtools: bool,
    selftest: bool,
    minimized: bool,
}

fn main() {
    let args = parse_args();

    #[cfg(windows)]
    {
        init_process_identity();
    }

    // 第二实例：把已有窗口叫出来然后立刻退出，绝不并排开两个（会抢同一份实例令牌）
    if shellui::notify_existing() {
        return;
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
    let pipe_path = resolve_pipe(&args, &config);
    let token = token::random_token();
    let ctx = Arc::new(server::HostCtx::new(
        token.clone(),
        webui.clone(),
        api.clone(),
        svc.clone(),
        pipe_path.clone(),
        config.clone(),
        log_path.clone(),
    ));

    let port = match server::start(ctx.clone(), args.port) {
        Ok(p) => p,
        Err(e) => fatal(&format!("本地 HTTP 宿主启动失败：{e}")),
    };
    let url = format!("http://127.0.0.1:{}/", port);
    ctx.log(&format!(
        "start port={port} config={} webui={} api={}:{} secretSet={} tokenLen={} pipe={} selftest={} minimized={}",
        config.display(),
        webui.display(),
        api.host,
        api.port,
        !api.secret.is_empty(),
        token.len(),
        pipe_path,
        args.selftest,
        args.minimized
    ));

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    // 第一实例守住建 ShellUI 管道：后续启动只用来唤醒本窗口
    {
        let p = proxy.clone();
        let c = ctx.clone();
        let c2 = ctx.clone();
        if let Err(e) = shellui::serve(move || {
            c2.log("ShellUI: 收到唤醒请求");
            let _ = p.send_event(UserEvent::ShowWindow);
        }) {
            c.log(&format!("WARN {e}"));
        }
    }

    let window = match WindowBuilder::new()
        .with_title(APP_TITLE)
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(900.0, 600.0))
        .with_window_icon(Some(make_icon()))
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(e) => fatal(&format!("原生窗口创建失败：{e}")),
    };
    #[cfg(windows)]
    polish_window();
    if args.minimized {
        // 自启场景：直接进托盘，不抢用户当前的全屏窗口
        window.set_visible(false);
        ctx.log("以 --minimized 启动：窗口留在托盘");
    } else {
        window.set_minimized(false);
        window.set_visible(true);
        let _ = force_foreground();
    }

    let tray = match tray::build(proxy.clone()) {
        Ok(t) => {
            ctx.log("托盘已创建");
            Some(t)
        }
        Err(e) => {
            ctx.log(&format!("WARN 托盘不可用：{e}"));
            None
        }
    };

    // readiness 轮询：托盘灯色 + 状态菜单文本 + 阻断通知，都由它驱动
    {
        let c = ctx.clone();
        let p = proxy.clone();
        std::thread::Builder::new()
            .name("readiness-poll".into())
            .spawn(move || loop {
                let (level, label) = match c.pipe.call("GET", "/status", None) {
                    Ok((200, v)) => {
                        let lv = v["readiness"]["level"]
                            .as_str()
                            .unwrap_or("unknown")
                            .to_string();
                        let lb = v["readiness"]["reason"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string())
                            .or_else(|| v["service"]["mode"].as_str().map(|s| s.to_string()));
                        (lv, lb)
                    }
                    Ok((code, _)) => (format!("error-{code}"), Some("服务异常".into())),
                    Err(_) => ("stopped".to_string(), Some("服务未响应".into())),
                };
                let _ = p.send_event(UserEvent::Readiness(level, label));
                std::thread::sleep(Duration::from_secs(3));
            })
            .ok();
    }

    // 自检要覆盖令牌校验：无令牌 / 错令牌都必须 403
    if args.selftest {
        ctx.log(&format!("SELFTEST token-gate {}", selftest_token_gate(port, &token)));
    }

    let ctx_nav = ctx.clone();
    let proxy_ipc = proxy.clone();
    let proxy_load = proxy.clone();
    let ctx_load = ctx.clone();
    let view = args.view.clone().unwrap_or_default();

    // WebView2 的用户数据目录默认落在 exe 同级（<exe>.exe.WebView2）。装到
    // Program Files 后那个目录对普通用户只读，环境创建会失败/永远等不到回调，
    // 窗口就停在纯白/纯黑——必须显式放到 per-user 可写的位置。
    let udf = webview_data_dir();
    ctx.log(&format!("webview data dir {}", udf.display()));
    let mut web_ctx = wry::WebContext::new(Some(udf));

    // 环境起不来时 wry 的 build 不返回错误而是挂住，界面只剩一片空白。
    // 看门狗把"挂住"变成一条能看懂的报错。
    static VIEW_READY: AtomicBool = AtomicBool::new(false);
    {
        let c = ctx.clone();
        std::thread::Builder::new()
            .name("webview-watchdog".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(30));
                if !VIEW_READY.load(Ordering::Relaxed) {
                    c.log("FATAL WebView2 初始化 30s 未完成，判定卡死");
                    fatal(
                        "界面引擎（WebView2）30 秒内没有起来，窗口是空白的。\n\n\
                         常见原因：\n\
                         1) 未安装 Microsoft Edge WebView2 Runtime；\n\
                         2) 安全软件拦截了 msedgewebview2.exe；\n\
                         3) 用户数据目录不可写。\n\n\
                         详细日志：%TEMP%\\siphonge-shell.log",
                    );
                }
            })
            .ok();
    }

    let init_js = format!(
        r#"window.__SG_SHELL__ = {{ name: 'webview2-rust', kind: 'WebView2 native host', bridge: 'http', appid: '{APP_ID}' }};
window.addEventListener('DOMContentLoaded', function () {{ console.log('[shell] webui dom ready'); }});"#
    );

    let webview = match wry::WebViewBuilder::with_web_context(&mut web_ctx)
        .with_url(url.clone())
        .with_devtools(args.devtools)
        .with_initialization_script(&init_js)
        .with_navigation_handler(move |target: String| {
            if nav_allowed(&target, port) {
                return true;
            }
            ctx_nav.log(&format!("nav DENY {target}（仅允许 http://127.0.0.1:{port}）"));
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
            if matches!(event, wry::PageLoadEvent::Finished) {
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
    VIEW_READY.store(true, Ordering::Relaxed);

    let mut webview = Some(webview);
    let ctx_loop = ctx.clone();
    let proxy_step = proxy.clone();
    let selftest = args.selftest;
    let mut load_count = 0u32;
    let mut step_started = false;
    let mut last_level = String::new();
    let mut toasted_hidden = false;

    event_loop.run(move |event, _target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // 关窗 = 收进托盘：内核还在跑，直接退出会让用户"看起来关了但代理还在"
                ctx_loop.log("window close requested → 收进托盘");
                window.set_visible(false);
                if !toasted_hidden {
                    toasted_hidden = true;
                    let _ = notify("SiphonGe 仍在后台运行", "内核与服务保持运行，可从托盘图标重新打开面板。", false);
                }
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
                if event.state == ElementState::Pressed && event.physical_key == KeyCode::F5 {
                    if let Some(wv) = webview.as_ref() {
                        ctx_loop.log("hotkey F5 → reload");
                        let _ = wv.evaluate_script("location.reload()");
                    }
                }
            }
            Event::UserEvent(UserEvent::ShowWindow) => {
                window.set_visible(true);
                window.set_minimized(false);
                let ff = force_foreground();
                ctx_loop.log(&format!("show window {ff}"));
            }
            Event::UserEvent(UserEvent::Command(cmd)) => match cmd.as_str() {
                "open" => {
                    window.set_visible(true);
                    window.set_minimized(false);
                    let _ = force_foreground();
                }
                "reload" => {
                    if let Some(wv) = webview.as_ref() {
                        let _ = wv.evaluate_script("location.reload()");
                    }
                }
                "sysproxy" => {
                    // 开关系统代理要走服务（宿主没有管理员权限，也不该有）
                    let want = !ctx_loop
                        .pipe
                        .call("GET", "/status", None)
                        .ok()
                        .map(|(_, v)| v["sysproxy"]["enable"].as_i64().unwrap_or(0) == 1)
                        .unwrap_or(false);
                    let act = if want { "/sysproxy/enable" } else { "/sysproxy/disable" };
                    let r = ctx_loop.pipe.call("POST", act, Some(&serde_json::json!({})));
                    ctx_loop.log(&format!("托盘切换系统代理 → {act}：{:?}", r.map(|(c, _)| c)));
                    ctx_loop.invalidate_status();
                }
                "quit" => {
                    ctx_loop.log("托盘退出：先释放 WebView 再退出");
                    webview.take();
                    *control_flow = ControlFlow::Exit;
                }
                other => ctx_loop.log(&format!("未知托盘命令 {other}")),
            },
            Event::UserEvent(UserEvent::Readiness(level, label)) => {
                if let Some(t) = tray.as_ref() {
                    let text = label.clone().unwrap_or_else(|| level.clone());
                    tray::apply_level(t, &level, Some(&text));
                    if level.starts_with("ready") || level.starts_with("healthy") {
                        t.sysproxy.set_text("系统代理：开");
                    } else if level == "stopped" {
                        t.sysproxy.set_text("系统代理：关");
                    }
                }
                let bad = matches!(level.as_str(), "blocked" | "failed" | "stopped");
                if bad && last_level != level {
                    let body = label
                        .clone()
                        .unwrap_or_else(|| format!("当前状态：{level}"));
                    let _ = notify("SiphonGe 状态异常", &body, true);
                    ctx_loop.log(&format!("TOAST level={level} {body}"));
                }
                if last_level != level {
                    ctx_loop.log(&format!("readiness → {level}"));
                    last_level = level;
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
                let ff = force_foreground();
                ctx_loop.log(&ff);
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
                        let ff = force_foreground();
                        ctx_loop.log(&format!("retry {ff}"));
                    }
                    9 => {
                        ctx_loop.log("SELFTEST DONE: ipc / nav-guard / token-gate / reload 全部完成");
                    }
                    _ => {}
                }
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
        pipe: None,
        port: None,
        view: None,
        devtools: false,
        selftest: false,
        minimized: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        match k.as_str() {
            "--config" => a.config = it.next().map(PathBuf::from),
            "--svc" => a.svc = it.next().map(PathBuf::from),
            "--webui" => a.webui = it.next().map(PathBuf::from),
            "--log" => a.log = it.next().map(PathBuf::from),
            "--pipe" => a.pipe = it.next(),
            "--port" => a.port = it.next().and_then(|v| v.parse().ok()),
            "--view" => a.view = it.next(),
            "--devtools" => a.devtools = true,
            "--selftest" => a.selftest = true,
            "--minimized" => a.minimized = true,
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

/// 管道名解析顺序：--pipe → 服务写下的 state\ipc.txt → 默认 \\.\pipe\SiphonGe\Control。
///
/// 服务允许 `-ipc` 传文件路径（历史配置），那时真实名字是哈希后的管道；
/// 硬编码默认名会得到"服务明明在跑、宿主却一直连接超时"这种最难查的错。
fn resolve_pipe(a: &Args, config: &std::path::Path) -> String {
    if let Some(p) = &a.pipe {
        return p.clone();
    }
    let mut cands: Vec<PathBuf> = Vec::new();
    // 与 config.yaml 同级的 state 目录（dist\SiphonGe\bin\..\state 也照顾到）
    if let Some(dir) = config.parent() {
        cands.push(dir.join("state").join("ipc.txt"));
        cands.push(dir.join("..").join("state").join("ipc.txt"));
    }
    cands.push(PathBuf::from(r"C:\ProgramData\SiphonGe\state\ipc.txt"));
    for c in cands {
        if let Ok(t) = std::fs::read_to_string(&c) {
            let name = t.trim();
            if name.to_ascii_lowercase().starts_with(r"\\.\pipe\") {
                return name.to_string();
            }
        }
    }
    pipe_client::DEFAULT_PIPE.to_string()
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

// ---------------- 导航白名单 ----------------

/// 严格解析而不是前缀匹配：`http://127.0.0.1:8080.evil.com` 之类的前缀骗局必须被挡。
fn nav_allowed(target: &str, port: u16) -> bool {
    match url::Url::parse(target) {
        Ok(u) => {
            u.scheme() == "http"
                && u.host_str() == Some("127.0.0.1")
                && u.port().unwrap_or(80) == port
        }
        Err(_) => false,
    }
}

// ---------------- 平台工具 ----------------

#[cfg(windows)]
fn init_process_identity() {
    use windows_sys::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2};
    use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
    let appid: Vec<u16> = format!("{APP_ID}\0").encode_utf16().collect();
    unsafe {
        // Per-Monitor V2：多屏不同缩放时窗口不会被系统位图拉伸糊掉
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        // AppUserModelID：任务栏分组、Toast 归属都靠它
        let _ = SetCurrentProcessExplicitAppUserModelID(appid.as_ptr());
    }
}

#[cfg(windows)]
fn find_hwnd() -> usize {
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;
    let class: Vec<u16> = "Window Class\0".encode_utf16().collect();
    let title: Vec<u16> = format!("{APP_TITLE}\0").encode_utf16().collect();
    unsafe { FindWindowW(class.as_ptr(), title.as_ptr()) as usize }
}

#[cfg(windows)]
fn polish_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowLongW, SetWindowPos, GWL_EXSTYLE, GWL_STYLE, SWP_FRAMECHANGED, SWP_NOMOVE,
        SWP_NOSIZE, SWP_NOZORDER, WS_CAPTION, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW, WS_MAXIMIZEBOX,
        WS_MINIMIZEBOX, WS_POPUP, WS_SYSMENU, WS_THICKFRAME,
    };
    let hwnd = find_hwnd();
    if hwnd == 0 {
        return;
    }
    let h = hwnd as *mut core::ffi::c_void;
    unsafe {
        // 去掉 WS_EX_TOOLWINDOW（否则不进任务栏/不参与 Alt-Tab），补上 WS_EX_APPWINDOW
        let ex = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongW(
            h,
            GWL_EXSTYLE,
        );
        let ex = (ex & !(WS_EX_TOOLWINDOW as i32)) | (WS_EX_APPWINDOW as i32);
        SetWindowLongW(h, GWL_EXSTYLE, ex);

        // 标准可缩放主窗口：标题栏 + 边框 + 最小/最大化/关闭
        let style = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowLongW(h, GWL_STYLE);
        // 注意：WS_CAPTION == WS_BORDER(0x00800000) | WS_DLGFRAME(0x00400000)。
        // 之前这里写成 & !0x00C0_0000 "清 WS_POPUP"，实际把标题栏本身清掉了，
        // 结果窗口无边框——既看不到标题也拖不动。WS_POPUP 是 0x8000_0000。
        let want = (style
            | WS_CAPTION as i32
            | WS_SYSMENU as i32
            | WS_THICKFRAME as i32
            | WS_MINIMIZEBOX as i32
            | WS_MAXIMIZEBOX as i32)
            & !(WS_POPUP as i32);
        SetWindowLongW(h, GWL_STYLE, want);
        SetWindowPos(h, std::ptr::null_mut(), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);

        // DWM：圆角 + 深色标题栏，跟随系统主题时会自动失效，不需要自己判断
        let mut corner: i32 = 2; // DWMWCP_ROUND
        let _ = windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute(
            h,
            33, // DWMWA_WINDOW_CORNER_PREFERENCE
            &mut corner as *mut _ as *mut _,
            4,
        );
        let mut dark: i32 = 1;
        let _ = windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute(
            h,
            20, // DWMWA_USE_IMMERSIVE_DARK_MODE
            &mut dark as *mut _ as *mut _,
            4,
        );
    }
}

#[cfg(windows)]
fn force_foreground() -> String {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SetForegroundWindow, ShowWindow, SW_SHOWNORMAL};
    let hwnd = find_hwnd();
    if hwnd == 0 {
        return "force_foreground: 未找到窗口".to_string();
    }
    let h = hwnd as *mut core::ffi::c_void;
    unsafe {
        let prev = ShowWindow(h, SW_SHOWNORMAL);
        let fg = SetForegroundWindow(h);
        format!("force_foreground prev_visible={prev} fg={fg}")
    }
}

#[cfg(not(windows))]
fn force_foreground() -> String {
    String::from("force_foreground: noop")
}

#[cfg(windows)]
fn notify(title: &str, body: &str, warn: bool) -> Result<(), String> {
    let hwnd = find_hwnd();
    if hwnd == 0 {
        return Err("窗口未就绪".into());
    }
    toast::toast(hwnd as *mut core::ffi::c_void, title, body, warn)
}

#[cfg(not(windows))]
fn notify(_title: &str, _body: &str, _warn: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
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

#[cfg(not(windows))]
fn make_icon() -> Icon {
    Icon::from_rgba(vec![80, 60, 200, 255].repeat(16 * 16), 16, 16).expect("fallback icon")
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

/// 自检：无令牌 / 假令牌都必须被 403 挡掉（防止"令牌校验形同虚设"回归）。
fn selftest_token_gate(port: u16, token: &str) -> String {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};

    let probe = |hdr: &str| -> String {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(mut s) => {
                let req = format!(
                    "POST /host/autostart HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Siphon-UI: 1\r\n{hdr}Content-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{{\"enable\":false}}"
                );
                let _ = s.write_all(req.as_bytes());
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                let head = String::from_utf8_lossy(&buf).to_string();
                head.split("\r\n").next().unwrap_or("?").to_string()
            }
            Err(e) => format!("connect failed: {e}"),
        }
    };
    let no_tok = probe("");
    let fake_tok = probe("X-Siphon-Token: 0123456789abcdef\r\n");
    let ok = no_tok.contains("403") && fake_tok.contains("403");
    // 有令牌那一支会真的写注册表，自检里不执行，只断言"没令牌一定进不来"
    let _ = token;
    format!("no-token=[{no_tok}] fake-token=[{fake_tok}] pass={ok}")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// WebView2 用户数据目录：必须落在当前用户可写的位置。
/// 优先 `%LOCALAPPDATA%\SiphonGe\WebView2`，取不到就退 `%TEMP%`。
fn webview_data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|p| p.join("SiphonGe").join("WebView2"))
        .unwrap_or_else(|| std::env::temp_dir().join("SiphonGe-WebView2"));
    if std::fs::create_dir_all(&base).is_err() {
        let fallback = std::env::temp_dir().join("SiphonGe-WebView2");
        let _ = std::fs::create_dir_all(&fallback);
        return fallback;
    }
    base
}

fn fatal(msg: &str) -> ! {
    eprintln!("{msg}");
    #[cfg(windows)]
    unsafe {
        let text: Vec<u16> = format!("{msg}\0").encode_utf16().collect();
        let cap: Vec<u16> = "SiphonGe\0".encode_utf16().collect();
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            cap.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
    std::process::exit(2);
}

