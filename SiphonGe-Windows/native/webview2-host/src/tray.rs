//! 托盘：Clash 式右键菜单 + 随 readiness 变色的状态灯。
//!
//! 托盘图标是"应用还活着、但窗口可以关掉"的唯一凭证，所以它必须一直在：
//! 关窗只是隐藏，退出只能从菜单走（并顺手把内核停掉）。

#![cfg(windows)]

use tao::event_loop::EventLoopProxy;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::UserEvent;

pub struct Tray {
    pub icon: TrayIcon,
    pub status: MenuItem,
    pub sysproxy: MenuItem,
}

/// 32×32 圆点图标：绿=正常、黄=降级、红=阻断、灰=停止。
pub fn level_icon(level: &str) -> Icon {
    let (r, g, b): (u8, u8, u8) = match level {
        "ready" | "healthy" => (64, 198, 122),
        "degraded" => (232, 176, 64),
        "blocked" | "failed" => (226, 80, 84),
        _ => (140, 146, 158),
    };
    let (w, h) = (32u32, 32u32);
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let i = ((y * w + x) * 4) as usize;
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let d = (dx * dx + dy * dy).sqrt();
            // 外圈深色描边让图标在浅色任务栏上也能看清
            if d <= 14.0 {
                let edge = d > 11.5;
                let (cr, cg, cb) = if edge { (28, 30, 36) } else { (r, g, b) };
                rgba[i] = cr;
                rgba[i + 1] = cg;
                rgba[i + 2] = cb;
                rgba[i + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, w, h).expect("tray icon rgba 合法")
}

pub fn build(proxy: EventLoopProxy<UserEvent>) -> Result<Tray, String> {
    let menu = Menu::new();
    let status = MenuItem::with_id("status", "状态：启动中…", false, None);
    let open = MenuItem::with_id("open", "打开面板", true, None);
    let reload = MenuItem::with_id("reload", "重载页面", true, None);
    let sysproxy = MenuItem::with_id("sysproxy", "系统代理：读取中…", true, None);
    let quit = MenuItem::with_id("quit", "退出 SiphonGe", true, None);
    let sep1 = PredefinedMenuItem::separator();
    let sep2 = PredefinedMenuItem::separator();

    menu.append_items(&[&status, &sep1, &open, &reload, &sysproxy])
        .map_err(|e| format!("托盘菜单组装失败：{e}"))?;
    // 退出放在第二组，避免和"打开面板"挨着误点
    let _ = menu.append(&sep2);
    let _ = menu.append(&quit);

    let icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("SiphonGe · 启动中")
        .with_icon(level_icon("unknown"))
        .with_menu_on_left_click(false)
        .build()
        .map_err(|e| format!("托盘创建失败：{e}"))?;

    // 左键单击直接开面板；双击同理（部分用户习惯双击）
    let p_tray = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| match e {
        TrayIconEvent::Click { .. } | TrayIconEvent::DoubleClick { .. } => {
            let _ = p_tray.send_event(UserEvent::ShowWindow);
        }
        _ => {}
    }));

    let p_menu = proxy;
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        let _ = p_menu.send_event(UserEvent::Command(e.id.0.clone()));
    }));

    Ok(Tray {
        icon,
        status,
        sysproxy,
    })
}

pub fn apply_level(tray: &Tray, level: &str, label: Option<&str>) {
    let _ = tray.icon.set_icon(Some(level_icon(level)));
    let text = label.unwrap_or(level);
    let _ = tray.icon.set_tooltip(Some(format!("SiphonGe · {text}")));
    tray.status.set_text(format!("状态：{text}"));
}
