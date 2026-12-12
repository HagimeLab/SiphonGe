//! 系统通知：阻断 / 内核停止 / TUN 回滚这类"用户必须知道"的事件用气泡提示。
//!
//! 不用 MessageBox：它是模态的，会把内核事件线程卡住，也会打断用户正在做的事。
//! Shell_NotifyIcon 的气泡是非阻塞的，窗口关掉后依然能弹。

#![cfg(windows)]

use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
    NIM_ADD, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{LoadIconW, IDI_APPLICATION};

const TOAST_ID: u32 = 0x5_1_90;

static ADDED: AtomicBool = AtomicBool::new(false);

fn fill(dst: &mut [u16], src: &str) {
    let mut v: Vec<u16> = src.encode_utf16().take(dst.len().saturating_sub(1)).collect();
    dst[..v.len()].copy_from_slice(&v);
    // 其余保持 0（调用方已清零）
    v.clear();
}

/// hwnd 用于承载消息（窗口隐藏时也可用）；失败只记日志不重试。
pub fn toast(hwnd: HWND, title: &str, body: &str, warn: bool) -> Result<(), String> {
    if hwnd.is_null() {
        return Err("没有可用窗口句柄".into());
    }
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TOAST_ID;

        if !ADDED.load(Ordering::Relaxed) {
            nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
            nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            fill(&mut nid.szTip, "SiphonGe");
            if Shell_NotifyIconW(NIM_ADD, &nid) == 0 {
                return Err("NIM_ADD 失败（通知区不可用）".into());
            }
            ADDED.store(true, Ordering::Relaxed);
        }

        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TOAST_ID;
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = if warn { NIIF_WARNING } else { NIIF_INFO };
        fill(&mut nid.szInfoTitle, title);
        fill(&mut nid.szInfo, body);
        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            return Err("NIM_MODIFY(NIF_INFO) 失败".into());
        }
    }
    let _ = NIIF_ERROR;
    Ok(())
}
