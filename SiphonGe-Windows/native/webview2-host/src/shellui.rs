//! 单实例唤醒：`\\.\pipe\SiphonGe\ShellUI`。
//!
//! 第一实例持有管道并阻塞等 "show"；后续实例写一条 "show" 就退出，
//! 于是"双击图标/重复启动"是"把已有窗口叫到前面"，而不是开第二个窗口
//! （第二个窗口会抢同一份实例令牌，且两个 WebView2 同时轮询会让状态跳变）。

#![cfg(windows)]


use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};

pub const SHELL_PIPE: &str = r"\\.\pipe\SiphonGe\ShellUI";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 已有实例在跑吗？在的话通知它显示窗口并返回 true。
pub fn notify_existing() -> bool {
    let name = wide(SHELL_PIPE);
    // 第一实例可能正在 DisconnectNamedPipe，给几次重试的机会。
    let deadline = Instant::now() + Duration::from_millis(1200);
    loop {
        let h: HANDLE = unsafe {
            CreateFileW(
                name.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if !h.is_null() && h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            let msg = b"show";
            let mut wrote = 0u32;
            let ok = unsafe {
                WriteFile(h, msg.as_ptr(), msg.len() as u32, &mut wrote, std::ptr::null_mut())
            };
            unsafe { CloseHandle(h) };
            if ok != 0 {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
}

/// 第一实例：起一个后台线程守住管道，收到任何消息就回调 `on_poke`。
pub fn serve<F>(on_poke: F) -> Result<(), String>
where
    F: Fn() + Send + 'static,
{
    let name = wide(SHELL_PIPE);
    // 先试建一次：失败说明有人抢先了（race），直接返回错误让调用方转成"唤醒已有实例"。
    let probe: HANDLE = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            0x3,                       // PIPE_ACCESS_DUPLEX
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            512,
            512,
            0,
            std::ptr::null(),
        )
    };
    if probe.is_null() || probe == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(format!("ShellUI 管道创建失败（错误码 {}）", unsafe { GetLastError() }));
    }
    let probe_addr = probe as usize;
    std::thread::Builder::new()
        .name("shellui-pipe".into())
        .spawn(move || {
            // HANDLE 是裸指针，不是 Send：跨线程只搬地址值，线程内再还原
            let h = probe_addr as HANDLE;
            loop {
                let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
                if ok == 0 {
                    let err = unsafe { GetLastError() };
                    // ERROR_PIPE_CONNECTED 表示客户端已经连上（我们来不及等），继续读即可
                    if err != ERROR_PIPE_CONNECTED {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                }
                let mut buf = [0u8; 32];
                let mut got = 0u32;
                let _ = unsafe {
                    ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut got, std::ptr::null_mut())
                };
                unsafe {
                    let _ = DisconnectNamedPipe(h);
                }
                on_poke();
            }
        })
        .map_err(|e| format!("ShellUI 线程启动失败：{e}"))?;
    Ok(())
}
