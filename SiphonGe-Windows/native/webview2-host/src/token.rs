//! 实例令牌：用 Windows BCryptGenRandom 生成 32 字节随机数，Base64URL 无填充编码。
//!
//! 旧实现把时间戳/PID/`Instant::now()` 拼起来做 FNV 哈希——那只是"看起来随机"，
//! 三个来源都可被同机进程推测（PID 可枚举、毫秒时间戳可逼近），而令牌是
//! /host/* 写接口与 /api/* 的唯一凭据。系统 CSPRNG 是这里唯一正确的选择。

#[cfg(windows)]
pub fn random_token() -> String {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    let mut buf = [0u8; 32];
    let rc = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if rc != 0 {
        // 拿不到系统 CSPRNG 就拒绝启动：退回伪随机等于把控制面交给猜测。
        panic!("BCryptGenRandom 失败（NTSTATUS=0x{rc:08x}）");
    }
    base64url(&buf)
}

#[cfg(not(windows))]
pub fn random_token() -> String {
    // 非 Windows 只用于本地编译检查，不参与发布。
    let mut buf = [0u8; 32];
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((t >> ((i % 16) * 8)) as u8) ^ (i as u8).wrapping_mul(167);
    }
    base64url(&buf)
}

/// Base64URL（RFC 4648 §5，无 `=` 填充）：可直接放进 meta 与 HTTP 头。
fn base64url(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(n >> 18) as usize & 63] as char);
        out.push(TBL[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TBL[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TBL[n as usize & 63] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_url_safe_and_unique() {
        let a = random_token();
        let b = random_token();
        assert_eq!(a.len(), 43, "32 字节 base64url 无填充应为 43 字符");
        assert_ne!(a, b);
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }
}
