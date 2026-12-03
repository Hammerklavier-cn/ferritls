#![no_main]

use libfuzzer_sys::fuzz_target;

use ferritls_core::sign::sm2::{ID_DEFAULT, ID_TLS13, VerifyKey};

// SM2 公钥解析 + DER 签名验证的 no-panic 面。
//
// 输入格式：前 65 字节为未压缩 SEC1 公钥，其后全部字节为 DER 签名；
// 首字节最低位选择 ID_DEFAULT/ID_TLS13（两种上下文都覆盖）。固定
// 消息避免把 fuzz 预算耗在哈希拷贝上；公钥/签名都来自输入。
fuzz_target!(|data: &[u8]| {
    if data.len() < 66 {
        return;
    }
    let id = if data[0] & 1 == 0 {
        ID_DEFAULT
    } else {
        ID_TLS13
    };
    let key = &data[1..66];
    let sig = &data[66..];
    if let Ok(vk) = VerifyKey::from_sec1_point(key) {
        let _ = vk.verify(id, b"ferritls-sm2-fuzz", sig);
    }
});
