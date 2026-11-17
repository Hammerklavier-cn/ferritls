//! rustls 0.24 `TicketerFactory` / `TicketProducer` 适配（stateless
//! session resumption）。
//!
//! 0.23 的 `CryptoProvider` 没有 ticketer 字段；0.24 把它变成必填项，
//! 并要求 provider 提供可轮换的 `TicketProducer`。本模块用 ferritls-core
//! 的 AES-256-GCM 实现 RFC 5077 风格的 stateless ticket：
//!
//! - `key_name(16) || nonce(12) || ciphertext || tag(16)`；
//! - `key_name` 既作为快速拒绝的键标识，也作为 GCM AAD；
//! - 密钥与 key_name 由 OS 熵生成，`TicketRotator` 每 6 小时轮换；
//! - `decrypt` 是攻击者可控入口：长度先检查、key_name 常数时间比较、
//!   core `open` 先验后出、任何失败返回 `None`，不 panic。
//!
//! 票据加密属于协议层密钥包装，仍使用边界内 core 原语；适配层本身
//! 不实现密码学。CMVP 认证前 `fips()` 恒 `Unvalidated`。

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustls::TicketRotator;
use rustls::crypto::{TicketProducer, TicketerFactory};
use rustls::pki_types::FipsStatus;

use ferritls_core::ct::{ct_eq, zeroize::Zeroize};
use ferritls_core::entropy;
use ferritls_core::gcm::Aes256Gcm;

const KEY_NAME_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const TICKET_LIFETIME: Duration = Duration::from_secs(6 * 60 * 60);

/// `CryptoProvider::ticketer_factory` 的单例。
pub static TICKETER_FACTORY: &dyn TicketerFactory = &FerritlsTicketFactory;

/// ferritls 的 stateless ticket 工厂。
#[derive(Debug)]
pub struct FerritlsTicketFactory;

impl TicketerFactory for FerritlsTicketFactory {
    fn ticketer(&self) -> Result<Arc<dyn TicketProducer>, rustls::Error> {
        Ok(Arc::new(TicketRotator::new(
            TICKET_LIFETIME,
            AeadTicketer::new,
        )?))
    }

    fn fips(&self) -> FipsStatus {
        // 认证（阶段 C）落地前恒 Unvalidated。
        FipsStatus::Unvalidated
    }
}

/// 单个 6 小时轮换窗口内的 AES-256-GCM ticket 生产者。
struct AeadTicketer {
    key: Aes256Gcm,
    key_name: [u8; KEY_NAME_LEN],
    /// 本 ticketer 产生过的最大密文长度；用于在解密前早拒超长输入，
    /// 降低 partitioning oracle 的可用性（与 rustls-ring 同策略）。
    maximum_ciphertext_len: AtomicUsize,
}

impl AeadTicketer {
    #[expect(
        clippy::new_ret_no_self,
        reason = "TicketRotator's generator requires Box<dyn TicketProducer>"
    )]
    fn new() -> Result<Box<dyn TicketProducer>, rustls::Error> {
        let mut key = [0u8; 32];
        let mut key_name = [0u8; KEY_NAME_LEN];
        entropy::fill(&mut key).map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        entropy::fill(&mut key_name).map_err(|_| rustls::Error::FailedToGetRandomBytes)?;
        let aead = Aes256Gcm::new(&key);
        key.zeroize();
        Ok(Box::new(Self {
            key: aead,
            key_name,
            maximum_ciphertext_len: AtomicUsize::new(0),
        }))
    }
}

impl TicketProducer for AeadTicketer {
    fn encrypt(&self, message: &[u8]) -> Option<Vec<u8>> {
        // 随机 nonce（不用计数器，避免隐私泄漏）。
        let mut nonce = [0u8; NONCE_LEN];
        entropy::fill(&mut nonce).ok()?;

        let sealed = self.key.seal(&nonce, &self.key_name, message);
        let mut ciphertext = Vec::with_capacity(KEY_NAME_LEN + NONCE_LEN + sealed.len());
        ciphertext.extend_from_slice(&self.key_name);
        ciphertext.extend_from_slice(&nonce);
        ciphertext.extend_from_slice(&sealed);

        self.maximum_ciphertext_len
            .fetch_max(ciphertext.len(), Ordering::Relaxed);
        Some(ciphertext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Option<Vec<u8>> {
        if ciphertext.len() > self.maximum_ciphertext_len.load(Ordering::Relaxed) {
            return None;
        }

        let (alleged_key_name, ciphertext) = ciphertext.split_at_checked(KEY_NAME_LEN)?;
        let (nonce, ciphertext) = ciphertext.split_at_checked(NONCE_LEN)?;
        if ciphertext.len() < TAG_LEN {
            return None;
        }
        // key_name 在票据中是公开值，但仍用常数时间比较，避免把它
        // 变成侧信道可利用的快速分支；比较结果只控制接受/拒绝。
        if !ct_eq(alleged_key_name, &self.key_name) {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;

        self.key.open(&nonce, alleged_key_name, ciphertext).ok()
    }

    fn lifetime(&self) -> Duration {
        // 生命周期由外层 TicketRotator 管理。
        Duration::ZERO
    }
}

impl fmt::Debug for AeadTicketer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不打印密钥；key_name 是公开标识，可安全展示。
        f.debug_struct("AeadTicketer")
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::TicketerFactory;

    #[test]
    fn ticket_roundtrip_and_tamper_rejected() {
        let factory = FerritlsTicketFactory;
        let ticketer = factory.ticketer().expect("ticketer");
        let plain = b"ferritls stateless session ticket plaintext";
        let cipher = ticketer.encrypt(plain).expect("encrypt");
        assert_eq!(ticketer.decrypt(&cipher).as_deref(), Some(&plain[..]));

        for i in 0..cipher.len() {
            let mut bad = cipher.clone();
            bad[i] ^= 1;
            assert!(ticketer.decrypt(&bad).is_none(), "tamper byte {i}");
        }
        assert!(ticketer.decrypt(&cipher[..cipher.len() - 1]).is_none());
        assert!(ticketer.decrypt(&[]).is_none());
    }

    #[test]
    fn different_ticketers_do_not_interoperate() {
        let factory = FerritlsTicketFactory;
        let a = factory.ticketer().expect("a");
        let b = factory.ticketer().expect("b");
        let cipher = a.encrypt(b"cross-ticketer").expect("encrypt");
        assert!(b.decrypt(&cipher).is_none(), "key_name/key must differ");
    }

    #[test]
    fn random_ciphertexts_never_panic() {
        let ticketer = FerritlsTicketFactory.ticketer().expect("ticketer");
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 0..512usize {
            let mut buf = vec![0u8; len];
            for b in &mut buf {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = state as u8;
            }
            let _ = ticketer.decrypt(&buf);
        }
    }

    #[test]
    fn oversize_ciphertext_is_early_rejected() {
        let ticketer = FerritlsTicketFactory.ticketer().expect("ticketer");
        let cipher = ticketer.encrypt(b"small").expect("encrypt");
        let mut huge = cipher.clone();
        huge.extend(std::iter::repeat_n(0x5a, 4096));
        assert!(ticketer.decrypt(&huge).is_none());
    }

    #[test]
    fn factory_fips_is_unvalidated() {
        assert_eq!(
            FerritlsTicketFactory.fips(),
            FipsStatus::Unvalidated,
            "CMVP 认证前不得声明 Pending/Certified"
        );
    }
}
