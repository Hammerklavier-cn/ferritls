#![cfg(all(target_os = "linux", feature = "gm", not(feature = "fips")))]

//! RFC 8998 SM 套件的 Tongsuo 握手仲裁（M9.4）。
//!
//! Tongsuo（铜锁）是独立实现 RFC 8998 的 TLS 栈——自编译 OpenSSL
//! 3.5.5 无 SM 套件（上游 4.0 才合入），只能仲裁原语/证书层；本文件
//! 让 Tongsuo 对完整握手与数据面做裁决（openssl_tls12.rs 的 SM 对应）：
//!
//! - ferritls 客户端 ↔ Tongsuo 服务端（`s_server -www` 状态页含
//!   协商套件名）；
//! - Tongsuo 客户端 ↔ ferritls 服务端（ping/pong 回显）。
//!
//! 两套件（TLS_SM4_GCM_SM3 / TLS_SM4_CCM_SM3）各跑双向；证书为
//! tests/certs/sm2_*（标准默认 ID 签发，见该目录 README.md 的
//! distid 坑注记）。ferritls 客户端走真实 webpki 链校验（sm2_root
//! 锚）；Tongsuo 客户端走 -CAfile 校验。
//!
//! **门控**：`FERRITLS_TONGSUO` 环境变量指向 Tongsuo 的 openssl
//! 二进制（源码构建：`./config no-shared && make`，见 docs/GM.md
//! §5.2）；未设置或不存在时**显式跳过**（eprintln notice，不是静默
//! 降级）。CI 不含 Tongsuo 腿（构建预算超 medium 档，ROADMAP M9.4
//! 记录覆盖缺口）；本地仲裁命令见 docs/GM.md。
//!
//! CLI 形态（OpenSSL 兼容）：TLS 1.3 套件经 `-ciphersuites` 指定
//! （`-cipher` 是 TLS 1.2 面）；`-groups curveSM2` 钉扎密钥交换组。

mod common;

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection, SupportedCipherSuite};

use ferritls_rustls::gm::{CURVESM2_GROUP, tls13_sm4_ccm_sm3, tls13_sm4_gcm_sm3};

const CERTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/certs");

/// 两测试串行化：free_port() 释放端口到子进程绑定之间存在竞态窗口，
/// 并行时可能取到同一端口（测试本身很快，串行无预算影响）。
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Tongsuo 二进制路径（FERRITLS_TONGSUO）；缺失返回 None → 跳过。
fn tongsuo_bin() -> Option<PathBuf> {
    let p = std::env::var("FERRITLS_TONGSUO").ok()?;
    let path = PathBuf::from(p);
    path.exists().then_some(path)
}

macro_rules! require_tongsuo {
    () => {
        match tongsuo_bin() {
            Some(b) => b,
            None => {
                eprintln!(
                    "[tongsuo] FERRITLS_TONGSUO unset or binary missing — \
                     skipping Tongsuo arbitration (see docs/GM.md §5.2)"
                );
                return;
            }
        }
    };
}

fn cases() -> [(&'static str, SupportedCipherSuite); 2] {
    [
        ("TLS_SM4_GCM_SM3", tls13_sm4_gcm_sm3()),
        ("TLS_SM4_CCM_SM3", tls13_sm4_ccm_sm3()),
    ]
}

/// 取一个空闲端口（bind :0 后释放；s_server 启动前的短暂竞态可接受）。
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// 等待 TCP 端口可连接（子进程启动就绪），上限 15s。
fn wait_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("Tongsuo server did not come up on port {port}");
}

/// 带超时回收子进程（防测试挂死）：先 kill 再 wait。
fn kill_wait(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// ferritls 客户端 ↔ Tongsuo 服务端：`s_server -www` 对任何请求回
/// HTTP 状态页（含 "Cipher is <套件名>"）；客户端走真实 webpki 链校验。
#[test]
fn ferritls_client_tongsuo_server() {
    let bin = require_tongsuo!();
    let _guard = SERIAL.lock().unwrap();
    for (cipher, suite) in cases() {
        let port = free_port();
        let mut server = Command::new(&bin)
            .args([
                "s_server",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-cert",
                &format!("{CERTS}/sm2_leaf.pem"),
                "-key",
                &format!("{CERTS}/sm2_leaf.key.der"),
                "-keyform",
                "DER",
                "-cert_chain",
                &format!("{CERTS}/sm2_int.pem"),
                "-ciphersuites",
                cipher,
                "-groups",
                "curveSM2",
                "-tls1_3",
                // 不用 -naccept：wait_port 的探测连接会消耗 accept
                // 计数；测试结束由 kill_wait 回收。
                "-www",
                "-quiet",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn tongsuo s_server");
        wait_port(port);

        let result = (|| -> Result<String, Box<dyn std::error::Error>> {
            let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
            let mut roots = rustls::RootCertStore::empty();
            roots.add(common::cert_from_certs_dir("sm2_root.pem"))?;
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut conn = ClientConnection::new(
                Arc::new(cfg),
                ServerName::try_from("localhost".to_string())?,
            )?;
            let mut io = std::net::TcpStream::connect(("127.0.0.1", port))?;
            io.set_read_timeout(Some(Duration::from_millis(200)))?;
            let hdl = Instant::now() + Duration::from_secs(15);
            while conn.is_handshaking() {
                if Instant::now() > hdl {
                    return Err("handshake stalled (15s)".into());
                }
                common::drive_client(&mut conn, &mut io)?;
            }
            assert_eq!(
                conn.negotiated_cipher_suite().unwrap().suite(),
                suite.suite()
            );
            // HTTP 请求 → 状态页。
            common::retry_would_block(|| conn.writer().write_all(b"GET / HTTP/1.0\r\n\r\n"))?;
            while conn.wants_write() {
                common::drive_client(&mut conn, &mut io)?;
            }
            let mut page = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                let mut buf = [0u8; 4096];
                match conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => page.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() > deadline {
                            return Err("timeout reading status page".into());
                        }
                        common::drive_client(&mut conn, &mut io)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(String::from_utf8_lossy(&page).into_owned())
        })();

        // 先回收子进程再读 stderr：read_to_string 阻塞到管道 EOF，
        // 子进程存活时读取会死锁。
        kill_wait(&mut server);
        let stderr = server.stderr.take().map(|mut s| {
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            buf
        });
        let page = result.unwrap_or_else(|e| {
            panic!(
                "{cipher}: ferritls client ↔ tongsuo server failed: {e}\nstderr: {}",
                stderr.unwrap_or_default()
            )
        });
        assert!(
            page.contains(&format!("Cipher is {cipher}")),
            "{cipher}: status page must name the negotiated suite:\n{page}"
        );
    }
}

/// Tongsuo 客户端 ↔ ferritls 服务端：ping/pong 回显；Tongsuo 走
/// -CAfile 真实链校验（服务端发 leaf+int 链）。
#[test]
fn tongsuo_client_ferritls_server() {
    let bin = require_tongsuo!();
    let _guard = SERIAL.lock().unwrap();
    for (cipher, suite) in cases() {
        let port = free_port();
        let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();

        let provider = common::ferritls_pinned(suite, CURVESM2_GROUP);
        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![
                    common::cert_from_certs_dir("sm2_leaf.pem"),
                    common::cert_from_certs_dir("sm2_int.pem"),
                ],
                common::key_from_certs_dir("sm2_leaf.key.der"),
            )
            .expect("server config");

        let server =
            std::thread::spawn(move || -> Result<(), Box<dyn std::error::Error + Send>> {
                let (mut io, _) = listener.accept().map_err(|e| Box::new(e) as _)?;
                io.set_read_timeout(Some(Duration::from_millis(200)))
                    .map_err(|e| Box::new(e) as _)?;
                let mut conn =
                    ServerConnection::new(Arc::new(server_cfg)).map_err(|e| Box::new(e) as _)?;
                let hs_deadline = Instant::now() + Duration::from_secs(15);
                while conn.is_handshaking() {
                    if Instant::now() > hs_deadline {
                        return Err(Box::new(std::io::Error::other("handshake stalled (15s)"))
                            as Box<dyn std::error::Error + Send>);
                    }
                    common::drive_server(&mut conn, &mut io).map_err(|e| Box::new(e) as _)?;
                }
                assert_eq!(
                    conn.negotiated_cipher_suite().unwrap().suite(),
                    suite.suite()
                );
                // 读 ping 回 pong。
                let mut buf = [0u8; 4];
                let mut got = 0;
                let deadline = Instant::now() + Duration::from_secs(15);
                while got < 4 {
                    match conn.reader().read(&mut buf[got..]) {
                        Ok(0) => {
                            return Err(Box::new(std::io::Error::other("eof before ping"))
                                as Box<dyn std::error::Error + Send>);
                        }
                        Ok(n) => got += n,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() > deadline {
                                return Err(
                                    Box::new(std::io::Error::other("timeout reading ping"))
                                        as Box<dyn std::error::Error + Send>,
                                );
                            }
                            common::drive_server(&mut conn, &mut io)
                                .map_err(|e| Box::new(e) as _)?;
                        }
                        Err(e) => return Err(Box::new(e) as _),
                    }
                }
                assert_eq!(&buf, b"ping");
                common::retry_would_block(|| conn.writer().write_all(b"pong"))
                    .map_err(|e| Box::new(e) as _)?;
                while conn.wants_write() {
                    common::drive_server(&mut conn, &mut io).map_err(|e| Box::new(e) as _)?;
                }
                // 关闭写侧让 s_client 收到 EOF 退出。
                conn.send_close_notify();
                while conn.wants_write() {
                    common::drive_server(&mut conn, &mut io).map_err(|e| Box::new(e) as _)?;
                }
                Ok(())
            });

        let mut client = Command::new(&bin)
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-ciphersuites",
                cipher,
                "-groups",
                "curveSM2",
                "-tls1_3",
                "-CAfile",
                &format!("{CERTS}/sm2_root.pem"),
                "-verify_return_error",
                "-verify_hostname",
                "localhost",
                "-quiet",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn tongsuo s_client");
        client.stdin.take().unwrap().write_all(b"ping").unwrap();
        // stdin 保持打开直到服务端回 pong 后关闭（drop 触发 EOF）。
        let mut stdout = client.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let server_result = server.join().expect("server thread");
        // 服务端完成后丢弃 stdin → s_client 退出。等它退出（或超时后
        // kill），再读 stderr：read_to_string 依赖管道 EOF，活进程上
        // 读取会死锁（AGENTS §9）。
        drop(client.stdin.take());
        let exit_deadline = Instant::now() + Duration::from_secs(15);
        while client.try_wait().ok().flatten().is_none() && Instant::now() < exit_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        kill_wait(&mut client);
        let out = reader.join().expect("reader thread");
        let stderr = client.stderr.take().map(|mut s| {
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            buf
        });
        if let Some(stderr) = &stderr {
            assert!(
                !stderr.to_ascii_lowercase().contains("verify error"),
                "Tongsuo client reported a certificate verification error: {stderr}"
            );
        }
        server_result.unwrap_or_else(|e| {
            panic!(
                "{cipher}: ferritls server failed: {e}\nstderr: {}",
                stderr.as_deref().unwrap_or_default()
            )
        });
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.contains("pong"),
            "{cipher}: tongsuo client must receive pong, got: {text:?}\nstderr: {}",
            stderr.as_deref().unwrap_or_default()
        );
    }
}
