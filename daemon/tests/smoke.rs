use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tempfile::TempDir;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

struct DaemonGuard {
    child: Option<Child>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

impl DaemonGuard {
    fn stderr_dump(&self) -> String {
        let buf = self.stderr.lock().unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn shutdown(&mut self, timeout: Duration) -> std::io::Result<ExitStatus> {
        let mut child = self
            .child
            .take()
            .expect("daemon already shut down or never started");

        #[cfg(unix)]
        {
            let pid = child.id() as libc::pid_t;
            // SAFETY: child.id() returns the OS pid of a process we own.
            unsafe { libc::kill(pid, libc::SIGINT) };
        }
        #[cfg(not(unix))]
        {
            let _ = child.kill();
        }

        let start = Instant::now();
        loop {
            match child.try_wait()? {
                Some(status) => return Ok(status),
                None => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        return child.wait();
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn pick_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

fn wait_for_port(port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Seed a temp dir with an empty QMDL store and a config.toml. `extra` is
/// appended verbatim (e.g. an `[api_auth]` section). Returns the temp dir
/// (kept alive by the caller) and the config path. debug_mode is on so the
/// daemon serves without a real diag device.
fn seed_config(port: u16, extra: &str) -> (TempDir, std::path::PathBuf) {
    let tmp = TempDir::new().unwrap();
    let qmdl_dir = tmp.path().join("qmdl");
    std::fs::create_dir(&qmdl_dir).unwrap();
    // The daemon refuses to create a store in debug_mode, so seed an empty
    // manifest. See init_qmdl_store in daemon/src/main.rs.
    std::fs::write(qmdl_dir.join("manifest.toml"), "entries = []\n").unwrap();

    let config_path = tmp.path().join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "qmdl_store_path = \"{}\"\nport = {}\ndebug_mode = true\n{}",
            qmdl_dir.display(),
            port,
            extra,
        ),
    )
    .unwrap();
    (tmp, config_path)
}

/// Spawn the daemon binary against `config_path`, capturing stderr into the
/// returned guard. The caller waits for the port and shuts it down.
fn spawn_daemon(config_path: &std::path::Path) -> DaemonGuard {
    let daemon_bin = env!("CARGO_BIN_EXE_rayhunter-daemon");
    let mut child = Command::new(daemon_bin)
        .arg(config_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn daemon");

    let stderr_buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut pipe) = child.stderr.take() {
        let sink = stderr_buf.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sink.lock().unwrap().extend_from_slice(&chunk[..n]),
                }
            }
        });
    }

    DaemonGuard {
        child: Some(child),
        stderr: stderr_buf,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn daemon_serves_index_and_api() {
    let port = pick_free_port();
    let (_tmp, config_path) = seed_config(port, "");
    let mut guard = spawn_daemon(&config_path);

    if !wait_for_port(port, STARTUP_TIMEOUT) {
        panic!(
            "daemon did not start listening on {port} within {STARTUP_TIMEOUT:?}\n--- daemon stderr ---\n{}",
            guard.stderr_dump(),
        );
    }

    // reqwest's rustls backend gets pulled in via feature unification with the
    // daemon's production deps. The test process needs its own crypto provider.
    rayhunter_daemon::crypto_provider::install_default();

    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .gzip(true)
        .build()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");

    let resp = client
        .get(format!("{base}/index.html"))
        .send()
        .await
        .expect("GET /index.html failed");
    assert!(
        resp.status().is_success(),
        "GET /index.html returned {}",
        resp.status(),
    );
    let body = resp.text().await.expect("could not read index.html body");
    assert!(
        body.contains("Rayhunter"),
        "decompressed index.html body did not contain 'Rayhunter' marker (len={})",
        body.len(),
    );

    let resp = client
        .get(format!("{base}/api/qmdl-manifest"))
        .send()
        .await
        .expect("GET /api/qmdl-manifest failed");
    assert!(
        resp.status().is_success(),
        "GET /api/qmdl-manifest returned {}",
        resp.status(),
    );

    let cell = client
        .get(format!("{base}/api/cell-info"))
        .send()
        .await
        .unwrap();
    assert!(cell.status().is_success());
    assert_eq!(cell.headers().get("cache-control").unwrap(), "no-store");
    let body = cell.text().await.unwrap();
    assert!(body.contains("\"status\":\"paused\""));
    assert!(!body.contains("imsi") && !body.contains("imei"));
    let status = guard
        .shutdown(SHUTDOWN_TIMEOUT)
        .expect("waiting for daemon exit failed");
    assert!(
        status.success(),
        "daemon did not exit cleanly after SIGINT: {status}\n--- daemon stderr ---\n{}",
        guard.stderr_dump(),
    );
}

#[tokio::test(flavor = "current_thread")]
async fn daemon_enforces_basic_auth_when_configured() {
    let port = pick_free_port();
    let (_tmp, config_path) = seed_config(
        port,
        "allow_raw_downloads = true\nbind_address = \"127.0.0.1\"\n[api_auth]\nusername = \"admin\"\npassword = \"s3cret\"\n",
    );
    let mut guard = spawn_daemon(&config_path);

    if !wait_for_port(port, STARTUP_TIMEOUT) {
        panic!(
            "daemon did not start listening on {port} within {STARTUP_TIMEOUT:?}\n--- daemon stderr ---\n{}",
            guard.stderr_dump(),
        );
    }

    rayhunter_daemon::crypto_provider::install_default();
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .gzip(true)
        .build()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");

    // No credentials -> 401 with a Basic challenge.
    let resp = client
        .get(format!("{base}/api/qmdl-manifest"))
        .send()
        .await
        .expect("GET without creds failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "unauthenticated API request must be rejected"
    );
    assert!(
        resp.headers()
            .get(reqwest::header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("basic")),
        "401 must carry a Basic WWW-Authenticate challenge"
    );

    // Wrong password -> 401.
    let resp = client
        .get(format!("{base}/api/qmdl-manifest"))
        .basic_auth("admin", Some("wrong"))
        .send()
        .await
        .expect("GET with wrong creds failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "wrong password must be rejected"
    );

    // Correct credentials -> 200. The static UI is also protected.
    let resp = client
        .get(format!("{base}/api/qmdl-manifest"))
        .basic_auth("admin", Some("s3cret"))
        .send()
        .await
        .expect("GET with correct creds failed");
    assert!(
        resp.status().is_success(),
        "correct credentials must be accepted, got {}",
        resp.status(),
    );

    // The raw export endpoints and the capability used by the GUI are
    // protected by the same authentication middleware.
    for path in [
        "/api/raw-export-status",
        "/api/qmdl/nonexistent.qmdl",
        "/api/pcap/nonexistent.pcapng",
        "/api/zip/nonexistent.zip",
    ] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED, "{path}");
    }
    let resp = client
        .get(format!("{base}/api/raw-export-status"))
        .basic_auth("admin", Some("s3cret"))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let status: serde_json::Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(status["allowed"].as_bool(), Some(true));
    for path in [
        "/api/qmdl/nonexistent.qmdl",
        "/api/pcap/nonexistent.pcapng",
        "/api/zip/nonexistent.zip",
    ] {
        let resp = client
            .get(format!("{base}{path}"))
            .basic_auth("admin", Some("s3cret"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
    }

    // The static UI itself is protected: 401 without creds, 200 with.
    let resp = client
        .get(format!("{base}/index.html"))
        .send()
        .await
        .expect("GET /index.html without creds failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "the web UI itself must also require authentication"
    );
    let resp = client
        .get(format!("{base}/index.html"))
        .basic_auth("admin", Some("s3cret"))
        .send()
        .await
        .expect("GET /index.html with creds failed");
    assert!(
        resp.status().is_success(),
        "the web UI must be served with valid credentials, got {}",
        resp.status(),
    );

    // The redirect root and a mutating POST are also behind auth.
    let resp = client
        .get(format!("{base}/"))
        .send()
        .await
        .expect("GET / without creds failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "the root route must require authentication"
    );
    // Auth runs as a layer before the handler, so the body is irrelevant here.
    let resp = client
        .post(format!("{base}/api/config"))
        .send()
        .await
        .expect("POST /api/config without creds failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "a config write must require authentication"
    );

    // CSRF: a cross-origin mutating request WITH valid cached credentials is
    // rejected (403), so a malicious LAN page cannot drive the logged-in
    // browser's session against a state-changing endpoint.
    let resp = client
        .post(format!("{base}/api/delete-all-recordings"))
        .basic_auth("admin", Some("s3cret"))
        .header(reqwest::header::ORIGIN, "http://evil.example")
        .send()
        .await
        .expect("cross-origin POST failed");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "a cross-origin write must be rejected even with valid credentials"
    );

    let status = guard
        .shutdown(SHUTDOWN_TIMEOUT)
        .expect("waiting for daemon exit failed");
    assert!(
        status.success(),
        "daemon did not exit cleanly after SIGINT: {status}\n--- daemon stderr ---\n{}",
        guard.stderr_dump(),
    );
}
