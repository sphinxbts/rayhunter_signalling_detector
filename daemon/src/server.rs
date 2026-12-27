use anyhow::Error;
use async_zip::Compression;
use async_zip::ZipEntryBuilder;
use async_zip::tokio::write::ZipFileWriter;
use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::extract::{ConnectInfo, Path, connect_info::Connected};
use axum::http::header::{self, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Local};
use futures::TryStreamExt;
use log::{error, warn};
use rayhunter::qmdl::QmdlMessageReader;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use tokio::fs::write;
use tokio::io::copy;
use tokio::io::duplex;
use tokio::sync::RwLock;
use tokio::sync::mpsc::Sender;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::compat::FuturesAsyncWriteCompatExt;
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;

use crate::analysis::{AnalysisCtrlMessage, AnalysisStatus};
use crate::config::{Config, GpsMode};
use crate::diag::DiagDeviceCtrlMessage;
use crate::display::DisplayState;
use crate::gps::GpsData;
use crate::notifications::DEFAULT_NOTIFICATION_TIMEOUT;
use crate::pcap::{generate_pcap_data, load_gps_records_for_entry};
use crate::qmdl_store::{FileKind, RecordingStore};
use crate::update::UpdateStatus;

pub struct ServerState {
    pub config_write_lock: tokio::sync::Mutex<()>,
    pub cell_tracker: Arc<RwLock<crate::cell_info::CellTracker>>,
    pub config_path: String,
    pub config: Config,
    pub qmdl_store_lock: Arc<RwLock<RecordingStore>>,
    pub diag_device_ctrl_sender: Sender<DiagDeviceCtrlMessage>,
    pub analysis_status_lock: Arc<RwLock<AnalysisStatus>>,
    pub analysis_sender: Sender<AnalysisCtrlMessage>,
    pub daemon_restart_token: CancellationToken,
    pub ui_update_sender: Option<Sender<DisplayState>>,
    pub wifi_status: Arc<RwLock<wifi_station::WifiStatus>>,
    pub wifi_scan_lock: tokio::sync::Mutex<()>,
    pub gps_state: Arc<RwLock<Option<GpsData>>>,
    pub update_status_lock: Arc<RwLock<UpdateStatus>>,
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get,
    path = "/api/qmdl/{name}",
    tag = "Recordings",
    responses(
        (status = StatusCode::OK, description = "QMDL download successful", content_type = "application/octet-stream"),
        (status = StatusCode::NOT_FOUND, description = "Could not find file {name}"),
        (status = StatusCode::SERVICE_UNAVAILABLE, description = "QMDL file is empty, or error opening file")
    ),
    params(
        ("name" = String, Path, description = "QMDL filename to convert and download")
    ),
    summary = "Download a QMDL file",
    description = "Stream the QMDL file {name} to the client."
))]
pub async fn get_qmdl(
    State(state): State<Arc<ServerState>>,
    Path(qmdl_name): Path<String>,
    ConnectInfo(connection): ConnectInfo<ConnectionInfo>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    require_raw_export(&state.config, connection, &headers)?;

    let qmdl_idx = qmdl_name.trim_end_matches(".qmdl");
    let qmdl_store = state.qmdl_store_lock.read().await;
    let (entry_index, _) = qmdl_store.entry_for_name(qmdl_idx).ok_or((
        StatusCode::NOT_FOUND,
        format!("couldn't find qmdl file with name {qmdl_idx}"),
    ))?;
    let qmdl_file = qmdl_store
        .open_file(entry_index, FileKind::Qmdl)
        .await
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("error opening QMDL file: {err}"),
            )
        })?
        .ok_or((StatusCode::NOT_FOUND, "QMDL file not found".to_string()))?;
    let qmdl_reader = QmdlMessageReader::new(qmdl_file).await.map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("error reading QMDL file: {err}"),
        )
    })?;

    let headers = [
        (CONTENT_TYPE, "application/octet-stream"),
        (header::CONTENT_DISPOSITION, "attachment"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    let body = Body::from_stream(qmdl_reader.into_qmdl_stream());
    Ok((headers, body).into_response())
}

pub async fn serve_static(
    State(_): State<Arc<ServerState>>,
    Path(path): Path<String>,
) -> impl IntoResponse {
    let path = path.trim_start_matches('/');

    match path {
        "rayhunter_orca_only.png" => (
            [(header::CONTENT_TYPE, HeaderValue::from_static("image/png"))],
            include_bytes!("../web/build/rayhunter_orca_only.png"),
        )
            .into_response(),
        "rayhunter_text.png" => (
            [(header::CONTENT_TYPE, HeaderValue::from_static("image/png"))],
            include_bytes!("../web/build/rayhunter_text.png"),
        )
            .into_response(),
        "favicon.png" => (
            [(header::CONTENT_TYPE, HeaderValue::from_static("image/png"))],
            include_bytes!("../web/build/favicon.png"),
        )
            .into_response(),
        "index.html" => (
            [
                (header::CONTENT_TYPE, HeaderValue::from_static("text/html")),
                (header::CONTENT_ENCODING, HeaderValue::from_static("gzip")),
            ],
            include_bytes!("../web/build/index.html.gz"),
        )
            .into_response(),
        path => {
            warn!("404 on path: {path}");
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get,
    path = "/api/config",
    tag = "Configuration",
    responses(
        (status = StatusCode::OK, description = "Success", body = Config)
    ),
    summary = "Get config",
    description = "Show the running configuration for Rayhunter."
))]
pub async fn get_config(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<Config>, (StatusCode, String)> {
    let mut config = state.config.clone();
    config.wifi_password = None;
    config.webdav = crate::config::WebdavConfig::default();
    config.allow_raw_uploads = false; // Upload configuration is file-only.
    config.api_auth.password = None;
    config.ntfy_auth = None;
    config.gotify_token = None;
    // A webhook URL can embed a credential (e.g. a Slack/Discord token in the
    // path), so treat it as a secret too.
    config.webhook_url = None;
    // gotify_url is a base URL, not a secret, but a misconfigured one could carry
    // a `?token=...`. Strip any query/fragment so the unauthenticated config API
    // never echoes a token that was wrongly placed in the URL.
    config.gotify_url = config
        .gotify_url
        .map(|u| crate::notifications::gotify_base_url(&u));
    Ok(Json(config))
}

/// Actual TCP endpoints, never addresses from HTTP forwarding headers.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionInfo {
    pub peer: SocketAddr,
    pub local: Option<SocketAddr>,
}

impl Connected<axum::serve::IncomingStream<'_, tokio::net::TcpListener>> for ConnectionInfo {
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::TcpListener>) -> Self {
        Self {
            peer: *stream.remote_addr(),
            local: stream.io().local_addr().ok(),
        }
    }
}

impl ConnectionInfo {
    /// The supported M7350 default LAN. Check both ends of the connection,
    /// then the literal HTTP authority to reject DNS-rebinding hostnames.
    /// No client-provided X-Forwarded-For or other proxy headers are trusted.
    fn is_tplink_lan_request(self, headers: &HeaderMap) -> bool {
        let Some(local) = self.local else {
            return false;
        };
        if local.ip() != IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)) {
            return false;
        }
        let IpAddr::V4(peer) = self.peer.ip() else {
            return false;
        };
        let [a, b, c, d] = peer.octets();
        if (a, b, c) != (192, 168, 0) || !(2..=254).contains(&d) {
            return false;
        }
        let authority = local.to_string();
        let host_matches = |host: &str| {
            host == authority.as_str() || (local.port() == 80 && host == "192.168.0.1")
        };
        let mut hosts = headers.get_all(header::HOST).iter();
        if !hosts
            .next()
            .and_then(|host| host.to_str().ok())
            .is_some_and(host_matches)
            || hosts.next().is_some()
        {
            return false;
        }
        // Reject cross-origin requests that carry an Origin header.
        let mut origins = headers.get_all(header::ORIGIN).iter();
        match origins.next() {
            None => true,
            Some(origin) => {
                origins.next().is_none()
                    && origin
                        .to_str()
                        .ok()
                        .and_then(|origin| origin.strip_prefix("http://"))
                        .is_some_and(host_matches)
            }
        }
    }
}

fn raw_export_allowed(config: &Config, connection: ConnectionInfo, headers: &HeaderMap) -> bool {
    (config.raw_downloads_allowed()
        && connection.peer.ip().is_loopback()
        && connection
            .local
            .is_some_and(|local| local.ip().is_loopback()))
        || (config.allow_lan_raw_downloads
            && config.device == rayhunter::Device::Tplink
            && connection.is_tplink_lan_request(headers))
}

pub(crate) fn require_raw_export(
    config: &Config,
    connection: ConnectionInfo,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    if raw_export_allowed(config, connection, headers) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "Raw export requires explicit opt-in and a permitted loopback or direct TP-Link LAN connection".into(),
        ))
    }
}

#[derive(Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct RawExportStatus {
    pub allowed: bool,
    pub reason: &'static str,
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get, path = "/api/raw-export-status", tag = "Recordings",
    responses((status = 200, description = "Raw export access for this connection", body = RawExportStatus))
))]
pub async fn get_raw_export_status(
    State(state): State<Arc<ServerState>>,
    ConnectInfo(connection): ConnectInfo<ConnectionInfo>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let allowed = raw_export_allowed(&state.config, connection, &headers);
    let reason = if allowed {
        "Raw export is available"
    } else if state.config.device == rayhunter::Device::Tplink
        && connection.is_tplink_lan_request(&headers)
    {
        "Enable isolated TP-Link LAN downloads in Config → Storage Management"
    } else if connection.peer.ip().is_loopback() {
        "Loopback export requires the original loopback opt-in and bind"
    } else {
        "Raw export requires a direct connection to the opted-in TP-Link LAN at 192.168.0.1"
    };
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(RawExportStatus { allowed, reason }),
    )
}

/// Locally observed LTE measurements; no subscriber identity or location fix.
#[cfg_attr(feature = "apidocs", utoipa::path(
    get, path = "/api/cell-info", tag = "Measurements",
    responses((status = 200, description = "Live LTE measurements", body = crate::cell_info::CellInfo))
))]
pub async fn get_cell_info(State(state): State<Arc<ServerState>>) -> impl IntoResponse {
    let recording = !state.config.debug_mode
        && state
            .qmdl_store_lock
            .read()
            .await
            .get_current_entry()
            .is_some();
    let snapshot = state.cell_tracker.read().await.snapshot(
        recording,
        state.config.capture_profile != crate::config::CaptureProfile::Signalling,
    );
    ([(header::CACHE_CONTROL, "no-store")], Json(snapshot))
}

/// Static running profile coverage, not device-verified delivery.
pub async fn get_analyzer_coverage(
    State(state): State<Arc<ServerState>>,
) -> Json<Vec<rayhunter::analysis::coverage::AnalyzerCoverage>> {
    Json(rayhunter::analysis::coverage::analyzer_coverage(
        &state.config.analyzers,
        state.config.capture_profile == crate::config::CaptureProfile::Signalling,
        false,
    ))
}

/// Resolve a redacted secret value on a config write: an incoming `None` means
/// "unchanged" (keep the stored value), an empty string clears it, and any other
/// value replaces it.
fn resolve_secret(incoming: Option<String>, stored: Option<&str>) -> Option<String> {
    match incoming.as_deref() {
        None => stored.map(str::to_string),
        // An empty or whitespace-only value clears the secret, so inert
        // whitespace is never persisted (matches resolve_endpoint_secret).
        Some(s) if s.trim().is_empty() => None,
        Some(_) => incoming,
    }
}

/// Resolve a per-endpoint secret (e.g. `ntfy_auth` for `ntfy_url`, `gotify_token`
/// for `gotify_url`) to persist on a config write.
///
/// The secret is redacted from `GET /api/config`, so a client that round-trips
/// the config sends `None` ("unchanged"). The config API is unauthenticated, so
/// the stored secret is preserved ONLY when its endpoint URL is also unchanged --
/// a write that repoints the URL must not carry the stored credential to a new
/// (possibly attacker-chosen) endpoint, so the credential is dropped and must be
/// re-supplied. An explicit empty string clears it; any other value is used.
fn resolve_endpoint_secret(
    incoming_secret: Option<String>,
    incoming_url: Option<&str>,
    stored_secret: Option<&str>,
    stored_url: Option<&str>,
) -> Option<String> {
    match incoming_secret.as_deref() {
        None if incoming_url == stored_url => stored_secret.map(str::to_string),
        None => None,
        // An empty or whitespace-only secret clears the credential (the worker
        // and test endpoint also treat whitespace-only as unset), so inert
        // whitespace is never persisted to config.toml.
        Some(s) if s.trim().is_empty() => None,
        Some(_) => incoming_secret,
    }
}

/// Normalize `gotify_url` to its base (strip query/fragment + trailing slash) on
/// BOTH the incoming and stored side, then resolve the token. `get_config`
/// returns the normalized URL, so without matching normalization here a benign
/// GET->POST round-trip would look like a URL change and drop `gotify_token`.
/// Returns `(normalized_url, resolved_token)`.
fn resolve_gotify(
    incoming_url: Option<String>,
    incoming_token: Option<String>,
    stored_url: Option<&str>,
    stored_token: Option<&str>,
) -> (Option<String>, Option<String>) {
    // A gotify_url that normalizes to "" (blank, "/", "?token=x") is dropped to
    // None rather than persisted as an empty string.
    let incoming_url = incoming_url
        .map(|u| crate::notifications::gotify_base_url(&u))
        .filter(|s| !s.is_empty());
    let stored_base = stored_url
        .map(crate::notifications::gotify_base_url)
        .filter(|s| !s.is_empty());
    let token = resolve_endpoint_secret(
        incoming_token,
        incoming_url.as_deref(),
        stored_token,
        stored_base.as_deref(),
    );
    (incoming_url, token)
}

// Merge only supplied values, including nested analyzer switches. Preserve
// redacted credentials only through the endpoint-bound secret resolvers.
fn merge_json(base: &mut serde_json::Value, update: serde_json::Value) {
    if let (Some(target), serde_json::Value::Object(fields)) = (base.as_object_mut(), &update) {
        for (key, value) in fields {
            if let Some(current) = target.get_mut(key) {
                merge_json(current, value.clone());
            }
        }
    } else {
        *base = update;
    }
}

fn merged_config(
    running: &Config,
    mut body: serde_json::Value,
) -> Result<Config, (StatusCode, String)> {
    let Some(object) = body.as_object_mut() else {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Config must be an object".into(),
        ));
    };
    // These govern authentication or raw data leaving the device. File-only.
    for key in [
        "api_auth",
        "webdav",
        "allow_raw_uploads",
        "qmdl_store_path",
        "device",
        "debug_mode",
        "bind_address",
        "port",
    ] {
        object.remove(key);
    }
    let mut base = running.clone();
    base.ntfy_auth = None;
    base.gotify_token = None;
    base.webhook_url = None;
    base.wifi_password = None;
    let mut merged = serde_json::to_value(base).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Cannot serialize running config".into(),
        )
    })?;
    merge_json(&mut merged, body);
    // Do not include serde's input values in errors; those could contain secrets.
    serde_json::from_value(merged).map_err(|_| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid configuration value".into(),
        )
    })
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    post,
    path = "/api/config",
    tag = "Configuration",
    request_body(
        content = Option<[Config]>,
        description = "Merge supplied configuration values into the running settings. Authentication, bind/device/storage paths and raw upload settings are configuration-file-only."
    ),
    responses(
        (status = StatusCode::ACCEPTED, description = "Success"),
        (status = StatusCode::INTERNAL_SERVER_ERROR, description = "Failed to parse or write config file"),
        (status = 422, description = "Failed to deserialize JSON body")
    ),
    summary = "Set config",
    description = "Write a new configuration for Rayhunter and trigger a restart."
))]
pub async fn set_config(
    State(state): State<Arc<ServerState>>,
    ConnectInfo(connection): ConnectInfo<ConnectionInfo>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    let _guard = state.config_write_lock.lock().await;
    if state.daemon_restart_token.is_cancelled() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Configuration restart pending".into(),
        ));
    }
    let mut config = merged_config(&state.config, body)?;
    // The new explicit LAN opt-in can only be enabled from the direct
    // TP-Link default LAN. Revoking it is always permitted.
    if config.allow_lan_raw_downloads
        && !state.config.allow_lan_raw_downloads
        && (state.config.device != rayhunter::Device::Tplink
            || !connection.is_tplink_lan_request(&headers))
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Enable LAN downloads from the direct TP-Link hotspot dashboard at 192.168.0.1".into(),
        ));
    }
    if crate::config::internal_storage_mode() {
        crate::config::apply_internal_storage_limits(&mut config);
    }
    if config.gps_mode != GpsMode::Fixed {
        config.gps_fixed_latitude = None;
        config.gps_fixed_longitude = None;
    }
    config.ntfy_auth = resolve_endpoint_secret(
        config.ntfy_auth.clone(),
        config.ntfy_url.as_deref(),
        state.config.ntfy_auth.as_deref(),
        state.config.ntfy_url.as_deref(),
    );
    // Normalize gotify_url to its base and resolve the token together (see
    // resolve_gotify): a GET->POST round-trip must not drop gotify_token.
    let (gotify_url, gotify_token) = resolve_gotify(
        config.gotify_url.take(),
        config.gotify_token.take(),
        state.config.gotify_url.as_deref(),
        state.config.gotify_token.as_deref(),
    );
    config.gotify_url = gotify_url;
    config.gotify_token = gotify_token;
    // webhook_url is redacted from GET (it may embed a credential), so a
    // round-trip that omits it must keep the stored value.
    config.webhook_url = resolve_secret(
        config.webhook_url.clone(),
        state.config.webhook_url.as_deref(),
    );
    // api_auth is config-file-only (like [webdav]): never settable through the
    // config API. This is a security boundary, not a convenience limit -- the
    // config API is unauthenticated when auth is OFF, so letting a request set
    // api_auth would let an unauthenticated LAN client turn auth ON with an
    // attacker-chosen password and lock out the owner (and a body that omits the
    // section could clobber the username). Enable/rotate/clear it out-of-band by
    // editing config.toml over the shell and restarting the daemon. Always keep
    // the stored credential regardless of what the body carried.
    config.api_auth = state.config.api_auth.clone();
    let mut config_to_write = config.clone();
    config_to_write.wifi_ssid = None;
    config_to_write.wifi_password = None;
    config_to_write.wifi_security = None;

    let config_str = toml::to_string_pretty(&config_to_write).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to serialize config as TOML: {err}"),
        )
    })?;

    write(&state.config_path, config_str).await.map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to write config file: {err}"),
        )
    })?;

    wifi_station::update_wpa_conf(&config.wifi_config()).await;

    // Trigger daemon restart after writing config
    state.daemon_restart_token.cancel();
    Ok((
        StatusCode::ACCEPTED,
        "wrote config and triggered restart".to_string(),
    ))
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    post,
    path = "/api/test-notification",
    tag = "Configuration",
    responses(
        (status = StatusCode::OK, description = "Success"),
        (status = StatusCode::BAD_REQUEST, description = "No notification URL set"),
        (status = StatusCode::INTERNAL_SERVER_ERROR, description = "Failed to send HTTP request. Ensure your device can reach the internet.")
    ),
    summary = "Test ntfy notification",
    description = "Send a test notification to the ntfy_url in the running configuration for Rayhunter."
))]
pub async fn test_notification(
    State(state): State<Arc<ServerState>>,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    use crate::notifications::{
        NotificationType, gotify_base_url, gotify_body, gotify_message_url, ntfy_headers_for,
        redirect_safe_client, webhook_body,
    };

    let cfg = &state.config;
    if !cfg.allow_external_notifications {
        return Err((
            StatusCode::FORBIDDEN,
            "External notifications disabled; opt in and save configuration first".into(),
        ));
    }
    let message = "Test notification from Rayhunter".to_string();

    // One test request per CONFIGURED sink (each with the same headers/body a
    // real notification uses), so a webhook-only or Gotify-only setup is tested,
    // and a multi-sink setup tests every sink rather than just ntfy.
    struct TestSink {
        name: &'static str,
        url: String,
        body: String,
        headers: Vec<(&'static str, String)>,
    }
    let mut sinks: Vec<TestSink> = Vec::new();
    if let Some(url) = cfg.ntfy_url.as_deref().filter(|u| !u.trim().is_empty()) {
        let mut h: Vec<(&'static str, String)> = Vec::new();
        if let Some(auth) = cfg.ntfy_auth.as_deref().filter(|a| !a.trim().is_empty()) {
            h.push(("Authorization", auth.to_string()));
        }
        if cfg.ntfy_headers {
            for (n, v) in ntfy_headers_for(&NotificationType::Warning) {
                h.push((n, v.to_string()));
            }
        }
        sinks.push(TestSink {
            name: "ntfy",
            url: url.to_string(),
            body: message.clone(),
            headers: h,
        });
    }
    if let Some(url) = cfg.webhook_url.as_deref().filter(|u| !u.trim().is_empty()) {
        sinks.push(TestSink {
            name: "webhook",
            url: url.to_string(),
            body: webhook_body(&NotificationType::Warning, &message, chrono::Utc::now()),
            headers: vec![("Content-Type", "application/json".to_string())],
        });
    }
    if let Some(url) = cfg
        .gotify_url
        .as_deref()
        .filter(|u| !gotify_base_url(u).is_empty())
    {
        let mut h: Vec<(&'static str, String)> =
            vec![("Content-Type", "application/json".to_string())];
        if let Some(token) = cfg.gotify_token.as_deref().filter(|t| !t.trim().is_empty()) {
            h.push(("X-Gotify-Key", token.to_string()));
        }
        sinks.push(TestSink {
            name: "gotify",
            url: gotify_message_url(url),
            body: gotify_body(&NotificationType::Warning, &message),
            headers: h,
        });
    }
    if sinks.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "No notification sink configured (set ntfy_url, webhook_url or gotify_url)".to_string(),
        ));
    }

    // Same redirect-disabled client the worker uses, so a credential header is
    // never forwarded across a redirect.
    let http_client = redirect_safe_client().map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to create HTTP client: {err}"),
        )
    })?;

    // Send to every configured sink concurrently (matching the worker).
    let mut set = tokio::task::JoinSet::new();
    for s in sinks {
        let client = http_client.clone();
        set.spawn(async move {
            let TestSink {
                name,
                url,
                body,
                headers,
            } = s;
            let header_refs: Vec<(&str, &str)> =
                headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let result = crate::notifications::send_notification(
                &client,
                &url,
                body,
                DEFAULT_NOTIFICATION_TIMEOUT,
                &header_refs,
            )
            .await
            .map_err(|e| format!("{e}"));
            (name, result)
        });
    }

    let mut ok: Vec<&'static str> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((name, Ok(()))) => ok.push(name),
            Ok((name, Err(e))) => failed.push(format!("{name}: {e}")),
            Err(e) => failed.push(format!("task: {e}")),
        }
    }

    ok.sort_unstable();
    failed.sort();
    if failed.is_empty() {
        Ok((
            StatusCode::OK,
            format!("Test notification sent to: {}", ok.join(", ")),
        ))
    } else {
        // Report BOTH outcomes so a partial failure still names the sinks that
        // did succeed (per-sink results, as documented).
        let succeeded = if ok.is_empty() {
            String::new()
        } else {
            format!("; succeeded: {}", ok.join(", "))
        };
        Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!(
                "Test notification failed for: {}{succeeded}",
                failed.join("; ")
            ),
        ))
    }
}

/// Response for GET /api/time
#[derive(Serialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct TimeResponse {
    /// The raw system time (without clock offset)
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub system_time: DateTime<Local>,
    /// The adjusted time (system time + offset)
    #[cfg_attr(feature = "apidocs", schema(value_type = String))]
    pub adjusted_time: DateTime<Local>,
    /// The current offset in seconds
    pub offset_seconds: i64,
}

/// Request for POST /api/time-offset
#[derive(Deserialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct SetTimeOffsetRequest {
    /// The offset to set, in seconds
    pub offset_seconds: i64,
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get,
    path = "/api/time",
    tag = "Configuration",
    responses(
        (status = StatusCode::OK, description = "Success", body = TimeResponse)
    ),
    summary = "Get time",
    description = "Get the current time and offset (in seconds) of the device."
))]
pub async fn get_time() -> Json<TimeResponse> {
    let system_time = Local::now();
    let adjusted_time = rayhunter::clock::get_adjusted_now();
    let offset_seconds = adjusted_time
        .signed_duration_since(system_time)
        .num_seconds();
    Json(TimeResponse {
        system_time,
        adjusted_time,
        offset_seconds,
    })
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get,
    path = "/api/time-offset",
    tag = "Configuration",
    request_body(
        content = SetTimeOffsetRequest
    ),
    responses(
        (status = StatusCode::OK, description = "Success", body = TimeResponse)
    ),
    summary = "Set time offset",
    description = "Set the difference (in seconds) between the system time and the adjusted time for Rayhunter."
))]
pub async fn set_time_offset(Json(req): Json<SetTimeOffsetRequest>) -> StatusCode {
    rayhunter::clock::set_offset(chrono::TimeDelta::seconds(req.offset_seconds));
    StatusCode::OK
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get,
    path = "/api/zip/{name}",
    tag = "Recordings",
    responses(
        (status = StatusCode::OK, description = "ZIP download successful. It is possible that if the PCAP fails to convert, the same status will be returned, but the file will contain only the QMDL file.", content_type = "application/zip"),
        (status = StatusCode::NOT_FOUND, description = "Could not find file {name}"),
        (status = StatusCode::SERVICE_UNAVAILABLE, description = "QMDL file is empty, or error opening file")
    ),
    params(
        ("name" = String, Path, description = "QMDL filename to convert and download")
    ),
    summary = "Download a ZIP file",
    description = "Stream a ZIP file to the client which contains the QMDL file {name}, its NDJSON analysis report, its GPS NDJSON file (if present), and a PCAP generated from the QMDL."
))]
pub async fn get_zip(
    State(state): State<Arc<ServerState>>,
    Path(entry_name): Path<String>,
    ConnectInfo(connection): ConnectInfo<ConnectionInfo>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    require_raw_export(&state.config, connection, &headers)?;

    let qmdl_idx = entry_name.trim_end_matches(".zip").to_owned();
    let entry_index = {
        let qmdl_store = state.qmdl_store_lock.read().await;
        let (entry_index, entry) = qmdl_store.entry_for_name(&qmdl_idx).ok_or((
            StatusCode::NOT_FOUND,
            format!("couldn't find entry with name {qmdl_idx}"),
        ))?;

        if entry.qmdl_size_bytes == 0 {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "QMDL file is empty, try again in a bit!".to_string(),
            ));
        }

        entry_index
    };

    let qmdl_store_lock = state.qmdl_store_lock.clone();
    let gps_records = load_gps_records_for_entry(&state, entry_index).await;

    let (reader, writer) = duplex(8192);

    tokio::spawn(async move {
        let result: Result<(), Error> = async {
            let mut zip = ZipFileWriter::with_tokio(writer);

            // Add stored files
            for &file_kind in FileKind::ALL {
                let file_opt = {
                    let qmdl_store = qmdl_store_lock.read().await;
                    qmdl_store.open_file(entry_index, file_kind).await?
                };

                let Some(mut file) = file_opt else {
                    continue;
                };

                /*
                 * `qmdl_compressed` is always false here because even if the
                 * QMDL was already compressed, we decompress it before zipping.
                 * This is for two reasons
                 * 1. If this is the current entry, it's still being written and
                 *    lacks a GZIP footer. If we zipped up this partial .gz
                 *    file, some software might consider it damaged and refuse to
                 *    extract it.
                 * 2. Zipping an already-GZIP'd file is redundant and
                 *    inconvenient for the user.
                 */
                let zip_entry = ZipEntryBuilder::new(
                    file_kind.get_filename(&qmdl_idx, false).into(),
                    Compression::Stored,
                );
                // FuturesAsyncWriteCompatExt::compat_write because async-zip's entrystream does
                // not impl tokio's AsyncWrite, but only future's AsyncWrite. This can be removed
                // once https://github.com/Majored/rs-async-zip/pull/160 is released.
                let mut entry_writer = zip.write_entry_stream(zip_entry).await?.compat_write();

                if file_kind == FileKind::Qmdl {
                    let reader = QmdlMessageReader::new(&mut file).await?;
                    let stream = reader.into_qmdl_stream();
                    let mut reader = pin!(stream.into_async_read().compat());
                    copy(&mut reader, &mut entry_writer).await?;
                } else {
                    copy(&mut file, &mut entry_writer).await?;
                }
                entry_writer.into_inner().close().await?;
            }

            // Add PCAP file
            {
                let entry =
                    ZipEntryBuilder::new(format!("{qmdl_idx}.pcapng").into(), Compression::Stored);
                let mut entry_writer = zip.write_entry_stream(entry).await?.compat_write();

                let qmdl_file_for_pcap = {
                    let qmdl_store = qmdl_store_lock.read().await;
                    qmdl_store
                        .open_file(entry_index, FileKind::Qmdl)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("QMDL file not found"))?
                };
                let qmdl_reader = QmdlMessageReader::new(qmdl_file_for_pcap).await?;

                if let Err(e) =
                    generate_pcap_data(&mut entry_writer, qmdl_reader, gps_records).await
                {
                    // if we fail to generate the PCAP file, we should still continue and give the
                    // user the QMDL.
                    error!("Failed to generate PCAP: {e:?}");
                }

                entry_writer.into_inner().close().await?;
            }

            zip.close().await?;
            Ok(())
        }
        .await;

        if let Err(e) = result {
            error!("Error generating ZIP file: {e:?}");
        }
    });

    let headers = [
        (CONTENT_TYPE, "application/zip"),
        (header::CONTENT_DISPOSITION, "attachment"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    let body = Body::from_stream(ReaderStream::new(reader));
    Ok((headers, body).into_response())
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    get,
    path = "/api/wifi-status",
    tag = "Configuration",
    responses(
        (status = StatusCode::OK, description = "Success", body = wifi_station::WifiStatus)
    ),
    summary = "Get wifi status",
    description = "Show the status of the wifi client."
))]
pub async fn get_wifi_status(
    State(state): State<Arc<ServerState>>,
) -> Json<wifi_station::WifiStatus> {
    let status = state.wifi_status.read().await;
    Json(status.clone())
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    post,
    path = "/api/wifi-scan",
    tag = "Configuration",
    responses(
        (status = StatusCode::OK, description = "Scan success", body = inline(Vec<wifi_station::WifiNetwork>), content_type = "application/json"),
        (status = StatusCode::TOO_MANY_REQUESTS, description = "Scan already in progress"),
        (status = StatusCode::INTERNAL_SERVER_ERROR, description = "Scan failed"),
    ),
    summary = "Wifi SSID scan",
    description = "Poll for a list of available wifi networks. Returns an array of WifiNetwork objects."
))]
pub async fn scan_wifi(
    State(state): State<Arc<ServerState>>,
) -> Result<Json<Vec<wifi_station::WifiNetwork>>, (StatusCode, String)> {
    let _guard = state.wifi_scan_lock.try_lock().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            "WiFi scan already in progress".to_string(),
        )
    })?;
    let networks = wifi_station::scan_wifi_networks(wifi_station::STA_IFACE)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("WiFi scan failed: {e}"),
            )
        })?;
    Ok(Json(networks))
}

#[cfg_attr(feature = "apidocs", utoipa::path(
    post,
    path = "/api/debug/display-state",
    tag = "Configuration",
    request_body(
        content = DisplayState
    ),
    responses(
        (status = StatusCode::OK, description = "Display state updated successfully"),
        (status = StatusCode::INTERNAL_SERVER_ERROR, description = "Error sending update to the display"),
        (status = StatusCode::SERVICE_UNAVAILABLE, description = "Display system not available")
    ),
    summary = "Set display state",
    description = "Change the display state (color bar or otherwise) of the device for debugging purposes."
))]
pub async fn debug_set_display_state(
    State(state): State<Arc<ServerState>>,
    Json(display_state): Json<DisplayState>,
) -> Result<(StatusCode, String), (StatusCode, String)> {
    if let Some(ui_sender) = &state.ui_update_sender {
        ui_sender.send(display_state).await.map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to send display state update".to_string(),
            )
        })?;
        Ok((
            StatusCode::OK,
            "display state updated successfully".to_string(),
        ))
    } else {
        Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "display system not available".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::config::GpsMode;
    use async_zip::base::read::mem::ZipFileReader;
    use axum::extract::{Path, State};
    use futures::AsyncReadExt;
    use rayhunter::{
        diag::{DataType, HdlcEncapsulatedMessage, Message, MessagesContainer},
        qmdl::{QmdlMessageReader, QmdlWriter},
    };
    use tempfile::TempDir;

    async fn create_test_qmdl_store() -> (TempDir, Arc<RwLock<crate::qmdl_store::RecordingStore>>) {
        let temp_dir = TempDir::new().unwrap();
        let store_path = temp_dir.path().to_path_buf();
        let store = crate::qmdl_store::RecordingStore::create(&store_path)
            .await
            .unwrap();
        (temp_dir, Arc::new(RwLock::new(store)))
    }

    async fn create_test_entry_with_data(
        store_lock: &Arc<RwLock<crate::qmdl_store::RecordingStore>>,
        test_data: &MessagesContainer,
    ) -> String {
        let entry_name = {
            let mut store = store_lock.write().await;
            let (mut qmdl_gz_file, _analysis_file) =
                store.new_entry(GpsMode::Disabled).await.unwrap();

            let mut writer = QmdlWriter::new(&mut qmdl_gz_file);
            writer.write_container(test_data).await.unwrap();
            writer.close().await.unwrap();

            let qmdl_file_size = qmdl_gz_file.metadata().await.unwrap().len() as usize;

            let current_entry = store.current_entry.unwrap();
            let entry = &store.manifest.entries[current_entry];
            let entry_name = entry.name.clone();

            store
                .update_current_entry_qmdl_size(qmdl_file_size)
                .await
                .unwrap();
            entry_name
        };

        let mut store = store_lock.write().await;
        store.close_current_entry().await.unwrap();
        entry_name
    }

    fn create_test_server_state(
        store_lock: Arc<RwLock<crate::qmdl_store::RecordingStore>>,
    ) -> Arc<ServerState> {
        create_test_server_state_with_config(
            store_lock,
            Config {
                allow_raw_downloads: true,
                bind_address: "127.0.0.1".into(),
                ..Config::default()
            },
        )
    }

    fn create_test_server_state_with_config(
        store_lock: Arc<RwLock<crate::qmdl_store::RecordingStore>>,
        config: Config,
    ) -> Arc<ServerState> {
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let (analysis_tx, _analysis_rx) = tokio::sync::mpsc::channel(1);

        let analysis_status = {
            let store = store_lock.try_read().unwrap();
            crate::analysis::AnalysisStatus::new(&store)
        };

        Arc::new(ServerState {
            config_write_lock: tokio::sync::Mutex::new(()),
            cell_tracker: Arc::new(RwLock::new(crate::cell_info::CellTracker::default())),
            config_path: "/tmp/test_config.toml".to_string(),
            config,
            qmdl_store_lock: store_lock,
            diag_device_ctrl_sender: tx,
            analysis_status_lock: Arc::new(RwLock::new(analysis_status)),
            analysis_sender: analysis_tx,
            daemon_restart_token: CancellationToken::new(),
            ui_update_sender: None,
            wifi_status: Arc::new(RwLock::new(wifi_station::WifiStatus::default())),
            wifi_scan_lock: tokio::sync::Mutex::new(()),
            gps_state: Arc::new(RwLock::new(None)),
            update_status_lock: Arc::new(RwLock::new(UpdateStatus::default())),
        })
    }

    // valid HDLC encapsulated diag message generated from
    // rayhunter::diag::test::get_test_message
    fn create_test_container() -> MessagesContainer {
        MessagesContainer {
            data_type: DataType::UserSpace,
            num_messages: 1,
            messages: vec![HdlcEncapsulatedMessage {
                len: 39,
                data: vec![
                    16, 0, 32, 0, 32, 0, 192, 176, 26, 165, 245, 135, 118, 35, 2, 1, 20, 14, 48, 0,
                    160, 0, 2, 8, 0, 0, 217, 15, 5, 0, 0, 0, 0, 1, 0, 10, 13, 196, 126,
                ],
            }],
        }
    }

    #[tokio::test]
    async fn test_get_config_redacts_secrets() {
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let config = Config {
            ntfy_auth: Some("Bearer tk_secret".to_string()),
            webhook_url: Some("https://hooks.example/T/B/secret".to_string()),
            gotify_token: Some("A-app-token".to_string()),
            api_auth: crate::config::ApiAuthConfig {
                username: "admin".to_string(),
                password: Some("super-secret".to_string()),
            },
            ..Config::default()
        };
        let state = create_test_server_state_with_config(store_lock, config);

        let Json(returned) = get_config(State(state)).await.unwrap();
        assert_eq!(
            returned.ntfy_auth, None,
            "ntfy_auth must be redacted from GET /api/config"
        );
        assert_eq!(
            returned.webhook_url, None,
            "webhook_url may embed a credential and must be redacted"
        );
        assert_eq!(
            returned.gotify_token, None,
            "gotify_token must be redacted from GET /api/config"
        );
        assert_eq!(
            returned.api_auth.password, None,
            "api_auth.password must be redacted from GET /api/config"
        );
        assert_eq!(
            returned.api_auth.username, "admin",
            "api_auth.username is not a secret and must be returned"
        );
    }

    #[tokio::test]
    async fn set_config_ignores_api_auth_from_the_request_body() {
        // Security: api_auth is config-file-only. The config API is
        // unauthenticated when auth is OFF, so a request body MUST NOT be able
        // to turn auth on (or change the credential) -- otherwise an
        // unauthenticated LAN client could set a password and lock out the
        // owner. Here the stored config has auth OFF; a POST that tries to
        // enable it must be ignored, and the persisted config must stay OFF.
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let config_path = tmp.path().to_string_lossy().into_owned();

        let state = create_test_server_state(store_lock);
        // Point the state at our own temp config_path (the shared builder path
        // would race other tests).
        let state = Arc::new(ServerState {
            config_write_lock: tokio::sync::Mutex::new(()),
            cell_tracker: Arc::new(RwLock::new(crate::cell_info::CellTracker::default())),
            config_path: config_path.clone(),
            config: state.config.clone(),
            qmdl_store_lock: state.qmdl_store_lock.clone(),
            diag_device_ctrl_sender: state.diag_device_ctrl_sender.clone(),
            analysis_status_lock: state.analysis_status_lock.clone(),
            analysis_sender: state.analysis_sender.clone(),
            daemon_restart_token: state.daemon_restart_token.clone(),
            ui_update_sender: state.ui_update_sender.clone(),
            wifi_status: state.wifi_status.clone(),
            wifi_scan_lock: tokio::sync::Mutex::new(()),
            gps_state: state.gps_state.clone(),
            update_status_lock: state.update_status_lock.clone(),
        });

        let malicious = Config {
            api_auth: crate::config::ApiAuthConfig {
                username: "attacker".to_string(),
                password: Some("attacker-password".to_string()),
            },
            ..Config::default()
        };
        let (status, _body) = set_config(
            State(state),
            ConnectInfo(test_loopback_connection()),
            HeaderMap::new(),
            Json(serde_json::to_value(malicious).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);

        // The persisted config must NOT have auth enabled.
        let written = std::fs::read_to_string(&config_path).unwrap();
        let parsed: Config = toml::from_str(&written).unwrap();
        assert!(
            !parsed.api_auth.is_enabled(),
            "an unauthenticated config write must not enable api_auth"
        );
        assert_ne!(
            parsed.api_auth.username, "attacker",
            "api_auth.username must not be settable via the config API"
        );
    }

    #[tokio::test]
    async fn set_config_preserves_api_auth_when_enabled() {
        // With auth ENABLED (a stored password), an authenticated config write
        // that omits api_auth must KEEP the stored credential -- config-file-only
        // means the API neither sets nor clears it. This proves a normal config
        // round-trip does not accidentally disable auth.
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let config_path = tmp.path().to_string_lossy().into_owned();

        let base = create_test_server_state(store_lock);
        let state = Arc::new(ServerState {
            config_write_lock: tokio::sync::Mutex::new(()),
            cell_tracker: Arc::new(RwLock::new(crate::cell_info::CellTracker::default())),
            config_path: config_path.clone(),
            config: Config {
                api_auth: crate::config::ApiAuthConfig {
                    username: "operator".to_string(),
                    password: Some("stored-pw".to_string()),
                },
                ..Config::default()
            },
            qmdl_store_lock: base.qmdl_store_lock.clone(),
            diag_device_ctrl_sender: base.diag_device_ctrl_sender.clone(),
            analysis_status_lock: base.analysis_status_lock.clone(),
            analysis_sender: base.analysis_sender.clone(),
            daemon_restart_token: base.daemon_restart_token.clone(),
            ui_update_sender: base.ui_update_sender.clone(),
            wifi_status: base.wifi_status.clone(),
            wifi_scan_lock: tokio::sync::Mutex::new(()),
            gps_state: base.gps_state.clone(),
            update_status_lock: base.update_status_lock.clone(),
        });

        // A normal config write that omits api_auth (default-constructed).
        let (status, _) = set_config(
            State(state),
            ConnectInfo(test_loopback_connection()),
            HeaderMap::new(),
            Json(serde_json::json!({})),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);

        let parsed: Config =
            toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
        assert!(
            parsed.api_auth.is_enabled(),
            "an authenticated config write must not disable auth"
        );
        assert_eq!(parsed.api_auth.username, "operator");
        assert_eq!(parsed.api_auth.password.as_deref(), Some("stored-pw"));
    }

    #[test]
    fn partial_config_merges_nested_settings_and_pins_sensitive_fields() {
        let mut old = Config::default();
        old.analyzers.silent_sms = true;
        old.max_recording_store_size_mb = 17;
        old.webdav.url = "https://example.invalid/private".into();
        old.webdav.password = Some("stored".into());
        old.api_auth.password = Some("secret".into());
        old.ntfy_url = Some("https://example.invalid/old".into());
        old.ntfy_auth = Some("Bearer private".into());
        let new = merged_config(
            &old,
            serde_json::json!({
                "analyzers": {"lpp_location_request": true},
                "webdav": {"url": "https://example.invalid/changed"},
                "api_auth": {"password": "wrong"},
                "allow_raw_uploads": true,
                "ntfy_url": "https://example.invalid/new",
                "bind_address": "0.0.0.0"
            }),
        )
        .unwrap();
        assert!(new.analyzers.silent_sms && new.analyzers.lpp_location_request);
        assert_eq!(new.max_recording_store_size_mb, 17);
        assert_eq!(new.webdav.url, old.webdav.url);
        assert_eq!(new.webdav.password, old.webdav.password);
        assert_eq!(new.api_auth.password, old.api_auth.password);
        assert!(!new.allow_raw_uploads);
        assert!(new.ntfy_auth.is_none());
        assert!(
            merged_config(
                &old,
                serde_json::json!({"analyzers": {"silent_sms": "yes"}})
            )
            .is_err()
        );
        assert!(merged_config(&old, serde_json::json!([])).is_err());
    }

    #[tokio::test]
    async fn get_config_normalizes_gotify_url() {
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let config = Config {
            gotify_url: Some("https://gotify.example.com/?token=leak".to_string()),
            ..Config::default()
        };
        let state = create_test_server_state_with_config(store_lock, config);
        let Json(returned) = get_config(State(state)).await.unwrap();
        // The query (which could hold a token) and trailing slash are stripped,
        // so the unauthenticated config API never echoes a URL-embedded secret.
        assert_eq!(
            returned.gotify_url.as_deref(),
            Some("https://gotify.example.com")
        );
    }

    #[test]
    fn resolve_gotify_keeps_token_on_trailing_slash_roundtrip() {
        // This exercises the exact helper set_config calls. get_config returns the
        // normalized base URL (no trailing slash) with the token redacted to None;
        // re-POSTing that must NOT look like a URL change, so the stored
        // gotify_token survives and the persisted URL is normalized.
        let (url, token) = resolve_gotify(
            Some("https://gotify.example.com".to_string()), // the base GET returned
            None,                                           // token was redacted
            Some("https://gotify.example.com/"),            // stored WITH a slash
            Some("A-app-token"),
        );
        assert_eq!(url.as_deref(), Some("https://gotify.example.com"));
        assert_eq!(
            token.as_deref(),
            Some("A-app-token"),
            "gotify_token must survive a trailing-slash GET->POST round-trip"
        );
    }

    #[test]
    fn resolve_gotify_drops_empty_normalized_url() {
        // A gotify_url that normalizes to "" ("/", "?token=x", blank) becomes None
        // rather than being persisted as an empty string.
        let (url, _token) = resolve_gotify(Some("/".to_string()), None, None, None);
        assert_eq!(url, None);
    }

    #[test]
    fn resolve_gotify_empty_overwrite_drops_stored_url_and_token() {
        // Overwriting a CONFIGURED gotify_url with "/" (normalizes to None) drops
        // both the URL and the stored token -- there is no endpoint to send to.
        let (url, token) = resolve_gotify(
            Some("/".to_string()),              // incoming normalizes to None
            None,                               // token redacted on the GET
            Some("https://gotify.example.com"), // previously stored URL
            Some("A-app-token"),                // previously stored token
        );
        assert_eq!(url, None);
        assert_eq!(token, None, "clearing the URL must drop the stored token");
    }

    #[test]
    fn resolve_gotify_drops_token_on_real_url_change() {
        // Repointing the URL to a different host must NOT carry the stored token
        // (the config API is unauthenticated).
        let (_url, token) = resolve_gotify(
            Some("https://evil.example".to_string()),
            None,
            Some("https://gotify.example.com"),
            Some("A-app-token"),
        );
        assert_eq!(token, None, "a real URL change must drop the token");
    }

    #[tokio::test]
    async fn test_notification_requires_a_configured_sink() {
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let state = create_test_server_state_with_config(
            store_lock,
            Config {
                allow_external_notifications: true,
                ..Config::default()
            },
        );
        let err = test_notification(State(state)).await.unwrap_err();
        assert_eq!(
            err.0,
            StatusCode::BAD_REQUEST,
            "no configured sink must be a 400"
        );
    }

    #[test]
    fn resolve_secret_preserves_clears_replaces() {
        // None -> keep the stored value
        assert_eq!(resolve_secret(None, Some("keep")), Some("keep".to_string()));
        // empty string -> clear
        assert_eq!(resolve_secret(Some(String::new()), Some("keep")), None);
        // a value -> replace
        assert_eq!(
            resolve_secret(Some("new".to_string()), Some("old")),
            Some("new".to_string())
        );
    }

    #[test]
    fn resolve_endpoint_secret_preserves_on_unchanged_url() {
        let url = Some("https://ntfy.sh/t");
        assert_eq!(
            resolve_endpoint_secret(None, url, Some("Bearer x"), url),
            Some("Bearer x".to_string())
        );
    }

    #[test]
    fn resolve_endpoint_secret_drops_secret_when_url_changes() {
        // The config API is unauthenticated: a write that repoints ntfy_url must
        // NOT carry the stored credential to the new endpoint.
        assert_eq!(
            resolve_endpoint_secret(
                None,
                Some("https://evil.example/t"),
                Some("Bearer x"),
                Some("https://ntfy.sh/t"),
            ),
            None
        );
    }

    #[test]
    fn resolve_endpoint_secret_empty_string_clears() {
        let url = Some("https://ntfy.sh/t");
        assert_eq!(
            resolve_endpoint_secret(Some(String::new()), url, Some("Bearer x"), url),
            None
        );
        // A whitespace-only secret also clears (never persisted as an inert value).
        assert_eq!(
            resolve_endpoint_secret(Some("   ".to_string()), url, Some("Bearer x"), url),
            None
        );
    }

    #[test]
    fn resolve_secret_clears_on_empty_or_whitespace() {
        // webhook_url: empty or whitespace-only clears; None preserves; a real
        // value replaces.
        assert_eq!(
            resolve_secret(Some("   ".to_string()), Some("https://old")),
            None
        );
        assert_eq!(
            resolve_secret(Some(String::new()), Some("https://old")),
            None
        );
        assert_eq!(
            resolve_secret(None, Some("https://old")).as_deref(),
            Some("https://old")
        );
        assert_eq!(
            resolve_secret(Some("https://new".to_string()), Some("https://old")).as_deref(),
            Some("https://new")
        );
    }

    #[test]
    fn resolve_endpoint_secret_new_value_is_used() {
        let url = Some("https://ntfy.sh/t");
        assert_eq!(
            resolve_endpoint_secret(Some("Bearer new".to_string()), url, Some("Bearer old"), url),
            Some("Bearer new".to_string())
        );
    }

    fn test_loopback_connection() -> ConnectionInfo {
        ConnectionInfo {
            peer: "127.0.0.1:12345".parse().unwrap(),
            local: Some("127.0.0.1:8080".parse().unwrap()),
        }
    }

    #[test]
    fn tplink_lan_export_requires_separate_opt_in_and_direct_tcp_endpoints() {
        let mut cfg = Config {
            device: rayhunter::Device::Tplink,
            ..Config::default()
        };
        let direct = ConnectionInfo {
            peer: "192.168.0.23:12345".parse().unwrap(),
            local: Some("192.168.0.1:8080".parse().unwrap()),
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("192.168.0.1:8080"));
        assert!(!raw_export_allowed(&cfg, direct, &headers));
        cfg.allow_raw_downloads = true; // legacy loopback opt-in isn't LAN consent
        assert!(!raw_export_allowed(&cfg, direct, &headers));
        cfg.allow_lan_raw_downloads = true;
        assert!(raw_export_allowed(&cfg, direct, &headers));
        for peer in [
            "10.0.0.4:12345",
            "8.8.8.8:12345",
            "192.168.1.23:12345",
            "192.168.0.255:12345",
        ] {
            assert!(!raw_export_allowed(
                &cfg,
                ConnectionInfo {
                    peer: peer.parse().unwrap(),
                    ..direct
                },
                &headers,
            ));
        }
        for local in [None, Some("10.0.0.1:8080".parse().unwrap())] {
            assert!(!raw_export_allowed(
                &cfg,
                ConnectionInfo { local, ..direct },
                &headers,
            ));
        }
        headers.insert(
            header::HOST,
            HeaderValue::from_static("untrusted.example:8080"),
        );
        assert!(!raw_export_allowed(&cfg, direct, &headers));
        headers.insert(header::HOST, HeaderValue::from_static("192.168.0.1:8080"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://untrusted.example"),
        );
        assert!(!raw_export_allowed(&cfg, direct, &headers));
        headers.remove(header::ORIGIN);
        cfg.device = rayhunter::Device::Orbic;
        assert!(!raw_export_allowed(&cfg, direct, &headers));
        cfg.bind_address = "127.0.0.1".into();
        assert!(raw_export_allowed(
            &cfg,
            test_loopback_connection(),
            &HeaderMap::new()
        ));
    }

    #[tokio::test]
    async fn raw_exports_default_to_denied_even_with_valid_recording() {
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let name = create_test_entry_with_data(&store_lock, &create_test_container()).await;
        let state = create_test_server_state_with_config(store_lock, Config::default());
        assert!(matches!(
            get_qmdl(
                State(state.clone()),
                Path(name.clone()),
                ConnectInfo(test_loopback_connection()),
                HeaderMap::new(),
            )
            .await,
            Err((StatusCode::FORBIDDEN, _))
        ));
        assert!(matches!(
            crate::pcap::get_pcap(
                State(state.clone()),
                Path(name.clone()),
                ConnectInfo(test_loopback_connection()),
                HeaderMap::new(),
            )
            .await,
            Err((StatusCode::FORBIDDEN, _))
        ));
        assert!(matches!(
            get_zip(
                State(state.clone()),
                Path(name),
                ConnectInfo(test_loopback_connection()),
                HeaderMap::new(),
            )
            .await,
            Err((StatusCode::FORBIDDEN, _))
        ));
        assert!(matches!(
            test_notification(State(state)).await,
            Err((StatusCode::FORBIDDEN, _))
        ));
        assert!(
            !Config {
                allow_raw_downloads: true,
                ..Config::default()
            }
            .raw_downloads_allowed()
        );
    }

    #[tokio::test]
    async fn test_get_zip_success() {
        let (_temp_dir, store_lock) = create_test_qmdl_store().await;
        let test_qmdl_data = create_test_container();
        let entry_name = create_test_entry_with_data(&store_lock, &test_qmdl_data).await;
        let state = create_test_server_state(store_lock);

        let response = get_zip(
            State(state),
            Path(entry_name.clone()),
            ConnectInfo(test_loopback_connection()),
            HeaderMap::new(),
        )
        .await
        .unwrap();

        let headers = response.headers();
        assert_eq!(headers.get("content-type").unwrap(), "application/zip");

        let body = response.into_body();
        let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();

        let zip_reader = ZipFileReader::new(body_bytes.to_vec()).await.unwrap();
        let zip_reader_file = zip_reader.file();
        let filenames: Vec<String> = zip_reader_file
            .entries()
            .iter()
            .map(|entry| entry.filename().as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            filenames,
            vec![
                format!("{entry_name}.qmdl"),
                format!("{entry_name}.ndjson"),
                format!("{entry_name}-gps.ndjson"),
                format!("{entry_name}.pcapng"),
            ]
        );

        let mut qmdl_body = Vec::with_capacity(128);
        zip_reader
            .reader_without_entry(0)
            .await
            .unwrap()
            .read_to_end(&mut qmdl_body)
            .await
            .unwrap();
        let mut qmdl_reader = QmdlMessageReader::new(Cursor::new(qmdl_body))
            .await
            .unwrap();
        let expected_message = Message::from_hdlc(&test_qmdl_data.messages[0].data).unwrap();
        assert_eq!(
            qmdl_reader.get_next_message().await.unwrap(),
            Some(Ok(expected_message)),
        );
    }
}
