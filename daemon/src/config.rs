use log::warn;
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};

use rayhunter::Device;
use rayhunter::analysis::analyzer::AnalyzerConfig;

use crate::error::RayhunterError;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Serialize_repr, Deserialize_repr)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum GpsMode {
    Disabled = 0,
    Fixed = 1,
    Api = 2,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Serialize_repr, Deserialize_repr)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum UiLevel {
    Invisible = 0,
    Subtle = 1,
    Demo = 2,
    EffLogo = 3,
    HighVisibility = 4,
    TransFlag = 128,
}

/// How Rayhunter should keep its clock in sync when it drifts from a known-good
/// time source. Currently the only source is the browser talking to the web UI;
/// additional sources (e.g. network/NTP, GPS) may be added later.
///
/// Serialized as an integer: 0 = off (never warn or sync), 1 = autosync (silently
/// correct the drift), 2 = prompt (warn and let the user choose).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Serialize_repr, Deserialize_repr)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum ClockSyncMode {
    /// Never warn about or correct clock drift.
    Off = 0,
    /// Silently sync the device clock to the time source when drift is detected.
    Autosync = 1,
    /// Show a warning and let the user choose whether to sync.
    Prompt = 2,
}

/// Selects the DIAG log-code subscription. See `Config::capture_profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum CaptureProfile {
    /// Subscribe to the full upstream set, including ML1/MAC physical-layer logs
    /// and user IP traffic. Behavior-identical to upstream (the default).
    #[default]
    Full,
    /// Subscribe only to the decoded signalling the analyzers read (RRC + NAS +
    /// 2G/3G L3); drop ML1 serving/neighbour measurements, MAC RACH/DL/UL,
    /// serving-cell timing, and user IP traffic. The retained codes still carry
    /// subscriber identifiers and NAS-encapsulated SMS, so the capture stays
    /// sensitive. `signaling` is accepted as an alias for the single-l spelling.
    #[serde(alias = "signaling")]
    Signalling,
    /// Signalling, ML1, RACH response and protected EMM; no user IP or MAC DL/UL.
    Measurements,
    /// Full plus targeted forensic records; includes user IP. Opt-in.
    Forensic,
}

impl CaptureProfile {
    /// The DIAG log codes this profile subscribes the modem to.
    pub fn log_codes(self) -> &'static [u32] {
        match self {
            CaptureProfile::Full => &rayhunter::diag_device::LOG_CODES_FOR_RAW_PACKET_LOGGING,
            CaptureProfile::Signalling => &rayhunter::diag_device::LOG_CODES_SIGNALLING_ONLY,
            CaptureProfile::Measurements => &rayhunter::diag_device::LOG_CODES_MEASUREMENTS,
            CaptureProfile::Forensic => &rayhunter::diag_device::LOG_CODES_FORENSIC,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Serialize_repr, Deserialize_repr)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum KeyInputMode {
    Disabled = 0,
    DoubleTapPower = 1,
}
use crate::notifications::NotificationType;

/// The structure of a valid rayhunter configuration
///
/// `Debug` is implemented by hand (see below) so that secrets never reach a
/// log line, an error context or a panic message.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct Config {
    /// Path to store QMDL files
    pub qmdl_store_path: String,
    /// Listening port
    pub port: u16,
    /// IP address the HTTP API/UI binds to. Defaults to `0.0.0.0` (all
    /// interfaces, upstream behavior). Set to a specific interface IP (e.g. the
    /// AP gateway `192.168.1.1`) to keep the API off other interfaces, or
    /// `127.0.0.1` to expose it only locally. An unparsable value falls back to
    /// `127.0.0.1` with a warning rather than widening exposure.
    pub bind_address: String,
    /// Explicit opt-in; raw QMDL/ZIP export also requires a loopback bind.
    pub allow_raw_downloads: bool,
    /// Separate explicit opt-in for downloads from the isolated TP-Link LAN
    /// at its default gateway. Every request is checked against its TCP
    /// endpoints and literal Host; never enable on a shared hotspot.
    pub allow_lan_raw_downloads: bool,
    /// Explicit opt-in for outbound, redacted notifications.
    pub allow_external_notifications: bool,
    /// Explicit opt-in for sensitive raw recording upload (off by default).
    pub allow_raw_uploads: bool,
    /// Rotate into a new recording at this compressed QMDL size (MiB).
    pub rotate_recording_mb: u64,
    /// Debug mode
    pub debug_mode: bool,
    /// Internal device name
    pub device: Device,
    /// UI level
    pub ui_level: UiLevel,
    /// Colorblind mode
    pub colorblind_mode: bool,
    /// Key input mode
    pub key_input_mode: KeyInputMode,
    /// ntfy.sh URL
    pub ntfy_url: Option<String>,
    /// Enrich ntfy notifications with Title/Priority/Tags headers derived from
    /// the notification type. When false, the POST body is sent plain (the
    /// historical behavior), which suits a generic webhook receiver.
    pub ntfy_headers: bool,
    /// Optional value for the `Authorization` header sent with each ntfy
    /// request, e.g. "Bearer tk_..." or "Basic <base64>". For a protected ntfy
    /// topic or a reverse-proxied endpoint. Secret: redacted from `GET
    /// /api/config` and preserved across a config write that omits it.
    pub ntfy_auth: Option<String>,
    /// Optional generic webhook URL. When set, each notification is also POSTed
    /// here as a JSON body (type, message, timestamp; no subscriber
    /// identifiers), independently of `ntfy_url`.
    pub webhook_url: Option<String>,
    /// Optional Gotify server base URL. When set, each notification is POSTed to
    /// `<gotify_url>/message` as Gotify JSON (title, message, priority).
    pub gotify_url: Option<String>,
    /// Gotify application token, sent as the `X-Gotify-Key` header. Secret:
    /// redacted from `GET /api/config` and preserved across a config write that
    /// omits it (dropped if `gotify_url` changes).
    pub gotify_token: Option<String>,
    /// Vector containing the types of enabled notifications
    pub enabled_notifications: Vec<NotificationType>,
    /// Whether Rayhunter should periodically check GitHub for new releases
    pub auto_check_updates: bool,
    /// How Rayhunter should handle its clock drifting from a known-good time source
    pub clock_sync_mode: ClockSyncMode,
    /// Vector containing the list of enabled analyzers
    pub analyzers: AnalyzerConfig,
    /// Which DIAG log codes the modem is subscribed to. `full` captures
    /// everything upstream does; `signalling` drops the high-volume
    /// physical-layer measurement/MAC logs and user IP traffic, which shrinks
    /// the QMDL and drops captured user IP traffic at the cost of the ML1
    /// measurement stream (no shipped analyzer uses it yet). Applied when the
    /// diag device is configured at daemon start, so a change takes effect on
    /// the next daemon restart.
    pub capture_profile: CaptureProfile,
    /// Effective no-SD policy, set only by the installer-created init script.
    #[serde(skip_deserializing)]
    pub internal_storage_guard: bool,
    /// Minimum disk space required to start a recording
    pub min_space_to_start_recording_mb: u64,
    /// Minimum disk space required to continue a recording
    pub min_space_to_continue_recording_mb: u64,
    /// Retention cap on the total size of completed recordings, in MB. When the
    /// completed-recording QMDL total exceeds this, the oldest *unflagged*
    /// recordings are deleted until it is back under. 0 disables the size cap.
    pub max_recording_store_size_mb: u64,
    /// Retention cap on completed-recording age, in days. Unflagged recordings
    /// older than this are deleted. 0 disables the age cap. Flagged recordings
    /// (an analyzer warned) and the current recording are never auto-deleted.
    pub max_recording_age_days: u64,
    /// GPS mode
    pub gps_mode: GpsMode,
    /// Fixed latitude used when gps_mode=1
    pub gps_fixed_latitude: Option<f64>,
    /// Fixed longitude used when gps_mode=1
    pub gps_fixed_longitude: Option<f64>,
    /// Wifi client SSID
    pub wifi_ssid: Option<String>,
    /// Wifi client password
    pub wifi_password: Option<String>,
    /// Wifi security type (wpa_psk or sae)
    pub wifi_security: Option<wifi_station::SecurityType>,
    /// Wifi client mode
    pub wifi_enabled: bool,
    /// Vector containing wifi client DNS servers
    pub dns_servers: Option<Vec<String>>,
    /// WebDAV upload configuration. The upload worker runs whenever `webdav.url` is non-empty.
    pub webdav: WebdavConfig,
    /// HTTP Basic Auth for the API and web UI. Authentication is enforced only
    /// when `api_auth.password` is set and non-empty; otherwise the API and web
    /// UI are unauthenticated (upstream default). Over plaintext LAN HTTP this
    /// guards against casual same-network clients, not a network attacker; the
    /// Wi-Fi key remains the primary boundary.
    pub api_auth: ApiAuthConfig,
}

/// Config keys (`/`-separated paths) whose values are secrets and must never
/// appear in a `Debug` rendering.
const SECRET_CONFIG_KEYS: &[&str] = &[
    "ntfy_auth",
    "webhook_url",
    "gotify_token",
    "wifi_password",
    "webdav/password",
    "api_auth/password",
];

/// Config keys holding URLs that can carry a credential (an ntfy topic, which
/// is itself the secret, an `?auth=` query, or `user:pass@` userinfo). `Debug`
/// shows only their origin (scheme, host and port).
const URL_CONFIG_KEYS: &[&str] = &["ntfy_url", "gotify_url", "webdav/url"];

/// `url` reduced to its origin, with `/<redacted>` appended when anything
/// (userinfo, path, query or fragment) was dropped. A value that does not
/// parse as a URL is redacted whole.
fn redact_url(url: &str) -> String {
    let Ok(parsed) = url::Url::parse(url) else {
        return "<redacted>".to_string();
    };
    let origin = parsed.origin();
    if !origin.is_tuple() {
        return "<redacted>".to_string();
    }
    let origin = origin.ascii_serialization();
    let trimmed = url.trim_end_matches('/');
    if trimmed.eq_ignore_ascii_case(&origin) {
        origin
    } else {
        format!("{origin}/<redacted>")
    }
}

impl std::fmt::Debug for Config {
    /// Renders the config as JSON with every key in `SECRET_CONFIG_KEYS`
    /// replaced by `"<redacted>"` and every key in `URL_CONFIG_KEYS` reduced to
    /// its origin. Going through serde means a newly added field is shown
    /// without touching this impl, while a secret field has to be listed
    /// explicitly.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Ok(mut value) = serde_json::to_value(self) else {
            return f.write_str("Config { <unrenderable> }");
        };
        for key in SECRET_CONFIG_KEYS {
            if let Some(field) = value.pointer_mut(&format!("/{key}"))
                && !field.is_null()
            {
                *field = serde_json::Value::String("<redacted>".to_string());
            }
        }
        for key in URL_CONFIG_KEYS {
            if let Some(field) = value.pointer_mut(&format!("/{key}"))
                && let Some(url) = field.as_str()
                && !url.is_empty()
            {
                *field = serde_json::Value::String(redact_url(url));
            }
        }
        write!(f, "Config {value}")
    }
}

/// Configuration for uploading finished QMDL recordings to a WebDAV server.
///
/// `Debug` is implemented by hand (like `ApiAuthConfig`'s) to redact the
/// password and reduce the URL to its origin, so a `{:?}` of `config.webdav`
/// on its own never prints the credential.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct WebdavConfig {
    /// WebDAV server base URL, e.g. "https://example.com/remote.php/files/untitaker/my-subfolder/"
    pub url: String,
    /// Optional username for HTTP Basic auth
    pub username: Option<String>,
    /// Optional password for HTTP Basic auth
    pub password: Option<String>,
    /// Timeout (in seconds) for each upload request
    pub upload_timeout_secs: u64,
    /// How often (in seconds) the worker scans for entries to upload
    pub poll_interval_secs: u64,
    /// Minimum age (in seconds) an entry must have before it becomes eligible for upload
    pub min_age_secs: i64,
    /// Delete the file locally after a successful upload
    pub delete_on_upload: bool,
}

/// HTTP Basic Auth credentials for the Rayhunter API and web UI.
///
/// `Debug` is implemented by hand to redact `password`; do not add it to the
/// derive, or a `{:?}` of `Config` (debug logs, error context, a panic) would
/// print the plaintext credential.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub struct ApiAuthConfig {
    /// Username for HTTP Basic Auth. Defaults to "admin". Not a secret. Must not
    /// contain ':' (RFC 7617 forbids it in the userid); a ':' makes every login
    /// fail, so the daemon warns at startup if one is configured.
    pub username: String,
    /// Password for HTTP Basic Auth. When `None` or empty/whitespace, the API
    /// and web UI are unauthenticated (upstream default). Secret: redacted from
    /// `GET /api/config`. Config-file-only -- never settable via `POST
    /// /api/config` (see `server::set_config`).
    pub password: Option<String>,
}

impl std::fmt::Debug for WebdavConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = if self.url.is_empty() {
            String::new()
        } else {
            redact_url(&self.url)
        };
        f.debug_struct("WebdavConfig")
            .field("url", &url)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("upload_timeout_secs", &self.upload_timeout_secs)
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("min_age_secs", &self.min_age_secs)
            .field("delete_on_upload", &self.delete_on_upload)
            .finish()
    }
}

impl std::fmt::Debug for ApiAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiAuthConfig")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Default for ApiAuthConfig {
    fn default() -> Self {
        ApiAuthConfig {
            username: "admin".to_string(),
            password: None,
        }
    }
}

impl ApiAuthConfig {
    /// Authentication is enforced only when a non-empty password is configured.
    /// A whitespace-only password is treated as unset (matches the config
    /// write's secret-clearing semantics), so it never silently enables auth
    /// with an unusable credential.
    pub fn is_enabled(&self) -> bool {
        self.effective_password().is_some()
    }

    /// The configured password, or `None` when it is unset, empty or
    /// whitespace-only. The single definition of "a password is configured",
    /// used both to decide whether auth is on and to check credentials.
    pub fn effective_password(&self) -> Option<&str> {
        self.password.as_deref().filter(|p| !p.trim().is_empty())
    }
}

impl Default for WebdavConfig {
    fn default() -> Self {
        WebdavConfig {
            url: String::new(),
            username: None,
            password: None,
            upload_timeout_secs: 300,
            poll_interval_secs: 3600,
            min_age_secs: 86400,
            delete_on_upload: false,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            qmdl_store_path: "/data/rayhunter/qmdl".to_string(),
            port: 8080,
            bind_address: "0.0.0.0".to_string(),
            allow_raw_downloads: false,
            allow_lan_raw_downloads: false,
            allow_external_notifications: false,
            allow_raw_uploads: false,
            rotate_recording_mb: 64,
            debug_mode: false,
            device: Device::Orbic,
            ui_level: UiLevel::Subtle,
            colorblind_mode: false,
            key_input_mode: KeyInputMode::Disabled,
            analyzers: AnalyzerConfig::default(),
            capture_profile: CaptureProfile::default(),
            internal_storage_guard: false,
            ntfy_url: None,
            ntfy_headers: false,
            ntfy_auth: None,
            webhook_url: None,
            gotify_url: None,
            gotify_token: None,
            enabled_notifications: vec![NotificationType::Warning, NotificationType::LowBattery],
            auto_check_updates: false,
            clock_sync_mode: ClockSyncMode::Prompt,
            min_space_to_start_recording_mb: 1,
            min_space_to_continue_recording_mb: 1,
            max_recording_store_size_mb: 256,
            max_recording_age_days: 7,
            gps_mode: GpsMode::Disabled,
            gps_fixed_latitude: None,
            gps_fixed_longitude: None,
            wifi_ssid: None,
            wifi_password: None,
            wifi_security: None,
            wifi_enabled: false,
            dns_servers: None,
            webdav: WebdavConfig::default(),
            api_auth: ApiAuthConfig::default(),
        }
    }
}

impl Config {
    pub fn raw_downloads_allowed(&self) -> bool {
        self.allow_raw_downloads
            && self
                .bind_address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }
    pub fn wifi_config(&self) -> wifi_station::WifiConfig {
        let (wpa_bin, hostapd_conf, ctrl_interface) = match self.device {
            Device::Tmobile | Device::Wingtech => (
                Some("/usr/sbin/wpa_supplicant".into()),
                Some("/data/configs/hostapd.conf".into()),
                None,
            ),
            Device::Uz801 => (
                Some("/system/bin/wpa_supplicant".into()),
                Some("/data/misc/wifi/hostapd.conf".into()),
                Some("/data/misc/wifi/sockets".into()),
            ),
            _ => (None, None, None),
        };
        wifi_station::WifiConfig {
            wifi_enabled: self.wifi_enabled,
            dns_servers: self.dns_servers.clone(),
            wifi_ssid: self.wifi_ssid.clone(),
            wifi_password: self.wifi_password.clone(),
            security_type: self.wifi_security,
            wpa_supplicant_bin: wpa_bin.or_else(|| resolve_bin("wpa_supplicant")),
            hostapd_conf,
            ctrl_interface,
            udhcpc_hook_path: Some("/data/rayhunter/udhcpc-hook.sh".into()),
            dhcp_lease_path: Some("/data/rayhunter/dhcp_lease".into()),
            wpa_conf_path: Some("/data/rayhunter/wpa_sta.conf".into()),
            iw_bin: resolve_bin("iw"),
            udhcpc_bin: resolve_bin("udhcpc"),
            crash_log_dir: Some("/data/rayhunter/crash-logs".into()),
            wakelock_name: Some("rayhunter".into()),
        }
    }
}

fn resolve_bin(name: &str) -> Option<String> {
    let local = format!("/data/rayhunter/bin/{name}");
    if std::path::Path::new(&local).exists() {
        return Some(local);
    }
    None
}

/// Best-effort tighten a secret-bearing file to owner-only (0600). Logs and
/// continues on failure (not owner, unusual filesystem); never fatal. (T-OR-087)
async fn tighten_secret_file<P: AsRef<std::path::Path>>(path: P) {
    use std::os::unix::fs::PermissionsExt;
    match tokio::fs::metadata(&path).await {
        Ok(meta) if meta.permissions().mode() & 0o077 != 0 => {
            if let Err(e) =
                tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).await
            {
                warn!("could not tighten config file permissions: {e}");
            } else {
                warn!("tightened config file permissions to 0600 (it held group/other access)");
            }
        }
        _ => {}
    }
}

/// A config parse error described without any of the document's content: a
/// fixed category chosen from the parser's message, plus the line and column.
/// No text from the parser's message is forwarded. `toml::de::Error`'s own
/// `Display` quotes the offending source line, its `Debug` carries the whole
/// document, and its message quotes offending values with escapes the parser
/// chooses (`\"`, `'`, backticks), any of which can hold a secret (a password,
/// a token, a webhook URL), so filtering the message is not safe.
fn describe_toml_error(e: &toml::de::Error, src: &str) -> String {
    let raw = e.message();
    let message = if raw.starts_with("invalid type") {
        "a value has the wrong type"
    } else if raw.starts_with("missing field") {
        "a required key is missing"
    } else if raw.starts_with("unknown field") {
        "unknown key"
    } else if raw.starts_with("duplicate key") {
        "duplicate key"
    } else if raw.starts_with("invalid value") || raw.starts_with("unknown variant") {
        "a value is not one of the accepted values"
    } else {
        "syntax error"
    };
    match e.span().and_then(|span| src.get(..span.start)) {
        Some(before) => {
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            format!("{message} (line {line}, column {column})")
        }
        None => message.to_string(),
    }
}

/// The no-SD init script activates this guard for new and legacy configs.
pub fn internal_storage_mode() -> bool {
    std::env::var("RAYHUNTER_INTERNAL_STORAGE").as_deref() == Ok("1")
}
pub fn apply_internal_storage_limits(config: &mut Config) {
    config.internal_storage_guard = true;
    config.device = Device::Tplink;
    config.qmdl_store_path = "/data/rayhunter/qmdl".into();
    // Permit the smaller signalling profile, otherwise constrain to measurements.
    if matches!(
        config.capture_profile,
        CaptureProfile::Full | CaptureProfile::Forensic
    ) {
        config.capture_profile = CaptureProfile::Measurements;
    }
    config.rotate_recording_mb = if config.rotate_recording_mb == 0 {
        4
    } else {
        config.rotate_recording_mb.min(4)
    };
    config.max_recording_store_size_mb = if config.max_recording_store_size_mb == 0 {
        24
    } else {
        config.max_recording_store_size_mb.min(24)
    };
    config.max_recording_age_days = if config.max_recording_age_days == 0 {
        2
    } else {
        config.max_recording_age_days.min(2)
    };
    config.min_space_to_continue_recording_mb = config.min_space_to_continue_recording_mb.max(16);
    config.min_space_to_start_recording_mb = config
        .min_space_to_start_recording_mb
        .max(24)
        .max(config.min_space_to_continue_recording_mb);
}
pub async fn parse_config<P>(path: P) -> Result<Config, RayhunterError>
where
    P: AsRef<std::path::Path>,
{
    let mut config = if let Ok(config_file) = tokio::fs::read_to_string(&path).await {
        // config.toml holds secrets (ntfy topic/auth, WebDAV password), so tighten
        // it to owner-only (0600) best-effort on load -- a config left
        // world-readable by an older installer does not keep leaking (T-OR-087).
        tighten_secret_file(&path).await;
        toml::from_str(&config_file).map_err(|e| {
            RayhunterError::ConfigFileParsingError(describe_toml_error(&e, &config_file))
        })?
    } else {
        warn!("unable to read config file, using default config");
        Config::default()
    };

    if let Some((ssid, security)) =
        wifi_station::read_network_from_wpa_conf("/data/rayhunter/wpa_sta.conf")
    {
        config.wifi_ssid = Some(ssid);
        config.wifi_security = Some(security);
    } else {
        config.wifi_ssid = None;
        config.wifi_security = None;
    }
    config.wifi_password = None;
    if internal_storage_mode() {
        apply_internal_storage_limits(&mut config);
    }

    Ok(config)
}

pub struct Args {
    pub config_path: String,
}

pub fn parse_args() -> Args {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        println!("Usage: {} /path/to/config/file", args[0]);
        std::process::exit(1);
    }
    Args {
        config_path: args[1].clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayhunter::diag_device::{LOG_CODES_FOR_RAW_PACKET_LOGGING, LOG_CODES_SIGNALLING_ONLY};
    use std::collections::HashSet;

    #[test]
    fn legacy_config_does_not_opt_into_external_transmission_or_experimental_detectors() {
        let cfg: Config = toml::from_str("ntfy_url = \"https://example.invalid/topic\"\n").unwrap();
        assert!(!cfg.allow_external_notifications);
        assert!(!cfg.allow_raw_uploads);
        assert!(!cfg.raw_downloads_allowed());
        assert!(!cfg.allow_lan_raw_downloads);
        assert!(!cfg.auto_check_updates);
        assert!(!cfg.analyzers.lpp_location_request && !cfg.analyzers.lpp_location_tracking);
        assert_eq!(
            (
                cfg.rotate_recording_mb,
                cfg.max_recording_store_size_mb,
                cfg.max_recording_age_days
            ),
            (64, 256, 7)
        );
    }
    #[test]
    fn no_sd_guard_clamps_defaults_and_disabled_caps() {
        let mut c = Config::default();
        c.rotate_recording_mb = 0;
        c.max_recording_store_size_mb = 0;
        c.max_recording_age_days = 0;
        c.capture_profile = CaptureProfile::Forensic;
        apply_internal_storage_limits(&mut c);
        assert_eq!(c.capture_profile, CaptureProfile::Measurements);
        assert_eq!(
            (
                c.rotate_recording_mb,
                c.max_recording_store_size_mb,
                c.max_recording_age_days
            ),
            (4, 24, 2)
        );
        assert_eq!(
            (
                c.min_space_to_start_recording_mb,
                c.min_space_to_continue_recording_mb
            ),
            (24, 16)
        );
        c.capture_profile = CaptureProfile::Signalling;
        c.rotate_recording_mb = 2;
        apply_internal_storage_limits(&mut c);
        assert_eq!(c.capture_profile, CaptureProfile::Signalling);
        assert_eq!(c.rotate_recording_mb, 2);
    }
    #[test]
    fn capture_profile_defaults_to_full() {
        assert_eq!(CaptureProfile::default(), CaptureProfile::Full);
        assert_eq!(Config::default().capture_profile, CaptureProfile::Full);
    }

    #[test]
    fn targeted_profiles_have_expected_codes() {
        let full: HashSet<_> = CaptureProfile::Full.log_codes().iter().copied().collect();
        let forensic: HashSet<_> = CaptureProfile::Forensic
            .log_codes()
            .iter()
            .copied()
            .collect();
        let measurements: HashSet<_> = CaptureProfile::Measurements
            .log_codes()
            .iter()
            .copied()
            .collect();
        let sig: HashSet<_> = CaptureProfile::Signalling
            .log_codes()
            .iter()
            .copied()
            .collect();
        assert_eq!(
            forensic.difference(&full).copied().collect::<HashSet<_>>(),
            [0xb0ea, 0xb0eb, 0xb0c1, 0xb0c2, 0xb061, 0xb167, 0xb168]
                .into_iter()
                .collect()
        );
        assert!(full.is_subset(&forensic));
        assert!(sig.is_subset(&measurements));
        assert!(measurements.is_subset(&forensic));
        assert_eq!(
            measurements
                .difference(&sig)
                .copied()
                .collect::<HashSet<_>>(),
            [0xb17f, 0xb180, 0xb062, 0xb0ea, 0xb0eb]
                .into_iter()
                .collect()
        );
        for code in [0x11eb, 0xb063, 0xb064, 0xb114] {
            assert!(!measurements.contains(&code));
        }
    }
    #[test]
    fn full_profile_is_the_upstream_set() {
        assert_eq!(
            CaptureProfile::Full.log_codes(),
            &LOG_CODES_FOR_RAW_PACKET_LOGGING
        );
    }

    #[test]
    fn signalling_is_a_strict_subset_that_drops_the_phy_firehose() {
        let full: HashSet<u32> = LOG_CODES_FOR_RAW_PACKET_LOGGING.iter().copied().collect();
        let sig: HashSet<u32> = LOG_CODES_SIGNALLING_ONLY.iter().copied().collect();
        assert!(sig.is_subset(&full), "signalling must be a subset of full");
        assert!(sig.len() < full.len(), "signalling must drop something");
        // The high-volume physical-layer logs and user IP traffic are gone.
        for dropped in [0xb17f, 0xb180, 0xb062, 0xb063, 0xb064, 0xb114, 0x11eb] {
            assert!(!sig.contains(&dropped), "signalling must drop {dropped:#x}");
        }
        // All the signalling the analyzers read is retained: RRC + NAS, plus
        // the 2G/3G/NR L3 codes.
        for kept in [
            0xb0c0, 0xb0e2, 0xb0e3, 0xb0ec, 0xb0ed, // LTE RRC + NAS
            0x5226, 0x512f, 0x412f, 0x713a, 0xb821, // GPRS/GSM/WCDMA/UMTS-NAS/NR RRC
        ] {
            assert!(sig.contains(&kept), "signalling must keep {kept:#x}");
        }
    }

    #[test]
    fn capture_profile_round_trips_through_toml_snake_case() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Holder {
            capture_profile: CaptureProfile,
        }
        let parsed: Holder = toml::from_str("capture_profile = \"signalling\"\n").unwrap();
        assert_eq!(parsed.capture_profile, CaptureProfile::Signalling);
        // The American single-l spelling is accepted as an alias.
        let aliased: Holder = toml::from_str("capture_profile = \"signaling\"\n").unwrap();
        assert_eq!(aliased.capture_profile, CaptureProfile::Signalling);
        assert_eq!(
            toml::to_string(&Holder {
                capture_profile: CaptureProfile::Full
            })
            .unwrap(),
            "capture_profile = \"full\"\n"
        );
    }

    #[test]
    fn bind_address_defaults_and_is_backwards_compatible() {
        assert_eq!(Config::default().bind_address, "0.0.0.0");
        // An existing config.toml predates the key; serde(default) must apply it.
        let cfg: Config = toml::from_str("port = 8080\ndevice = \"orbic\"\n").unwrap();
        assert_eq!(cfg.bind_address, "0.0.0.0");
        // A restricted address round-trips.
        let cfg: Config = toml::from_str("bind_address = \"127.0.0.1\"\n").unwrap();
        assert_eq!(cfg.bind_address, "127.0.0.1");
    }

    #[test]
    fn api_auth_defaults_disabled_and_is_backwards_compatible() {
        // Default: username "admin", no password, so auth is OFF (upstream
        // behavior). An existing config.toml predates the [api_auth] section;
        // serde(default) must apply it rather than fail to parse.
        let def = Config::default();
        assert_eq!(def.api_auth.username, "admin");
        assert!(def.api_auth.password.is_none());
        assert!(!def.api_auth.is_enabled());

        let cfg: Config = toml::from_str("port = 8080\ndevice = \"orbic\"\n").unwrap();
        assert!(!cfg.api_auth.is_enabled());
    }

    #[test]
    fn api_auth_enables_only_with_nonempty_password() {
        // A set, non-empty password turns auth on and round-trips.
        let cfg: Config =
            toml::from_str("[api_auth]\nusername = \"alice\"\npassword = \"s3cret\"\n").unwrap();
        assert_eq!(cfg.api_auth.username, "alice");
        assert!(cfg.api_auth.is_enabled());

        // An empty or whitespace-only password is treated as unset, so it never
        // silently enables auth with an unusable credential (fail-safe: the API
        // stays open and loudly warned rather than locking everyone out).
        let cfg: Config = toml::from_str("[api_auth]\npassword = \"\"\n").unwrap();
        assert!(!cfg.api_auth.is_enabled());
        let cfg: Config = toml::from_str("[api_auth]\npassword = \"   \"\n").unwrap();
        assert!(!cfg.api_auth.is_enabled());
    }

    #[test]
    fn api_auth_debug_redacts_password() {
        // A {:?} of the config (debug logs, panics, error context) must never
        // print the plaintext password.
        let cfg = ApiAuthConfig {
            username: "admin".to_string(),
            password: Some("super-secret-pw".to_string()),
        };
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-pw"),
            "ApiAuthConfig Debug leaked the password: {dbg}"
        );
        assert!(dbg.contains("redacted"));
        // The whole Config must stay clean too, since it embeds ApiAuthConfig.
        let full = Config {
            api_auth: cfg,
            ..Config::default()
        };
        assert!(!format!("{full:?}").contains("super-secret-pw"));
    }

    #[test]
    fn webdav_debug_redacts_password_and_url_path() {
        // `config.webdav` can be formatted on its own (not only through
        // Config's redacting Debug); neither the password nor URL userinfo or
        // path may appear.
        let cfg = WebdavConfig {
            url: "https://user:urlpw@dav.example/remote.php/files/secretdir/".to_string(),
            username: Some("alice".to_string()),
            password: Some("webdav-secret-pw".to_string()),
            ..WebdavConfig::default()
        };
        let dbg = format!("{cfg:?}");
        for leak in ["webdav-secret-pw", "urlpw", "secretdir"] {
            assert!(
                !dbg.contains(leak),
                "WebdavConfig Debug leaked {leak}: {dbg}"
            );
        }
        assert!(dbg.contains("https://dav.example"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        // An unset password stays visibly unset.
        assert!(format!("{:?}", WebdavConfig::default()).contains("password: None"));
    }

    #[tokio::test]
    async fn config_parse_errors_never_echo_the_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let cases = [
            // A syntax error on the secret's own line.
            "port = 8080\n[api_auth]\npassword = \"hunter2-sekrit\" trailing junk\n",
            // A type error whose message would quote the offending value.
            "port = 8080\nntfy_auth = 12345678\n[api_auth]\npassword = \"hunter2-sekrit\"\n",
            "port = \"hunter2-sekrit\"\n",
        ];
        for doc in cases {
            std::fs::write(&path, doc).unwrap();
            let err = parse_config(&path).await.expect_err(doc);
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("hunter2-sekrit"), "{rendered}");
                assert!(!rendered.contains("12345678"), "{rendered}");
                assert!(rendered.contains("line "), "no location: {rendered}");
            }
        }
    }

    /// Every serialized `Config` key, as a `/`-separated path, classified as
    /// secret or not. `Debug` redacts only what `SECRET_CONFIG_KEYS` lists, so a
    /// new field fails `config_keys_are_all_classified` until it is added here
    /// (and, if it is a secret, to `SECRET_CONFIG_KEYS`).
    const NON_SECRET_CONFIG_KEYS: &[&str] = &[
        "qmdl_store_path",
        "allow_external_notifications",
        "allow_raw_downloads",
        "allow_lan_raw_downloads",
        "allow_raw_uploads",
        "rotate_recording_mb",
        "port",
        "bind_address",
        "debug_mode",
        "device",
        "ui_level",
        "colorblind_mode",
        "key_input_mode",
        "ntfy_url",
        "ntfy_headers",
        "gotify_url",
        "enabled_notifications",
        "auto_check_updates",
        "clock_sync_mode",
        "analyzers",
        "capture_profile",
        "internal_storage_guard",
        "min_space_to_start_recording_mb",
        "min_space_to_continue_recording_mb",
        "max_recording_store_size_mb",
        "max_recording_age_days",
        "gps_mode",
        "gps_fixed_latitude",
        "gps_fixed_longitude",
        "wifi_ssid",
        "wifi_security",
        "wifi_enabled",
        "dns_servers",
        "webdav",
        "webdav/url",
        "webdav/username",
        "webdav/upload_timeout_secs",
        "webdav/poll_interval_secs",
        "webdav/min_age_secs",
        "webdav/delete_on_upload",
        "api_auth",
        "api_auth/username",
    ];

    /// Subtrees whose leaves are all booleans (analyzer on/off switches), so
    /// they cannot hold a secret; the test checks that instead of listing them.
    const BOOLEAN_CONFIG_SUBTREES: &[&str] = &["analyzers"];

    fn collect_config_keys(prefix: &str, value: &serde_json::Value, out: &mut Vec<String>) {
        let serde_json::Value::Object(map) = value else {
            return;
        };
        for (key, child) in map {
            let path = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}/{key}")
            };
            out.push(path.clone());
            if BOOLEAN_CONFIG_SUBTREES.contains(&path.as_str()) {
                let serde_json::Value::Object(leaves) = child else {
                    panic!("{path} is not an object");
                };
                for (leaf, v) in leaves {
                    if leaf == "nas_reject_cause_severity" {
                        let map = v.as_object().expect("cause severity map");
                        assert!(map.iter().all(|(k, v)| v.as_str().is_some_and(|s| {
                            rayhunter::analysis::nas_reject::override_entry(k, s).is_ok()
                        })));
                    } else {
                        assert!(v.is_boolean(), "{path}/{leaf} is not a boolean: {v}");
                    }
                }
                continue;
            }
            collect_config_keys(&path, child, out);
        }
    }

    #[test]
    fn config_keys_are_all_classified() {
        let value = serde_json::to_value(Config::default()).unwrap();
        let mut actual = Vec::new();
        collect_config_keys("", &value, &mut actual);
        let actual: HashSet<&str> = actual.iter().map(String::as_str).collect();
        let secret: HashSet<&str> = SECRET_CONFIG_KEYS.iter().copied().collect();
        let non_secret: HashSet<&str> = NON_SECRET_CONFIG_KEYS.iter().copied().collect();
        assert!(
            secret.is_disjoint(&non_secret),
            "a key is classified both ways: {:?}",
            secret.intersection(&non_secret).collect::<Vec<_>>()
        );
        let classified: HashSet<&str> = secret.union(&non_secret).copied().collect();
        let mut unclassified: Vec<_> = actual.difference(&classified).collect();
        unclassified.sort();
        assert!(
            unclassified.is_empty(),
            "classify these Config keys in NON_SECRET_CONFIG_KEYS or SECRET_CONFIG_KEYS: \
             {unclassified:?}"
        );
        let mut stale: Vec<_> = classified.difference(&actual).collect();
        stale.sort();
        assert!(
            stale.is_empty(),
            "classified keys Config no longer has: {stale:?}"
        );
        // URL keys are shown reduced to their origin, so they must be keys too.
        for key in URL_CONFIG_KEYS {
            assert!(
                actual.contains(key),
                "URL_CONFIG_KEYS names a missing key {key}"
            );
        }
    }

    #[test]
    fn config_debug_redacts_every_secret() {
        let mut cfg = Config {
            ntfy_url: Some("https://ntfy.example/topic".to_string()),
            ntfy_auth: Some("Bearer sekrit-ntfy".to_string()),
            webhook_url: Some("https://hook.example/sekrit-hook".to_string()),
            gotify_url: Some("https://gotify.example".to_string()),
            gotify_token: Some("sekrit-gotify".to_string()),
            wifi_password: Some("sekrit-wifi".to_string()),
            ..Config::default()
        };
        cfg.webdav.password = Some("sekrit-webdav".to_string());
        cfg.api_auth.password = Some("sekrit-api".to_string());
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("sekrit"),
            "Config Debug leaked a secret: {dbg}"
        );
        // Non-secret fields are still shown.
        // The ntfy topic is the subscription secret: only the origin shows.
        assert!(!dbg.contains("topic"), "{dbg}");
        assert!(dbg.contains("https://ntfy.example/<redacted>"), "{dbg}");
        assert!(dbg.contains("https://gotify.example"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        // An unset secret stays null rather than suggesting one is configured.
        let dbg = format!("{:?}", Config::default());
        assert!(dbg.contains("\"gotify_token\":null"), "{dbg}");
    }

    #[test]
    fn redact_url_keeps_only_the_origin() {
        assert_eq!(redact_url("https://ntfy.sh"), "https://ntfy.sh");
        assert_eq!(redact_url("https://ntfy.sh/"), "https://ntfy.sh");
        assert_eq!(
            redact_url("https://ntfy.sh/mytopic?auth=c2VrcmV0"),
            "https://ntfy.sh/<redacted>"
        );
        assert_eq!(
            redact_url("https://user:sekrit@ntfy.example:8443"),
            "https://ntfy.example:8443/<redacted>"
        );
        assert_eq!(
            redact_url("https://ntfy.sh#sekrit"),
            "https://ntfy.sh/<redacted>"
        );
        assert_eq!(redact_url("not a url sekrit"), "<redacted>");
        let cfg = Config {
            ntfy_url: Some("https://ntfy.sh/topic?auth=sekrit".to_string()),
            ..Config::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("sekrit"), "{dbg}");
        assert!(
            dbg.contains("\"ntfy_url\":\"https://ntfy.sh/<redacted>\""),
            "{dbg}"
        );
    }

    #[tokio::test]
    async fn config_parse_errors_never_echo_quoted_or_escaped_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        // Each secret holds the delimiters a message filter could trip on: an
        // escaped double quote, a backslash, a single quote and backticks.
        let cases = [
            // Type error: the parser quotes the string value in its message.
            "port = \"a\\\"SUPERSECRET\\\\x'y`z`\"\n",
            // Literal string with a double quote inside, wrong type.
            "port = 'a\"SUPERSECRET`'\n",
            // A bare key holding the delimiters: a syntax error at the key.
            "SUPERSECRET`\\\"' = 1\n",
            // Invalid enum value carrying a secret.
            "capture_profile = \"SUPERSECRET\\\"`'\"\n",
            // Syntax error on the secret's line.
            "port = 8080\nntfy_auth = \"SUPERSECRET\\\" \n",
        ];
        for doc in cases {
            std::fs::write(&path, doc).unwrap();
            let err = parse_config(&path).await.expect_err(doc);
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("SUPERSECRET"), "{rendered}");
                assert!(
                    rendered.contains("line 1") || rendered.contains("line 2"),
                    "{rendered}"
                );
                assert!(rendered.contains("column "), "{rendered}");
            }
        }
    }

    #[test]
    fn config_without_capture_profile_loads_and_defaults_to_full() {
        // Backwards compatibility: an existing on-device config.toml predates
        // this key. Config has #[serde(default)], so the omitted field must
        // fall back to Full rather than failing to parse (which would stop the
        // daemon from starting after an upgrade).
        let cfg: Config = toml::from_str("port = 8080\ndevice = \"orbic\"\n").unwrap();
        assert_eq!(cfg.capture_profile, CaptureProfile::Full);
    }
}
