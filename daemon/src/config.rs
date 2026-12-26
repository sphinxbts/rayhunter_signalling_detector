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
}

impl CaptureProfile {
    /// The DIAG log codes this profile subscribes the modem to.
    pub fn log_codes(self) -> &'static [u32] {
        match self {
            CaptureProfile::Full => &rayhunter::diag_device::LOG_CODES_FOR_RAW_PACKET_LOGGING,
            CaptureProfile::Signalling => &rayhunter::diag_device::LOG_CODES_SIGNALLING_ONLY,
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
#[derive(Debug, Clone, Deserialize, Serialize)]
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
    /// `0.0.0.0` with a warning rather than failing to start.
    pub bind_address: String,
    /// Explicit opt-in; raw QMDL/ZIP export also requires a loopback bind.
    pub allow_raw_downloads: bool,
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
}

/// Configuration for uploading finished QMDL recordings to a WebDAV server.
#[derive(Debug, Clone, Deserialize, Serialize)]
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

pub async fn parse_config<P>(path: P) -> Result<Config, RayhunterError>
where
    P: AsRef<std::path::Path>,
{
    let mut config = if let Ok(config_file) = tokio::fs::read_to_string(&path).await {
        // config.toml holds secrets (ntfy topic/auth, WebDAV password), so tighten
        // it to owner-only (0600) best-effort on load -- a config left
        // world-readable by an older installer does not keep leaking (T-OR-087).
        tighten_secret_file(&path).await;
        toml::from_str(&config_file).map_err(RayhunterError::ConfigFileParsingError)?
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
    fn capture_profile_defaults_to_full() {
        assert_eq!(CaptureProfile::default(), CaptureProfile::Full);
        assert_eq!(Config::default().capture_profile, CaptureProfile::Full);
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
    fn config_without_capture_profile_loads_and_defaults_to_full() {
        // Backwards compatibility: an existing on-device config.toml predates
        // this key. Config has #[serde(default)], so the omitted field must
        // fall back to Full rather than failing to parse (which would stop the
        // daemon from starting after an upgrade).
        let cfg: Config = toml::from_str("port = 8080\ndevice = \"orbic\"\n").unwrap();
        assert_eq!(cfg.capture_profile, CaptureProfile::Full);
    }
}
