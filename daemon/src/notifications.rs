use std::{
    cmp::min,
    collections::HashMap,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use log::error;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc::{self, error::TryRecvError};
use tokio_util::task::TaskTracker;

pub const DEFAULT_NOTIFICATION_TIMEOUT: u64 = 10; //seconds

#[derive(Error, Debug)]
pub enum NotificationError {
    #[error("HTTP request failed: {0}")]
    RequestFailed(#[from] reqwest::Error),
    #[error("Server returned error status: {0}")]
    HttpError(reqwest::StatusCode),
    // Names the header, never its value (the value may be a credential).
    #[error("notification header {0} has an invalid value")]
    InvalidHeader(String),
}

/// Enum of valid notification types
#[derive(Hash, Eq, PartialEq, Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "apidocs", derive(utoipa::ToSchema))]
pub enum NotificationType {
    Warning,
    LowBattery,
    Update,
}

pub struct Notification {
    notification_type: NotificationType,
    message: String,
    debounce: Option<Duration>,
}

impl Notification {
    pub fn new(
        notification_type: NotificationType,
        message: String,
        debounce: Option<Duration>,
    ) -> Self {
        Notification {
            notification_type,
            message,
            debounce,
        }
    }
}

/// Outbound payloads accept only a closed set of messages, never raw
/// analyzer text, user-provided values, identifiers, coordinates or secrets.
fn redacted_message(kind: &NotificationType, message: &str) -> &'static str {
    match kind {
        NotificationType::Warning => match message {
            "Rayhunter has detected a Low severity event" => {
                "Rayhunter has detected a Low severity event"
            }
            "Rayhunter has detected a Medium severity event" => {
                "Rayhunter has detected a Medium severity event"
            }
            "Rayhunter has detected a High severity event" => {
                "Rayhunter has detected a High severity event"
            }
            _ => "Rayhunter warning; review locally",
        },
        NotificationType::LowBattery => "Rayhunter low battery; review locally",
        NotificationType::Update => "Rayhunter update available; review locally",
    }
}

struct NotificationStatus {
    message: String,
    /// When the pending message was received (so a webhook payload reports the
    /// detection time, not the retry time after a backhaul outage).
    event_time: DateTime<Utc>,
    needs_sending: bool,
    last_sent: Option<Instant>,
    last_attempt: Option<Instant>,
    failed_since_last_success: u32,
}

/// A notification delivery destination. Each sink retries independently.
#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
enum SinkKind {
    /// ntfy (or an ntfy-compatible endpoint): plain-text body, optional
    /// Title/Priority/Tags and Authorization headers.
    Ntfy,
    /// Generic webhook: a JSON body, no identifiers.
    Webhook,
    /// Gotify: JSON {title, message, priority} to `<url>/message` with an
    /// `X-Gotify-Key` application-token header.
    Gotify,
}

pub struct NotificationService {
    url: Option<String>,
    webhook_url: Option<String>,
    gotify_url: Option<String>,
    timeout: u64,
    tx: mpsc::Sender<Notification>,
    rx: mpsc::Receiver<Notification>,
}

impl NotificationService {
    pub fn new(
        url: Option<String>,
        webhook_url: Option<String>,
        gotify_url: Option<String>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(10);
        Self {
            url,
            webhook_url,
            gotify_url,
            timeout: DEFAULT_NOTIFICATION_TIMEOUT,
            tx,
            rx,
        }
    }

    pub fn new_handler(&self) -> mpsc::Sender<Notification> {
        self.tx.clone()
    }
}

/// JSON payload for the generic webhook sink. Deliberately carries no
/// subscriber identifiers (IMSI/IMEI/GUTI) -- only the event type, the
/// human-readable message (the same text ntfy receives) and a timestamp.
pub(crate) fn webhook_body(
    notification_type: &NotificationType,
    message: &str,
    event_time: DateTime<Utc>,
) -> String {
    let type_str = match notification_type {
        NotificationType::Warning => "Warning",
        NotificationType::LowBattery => "LowBattery",
        NotificationType::Update => "Update",
    };
    serde_json::json!({
        "source": "rayhunter",
        "type": type_str,
        "message": message,
        "timestamp": event_time.to_rfc3339(),
    })
    .to_string()
}

/// The base of a Gotify URL: everything before any query/fragment, with
/// surrounding whitespace and a trailing slash trimmed (so a blank or
/// slash-/query-only value normalizes to `""`). The Gotify token belongs in
/// `gotify_token` (sent as `X-Gotify-Key`, redacted from `GET /api/config`),
/// never in the URL.
pub(crate) fn gotify_base_url(url: &str) -> String {
    url.split(['?', '#'])
        .next()
        .unwrap_or(url)
        // Trim trailing slashes AND whitespace together (so "/  /" and
        // "https://g /" both collapse correctly), then any leading whitespace.
        .trim_end_matches(|c: char| c == '/' || c.is_whitespace())
        .trim_start()
        .to_string()
}

/// The Gotify `/message` endpoint for a configured base URL. Any query/fragment
/// is dropped from what is sent; `get_config` applies the same stripping to the
/// stored `gotify_url` it returns, so a `?token=...` wrongly placed in the URL
/// is neither sent to a redirect target nor echoed by the config API.
pub(crate) fn gotify_message_url(base_url: &str) -> String {
    format!("{}/message", gotify_base_url(base_url))
}

/// Gotify message payload (title, message, priority 0-10) for a notification
/// type. See <https://gotify.net/api-docs#/message/createMessage>.
pub(crate) fn gotify_body(notification_type: &NotificationType, message: &str) -> String {
    let (title, priority) = match notification_type {
        NotificationType::Warning => ("Rayhunter alert", 8),
        NotificationType::LowBattery => ("Rayhunter: low battery", 5),
        NotificationType::Update => ("Rayhunter: update available", 2),
    };
    serde_json::json!({ "title": title, "message": message, "priority": priority }).to_string()
}

/// ntfy presentation headers (Title, Priority, Tags) derived from a
/// notification type, so an ntfy client renders a titled, prioritized,
/// tagged notification instead of a bare line. A generic webhook receiver
/// ignores unknown headers, so this stays harmless off ntfy.
/// See <https://docs.ntfy.sh/publish/>.
pub(crate) fn ntfy_headers_for(
    notification_type: &NotificationType,
) -> [(&'static str, &'static str); 3] {
    let (title, priority, tags) = match notification_type {
        NotificationType::Warning => ("Rayhunter alert", "high", "rotating_light,warning"),
        NotificationType::LowBattery => ("Rayhunter: low battery", "default", "battery,warning"),
        NotificationType::Update => ("Rayhunter: update available", "low", "arrow_up"),
    };
    [("Title", title), ("Priority", priority), ("Tags", tags)]
}

/// The HTTP client every notification sender must use. It NEVER follows
/// redirects: reqwest strips `Authorization` on a cross-origin 30x but not a
/// custom credential header like `X-Gotify-Key`, so following a redirect could
/// leak the token to a redirect target. Notification callers build the client
/// here (not [`crate::http_client::client`]) so the no-redirect policy lives in
/// one place rather than being re-specified (or forgotten) at each call site.
pub(crate) fn redirect_safe_client() -> reqwest::Result<reqwest::Client> {
    crate::http_client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// Sends a notification message to the specified URL, applying each of
/// `headers` as an HTTP header (empty for a plain POST, the historical
/// behavior).
pub async fn send_notification(
    http_client: &reqwest::Client,
    url: &str,
    message: String,
    timeout: u64,
    headers: &[(&str, &str)],
) -> Result<(), NotificationError> {
    let mut request = http_client
        .post(url)
        .body(message)
        .timeout(Duration::from_secs(timeout));
    for (name, value) in headers {
        // Fail closed: a value with invalid header bytes (e.g. a stray newline in
        // a credential) must NOT be silently dropped and the request sent anyway
        // (that would downgrade an authenticated POST to an unauthenticated one).
        // Error out, naming the header but never its value.
        let mut hv = reqwest::header::HeaderValue::from_str(value)
            .map_err(|_| NotificationError::InvalidHeader(name.to_string()))?;
        // Mark credential headers sensitive so reqwest keeps them out of any
        // internal logging/propagation.
        if name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("x-gotify-key") {
            hv.set_sensitive(true);
        }
        request = request.header(*name, hv);
    }
    // Strip the URL from any transport error: the destination (e.g. a private
    // ntfy topic) is a secret and must not reach the daemon log.
    let response = request
        .send()
        .await
        .map_err(|e| NotificationError::RequestFailed(e.without_url()))?;

    if response.status().is_success() {
        Ok(())
    } else {
        Err(NotificationError::HttpError(response.status()))
    }
}

pub fn run_notification_worker(
    task_tracker: &TaskTracker,
    mut notification_service: NotificationService,
    enabled_notifications: Vec<NotificationType>,
    ntfy_headers: bool,
    ntfy_auth: Option<String>,
    gotify_token: Option<String>,
) {
    task_tracker.spawn(async move {
        // Collect the configured sinks (ntfy, a generic webhook and/or Gotify).
        let mut sink_urls: HashMap<SinkKind, String> = HashMap::new();
        if let Some(url) = notification_service.url.take()
            && !url.trim().is_empty()
        {
            sink_urls.insert(SinkKind::Ntfy, url);
        }
        if let Some(url) = notification_service.webhook_url.take()
            && !url.trim().is_empty()
        {
            sink_urls.insert(SinkKind::Webhook, url);
        }
        if let Some(url) = notification_service.gotify_url.take()
            && !gotify_base_url(&url).is_empty()
        {
            sink_urls.insert(SinkKind::Gotify, url);
        }

        // With no destination configured, drain and discard notifications.
        if sink_urls.is_empty() {
            while notification_service.rx.recv().await.is_some() {}
            return;
        }

        let http_client = match redirect_safe_client() {
            Ok(client) => client,
            Err(err) => {
                error!("failed to create notification HTTP client: {err}");
                return;
            }
        };

        // Delivery state per (notification type, sink): each sink debounces and
        // retries independently.
        let mut statuses: HashMap<(NotificationType, SinkKind), NotificationStatus> =
            HashMap::new();

        loop {
            // Get any notifications since the last time we checked.
            loop {
                match notification_service.rx.try_recv() {
                    Ok(notification) => {
                        if !enabled_notifications.contains(&notification.notification_type) {
                            continue;
                        }
                        let event_time = Utc::now();
                        for sink in sink_urls.keys().copied() {
                            let status = statuses
                                .entry((notification.notification_type.clone(), sink))
                                .or_insert_with(|| NotificationStatus {
                                    message: String::new(),
                                    event_time,
                                    needs_sending: true,
                                    last_sent: None,
                                    last_attempt: None,
                                    failed_since_last_success: 0,
                                });
                            // Ignore if we're in the debounce period.
                            if let Some(debounce) = notification.debounce
                                && let Some(last_sent) = status.last_sent
                                && last_sent.elapsed() < debounce
                            {
                                continue;
                            }
                            status.message = redacted_message(
                                &notification.notification_type,
                                &notification.message,
                            )
                            .to_string();
                            status.event_time = event_time;
                            status.needs_sending = true;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }

            // Build the set of sends that are due (owning everything needed), so
            // the send itself holds no borrow of `statuses`.
            struct PendingSend {
                key: (NotificationType, SinkKind),
                url: String,
                body: String,
                headers: Vec<(&'static str, String)>,
            }
            let mut pending: Vec<PendingSend> = Vec::new();
            for ((notification_type, sink), status) in statuses.iter() {
                if !status.needs_sending {
                    continue;
                }

                // Backoff retries, up to a maximum of 256 seconds.
                if let Some(last_attempt) = status.last_attempt {
                    let min_wait_time =
                        Duration::from_secs(2u64.pow(min(status.failed_since_last_success, 8)));
                    if last_attempt.elapsed() < min_wait_time {
                        continue;
                    }
                }

                let Some(base_url) = sink_urls.get(sink) else {
                    continue;
                };
                let mut headers: Vec<(&'static str, String)> = Vec::new();
                let (url, body) = match sink {
                    SinkKind::Ntfy => {
                        if let Some(auth) = &ntfy_auth
                            && !auth.trim().is_empty()
                        {
                            headers.push(("Authorization", auth.clone()));
                        }
                        if ntfy_headers {
                            for (name, value) in ntfy_headers_for(notification_type) {
                                headers.push((name, value.to_string()));
                            }
                        }
                        (base_url.clone(), status.message.clone())
                    }
                    SinkKind::Webhook => {
                        headers.push(("Content-Type", "application/json".to_string()));
                        (
                            base_url.clone(),
                            webhook_body(notification_type, &status.message, status.event_time),
                        )
                    }
                    SinkKind::Gotify => {
                        headers.push(("Content-Type", "application/json".to_string()));
                        if let Some(token) = &gotify_token
                            && !token.trim().is_empty()
                        {
                            headers.push(("X-Gotify-Key", token.clone()));
                        }
                        (
                            gotify_message_url(base_url),
                            gotify_body(notification_type, &status.message),
                        )
                    }
                };
                pending.push(PendingSend {
                    key: (notification_type.clone(), *sink),
                    url,
                    body,
                    headers,
                });
            }

            // Send all due notifications concurrently, so a slow or hung sink
            // cannot delay delivery to the healthy ones WITHIN a tick (head-of-
            // line blocking). A cross-tick delay remains: the loop waits here for
            // the slowest send (bounded by `timeout`) before reading new
            // notifications. Fully decoupling send from receive needs detached
            // tasks with a shared status map -- deferred (the timeout bounds it).
            let timeout = notification_service.timeout;
            let mut set = tokio::task::JoinSet::new();
            for p in pending {
                let client = http_client.clone();
                set.spawn(async move {
                    let PendingSend {
                        key,
                        url,
                        body,
                        headers,
                    } = p;
                    let header_refs: Vec<(&str, &str)> =
                        headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
                    let result =
                        send_notification(&client, &url, body, timeout, &header_refs).await;
                    (key, result)
                });
            }
            while let Some(joined) = set.join_next().await {
                let (key, result) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        error!("notification send task failed to join: {e}");
                        continue;
                    }
                };
                let Some(status) = statuses.get_mut(&key) else {
                    continue;
                };
                match result {
                    Ok(()) => {
                        status.last_sent = Some(Instant::now());
                        status.failed_since_last_success = 0;
                        status.needs_sending = false;
                    }
                    Err(e) => {
                        error!("Failed to send {:?} notification: {e}", key.1);
                        status.failed_since_last_success += 1;
                        status.last_attempt = Some(Instant::now());
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, body::Bytes, extract::State, routing::post};
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[derive(Clone)]
    struct TestServerState {
        received_messages: Arc<Mutex<Vec<String>>>,
        received_headers: Arc<Mutex<Vec<axum::http::HeaderMap>>>,
    }

    async fn capture_notification(
        State(state): State<TestServerState>,
        headers: axum::http::HeaderMap,
        body: Bytes,
    ) -> &'static str {
        state.received_headers.lock().await.push(headers);
        let message = String::from_utf8_lossy(&body).to_string();
        state.received_messages.lock().await.push(message);
        "OK"
    }

    #[allow(clippy::type_complexity)]
    async fn setup_test_server() -> (
        Arc<Mutex<Vec<String>>>,
        Arc<Mutex<Vec<axum::http::HeaderMap>>>,
        String,
    ) {
        crate::crypto_provider::install_default();

        let received_messages = Arc::new(Mutex::new(Vec::new()));
        let received_headers = Arc::new(Mutex::new(Vec::new()));
        let test_state = TestServerState {
            received_messages: received_messages.clone(),
            received_headers: received_headers.clone(),
        };

        let app = Router::new()
            .route("/", post(capture_notification))
            // Gotify posts to `<base>/message`.
            .route("/message", post(capture_notification))
            .with_state(test_state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}", addr);

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        (received_messages, received_headers, url)
    }

    async fn setup_timeout_server(timeout: u64) -> String {
        crate::crypto_provider::install_default();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}", addr);

        tokio::spawn(async move {
            // Accept the connection but don't respond in the timeout
            let (_socket, _addr) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(timeout * 2)).await;
        });

        tokio::time::sleep(Duration::from_millis(100)).await;

        url
    }

    async fn cleanup_worker(sender: mpsc::Sender<Notification>, tracker: TaskTracker) {
        drop(sender);
        tracker.close();
        tracker.wait().await;
    }

    #[tokio::test]
    async fn test_send_notification_times_out() {
        let timeout: u64 = 2;
        let url = setup_timeout_server(timeout).await;

        let http_client = crate::http_client::client().unwrap();
        let result = send_notification(
            &http_client,
            &url,
            "test warning message".to_string(),
            timeout,
            &[],
        )
        .await;

        match result {
            Err(NotificationError::RequestFailed(reqwest_error)) => {
                println!("error = {:?}", reqwest_error);
                assert!(reqwest_error.is_timeout());
            }
            _ => unreachable!(),
        }
    }

    #[tokio::test]
    async fn test_notification_worker_sends_message() {
        let (received_messages, received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(Some(url), None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning message".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0], "Rayhunter warning; review locally");
        drop(messages);

        // With ntfy_headers disabled (default), the POST is plain: no ntfy
        // presentation headers are added.
        let headers = received_headers.lock().await;
        assert_eq!(headers.len(), 1);
        assert!(headers[0].get("Title").is_none());
        assert!(headers[0].get("Priority").is_none());
        assert!(headers[0].get("Tags").is_none());
        drop(headers);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_sets_ntfy_headers() {
        let (received_messages, received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(Some(url), None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            true, // ntfy_headers enabled
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0], "Rayhunter warning; review locally");
        drop(messages);

        let headers = received_headers.lock().await;
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].get("Title").unwrap(), "Rayhunter alert");
        assert_eq!(headers[0].get("Priority").unwrap(), "high");
        assert_eq!(headers[0].get("Tags").unwrap(), "rotating_light,warning");
        drop(headers);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_sends_auth_header() {
        let (received_messages, received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(Some(url), None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            Some("Bearer tk_secret".to_string()),
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1);
        drop(messages);

        let headers = received_headers.lock().await;
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].get("Authorization").unwrap(), "Bearer tk_secret");
        // Auth without ntfy_headers still means a plain (untitled) POST.
        assert!(headers[0].get("Title").is_none());
        drop(headers);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_omits_whitespace_auth_header() {
        let (received_messages, received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(Some(url), None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            Some("   ".to_string()), // whitespace-only ntfy_auth => treated as unset
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1); // still delivered...
        drop(messages);

        let headers = received_headers.lock().await;
        assert_eq!(headers.len(), 1);
        // ...but a whitespace-only credential sends NO Authorization header.
        assert!(
            headers[0].get("Authorization").is_none(),
            "whitespace-only ntfy_auth must not send an Authorization header"
        );
        drop(headers);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_sends_webhook_json() {
        let (received_messages, received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(None, Some(url), None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "heuristic X".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&messages[0]).unwrap();
        assert_eq!(v["source"], "rayhunter");
        assert_eq!(v["type"], "Warning");
        assert_eq!(v["message"], "Rayhunter warning; review locally");
        assert!(v["timestamp"].is_string());
        drop(messages);

        let headers = received_headers.lock().await;
        assert_eq!(headers[0].get("content-type").unwrap(), "application/json");
        drop(headers);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_delivers_to_both_sinks() {
        let (ntfy_messages, _ntfy_headers, ntfy_url) = setup_test_server().await;
        let (webhook_messages, _webhook_headers, webhook_url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service =
            NotificationService::new(Some(ntfy_url), Some(webhook_url), None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "both sinks".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        // ntfy gets the plain text; the webhook gets JSON. Each delivered once.
        let ntfy = ntfy_messages.lock().await;
        assert_eq!(
            ntfy.as_slice(),
            ["Rayhunter warning; review locally".to_string()]
        );
        drop(ntfy);

        let webhook = webhook_messages.lock().await;
        assert_eq!(webhook.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&webhook[0]).unwrap();
        assert_eq!(v["message"], "Rayhunter warning; review locally");
        drop(webhook);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_sends_gotify() {
        let (received_messages, received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(None, None, Some(url));
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            None,
            Some("gotify-app-token".to_string()),
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "gotify msg".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        // Gotify JSON {title, message, priority} delivered to /message.
        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1);
        let v: serde_json::Value = serde_json::from_str(&messages[0]).unwrap();
        assert_eq!(v["title"], "Rayhunter alert");
        assert_eq!(v["message"], "Rayhunter warning; review locally");
        assert_eq!(v["priority"], 8);
        drop(messages);

        let headers = received_headers.lock().await;
        assert_eq!(headers[0].get("x-gotify-key").unwrap(), "gotify-app-token");
        drop(headers);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_filters_disabled_types() {
        let (received_messages, _received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(Some(url), None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning".to_string(),
                None,
            ))
            .await
            .unwrap();

        notification_sender
            .send(Notification::new(
                NotificationType::LowBattery,
                "test low battery".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0], "Rayhunter warning; review locally");
        drop(messages);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_sends_enabled_types() {
        let (received_messages, _received_headers, url) = setup_test_server().await;

        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(Some(url), None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning, NotificationType::LowBattery],
            false,
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning".to_string(),
                None,
            ))
            .await
            .unwrap();

        notification_sender
            .send(Notification::new(
                NotificationType::LowBattery,
                "test low battery".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_secs(3)).await;

        let messages = received_messages.lock().await;
        assert_eq!(messages.len(), 2);
        // these are interchangeable, ordering not guaranteed
        assert!(messages.contains(&"Rayhunter warning; review locally".to_string()));
        assert!(messages.contains(&"Rayhunter low battery; review locally".to_string()));
        drop(messages);

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[tokio::test]
    async fn test_notification_worker_with_no_url() {
        let task_tracker = TaskTracker::new();
        let notification_service = NotificationService::new(None, None, None);
        let notification_sender = notification_service.new_handler();

        run_notification_worker(
            &task_tracker,
            notification_service,
            vec![NotificationType::Warning],
            false,
            None,
            None,
        );

        notification_sender
            .send(Notification::new(
                NotificationType::Warning,
                "test warning".to_string(),
                None,
            ))
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(500)).await;

        cleanup_worker(notification_sender, task_tracker).await;
    }

    #[test]
    fn webhook_body_carries_no_identifier_fields() {
        let body = webhook_body(&NotificationType::Warning, "heuristic X", Utc::now());
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let obj = v.as_object().unwrap();
        // Exactly the intended keys, and none that could hold a subscriber identifier.
        assert_eq!(obj.len(), 4);
        for k in ["source", "type", "message", "timestamp"] {
            assert!(obj.contains_key(k), "missing {k}");
        }
        for forbidden in ["imsi", "imei", "guti", "tmsi", "msisdn", "iccid"] {
            assert!(!obj.contains_key(forbidden), "payload has {forbidden}");
        }
    }

    #[test]
    fn outbound_redactor_never_copies_sensitive_input() {
        let sensitive = "SMS body; IMSI 001010000000001; token=secret; latitude=12.34567";
        for kind in [
            NotificationType::Warning,
            NotificationType::LowBattery,
            NotificationType::Update,
        ] {
            let message = redacted_message(&kind, sensitive);
            for body in [
                message.to_string(),
                webhook_body(&kind, message, Utc::now()),
                gotify_body(&kind, message),
            ] {
                for forbidden in ["SMS body", "001010000000001", "secret", "12.34567"] {
                    assert!(!body.contains(forbidden));
                }
            }
        }
    }
    #[test]
    fn gotify_message_url_appends_message_and_drops_query() {
        assert_eq!(
            gotify_message_url("https://g.example"),
            "https://g.example/message"
        );
        assert_eq!(
            gotify_message_url("https://g.example/"),
            "https://g.example/message"
        );
        // A stray query/fragment is dropped -- the token must go in gotify_token
        // (redacted), not the unredacted gotify_url.
        assert_eq!(
            gotify_message_url("https://g.example/?t=x"),
            "https://g.example/message"
        );
        assert_eq!(
            gotify_message_url("https://g.example#f"),
            "https://g.example/message"
        );
    }

    #[test]
    fn gotify_body_priority_and_title_by_type() {
        for (nt, pri, title) in [
            (NotificationType::Warning, 8, "Rayhunter alert"),
            (NotificationType::LowBattery, 5, "Rayhunter: low battery"),
            (NotificationType::Update, 2, "Rayhunter: update available"),
        ] {
            let v: serde_json::Value = serde_json::from_str(&gotify_body(&nt, "m")).unwrap();
            assert_eq!(v["priority"], pri);
            assert_eq!(v["title"], title);
        }
    }

    #[test]
    fn ntfy_headers_for_maps_each_type() {
        assert_eq!(
            ntfy_headers_for(&NotificationType::Warning),
            [
                ("Title", "Rayhunter alert"),
                ("Priority", "high"),
                ("Tags", "rotating_light,warning"),
            ]
        );
        assert_eq!(
            ntfy_headers_for(&NotificationType::LowBattery)[1],
            ("Priority", "default")
        );
        assert_eq!(
            ntfy_headers_for(&NotificationType::Update)[1],
            ("Priority", "low")
        );
    }

    #[tokio::test]
    async fn send_notification_strips_url_from_error() {
        crate::crypto_provider::install_default();
        let http_client = crate::http_client::client().unwrap();
        // Nothing listens on :1, so the request fails; the error must not carry
        // the destination (a private ntfy topic is itself a secret).
        let err = send_notification(
            &http_client,
            "http://127.0.0.1:1/secret-topic",
            "m".to_string(),
            2,
            &[],
        )
        .await
        .unwrap_err();
        let msg = format!("{err}");
        assert!(!msg.contains("secret-topic"), "error leaked the url: {msg}");
        assert!(!msg.contains("127.0.0.1"), "error leaked the host: {msg}");
    }

    #[test]
    fn gotify_base_url_strips_query_and_trailing_slash() {
        assert_eq!(gotify_base_url("https://g.example/"), "https://g.example");
        assert_eq!(
            gotify_base_url("https://g.example/?token=x"),
            "https://g.example"
        );
        assert_eq!(
            gotify_base_url("https://g.example/path#f"),
            "https://g.example/path"
        );
        // A slash-, query-, or whitespace-only value normalizes to empty (so the
        // sink is skipped rather than POSTing to a bare "/message").
        assert_eq!(gotify_base_url("/"), "");
        assert_eq!(gotify_base_url("?token=x"), "");
        assert_eq!(gotify_base_url("   "), "");
        assert_eq!(
            gotify_base_url("  https://g.example/  "),
            "https://g.example"
        );
    }

    #[tokio::test]
    async fn send_notification_fails_closed_on_invalid_header() {
        crate::crypto_provider::install_default();
        let http_client = crate::http_client::client().unwrap();
        // A newline in a credential value is invalid; the request must error
        // (naming the header, not the value) rather than send unauthenticated.
        let err = send_notification(
            &http_client,
            "http://127.0.0.1:1/",
            "m".to_string(),
            2,
            &[("Authorization", "Bearer bad\nvalue")],
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, NotificationError::InvalidHeader(_)),
            "expected InvalidHeader, got {err}"
        );
        assert!(
            !format!("{err}").contains("bad"),
            "error leaked the header value: {err}"
        );
    }

    #[tokio::test]
    async fn redirect_disabled_client_rejects_3xx_without_following() {
        use std::sync::atomic::{AtomicBool, Ordering};
        crate::crypto_provider::install_default();

        let followed = Arc::new(AtomicBool::new(false));
        let followed2 = followed.clone();
        let app = Router::new()
            .route(
                "/redirect",
                post(|| async { axum::response::Redirect::temporary("/sink") }),
            )
            .route(
                "/sink",
                post(move || {
                    let followed = followed2.clone();
                    async move {
                        followed.store(true, Ordering::SeqCst);
                        "ok"
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The worker and test_notification both use this redirect-disabled client.
        let client = redirect_safe_client().unwrap();
        let err = send_notification(
            &client,
            &format!("http://{addr}/redirect"),
            "m".to_string(),
            5,
            &[],
        )
        .await
        .unwrap_err();
        // A 3xx is a delivery FAILURE, not a false-positive success...
        assert!(
            matches!(err, NotificationError::HttpError(_)),
            "expected HttpError on 3xx, got {err}"
        );
        // ...and the redirect target was not followed.
        assert!(!followed.load(Ordering::SeqCst), "redirect was followed");
    }
}
