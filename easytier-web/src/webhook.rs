use std::{sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};

const WEBHOOK_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(100), Duration::from_millis(500)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WebhookDeliveryOutcome {
    Delivered,
    RetryableFailure,
    PermanentFailure,
}

/// Webhook configuration for external integrations.
#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub webhook_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub internal_auth_token: Option<String>,
    pub web_instance_id: Option<String>,
    pub web_instance_api_base_url: Option<String>,

    client: reqwest::Client,
}

impl WebhookConfig {
    pub fn new(
        webhook_url: Option<String>,
        webhook_secret: Option<String>,
        internal_auth_token: Option<String>,
        web_instance_id: Option<String>,
        web_instance_api_base_url: Option<String>,
    ) -> Self {
        WebhookConfig {
            webhook_url,
            webhook_secret,
            internal_auth_token,
            web_instance_id,
            web_instance_api_base_url,
            client: reqwest::Client::new(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.webhook_url
            .as_deref()
            .is_some_and(|url| !url.trim().is_empty())
    }

    pub fn has_internal_auth(&self) -> bool {
        self.internal_auth_token.is_some()
    }
}

// --- Request/Response types ---

#[derive(Debug, Serialize)]
pub struct ValidateTokenRequest {
    pub token: String,
    pub machine_id: String,
    pub public_ip: Option<String>,
    pub hostname: String,
    pub version: String,
    pub os_type: Option<String>,
    pub os_version: Option<String>,
    pub os_distribution: Option<String>,
    pub web_instance_id: Option<String>,
    pub web_instance_api_base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ValidateTokenResponse {
    pub valid: bool,
    #[serde(default)]
    pub pre_approved: bool,
    #[serde(default)]
    pub binding_version: u64,
    pub managed_network_configs: Vec<ManagedNetworkConfig>,
    pub config_revision: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManagedNetworkConfig {
    pub instance_id: String,
    pub network_config: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct NodeConnectedRequest {
    pub machine_id: String,
    pub token: String,
    pub user_id: Option<i32>,
    pub hostname: String,
    pub version: String,
    pub os_type: Option<String>,
    pub os_version: Option<String>,
    pub os_distribution: Option<String>,
    pub web_instance_id: Option<String>,
    pub binding_version: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct NodeDisconnectedRequest {
    pub machine_id: String,
    pub token: String,
    pub user_id: Option<i32>,
    pub web_instance_id: Option<String>,
    pub binding_version: Option<u64>,
}

// --- Webhook client ---

impl WebhookConfig {
    fn webhook_base_url(&self) -> anyhow::Result<&str> {
        self.webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .ok_or_else(|| anyhow::anyhow!("webhook_url is not configured"))
    }

    fn webhook_endpoint(&self, path: &str) -> anyhow::Result<String> {
        Ok(format!(
            "{}/{}",
            self.webhook_base_url()?.trim_end_matches('/'),
            path.trim_start_matches('/'),
        ))
    }

    /// Validate a token through the configured webhook endpoint.
    pub async fn validate_token(
        &self,
        req: &ValidateTokenRequest,
    ) -> anyhow::Result<ValidateTokenResponse> {
        let url = self.webhook_endpoint("validate-token")?;
        let resp = self
            .client
            .post(&url)
            .header("X-Internal-Auth", self.webhook_auth_secret())
            .json(req)
            .send()
            .await?;

        if !resp.status().is_success() {
            anyhow::bail!("webhook validate-token returned status {}", resp.status());
        }

        Ok(resp.json().await?)
    }

    /// Notify the webhook receiver that a node has connected (single attempt).
    pub(crate) async fn notify_node_connected_once(
        &self,
        req: &NodeConnectedRequest,
    ) -> WebhookDeliveryOutcome {
        if !self.is_enabled() {
            return WebhookDeliveryOutcome::Delivered;
        }
        let Ok(url) = self.webhook_endpoint("webhook/node-connected") else {
            tracing::warn!("skip node-connected webhook because webhook_url is not configured");
            return WebhookDeliveryOutcome::PermanentFailure;
        };
        self.post_once(&url, req, "node-connected").await
    }

    /// Notify the webhook receiver that a node has disconnected.
    pub async fn notify_node_disconnected(&self, req: &NodeDisconnectedRequest) {
        if !self.is_enabled() {
            return;
        }
        let Ok(url) = self.webhook_endpoint("webhook/node-disconnected") else {
            tracing::warn!("skip node-disconnected webhook because webhook_url is not configured");
            return;
        };
        for attempt in 0..=WEBHOOK_RETRY_DELAYS.len() {
            match self.post_once(&url, req, "node-disconnected").await {
                WebhookDeliveryOutcome::Delivered | WebhookDeliveryOutcome::PermanentFailure => {
                    return;
                }
                WebhookDeliveryOutcome::RetryableFailure => {
                    if let Some(delay) = WEBHOOK_RETRY_DELAYS.get(attempt) {
                        tokio::time::sleep(*delay).await;
                    }
                }
            }
        }
    }

    async fn post_once<T: Serialize + ?Sized>(
        &self,
        url: &str,
        body: &T,
        event: &str,
    ) -> WebhookDeliveryOutcome {
        match self
            .client
            .post(url)
            .header("X-Internal-Auth", self.webhook_auth_secret())
            .json(body)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => WebhookDeliveryOutcome::Delivered,
            Ok(resp) => {
                let status = resp.status();
                let retryable =
                    status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
                tracing::warn!(%status, event, retryable, "webhook delivery returned non-success status");
                if retryable {
                    WebhookDeliveryOutcome::RetryableFailure
                } else {
                    WebhookDeliveryOutcome::PermanentFailure
                }
            }
            Err(error) => {
                tracing::warn!(%error, event, "webhook delivery request failed");
                WebhookDeliveryOutcome::RetryableFailure
            }
        }
    }

    fn webhook_auth_secret(&self) -> &str {
        self.webhook_secret
            .as_deref()
            .or(self.internal_auth_token.as_deref())
            .unwrap_or("")
    }
}

pub type SharedWebhookConfig = Arc<WebhookConfig>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, extract::State, http::StatusCode, routing::post};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn webhook_retries_server_error_and_stops_on_client_error() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/webhook/node-disconnected",
                post({
                    let attempts = attempts.clone();
                    move |State(_): State<()>| {
                        let attempts = attempts.clone();
                        async move {
                            let n = attempts.fetch_add(1, Ordering::AcqRel);
                            if n < 2 {
                                StatusCode::SERVICE_UNAVAILABLE
                            } else {
                                StatusCode::OK
                            }
                        }
                    }
                }),
            )
            .route(
                "/webhook/node-connected",
                post({
                    let attempts = attempts.clone();
                    move |State(_): State<()>| {
                        let attempts = attempts.clone();
                        async move {
                            attempts.fetch_add(1, Ordering::AcqRel);
                            StatusCode::BAD_REQUEST
                        }
                    }
                }),
            )
            .with_state(());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = WebhookConfig::new(Some(format!("http://{addr}")), None, None, None, None);
        cfg.notify_node_disconnected(&NodeDisconnectedRequest {
            machine_id: "m1".to_string(),
            token: "t1".to_string(),
            user_id: Some(1),
            web_instance_id: None,
            binding_version: None,
        })
        .await;
        assert_eq!(attempts.load(Ordering::Acquire), 3);

        attempts.store(0, Ordering::Release);
        let outcome = cfg
            .notify_node_connected_once(&NodeConnectedRequest {
                machine_id: "m1".to_string(),
                token: "t1".to_string(),
                user_id: Some(1),
                hostname: "h".to_string(),
                version: "2.6.4".to_string(),
                os_type: None,
                os_version: None,
                os_distribution: None,
                web_instance_id: None,
                binding_version: None,
            })
            .await;
        assert_eq!(outcome, WebhookDeliveryOutcome::PermanentFailure);
        assert_eq!(attempts.load(Ordering::Acquire), 1);

        server.abort();
    }
}
