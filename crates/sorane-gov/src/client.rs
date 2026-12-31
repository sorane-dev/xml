// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::http::{HttpRequest, SyncHttpTransport, percent_encode_component};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::FilingError;

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MULTIPART_BOUNDARY: &str = "----SoraneEgovFilingBoundary7MA4YWxkTrZu0gW";

/// OAuth 2.0 / OIDC configuration for e-Gov 電子申請 API v2.
///
/// Redacts `client_secret` in [`fmt::Debug`] and zeroizes it on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct EgovAuthConfig {
    pub authorize_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub scope: String,
}

impl fmt::Debug for EgovAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EgovAuthConfig")
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("redirect_uri", &self.redirect_uri)
            .field("scope", &self.scope)
            .finish()
    }
}

impl Drop for EgovAuthConfig {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.client_secret {
            secret.zeroize();
        }
    }
}

/// OAuth 2.0 token response.
///
/// Redacts token values in [`fmt::Debug`] and zeroizes them on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub id_token: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Drop for TokenResponse {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(refresh) = &mut self.refresh_token {
            refresh.zeroize();
        }
        if let Some(id_token) = &mut self.id_token {
            id_token.zeroize();
        }
    }
}

/// API client configuration (supports direct `api.e-gov.go.jp` or Cloudflare Worker proxy base URL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgovApiConfig {
    pub base_url: String,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
}

impl Default for EgovApiConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.e-gov.go.jp".to_string(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcedureSummary {
    pub proc_id: String,
    pub proc_name: String,
    #[serde(default)]
    pub ministry_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionReceipt {
    pub arrive_id: String,
    #[serde(default)]
    pub arrive_date: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationStatus {
    pub arrive_id: String,
    pub status: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrectionNotice {
    pub correction_id: String,
    pub title: String,
    #[serde(default)]
    pub due_date: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryItem {
    pub delivery_id: String,
    pub title: String,
    #[serde(default)]
    pub issued_at: Option<String>,
    #[serde(default)]
    pub arrive_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListEnvelope<T> {
    #[serde(default = "Vec::new")]
    results: Vec<T>,
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    let ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let test_net_1 = octets[0] == 192 && octets[1] == 0 && octets[2] == 2;
    let benchmarking = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let test_net_2 = octets[0] == 198 && octets[1] == 51 && octets[2] == 100;
    let test_net_3 = octets[0] == 203 && octets[1] == 0 && octets[2] == 113;
    let reserved = octets[0] >= 240;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || octets[0] == 0
        || ip.is_broadcast()
        || ip.is_multicast()
        || cgnat
        || ietf_protocol
        || test_net_1
        || benchmarking
        || test_net_2
        || test_net_3
        || reserved
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let ula = (segs[0] & 0xfe00) == 0xfc00;
    let link_local = (segs[0] & 0xffc0) == 0xfe80;
    let site_local = (segs[0] & 0xffc0) == 0xfec0;
    let documentation = segs[0] == 0x2001 && segs[1] == 0x0db8;

    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return is_non_public_ipv4(v4);
    }

    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ula
        || link_local
        || site_local
        || documentation
}

fn validate_egov_https_url(label: &str, raw: &str, allow_query: bool) -> Result<(), FilingError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(FilingError::InvalidInput(format!(
            "{label} must be a non-empty HTTPS URL without surrounding whitespace"
        )));
    }
    if raw
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace() || matches!(c, '#' | '\\'))
    {
        return Err(FilingError::InvalidInput(format!(
            "{label} contains disallowed characters"
        )));
    }
    if !allow_query && raw.contains('?') {
        return Err(FilingError::InvalidInput(format!(
            "{label} must not contain a query string"
        )));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(FilingError::InvalidInput(format!(
            "{label} must use the https:// scheme"
        )));
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(FilingError::InvalidInput(format!(
            "{label} must have a valid authority without userinfo"
        )));
    }

    let host_raw = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(close_idx) = after_bracket.find(']') else {
            return Err(FilingError::InvalidInput(format!(
                "{label} contains an unclosed IPv6 literal"
            )));
        };
        let ipv6_str = &after_bracket[..close_idx];
        let trailing = &after_bracket[close_idx + 1..];
        if !trailing.is_empty() {
            let Some(port_str) = trailing.strip_prefix(':') else {
                return Err(FilingError::InvalidInput(format!(
                    "{label} contains an invalid IPv6 authority"
                )));
            };
            let port: u16 = port_str
                .parse()
                .map_err(|_| FilingError::InvalidInput(format!("{label} has an invalid port")))?;
            if port == 0 {
                return Err(FilingError::InvalidInput(format!(
                    "{label} port must be between 1 and 65535"
                )));
            }
        }
        ipv6_str
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(FilingError::InvalidInput(format!(
                "{label} IPv6 literals must be enclosed in brackets"
            )));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| FilingError::InvalidInput(format!("{label} has an invalid port")))?;
        if port == 0 {
            return Err(FilingError::InvalidInput(format!(
                "{label} port must be between 1 and 65535"
            )));
        }
        h
    } else {
        authority
    };

    let host_lower = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(FilingError::InvalidInput(format!(
            "{label} host must not be empty"
        )));
    }

    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
        || host_lower == "metadata.google.internal"
        || host_lower == "metadata.goog"
    {
        return Err(FilingError::InvalidInput(format!(
            "{label} host is not allowed (local or metadata endpoint)"
        )));
    }

    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => is_non_public_ipv4(v4),
            IpAddr::V6(v6) => is_non_public_ipv6(v6),
        };
        if blocked {
            return Err(FilingError::InvalidInput(format!(
                "{label} must not target a non-public IP address"
            )));
        }
        return Ok(());
    }

    if !host_lower.contains('.') {
        return Err(FilingError::InvalidInput(format!(
            "{label} must use a fully qualified public DNS hostname"
        )));
    }

    let labels: Vec<&str> = host_lower.split('.').collect();
    for part in &labels {
        if part.is_empty()
            || part.starts_with('-')
            || part.ends_with('-')
            || !part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(FilingError::InvalidInput(format!(
                "{label} contains an invalid hostname label"
            )));
        }
    }

    let all_numeric_or_hex = labels
        .iter()
        .all(|l| l.starts_with("0x") || l.bytes().all(|b| b.is_ascii_digit()));
    let last_all_digits = labels
        .last()
        .is_some_and(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()));
    if all_numeric_or_hex || last_all_digits {
        return Err(FilingError::InvalidInput(format!(
            "{label} must not use numeric or obfuscated IP hostnames"
        )));
    }

    Ok(())
}

/// Compute PKCE `S256` code challenge from a `code_verifier`.
pub fn pkce_s256_challenge(code_verifier: &str) -> Result<String, FilingError> {
    validate_pkce_verifier(code_verifier)?;
    let digest = Sha256::digest(code_verifier.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(digest))
}

fn validate_pkce_verifier(code_verifier: &str) -> Result<(), FilingError> {
    if code_verifier.len() < 43
        || code_verifier.len() > 128
        || !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(FilingError::Auth(
            "PKCE code_verifier must be 43..=128 RFC 7636 unreserved characters".into(),
        ));
    }
    Ok(())
}

fn validate_pkce_challenge(code_challenge: &str) -> Result<(), FilingError> {
    if code_challenge.len() < 43
        || code_challenge.len() > 128
        || !code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(FilingError::Auth(
            "PKCE S256 code_challenge is required and must be 43..=128 base64url characters".into(),
        ));
    }
    Ok(())
}

/// Build the OAuth 2.0 / OIDC authorization URL with mandatory PKCE `S256` challenge.
pub fn build_authorize_url(
    config: &EgovAuthConfig,
    state: &str,
    code_challenge: &str,
) -> Result<String, FilingError> {
    validate_egov_https_url("authorize_url", &config.authorize_url, false)?;
    if state.trim().is_empty() {
        return Err(FilingError::Auth(
            "OAuth 2.0 state parameter must not be empty".into(),
        ));
    }
    validate_pkce_challenge(code_challenge)?;
    let base = config.authorize_url.trim_end_matches('?');
    Ok(format!(
        "{base}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        percent_encode_component(&config.client_id),
        percent_encode_component(&config.redirect_uri),
        percent_encode_component(&config.scope),
        percent_encode_component(state),
        percent_encode_component(code_challenge),
    ))
}

/// Exchange an OAuth 2.0 authorization code for access/refresh tokens using mandatory PKCE.
pub fn exchange_authorization_code<T: SyncHttpTransport>(
    transport: &T,
    config: &EgovAuthConfig,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse, FilingError> {
    validate_pkce_verifier(code_verifier)?;
    let mut form = Zeroizing::new(format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        percent_encode_component(code),
        percent_encode_component(&config.redirect_uri),
        percent_encode_component(&config.client_id),
        percent_encode_component(code_verifier),
    ));
    if let Some(secret) = &config.client_secret {
        form.push_str("&client_secret=");
        form.push_str(&percent_encode_component(secret));
    }
    post_token_form(transport, &config.token_url, form.as_bytes())
}

/// Refresh an OAuth 2.0 access token using a refresh token.
pub fn refresh_access_token<T: SyncHttpTransport>(
    transport: &T,
    config: &EgovAuthConfig,
    refresh_token: &str,
) -> Result<TokenResponse, FilingError> {
    let mut form = Zeroizing::new(format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        percent_encode_component(refresh_token),
        percent_encode_component(&config.client_id),
    ));
    if let Some(secret) = &config.client_secret {
        form.push_str("&client_secret=");
        form.push_str(&percent_encode_component(secret));
    }
    post_token_form(transport, &config.token_url, form.as_bytes())
}

fn post_token_form<T: SyncHttpTransport>(
    transport: &T,
    token_url: &str,
    body: &[u8],
) -> Result<TokenResponse, FilingError> {
    validate_egov_https_url("token_url", token_url, false)?;
    let req = HttpRequest {
        method: "POST",
        url: token_url,
        headers: &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ],
        body: Some(body),
        timeout_secs: DEFAULT_TIMEOUT_SECS,
        max_response_bytes: 1024 * 1024,
    };
    let resp = transport.send(&req).map_err(FilingError::Http)?;
    if !(200..300).contains(&resp.status) {
        return Err(FilingError::Api {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }
    serde_json::from_slice(&resp.body)
        .map_err(|e| FilingError::Parse(format!("invalid token JSON: {e}")))
}

/// Sans-I/O client for e-Gov 電子申請 API v2.
pub struct EgovFilingClient<'a, T: SyncHttpTransport> {
    transport: &'a T,
    config: EgovApiConfig,
}

impl<'a, T: SyncHttpTransport> EgovFilingClient<'a, T> {
    pub fn new(transport: &'a T, config: EgovApiConfig) -> Self {
        Self { transport, config }
    }

    /// Construct a client after validating that `config.base_url` is a public HTTPS endpoint.
    pub fn try_new(transport: &'a T, config: EgovApiConfig) -> Result<Self, FilingError> {
        validate_egov_https_url("base_url", &config.base_url, false)?;
        Ok(Self { transport, config })
    }

    fn endpoint(&self, path: &str) -> Result<String, FilingError> {
        validate_egov_https_url("base_url", &self.config.base_url, false)?;
        Ok(format!(
            "{}/{}",
            self.config.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        ))
    }

    fn get_bytes(
        &self,
        access_token: &str,
        path: &str,
        accept: &str,
    ) -> Result<Vec<u8>, FilingError> {
        validate_access_token(access_token)?;
        let url = self.endpoint(path)?;
        let auth = Zeroizing::new(format!("Bearer {access_token}"));
        let req = HttpRequest {
            method: "GET",
            url: &url,
            headers: &[("Authorization", auth.as_str()), ("Accept", accept)],
            body: None,
            timeout_secs: self.config.timeout_secs,
            max_response_bytes: self.config.max_response_bytes,
        };
        let resp = self.transport.send(&req).map_err(FilingError::Http)?;
        if !(200..300).contains(&resp.status) {
            return Err(FilingError::Api {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        Ok(resp.body)
    }

    fn get_json<R: for<'de> Deserialize<'de>>(
        &self,
        access_token: &str,
        path: &str,
    ) -> Result<R, FilingError> {
        let bytes = self.get_bytes(access_token, path, "application/json")?;
        serde_json::from_slice(&bytes)
            .map_err(|e| FilingError::Parse(format!("invalid JSON response from {path}: {e}")))
    }

    /// List available filing procedures, optionally filtered by keyword.
    pub fn list_procedures(
        &self,
        access_token: &str,
        keyword: Option<&str>,
    ) -> Result<Vec<ProcedureSummary>, FilingError> {
        let path = match keyword {
            Some(kw) if !kw.trim().is_empty() => {
                format!(
                    "shinsei/v2/procedures?keyword={}",
                    percent_encode_component(kw.trim())
                )
            }
            _ => "shinsei/v2/procedures".to_string(),
        };
        let env: ListEnvelope<ProcedureSummary> = self.get_json(access_token, &path)?;
        Ok(env.results)
    }

    /// Fetch the blank skeleton XML for a specific procedure ID.
    pub fn fetch_skeleton_xml(
        &self,
        access_token: &str,
        proc_id: &str,
    ) -> Result<Vec<u8>, FilingError> {
        validate_id("proc_id", proc_id)?;
        let path = format!(
            "shinsei/v2/procedures/{}/skeleton",
            percent_encode_component(proc_id)
        );
        self.get_bytes(access_token, &path, "application/xml")
    }

    /// Fetch prefill profile data for the authenticated applicant.
    pub fn fetch_prefill_data(&self, access_token: &str) -> Result<serde_json::Value, FilingError> {
        self.get_json(access_token, "shinsei/v2/prefill")
    }

    /// Submit a signed ZIP package via `multipart/form-data`.
    pub fn submit_application_zip(
        &self,
        access_token: &str,
        file_name: &str,
        zip_bytes: &[u8],
    ) -> Result<SubmissionReceipt, FilingError> {
        validate_access_token(access_token)?;
        if file_name.trim().is_empty()
            || file_name.chars().any(|c| c.is_control())
            || file_name.contains(['"', '\r', '\n', '/', '\\'])
        {
            return Err(FilingError::InvalidInput(format!(
                "invalid submission file_name: {file_name}"
            )));
        }
        let url = self.endpoint("shinsei/v2/applications")?;
        let auth = Zeroizing::new(format!("Bearer {access_token}"));
        let boundary = select_multipart_boundary(zip_bytes);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        let mut body = Vec::with_capacity(zip_bytes.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\nContent-Type: application/zip\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(zip_bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let req = HttpRequest {
            method: "POST",
            url: &url,
            headers: &[
                ("Authorization", auth.as_str()),
                ("Content-Type", &content_type),
                ("Accept", "application/json"),
            ],
            body: Some(&body),
            timeout_secs: self.config.timeout_secs,
            max_response_bytes: self.config.max_response_bytes,
        };
        let resp = self.transport.send(&req).map_err(FilingError::Http)?;
        if !(200..300).contains(&resp.status) {
            return Err(FilingError::Api {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| FilingError::Parse(format!("invalid submission receipt JSON: {e}")))
    }

    /// Query processing status for an application (`arrive_id`).
    pub fn get_application_status(
        &self,
        access_token: &str,
        arrive_id: &str,
    ) -> Result<ApplicationStatus, FilingError> {
        validate_id("arrive_id", arrive_id)?;
        let path = format!(
            "shinsei/v2/applications/{}",
            percent_encode_component(arrive_id)
        );
        self.get_json(access_token, &path)
    }

    /// Retrieve correction notices (補正通知) for an application.
    pub fn get_correction_notices(
        &self,
        access_token: &str,
        arrive_id: &str,
    ) -> Result<Vec<CorrectionNotice>, FilingError> {
        validate_id("arrive_id", arrive_id)?;
        let path = format!(
            "shinsei/v2/applications/{}/corrections",
            percent_encode_component(arrive_id)
        );
        let env: ListEnvelope<CorrectionNotice> = self.get_json(access_token, &path)?;
        Ok(env.results)
    }

    /// Download official documents (公文書) ZIP archive for a completed application.
    pub fn download_official_documents(
        &self,
        access_token: &str,
        arrive_id: &str,
    ) -> Result<Vec<u8>, FilingError> {
        validate_id("arrive_id", arrive_id)?;
        let path = format!(
            "shinsei/v2/applications/{}/official-documents",
            percent_encode_component(arrive_id)
        );
        self.get_bytes(access_token, &path, "application/zip")
    }

    /// List electronic delivery notifications (電子送達一覧).
    pub fn list_deliveries(&self, access_token: &str) -> Result<Vec<DeliveryItem>, FilingError> {
        let env: ListEnvelope<DeliveryItem> =
            self.get_json(access_token, "shinsei/v2/deliveries")?;
        Ok(env.results)
    }

    /// Download an electronic delivery document ZIP archive.
    pub fn download_delivery(
        &self,
        access_token: &str,
        delivery_id: &str,
    ) -> Result<Vec<u8>, FilingError> {
        validate_id("delivery_id", delivery_id)?;
        let path = format!(
            "shinsei/v2/deliveries/{}/download",
            percent_encode_component(delivery_id)
        );
        self.get_bytes(access_token, &path, "application/zip")
    }
}

fn select_multipart_boundary(payload: &[u8]) -> String {
    let mut boundary = MULTIPART_BOUNDARY.to_string();
    let mut counter = 0u64;
    while payload
        .windows(boundary.len())
        .any(|w| w == boundary.as_bytes())
    {
        counter += 1;
        boundary = format!("{MULTIPART_BOUNDARY}-{counter:x}");
    }
    boundary
}

fn validate_access_token(access_token: &str) -> Result<(), FilingError> {
    if access_token.is_empty()
        || access_token.contains(['\r', '\n'])
        || access_token.chars().any(|c| c.is_control())
    {
        return Err(FilingError::InvalidInput(
            "invalid access_token: must not be empty or contain control characters".into(),
        ));
    }
    Ok(())
}

fn validate_id(label: &str, value: &str) -> Result<(), FilingError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || value.chars().any(|c| c.is_control())
        || trimmed.contains(['/', '\\', '?', '#'])
    {
        return Err(FilingError::InvalidInput(format!(
            "invalid {label}: {value}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::HttpResponse;
    use std::cell::RefCell;

    struct RecordedRequest {
        method: String,
        url: String,
        body: Option<Vec<u8>>,
    }

    struct MockTransport {
        responses: RefCell<Vec<Result<HttpResponse, String>>>,
        recorded: RefCell<Vec<RecordedRequest>>,
    }

    impl MockTransport {
        fn with_responses(responses: Vec<Result<HttpResponse, String>>) -> Self {
            Self {
                responses: RefCell::new(responses),
                recorded: RefCell::new(Vec::new()),
            }
        }
    }

    impl SyncHttpTransport for MockTransport {
        fn send(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String> {
            self.recorded.borrow_mut().push(RecordedRequest {
                method: req.method.to_string(),
                url: req.url.to_string(),
                body: req.body.map(|b| b.to_vec()),
            });
            self.responses.borrow_mut().remove(0)
        }
    }

    #[test]
    fn builds_pkce_authorize_url_and_exchanges_token() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier).expect("valid verifier");
        let auth = EgovAuthConfig {
            authorize_url: "https://auth.e-gov.go.jp/oauth2/authorize".into(),
            token_url: "https://auth.e-gov.go.jp/oauth2/token".into(),
            client_id: "sorane-client".into(),
            client_secret: None,
            redirect_uri: "https://docs.sorane.dev/oauth/callback".into(),
            scope: "openid shinsei".into(),
        };

        let url = build_authorize_url(&auth, "xyz123", &challenge).expect("valid authorize url");
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=xyz123"));

        let transport = MockTransport::with_responses(vec![Ok(HttpResponse {
            status: 200,
            body: br#"{"access_token":"tok_abc","token_type":"Bearer","expires_in":3600,"refresh_token":"ref_123"}"#.to_vec(),
        })]);

        let token = exchange_authorization_code(&transport, &auth, "code_999", verifier)
            .expect("token exchange");
        assert_eq!(token.access_token, "tok_abc");
        assert_eq!(token.refresh_token.as_deref(), Some("ref_123"));
        let recorded = transport.recorded.borrow();
        let body_str = std::str::from_utf8(recorded[0].body.as_deref().unwrap()).unwrap();
        assert!(body_str.contains("grant_type=authorization_code"));
        assert!(body_str.contains("code_verifier="));
    }

    #[test]
    fn debug_redacts_auth_and_token_secrets() {
        let auth = EgovAuthConfig {
            authorize_url: "https://auth.e-gov.go.jp/oauth2/authorize".into(),
            token_url: "https://auth.e-gov.go.jp/oauth2/token".into(),
            client_id: "sorane-client".into(),
            client_secret: Some("super-secret-value-123".into()),
            redirect_uri: "https://docs.sorane.dev/oauth/callback".into(),
            scope: "openid shinsei".into(),
        };
        let auth_dbg = format!("{auth:?}");
        assert!(!auth_dbg.contains("super-secret-value-123"));
        assert!(auth_dbg.contains("[REDACTED]"));

        let token = TokenResponse {
            access_token: "acc-secret-456".into(),
            token_type: Some("Bearer".into()),
            expires_in: Some(3600),
            refresh_token: Some("ref-secret-789".into()),
            id_token: Some("id-secret-000".into()),
        };
        let token_dbg = format!("{token:?}");
        assert!(!token_dbg.contains("acc-secret-456"));
        assert!(!token_dbg.contains("ref-secret-789"));
        assert!(!token_dbg.contains("id-secret-000"));
        assert_eq!(token_dbg.matches("[REDACTED]").count(), 3);
    }

    #[test]
    fn rejects_missing_or_invalid_pkce_and_state() {
        let auth = EgovAuthConfig {
            authorize_url: "https://auth.e-gov.go.jp/oauth2/authorize".into(),
            token_url: "https://auth.e-gov.go.jp/oauth2/token".into(),
            client_id: "sorane-client".into(),
            client_secret: None,
            redirect_uri: "https://docs.sorane.dev/oauth/callback".into(),
            scope: "openid shinsei".into(),
        };
        let valid_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(build_authorize_url(&auth, "xyz123", "").is_err());
        assert!(build_authorize_url(&auth, "xyz123", "too-short").is_err());
        assert!(build_authorize_url(&auth, "xyz123", &"a!".repeat(30)).is_err());
        assert!(build_authorize_url(&auth, "   ", valid_challenge).is_err());

        let transport = MockTransport::with_responses(vec![]);
        assert!(exchange_authorization_code(&transport, &auth, "code_999", "short").is_err());
        assert!(transport.recorded.borrow().is_empty());
    }

    #[test]
    fn rejects_non_https_and_ssrf_urls() {
        let bad_urls = [
            "http://api.e-gov.go.jp",
            "https://127.0.0.1/token",
            "https://[::1]/token",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1",
            "https://100.64.0.1",
            "https://localhost/oauth",
            "https://metadata.google.internal",
            "https://api.e-gov.go.jp@127.0.0.1",
            "https://2130706433",
            "https://[::ffff:127.0.0.1]",
        ];
        let valid_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let transport = MockTransport::with_responses(vec![]);

        for bad in bad_urls {
            let auth = EgovAuthConfig {
                authorize_url: bad.into(),
                token_url: bad.into(),
                client_id: "sorane-client".into(),
                client_secret: None,
                redirect_uri: "https://docs.sorane.dev/oauth/callback".into(),
                scope: "openid shinsei".into(),
            };
            assert!(
                build_authorize_url(&auth, "state1", valid_challenge).is_err(),
                "authorize_url should reject {bad}"
            );
            assert!(
                exchange_authorization_code(&transport, &auth, "code", valid_verifier).is_err(),
                "token_url should reject {bad}"
            );
            assert!(
                EgovFilingClient::try_new(
                    &transport,
                    EgovApiConfig {
                        base_url: bad.into(),
                        ..EgovApiConfig::default()
                    },
                )
                .is_err(),
                "try_new should reject {bad}"
            );
            let client = EgovFilingClient::new(
                &transport,
                EgovApiConfig {
                    base_url: bad.into(),
                    ..EgovApiConfig::default()
                },
            );
            assert!(
                client.list_procedures("tok", None).is_err(),
                "list_procedures should reject {bad}"
            );
        }
        assert!(transport.recorded.borrow().is_empty());
    }

    #[test]
    fn submits_zip_and_queries_status_and_deliveries() {
        let transport = MockTransport::with_responses(vec![
            Ok(HttpResponse {
                status: 200,
                body: r#"{"arrive_id":"202612110001","status":"審査中"}"#
                    .as_bytes()
                    .to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: r#"{"arrive_id":"202612110001","status":"手続終了","message":"公文書が発行されました"}"#
                    .as_bytes()
                    .to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: b"PK\x03\x04OFFICIAL".to_vec(),
            }),
            Ok(HttpResponse {
                status: 200,
                body: r#"{"results":[{"delivery_id":"DEL-1","title":"決定通知書"}]}"#
                    .as_bytes()
                    .to_vec(),
            }),
        ]);

        let client = EgovFilingClient::new(&transport, EgovApiConfig::default());
        let receipt = client
            .submit_application_zip("tok", "pkg.zip", b"PK\x03\x04DATA")
            .expect("submit");
        assert_eq!(receipt.arrive_id, "202612110001");

        let status = client
            .get_application_status("tok", "202612110001")
            .expect("status");
        assert_eq!(status.status, "手続終了");

        let doc_zip = client
            .download_official_documents("tok", "202612110001")
            .expect("official doc");
        assert!(doc_zip.starts_with(b"PK\x03\x04"));

        let deliveries = client.list_deliveries("tok").expect("deliveries");
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].delivery_id, "DEL-1");

        let recorded = transport.recorded.borrow();
        assert_eq!(recorded[0].method, "POST");
        assert!(recorded[0].url.ends_with("/shinsei/v2/applications"));
        let upload_body = recorded[0].body.as_deref().unwrap();
        assert!(
            upload_body
                .windows(12)
                .any(|w| w == b"PK\x03\x04DATA\r\n--")
        );
    }

    #[test]
    fn avoids_multipart_boundary_collision_and_rejects_bad_tokens_and_ids() {
        let mut payload = b"PK\x03\x04".to_vec();
        payload.extend_from_slice(MULTIPART_BOUNDARY.as_bytes());
        payload.extend_from_slice(b"TAIL");

        struct CaptureHeadersTransport {
            content_type: RefCell<String>,
            body: RefCell<Vec<u8>>,
        }
        impl SyncHttpTransport for CaptureHeadersTransport {
            fn send(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String> {
                for &(k, v) in req.headers {
                    if k.eq_ignore_ascii_case("Content-Type") {
                        *self.content_type.borrow_mut() = v.to_string();
                    }
                }
                *self.body.borrow_mut() = req.body.unwrap_or_default().to_vec();
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"arrive_id":"A1"}"#.to_vec(),
                })
            }
        }

        let transport = CaptureHeadersTransport {
            content_type: RefCell::new(String::new()),
            body: RefCell::new(Vec::new()),
        };
        let client = EgovFilingClient::new(&transport, EgovApiConfig::default());
        client
            .submit_application_zip("tok_ok", "pkg.zip", &payload)
            .expect("collision-free submit");

        let ct = transport.content_type.borrow();
        let boundary = ct
            .strip_prefix("multipart/form-data; boundary=")
            .expect("boundary header");
        assert_ne!(boundary, MULTIPART_BOUNDARY);
        assert!(
            !payload
                .windows(boundary.len())
                .any(|w| w == boundary.as_bytes()),
            "chosen boundary must not occur in zip_bytes"
        );
        let body = transport.body.borrow();
        let closing = format!("\r\n--{boundary}--\r\n");
        assert!(body.ends_with(closing.as_bytes()));

        // Reject CRLF/control chars in access_token.
        assert!(
            client
                .get_application_status("tok\r\nX-Injected: 1", "123")
                .is_err()
        );
        assert!(
            client
                .submit_application_zip("tok\nbad", "pkg.zip", b"PK\x03\x04")
                .is_err()
        );

        // Reject ".", "..", and control chars in IDs.
        for bad_id in [".", "..", "id\r\n", "id\0"] {
            assert!(
                client.get_application_status("tok_ok", bad_id).is_err(),
                "must reject invalid id: {bad_id:?}"
            );
        }
    }
}
