//! D6: the HTTP client. Two GET requests and nothing else: no upload code
//! exists (a test reads this file to keep it that way). The key travels only in
//! the `x-apikey` header and, for the quota endpoint, in the URL path, so URLs
//! and transport errors are never put in messages or reports.

use std::fmt;
use std::time::Duration;

use super::model::{FileReport, parse_daily_quota, parse_file_report};

pub const PUBLIC_API: &str = "https://www.virustotal.com/api/v3";

/// The user's own key. Never printed.
#[derive(Clone)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(key: impl Into<String>) -> Option<Self> {
        let k = key.into().trim().to_owned();
        (!k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(Self(k))
    }

    /// For the credential store only. Never print the result.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(***)")
    }
}

/// What one request produced, classified by the error policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer<T> {
    Ok(T),
    /// `404 NotFoundError`.
    NotFound,
    /// `429 QuotaExceededError` / `TooManyRequestsError`.
    RateLimited,
    /// `500`, `502`, `503 TransientError`, `504 DeadlineExceededError`.
    Server,
    /// No connection, DNS, TLS or timeout.
    Network(String),
    /// `401` and the three credential codes.
    Auth,
    /// `400`, `403`, `409`, `424`.
    Client,
    /// Unknown code, invalid JSON, missing field.
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response<T> {
    pub http_status: Option<u16>,
    pub error_code: Option<String>,
    pub answer: Answer<T>,
}

/// The two calls Vetto makes. A trait so the queue can be tested without HTTP.
pub trait VtApi {
    fn file(&self, sha256: &str) -> Response<FileReport>;
    fn daily_quota(&self) -> Response<(u32, u32)>;
}

fn error_code(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v["error"]["code"].as_str().map(str::to_owned)
}

/// Classifies a non-200 answer by its error code first, then its status.
pub fn classify<T>(status: u16, code: Option<&str>) -> Answer<T> {
    match code {
        Some("NotFoundError") => Answer::NotFound,
        Some("QuotaExceededError" | "TooManyRequestsError") => Answer::RateLimited,
        Some("TransientError" | "DeadlineExceededError") => Answer::Server,
        Some("WrongCredentialsError" | "UserNotActiveError" | "AuthenticationRequiredError") => {
            Answer::Auth
        }
        _ => match status {
            401 => Answer::Auth,
            500 | 502 | 503 | 504 => Answer::Server,
            400 | 403 | 409 | 424 => Answer::Client,
            _ => Answer::Invalid(format!(
                "unexpected answer: HTTP {status}, code {}",
                code.unwrap_or("none")
            )),
        },
    }
}

pub struct VtClient {
    agent: ureq::Agent,
    base: String,
    key: ApiKey,
}

impl fmt::Debug for VtClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VtClient")
            .field("base", &self.base)
            .field("key", &self.key)
            .finish()
    }
}

impl VtClient {
    pub fn new(base: impl Into<String>, key: ApiKey, timeout: Duration) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(timeout)
            .redirects(0)
            .build();
        Self {
            agent,
            base: base.into().trim_end_matches('/').to_owned(),
            key,
        }
    }

    fn get<T>(&self, path: &str, parse: impl Fn(&str) -> Result<T, String>) -> Response<T> {
        let url = format!("{}{path}", self.base);
        let result = self
            .agent
            .get(&url)
            .set("x-apikey", &self.key.0)
            .set("accept", "application/json")
            .call();
        match result {
            Ok(resp) => {
                let status = resp.status();
                let answer = match resp.into_string() {
                    Ok(body) if status == 200 => match parse(&body) {
                        Ok(v) => Answer::Ok(v),
                        Err(e) => Answer::Invalid(e),
                    },
                    Ok(_) => Answer::Invalid(format!("unexpected answer: HTTP {status}")),
                    Err(e) => Answer::Network(format!("reading body failed: {}", e.kind())),
                };
                Response {
                    http_status: Some(status),
                    error_code: None,
                    answer,
                }
            }
            Err(ureq::Error::Status(status, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                let code = error_code(&body);
                let answer = classify(status, code.as_deref());
                Response {
                    http_status: Some(status),
                    error_code: code,
                    answer,
                }
            }
            // Only the kind: the transport error's text includes the URL.
            Err(ureq::Error::Transport(t)) => Response {
                http_status: None,
                error_code: None,
                answer: Answer::Network(t.kind().to_string()),
            },
        }
    }
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl VtApi for VtClient {
    fn file(&self, sha256: &str) -> Response<FileReport> {
        if !is_sha256(sha256) {
            return Response {
                http_status: None,
                error_code: None,
                answer: Answer::Invalid("not a SHA-256".into()),
            };
        }
        self.get(&format!("/files/{sha256}"), |body| {
            parse_file_report(body, sha256)
        })
    }

    fn daily_quota(&self) -> Response<(u32, u32)> {
        let path = format!("/users/{}/overall_quotas", self.key.0);
        self.get(&path, parse_daily_quota)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "SECRETKEY0123456789";
    const HASH: &str = "ae23f76254fbcd88d36ff5d15f958708638cb63e6cebdc1d30247aa559c2340f";
    const FIXTURE: &str = include_str!("../../../../../tests/fixtures/virustotal/onlinefix64.json");

    fn client(server: &mockito::Server) -> VtClient {
        VtClient::new(
            server.url(),
            ApiKey::new(KEY).unwrap(),
            Duration::from_secs(5),
        )
    }

    fn err_body(code: &str) -> String {
        format!(r#"{{"error":{{"code":"{code}","message":"x"}}}}"#)
    }

    #[test]
    fn key_is_never_printed() {
        let c = VtClient::new(
            PUBLIC_API,
            ApiKey::new(KEY).unwrap(),
            Duration::from_secs(1),
        );
        assert!(!format!("{c:?}").contains(KEY));
        assert!(ApiKey::new("bad key!").is_none());
        assert!(ApiKey::new("  ").is_none());
    }

    #[test]
    fn found_report_sends_key_in_header() {
        let mut s = mockito::Server::new();
        let m = s
            .mock("GET", format!("/files/{HASH}").as_str())
            .match_header("x-apikey", KEY)
            .with_status(200)
            .with_body(FIXTURE)
            .create();
        let r = client(&s).file(HASH);
        m.assert();
        assert!(matches!(r.answer, Answer::Ok(ref rep) if rep.stats.malicious == 39));
    }

    #[test]
    fn every_policy_row_is_classified() {
        let rows: Vec<(u16, Option<&str>, &str)> = vec![
            (404, Some("NotFoundError"), "NotFound"),
            (429, Some("QuotaExceededError"), "RateLimited"),
            (429, Some("TooManyRequestsError"), "RateLimited"),
            (500, None, "Server"),
            (502, None, "Server"),
            (503, Some("TransientError"), "Server"),
            (504, Some("DeadlineExceededError"), "Server"),
            (401, Some("WrongCredentialsError"), "Auth"),
            (401, Some("UserNotActiveError"), "Auth"),
            (401, Some("AuthenticationRequiredError"), "Auth"),
            (400, Some("BadRequestError"), "Client"),
            (403, Some("ForbiddenError"), "Client"),
            (409, Some("AlreadyExistsError"), "Client"),
            (424, Some("FailedDependencyError"), "Client"),
            (418, Some("SomethingNewError"), "Invalid"),
            (404, None, "Invalid"),
        ];
        for (status, code, want) in rows {
            let mut s = mockito::Server::new();
            let body = code
                .map(err_body)
                .unwrap_or_else(|| "<html>oops</html>".into());
            let _m = s
                .mock("GET", format!("/files/{HASH}").as_str())
                .with_status(status.into())
                .with_body(body)
                .create();
            let r = client(&s).file(HASH);
            let got = match &r.answer {
                Answer::Ok(_) => "Ok",
                Answer::NotFound => "NotFound",
                Answer::RateLimited => "RateLimited",
                Answer::Server => "Server",
                Answer::Network(_) => "Network",
                Answer::Auth => "Auth",
                Answer::Client => "Client",
                Answer::Invalid(_) => "Invalid",
            };
            assert_eq!(got, want, "HTTP {status} {code:?}");
            assert_eq!(r.http_status, Some(status));
            assert_eq!(r.error_code.as_deref(), code);
        }
    }

    #[test]
    fn invalid_json_on_200_is_invalid() {
        let mut s = mockito::Server::new();
        let _m = s
            .mock("GET", format!("/files/{HASH}").as_str())
            .with_status(200)
            .with_body("{not json")
            .create();
        assert!(matches!(client(&s).file(HASH).answer, Answer::Invalid(_)));
    }

    #[test]
    fn no_connection_is_network_and_hides_the_url() {
        // Port 9 on localhost: nothing listens.
        let c = VtClient::new(
            "http://127.0.0.1:9",
            ApiKey::new(KEY).unwrap(),
            Duration::from_secs(2),
        );
        match c.daily_quota().answer {
            Answer::Network(msg) => {
                assert!(!msg.contains(KEY) && !msg.contains("127.0.0.1"), "{msg}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn quota_endpoint() {
        let mut s = mockito::Server::new();
        let _m = s
            .mock("GET", format!("/users/{KEY}/overall_quotas").as_str())
            .with_status(200)
            .with_body(r#"{"data":{"api_requests_daily":{"user":{"used":500,"allowed":500}}}}"#)
            .create();
        assert_eq!(client(&s).daily_quota().answer, Answer::Ok((500, 500)));
    }

    #[test]
    fn redirects_are_not_followed() {
        let mut s = mockito::Server::new();
        let _m = s
            .mock("GET", format!("/files/{HASH}").as_str())
            .with_status(302)
            .with_header("location", "http://evil.example/")
            .create();
        assert!(matches!(client(&s).file(HASH).answer, Answer::Invalid(_)));
    }

    #[test]
    fn non_hash_is_rejected_before_any_request() {
        let c = VtClient::new(
            "http://127.0.0.1:9",
            ApiKey::new(KEY).unwrap(),
            Duration::from_secs(1),
        );
        assert!(matches!(c.file("../users/me").answer, Answer::Invalid(_)));
    }

    #[test]
    fn source_has_no_upload_path() {
        // D6: Vetto never uploads a file. Keep every write verb out of the client.
        let src = include_str!("client.rs");
        let code: String = src
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .to_lowercase();
        for banned in [
            ".post(",
            ".put(",
            ".patch(",
            ".delete(",
            "upload_url",
            "multipart",
            "send_bytes",
            "send_form",
        ] {
            assert!(!code.contains(banned), "found {banned}");
        }
    }
}
