//! Blocking HTTPS transport (`ureq` + rustls) for native clients. The
//! "async" here never actually suspends: callers drive the engine with a
//! trivial executor (`pollster::block_on`) on a background thread.

use std::time::Duration;

use super::{HttpRequest, HttpResponse, HttpTransport};

pub struct UreqTransport {
    agent: ureq::Agent,
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl UreqTransport {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // Firebase endpoints never redirect; following one could hand the
            // bearer token or refresh token to another host.
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(30)))
            .build();
        Self { agent: config.into() }
    }
}

impl HttpTransport for UreqTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, String> {
        super::firestore::check_egress(&request.url)?;
        let result = match request.method {
            "GET" | "DELETE" => {
                let mut builder = if request.method == "GET" {
                    self.agent.get(&request.url)
                } else {
                    self.agent.delete(&request.url)
                };
                for (name, value) in &request.headers {
                    builder = builder.header(name, value);
                }
                builder.call()
            }
            "POST" | "PATCH" => {
                let mut builder = if request.method == "POST" {
                    self.agent.post(&request.url)
                } else {
                    self.agent.patch(&request.url)
                };
                for (name, value) in &request.headers {
                    builder = builder.header(name, value);
                }
                builder.send(request.body.as_deref().unwrap_or(""))
            }
            other => return Err(format!("unsupported HTTP method {other}")),
        };
        let mut response = result.map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let body = response.body_mut().read_to_string().map_err(|e| e.to_string())?;
        Ok(HttpResponse { status, body })
    }
}
