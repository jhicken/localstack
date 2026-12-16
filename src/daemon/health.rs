use crate::types::HealthCheck;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Runs the check once. `Err` says why it failed, for the menu bar and logs.
pub async fn check(h: &HealthCheck) -> Result<(), String> {
    let t = Duration::from_secs_f64(h.timeout.unwrap_or(5.0).max(0.1));
    if h.kind == "http" {
        let url = h.url.clone().unwrap_or_default();
        return match url.strip_prefix("http://") {
            Some(rest) => timeout(t, http_get(rest))
                .await
                .unwrap_or_else(|_| Err(format!("{url} didn't answer within {}", secs(t)))),
            None => curl(&url, t).await,
        };
    }
    let host = h.host.clone().unwrap_or_else(|| "127.0.0.1".into());
    let port = h.port.unwrap_or(0);
    match timeout(t, TcpStream::connect((host.as_str(), port))).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("can't connect to {host}:{port} ({})", short_io(&e))),
        Err(_) => Err(format!("{host}:{port} didn't accept a connection within {}", secs(t))),
    }
}

fn secs(t: Duration) -> String {
    format!("{}s", (t.as_secs_f64() * 10.0).round() / 10.0)
}

fn short_io(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused => "connection refused".into(),
        _ => e.to_string(),
    }
}

fn status_ok(url: &str, code: u16) -> Result<(), String> {
    if code > 0 && code < 400 {
        Ok(())
    } else {
        Err(format!("{url} returned HTTP {code}"))
    }
}

async fn http_get(rest: &str) -> Result<(), String> {
    let url = format!("http://{rest}");
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = if hostport.contains(':') { hostport.to_string() } else { format!("{hostport}:80") };
    let mut s = TcpStream::connect(&addr).await.map_err(|e| format!("can't connect to {addr} ({})", short_io(&e)))?;
    let req = format!("GET {path} HTTP/1.0\r\nHost: {hostport}\r\nUser-Agent: lstack-health\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| format!("{url}: {e}"))?;
    let mut buf = [0u8; 64];
    let mut n = 0;
    while n < 12 {
        match s.read(&mut buf[n..]).await {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    // "HTTP/1.1 200 OK"
    let head = String::from_utf8_lossy(&buf[..n]);
    match head.split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok()) {
        Some(code) => status_ok(&url, code),
        None => Err(format!("{url} closed the connection without an HTTP response")),
    }
}

async fn curl(url: &str, t: Duration) -> Result<(), String> {
    let out = tokio::process::Command::new("curl")
        .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", "-k", "--max-time"])
        .arg(format!("{:.1}", t.as_secs_f64()))
        .arg(url)
        .output()
        .await
        .map_err(|e| format!("couldn't run curl: {e}"))?;
    match String::from_utf8_lossy(&out.stdout).trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("no response from {url} (curl exit {})", out.status.code().unwrap_or(-1))),
        Ok(code) => status_ok(url, code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_failure_says_why() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let h = HealthCheck { kind: "tcp".into(), port: Some(port), ..Default::default() };
        let err = check(&h).await.unwrap_err();
        assert!(err.contains(&format!("127.0.0.1:{port}")) && err.contains("refused"), "{err}");
    }
}
