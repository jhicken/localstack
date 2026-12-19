//! A Paasalong instance (self-hosted PaaS) shown as one more machine, next to paired Macs. Its services are
//! polled over Paasalong's HTTP API (`/api/v1/services`, bearer `pat_…` token), mapped onto `ServiceState`
//! and published as `Event::Peer` tagged with the machine id [`ID`], so the app, web dashboard, CLI and TUI
//! show them like a paired Mac's. Logs, metrics and start/stop/restart/deploy are proxied on demand.
//! Paired Macs see it too (as `<this-mac>-paasalong`) unless `share` is off; their control grant applies.
//!
//! The token lives only in `paasalong.json` (mode 0600): it is never logged, returned or sent to peers.
use super::server::ApiErr;
use super::supervisor::{Event, Sup};
use crate::paths::{self, now_ms};
use crate::types::{LogLine, MetricSample, ServiceConfig, ServiceState, ServiceUrl, SystemSample};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Machine id of the Paasalong instance in `/api/machines` and in events.
pub const ID: &str = "paasalong";
pub const DEFAULT_URL: &str = "http://127.0.0.1:7171";
const POLL_SECS: u64 = 5;
/// Per-service metric history kept here (an hour at the poll cadence).
const HISTORY: usize = 720;
const SYSTEM_HISTORY: usize = 300;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    pub url: String,
    pub token: String,
    pub enabled: bool,
    /// Display name (default: the Paasalong host's name).
    pub name: String,
    /// Pass its services along to paired Macs (they still need their control grant to start/stop).
    pub share: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { url: DEFAULT_URL.into(), token: String::new(), enabled: true, name: String::new(), share: true }
    }
}

fn file() -> std::path::PathBuf {
    paths::home().join("paasalong.json")
}

pub fn load() -> Option<Config> {
    let c: Config = serde_json::from_slice(&std::fs::read(file()).ok()?).ok()?;
    (!c.url.is_empty()).then_some(c)
}

fn save(c: &Config) -> std::io::Result<()> {
    let path = file();
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(serde_json::to_string_pretty(c).unwrap_or_default().as_bytes())?;
    std::fs::rename(tmp, path)
}

/// `host:port`, `http://host:port/` → `http://host:port`.
pub fn normalize_url(u: &str) -> Result<String, String> {
    let u = u.trim().trim_end_matches('/');
    if u.is_empty() {
        return Err(format!("Paasalong URL required (e.g. {DEFAULT_URL})"));
    }
    let u = if u.contains("://") { u.to_string() } else { format!("http://{u}") };
    match u.split_once("://") {
        Some(("http", rest)) if !rest.is_empty() => Ok(u),
        Some(("https", _)) => Err("https isn't supported yet: use the instance's http:// address (e.g. on the LAN or through an SSH tunnel)".into()),
        _ => Err(format!("unsupported Paasalong URL {u:?} (use http://host:port)")),
    }
}

fn url_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    auth.rsplit_once(':').filter(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()).map_or(auth, |(h, _)| h).to_string()
}

// ------------------------------------------------------------------ mapping

/// Paasalong service status → (LStack status, health).
pub fn map_status(s: &str) -> (&'static str, &'static str) {
    match s {
        "running" => ("running", "healthy"),
        "degraded" => ("running", "unhealthy"),
        "deploying" => ("starting", "none"),
        "crashed" => ("crashed", "none"),
        "failed" => ("errored", "none"),
        _ => ("stopped", "none"),
    }
}

/// Unix seconds or milliseconds (or RFC 3339) → ms.
fn ts_ms(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_f64().map(|f| if f.abs() < 1e11 { (f * 1000.0) as i64 } else { f as i64 }),
        Value::String(s) => paths::parse_iso(s),
        _ => None,
    }
}

fn sample(v: &Value) -> Option<MetricSample> {
    if !v.is_object() {
        return None;
    }
    Some(MetricSample {
        ts: ts_ms(&v["at"]).unwrap_or_else(now_ms),
        cpu: v["cpu_percent"].as_f64().unwrap_or(0.0),
        mem: v["memory_bytes"].as_f64().unwrap_or(0.0),
        net_rx: None,
        net_tx: None,
    })
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_".contains(c) { c } else { '-' }).collect()
}

/// LStack names for Paasalong services (same order): `project.slug`, or `project.environment.slug`
/// where that alone would be ambiguous.
pub fn names(list: &[Value]) -> Vec<String> {
    let s = |v: &Value, k: &str| clean(v[k].as_str().unwrap_or(""));
    let base: Vec<String> = list
        .iter()
        .map(|v| {
            let slug = s(v, "slug");
            let slug = if slug.is_empty() { s(v, "id") } else { slug };
            let p = s(v, "project_slug");
            if p.is_empty() { slug } else { format!("{p}.{slug}") }
        })
        .collect();
    let mut out: Vec<String> = list
        .iter()
        .zip(&base)
        .map(|(v, b)| {
            let env = s(v, "environment_slug");
            if base.iter().filter(|x| *x == b).count() > 1 && !env.is_empty() {
                match b.split_once('.') {
                    Some((p, slug)) => format!("{p}.{env}.{slug}"),
                    None => format!("{env}.{b}"),
                }
            } else {
                b.clone()
            }
        })
        .collect();
    // Still the same (e.g. no environment given): number them.
    for i in 0..out.len() {
        if out[..i].contains(&out[i]) {
            let mut n = 2;
            while out.contains(&format!("{}-{n}", out[i])) {
                n += 1;
            }
            out[i] = format!("{}-{n}", out[i]);
        }
    }
    out.into_iter().map(|n| n.chars().take(120).collect()).collect()
}

/// One Paasalong `ServiceView` as an LStack service on machine [`ID`].
pub fn map_service(v: &Value, name: &str) -> ServiceState {
    let pa_status = v["status"].as_str().unwrap_or("new");
    let (status, health) = map_status(pa_status);
    let instances: &[Value] = v["instances"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let replicas = v["spec"]["replicas"].as_u64().unwrap_or(1);
    let up = instances.iter().filter(|i| i["status"] == "running").count();
    let health_reason = (health == "unhealthy").then(|| format!("degraded: {up}/{replicas} instances running"));
    let runtime = v["runtime"].as_str().or(v["spec"]["runtime"].as_str()).unwrap_or("").to_string();
    let mut tags: Vec<String> = ["project_slug", "environment_slug"].iter().filter_map(|k| v[k].as_str()).map(String::from).collect();
    if !runtime.is_empty() {
        tags.push(runtime.clone());
    }
    let mut urls = vec![];
    for (k, label) in [("url", "Paasalong"), ("lan_url", "LAN"), ("direct_url", "direct")] {
        if let Some(u) = v[k].as_str().filter(|u| !u.is_empty()) {
            if urls.iter().all(|x: &ServiceUrl| x.url != u) {
                let host = url_host(u);
                let local_only = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]") || host.ends_with(".localhost");
                urls.push(ServiceUrl { url: u.to_string(), label: Some(label.into()), source: "config".into(), local_only, ..Default::default() });
            }
        }
    }
    let started_at = (status == "running").then(|| instances.iter().filter(|i| i["status"] == "running").filter_map(|i| ts_ms(&i["started_at"])).min()).flatten();
    let crashed = instances.iter().find(|i| i["status"] == "crashed");
    let last_error = match pa_status {
        "failed" | "crashed" => {
            let d = &v["latest_deployment"];
            ["error", "message", "status_reason"].iter().find_map(|k| d[k].as_str()).map(String::from).or_else(|| Some(format!("Paasalong reports {pa_status}")))
        }
        _ => None,
    };
    let display = v["name"].as_str().filter(|n| !n.is_empty()).unwrap_or(name);
    let description = Some(if runtime.is_empty() { display.to_string() } else { format!("{display} · {runtime} on Paasalong") });
    ServiceState {
        name: name.to_string(),
        kind: ID.into(),
        description: description.clone(),
        autostart: false,
        tags: tags.clone(),
        status: status.into(),
        health: health.into(),
        health_reason,
        started_at,
        exit_code: crashed.and_then(|i| i["exit_code"].as_i64()).map(|c| c as i32),
        restarts: instances.iter().filter_map(|i| i["restarts"].as_u64()).sum::<u64>() as u32,
        last_error,
        metrics: (status == "running").then(|| sample(&v["sample"])).flatten(),
        urls,
        machine: Some(ID.into()),
        config: ServiceConfig { name: name.to_string(), kind: ID.into(), description, tags: Some(tags), detect_urls: Some(false), ..Default::default() },
        ..Default::default()
    }
}

/// A Paasalong log line (`{ts, stream, source, line}`; other spellings accepted) as an LStack one.
pub fn log_line(v: &Value) -> LogLine {
    let text = ["line", "text", "message", "msg"].iter().find_map(|k| v[k].as_str()).map(String::from).unwrap_or_else(|| if let Value::String(s) = v { s.clone() } else { v.to_string() });
    let stream = match v["stream"].as_str() {
        Some("stderr") => "stderr",
        Some("system" | "build") => "system",
        _ => "stdout",
    };
    let ts = ["ts", "at", "time", "timestamp"].iter().find_map(|k| ts_ms(&v[*k])).unwrap_or_else(now_ms);
    LogLine { ts, stream: stream.into(), line: crate::scrub::scrub_string(text), pos: None }
}

/// The array in a response (`[...]`, or `{services|items|lines|data: [...]}`).
fn array(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        mut o => ["services", "items", "lines", "data", "samples"].iter().find_map(|k| o.get_mut(*k).map(Value::take)).and_then(|v| if let Value::Array(a) = v { Some(a) } else { None }).unwrap_or_default(),
    }
}

/// Keep at most `points` samples, evenly spread.
fn thin(v: Vec<MetricSample>, points: usize) -> Vec<MetricSample> {
    if points == 0 || v.len() <= points {
        return v;
    }
    let step = v.len() as f64 / points as f64;
    (0..points).map(|i| v[((i as f64 * step) as usize).min(v.len() - 1)]).collect()
}

// ------------------------------------------------------------------ HTTP

type Failure = (u16, String);

struct Api {
    base: String,
    token: String,
    agent: ureq::Agent,
}

impl Api {
    fn new(c: &Config) -> Api {
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(3)).timeout(Duration::from_secs(15)).build();
        Api { base: c.url.trim_end_matches('/').to_string(), token: c.token.clone(), agent }
    }

    fn failure(&self, e: ureq::Error) -> Failure {
        match e {
            ureq::Error::Status(code, r) => {
                let v: Value = r.into_json().unwrap_or(Value::Null);
                let msg = v["error"]["message"].as_str().or(v["error"].as_str()).or(v["message"].as_str()).map(String::from);
                let msg = match (code, msg) {
                    (401, _) => "Paasalong rejected the token (create one with: paasalong tokens create lstack --scope read)".into(),
                    (403, m) => format!("the token isn't allowed to do that{}", m.map(|m| format!(" ({m})")).unwrap_or_else(|| " (actions need the write scope)".into())),
                    (_, Some(m)) => m,
                    (c, None) => format!("Paasalong answered HTTP {c}"),
                };
                (code, crate::scrub::scrub_string(msg))
            }
            ureq::Error::Transport(t) => (0, format!("can't reach Paasalong at {}: {}", self.base, t.kind())),
        }
    }

    fn req(&self, method: &str, path: &str) -> ureq::Request {
        self.agent.request(method, &format!("{}{path}", self.base)).set("Authorization", &format!("Bearer {}", self.token)).set("Accept", "application/json")
    }

    fn get(&self, path: &str) -> Result<Value, Failure> {
        let r = self.req("GET", path).call().map_err(|e| self.failure(e))?;
        r.into_json().map_err(|e| (502, format!("Paasalong sent an unexpected answer: {e}")))
    }

    fn post(&self, path: &str) -> Result<Value, Failure> {
        let r = self.req("POST", path).send_json(json!({})).map_err(|e| self.failure(e))?;
        let mut s = String::new();
        let _ = r.into_reader().take(1 << 20).read_to_string(&mut s);
        Ok(serde_json::from_str(&s).unwrap_or(Value::Null))
    }

    fn stream(&self, path: &str) -> Result<Box<dyn Read + Send>, Failure> {
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(3)).build();
        let r = agent
            .get(&format!("{}{path}", self.base))
            .set("Authorization", &format!("Bearer {}", self.token))
            .set("Accept", "text/event-stream")
            .call()
            .map_err(|e| self.failure(e))?;
        Ok(Box::new(r.into_reader()))
    }
}

fn api_err((code, msg): Failure) -> ApiErr {
    ApiErr::new(if code == 0 || code == 401 { 502 } else { code }, format!("{ID}: {msg}"))
}

/// Paasalong's `line` SSE events re-shaped into LStack's `log` events (what the app and dashboard read).
struct SseLogs<R> {
    inner: R,
    out: Vec<u8>,
    pos: usize,
    event: String,
}

impl<R: BufRead> Read for SseLogs<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.out.len() {
            self.out.clear();
            self.pos = 0;
            let mut line = String::new();
            if self.inner.read_line(&mut line)? == 0 {
                return Ok(0);
            }
            let l = line.trim_end_matches(['\r', '\n']);
            if let Some(e) = l.strip_prefix("event:") {
                self.event = e.trim().to_string();
            } else if let Some(d) = l.strip_prefix("data:") {
                if matches!(self.event.as_str(), "line" | "log" | "message") {
                    let v: Value = serde_json::from_str(d.trim()).unwrap_or_else(|_| json!(d.trim()));
                    self.out = format!("event: log\ndata: {}\n\n", serde_json::to_string(&log_line(&v)).unwrap_or_default()).into_bytes();
                }
            } else if l.starts_with(':') {
                self.out = b": ping\n\n".to_vec();
            } else if l.is_empty() {
                self.event = "message".into();
            }
        }
        let n = buf.len().min(self.out.len() - self.pos);
        buf[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

// ------------------------------------------------------------------ state

struct Inner {
    cfg: Option<Config>,
    /// Bumped whenever the connection changes, so a poll that started before is thrown away.
    gen: u64,
    status: &'static str,
    error: Option<String>,
    services: BTreeMap<String, ServiceState>,
    /// LStack name → Paasalong service id.
    ids: HashMap<String, String>,
    history: HashMap<String, VecDeque<MetricSample>>,
    info: Value,
    system: VecDeque<SystemSample>,
    last_seen: Option<i64>,
}

pub struct Paasalong {
    inner: Mutex<Inner>,
    sup: Arc<Sup>,
    kick: AtomicBool,
    stop: AtomicBool,
}

impl Paasalong {
    pub fn new(sup: Arc<Sup>) -> Arc<Self> {
        let cfg = load();
        let status = if cfg.as_ref().is_some_and(|c| c.enabled) { "connecting" } else { "disabled" };
        let p = Arc::new(Paasalong {
            inner: Mutex::new(Inner {
                cfg,
                gen: 0,
                status,
                error: None,
                services: BTreeMap::new(),
                ids: HashMap::new(),
                history: HashMap::new(),
                info: Value::Null,
                system: VecDeque::new(),
                last_seen: None,
            }),
            sup,
            kick: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        let me = p.clone();
        std::thread::Builder::new().name("paasalong".into()).spawn(move || me.run()).ok();
        p
    }

    fn emit(&self, event: &str, data: Value) {
        let _ = self.sup.events.send(Event::Peer(Arc::new(super::peers::PeerMsg { machine: ID.into(), event: event.into(), data })));
    }

    fn run(self: Arc<Self>) {
        while !self.stop.load(Ordering::Relaxed) {
            let (cfg, gen) = {
                let g = self.inner.lock().unwrap();
                (g.cfg.clone().filter(|c| c.enabled), g.gen)
            };
            if let Some(cfg) = cfg {
                self.poll(&cfg, gen);
            }
            for _ in 0..POLL_SECS * 10 {
                if self.stop.load(Ordering::Relaxed) || self.kick.swap(false, Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn poll(&self, cfg: &Config, gen: u64) {
        let api = Api::new(cfg);
        match api.get("/api/v1/services") {
            Ok(v) => {
                let info = api.get("/api/v1/system").unwrap_or(Value::Null);
                self.apply(gen, array(v), info);
            }
            Err((code, e)) => self.set_status(gen, if matches!(code, 401 | 403) { "unauthorized" } else { "offline" }, Some(e)),
        }
    }

    fn set_status(&self, gen: u64, status: &'static str, error: Option<String>) {
        let summary = {
            let mut g = self.inner.lock().unwrap();
            if g.gen != gen || (g.status == status && g.error == error) {
                return;
            }
            if status != "online" && g.status == "online" {
                println!("{} paasalong: {}", paths::iso(now_ms()), error.as_deref().unwrap_or(status));
            }
            g.status = status;
            g.error = error;
            if status != "online" {
                g.services.values_mut().for_each(|s| s.metrics = None);
            }
            summary(&g)
        };
        self.emit("machine", summary);
    }

    fn apply(&self, gen: u64, list: Vec<Value>, info: Value) {
        let names = names(&list);
        let mut msgs: Vec<(&str, Value)> = vec![];
        let came_online;
        {
            let mut g = self.inner.lock().unwrap();
            if g.gen != gen {
                return;
            }
            came_online = g.status != "online";
            g.status = "online";
            g.error = None;
            g.last_seen = Some(now_ms());
            if !info.is_null() {
                g.info = info;
            }
            let mut services = BTreeMap::new();
            let mut ids = HashMap::new();
            for (v, n) in list.iter().zip(&names) {
                let s = map_service(v, n);
                if let Some(id) = v["id"].as_str() {
                    ids.insert(n.clone(), id.to_string());
                }
                if let Some(m) = s.metrics {
                    let h = g.history.entry(n.clone()).or_default();
                    if h.back().is_none_or(|l| m.ts > l.ts) {
                        h.push_back(m);
                        if h.len() > HISTORY {
                            h.pop_front();
                        }
                    }
                }
                services.insert(n.clone(), s);
            }
            g.history.retain(|n, _| services.contains_key(n));
            let strip = |s: &ServiceState| {
                let mut v = serde_json::to_value(s).unwrap_or(Value::Null);
                v["metrics"] = Value::Null;
                v
            };
            if came_online || !services.keys().eq(g.services.keys()) {
                msgs.push(("snapshot", json!({ "services": services.values().collect::<Vec<_>>(), "configErrors": [] })));
            } else {
                for (n, s) in &services {
                    let old = &g.services[n];
                    if strip(old) != strip(s) {
                        msgs.push(("service", json!(s)));
                    } else if let Some(m) = s.metrics.filter(|m| Some(m) != old.metrics.as_ref()) {
                        msgs.push(("metrics", json!({ "name": n, "metrics": m })));
                    }
                }
            }
            g.services = services;
            g.ids = ids;
            let cores = g.info["host_cpus"].as_f64().filter(|c| *c > 0.0).unwrap_or(1.0);
            let (ls_cpu, ls_mem) = g.services.values().filter_map(|s| s.metrics).fold((0.0, 0.0), |(c, m), x| (c + x.cpu, m + x.mem));
            let ls_cpu = (ls_cpu / cores).min(100.0);
            // Paasalong reports the host's load average, not its CPU use: the closest whole-machine figure there is.
            let load = g.info["host_load"][0].as_f64().map(|l| (l / cores * 100.0).min(100.0));
            let sample = SystemSample {
                ts: now_ms(),
                cpu: load.unwrap_or(ls_cpu).max(ls_cpu),
                mem: g.info["host_memory_used"].as_f64().unwrap_or(ls_mem).max(ls_mem),
                ls_cpu,
                ls_mem,
            };
            g.system.push_back(sample);
            if g.system.len() > SYSTEM_HISTORY {
                g.system.pop_front();
            }
            msgs.push(("system", json!(sample)));
            if came_online {
                msgs.insert(0, ("machine", summary(&g)));
                println!("{} paasalong: connected to {} ({} service(s))", paths::iso(now_ms()), g.cfg.as_ref().map(|c| c.url.as_str()).unwrap_or("?"), g.services.len());
            }
        }
        for (ev, d) in msgs {
            self.emit(ev, d);
        }
    }

    // ------------------------------------------------------------ API

    /// Passed along to paired Macs.
    pub fn shared(&self) -> bool {
        self.inner.lock().unwrap().cfg.as_ref().is_some_and(|c| c.enabled && c.share)
    }

    /// The machine entry (as in `/api/machines`), when connected.
    pub fn entry(&self) -> Option<Value> {
        let g = self.inner.lock().unwrap();
        g.cfg.as_ref()?;
        Some(full(&g))
    }

    /// Settings view (never the token).
    pub fn status(&self) -> Value {
        let g = self.inner.lock().unwrap();
        let Some(c) = &g.cfg else {
            return json!({ "configured": false, "status": "disabled", "url": DEFAULT_URL, "enabled": false, "share": true, "hasToken": false, "machine": ID });
        };
        json!({
            "configured": true,
            "machine": ID,
            "url": c.url,
            "name": c.name,
            "displayName": display_name(&g),
            "enabled": c.enabled,
            "share": c.share,
            "hasToken": !c.token.is_empty(),
            "status": g.status,
            "error": g.error,
            "hostname": g.info["hostname"],
            "version": g.info["version"],
            "services": g.services.len(),
            "running": g.services.values().filter(|s| s.status == "running").count(),
            "lastSeen": g.last_seen,
        })
    }

    fn saved(&self) -> Option<Config> {
        self.inner.lock().unwrap().cfg.clone()
    }

    /// Check a URL + token (unsaved values fall back to the saved ones). Blocking.
    pub fn test(&self, body: &Value) -> Result<Value, ApiErr> {
        let cfg = self.merge(body)?;
        let api = Api::new(&cfg);
        let n = array(api.get("/api/v1/services").map_err(api_err)?).len();
        let sys = api.get("/api/v1/system").unwrap_or(Value::Null);
        Ok(json!({ "ok": true, "url": cfg.url, "services": n, "hostname": sys["hostname"], "version": sys["version"] }))
    }

    /// `{url?, token?, name?, enabled?, share?}` over the saved settings (or the defaults).
    fn merge(&self, body: &Value) -> Result<Config, ApiErr> {
        let mut c = self.saved().unwrap_or_default();
        if let Some(u) = body["url"].as_str() {
            let u = normalize_url(u).map_err(|e| ApiErr::new(400, e))?;
            if u != c.url {
                // Never send one instance's token to another address.
                c.token.clear();
                c.url = u;
            }
        }
        if let Some(t) = body["token"].as_str().map(str::trim).filter(|t| !t.is_empty()) {
            if t.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
                return Err(ApiErr::new(400, "that token doesn't look right"));
            }
            c.token = t.to_string();
        }
        if let Some(n) = body["name"].as_str() {
            c.name = n.trim().chars().take(64).collect();
        }
        if let Some(b) = body["enabled"].as_bool() {
            c.enabled = b;
        }
        if let Some(b) = body["share"].as_bool() {
            c.share = b;
        }
        if c.token.is_empty() {
            return Err(ApiErr::new(400, "Paasalong token required (paasalong tokens create lstack --scope read)"));
        }
        Ok(c)
    }

    /// Save the connection (checked first unless `skipTest`) and start polling it. Blocking.
    pub fn connect(&self, body: &Value) -> Result<Value, ApiErr> {
        let cfg = self.merge(body)?;
        if cfg.enabled && !body["skipTest"].as_bool().unwrap_or(false) {
            self.test(&json!({ "url": cfg.url, "token": cfg.token }))?;
        }
        save(&cfg).map_err(|e| ApiErr::new(500, format!("cannot save paasalong.json: {e}")))?;
        let summary = {
            let mut g = self.inner.lock().unwrap();
            let same_target = g.cfg.as_ref().is_some_and(|o| o.url == cfg.url && o.token == cfg.token);
            g.gen += 1;
            g.status = if cfg.enabled { "connecting" } else { "disabled" };
            g.error = None;
            if !same_target || !cfg.enabled {
                g.services.clear();
                g.ids.clear();
                g.history.clear();
                g.system.clear();
                g.info = Value::Null;
            }
            g.cfg = Some(cfg);
            summary(&g)
        };
        self.emit("machine", summary);
        self.kick.store(true, Ordering::SeqCst);
        println!("{} paasalong: connection saved", paths::iso(now_ms()));
        Ok(self.status())
    }

    pub fn disconnect(&self) -> Result<(), ApiErr> {
        match std::fs::remove_file(file()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(ApiErr::new(500, format!("cannot remove paasalong.json: {e}"))),
            _ => {}
        }
        {
            let mut g = self.inner.lock().unwrap();
            g.gen += 1;
            g.cfg = None;
            g.status = "disabled";
            g.error = None;
            g.services.clear();
            g.ids.clear();
            g.history.clear();
            g.system.clear();
            g.info = Value::Null;
        }
        self.emit("removed-machine", json!({ "name": ID }));
        println!("{} paasalong: disconnected", paths::iso(now_ms()));
        Ok(())
    }

    fn api(&self) -> Result<Api, ApiErr> {
        let g = self.inner.lock().unwrap();
        let c = g.cfg.as_ref().ok_or_else(|| ApiErr::new(404, "Paasalong isn't connected (lstack paasalong connect)"))?;
        if !c.enabled {
            return Err(ApiErr::new(502, "the Paasalong connection is turned off"));
        }
        Ok(Api::new(c))
    }

    fn id_of(&self, name: &str) -> Result<String, ApiErr> {
        self.inner.lock().unwrap().ids.get(name).cloned().ok_or_else(|| ApiErr::new(404, format!("no service named {name:?} on Paasalong")))
    }

    /// Requests in the peer API's shape (`/services/<name>[/logs|/metrics|/<action>]`), answered from the
    /// cache or proxied to Paasalong. Blocking.
    pub fn call(&self, method: &str, path: &str) -> Result<Value, ApiErr> {
        let (p, query) = path.split_once('?').unwrap_or((path, ""));
        let q: HashMap<&str, String> = query.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k, pct_decode(v))).collect();
        let parts: Vec<String> = p.trim_matches('/').split('/').map(pct_decode).collect();
        match (method, parts.iter().map(String::as_str).collect::<Vec<_>>().as_slice()) {
            ("GET", ["settings"]) => Ok(json!({})),
            ("GET", ["services"]) => {
                let g = self.inner.lock().unwrap();
                Ok(json!({ "services": g.services.values().collect::<Vec<_>>(), "configErrors": [] }))
            }
            ("GET", ["services", name]) => self.service(name),
            ("GET", ["services", name, "logs"]) => {
                if q.contains_key("before") {
                    return Ok(json!({ "lines": [] }));
                }
                let tail = q.get("tail").and_then(|t| t.parse::<usize>().ok()).unwrap_or(200).min(5000);
                let id = self.id_of(name)?;
                let v = self.api()?.get(&format!("/api/v1/services/{}/logs?tail={tail}", enc(&id))).map_err(api_err)?;
                Ok(json!({ "lines": array(v).iter().map(log_line).collect::<Vec<_>>() }))
            }
            ("GET", ["services", name, "metrics"]) => {
                let since = now_ms() - super::server::parse_duration(q.get("range").map(String::as_str).unwrap_or("1h"));
                let points = q.get("points").and_then(|p| p.parse().ok()).unwrap_or(120);
                let id = self.id_of(name)?;
                let remote: Option<Vec<MetricSample>> = self.api()?.get(&format!("/api/v1/services/{}/metrics", enc(&id))).ok().map(|v| array(v).iter().filter_map(sample).collect());
                let mut samples = match remote.filter(|r| !r.is_empty()) {
                    Some(r) => r,
                    None => self.inner.lock().unwrap().history.get(*name).map(|h| h.iter().copied().collect()).unwrap_or_default(),
                };
                samples.retain(|s| s.ts >= since);
                samples.sort_by_key(|s| s.ts);
                Ok(json!({ "samples": thin(samples, points) }))
            }
            ("POST", ["services", name, action]) if matches!(*action, "start" | "stop" | "restart" | "deploy") => {
                let id = self.id_of(name)?;
                self.api()?.post(&format!("/api/v1/services/{}/{action}", enc(&id))).map_err(api_err)?;
                let s = {
                    let mut g = self.inner.lock().unwrap();
                    let s = g.services.get_mut(*name).ok_or_else(|| ApiErr::new(404, format!("no service named {name:?} on Paasalong")))?;
                    s.status = if *action == "stop" { "stopping" } else { "starting" }.into();
                    s.health = "none".into();
                    s.metrics = None;
                    s.clone()
                };
                println!("{} paasalong: {action} {name}", paths::iso(now_ms()));
                self.emit("service", json!(s));
                self.kick.store(true, Ordering::SeqCst);
                Ok(json!(s))
            }
            _ => Err(ApiErr::new(404, format!("{method} {p} isn't available for Paasalong services"))),
        }
    }

    fn service(&self, name: &str) -> Result<Value, ApiErr> {
        let g = self.inner.lock().unwrap();
        g.services.get(name).map(|s| json!(s)).ok_or_else(|| ApiErr::new(404, format!("no service named {name:?} on Paasalong")))
    }

    /// `/services/<name>/logs/stream?tail=N` as LStack log SSE. Blocking (connects).
    pub fn stream(&self, path: &str) -> Result<Box<dyn Read + Send>, ApiErr> {
        let (p, query) = path.split_once('?').unwrap_or((path, ""));
        let name = p.strip_prefix("/services/").and_then(|r| r.strip_suffix("/logs/stream")).map(pct_decode).ok_or_else(|| ApiErr::new(404, "not found"))?;
        let tail = query.split('&').find_map(|kv| kv.strip_prefix("tail=")).and_then(|t| t.parse::<usize>().ok()).unwrap_or(200).min(5000);
        let id = self.id_of(&name)?;
        let rd = self.api()?.stream(&format!("/api/v1/services/{}/logs/stream?tail={tail}", enc(&id))).map_err(api_err)?;
        let head = std::io::Cursor::new(b": connected\n\n".to_vec());
        Ok(Box::new(head.chain(SseLogs { inner: BufReader::new(rd), out: vec![], pos: 0, event: "message".into() })))
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(x) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn display_name(g: &Inner) -> String {
    let n = g.cfg.as_ref().map(|c| c.name.clone()).unwrap_or_default();
    if !n.is_empty() {
        return n;
    }
    match g.info["hostname"].as_str().filter(|h| !h.is_empty()) {
        Some(h) => format!("Paasalong · {}", h.strip_suffix(".local").unwrap_or(h)),
        None => "Paasalong".into(),
    }
}

fn summary(g: &Inner) -> Value {
    let url = g.cfg.as_ref().map(|c| c.url.clone()).unwrap_or_default();
    json!({
        "name": ID,
        "kind": ID,
        "displayName": display_name(g),
        "local": false,
        "url": url,
        "address": url,
        "status": g.status,
        "error": g.error,
        "hostname": g.info["hostname"],
        "version": g.info["version"],
        "grants": { "control": true, "tunnel": "none" },
        "allowControl": true,
        "lastSeen": g.last_seen,
        "shared": g.cfg.as_ref().is_some_and(|c| c.share),
    })
}

fn full(g: &Inner) -> Value {
    let mut v = summary(g);
    v["services"] = json!(g.services.values().collect::<Vec<_>>());
    v["configErrors"] = json!([]);
    v["processes"] = json!([]);
    v["system"] = json!({
        "cores": g.info["host_cpus"],
        "memTotal": g.info["host_memory_total"],
        "samples": g.system.iter().rev().take(120).rev().collect::<Vec<_>>(),
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(project: &str, env: &str, slug: &str, status: &str) -> Value {
        json!({ "id": format!("{project}-{env}-{slug}"), "slug": slug, "name": slug, "project_slug": project, "environment_slug": env, "status": status,
                "runtime": "container", "spec": { "replicas": 2 }, "instances": [] })
    }

    #[test]
    fn statuses() {
        assert_eq!(map_status("running"), ("running", "healthy"));
        assert_eq!(map_status("degraded"), ("running", "unhealthy"));
        assert_eq!(map_status("deploying"), ("starting", "none"));
        assert_eq!(map_status("crashed"), ("crashed", "none"));
        assert_eq!(map_status("failed"), ("errored", "none"));
        assert_eq!(map_status("stopped"), ("stopped", "none"));
        assert_eq!(map_status("new"), ("stopped", "none"));
        assert_eq!(map_status("whatever"), ("stopped", "none"));
    }

    #[test]
    fn maps_a_service() {
        let mut v = svc("blog", "production", "web", "degraded");
        v["url"] = json!("http://web.blog.localhost:7171");
        v["lan_url"] = json!("http://web-blog.local:7171");
        v["direct_url"] = json!("http://web.blog.localhost:7171");
        v["instances"] = json!([{ "status": "running", "started_at": 1_700_000_000, "restarts": 2 }, { "status": "crashed", "exit_code": 137, "restarts": 1 }]);
        v["sample"] = json!({ "at": 1_700_000_100, "cpu_percent": 150.0, "memory_bytes": 1024, "instances": 1 });
        let s = map_service(&v, "blog.web");
        assert_eq!((s.status.as_str(), s.health.as_str()), ("running", "unhealthy"));
        assert_eq!(s.health_reason.as_deref(), Some("degraded: 1/2 instances running"));
        assert_eq!(s.machine.as_deref(), Some(ID));
        assert_eq!(s.kind, ID);
        assert_eq!(s.restarts, 3);
        assert_eq!(s.exit_code, Some(137));
        assert_eq!(s.started_at, Some(1_700_000_000_000));
        let m = s.metrics.unwrap();
        assert_eq!((m.ts, m.cpu, m.mem), (1_700_000_100_000, 150.0, 1024.0));
        assert_eq!(s.urls.len(), 2, "duplicate URLs are dropped");
        assert!(s.urls[0].local_only && !s.urls[1].local_only);
        let stopped = map_service(&svc("blog", "production", "web", "stopped"), "blog.web");
        assert!(stopped.metrics.is_none() && stopped.urls.is_empty());
        let failed = map_service(&svc("blog", "production", "web", "failed"), "blog.web");
        assert_eq!((failed.status.as_str(), failed.last_error.is_some()), ("errored", true));
    }

    #[test]
    fn unique_names() {
        let list = vec![svc("blog", "production", "web", "running"), svc("blog", "staging", "web", "running"), svc("shop", "production", "api", "running"), json!({ "id": "x y", "status": "new" })];
        assert_eq!(names(&list), vec!["blog.production.web", "blog.staging.web", "shop.api", "x-y"]);
        let same = vec![json!({ "slug": "a" }), json!({ "slug": "a" })];
        assert_eq!(names(&same), vec!["a", "a-2"]);
    }

    #[test]
    fn config_and_urls() {
        assert_eq!(normalize_url("127.0.0.1:7171/").unwrap(), "http://127.0.0.1:7171");
        assert_eq!(normalize_url(" http://pa.lan:7171 ").unwrap(), "http://pa.lan:7171");
        assert!(normalize_url("https://pa.example.com").is_err());
        assert!(normalize_url("ftp://x").is_err());
        assert!(normalize_url("").is_err());
        let c: Config = serde_json::from_str(r#"{"url":"http://x:1","token":"pat_1"}"#).unwrap();
        assert!(c.enabled && c.share && c.name.is_empty());
        assert_eq!(url_host("http://web.blog.localhost:7171/x"), "web.blog.localhost");
        assert_eq!(pct_decode("blog.web%2Fx%20y"), "blog.web/x y");
        assert_eq!(pct_decode("100%"), "100%");
    }

    #[test]
    fn logs_and_streams() {
        let l = log_line(&json!({ "ts": 1_700_000_000_000i64, "stream": "build", "source": "deploy #4", "line": "hello" }));
        assert_eq!((l.ts, l.stream.as_str(), l.line.as_str()), (1_700_000_000_000, "system", "hello"));
        assert_eq!(log_line(&json!({ "message": "m", "stream": "stderr" })).line, "m");
        let sse = "event: line\ndata: {\"ts\":1700000000000,\"stream\":\"stdout\",\"line\":\"a\"}\n\n: keep-alive\n\nevent: done\ndata: x\n\n";
        let mut out = String::new();
        SseLogs { inner: BufReader::new(sse.as_bytes()), out: vec![], pos: 0, event: "message".into() }.read_to_string(&mut out).unwrap();
        assert_eq!(out, "event: log\ndata: {\"ts\":1700000000000,\"stream\":\"stdout\",\"line\":\"a\"}\n\n: ping\n\n");
        let s: Vec<MetricSample> = (0..10).map(|i| MetricSample { ts: i, ..Default::default() }).collect();
        assert_eq!(thin(s.clone(), 5).iter().map(|s| s.ts).collect::<Vec<_>>(), vec![0, 2, 4, 6, 8]);
        assert_eq!(thin(s, 50).len(), 10);
    }
}
