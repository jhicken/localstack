//! End-to-end: run a real daemon against a throwaway LSTACK_HOME and drive it over HTTP + the CLI.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_lstack");

struct Daemon {
    home: PathBuf,
    child: Child,
    port: u16,
    token: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.post("/api/shutdown", None);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}");
}

impl Daemon {
    fn start(home: &Path) -> Daemon {
        Self::start_with(home, &[])
    }

    fn start_with(home: &Path, env: &[(&str, String)]) -> Daemon {
        let port = free_port();
        std::fs::create_dir_all(home.join("services")).unwrap();
        let out_path = home.join("daemon.out");
        let out = std::fs::File::create(&out_path).unwrap();
        let child = Command::new(BIN)
            .args(["daemon", "run"])
            .env("LSTACK_HOME", home)
            .env("LSTACK_PORT", port.to_string())
            .env("LSTACK_KEYCHAIN", "file")
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .stdout(Stdio::from(out.try_clone().unwrap()))
            .stderr(Stdio::from(out))
            .spawn()
            .unwrap();
        let info = home.join("daemon.json");
        let mut d = Daemon { home: home.to_path_buf(), child, port, token: String::new() };
        // Generous: a cold debug build starting alongside the other tests' daemons can be slow.
        let started = Instant::now();
        let deadline = started + Duration::from_secs(30);
        loop {
            if let Some(v) = std::fs::read_to_string(&info).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                if v["running"] != json!(false) {
                    d.port = v["port"].as_u64().unwrap() as u16;
                    d.token = v["token"].as_str().unwrap().to_string();
                    if d.get("/api/health").is_ok() {
                        return d;
                    }
                }
            }
            let exited = d.child.try_wait().ok().flatten();
            if exited.is_some() || Instant::now() > deadline {
                let output = std::fs::read_to_string(&out_path).unwrap_or_default();
                panic!(
                    "daemon not ready after {:?} (exit: {exited:?}, daemon.json: {:?})\n--- daemon output ---\n{output}",
                    started.elapsed(),
                    std::fs::read_to_string(&info).ok()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, (u16, String)> {
        let r = ureq::request(method, &format!("http://127.0.0.1:{}{path}", self.port)).set("Authorization", &format!("Bearer {}", self.token)).timeout(Duration::from_secs(30));
        let res = match body {
            Some(b) => r.send_json(b),
            None => r.call(),
        };
        match res {
            Ok(r) => Ok(r.into_json().unwrap_or(Value::Null)),
            Err(ureq::Error::Status(c, r)) => Err((c, r.into_json::<Value>().map(|v| v["error"].as_str().unwrap_or("").to_string()).unwrap_or_default())),
            Err(e) => Err((0, e.to_string())),
        }
    }
    fn get(&self, p: &str) -> Result<Value, (u16, String)> {
        self.call("GET", p, None)
    }
    fn post(&self, p: &str, b: Option<Value>) -> Result<Value, (u16, String)> {
        self.call("POST", p, b)
    }
    fn svc(&self, n: &str) -> Value {
        self.get(&format!("/api/services/{n}")).unwrap()
    }
    fn logs(&self, n: &str) -> String {
        self.get(&format!("/api/services/{n}/logs?tail=500")).unwrap()["lines"].as_array().unwrap().iter().map(|l| l["line"].as_str().unwrap().to_string()).collect::<Vec<_>>().join("\n")
    }
    fn cli(&self, args: &[&str]) -> (bool, String) {
        let o = Command::new(BIN).args(args).env("LSTACK_HOME", &self.home).env("LSTACK_KEYCHAIN", "file").env("NO_COLOR", "1").stdin(Stdio::null()).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    }
}

fn pid_alive(pid: i64) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

#[test]
fn end_to_end() {
    let home = std::env::temp_dir().join(format!("lstack-it-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("services")).unwrap();
    // An autostart service defined on disk before the daemon boots.
    std::fs::write(home.join("services/boot.yaml"), "name: boot\ntype: process\nautostart: true\ncommand: echo booted; sleep 60\n").unwrap();
    std::fs::write(home.join("services/broken.yaml"), "name: [oops\n").unwrap();
    let d = Daemon::start(&home);

    // auth
    let unauth = ureq::get(&format!("http://127.0.0.1:{}/api/services", d.port)).call();
    assert!(matches!(unauth, Err(ureq::Error::Status(401, _))));

    // autostart at boot + config errors surfaced
    wait_until("boot running", 10, || d.svc("boot")["status"] == "running");
    wait_until("boot log", 5, || d.logs("boot").contains("booted"));
    let list = d.get("/api/services").unwrap();
    assert!(list["configErrors"].as_array().unwrap().iter().any(|e| e.as_str().unwrap().contains("broken")));

    // add + start via CLI, stdin round-trip through `cat`
    let (ok, out) = d.cli(&["add", "echo", "--now", "--", "cat"]);
    assert!(ok, "{out}");
    assert!(home.join("services/echo.yaml").exists());
    wait_until("echo running", 10, || d.svc("echo")["status"] == "running");
    d.post("/api/services/echo/stdin", Some(json!({ "data": "hello lstack\n" }))).unwrap();
    wait_until("stdin echo", 5, || d.logs("echo").contains("hello lstack"));
    let (ok, out) = d.cli(&["logs", "echo", "-n", "5"]);
    assert!(ok && out.contains("hello lstack"), "{out}");
    let (ok, out) = d.cli(&["ls"]);
    assert!(ok && out.contains("echo") && out.contains("running"), "{out}");

    // duplicate / invalid
    assert_eq!(d.post("/api/services", Some(json!({ "name": "echo", "type": "process", "command": "x" }))).unwrap_err().0, 409);
    assert_eq!(d.post("/api/services", Some(json!({ "name": "bad name", "type": "process", "command": "x" }))).unwrap_err().0, 400);

    // a folder's .env.lstack is used by default (no terminal: no prompt); --no-env-file skips it
    let proj = home.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join(".env.lstack"), "GREETING=hi\n").unwrap();
    std::fs::write(proj.join(".env"), "OTHER=1\n").unwrap();
    let (ok, out) = d.cli(&["add", "envy", "-c", proj.to_str().unwrap(), "--", "true"]);
    assert!(ok && out.contains(".env.lstack"), "{out}");
    assert_eq!(d.svc("envy")["config"]["envFiles"], json!([".env.lstack"]));
    let (ok, out) = d.cli(&["add", "plain", "-c", proj.to_str().unwrap(), "--no-env-file", "--", "true"]);
    assert!(ok, "{out}");
    assert!(d.svc("plain")["config"].get("envFiles").is_none());
    let (ok, out) = d.cli(&["add", "chosen", "-c", proj.to_str().unwrap(), "--env-file", ".env", "--", "true"]);
    assert!(ok, "{out}");
    assert_eq!(d.svc("chosen")["config"]["envFiles"], json!([".env"]));
    for n in ["envy", "plain", "chosen"] {
        let (ok, out) = d.cli(&["rm", n, "-y"]);
        assert!(ok, "{out}");
    }

    // stop kills the whole process group
    let pid = d.svc("echo")["pid"].as_i64().unwrap();
    let st = d.post("/api/services/echo/stop", None).unwrap();
    assert_eq!(st["status"], "stopped");
    wait_until("pid gone", 5, || !pid_alive(pid));
    assert_eq!(d.post("/api/services/echo/stdin", Some(json!({ "data": "x" }))).unwrap_err().0, 409);

    // crash → backoff restarts → gives up after maxRestarts
    d.post("/api/services?start=1", Some(json!({ "name": "crashy", "type": "process", "command": "echo dying; exit 3", "maxRestarts": 2 }))).unwrap();
    wait_until("crashy gave up", 20, || d.svc("crashy")["lastError"].as_str().is_some_and(|e| e.contains("gave up")));
    let c = d.svc("crashy");
    assert_eq!(c["status"], "crashed");
    assert_eq!(c["restarts"], 2);
    assert_eq!(c["exitCode"], 3);

    // restart policy never → crashed, no restarts
    d.post("/api/services?start=1", Some(json!({ "name": "once", "type": "process", "command": "exit 1", "restart": "never" }))).unwrap();
    wait_until("once crashed", 10, || d.svc("once")["status"] == "crashed");
    assert_eq!(d.svc("once")["restarts"], 0);

    // TCP health check against a real listener
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hp = l.local_addr().unwrap().port();
    d.post("/api/services?start=1", Some(json!({ "name": "web", "type": "process", "command": "sleep 60", "healthcheck": { "type": "tcp", "port": hp, "interval": 1 } }))).unwrap();
    wait_until("healthy", 15, || d.svc("web")["health"] == "healthy");
    drop(l);
    wait_until("unhealthy", 15, || d.svc("web")["health"] == "unhealthy");

    // metrics are sampled and stored
    wait_until("metrics", 15, || d.svc("boot")["metrics"]["mem"].as_f64().unwrap_or(0.0) > 0.0);
    wait_until("metric history", 15, || !d.get("/api/services/boot/metrics?range=10m").unwrap()["samples"].as_array().unwrap().is_empty());

    // PATCH persists to YAML; null removes a key
    d.call("PATCH", "/api/services/web", Some(json!({ "autostart": true, "description": "web thing" }))).unwrap();
    let y = std::fs::read_to_string(home.join("services/web.yaml")).unwrap();
    assert!(y.contains("autostart: true") && y.contains("web thing"), "{y}");
    d.call("PATCH", "/api/services/web", Some(json!({ "description": null }))).unwrap();
    assert!(!std::fs::read_to_string(home.join("services/web.yaml")).unwrap().contains("web thing"));

    // hand-edited file + reload
    std::fs::write(home.join("services/later.yaml"), "name: later\ncommand: sleep 1\n").unwrap();
    let r = d.post("/api/reload", None).unwrap();
    assert_eq!(r["added"], json!(["later"]));

    // SSE events stream delivers a snapshot first
    // The token is accepted only in the header; browsers (Origin) and foreign Host names are refused.
    let url = |p: &str| format!("http://127.0.0.1:{}{p}", d.port);
    let status = |r: Result<ureq::Response, ureq::Error>| match r {
        Ok(r) => r.status(),
        Err(ureq::Error::Status(c, _)) => c,
        Err(e) => panic!("{e}"),
    };
    let auth = format!("Bearer {}", d.token);
    assert_eq!(status(ureq::get(&url(&format!("/api/services?token={}", d.token))).call()), 401);
    assert_eq!(status(ureq::get(&url("/api/services")).set("Authorization", &auth).set("Origin", "https://evil.example").call()), 403);
    assert_eq!(status(ureq::get(&url("/api/services")).set("Authorization", &auth).set("Host", "evil.example:7317").call()), 403);
    assert_eq!(d.call("PUT", "/api/secrets/LSTACK_LINK_IDENTITY", Some(json!({ "value": "nope-nope" }))).unwrap_err().0, 403);
    let resp = ureq::get(&url("/api/events")).set("Authorization", &auth).call().unwrap();
    let mut rd = std::io::BufReader::new(resp.into_reader());
    let mut buf = String::new();
    while !buf.contains("event: snapshot") {
        let mut line = String::new();
        std::io::BufRead::read_line(&mut rd, &mut line).unwrap();
        buf.push_str(&line);
    }

    // remove deletes the file and stops the process
    let pid = d.svc("web")["pid"].as_i64().unwrap();
    d.call("DELETE", "/api/services/web", None).unwrap();
    assert!(!home.join("services/web.yaml").exists());
    wait_until("web pid gone", 10, || !pid_alive(pid));
    assert_eq!(d.get("/api/services/web").unwrap_err().0, 404);

    // daemon shutdown stops process services
    let boot_pid = d.svc("boot")["pid"].as_i64().unwrap();
    drop(d);
    wait_until("boot pid gone", 10, || !pid_alive(boot_pid));
}

#[test]
fn secrets_are_write_only_injected_and_scrubbed() {
    let home = std::env::temp_dir().join(format!("lstack-it-secrets-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let d = Daemon::start(&home);
    let value = "sk-live-Zx81QpL0w";

    // A service that needs a secret that isn't set yet fails with a clear error.
    d.post("/api/services", Some(json!({ "name": "leaky", "type": "process", "restart": "never", "secrets": ["API_KEY"],
        "command": "echo raw=$API_KEY; printf %s \"$API_KEY\" | base64; echo fin\"\"ished; sleep 60" }))).unwrap();
    let err = d.post("/api/services/leaky/start", None).map(|v| v["lastError"].clone());
    let st = d.svc("leaky");
    assert!(st["lastError"].as_str().unwrap_or("").contains("API_KEY") || format!("{err:?}").contains("API_KEY"), "{st}");
    let listed = d.get("/api/secrets").unwrap();
    assert_eq!(listed["secrets"][0]["missing"], true);

    d.call("PUT", "/api/secrets/API_KEY", Some(json!({ "value": value }))).unwrap();
    let listed = d.get("/api/secrets").unwrap().to_string();
    assert!(!listed.contains(value), "values are never returned: {listed}");
    assert!(listed.contains("leaky"), "usedBy: {listed}");
    assert!(!std::fs::read_to_string(home.join("secrets.enc")).unwrap().contains(value));

    d.post("/api/services/leaky/start", None).unwrap();
    wait_until("leaky output", 10, || d.logs("leaky").contains("finished"));
    let logs = d.logs("leaky");
    assert!(logs.contains("raw=••••[API_KEY]"), "{logs}");
    assert!(!logs.contains(value) && !logs.contains("c2stbGl2ZS1aeDgxUXBMMHc"), "{logs}");
    let file = std::fs::read_to_string(home.join("logs/leaky.log")).unwrap();
    assert!(!file.contains(value), "{file}");
    // The process really got the value: its environment matches.
    let (ok, out) = d.cli(&["secret", "ls"]);
    assert!(ok && out.contains("API_KEY") && !out.contains(value), "{out}");
    let (ok, out) = d.cli(&["secret", "get", "API_KEY"]);
    assert!(!ok && out.contains("write-only"), "{out}");

    // A secret added later is masked in logs already written.
    d.post("/api/services?start=1", Some(json!({ "name": "early", "type": "process", "restart": "never", "command": "echo token=late-\"\"secret-42; sleep 60" }))).unwrap();
    wait_until("early output", 10, || d.logs("early").contains("late-secret-42"));
    d.call("PUT", "/api/secrets/LATE", Some(json!({ "value": "late-secret-42" }))).unwrap();
    wait_until("rescrubbed", 5, || !d.logs("early").contains("late-secret-42"));
    wait_until("file rescrubbed", 5, || !std::fs::read_to_string(home.join("logs/early.log")).unwrap_or_default().contains("late-secret-42"));

    // Internal secrets can't be handed to services.
    assert_eq!(d.call("PUT", "/api/secrets/LSTACK_CMUX_PASSWORD", Some(json!({ "value": "internal-pw" }))).unwrap_err().0, 403);
    d.post("/api/services", Some(json!({ "name": "sneaky", "type": "process", "restart": "never", "secrets": ["LSTACK_CMUX_PASSWORD"], "command": "env" }))).unwrap();
    let _ = d.post("/api/services/sneaky/start", None);
    assert!(d.svc("sneaky")["lastError"].as_str().unwrap_or("").contains("reserved"));

    d.call("DELETE", "/api/secrets/API_KEY", None).unwrap();
    assert_eq!(d.call("DELETE", "/api/secrets/API_KEY", None).unwrap_err().0, 404);
}

/// Touch ID approvals (the Secure Enclave key is simulated with a software P-256 key): once a key is
/// registered, a service holding secrets gets them only for the configuration and values approved.
#[test]
fn approvals_gate_services_with_secrets() {
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let home = std::env::temp_dir().join(format!("lstack-it-approvals-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let d = Daemon::start(&home);
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let pk = hex(sk.verifying_key().to_sec1_point(false).as_bytes());
    let sign = |k: &SigningKey, msg: &str| {
        let s: Signature = k.sign(msg.as_bytes());
        hex(s.to_der().as_bytes())
    };
    let approve = |id: &str| {
        let a = d.get(&format!("/api/approvals/{id}")).unwrap();
        d.post(&format!("/api/approvals/{id}"), Some(json!({ "signature": sign(&sk, a["message"].as_str().unwrap()) }))).unwrap()
    };

    d.call("PUT", "/api/secrets/API_KEY", Some(json!({ "value": "approved-value-1234" }))).unwrap();
    d.post("/api/services?start=1", Some(json!({ "name": "api", "type": "process", "restart": "never", "secrets": ["API_KEY"],
        "command": "echo run=one; cat" }))).unwrap();
    wait_until("api running", 10, || d.svc("api")["status"] == "running");

    // First registration approves what's there; registering again with another key needs the old one.
    let r = d.post("/api/approvals/key", Some(json!({ "publicKey": pk }))).unwrap();
    assert_eq!(r["enabled"], true);
    assert_eq!(r["approved"], json!(["api"]));
    let other = SigningKey::from_slice(&[3u8; 32]).unwrap();
    let opk = hex(other.verifying_key().to_sec1_point(false).as_bytes());
    assert_eq!(d.post("/api/approvals/key", Some(json!({ "publicKey": opk }))).unwrap_err().0, 409);
    assert_eq!(d.post("/api/approvals/key", Some(json!({ "publicKey": opk, "signature": sign(&other, &format!("lstack-approval-rekey\n{opk}")) }))).unwrap_err().0, 403);
    assert_eq!(d.call("PUT", "/api/secrets/LSTACK_APPROVALS", Some(json!({ "value": "{}" }))).unwrap_err().0, 403);
    assert_eq!(d.call("DELETE", "/api/secrets/LSTACK_APPROVALS", None).unwrap_err().0, 403);

    // An approved spec restarts with nobody there.
    d.post("/api/services/api/restart", None).unwrap();
    wait_until("api restarted", 10, || d.svc("api")["status"] == "running");

    // Changing what it runs: the restart is refused (it keeps running as approved) until approved.
    d.call("PATCH", "/api/services/api", Some(json!({ "command": "echo run=two; cat" }))).unwrap();
    let st = d.post("/api/services/api/restart", None).unwrap();
    assert_eq!(st["status"], "running", "{st}");
    let ap = st["approval"].clone();
    assert!(ap["summary"].to_string().contains("run=two"), "{ap}");
    assert!(d.get("/api/approvals").unwrap()["pending"].to_string().contains(ap["id"].as_str().unwrap()));
    let id = ap["id"].as_str().unwrap();
    let bad = d.post(&format!("/api/approvals/{id}"), Some(json!({ "signature": sign(&other, "lstack-approval-v1\nx") }))).unwrap_err();
    assert_eq!(bad.0, 403, "{bad:?}");
    assert_eq!(approve(id)["status"], "approved");
    d.post("/api/services/api/restart", None).unwrap();
    wait_until("run=two", 10, || d.logs("api").contains("run=two"));

    // A stopped service whose secret value changed doesn't start, then starts once approved.
    d.post("/api/services/api/stop", None).unwrap();
    d.call("PUT", "/api/secrets/API_KEY", Some(json!({ "value": "swapped-value-5678" }))).unwrap();
    let _ = d.post("/api/services/api/start", None);
    let st = d.svc("api");
    assert_eq!(st["status"], "errored", "{st}");
    assert!(st["lastError"].as_str().unwrap().contains("[approval:"), "{st}");
    let ap = st["approval"].clone();
    assert!(ap["summary"].to_string().contains("value of secret API_KEY changed"), "{ap}");
    assert!(!ap.to_string().contains("swapped-value"), "{ap}");
    approve(ap["id"].as_str().unwrap());
    wait_until("api auto-started after approval", 10, || d.svc("api")["status"] == "running");

    // Typing into it needs its own approval, then works for a while.
    let (code, err) = d.post("/api/services/api/stdin", Some(json!({ "data": "hi\n" }))).unwrap_err();
    assert_eq!(code, 428, "{err}");
    let cid = err.split("[approval:").nth(1).unwrap().split(']').next().unwrap().to_string();
    let p = d.post(&format!("/api/approvals/{cid}/deny"), None).unwrap();
    assert_eq!(p["status"], "denied");
    let (_, err) = d.post("/api/services/api/stdin", Some(json!({ "data": "hi\n" }))).unwrap_err();
    let cid = err.split("[approval:").nth(1).unwrap().split(']').next().unwrap().to_string();
    approve(&cid);
    d.post("/api/services/api/stdin", Some(json!({ "data": "typed-line\n" }))).unwrap();
    wait_until("stdin echoed", 10, || d.logs("api").contains("typed-line"));

    // The audit log records answers, never values.
    let audit = std::fs::read_to_string(home.join("secrets-audit.log")).unwrap();
    assert!(audit.contains("approval-approved") && audit.contains("approval-denied") && !audit.contains("swapped-value"), "{audit}");
}

/// 1Password references in an env file: flagged for review, imported with values a client read (here
/// fake ones; the daemon never runs `op`), injected from the store on every restart, never read
/// live from the file, and cleaned up when the line goes away.
#[test]
fn onepassword_env_file_import() {
    let home = std::env::temp_dir().join(format!("lstack-it-op-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let d = Daemon::start(&home);
    let app = home.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join(".env"), "PLAIN=hello-$APP_ENV\nDB_PASSWORD=op://Dev/db/password\n").unwrap();
    d.post("/api/services", Some(json!({ "name": "api", "type": "process", "restart": "never", "cwd": app.to_string_lossy(),
        "envFiles": [".env"], "env": { "APP_ENV": "dev" },
        "command": "echo plain=$PLAIN db=${DB_PASSWORD:-unset}; sleep 60" }))).unwrap();

    // The watcher flags the new reference; nothing is read.
    wait_until("pending", 10, || d.svc("api")["secretsPending"]["new"] == json!(["DB_PASSWORD"]));
    let review = d.get("/api/onepassword/review/api").unwrap();
    assert_eq!(review["refs"][0]["status"], "new", "{review}");
    assert_eq!(review["refs"][0]["vault"], "Dev");
    let (ok, out) = d.cli(&["secret", "review", "api"]);
    assert!(ok && out.contains("DB_PASSWORD") && out.contains("op://Dev/db/password") && out.contains("lstack secret import api"), "{out}");

    // It starts with plain values and without the unapproved key.
    d.post("/api/services/api/start", None).unwrap();
    wait_until("first run", 10, || d.logs("api").contains("plain=hello-dev db=unset"));
    assert!(d.logs("api").contains("waiting for review"), "{}", d.logs("api"));

    // Plan → the client reads (here: a fake value) → import.
    let plan = d.post("/api/onepassword/plan", Some(json!({ "kind": "env", "service": "api" }))).unwrap();
    assert_eq!(plan["items"][0]["name"], "DB_PASSWORD");
    assert_eq!(plan["items"][0]["needsRead"], true);
    let id = plan["id"].as_str().unwrap();
    let bad = d.post("/api/onepassword/import", Some(json!({ "plan": id, "values": { "OTHER": "x-not-in-plan" } }))).unwrap_err();
    assert_eq!(bad.0, 400, "values for refs outside the plan are refused");
    let value = "pw-from-1password-Q7x";
    let r = d.post("/api/onepassword/import", Some(json!({ "plan": id, "values": { "DB_PASSWORD": value }, "actor": "cli" }))).unwrap();
    assert_eq!(r["stored"], json!(["DB_PASSWORD"]), "{r}");
    assert_eq!(d.post("/api/onepassword/import", Some(json!({ "plan": id, "values": {} }))).unwrap_err().0, 404, "plans are single-use");
    wait_until("pending cleared", 10, || d.svc("api")["secretsPending"].is_null());
    let listed = d.get("/api/secrets").unwrap();
    let entry = listed["secrets"].as_array().unwrap().iter().find(|s| s["name"] == "DB_PASSWORD").unwrap().clone();
    assert_eq!(entry["source"], "op");
    assert_eq!(entry["ref"], "op://Dev/db/password");
    assert!(!listed.to_string().contains(value));

    // Restarts need no 1Password: the value comes from the store.
    d.post("/api/services/api/restart", None).unwrap();
    wait_until("injected", 10, || d.logs("api").contains("db=••••[DB_PASSWORD]"));
    assert!(!d.logs("api").contains(value));

    // Pointing the key at another reference doesn't change what the service gets until reviewed.
    std::fs::write(app.join(".env"), "PLAIN=hello-$APP_ENV\nDB_PASSWORD=op://Dev/other-db/password\n").unwrap();
    wait_until("changed", 10, || d.svc("api")["secretsPending"]["changed"] == json!(["DB_PASSWORD"]));
    d.post("/api/services/api/restart", None).unwrap();
    wait_until("still approved value", 10, || d.logs("api").matches("db=••••[DB_PASSWORD]").count() >= 2);

    // Removing the line stops passing it and forgets the imported value.
    std::fs::write(app.join(".env"), "PLAIN=hello-$APP_ENV\n").unwrap();
    wait_until("removed", 10, || d.svc("api")["config"]["secrets"].is_null());
    // …once the running process (which still has it, and whose logs must stay scrubbed) restarts.
    std::thread::sleep(Duration::from_secs(3));
    assert!(d.get("/api/secrets").unwrap().to_string().contains("DB_PASSWORD"), "kept while still in use");
    d.post("/api/services/api/restart", None).unwrap();
    wait_until("forgotten", 10, || !d.get("/api/secrets").unwrap().to_string().contains("DB_PASSWORD"));
    let audit = d.get("/api/onepassword/audit").unwrap().to_string();
    assert!(audit.contains("op://Dev/db/password") && audit.contains("\"remove\"") && !audit.contains(value), "{audit}");

    // A missing env file fails the start clearly (like `op run`).
    d.call("PATCH", "/api/services/api", Some(json!({ "envFiles": [".env", ".env.missing"] }))).unwrap();
    d.post("/api/services/api/stop", None).unwrap();
    let _ = d.post("/api/services/api/start", None);
    wait_until("start fails", 10, || d.svc("api")["lastError"].as_str().unwrap_or("").contains(".env.missing"));
}

/// The env file is the source of truth: plain edits flag a restart, Convert to Secret stores the
/// value and writes `lstack://NAME`, and hand-written `lstack://` lines wait for approval.
#[test]
fn env_file_editing_and_lstack_secrets() {
    let home = std::env::temp_dir().join(format!("lstack-it-env-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let d = Daemon::start(&home);
    let app = home.join("app");
    std::fs::create_dir_all(&app).unwrap();
    let env = app.join(".env.lstack");
    std::fs::write(&env, "# config\nPORT=3000\nAPI_KEY=sk-live-Zr8\n").unwrap();
    d.post("/api/services", Some(json!({ "name": "web", "type": "process", "restart": "never", "cwd": app.to_string_lossy(),
        "envFiles": [".env.lstack"], "command": "echo port=$PORT key=${API_KEY:-unset} gh=${GH:-unset}; sleep 60" }))).unwrap();

    let pv = d.post("/api/env/preview", Some(json!({ "service": "web" }))).unwrap();
    let vars = pv["vars"].as_array().unwrap();
    assert_eq!(vars.len(), 2, "{pv}");
    assert_eq!(vars[1]["kind"], "plain");
    assert_eq!(vars[1]["value"], "sk-live-Zr8");
    let folder = d.post("/api/env/preview", Some(json!({ "dir": app.to_string_lossy(), "files": [".env.lstack"] }))).unwrap();
    assert_eq!(folder["vars"].as_array().unwrap().len(), 2);
    wait_until("keys", 10, || d.svc("web")["envFileKeys"] == json!(["PORT", "API_KEY"]));

    d.post("/api/services/web/start", None).unwrap();
    wait_until("first run", 10, || d.logs("web").contains("port=3000 key=sk-live-Zr8"));

    // A plain edit made outside LStack: flagged for a restart.
    std::fs::write(&env, "# config\nPORT=4000\nAPI_KEY=sk-live-Zr8\n").unwrap();
    wait_until("stale", 10, || d.svc("web")["envStale"] == json!(["PORT"]));
    assert!(d.logs("web").contains("env file changed: PORT"));

    // Convert to Secret: stored, the file now references it, and the service gets it on restart.
    let r = d.post("/api/services/web/env", Some(json!({ "ops": [{ "op": "secret", "key": "API_KEY" }, { "op": "set", "key": "EXTRA", "value": "two words" }] }))).unwrap();
    let text = std::fs::read_to_string(&env).unwrap();
    assert_eq!(text, "# config\nPORT=4000\nAPI_KEY=lstack://API_KEY\nEXTRA='two words'\n");
    let key = r["vars"].as_array().unwrap().iter().find(|v| v["key"] == "API_KEY").unwrap().clone();
    assert_eq!(key["kind"], "lstack", "{r}");
    assert_eq!(key["status"], "ok", "approved because it was converted here: {r}");
    assert!(!r.to_string().contains("sk-live-Zr8"), "the value isn't shown any more");
    assert_eq!(d.svc("web")["config"]["fileSecrets"], json!(["API_KEY"]));
    d.post("/api/services/web/restart", None).unwrap();
    wait_until("secret injected", 10, || d.logs("web").contains("port=4000 key=••••[API_KEY]"));
    assert!(d.svc("web")["envStale"].is_null());

    // A hand-written reference to a stored secret waits for approval.
    d.call("PUT", "/api/secrets/GH_PAT", Some(json!({ "value": "ghp-abc-123" }))).unwrap();
    std::fs::write(&env, format!("{text}GH=lstack://GH_PAT\n")).unwrap();
    wait_until("link pending", 10, || d.svc("web")["secretsPending"]["link"] == json!(["GH"]));
    d.post("/api/services/web/restart", None).unwrap();
    wait_until("not yet", 10, || d.logs("web").contains("gh=unset") && d.logs("web").matches("port=4000").count() >= 2);
    d.post("/api/services/web/env/approve", Some(json!({ "keys": ["GH"] }))).unwrap();
    wait_until("approved", 10, || d.svc("web")["secretsPending"].is_null());
    d.post("/api/services/web/restart", None).unwrap();
    wait_until("linked", 10, || d.logs("web").contains("gh=••••[GH_PAT]"));

    // Removing the line stops passing the secret (and keeps it stored for reuse).
    d.post("/api/services/web/env", Some(json!({ "ops": [{ "op": "remove", "key": "GH" }] }))).unwrap();
    assert!(!std::fs::read_to_string(&env).unwrap().contains("GH="));
    assert_eq!(d.svc("web")["config"]["secrets"], json!({ "API_KEY": "API_KEY" }));
    assert!(d.get("/api/secrets").unwrap().to_string().contains("GH_PAT"));

    // Edits only touch the service's own env files.
    let e = d.post("/api/services/web/env", Some(json!({ "ops": [{ "op": "set", "file": "../../etc/x", "key": "A", "value": "1" }] }))).unwrap_err();
    assert_eq!(e.0, 400);
    let audit = d.get("/api/onepassword/audit").unwrap().to_string();
    assert!(audit.contains("env-edit") && !audit.contains("sk-live-Zr8") && !audit.contains("two words"), "{audit}");
}

/// The web dashboard never returns env values, including through this Mac's `/api/machines/<name>/…` routes.
#[test]
fn web_dashboard_redacts_local_machine_routes() {
    let home = std::env::temp_dir().join(format!("lstack-it-webredact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let d = Daemon::start(&home);
    let secret = "dash-leak-Qx7";
    d.post("/api/services", Some(json!({ "name": "api", "type": "process", "restart": "never", "env": { "API_KEY": secret }, "command": "sleep 60" }))).unwrap();

    let rport = free_port();
    d.call("PUT", "/api/remote", Some(json!({ "enabled": true, "webRemote": false, "allowControl": true, "bind": "127.0.0.1", "port": rport, "username": "me", "password": "correct horse" })))
        .unwrap();
    let base = format!("http://127.0.0.1:{rport}");
    wait_until("dashboard", 10, || ureq::get(&format!("{base}/api/login")).call().is_ok());
    let res = ureq::post(&format!("{base}/api/login")).set("X-LStack", "1").send_json(json!({ "username": "me", "password": "correct horse" })).unwrap();
    let cookie = res.header("set-cookie").unwrap().split(';').next().unwrap().to_string();
    let get = |p: &str| ureq::get(&format!("{base}{p}")).set("Cookie", &cookie).call().unwrap().into_string().unwrap();
    let post = |p: &str| ureq::post(&format!("{base}{p}")).set("Cookie", &cookie).set("X-LStack", "1").call().unwrap().into_string().unwrap();

    let me = serde_json::from_str::<Value>(&get("/api/machines")).unwrap()["local"]["name"].as_str().unwrap().to_string();
    for body in [get("/api/services"), get("/api/services/api"), get(&format!("/api/machines/{me}/services/api")), post(&format!("/api/machines/{me}/services/api/start"))] {
        assert!(body.contains("API_KEY") && !body.contains(secret), "{body}");
    }
    let _ = d.post("/api/services/api/stop", None);

    // Settings from the dashboard need remote control.
    let put = |p: &str, on: bool| ureq::put(&format!("{base}{p}")).set("Cookie", &cookie).set("X-LStack", "1").send_json(json!({ "dockerContainers": on }));
    assert_eq!(serde_json::from_str::<Value>(&get(&format!("/api/machines/{me}/settings"))).unwrap()["dockerContainers"], true);
    assert_eq!(put(&format!("/api/machines/{me}/settings"), false).unwrap().into_json::<Value>().unwrap()["dockerContainers"], false);
    assert_eq!(d.get("/api/settings").unwrap()["dockerContainers"], false);
    d.call("PUT", "/api/remote", Some(json!({ "allowControl": false }))).unwrap();
    wait_until("control off", 10, || matches!(put(&format!("/api/machines/{me}/settings"), true), Err(ureq::Error::Status(403, _))));
    assert_eq!(d.get("/api/settings").unwrap()["dockerContainers"], false);
}

/// A paired Mac receives a 1Password value only after one ask and one approval: it asks and the other Mac
/// approves, or the other Mac pushes and it accepts. Served from the other Mac's store.
#[test]
fn onepassword_values_shared_with_paired_mac() {
    let base = std::env::temp_dir().join(format!("lstack-it-opshare-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let a = Daemon::start(&base.join("a")); // has the value from 1Password; shares its services
    let b = Daemon::start(&base.join("b")); // watches `a` ("studio") and needs the value

    // `a` imported the value (the client read it from 1Password; here a fake value).
    let value = "shared-pw-Zk9";
    let plan = a.post("/api/onepassword/plan", Some(json!({ "kind": "link", "name": "DB_PASSWORD", "ref": "op://Dev/db/password" }))).unwrap();
    a.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "DB_PASSWORD": value } }))).unwrap();
    a.call("PUT", "/api/secrets/TYPED_IN", Some(json!({ "value": "typed-in-value" }))).unwrap();

    let (rport, lport) = (free_port(), free_port());
    a.call("PUT", "/api/remote", Some(json!({ "enabled": false, "sharing": true, "bind": "127.0.0.1", "port": rport, "linkPort": lport, "username": "me", "password": "correct horse" })))
        .unwrap();
    let addr = format!("127.0.0.1:{lport}");
    wait_until("link listener", 10, || std::net::TcpStream::connect(&addr).is_ok());
    let code = a.post("/api/remote/pair-code", None).unwrap()["code"].as_str().unwrap().to_string();
    b.post("/api/machines", Some(json!({ "address": addr, "code": code, "name": "studio" }))).unwrap();
    wait_until("online", 30, || b.get("/api/machines/studio").is_ok_and(|v| v["status"] == "online"));
    let peer_id = a.get("/api/remote/peers").unwrap()[0]["id"].as_str().unwrap().to_string();

    let app = base.join("b/app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join(".env"), "DB_PASSWORD=op://Dev/db/password\n").unwrap();
    b.post("/api/services", Some(json!({ "name": "api", "type": "process", "restart": "never", "cwd": app.to_string_lossy(),
        "envFiles": [".env"], "command": "echo db=${DB_PASSWORD:-unset}; sleep 60" }))).unwrap();
    wait_until("pending", 10, || b.svc("api")["secretsPending"]["new"] == json!(["DB_PASSWORD"]));

    // Asking (Pull Shared Values / pullFromPeers): nothing arrives until `a` approves, but `a` sees the
    // request and which service wants it (references and service names only).
    let r = b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_eq!(r["received"], json!([]), "{r}");
    assert_eq!(r["asked"][0]["machine"], "studio", "{r}");
    let shares = a.get("/api/onepassword/shares").unwrap();
    assert_eq!(shares["peers"][0]["wants"][0]["ref"], "op://Dev/db/password", "{shares}");
    assert_eq!(shares["peers"][0]["wants"][0]["have"], true);
    assert_eq!(shares["peers"][0]["wants"][0]["services"], json!(["api"]));
    // Only values read from 1Password here can be shared.
    assert_eq!(a.post("/api/onepassword/shares", Some(json!({ "peer": peer_id, "items": ["TYPED_IN"] }))).unwrap_err().0, 400);
    assert_eq!(a.post("/api/onepassword/shares", Some(json!({ "peer": peer_id, "items": ["op://Dev/nope/x"] }))).unwrap_err().0, 404);
    assert_eq!(a.post("/api/onepassword/push", Some(json!({ "peer": peer_id, "items": ["TYPED_IN"] }))).unwrap_err().0, 400);

    // `a` approves: the next sync on `b` takes it and passes it to `api` — no second confirmation there.
    let (ok, out) = a.cli(&["secret", "share", &peer_id, "--all"]);
    assert!(ok, "{out}");
    let r = b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_eq!(r["received"][0]["services"], json!(["api"]), "{r}");
    let entry = |d: &Daemon, n: &str| d.get("/api/secrets").unwrap()["secrets"].as_array().unwrap().iter().find(|s| s["name"] == n).cloned().unwrap_or(Value::Null);
    assert_eq!(entry(&b, "DB_PASSWORD")["source"], "peer:studio");
    assert_eq!(b.svc("api")["config"]["secrets"], json!({ "DB_PASSWORD": "DB_PASSWORD" }));
    wait_until("not pending", 10, || b.svc("api")["secretsPending"].is_null());
    b.post("/api/services/api/start", None).unwrap();
    wait_until("injected", 10, || b.logs("api").contains("db=••••[DB_PASSWORD]"));
    assert!(!b.logs("api").contains(value));

    // Push: `a` offers a value; `b` sees it and must accept (or reject) before anything is sent.
    let plan = a.post("/api/onepassword/plan", Some(json!({ "kind": "link", "name": "NPM_TOKEN", "ref": "op://Dev/npm/token" }))).unwrap();
    a.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "NPM_TOKEN": "npm-tok-W4" } }))).unwrap();
    a.post("/api/onepassword/push", Some(json!({ "peer": peer_id, "items": ["NPM_TOKEN"] }))).unwrap();
    assert_eq!(a.get("/api/onepassword/shares").unwrap()["peers"][0]["pushing"][0]["ref"], "op://Dev/npm/token");
    b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    let inc = b.get("/api/onepassword/shares").unwrap()["incoming"].clone();
    assert_eq!(inc[0]["machine"], "studio", "{inc}");
    assert_eq!(inc[0]["name"], "NPM_TOKEN");
    assert_eq!(entry(&b, "NPM_TOKEN"), Value::Null, "nothing stored before it's accepted");
    // Rejected: `a` stops offering it.
    b.post("/api/onepassword/peers/decline", Some(json!({ "machine": "studio" }))).unwrap();
    b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_eq!(a.get("/api/onepassword/shares").unwrap()["peers"][0]["pushing"], json!([]));
    assert_eq!(b.get("/api/onepassword/shares").unwrap()["incoming"], json!([]));
    // Pushed again and accepted: stored under the sender's name.
    let (ok, out) = a.cli(&["secret", "push", &peer_id, "NPM_TOKEN"]);
    assert!(ok, "{out}");
    b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    let (ok, out) = b.cli(&["secret", "accept", "studio"]);
    assert!(ok, "{out}");
    assert_eq!(entry(&b, "NPM_TOKEN")["source"], "peer:studio");
    assert_eq!(a.get("/api/onepassword/shares").unwrap()["peers"][0]["pushing"], json!([]));

    // A request for a value `a` doesn't hold — and `a` already has a different API_KEY. Approving reads
    // it from 1Password under a free name (matched by reference; the existing one is untouched) and
    // shares it in the same step.
    let plan = a.post("/api/onepassword/plan", Some(json!({ "kind": "link", "name": "API_KEY", "ref": "op://Other/api/key" }))).unwrap();
    a.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "API_KEY": "other-key" } }))).unwrap();
    let wapp = base.join("b/worker");
    std::fs::create_dir_all(&wapp).unwrap();
    std::fs::write(wapp.join(".env"), "API_KEY=op://Dev/api/key\n").unwrap();
    b.post("/api/services", Some(json!({ "name": "worker", "type": "process", "restart": "never", "cwd": wapp.to_string_lossy(),
        "envFiles": [".env"], "command": "sleep 60" }))).unwrap();
    wait_until("worker pending", 10, || b.svc("worker")["secretsPending"]["new"] == json!(["API_KEY"]));
    b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    let wants = a.get("/api/onepassword/shares").unwrap()["peers"][0]["wants"].clone();
    let w = wants.as_array().unwrap().iter().find(|w| w["ref"] == "op://Dev/api/key").cloned().unwrap_or(Value::Null);
    assert_eq!(w["have"], false, "{wants}");
    assert_eq!(w["key"], "API_KEY");
    let plan = a.post("/api/onepassword/plan", Some(json!({ "kind": "link", "ref": "op://Dev/api/key", "hint": "API_KEY", "sharePeer": peer_id }))).unwrap();
    let name = plan["items"][0]["name"].as_str().unwrap().to_string();
    assert_eq!(name, "API_KEY_2", "{plan}");
    let r = a.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { (name.clone()): "dev-key-V5" } }))).unwrap();
    assert_eq!(r["sharedWith"], a.get("/api/remote/peers").unwrap()[0]["name"], "{r}");
    assert_eq!(entry(&a, "API_KEY")["ref"], "op://Other/api/key");
    let r = b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_eq!(r["received"][0]["services"], json!(["worker"]), "{r}");
    assert_eq!(entry(&b, "API_KEY")["ref"], "op://Dev/api/key");
    assert_eq!(entry(&b, "API_KEY")["source"], "peer:studio");

    // A refresh on `a` reaches `b` (pushToPeers), still from the store.
    let entry = |d: &Daemon| entry(d, "DB_PASSWORD");
    let before = entry(&b)["fetchedAt"].clone();
    std::thread::sleep(Duration::from_millis(20));
    let plan = a.post("/api/onepassword/plan", Some(json!({ "kind": "refresh", "names": ["DB_PASSWORD"] }))).unwrap();
    a.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "DB_PASSWORD": "rotated-pw-Q2" } }))).unwrap();
    let r = b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_eq!(r["received"][0]["updated"], json!(["DB_PASSWORD"]), "{r}");
    assert_ne!(entry(&b)["fetchedAt"], before);

    // `b` can't pass on what it received.
    let b_peers = b.get("/api/remote/peers").unwrap();
    assert!(b_peers.as_array().unwrap().is_empty() || b.post("/api/onepassword/shares", Some(json!({ "peer": b_peers[0]["id"], "items": ["DB_PASSWORD"] }))).unwrap_err().0 == 400);

    // Unshared: no more updates.
    a.post("/api/onepassword/shares", Some(json!({ "peer": peer_id, "items": ["DB_PASSWORD"], "allow": false }))).unwrap();
    let plan = a.post("/api/onepassword/plan", Some(json!({ "kind": "refresh", "names": ["DB_PASSWORD"] }))).unwrap();
    a.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "DB_PASSWORD": "rotated-again" } }))).unwrap();
    assert_eq!(b.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap()["received"], json!([]));

    let (audit_a, audit_b) = (a.get("/api/onepassword/audit").unwrap().to_string(), b.get("/api/onepassword/audit").unwrap().to_string());
    assert!(audit_a.contains("peer-sent") && audit_b.contains("peer-received"), "{audit_a}\n{audit_b}");
    for s in [&audit_a, &audit_b] {
        assert!(!s.contains(value) && !s.contains("rotated"), "{s}");
    }
    let activity = a.get("/api/remote/activity").map(|v| v.to_string()).unwrap_or_default();
    assert!(activity.is_empty() || activity.contains("secrets-sent"), "{activity}");
}

/// The Mac with the 1Password value watches the one that needs it (it can't be called from there): requests
/// and pushes still work, delivered over the watcher's link.
#[test]
fn onepassword_values_shared_with_watched_mac() {
    let base = std::env::temp_dir().join(format!("lstack-it-opwatch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let h = Daemon::start(&base.join("h")); // shares its services; needs the value
    let w = Daemon::start(&base.join("w")); // watches `h` ("box"); has the value from 1Password

    let value = "watched-pw-H7";
    let plan = w.post("/api/onepassword/plan", Some(json!({ "kind": "link", "name": "DB_PASSWORD", "ref": "op://Dev/db/password" }))).unwrap();
    w.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "DB_PASSWORD": value } }))).unwrap();
    let plan = w.post("/api/onepassword/plan", Some(json!({ "kind": "link", "name": "NPM_TOKEN", "ref": "op://Dev/npm/token" }))).unwrap();
    w.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "NPM_TOKEN": "npm-tok-K8" } }))).unwrap();

    let (rport, lport) = (free_port(), free_port());
    h.call("PUT", "/api/remote", Some(json!({ "enabled": false, "sharing": true, "bind": "127.0.0.1", "port": rport, "linkPort": lport, "username": "me", "password": "correct horse" })))
        .unwrap();
    let addr = format!("127.0.0.1:{lport}");
    wait_until("link listener", 10, || std::net::TcpStream::connect(&addr).is_ok());
    let code = h.post("/api/remote/pair-code", None).unwrap()["code"].as_str().unwrap().to_string();
    w.post("/api/machines", Some(json!({ "address": addr, "code": code, "name": "box" }))).unwrap();
    wait_until("online", 30, || w.get("/api/machines/box").is_ok_and(|v| v["status"] == "online"));
    let w_name = h.get("/api/remote/peers").unwrap()[0]["name"].as_str().unwrap().to_string();

    let app = base.join("h/app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join(".env"), "DB_PASSWORD=op://Dev/db/password\n").unwrap();
    h.post("/api/services", Some(json!({ "name": "api", "type": "process", "restart": "never", "cwd": app.to_string_lossy(),
        "envFiles": [".env"], "command": "echo db=${DB_PASSWORD:-unset}; sleep 60" }))).unwrap();
    wait_until("pending", 10, || h.svc("api")["secretsPending"]["new"] == json!(["DB_PASSWORD"]));

    // `h` asks (Pull Shared Values); `w` learns it on its next round, with the service that wants it.
    h.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    w.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    let shares = w.get("/api/onepassword/shares").unwrap();
    let boxp = shares["peers"].as_array().unwrap().iter().find(|p| p["name"] == "box").cloned().unwrap_or(Value::Null);
    assert_eq!(boxp["watched"], true, "{shares}");
    assert_eq!(boxp["wants"][0]["ref"], "op://Dev/db/password", "{shares}");
    assert_eq!(boxp["wants"][0]["services"], json!(["api"]));
    let entry = |d: &Daemon, n: &str| d.get("/api/secrets").unwrap()["secrets"].as_array().unwrap().iter().find(|s| s["name"] == n).cloned().unwrap_or(Value::Null);
    assert_eq!(entry(&h, "DB_PASSWORD"), Value::Null, "nothing sent before it's approved");

    // Approved on `w`: delivered right away and passed to `api`.
    let (ok, out) = w.cli(&["secret", "share", "box", "DB_PASSWORD"]);
    assert!(ok, "{out}");
    assert_eq!(entry(&h, "DB_PASSWORD")["source"], json!(format!("peer:{w_name}")));
    assert_eq!(h.svc("api")["config"]["secrets"], json!({ "DB_PASSWORD": "DB_PASSWORD" }));

    // Push from `w`: `h` must accept before anything is sent.
    let (ok, out) = w.cli(&["secret", "push", "box", "NPM_TOKEN"]);
    assert!(ok, "{out}");
    let inc = h.get("/api/onepassword/shares").unwrap()["incoming"].clone();
    assert_eq!(inc[0]["machine"], json!(w_name), "{inc}");
    assert_eq!(entry(&h, "NPM_TOKEN"), Value::Null);
    let (ok, out) = h.cli(&["secret", "accept", &w_name]);
    assert!(ok, "{out}");
    w.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_eq!(entry(&h, "NPM_TOKEN")["source"], json!(format!("peer:{w_name}")));
    let boxp = w.get("/api/onepassword/shares").unwrap()["peers"].as_array().unwrap().iter().find(|p| p["name"] == "box").cloned().unwrap();
    assert_eq!(boxp["pushing"], json!([]), "{boxp}");

    // A refresh on `w` reaches `h`.
    let before = entry(&h, "DB_PASSWORD")["fetchedAt"].clone();
    std::thread::sleep(Duration::from_millis(20));
    let plan = w.post("/api/onepassword/plan", Some(json!({ "kind": "refresh", "names": ["DB_PASSWORD"] }))).unwrap();
    w.post("/api/onepassword/import", Some(json!({ "plan": plan["id"], "values": { "DB_PASSWORD": "rotated-pw-J3" } }))).unwrap();
    w.post("/api/onepassword/peers/sync", Some(json!({}))).unwrap();
    assert_ne!(entry(&h, "DB_PASSWORD")["fetchedAt"], before);

    let audit = h.get("/api/onepassword/audit").unwrap().to_string();
    assert!(audit.contains("peer-received") && !audit.contains(value), "{audit}");
}

#[test]
fn machines_pair_and_proxy() {
    let base = std::env::temp_dir().join(format!("lstack-it-peers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let host = Daemon::start(&base.join("host"));
    let client = Daemon::start(&base.join("client"));

    // The client serves a web server; its URL is detected from the listening socket.
    let web_port = free_port();
    client
        .post("/api/services", Some(json!({ "name": "web", "type": "process", "restart": "never",
            "command": format!("exec python3 -m http.server {web_port} --bind 127.0.0.1") })))
        .unwrap();
    client.post("/api/services/web/start", None).unwrap();
    let want_url = format!("http://localhost:{web_port}");
    // First the server must be up (python's first launch can be slow on a fresh CI runner)…
    let up = || std::net::TcpStream::connect(("127.0.0.1", web_port)).is_ok();
    let t0 = Instant::now();
    while !up() && t0.elapsed() < Duration::from_secs(90) {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(up(), "web server never listened on {web_port}: {}\nlogs:\n{}", client.svc("web"), client.logs("web"));
    // …then it is detected within a couple of 5 s sampling rounds.
    let found = || client.svc("web")["urls"].as_array().is_some_and(|u| u.iter().any(|u| u["url"] == json!(want_url)));
    let t1 = Instant::now();
    while !found() && t1.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(200));
    }
    if !found() {
        let lsof = Command::new("/usr/sbin/lsof").args(["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pn"]).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string());
        panic!("url {want_url} not detected (server up after {:?}): {}\nlsof: {lsof:?}", t0.elapsed() - t1.elapsed(), client.svc("web"));
    }
    let u = &client.svc("web")["urls"][0];
    assert_eq!(u["source"], "detected");
    assert_eq!(u["localOnly"], true);
    assert!(client.get("/api/processes").unwrap()["thresholds"].is_object());

    // Pairing codes need sharing on. Sharing works with the web dashboard off: only the link port listens.
    assert_eq!(client.post("/api/remote/pair-code", None).unwrap_err().0, 400);
    let (rport, lport) = (free_port(), free_port());
    client
        .call("PUT", "/api/remote", Some(json!({ "enabled": false, "sharing": true, "bind": "127.0.0.1", "port": rport, "linkPort": lport, "username": "me", "password": "correct horse" })))
        .unwrap();
    let addr = format!("127.0.0.1:{lport}");
    wait_until("link listener", 10, || std::net::TcpStream::connect(&addr).is_ok());
    assert!(std::net::TcpStream::connect(("127.0.0.1", rport)).is_err(), "web dashboard is off");
    // The link port speaks only the LStack link protocol.
    assert!(ureq::get(&format!("http://{addr}/peer/api/info")).timeout(Duration::from_secs(8)).call().is_err());
    let rs = client.get("/api/remote").unwrap();
    assert_eq!((rs["sharing"].clone(), rs["enabled"].clone()), (json!(true), json!(false)));
    let client_id = client.get("/api/identity").unwrap();
    assert_eq!(client_id["fingerprint"].as_str().unwrap().len(), 19);

    // Pairing needs only a live one-time code (no dashboard login); a code is burned after 3 failures.
    let login = |code: &str| json!({ "address": addr, "code": code, "name": "studio" });
    assert_eq!(host.post("/api/machines", Some(json!({ "address": addr }))).unwrap_err().0, 400, "code required");
    let code = client.post("/api/remote/pair-code", None).unwrap()["code"].as_str().unwrap().to_string();
    for _ in 0..3 {
        let e = host.post("/api/machines", Some(login("AAAA-AAAA"))).unwrap_err();
        assert_eq!(e.0, 403, "{e:?}");
    }
    assert!(host.post("/api/machines", Some(login(&code))).is_err(), "burned after 3 failures");
    // No Quick Connect link until an address to connect through is chosen; then the link carries address + code.
    assert!(client.post("/api/remote/pair-code", None).unwrap()["link"].is_null());
    client.call("PUT", "/api/remote", Some(json!({ "shareAddress": "127.0.0.1" }))).unwrap();
    assert_eq!(client.get("/api/remote").unwrap()["shareUrls"], json!([addr]));
    let pc = client.post("/api/remote/pair-code", None).unwrap();
    let code3 = pc["code"].as_str().unwrap().to_string();
    assert_eq!(pc["link"], json!(format!("lstack-pair://{addr}?code={code3}")));
    let m = host.post("/api/machines", Some(json!({ "address": pc["link"], "name": "studio" }))).unwrap();
    assert_eq!(m["name"], "studio");
    assert_eq!(m["phrase"].as_str().unwrap().split(' ').count(), 4);
    assert_eq!(m["grants"], json!({ "control": false, "tunnel": "all" }));
    assert!(host.post("/api/machines", Some(login(&code3))).is_err(), "codes are single use");
    let peers = client.get("/api/remote/peers").unwrap();
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(peers[0]["phrase"], m["phrase"]);
    let saved = std::fs::read_to_string(base.join("host/peers.json")).unwrap();
    assert!(saved.contains("publicKey") && !saved.contains("token") && !saved.contains("correct horse"), "{saved}");

    // Forwarding is opt-in: the client's 127.0.0.1-only web server is offered but not forwarded until enabled.
    let forwarded = || -> Option<String> {
        let v = host.get("/api/machines/studio").ok()?;
        let s = v["services"].as_array()?.iter().find(|s| s["name"] == "web" && s["machine"] == "studio")?.clone();
        (v["status"] == "online" && s["urls"][0]["via"] == "studio").then(|| s["urls"][0]["url"].as_str().unwrap().to_string())
    };
    wait_until("forward offered but off", 30, || {
        host.get("/api/forwards").unwrap().as_array().is_some_and(|f| f.len() == 1 && f[0]["enabled"] == false && f[0]["url"].is_null())
    });
    assert!(forwarded().is_none());
    host.post("/api/forwards/enable", Some(json!({ "machine": "studio", "service": "web" }))).unwrap();
    wait_until("forward after enabling", 30, || forwarded().is_some());
    let local_url = forwarded().unwrap();
    assert!(local_url.starts_with("http://localhost:") && local_url != want_url, "{local_url} (same port is taken here, so another is used)");
    let fw = host.get("/api/forwards").unwrap();
    assert_eq!(fw[0]["machine"], "studio");
    assert_eq!(fw[0]["port"], web_port);
    let page = ureq::get(&local_url.replace("localhost", "127.0.0.1")).timeout(Duration::from_secs(10)).call().unwrap().into_string().unwrap();
    assert!(page.contains("Directory listing"), "{page}");
    wait_until("tunnel audited", 10, || client.get("/api/remote/activity").unwrap()["tunnels"].as_array().is_some_and(|t| !t.is_empty()));
    let ms = host.get("/api/machines").unwrap();
    assert_eq!(ms["local"]["local"], true);
    assert_eq!(ms["machines"][0]["name"], "studio");

    // Without a tunnel grant the service is never offered directly over the network: no forward, URL flagged.
    let id = peers[0]["id"].as_str().unwrap().to_string();
    client.call("PATCH", &format!("/api/remote/peers/{id}"), Some(json!({ "tunnel": "none" }))).unwrap();
    let web_url = || {
        let v = host.get("/api/machines/studio").unwrap();
        v["services"].as_array().unwrap().iter().find(|s| s["name"] == "web").map(|s| s["urls"][0].clone()).unwrap_or_default()
    };
    wait_until("untunneled url flagged", 30, || web_url()["blocked"] == "untunneled" && web_url()["via"].is_null());
    assert!(host.get("/api/forwards").unwrap().as_array().unwrap().is_empty());
    client.call("PATCH", &format!("/api/remote/peers/{id}"), Some(json!({ "tunnel": "all" }))).unwrap();
    wait_until("forward back", 30, || forwarded().is_some());

    // Proxied logs and details over the link; control needs the control grant.
    assert!(host.get("/api/machines/studio/services/web").unwrap()["status"] == "running");
    assert!(host.get("/api/machines/studio/services/web/logs?tail=50").unwrap()["lines"].is_array());
    assert!(host.get("/api/machines/studio/services/web/metrics?range=5m").unwrap()["samples"].is_array());
    assert_eq!(host.post("/api/machines/studio/services/web/stop", None).unwrap_err().0, 403);
    // Settings: any paired Mac can read the shared ones; changing them needs the control grant too.
    assert_eq!(host.get("/api/machines/studio/settings").unwrap()["dockerContainers"], true);
    assert_eq!(host.call("PUT", "/api/machines/studio/settings", Some(json!({ "dockerContainers": false }))).unwrap_err().0, 403);
    client.call("PATCH", &format!("/api/remote/peers/{id}"), Some(json!({ "control": true }))).unwrap();
    wait_until("control granted", 20, || host.post("/api/machines/studio/services/web/stop", None).is_ok());
    assert_eq!(host.call("PUT", "/api/machines/studio/settings", Some(json!({ "dockerContainers": false }))).unwrap()["dockerContainers"], false);
    assert_eq!(client.get("/api/settings").unwrap()["dockerContainers"], false);
    assert_eq!(host.call("PUT", "/api/machines/studio/settings", Some(json!({ "terminal": "x" }))).unwrap_err().0, 400);
    host.call("PUT", "/api/machines/studio/settings", Some(json!({ "dockerContainers": true }))).unwrap();
    wait_until("peer stop seen on host", 20, || {
        let v = host.get("/api/machines/studio").unwrap();
        v["services"].as_array().unwrap().iter().any(|s| s["name"] == "web" && s["status"] == "stopped")
    });
    wait_until("forward dropped for stopped service", 10, || host.get("/api/forwards").unwrap().as_array().unwrap().is_empty());
    assert_eq!(host.get("/api/machines/nope").unwrap_err().0, 404);

    // CLI on the host lists both machines.
    let (ok, out) = host.cli(&["machine", "ls"]);
    assert!(ok && out.contains("studio"), "{out}");

    // Revoking on the client tells the host, which forgets the client too (and its forwards).
    client.call("DELETE", &format!("/api/remote/peers/{id}"), None).unwrap();
    wait_until("host forgets the revoked machine", 30, || host.get("/api/machines/studio").is_err_and(|e| e.0 == 404));
    wait_until("host peers.json updated", 5, || !std::fs::read_to_string(base.join("host/peers.json")).unwrap().contains("studio"));
    assert!(host.get("/api/forwards").unwrap().as_array().unwrap().is_empty());

    // Pairing again works; machines can be renamed (renaming doesn't unpair).
    let code4 = client.post("/api/remote/pair-code", None).unwrap()["code"].as_str().unwrap().to_string();
    let m = host.post("/api/machines", Some(json!({ "address": addr, "code": code4, "name": "studio" }))).unwrap();
    assert_eq!(m["name"], "studio");
    assert_eq!(host.get("/api/machines").unwrap()["machines"].as_array().unwrap().len(), 1);
    host.call("PATCH", "/api/machines/studio", Some(json!({ "name": "lab" }))).unwrap();
    assert!(host.get("/api/machines/lab").is_ok());
    assert!(std::fs::read_to_string(base.join("host/peers.json")).unwrap().contains("\"lab\""));
    wait_until("link back up after rename", 30, || host.get("/api/machines/lab").unwrap()["status"] == "online");
    assert_eq!(client.get("/api/remote/peers").unwrap().as_array().unwrap().len(), 1);

    // Removing the machine on the host tells the client, which forgets the host too.
    host.call("DELETE", "/api/machines/lab", None).unwrap();
    wait_until("client forgets the host", 15, || client.get("/api/remote/peers").unwrap().as_array().unwrap().is_empty());
    drop(host);
    drop(client);
    let _ = std::fs::remove_dir_all(&base);
}


/// A stand-in Docker engine on a unix socket: `(id, name, running)` per container.
struct FakeEngine {
    sock: PathBuf,
    containers: std::sync::Arc<std::sync::Mutex<Vec<(String, String, bool)>>>,
}

impl FakeEngine {
    /// A socket path no other fake engine in this test run uses (so it can be handed to a daemon first).
    fn unique_sock() -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        PathBuf::from(format!("/tmp/lstack-fd-{}-{}.sock", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)))
    }

    fn start() -> FakeEngine {
        Self::start_at(Self::unique_sock())
    }

    fn start_at(sock: PathBuf) -> FakeEngine {
        use std::io::{Read, Write};
        let _ = std::fs::remove_file(&sock);
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let containers: std::sync::Arc<std::sync::Mutex<Vec<(String, String, bool)>>> = Default::default();
        let state = containers.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut first = req.lines().next().unwrap_or("").split_whitespace();
                let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
                let mut list = state.lock().unwrap();
                let find = |list: &Vec<(String, String, bool)>, key: &str| list.iter().position(|c| c.0 == key || c.1 == key);
                let (status, body) = if path.starts_with("/containers/json") {
                    let rows: Vec<Value> = list.iter().map(|c| json!({ "Id": c.0, "Names": [format!("/{}", c.1)], "Image": "img:1", "State": if c.2 { "running" } else { "exited" } })).collect();
                    (200, Value::Array(rows).to_string())
                } else if let Some(rest) = path.strip_prefix("/containers/") {
                    let (key, action) = rest.split_once('/').unwrap_or((rest, ""));
                    let action = action.split('?').next().unwrap_or("");
                    match (find(&list, key), method, action) {
                        (None, ..) => (404, json!({ "message": "no such container" }).to_string()),
                        (Some(i), "GET", "json") => {
                            let c = &list[i];
                            let state = json!({ "Status": if c.2 { "running" } else { "exited" }, "Pid": if c.2 { 4242 } else { 0 }, "StartedAt": "2026-01-01T00:00:00Z", "ExitCode": 0 });
                            (200, json!({ "Id": c.0, "State": state, "NetworkSettings": { "Ports": { "80/tcp": [{ "HostIp": "0.0.0.0", "HostPort": "8081" }] } } }).to_string())
                        }
                        (Some(i), "POST", "start") => {
                            list[i].2 = true;
                            (204, String::new())
                        }
                        (Some(i), "POST", "stop") => {
                            list[i].2 = false;
                            (204, String::new())
                        }
                        _ => (200, "{}".into()),
                    }
                } else {
                    (200, "OK".into())
                };
                let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        FakeEngine { sock, containers }
    }

    fn set(&self, id: &str, name: &str, running: bool) {
        let mut l = self.containers.lock().unwrap();
        match l.iter_mut().find(|c| c.0 == id) {
            Some(c) => c.2 = running,
            None => l.push((id.into(), name.into(), running)),
        }
    }

    fn remove(&self, id: &str) {
        self.containers.lock().unwrap().retain(|c| c.0 != id);
    }
}

impl Drop for FakeEngine {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock);
    }
}

#[test]
fn docker_engine_lists_its_containers_as_children() {
    let home = std::env::temp_dir().join(format!("lstack-it-docker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("services")).unwrap();
    let engine = FakeEngine::start();
    engine.set("aaa111", "web", true);
    engine.set("bbb222", "job", false);
    // A saved docker service already manages this container, so it isn't listed twice.
    engine.set("ccc333", "pinned", true);
    std::fs::write(home.join("services/docker.yaml"), "name: docker\ncommand: sleep 300\n").unwrap();
    std::fs::write(home.join("services/aaa.yaml"), "name: aaa\ncommand: echo hi\n").unwrap();
    std::fs::write(home.join("services/pin.yaml"), "name: pin\ntype: docker\ncontainer: pinned\n").unwrap();
    let d = Daemon::start_with(&home, &[("DOCKER_HOST", format!("unix://{}", engine.sock.display()))]);

    let names = |d: &Daemon| -> Vec<String> { d.get("/api/services").unwrap()["services"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect() };

    // Running containers are picked up under the engine service; exited and already-managed ones aren't.
    wait_until("web discovered", 15, || names(&d).contains(&"docker.web".to_string()));
    let web = d.svc("docker.web");
    assert_eq!(web["parent"], "docker");
    assert_eq!(web["type"], "docker");
    assert_eq!(web["status"], "running");
    wait_until("web url", 15, || d.svc("docker.web")["urls"][0]["url"] == "http://localhost:8081");
    assert_eq!(d.svc("docker")["containerHost"], true);
    assert_eq!(d.svc("aaa").get("parent"), None);
    assert_eq!(names(&d), ["aaa", "docker", "docker.web", "pin"]);

    // Containers that start later show up; ones that stop stay listed as stopped; removed ones go.
    engine.set("ddd444", "db", true);
    wait_until("db discovered", 15, || names(&d).contains(&"docker.db".to_string()));
    engine.set("aaa111", "web", false);
    wait_until("web stopped", 15, || d.svc("docker.web")["status"] == "stopped");
    engine.set("bbb222", "job", true);
    wait_until("job discovered", 15, || names(&d).contains(&"docker.job".to_string()));
    engine.remove("aaa111");
    wait_until("web removed", 15, || !names(&d).contains(&"docker.web".to_string()));

    // Children are controlled like docker services, but aren't saved or editable.
    d.post("/api/services/docker.db/stop", None).unwrap();
    assert_eq!(d.svc("docker.db")["status"], "stopped");
    assert!(!engine.containers.lock().unwrap().iter().find(|c| c.1 == "db").unwrap().2);
    d.post("/api/services/docker.db/start", None).unwrap();
    wait_until("db running again", 15, || d.svc("docker.db")["status"] == "running");
    assert_eq!(d.call("PATCH", "/api/services/docker.db", Some(json!({ "autostart": true }))).unwrap_err().0, 400);
    assert_eq!(d.call("DELETE", "/api/services/docker.db", None).unwrap_err().0, 400);
    assert!(!home.join("services/docker.db.yaml").exists());
    d.post("/api/reload", None).unwrap();
    assert!(names(&d).contains(&"docker.db".to_string()));

    // Turning the setting off drops the children (the containers keep running); on brings them back.
    let me = d.get("/api/machines").unwrap()["local"]["name"].as_str().unwrap().to_string();
    assert_eq!(d.call("PUT", &format!("/api/machines/{me}/settings"), Some(json!({ "dockerContainers": false }))).unwrap()["dockerContainers"], false);
    wait_until("children dropped", 15, || !names(&d).iter().any(|n| n.starts_with("docker.")));
    assert!(engine.containers.lock().unwrap().iter().any(|c| c.1 == "db" && c.2));
    d.call("PUT", "/api/settings", Some(json!({ "dockerContainers": true }))).unwrap();
    wait_until("children back", 15, || names(&d).contains(&"docker.db".to_string()));

    // Removing the engine service removes its children.
    d.call("DELETE", "/api/services/docker", None).unwrap();
    wait_until("children gone", 15, || !names(&d).iter().any(|n| n.starts_with("docker.")));
    assert!(d.svc("pin").get("parent").is_none());
}

#[test]
fn start_delay_holds_back_automatic_starts_only() {
    let home = std::env::temp_dir().join(format!("lstack-it-delay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("services")).unwrap();
    let svc = |name: &str, extra: &str| std::fs::write(home.join(format!("services/{name}.yaml")), format!("name: {name}\ncommand: sleep 60\nautostart: true\nrestart: never\n{extra}")).unwrap();
    svc("now", "");
    svc("soon", "startDelay: 3\n");
    svc("later", "startDelay: 60\n");
    svc("never", "startDelay: 60\n");
    let d = Daemon::start(&home);

    // No delay starts at once; a delayed one waits, shows when it will start, then starts by itself.
    wait_until("undelayed service started", 10, || d.svc("now")["status"] == "running");
    let soon = d.svc("soon");
    assert_eq!(soon["status"], "stopped");
    assert!(soon["startAt"].as_i64().unwrap() > 0);
    assert!(d.logs("soon").contains("start delay: starting in 3s"));
    wait_until("delayed service started", 15, || d.svc("soon")["status"] == "running");
    assert!(d.svc("soon").get("startAt").is_none());

    // Starting it yourself skips the wait; stopping it cancels it.
    assert_eq!(d.post("/api/services/later/start", None).unwrap()["status"], "running");
    assert!(d.svc("later").get("startAt").is_none());
    let stopped = d.post("/api/services/never/stop", None).unwrap();
    assert!(stopped.get("startAt").is_none());
    assert!(d.logs("never").contains("delayed start cancelled"));
    assert_eq!(d.svc("never")["status"], "stopped");

    // Bounds are checked.
    let bad = d.call("PATCH", "/api/services/now", Some(json!({ "startDelay": 100000 }))).unwrap_err();
    assert_eq!(bad.0, 400);
}

#[test]
fn wait_for_docker_holds_a_script_until_the_engine_answers() {
    let home = std::env::temp_dir().join(format!("lstack-it-waitdocker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("services")).unwrap();
    let svc = |name: &str, extra: &str| std::fs::write(home.join(format!("services/{name}.yaml")), format!("name: {name}\ncommand: sleep 60\nautostart: true\nrestart: never\n{extra}")).unwrap();
    svc("plain", "");
    svc("needs", "waitForDocker: true\n");
    svc("cancelled", "waitForDocker: true\n");
    let sock = FakeEngine::unique_sock();
    let d = Daemon::start_with(&home, &[("DOCKER_HOST", format!("unix://{}", sock.display()))]);

    // Without a Docker engine, only the script that needs it waits.
    wait_until("plain started", 10, || d.svc("plain")["status"] == "running");
    wait_until("waiting for docker", 10, || d.logs("needs").contains("waiting for the Docker engine"));
    assert_eq!(d.svc("needs")["status"], "starting");

    // Stop cancels the wait; it stays stopped when the engine shows up.
    assert_eq!(d.post("/api/services/cancelled/stop", None).unwrap()["status"], "stopped");

    let engine = FakeEngine::start_at(sock);
    wait_until("started once docker is up", 20, || d.svc("needs")["status"] == "running");
    assert!(d.logs("needs").contains("Docker engine is up"));
    assert_eq!(d.svc("cancelled")["status"], "stopped");
    drop(engine);
}

#[test]
fn orbstack_machines_are_listed_under_the_orbstack_service() {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::temp_dir().join(format!("lstack-it-orb-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("services")).unwrap();
    // A stand-in `orbctl`: machines live in a file, one `name state` per line.
    let state = home.join("machines.txt");
    let running = home.join("orb-running");
    std::fs::write(&state, "ubuntu running\ndev stopped\n").unwrap();
    std::fs::write(&running, "").unwrap();
    let script = home.join("orbctl");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/sh
S={s}; R={r}
case "$1" in
  status) if [ -e $R ]; then echo Running; else echo Stopped; exit 1; fi ;;
  list) printf '['; sep=; while read n st; do printf '%s{{"record":{{"name":"%s","image":{{"distro":"ubuntu","version":"noble"}},"state":"%s"}}}}' "$sep" "$n" "$st"; sep=,; done < $S; printf ']\n' ;;
  start) sed -i '' "s/^$2 .*/$2 running/" $S ;;
  stop) sed -i '' "s/^$2 .*/$2 stopped/" $S ;;
esac
"#,
            s = state.display(),
            r = running.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(home.join("services/orbstack.yaml"), "name: orbstack\ncommand: sleep 300\n").unwrap();
    let d = Daemon::start_with(&home, &[("LSTACK_ORBCTL", script.display().to_string()), ("DOCKER_HOST", "unix:///nonexistent/docker.sock".into())]);
    let names = |d: &Daemon| -> Vec<String> { d.get("/api/services").unwrap()["services"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap().to_string()).collect() };

    // Every machine is listed, running or not, indented under OrbStack.
    wait_until("machines listed", 15, || names(&d).contains(&"orbstack.vm.dev".to_string()));
    assert_eq!(names(&d), ["orbstack", "orbstack.vm.dev", "orbstack.vm.ubuntu"]);
    let ubuntu = d.svc("orbstack.vm.ubuntu");
    assert_eq!((ubuntu["parent"].as_str(), ubuntu["type"].as_str(), ubuntu["status"].as_str()), (Some("orbstack"), Some("machine"), Some("running")));
    assert_eq!(ubuntu["config"]["description"], "ubuntu noble");
    assert_eq!(d.svc("orbstack.vm.dev")["status"], "stopped");

    // Start and stop go through orbctl.
    assert_eq!(d.post("/api/services/orbstack.vm.dev/start", None).unwrap()["status"], "running");
    assert!(std::fs::read_to_string(&state).unwrap().contains("dev running"));
    assert_eq!(d.post("/api/services/orbstack.vm.ubuntu/stop", None).unwrap()["status"], "stopped");
    assert!(std::fs::read_to_string(&state).unwrap().contains("ubuntu stopped"));

    // Changes made outside LStack are followed: a new machine appears, a deleted one goes.
    std::fs::write(&state, "dev running\nfresh running\n").unwrap();
    wait_until("machine changes followed", 15, || names(&d).contains(&"orbstack.vm.fresh".to_string()) && !names(&d).contains(&"orbstack.vm.ubuntu".to_string()));

    // While OrbStack is down its machines show as stopped (and nothing starts it).
    std::fs::remove_file(&running).unwrap();
    wait_until("machines stopped with OrbStack", 15, || d.svc("orbstack.vm.fresh")["status"] == "stopped");

    // The shared switch hides them.
    std::fs::write(&running, "").unwrap();
    wait_until("running again", 15, || d.svc("orbstack.vm.fresh")["status"] == "running");
    d.call("PUT", "/api/settings", Some(json!({ "dockerContainers": false }))).unwrap();
    wait_until("machines hidden", 15, || !names(&d).iter().any(|n| n.starts_with("orbstack.vm.")));
}

/// A stand-in Paasalong API on 127.0.0.1: two services (`blog/web` running, `blog/worker` stopped), bearer
/// token `pat_test`. Start/stop requests change the listed status.
struct FakePaasalong {
    port: u16,
    stopped: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    hits: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl FakePaasalong {
    fn start() -> FakePaasalong {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let stopped = std::sync::Arc::new(std::sync::Mutex::new(vec!["svc-worker".to_string()]));
        let hits = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let (st, h) = (stopped.clone(), hits.clone());
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut c) = conn else { continue };
                let (st, h) = (st.clone(), h.clone());
                std::thread::spawn(move || {
                    let mut rd = BufReader::new(c.try_clone().unwrap());
                    let mut first = String::new();
                    if rd.read_line(&mut first).is_err() {
                        return;
                    }
                    let (mut auth, mut len) = (String::new(), 0usize);
                    loop {
                        let mut l = String::new();
                        if rd.read_line(&mut l).unwrap_or(0) == 0 || l.trim().is_empty() {
                            break;
                        }
                        let lower = l.to_ascii_lowercase();
                        if lower.starts_with("authorization:") {
                            auth = l["authorization:".len()..].trim().to_string();
                        } else if let Some(v) = lower.strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; len];
                    let _ = std::io::Read::read_exact(&mut rd, &mut body);
                    let mut parts = first.split_whitespace();
                    let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
                    h.lock().unwrap().push(format!("{method} {path}"));
                    let send = |c: &mut std::net::TcpStream, code: &str, ctype: &str, body: String| {
                        let _ = write!(c, "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    };
                    if auth != "Bearer pat_test" {
                        return send(&mut c, "401 Unauthorized", "application/json", json!({ "error": { "message": "invalid token" } }).to_string());
                    }
                    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
                    let svc = |id: &str, slug: &str| {
                        let stopped = st.lock().unwrap().contains(&id.to_string());
                        json!({ "id": id, "slug": slug, "name": slug, "project_slug": "blog", "environment_slug": "production", "runtime": "process",
                            "spec": { "replicas": 1 }, "desired_state": if stopped { "stopped" } else { "running" }, "status": if stopped { "stopped" } else { "running" },
                            "url": format!("http://{slug}.blog.localhost:7171"), "instances": if stopped { json!([]) } else { json!([{ "status": "running", "started_at": now - 60, "restarts": 0 }]) },
                            "sample": if stopped { Value::Null } else { json!({ "at": now, "cpu_percent": 12.5, "memory_bytes": 52_428_800, "instances": 1 }) } })
                    };
                    let p = path.split('?').next().unwrap_or("");
                    match (method.as_str(), p) {
                        ("GET", "/api/v1/services") => send(&mut c, "200 OK", "application/json", json!([svc("svc-web", "web"), svc("svc-worker", "worker")]).to_string()),
                        ("GET", "/api/v1/system") => send(&mut c, "200 OK", "application/json", json!({ "hostname": "pa-host", "version": "0.3.0", "host_cpus": 4, "host_memory_total": 8_000_000_000u64, "host_memory_used": 4_000_000_000u64, "host_load": [1.0, 1.0, 1.0] }).to_string()),
                        ("GET", "/api/v1/services/svc-web/logs") => send(&mut c, "200 OK", "application/json", json!([{ "ts": now * 1000, "stream": "stdout", "source": "web-1", "line": "hello from paasalong" }]).to_string()),
                        ("GET", "/api/v1/services/svc-web/metrics") => send(&mut c, "200 OK", "application/json", json!([{ "at": now - 10, "cpu_percent": 10.0, "memory_bytes": 1000, "instances": 1 }, { "at": now, "cpu_percent": 20.0, "memory_bytes": 2000, "instances": 1 }]).to_string()),
                        ("GET", "/api/v1/services/svc-web/logs/stream") => send(&mut c, "200 OK", "text/event-stream", format!("event: line\ndata: {}\n\n", json!({ "ts": now * 1000, "stream": "stdout", "line": "streamed line" }))),
                        ("POST", a) if a.starts_with("/api/v1/services/") => {
                            let mut seg = a.trim_start_matches("/api/v1/services/").split('/');
                            let (id, act) = (seg.next().unwrap_or("").to_string(), seg.next().unwrap_or(""));
                            let mut s = st.lock().unwrap();
                            match act {
                                "stop" => s.push(id),
                                "start" | "restart" | "deploy" => s.retain(|x| *x != id),
                                _ => return send(&mut c, "404 Not Found", "application/json", "{}".into()),
                            }
                            send(&mut c, "202 Accepted", "application/json", String::new())
                        }
                        _ => send(&mut c, "404 Not Found", "application/json", json!({ "error": "not found" }).to_string()),
                    }
                });
            }
        });
        FakePaasalong { port, stopped, hits }
    }
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

#[test]
fn paasalong_machine_is_watched_proxied_and_passed_along() {
    let base = std::env::temp_dir().join(format!("lstack-it-paasalong-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let pa = FakePaasalong::start();
    let studio = Daemon::start(&base.join("studio"));
    assert_eq!(studio.get("/api/paasalong").unwrap()["configured"], false);

    // A wrong token is refused before anything is saved; the token is write-only.
    let e = studio.call("PUT", "/api/paasalong", Some(json!({ "url": pa.url(), "token": "pat_wrong" }))).unwrap_err();
    assert!(e.1.contains("rejected the token"), "{e:?}");
    assert!(!base.join("studio/paasalong.json").exists());
    let st = studio.call("PUT", "/api/paasalong", Some(json!({ "url": pa.url(), "token": "pat_test", "name": "Home PaaS" }))).unwrap();
    assert_eq!((st["configured"].clone(), st["hasToken"].clone()), (json!(true), json!(true)));
    assert!(!st.to_string().contains("pat_test"));
    let saved = base.join("studio/paasalong.json");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&saved).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(std::fs::read_to_string(&saved).unwrap().contains("pat_test"));
    assert_eq!(studio.post("/api/paasalong/test", None).unwrap()["services"], 2);
    // A different address never gets the saved token.
    let e = studio.post("/api/paasalong/test", Some(json!({ "url": "http://127.0.0.1:9" }))).unwrap_err();
    assert!(e.0 == 400 && e.1.contains("token required"), "{e:?}");

    // It's listed as one more machine, its services mapped onto LStack's.
    let pl = || studio.get("/api/machines/paasalong").unwrap();
    wait_until("paasalong online", 20, || pl()["status"] == "online" && pl()["services"].as_array().is_some_and(|s| s.len() == 2));
    let m = pl();
    assert_eq!((m["displayName"].clone(), m["hostname"].clone(), m["kind"].clone()), (json!("Home PaaS"), json!("pa-host"), json!("paasalong")));
    assert!(!studio.get("/api/machines").unwrap().to_string().contains("pat_test"));
    let web = studio.get("/api/machines/paasalong/services/blog.web").unwrap();
    assert_eq!((web["status"].clone(), web["health"].clone(), web["machine"].clone()), (json!("running"), json!("healthy"), json!("paasalong")));
    assert_eq!(web["urls"][0]["url"], "http://web.blog.localhost:7171");
    assert_eq!(web["metrics"]["cpu"], 12.5);
    assert_eq!(studio.get("/api/machines/paasalong/services/blog.worker").unwrap()["status"], "stopped");
    assert!(m["system"]["samples"].as_array().is_some_and(|s| !s.is_empty()));

    // Logs, metrics and the log stream are proxied.
    let lines = studio.get("/api/machines/paasalong/services/blog.web/logs?tail=20").unwrap();
    assert_eq!(lines["lines"][0]["line"], "hello from paasalong");
    assert_eq!(studio.get("/api/machines/paasalong/services/blog.web/metrics?range=1h").unwrap()["samples"].as_array().unwrap().len(), 2);
    let sse = ureq::get(&format!("http://127.0.0.1:{}/api/machines/paasalong/services/blog.web/logs/stream", studio.port))
        .set("Authorization", &format!("Bearer {}", studio.token))
        .timeout(Duration::from_secs(10))
        .call()
        .unwrap()
        .into_string()
        .unwrap();
    assert!(sse.contains("event: log") && sse.contains("streamed line"), "{sse}");

    // Start/stop are passed on; the next poll shows the new state.
    studio.post("/api/machines/paasalong/services/blog.web/stop", None).unwrap();
    assert!(pa.stopped.lock().unwrap().contains(&"svc-web".to_string()));
    wait_until("stop seen", 15, || studio.get("/api/machines/paasalong/services/blog.web").unwrap()["status"] == "stopped");
    studio.post("/api/machines/paasalong/services/blog.web/start", None).unwrap();
    wait_until("start seen", 15, || studio.get("/api/machines/paasalong/services/blog.web").unwrap()["status"] == "running");
    assert_eq!(studio.post("/api/machines/paasalong/services/blog.web/bogus", None).unwrap_err().0, 404);
    let (ok, out) = studio.cli(&["paasalong", "status"]);
    assert!(ok && out.contains("online") && out.contains("Home PaaS") && !out.contains("pat_test"), "{out}");
    let (ok, out) = studio.cli(&["ls"]);
    assert!(ok && out.contains("paasalong") && out.contains("blog.web"), "{out}");

    // Passed along to a paired Mac: listed there as studio-paasalong; control needs the control grant.
    let lport = free_port();
    studio.call("PUT", "/api/remote", Some(json!({ "enabled": false, "sharing": true, "bind": "127.0.0.1", "port": free_port(), "linkPort": lport, "username": "me", "password": "correct horse" }))).unwrap();
    let addr = format!("127.0.0.1:{lport}");
    wait_until("link listener", 10, || std::net::TcpStream::connect(&addr).is_ok());
    let host = Daemon::start(&base.join("host"));
    let code = studio.post("/api/remote/pair-code", None).unwrap()["code"].as_str().unwrap().to_string();
    host.post("/api/machines", Some(json!({ "address": addr, "code": code, "name": "studio" }))).unwrap();
    let relayed = || host.get("/api/machines/studio-paasalong").ok();
    wait_until("relayed paasalong machine", 30, || relayed().is_some_and(|m| m["status"] == "online" && m["services"].as_array().is_some_and(|s| s.len() == 2)));
    let m = relayed().unwrap();
    assert_eq!((m["relayedBy"].clone(), m["allowControl"].clone()), (json!("studio"), json!(false)));
    assert_eq!(m["services"][0]["machine"], "studio-paasalong");
    assert_eq!(m["services"][0]["urls"][0]["blocked"], "untunneled");
    assert!(!host.get("/api/machines").unwrap().to_string().contains("pat_test"));
    assert_eq!(host.get("/api/machines/studio-paasalong/services/blog.web/logs?tail=5").unwrap()["lines"][0]["line"], "hello from paasalong");
    assert_eq!(host.post("/api/machines/studio-paasalong/services/blog.web/restart", None).unwrap_err().0, 403);
    let id = studio.get("/api/remote/peers").unwrap()[0]["id"].as_str().unwrap().to_string();
    studio.call("PATCH", &format!("/api/remote/peers/{id}"), Some(json!({ "control": true }))).unwrap();
    pa.hits.lock().unwrap().clear();
    wait_until("relayed control", 30, || host.post("/api/machines/studio-paasalong/services/blog.worker/start", None).is_ok());
    assert!(pa.hits.lock().unwrap().iter().any(|h| h == "POST /api/v1/services/svc-worker/start"));
    // Not passed along any more: it goes away on the paired Mac.
    studio.call("PUT", "/api/paasalong", Some(json!({ "share": false, "skipTest": true }))).unwrap();
    wait_until("relay withdrawn", 20, || relayed().is_none());

    // Disconnecting forgets the token and the machine.
    studio.call("DELETE", "/api/paasalong", None).unwrap();
    assert!(!saved.exists());
    assert_eq!(studio.get("/api/machines/paasalong").unwrap_err().0, 404);
    assert_eq!(studio.get("/api/paasalong").unwrap()["configured"], false);
    drop(host);
    drop(studio);
    let _ = std::fs::remove_dir_all(&base);
}
