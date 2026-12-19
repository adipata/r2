// The local HTTP API (spec §5.21, r2 addition): the `api` command, the checks before
// routing, and the three endpoints over a real loopback socket. No thread is involved:
// the test writes its request, then calls the service the prompt's idle callback calls.
use std::cell::RefCell;
use std::io::{Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::time::{Duration, Instant};

use r2_core::error::ErrorKind;
use r2_core::io::ConsoleIo;
use r2_memory::MemoryProvider;
use r2_provider::{Provider, ProviderRegistry};
use r2_testkit::{FakeProvider, ScriptedIo};
use serde_json::{Value, json};

use crate::api::http::{self, MAX_BODY};
use crate::commands::api::parse_address;
use crate::context::AppContext;
use crate::testing::{CtxBuilder, run_line};

/// A console at its prompt: memory provider "mem" with an EC and an RSA key pair, and a
/// logged-out PKCS#11 fake "hsm".
fn console() -> (Rc<AppContext>, Rc<ScriptedIo>) {
    let io = Rc::new(ScriptedIo::empty());
    let providers = ProviderRegistry::new();
    providers
        .register(Rc::new(MemoryProvider::new("mem")) as Rc<dyn Provider>)
        .unwrap();
    providers
        .register(Rc::new(
            FakeProvider::new("hsm")
                .with_type_name("pkcs11")
                .starting_logged_out(),
        ) as Rc<dyn Provider>)
        .unwrap();
    let ctx = CtxBuilder::new(Rc::clone(&io) as Rc<dyn ConsoleIo>)
        .providers(providers)
        .build();
    run_line(&ctx, "generate mem ec curve=p256 --label sig").unwrap();
    run_line(&ctx, "generate mem rsa size=2048 --label pair").unwrap();
    crate::api::install(&ctx);
    crate::api::note_terminal_prompt();
    (ctx, io)
}

/// `api start` on a free loopback port; the address it listens on.
fn started(ctx: &AppContext, line: &str) -> SocketAddr {
    run_line(ctx, line).unwrap();
    crate::api::status().unwrap().addr
}

struct Answer {
    status: u16,
    body: Value,
    /// The console line of the request.
    line: String,
}

/// Send raw request text, serve it as the idle callback does, read the answer.
fn exchange(addr: SocketAddr, raw: &str) -> Answer {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    let lines = RefCell::new(Vec::new());
    let start = Instant::now();
    while lines.borrow().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(10), "not served");
        crate::api::service(&|line| lines.borrow_mut().push(line));
    }
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.contains("Content-Type: application/json"), "{head}");
    assert!(head.contains("Connection: close"), "{head}");
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let line = lines.borrow()[0].clone();
    Answer {
        status,
        body: serde_json::from_str(body).unwrap(),
        line,
    }
}

fn get(addr: SocketAddr, target: &str) -> Answer {
    exchange(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
}

fn post_with(addr: SocketAddr, target: &str, headers: &str, body: &str) -> Answer {
    exchange(
        addr,
        &format!(
            "POST {target} HTTP/1.1\r\nHost: {addr}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn post(addr: SocketAddr, target: &str, body: &Value) -> Answer {
    post_with(
        addr,
        target,
        "Content-Type: application/json\r\n",
        &body.to_string(),
    )
}

fn error_of(answer: &Answer) -> (&str, &str) {
    let error = &answer.body["error"];
    (
        error["kind"].as_str().unwrap(),
        error["message"].as_str().unwrap(),
    )
}

// ---------------------------------------------------------------------------------------
// the command
// ---------------------------------------------------------------------------------------

#[test]
fn api_is_off_until_started_and_stops() {
    let (ctx, io) = console();
    run_line(&ctx, "api").unwrap();
    assert!(
        io.text().contains("the API is not running"),
        "{}",
        io.text()
    );
    assert_eq!(crate::api::status(), None);
    let addr = started(&ctx, "api start :0");
    assert!(addr.ip().is_loopback());
    assert!(
        io.text().contains(&format!(
            "API listening on http://{addr} — programs on this machine only, no API key"
        )),
        "{}",
        io.text()
    );
    assert!(!io.text().contains("API key:"));
    // a second start is refused, the first keeps running
    let err = run_line(&ctx, "api start :0").unwrap_err();
    assert!(err.message.contains("already listening"), "{}", err.message);
    assert_eq!(get(addr, "/v1/keys").status, 200);
    run_line(&ctx, "api").unwrap();
    assert!(
        io.text().contains("no API key, 1 request served"),
        "{}",
        io.text()
    );
    run_line(&ctx, "api stop").unwrap();
    assert!(io.text().contains(&format!("API on http://{addr} stopped")));
    assert_eq!(crate::api::status(), None);
    assert!(TcpStream::connect(addr).is_err());
    run_line(&ctx, "api stop").unwrap();
    assert!(
        io.output()
            .last()
            .unwrap()
            .contains("the API is not running")
    );
}

#[test]
fn api_start_needs_the_terminal_prompt() {
    let io = Rc::new(ScriptedIo::empty());
    let ctx = CtxBuilder::new(Rc::clone(&io) as Rc<dyn ConsoleIo>).build();
    let err = run_line(&ctx, "api start :0").unwrap_err();
    assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
    assert_eq!(err.message, "the API needs an interactive terminal");
    assert_eq!(crate::api::status(), None);
}

#[test]
fn api_arguments_are_checked() {
    let (ctx, _io) = console();
    for line in [
        "api bogus",
        "api stop now",
        "api start :0 extra",
        "api --key",
        "api stop --key",
        "api start --port 1",
        "api start a=b",
    ] {
        assert!(run_line(&ctx, line).is_err(), "{line}");
    }
    let err = run_line(&ctx, "api start example.org").unwrap_err();
    assert_eq!(err.param_name(), Some("address"));
    assert_eq!(crate::api::status(), None);
}

#[test]
fn addresses_parse() {
    let parse = |text| parse_address(Some(text)).unwrap().to_string();
    assert_eq!(parse_address(None).unwrap().to_string(), "127.0.0.1:7272");
    assert_eq!(parse("0.0.0.0"), "0.0.0.0:7272");
    assert_eq!(parse("0.0.0.0:9000"), "0.0.0.0:9000");
    assert_eq!(parse(":9000"), "127.0.0.1:9000");
    assert_eq!(parse("localhost"), "127.0.0.1:7272");
    assert_eq!(parse("localhost:81"), "127.0.0.1:81");
    assert_eq!(parse("::1"), "[::1]:7272");
    assert_eq!(parse("[::1]:9000"), "[::1]:9000");
    for bad in ["", "host", "1.2.3.4:x", "1.2.3.4:70000", ":"] {
        assert!(parse_address(Some(bad)).is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------------------

#[test]
fn keys_lists_what_the_keys_command_lists() {
    let (ctx, _io) = console();
    let addr = started(&ctx, "api start :0");
    let answer = get(addr, "/v1/keys");
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.line, "api: 127.0.0.1 keys — ok");
    assert_eq!(answer.body["count"], 4);
    assert_eq!(answer.body["not_logged_in"], json!(["hsm"]));
    assert_eq!(
        answer.body["providers"],
        json!([{"name": "mem", "complete": true}])
    );
    let refs: Vec<&str> = answer.body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["ref"].as_str().unwrap())
        .collect();
    assert_eq!(
        refs,
        [
            "mem:sig:priv",
            "mem:sig:pub",
            "mem:pair:priv",
            "mem:pair:pub"
        ]
    );
    // the public key (SPKI DER, base64): a private key carries its public half's
    let spki = answer.body["keys"][1]["public_key"].as_str().unwrap();
    {
        use base64::Engine as _;
        let der = base64::engine::general_purpose::STANDARD
            .decode(spki)
            .unwrap();
        assert_eq!(der[0], 0x30);
        assert_eq!(der.len(), 91); // a P-256 SubjectPublicKeyInfo
    }
    assert_eq!(
        answer.body["keys"][0],
        json!({
            "ref": "mem:sig:priv", "provider": "mem", "label": "sig", "id": null,
            "class": "private", "algorithm": "ec", "size_bits": null, "curve": "p256",
            "exportable": true, "public_key": spki,
        })
    );
    assert_ne!(answer.body["keys"][2]["public_key"], json!(spki));
    assert_eq!(
        answer.body["keys"][2]["public_key"],
        answer.body["keys"][3]["public_key"]
    );
    // also when the filter leaves the public half out of the answer
    let private_only = get(addr, "/v1/keys?filter=sig:priv");
    assert_eq!(private_only.body["count"], 1);
    assert_eq!(private_only.body["keys"][0]["public_key"], json!(spki));
    let without = get(addr, "/v1/keys?public_keys=false");
    assert_eq!(without.body["keys"][1]["public_key"], Value::Null);
    // a secret key has none
    run_line(&ctx, "generate mem aes size=128 --label k").unwrap();
    let secret = get(addr, "/v1/keys?filter=mem:k");
    assert_eq!(secret.body["keys"][0]["public_key"], Value::Null);
    assert_eq!(answer.body["keys"][2]["size_bits"], 2048);
    assert_eq!(answer.body["keys"][2]["algorithm"], "rsa");

    let filtered = get(addr, "/v1/keys?provider=mem&filter=PAIR%3Apub");
    assert_eq!(filtered.body["count"], 1, "{}", filtered.body);
    assert_eq!(filtered.body["keys"][0]["ref"], "mem:pair:pub");
    assert_eq!(filtered.body["not_logged_in"], json!([]));

    let logged_out = get(addr, "/v1/keys?provider=hsm");
    assert_eq!(logged_out.status, 409);
    assert_eq!(error_of(&logged_out).0, "not_logged_in");
    let unknown = get(addr, "/v1/keys?provider=nope");
    assert_eq!(unknown.status, 404);
    assert_eq!(error_of(&unknown).0, "provider_not_found");
}

// ---------------------------------------------------------------------------------------
// sign / verify
// ---------------------------------------------------------------------------------------

#[test]
fn sign_and_verify_round_trip() {
    let (ctx, io) = console();
    let addr = started(&ctx, "api start :0");
    // "hello" in base64; the EC key has one sign mechanism, so none needs naming
    let signed = post(
        addr,
        "/v1/sign",
        &json!({"key": "mem:sig", "data": "aGVsbG8="}),
    );
    assert_eq!(signed.status, 200, "{}", signed.body);
    assert_eq!(signed.line, "api: 127.0.0.1 sign mem:sig — ok");
    assert_eq!(signed.body["key"], "mem:sig");
    assert_eq!(signed.body["mechanism"], "ecdsa");
    assert_eq!(signed.body["encoding"], "base64");
    let signature = signed.body["signature"].as_str().unwrap();
    assert_eq!(signature.len(), 88); // 64 bytes: r || s

    let verified = post(
        addr,
        "/v1/verify",
        &json!({"key": "mem:sig", "mechanism": "ecdsa", "params": {"hash": "sha256"},
                "data": "aGVsbG8=", "signature": signature}),
    );
    assert_eq!(verified.status, 200, "{}", verified.body);
    assert_eq!(
        verified.body,
        json!({"key": "mem:sig", "mechanism": "ecdsa", "valid": true})
    );
    assert_eq!(verified.line, "api: 127.0.0.1 verify mem:sig — valid");

    // other data: a well-formed answer saying the signature is not valid
    let other = post(
        addr,
        "/v1/verify",
        &json!({"key": "mem:sig:pub", "data": "aGVsbG8h", "signature": signature}),
    );
    assert_eq!(other.status, 200);
    assert_eq!(other.body["valid"], false);
    assert_eq!(other.line, "api: 127.0.0.1 verify mem:sig:pub — INVALID");

    // the console's own `verify` accepts what the API signed
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .unwrap();
    run_line(
        &ctx,
        &format!(
            "verify mem:sig ecdsa hash=sha256 0x68656c6c6f --sig 0x{}",
            hex::encode(raw)
        ),
    )
    .unwrap();
    assert!(io.text().contains("signature VALID"), "{}", io.text());
}

#[test]
fn hex_encoding_and_mechanism_parameters() {
    let (ctx, _io) = console();
    let addr = started(&ctx, "api start :0");
    let request = json!({
        "key": "mem:pair", "mechanism": "pss", "encoding": "hex", "data": "68656c6c6f",
        "params": {"hash": "sha384", "salt_len": 20},
    });
    let signed = post(addr, "/v1/sign", &request);
    assert_eq!(signed.status, 200, "{}", signed.body);
    assert_eq!(signed.body["encoding"], "hex");
    let signature = signed.body["signature"].as_str().unwrap().to_owned();
    assert_eq!(signature.len(), 512);
    let mut verify = request.clone();
    verify["signature"] = json!(signature);
    assert_eq!(post(addr, "/v1/verify", &verify).body["valid"], true);
    // the same signature does not verify under other parameters
    verify["params"]["hash"] = json!("sha256");
    assert_eq!(post(addr, "/v1/verify", &verify).body["valid"], false);
}

#[test]
fn a_digest_is_signed_as_it_is_with_prehashed() {
    let (ctx, io) = console();
    let addr = started(&ctx, "api start :0");
    // SHA-256("hello")
    let digest = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    for (key, mechanism) in [
        ("mem:sig", "ecdsa"),
        ("mem:pair", "pkcs1"),
        ("mem:pair", "pss"),
    ] {
        let signed = post(
            addr,
            "/v1/sign",
            &json!({"key": key, "mechanism": mechanism, "encoding": "hex", "data": digest,
                    "params": {"hash": "sha256", "prehashed": true}}),
        );
        assert_eq!(signed.status, 200, "{mechanism}: {}", signed.body);
        let signature = signed.body["signature"].as_str().unwrap();
        // it verifies as a signature over the message, and over the digest
        let message = post(
            addr,
            "/v1/verify",
            &json!({"key": key, "mechanism": mechanism, "encoding": "hex",
                    "data": "68656c6c6f", "signature": signature}),
        );
        assert_eq!(message.body["valid"], true, "{mechanism}: {}", message.body);
        let prehashed = post(
            addr,
            "/v1/verify",
            &json!({"key": key, "mechanism": mechanism, "encoding": "hex", "data": digest,
                    "signature": signature, "params": {"prehashed": "yes"}}),
        );
        assert_eq!(
            prehashed.body["valid"], true,
            "{mechanism}: {}",
            prehashed.body
        );
        // the console's verify takes the same parameter
        run_line(
            &ctx,
            &format!("verify {key} {mechanism} prehashed=yes 0x{digest} --sig 0x{signature}"),
        )
        .unwrap();
        assert!(io.output().last().unwrap().contains("signature VALID"));
    }
    // the message itself is not a digest
    let wrong = post(
        addr,
        "/v1/sign",
        &json!({"key": "mem:sig", "data": "aGVsbG8=", "params": {"prehashed": true}}),
    );
    assert_eq!(wrong.status, 400, "{}", wrong.body);
    assert_eq!(wrong.body["error"]["kind"], "param");
    assert_eq!(wrong.body["error"]["param"], "prehashed");
    assert_eq!(
        wrong.body["error"]["message"],
        "prehashed data must be a sha256 digest (32 bytes), got 5 bytes"
    );
    // Ed25519 and MACs have no such parameter
    run_line(&ctx, "generate mem ec curve=ed25519 --label ed").unwrap();
    let ed = post(
        addr,
        "/v1/sign",
        &json!({"key": "mem:ed", "data": "", "params": {"prehashed": true}}),
    );
    assert_eq!(ed.status, 400, "{}", ed.body);
    assert_eq!(ed.body["error"]["param"], "prehashed");
}

#[test]
fn sign_errors_are_json_and_never_prompt() {
    let (ctx, io) = console();
    let addr = started(&ctx, "api start :0");
    let prompts_before = io.prompts().len();
    let cases: Vec<(Value, u16, &str)> = vec![
        // an RSA key has several sign mechanisms: one must be named
        (json!({"key": "mem:pair", "data": ""}), 400, "param"),
        (
            json!({"key": "mem:pair", "mechanism": "nope", "data": ""}),
            400,
            "unknown_mechanism",
        ),
        (
            json!({"key": "mem:pair", "mechanism": "pkcs1", "data": "",
                   "params": {"hash": "md5"}}),
            400,
            "param",
        ),
        (
            json!({"key": "mem:pair", "mechanism": "pkcs1", "data": "",
                   "params": {"bogus": "1"}}),
            400,
            "param",
        ),
        (
            json!({"key": "mem:nokey", "data": ""}),
            404,
            "key_not_found",
        ),
        (
            json!({"key": "nope:key", "data": ""}),
            404,
            "provider_not_found",
        ),
        (json!({"key": "hsm:key", "data": ""}), 409, "not_logged_in"),
        (json!({"data": ""}), 400, "param"),
        (json!({"key": "mem:sig"}), 400, "param"),
        (json!({"key": "mem:sig", "data": "***"}), 400, "param"),
        (
            json!({"key": "mem:sig", "data": "", "encoding": "b32"}),
            400,
            "param",
        ),
        (
            json!({"key": "mem:sig", "data": "", "extra": 1}),
            400,
            "param",
        ),
        (json!({"key": 5, "data": ""}), 400, "param"),
        (
            json!({"key": "mem:sig", "data": "", "params": []}),
            400,
            "param",
        ),
        (json!(["mem:sig"]), 400, "bad_request"),
    ];
    for (body, status, kind) in cases {
        let answer = post(addr, "/v1/sign", &body);
        assert_eq!(answer.status, status, "{body}: {}", answer.body);
        assert_eq!(error_of(&answer).0, kind, "{body}: {}", answer.body);
        assert!(
            answer.line.contains(&format!("refused ({status})")),
            "{}",
            answer.line
        );
    }
    let missing = post(addr, "/v1/sign", &json!({"key": "mem:pair", "data": ""}));
    assert_eq!(
        missing.body["error"]["hint"],
        "this key offers: pkcs1, pss, raw"
    );
    let no_signature = post(addr, "/v1/verify", &json!({"key": "mem:sig", "data": ""}));
    assert_eq!(error_of(&no_signature), ("param", "missing \"signature\""));
    let not_json = post_with(addr, "/v1/sign", "Content-Type: application/json\r\n", "{");
    assert_eq!(not_json.status, 400);
    assert_eq!(error_of(&not_json).0, "bad_request");
    let form = post_with(addr, "/v1/sign", "Content-Type: text/plain\r\n", "{}");
    assert_eq!(form.status, 415);
    assert_eq!(io.prompts().len(), prompts_before);
}

#[test]
fn ambiguous_key_lists_its_candidates() {
    let (ctx, _io) = console();
    // a second, different object named "sig": the bare ref no longer selects one
    run_line(&ctx, "generate mem aes size=128 --label sig").unwrap();
    let addr = started(&ctx, "api start :0");
    let answer = post(addr, "/v1/sign", &json!({"key": "mem:sig", "data": ""}));
    assert_eq!(answer.status, 409, "{}", answer.body);
    assert_eq!(error_of(&answer).0, "ambiguous_key");
    assert!(
        !answer.body["error"]["candidates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

// ---------------------------------------------------------------------------------------
// routing and the checks before it
// ---------------------------------------------------------------------------------------

#[test]
fn unknown_paths_and_methods_are_refused() {
    let (ctx, _io) = console();
    let addr = started(&ctx, "api start :0");
    let missing = get(addr, "/v1/delete");
    assert_eq!(missing.status, 404);
    assert_eq!(
        missing.line,
        "api: 127.0.0.1 GET /v1/delete — refused (404): no such endpoint"
    );
    assert_eq!(get(addr, "/v1/sign").status, 405);
    assert_eq!(post(addr, "/v1/keys", &json!({})).status, 405);
    let garbage = exchange(addr, "hello\r\n\r\n");
    assert_eq!(garbage.status, 400);
    assert_eq!(
        garbage.line,
        "api: 127.0.0.1 request — refused (400): malformed request line"
    );
    // text from the client never reaches the terminal raw
    let escape = get(addr, "/v1/\x1b[2Jx");
    assert_eq!(escape.status, 404);
    assert!(!escape.line.contains('\x1b'), "{:?}", escape.line);
}

#[test]
fn loopback_without_a_key_refuses_browsers() {
    let (ctx, _io) = console();
    let addr = started(&ctx, "api start :0");
    let page = exchange(
        addr,
        &format!("GET /v1/keys HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://example.org\r\n\r\n"),
    );
    assert_eq!(page.status, 403);
    assert_eq!(error_of(&page).0, "forbidden");
    // a DNS name pointed at the loopback address (rebinding) is refused, localhost is not
    let port = addr.port();
    let named = exchange(
        addr,
        &format!("GET /v1/keys HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"),
    );
    assert_eq!(named.status, 403);
    let no_host = exchange(addr, "GET /v1/keys HTTP/1.0\r\n\r\n");
    assert_eq!(no_host.status, 403);
    let local = exchange(
        addr,
        &format!("GET /v1/keys HTTP/1.1\r\nHost: LocalHost:{port}\r\n\r\n"),
    );
    assert_eq!(local.status, 200);
}

/// The key `api start` printed.
fn printed_key(io: &ScriptedIo) -> String {
    io.output()
        .iter()
        .find_map(|line| line.strip_prefix("API key: ").map(str::to_owned))
        .unwrap()
}

#[test]
fn a_forced_key_is_required_on_loopback() {
    let (ctx, io) = console();
    let addr = started(&ctx, "api start :0 --key");
    let key = printed_key(&io);
    assert_eq!(key.len(), 64);
    assert!(!io.text().contains("warning: plain HTTP"));
    let without = get(addr, "/v1/keys");
    assert_eq!(without.status, 401);
    assert_eq!(error_of(&without).0, "unauthorized");
    let wrong = exchange(
        addr,
        &format!("GET /v1/keys HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {key}0\r\n\r\n"),
    );
    assert_eq!(wrong.status, 401);
    let right = exchange(
        addr,
        &format!(
            "GET /v1/keys HTTP/1.1\r\nHost: r2.example\r\nauthorization: Bearer {key}\r\n\r\n"
        ),
    );
    assert_eq!(right.status, 200, "{}", right.body);
    run_line(&ctx, "api").unwrap();
    assert!(io.text().contains("API key required, 3 requests served"));
    // the key is shown once, and a restart makes a new one
    assert_eq!(io.text().matches(&key).count(), 1);
    run_line(&ctx, "api stop").unwrap();
    started(&ctx, "api start :0 --key");
    assert_ne!(
        io.output()
            .iter()
            .rev()
            .find_map(|line| line.strip_prefix("API key: "))
            .unwrap(),
        key
    );
}

#[test]
fn another_interface_always_gets_a_key() {
    let (ctx, io) = console();
    let addr = started(&ctx, "api start 0.0.0.0:0");
    assert!(addr.ip().is_unspecified());
    assert!(crate::api::status().unwrap().key_required);
    assert!(io.text().contains("warning: plain HTTP"), "{}", io.text());
    let key = printed_key(&io);
    let local = SocketAddr::from(([127, 0, 0, 1], addr.port()));
    assert_eq!(get(local, "/v1/keys").status, 401);
    let right = exchange(
        local,
        &format!("GET /v1/keys HTTP/1.1\r\nHost: {local}\r\nAuthorization: Bearer {key}\r\n\r\n"),
    );
    assert_eq!(right.status, 200);
}

// ---------------------------------------------------------------------------------------
// the HTTP subset
// ---------------------------------------------------------------------------------------

/// A scripted connection: what the client sent, what the server wrote.
struct Duplex {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}
impl Duplex {
    fn new(input: &str) -> Self {
        Self {
            input: Cursor::new(input.as_bytes().to_vec()),
            output: Vec::new(),
        }
    }
}
impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}
impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn requests_parse() {
    let mut stream = Duplex::new(
        "POST /v1/sign?a=1&b=x%20y+z&a=2 HTTP/1.1\r\nHost: h\r\nX-Thing:  v \r\n\
         Content-Length: 4\r\n\r\nbodyEXTRA",
    );
    let request = http::read_request(&mut stream).unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/sign");
    assert_eq!(request.query("a"), Some("2"));
    assert_eq!(request.query("b"), Some("x y z"));
    assert_eq!(request.header("x-thing"), Some("v"));
    assert_eq!(request.body, b"body");
    assert!(stream.output.is_empty());
}

#[test]
fn expect_continue_is_answered_before_the_body() {
    let mut stream =
        Duplex::new("POST /v1/sign HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
    // the body never comes: the interim answer was still written first
    assert_eq!(http::read_request(&mut stream).unwrap_err().status, 400);
    assert_eq!(stream.output, b"HTTP/1.1 100 Continue\r\n\r\n");
}

#[test]
fn malformed_and_oversized_requests_are_refused() {
    let status = |text: &str| {
        http::read_request(&mut Duplex::new(text))
            .unwrap_err()
            .status
    };
    assert_eq!(status(""), 400);
    assert_eq!(status("GET /v1/keys\r\n\r\n"), 400);
    assert_eq!(status("GET /v1/keys SPDY/3\r\n\r\n"), 400);
    assert_eq!(status("GET http://x/ HTTP/1.1\r\n\r\n"), 400);
    assert_eq!(status("GET / HTTP/1.1\r\nbroken\r\n\r\n"), 400);
    assert_eq!(status("POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n"), 400);
    assert_eq!(
        status("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
        501
    );
    assert_eq!(
        status(&format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        )),
        413
    );
    assert_eq!(
        status(&format!("GET / HTTP/1.1\r\nX: {}\r\n", "a".repeat(20_000))),
        431
    );
}
