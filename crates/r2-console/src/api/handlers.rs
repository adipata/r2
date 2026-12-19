// The three endpoints of the local API (spec §5.21): `GET /v1/keys`, `POST /v1/sign`,
// `POST /v1/verify`, and the checks every request passes first. Handlers never prompt,
// never log in and never print: they turn a request into a JSON answer plus the one line
// the console shows for it.
use std::collections::HashMap;
use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use indexmap::IndexMap;
use r2_core::error::{ConsoleError, ErrorKind};
use r2_core::io::{ConsoleIo, Renderable};
use r2_core::keys::{KeyClass, KeyInfo, display_refs};
use r2_core::params::{ParamSpec, Verb};
use r2_ops::{OperationSpec, ParamResolver};
use r2_provider::cache::CacheState;
use r2_provider::{AuthState, Provider};
use secrecy::SecretString;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::http::{Request, Response};
use crate::commands::crypto::public_half_for_verify;
use crate::context::AppContext;
use crate::render::{algo_text, class_text};

/// What a handled request leaves behind: the answer and the console line's two parts.
pub(crate) struct Handled {
    pub(crate) response: Response,
    /// "keys", "sign hsm:key", "POST /v1/other" — already made safe to print.
    pub(crate) what: String,
}

/// Text from a client, made safe for one terminal line: control characters replaced,
/// at most 80 characters.
pub(crate) fn printable(text: &str) -> String {
    let mut shown: String = text
        .chars()
        .take(80)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if text.chars().count() > 80 {
        shown.push('…');
    }
    shown
}

// ---------------------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------------------

/// A ConsoleError as an API answer: HTTP status, `kind`, message, hint (+ `candidates`
/// for an ambiguous key reference).
pub(crate) fn error_response(err: &ConsoleError) -> Response {
    let (status, kind) = match &err.kind {
        ErrorKind::Param { .. } => (400, "param"),
        ErrorKind::Generic | ErrorKind::Parse { .. } | ErrorKind::Codec | ErrorKind::KeyLookup => {
            (400, "bad_request")
        }
        ErrorKind::UnknownOperation => (400, "unknown_mechanism"),
        ErrorKind::UnsupportedOperation => (400, "unsupported"),
        ErrorKind::ProviderNotFound => (404, "provider_not_found"),
        ErrorKind::KeyNotFound => (404, "key_not_found"),
        ErrorKind::AmbiguousKey { .. } => (409, "ambiguous_key"),
        ErrorKind::AuthRequired => (409, "not_logged_in"),
        ErrorKind::Pkcs11 { .. } => (500, "pkcs11"),
        ErrorKind::Crypto => (500, "crypto"),
        _ => (500, "provider"),
    };
    let mut response = Response::error(status, kind, &err.message, err.hint.as_deref());
    if let Some(candidates) = err.candidates()
        && let Some(error) = response
            .body
            .get_mut("error")
            .and_then(Value::as_object_mut)
    {
        let refs: Vec<String> = candidates.iter().map(|c| c.display()).collect();
        error.insert("candidates".to_owned(), json!(refs));
    }
    if let Some(name) = err.param_name()
        && let Some(error) = response
            .body
            .get_mut("error")
            .and_then(Value::as_object_mut)
    {
        error.insert("param".to_owned(), json!(name));
    }
    response
}

fn param_error(message: impl Into<String>, name: &str) -> ConsoleError {
    ConsoleError::param(message, name)
}

// ---------------------------------------------------------------------------------------
// the checks before routing
// ---------------------------------------------------------------------------------------

/// The host of a `Host` header value, without the port and the IPv6 brackets.
fn host_name(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match host.rsplit_once(':') {
        Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) => name,
        _ => host,
    }
}

/// Browser and name-based requests are refused; with an API key, the key is required.
/// `None` = the request may be routed.
fn gate(key: Option<&str>, request: &Request) -> Option<Response> {
    if request.header("origin").is_some() {
        return Some(Response::error(
            403,
            "forbidden",
            "requests from web pages are refused",
            Some("the API answers programs, not browsers: send no Origin header"),
        ));
    }
    match key {
        Some(key) => {
            let given = request
                .header("authorization")
                .and_then(|value| value.strip_prefix("Bearer "))
                .map(str::trim);
            let ok =
                given.is_some_and(|given| r2_core::crypto::ct_eq(given.as_bytes(), key.as_bytes()));
            if !ok {
                return Some(Response::error(
                    401,
                    "unauthorized",
                    "missing or wrong API key",
                    Some("send the key `api start` printed as `Authorization: Bearer <key>`"),
                ));
            }
        }
        None => {
            // Without a key the caller must have addressed an IP address or localhost: a
            // web page that reaches the port through a DNS name of its own is refused.
            let named = request.header("host").map(host_name).is_none_or(|name| {
                !(name.eq_ignore_ascii_case("localhost") || name.parse::<IpAddr>().is_ok())
            });
            if named {
                return Some(Response::error(
                    403,
                    "forbidden",
                    "the Host header must be an IP address or localhost",
                    None,
                ));
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------------------
// GET /v1/keys
// ---------------------------------------------------------------------------------------

/// The DER SubjectPublicKeyInfo of a public key or certificate object, read from its
/// provider; None when it cannot be read (the listing never fails for it).
fn object_spki(ctx: &AppContext, info: &KeyInfo) -> Option<Vec<u8>> {
    let provider = ctx.providers.get(&info.key_ref.provider).ok()?;
    match info.key_class {
        KeyClass::Public | KeyClass::Certificate => {
            r2_services::keyexport::public_spki(provider.as_ref(), info).ok()
        }
        _ => None,
    }
}

/// The listed object that carries the public key of `info`: the object itself (public key,
/// certificate), or for a private key the public key, else the certificate, of the same
/// provider with its id (or, without an id, its label). Found in the listing: no token
/// search, and a private key is never exported for it.
fn public_source(infos: &[KeyInfo], info: &KeyInfo) -> Option<usize> {
    let same = |other: &KeyInfo, class: KeyClass| {
        other.key_class == class
            && other.key_ref.provider == info.key_ref.provider
            && match &info.key_ref.key_id {
                Some(id) => other.key_ref.key_id.as_ref() == Some(id),
                None => other.key_ref.key_id.is_none() && other.key_ref.label == info.key_ref.label,
            }
    };
    match info.key_class {
        KeyClass::Public | KeyClass::Certificate => {
            infos.iter().position(|other| std::ptr::eq(other, info))
        }
        KeyClass::Private => [KeyClass::Public, KeyClass::Certificate]
            .into_iter()
            .find_map(|class| infos.iter().position(|other| same(other, class))),
        _ => None,
    }
}

fn key_json(reference: &str, info: &KeyInfo, public_key: Option<&[u8]>) -> Value {
    json!({
        "public_key": public_key.map(|spki| BASE64.encode(spki)),
        "ref": reference,
        "provider": info.key_ref.provider,
        "label": info.key_ref.label,
        "id": info.key_ref.key_id.as_ref().map(hex::encode),
        "class": class_text(info.key_class),
        "algorithm": algo_text(info),
        "size_bits": info.size_bits,
        "curve": info.curve.as_ref().map(|curve| curve.as_str().to_owned()),
        "exportable": info.exportable,
    })
}

/// One provider's objects as `keys` lists them (§5.19): from a usable key cache (starting
/// its load when needed), else live. The flag says whether the list is complete.
fn provider_keys(provider: &dyn Provider) -> r2_core::Result<(Vec<KeyInfo>, bool)> {
    let cache = provider
        .key_cache()
        .filter(|_| provider.status().auth == AuthState::LoggedIn);
    let Some(cache) = cache else {
        return Ok((provider.list_keys()?, true));
    };
    crate::cache::ensure_loading(provider);
    let view = cache.view();
    let failed = view.status.state == CacheState::Partial && view.status.last_error.is_some();
    if view.status.state == CacheState::Empty || failed {
        return Ok((provider.list_keys()?, true));
    }
    let complete = view.status.state == CacheState::Complete;
    Ok((view.keys, complete))
}

fn keys(ctx: &AppContext, request: &Request) -> r2_core::Result<Value> {
    let mut sources = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    match request.query("provider").filter(|name| !name.is_empty()) {
        Some(name) => {
            let provider = ctx.providers.get(name)?;
            crate::cmdutil::require_usable(provider.as_ref())?;
            sources.push(provider);
        }
        None => {
            for provider in ctx.providers.all() {
                if provider.status().auth == AuthState::LoggedOut {
                    skipped.push(provider.name().to_owned()); // never force a library load
                } else {
                    sources.push(provider);
                }
            }
        }
    }
    let mut infos: Vec<KeyInfo> = Vec::new();
    let mut providers: Vec<Value> = Vec::new();
    for provider in &sources {
        let (listed, complete) = provider_keys(provider.as_ref())?;
        providers.push(json!({"name": provider.name(), "complete": complete}));
        infos.extend(listed);
    }
    // the refs `keys` shows: unambiguous, and valid as the `key` of sign and verify
    let needle = request
        .query("filter")
        .filter(|filter| !filter.is_empty())
        .map(str::to_lowercase);
    let with_public = !request
        .query("public_keys")
        .is_some_and(|value| matches!(value, "false" | "no" | "0"));
    // each public key is read once, and only for the rows that are returned
    let mut spkis: HashMap<usize, Option<Vec<u8>>> = HashMap::new();
    let mut rows: Vec<Value> = Vec::new();
    for (reference, info) in display_refs(&infos).iter().zip(infos.iter()) {
        if needle
            .as_ref()
            .is_some_and(|needle| !reference.to_lowercase().contains(needle))
        {
            continue;
        }
        let source = with_public.then(|| public_source(&infos, info)).flatten();
        let spki = source.and_then(|at| {
            spkis
                .entry(at)
                .or_insert_with(|| object_spki(ctx, &infos[at]))
                .as_deref()
        });
        rows.push(key_json(reference, info, spki));
    }
    Ok(json!({
        "count": rows.len(),
        "keys": rows,
        "providers": providers,
        "not_logged_in": skipped,
    }))
}

// ---------------------------------------------------------------------------------------
// POST /v1/sign, POST /v1/verify
// ---------------------------------------------------------------------------------------

/// The ConsoleIo of `ParamResolver` inside the API: a parameter the request left out is an
/// error, never a prompt.
struct NoPromptIo;

fn no_prompt() -> ConsoleError {
    ConsoleError::generic("the API never prompts")
}

impl ConsoleIo for NoPromptIo {
    fn prompt(&self, spec: &ParamSpec) -> r2_core::Result<String> {
        Err(
            param_error(format!("missing parameter '{}'", spec.name), &spec.name)
                .with_hint(format!("add it to \"params\": {}", spec.prompt)),
        )
    }
    fn prompt_secret(&self, _text: &str) -> r2_core::Result<SecretString> {
        Err(no_prompt())
    }
    fn prompt_multiline(&self, _text: &str) -> r2_core::Result<String> {
        Err(no_prompt())
    }
    fn select(&self, _title: &str, _options: &[String]) -> r2_core::Result<usize> {
        Err(no_prompt())
    }
    fn confirm(&self, _text: &str, _default: bool) -> r2_core::Result<bool> {
        Err(no_prompt())
    }
    fn print(&self, _renderable: Renderable) {}
    fn print_error(&self, _err: &ConsoleError) {}
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Encoding {
    Base64,
    Hex,
}

impl Encoding {
    fn name(self) -> &'static str {
        match self {
            Encoding::Base64 => "base64",
            Encoding::Hex => "hex",
        }
    }
    fn decode(self, text: &str, field: &str) -> r2_core::Result<Zeroizing<Vec<u8>>> {
        let decoded = match self {
            Encoding::Base64 => BASE64.decode(text).ok(),
            Encoding::Hex => hex::decode(text).ok(),
        };
        decoded
            .map(Zeroizing::new)
            .ok_or_else(|| param_error(format!("\"{field}\" is not valid {}", self.name()), field))
    }
    fn encode(self, data: &[u8]) -> String {
        match self {
            Encoding::Base64 => BASE64.encode(data),
            Encoding::Hex => hex::encode(data),
        }
    }
}

/// The JSON object of a sign/verify request, with every field checked for its type.
struct Body {
    key: String,
    mechanism: Option<String>,
    params: IndexMap<String, String>,
    encoding: Encoding,
    data: Zeroizing<Vec<u8>>,
    signature: Option<Zeroizing<Vec<u8>>>,
}

fn text_field<'a>(object: &'a Map<String, Value>, name: &str) -> r2_core::Result<Option<&'a str>> {
    match object.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(param_error(format!("\"{name}\" must be a string"), name)),
    }
}

fn required<'a>(object: &'a Map<String, Value>, name: &str) -> r2_core::Result<&'a str> {
    text_field(object, name)?.ok_or_else(|| param_error(format!("missing \"{name}\""), name))
}

fn parse_body(request: &Request, verb: Verb) -> r2_core::Result<Body> {
    let value: Value = serde_json::from_slice(&request.body)
        .map_err(|err| ConsoleError::codec(format!("the body is not valid JSON: {err}")))?;
    let Value::Object(object) = value else {
        return Err(ConsoleError::codec("the body must be a JSON object"));
    };
    let allowed: &[&str] = if verb == Verb::Verify {
        &[
            "key",
            "mechanism",
            "params",
            "data",
            "signature",
            "encoding",
        ]
    } else {
        &["key", "mechanism", "params", "data", "encoding"]
    };
    if let Some(name) = object.keys().find(|name| !allowed.contains(&name.as_str())) {
        return Err(
            param_error(format!("unknown field \"{}\"", printable(name)), "body")
                .with_hint(format!("fields: {}", allowed.join(", "))),
        );
    }
    let encoding = match text_field(&object, "encoding")? {
        None | Some("base64") => Encoding::Base64,
        Some("hex") => Encoding::Hex,
        Some(_) => {
            return Err(param_error(
                "\"encoding\" must be \"base64\" or \"hex\"",
                "encoding",
            ));
        }
    };
    let mut params = IndexMap::new();
    match object.get("params") {
        None | Some(Value::Null) => {}
        Some(Value::Object(given)) => {
            for (name, value) in given {
                let text = match value {
                    Value::String(text) => text.clone(),
                    Value::Number(number) => number.to_string(),
                    Value::Bool(flag) => flag.to_string(),
                    _ => {
                        return Err(param_error(
                            format!(
                                "parameter '{}' must be a string, a number or a boolean",
                                printable(name)
                            ),
                            "params",
                        ));
                    }
                };
                params.insert(name.clone(), text);
            }
        }
        Some(_) => return Err(param_error("\"params\" must be an object", "params")),
    }
    let signature = if verb == Verb::Verify {
        Some(encoding.decode(required(&object, "signature")?, "signature")?)
    } else {
        None
    };
    Ok(Body {
        key: required(&object, "key")?.to_owned(),
        mechanism: text_field(&object, "mechanism")?.map(str::to_owned),
        params,
        encoding,
        data: encoding.decode(required(&object, "data")?, "data")?,
        signature,
    })
}

/// The mechanism named by the request, or the only one the key has for this verb.
fn mechanism<'a>(
    ctx: &'a AppContext,
    verb: Verb,
    key: &KeyInfo,
    provider: &dyn Provider,
    name: Option<&str>,
) -> r2_core::Result<&'a OperationSpec> {
    if let Some(name) = name {
        return ctx.operations.resolve_cli(verb, key, name);
    }
    let mut specs = ctx.operations.available_for(verb, key, provider);
    specs.sort_by(|a, b| (&a.cli_name, &a.id).cmp(&(&b.cli_name, &b.id)));
    match specs.as_slice() {
        [only] => Ok(only),
        [] => Err(ConsoleError::unsupported(format!(
            "no {} operations available for {}",
            verb.as_str(),
            key.key_ref.display()
        ))),
        many => {
            let names: Vec<&str> = many.iter().map(|spec| spec.cli_name.as_str()).collect();
            Err(param_error("missing \"mechanism\"", "mechanism")
                .with_hint(format!("this key offers: {}", names.join(", "))))
        }
    }
}

/// Sign or verify; `what` receives the key reference as soon as it is known.
fn crypto(
    ctx: &AppContext,
    verb: Verb,
    request: &Request,
    what: &mut String,
) -> r2_core::Result<Value> {
    let body = parse_body(request, verb)?;
    *what = format!("{} {}", verb.as_str(), printable(&body.key));
    let (provider, mut key) = ctx.providers.resolve_ref(&body.key)?;
    if verb == Verb::Verify {
        key = public_half_for_verify(provider.as_ref(), key)?;
    }
    let spec = mechanism(
        ctx,
        verb,
        &key,
        provider.as_ref(),
        body.mechanism.as_deref(),
    )?;
    let io = NoPromptIo;
    let params = ParamResolver::new(&io, &ctx.providers).resolve(spec, &body.params)?;
    let mech = spec.invocation(params);
    provider.initialize()?;
    let key_text = key.key_ref.display();
    if let Some(signature) = &body.signature {
        let valid = provider.verify(&key, &mech, &body.data, signature)?;
        return Ok(json!({
            "key": key_text,
            "mechanism": spec.cli_name,
            "valid": valid,
        }));
    }
    let signature = Zeroizing::new(provider.sign(&key, &mech, &body.data)?);
    Ok(json!({
        "key": key_text,
        "mechanism": spec.cli_name,
        "encoding": body.encoding.name(),
        "signature": body.encoding.encode(&signature),
    }))
}

// ---------------------------------------------------------------------------------------
// routing
// ---------------------------------------------------------------------------------------

/// Answer one request. `key` = the API key clients must send, when one is required.
pub(crate) fn handle(ctx: &AppContext, key: Option<&str>, request: &Request) -> Handled {
    let mut what = format!(
        "{} {}",
        printable(&request.method),
        printable(&request.path)
    );
    if let Some(response) = gate(key, request) {
        return Handled { response, what };
    }
    let method = request.method.as_str();
    let verb = match request.path.as_str() {
        "/v1/keys" => None,
        "/v1/sign" => Some(Verb::Sign),
        "/v1/verify" => Some(Verb::Verify),
        _ => {
            let response = Response::error(
                404,
                "not_found",
                "no such endpoint",
                Some("endpoints: GET /v1/keys, POST /v1/sign, POST /v1/verify"),
            );
            return Handled { response, what };
        }
    };
    let wanted = if verb.is_some() { "POST" } else { "GET" };
    let result = if method != wanted {
        None
    } else if let Some(verb) = verb {
        what = verb.as_str().to_owned();
        let json_type = request
            .header("content-type")
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"));
        if !json_type {
            let response = Response::error(
                415,
                "unsupported_media_type",
                "Content-Type must be application/json",
                None,
            );
            return Handled { response, what };
        }
        Some(crypto(ctx, verb, request, &mut what))
    } else {
        what = "keys".to_owned();
        Some(keys(ctx, request))
    };
    let response = match result {
        None => Response::error(
            405,
            "method_not_allowed",
            &format!("{} takes {wanted}", request.path),
            None,
        ),
        Some(Ok(body)) => Response::ok(body),
        Some(Err(err)) => error_response(&err),
    };
    Handled { response, what }
}
