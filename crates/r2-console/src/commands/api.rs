// `api` (spec §5.21, r2 addition, §11 D39): the local HTTP API other programs use to list
// keys, sign and verify. It is off until `api start`; `api` shows its state and `api stop`
// ends it. The runtime is `crate::api`.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use r2_core::error::ConsoleError;
use r2_core::io::Renderable;
use r2_core::text::py_repr;

use crate::api::DEFAULT_PORT;
use crate::cmdutil::{completed_args, reject_named};
use crate::commands::Command;
use crate::context::AppContext;
use crate::parser::BoundArgs;
use crate::repl::Flow;

/// §4.9.6: every command module exports exactly this.
pub fn commands() -> Vec<Box<dyn Command>> {
    vec![Box::new(ApiCommand)]
}

const USAGE: &str = "api [start [<address>[:<port>] | :<port>] [--key] | stop]";
const ADDRESS_HINT: &str = "give an IP address of this machine, a port, or both: `api start 0.0.0.0`, \
     `api start :9000`, `api start 192.168.1.5:9000`";

fn text(ctx: &AppContext, line: String) {
    ctx.io.print(Renderable::Text(line));
}

fn invalid(address: &str) -> ConsoleError {
    ConsoleError::param(format!("invalid address {}", py_repr(address)), "address")
        .with_hint(ADDRESS_HINT)
}

/// `<ip>`, `<ip>:<port>`, `[<ipv6>]:<port>`, `:<port>`, `localhost[:<port>]`; nothing =
/// loopback on the default port. Names other than `localhost` are not resolved.
pub(crate) fn parse_address(address: Option<&str>) -> r2_core::Result<SocketAddr> {
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let Some(address) = address else {
        return Ok(SocketAddr::new(loopback, DEFAULT_PORT));
    };
    if let Ok(ip) = address.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, DEFAULT_PORT));
    }
    if let Ok(addr) = address.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().map_err(|_| invalid(address))?),
        None if address.is_empty() => return Err(invalid(address)),
        None => (address, DEFAULT_PORT),
    };
    if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::new(loopback, port));
    }
    Err(invalid(address))
}

fn start(ctx: &AppContext, address: Option<&str>, force_key: bool) -> r2_core::Result<()> {
    let started = crate::api::start(parse_address(address)?, force_key)?;
    let addr = started.addr;
    match &started.key {
        None => text(
            ctx,
            format!(
                "API listening on http://{addr} — programs on this machine only, no API key; \
                 `api stop` ends it"
            ),
        ),
        Some(key) => {
            text(
                ctx,
                format!("API listening on http://{addr}; `api stop` ends it"),
            );
            text(ctx, format!("API key: {}", key.as_str()));
            text(
                ctx,
                "clients send it as `Authorization: Bearer <key>`; it is shown only now and \
                 changes at every `api start`"
                    .to_owned(),
            );
            if !addr.ip().is_loopback() {
                text(
                    ctx,
                    "warning: plain HTTP — the key, the data and the signatures cross the \
                     network unencrypted"
                        .to_owned(),
                );
            }
        }
    }
    text(
        ctx,
        "requests are answered while r2 waits at its prompt, for every provider that is \
         logged in"
            .to_owned(),
    );
    Ok(())
}

struct ApiCommand;

impl Command for ApiCommand {
    fn name(&self) -> &'static str {
        "api"
    }
    fn summary(&self) -> &'static str {
        "Show, start or stop the local HTTP API (list keys, sign, verify)"
    }
    fn usage(&self) -> &'static str {
        USAGE
    }
    fn flags(&self) -> &'static [&'static str] {
        &["key"]
    }
    fn run(&self, ctx: &AppContext, args: &BoundArgs) -> r2_core::Result<Flow> {
        reject_named(args, USAGE, "values")?;
        if let Some(name) = args.options.keys().find(|name| name.as_str() != "key") {
            return Err(ConsoleError::generic(format!("unknown option --{name}"))
                .with_hint(format!("usage: {USAGE}")));
        }
        let unexpected = |extra: &str| {
            ConsoleError::generic(format!("unexpected argument {}", py_repr(extra)))
                .with_hint(format!("usage: {USAGE}"))
        };
        let words: Vec<&str> = args.positionals.iter().map(String::as_str).collect();
        if args.has_option("key") && words.first() != Some(&"start") {
            return Err(ConsoleError::generic("--key belongs to `api start`")
                .with_hint(format!("usage: {USAGE}")));
        }
        match words.as_slice() {
            [] => match crate::api::status() {
                None => text(
                    ctx,
                    "the API is not running — `api start` enables it".to_owned(),
                ),
                Some(status) => text(
                    ctx,
                    format!(
                        "API listening on http://{} — {}, {} served",
                        status.addr,
                        if status.key_required {
                            "API key required"
                        } else {
                            "no API key"
                        },
                        match status.served {
                            1 => "1 request".to_owned(),
                            n => format!("{n} requests"),
                        }
                    ),
                ),
            },
            ["start"] => start(ctx, None, args.flag("key"))?,
            ["start", address] => start(ctx, Some(address), args.flag("key"))?,
            ["stop"] => match crate::api::stop() {
                Some(addr) => text(ctx, format!("API on http://{addr} stopped")),
                None => text(ctx, "the API is not running".to_owned()),
            },
            ["start", _, extra, ..] | ["stop", extra, ..] => return Err(unexpected(extra)),
            [other, ..] => return Err(unexpected(other)),
        }
        Ok(Flow::Continue)
    }
    fn complete(&self, _ctx: &AppContext, tokens: &[String], cursor_token: &str) -> Vec<String> {
        match completed_args(tokens, cursor_token) {
            0 => vec!["start".to_owned(), "stop".to_owned()],
            _ if tokens.get(1).is_some_and(|word| word == "start") => vec!["--key".to_owned()],
            _ => Vec::new(),
        }
    }
}
