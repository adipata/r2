// Local HTTP API runtime (spec §5.21, r2 addition, §11 D39): a plain-HTTP listener that
// other programs on this machine (or, with an API key, on the network) use to list keys,
// sign and verify with the providers the operator logged in to.
//
// There is no server thread. The listener is non-blocking and is polled on the REPL thread
// from reedline's idle callback (every 100 ms while r2 waits at its prompt), so requests
// are answered between the operator's commands and the providers are never used from two
// places at once. A request that arrives while a command runs waits in the listen backlog.
use std::cell::{Cell, RefCell};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::{Rc, Weak};
use std::time::Duration;

use r2_core::error::ConsoleError;
use zeroize::Zeroizing;

use crate::context::AppContext;

pub(crate) mod handlers;
pub(crate) mod http;

use http::Response;

/// The port of `api start` when none is given.
pub(crate) const DEFAULT_PORT: u16 = 7272;
/// Connections answered per idle tick (the prompt stays responsive under a flood).
const MAX_PER_TICK: usize = 4;
/// Socket read/write timeout of one connection.
const IO_TIMEOUT: Duration = Duration::from_secs(2);

struct Server {
    listener: TcpListener,
    addr: SocketAddr,
    /// The API key clients must send, when one is required.
    key: Option<Zeroizing<String>>,
    served: u64,
}

thread_local! {
    static SERVER: RefCell<Option<Server>> = const { RefCell::new(None) };
    /// The context requests are answered with (installed by `run_repl`).
    static CONTEXT: RefCell<Weak<AppContext>> = const { RefCell::new(Weak::new()) };
    /// The command editor that polls `service` has run on this thread.
    static AT_PROMPT: Cell<bool> = const { Cell::new(false) };
}

/// What `api` shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) addr: SocketAddr,
    pub(crate) key_required: bool,
    pub(crate) served: u64,
}

/// What `api start` shows; the key is shown this once.
pub(crate) struct Started {
    pub(crate) addr: SocketAddr,
    pub(crate) key: Option<Zeroizing<String>>,
}

/// `run_repl`: requests are answered with this context.
pub(crate) fn install(ctx: &Rc<AppContext>) {
    let _ = CONTEXT.try_with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            *slot = Rc::downgrade(ctx);
        }
    });
}

/// The terminal command editor is reading: its idle callback polls `service`.
pub(crate) fn note_terminal_prompt() {
    let _ = AT_PROMPT.try_with(|flag| flag.set(true));
}

/// The command editor is gone for good (the session degraded to plain reads): nothing
/// polls `service` any more. Stops the API; true when it was running.
pub(crate) fn terminal_lost() -> bool {
    let _ = AT_PROMPT.try_with(|flag| flag.set(false));
    stop().is_some()
}

pub(crate) fn status() -> Option<Status> {
    SERVER
        .try_with(|server| {
            server.try_borrow().ok().and_then(|server| {
                server.as_ref().map(|server| Status {
                    addr: server.addr,
                    key_required: server.key.is_some(),
                    served: server.served,
                })
            })
        })
        .ok()
        .flatten()
}

fn new_key() -> r2_core::Result<Zeroizing<String>> {
    let bytes = r2_core::crypto::random_bytes(32)?;
    Ok(Zeroizing::new(hex::encode(&*bytes)))
}

/// Start listening on `addr`. A key is generated when the address is not loopback, or
/// when `force_key` asks for one.
pub(crate) fn start(addr: SocketAddr, force_key: bool) -> r2_core::Result<Started> {
    if !AT_PROMPT.try_with(Cell::get).unwrap_or(false) {
        return Err(
            ConsoleError::unsupported("the API needs an interactive terminal").with_hint(
                "requests are answered while r2 waits at its prompt; run r2 in a terminal",
            ),
        );
    }
    if let Some(running) = status() {
        return Err(ConsoleError::generic(format!(
            "the API is already listening on {}",
            running.addr
        ))
        .with_hint("run `api stop` first"));
    }
    let key = if force_key || !addr.ip().is_loopback() {
        Some(new_key()?)
    } else {
        None
    };
    let failed = |err: io::Error| {
        ConsoleError::generic(format!(
            "cannot listen on {addr}: {}",
            r2_core::text::os_error_text(&err)
        ))
        .with_hint(
            "give an address of this machine and a free port, e.g. `api start 127.0.0.1:7273`",
        )
    };
    let listener = TcpListener::bind(addr).map_err(failed)?;
    listener.set_nonblocking(true).map_err(failed)?;
    let addr = listener.local_addr().map_err(failed)?;
    tracing::info!(
        target: "r2::api",
        "API listening on {addr} (API key {})",
        if key.is_some() { "required" } else { "not required" }
    );
    let server = Server {
        listener,
        addr,
        key: key.clone(),
        served: 0,
    };
    SERVER.with(|slot| *slot.borrow_mut() = Some(server));
    Ok(Started { addr, key })
}

/// Stop listening; the address it was listening on, when it was.
pub(crate) fn stop() -> Option<SocketAddr> {
    let server = SERVER
        .try_with(|slot| slot.try_borrow_mut().ok().and_then(|mut slot| slot.take()))
        .ok()
        .flatten()?;
    tracing::info!(target: "r2::api", "API on {} stopped", server.addr);
    Some(server.addr)
}

/// The connections waiting now (at most MAX_PER_TICK) and the key they must present.
fn accept() -> (Vec<(TcpStream, SocketAddr)>, Option<Zeroizing<String>>) {
    SERVER
        .try_with(|slot| {
            let Ok(slot) = slot.try_borrow() else {
                return (Vec::new(), None);
            };
            let Some(server) = slot.as_ref() else {
                return (Vec::new(), None);
            };
            let mut waiting = Vec::new();
            while waiting.len() < MAX_PER_TICK {
                match server.listener.accept() {
                    Ok(pair) => waiting.push(pair),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        tracing::info!(target: "r2::api", "accept failed: {err}");
                        break;
                    }
                }
            }
            (waiting, server.key.clone())
        })
        .unwrap_or_default()
}

/// Read, answer and describe one connection: `(what, answer status, outcome text)`.
fn serve(ctx: &AppContext, key: Option<&str>, stream: &mut TcpStream) -> (String, String) {
    // accepted sockets inherit the listener's non-blocking mode on some platforms
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let (what, response) = match http::read_request(stream) {
        Ok(request) => {
            let handled = handlers::handle(ctx, key, &request);
            (handled.what, handled.response)
        }
        Err(response) => ("request".to_owned(), response),
    };
    let outcome = outcome_text(&response);
    if let Err(err) = http::write_response(stream, &response) {
        return (what, format!("{outcome} (answer not delivered: {err})"));
    }
    (what, outcome)
}

/// "ok", "valid" / "INVALID", or "refused (404): no such endpoint".
fn outcome_text(response: &Response) -> String {
    if response.status == 200 {
        return match response
            .body
            .get("valid")
            .and_then(serde_json::Value::as_bool)
        {
            Some(true) => "valid".to_owned(),
            Some(false) => "INVALID".to_owned(),
            None => "ok".to_owned(),
        };
    }
    format!(
        "refused ({}): {}",
        response.status,
        handlers::printable(response.error_message().unwrap_or("error"))
    )
}

/// Answer the requests that are waiting. Called from the command editor's idle callback,
/// on the REPL thread; `print` shows one line per request above the prompt. Never panics
/// and never touches `ctx.io` (the editor is reading on it).
pub(crate) fn service(print: &dyn Fn(String)) {
    let (waiting, key) = accept();
    if waiting.is_empty() {
        return;
    }
    let ctx = CONTEXT
        .try_with(|slot| slot.try_borrow().ok().and_then(|slot| slot.upgrade()))
        .ok()
        .flatten();
    for (mut stream, peer) in waiting {
        let spare = stream.try_clone().ok();
        let key = key.as_ref().map(|key| key.as_str());
        let served = catch_unwind(AssertUnwindSafe(|| match &ctx {
            Some(ctx) => serve(ctx, key, &mut stream),
            None => {
                let response = Response::error(500, "provider", "the console is not ready", None);
                let _ = http::write_response(&mut stream, &response);
                ("request".to_owned(), outcome_text(&response))
            }
        }));
        let (what, outcome) = served.unwrap_or_else(|_| {
            let report = r2_core::runtime::take_panic_report();
            tracing::error!(
                target: "r2::api",
                "request handling failed: {}",
                report.as_deref().unwrap_or("panic")
            );
            let response = Response::error(500, "provider", "internal error", None);
            if let Some(mut spare) = spare {
                let _ = http::write_response(&mut spare, &response);
            }
            ("request".to_owned(), outcome_text(&response))
        });
        let line = format!("api: {} {what} — {outcome}", peer.ip());
        tracing::info!(target: "r2::api", "{line}");
        print(line);
        let _ = SERVER.try_with(|slot| {
            if let Ok(mut slot) = slot.try_borrow_mut()
                && let Some(server) = slot.as_mut()
            {
                server.served += 1;
            }
        });
    }
}
