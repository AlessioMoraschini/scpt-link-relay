//! scpt-link-relay --data DIR [--listen ADDR:PORT] [--dash 127.0.0.1:PORT] [--cert FILE --key FILE]

use scpt_link_relay::{dash::Dash, server, Ctx};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

const HELP: &str = "scpt-link-relay --data DIR [--listen [::]:443] [--dash 127.0.0.1:8787] [--cert fullchain.pem --key privkey.pem]
Without a certificate it speaks plain HTTP: only for tests, or behind something that does TLS.";

struct Args {
    data: PathBuf,
    listen: SocketAddr,
    dash: SocketAddr,
    tls: Option<(PathBuf, PathBuf)>,
}

fn args() -> Result<Args, String> {
    let (mut data, mut listen, mut dash, mut cert, mut key) = (
        None,
        "[::]:443".to_string(),
        "127.0.0.1:8787".to_string(),
        None,
        None,
    );
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let v = it.next().ok_or_else(|| HELP.to_string())?;
        match a.as_str() {
            "--data" => data = Some(PathBuf::from(v)),
            "--listen" => listen = v,
            "--dash" => dash = v,
            "--cert" => cert = Some(PathBuf::from(v)),
            "--key" => key = Some(PathBuf::from(v)),
            _ => return Err(HELP.into()),
        }
    }
    let dash: SocketAddr = dash
        .parse()
        .map_err(|_| "--dash is not an address".to_string())?;
    if !dash.ip().is_loopback() {
        return Err("the dashboard stays on this machine: use 127.0.0.1 and an SSH tunnel".into());
    }
    let tls = match (cert, key) {
        (Some(c), Some(k)) => Some((c, k)),
        (None, None) => None,
        _ => return Err("--cert and --key go together".into()),
    };
    Ok(Args {
        data: data.ok_or_else(|| HELP.to_string())?,
        listen: listen
            .parse()
            .map_err(|_| "--listen is not an address".to_string())?,
        dash,
        tls,
    })
}

async fn stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn run(a: Args) -> Result<(), String> {
    let ctx = Ctx::open(&a.data)?;
    let dash = Arc::new(Dash::open(&a.data, a.dash.port())?);
    let tls = a
        .tls
        .map(|(c, k)| server::Tls::open(c, k))
        .transpose()?
        .map(Arc::new);
    let door = server::listen(a.listen).map_err(|e| format!("{}: {e}", a.listen))?;
    let side = server::listen(a.dash).map_err(|e| format!("{}: {e}", a.dash))?;
    eprintln!(
        "scpt-link-relay {} on {} ({}), at most {} connections, dashboard on {}",
        env!("CARGO_PKG_VERSION"),
        a.listen,
        if tls.is_some() { "TLS" } else { "plain HTTP" },
        ctx.connections_max(),
        a.dash
    );
    tokio::spawn(server::housekeeping(ctx.clone(), tls.clone()));
    tokio::spawn(server::serve_dash(ctx.clone(), side, dash));
    tokio::select! {
        () = server::serve(ctx.clone(), door, tls) => {}
        () = stop() => {}
    }
    // letters are already on the disk; chats that pass now begin again by themselves
    server::save_counts(&ctx).await;
    eprintln!("stopped");
    Ok(())
}

fn main() -> ExitCode {
    let done = args().and_then(|a| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(run(a))
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
