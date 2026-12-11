//! `flarepass ssh <host>`: for `ProxyCommand flarepass ssh %h`.

use std::error::Error as StdError;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use flarepass::{Auth, Client, Error, TunnelStream, Url, expires_at, origin};
use tokio::io::AsyncWriteExt;

const USAGE: &str = "usage: flarepass ssh <host>    carry stdin and stdout to the host
       flarepass login <host>  sign in and keep the token

A service token is read from FLAREPASS_SERVICE_TOKEN_ID and
FLAREPASS_SERVICE_TOKEN_SECRET.";

type Outcome<T> = Result<T, Box<dyn StdError>>;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["ssh", host] => ssh(host).await,
        ["login", host] => login(host).await,
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        // `exit`, since a blocked read of stdin would keep the runtime alive.
        Ok(()) => std::process::exit(0),
        Err(error) => {
            eprintln!("flarepass: {error}");
            std::process::exit(1)
        }
    }
}

async fn ssh(host: &str) -> Outcome<()> {
    let client = Client::new()?;
    let url = origin(host)?;
    let (mut from_tunnel, mut to_tunnel) = tokio::io::split(open(&client, &url).await?);
    let (mut input, mut output) = (tokio::io::stdin(), tokio::io::stdout());
    let up = async {
        tokio::io::copy(&mut input, &mut to_tunnel).await?;
        to_tunnel.shutdown().await
    };
    let down = async {
        // `copy` flushes whenever the tunnel has nothing more to read.
        tokio::io::copy(&mut from_tunnel, &mut output).await?;
        output.flush().await
    };
    tokio::pin!(up, down);
    tokio::select! {
        result = &mut down => result?,
        result = &mut up => {
            result?;
            down.await?;
        }
    }
    Ok(())
}

async fn open(client: &Client, url: &Url) -> Outcome<TunnelStream> {
    let env = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    if let (Some(id), Some(secret)) = (
        env("FLAREPASS_SERVICE_TOKEN_ID"),
        env("FLAREPASS_SERVICE_TOKEN_SECRET"),
    ) {
        return Ok(client.connect(url, &Auth::Service { id, secret }).await?);
    }
    let auth = cached(url).map_or(Auth::None, Auth::Token);
    match client.connect(url, &auth).await {
        Err(Error::LoginRequired) => {
            let token = sign_in(client, url).await?;
            Ok(client.connect(url, &Auth::Token(token)).await?)
        }
        other => Ok(other?),
    }
}

async fn login(host: &str) -> Outcome<()> {
    let client = Client::new()?;
    sign_in(&client, &origin(host)?).await?;
    Ok(())
}

async fn sign_in(client: &Client, url: &Url) -> Outcome<String> {
    let app = client
        .discover(url)
        .await?
        .ok_or("no Access application protects this host")?;
    let login = client.login(&app, url)?;
    // stderr: stdout carries the tunnel.
    eprintln!("Sign in at:\n\n{}\n", login.url());
    show(login.url().as_str());
    let token = login.wait().await?.app_token;
    if let Err(error) = keep(url, &token) {
        eprintln!("flarepass: token not saved: {error}");
    }
    Ok(token)
}

fn show(url: &str) {
    let (program, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("open", &[])
    } else if cfg!(windows) {
        ("rundll32", &["url.dll,FileProtocolHandler"])
    } else {
        ("xdg-open", &[])
    };
    // The URL is printed too, so a failure here costs nothing.
    let _ = Command::new(program).args(args).arg(url).spawn();
}

fn token_path(url: &Url) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    // A parsed host holds no path separator.
    let host = url.host_str()?;
    Some(PathBuf::from(home).join(".flarepass").join(format!("{host}.token")))
}

fn cached(url: &Url) -> Option<String> {
    let token = fs::read_to_string(token_path(url)?).ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    (expires_at(&token)? > now).then_some(token)
}

fn keep(url: &Url, token: &str) -> std::io::Result<()> {
    let path = token_path(url).ok_or(std::io::ErrorKind::NotFound)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(token.as_bytes())
}
