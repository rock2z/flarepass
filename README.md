# flarepass

Connect to SSH, or any TCP service, behind a
[Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/)
without running `cloudflared`. A Rust library for apps that cannot start a
process, such as an iOS SSH client, and a small command for those that can.

It is the client half of `cloudflared access`: finding the Access application,
signing in through a browser, and carrying the stream over a WebSocket. It does
not publish tunnels.

> Not affiliated with Cloudflare. The login protocol is not publicly specified;
> it follows cloudflared's source and may change without notice.

## Status

Early.

| | Verified against |
|---|---|
| WebSocket stream | Cloudflare's edge, through a quick tunnel and a real Access application |
| Metadata check, browser login | a real Access application |
| Service tokens | a stand-in server in the test suite |

The real Access application was checked on macOS. The copy of this library in
[ServerBox](https://github.com/lollipopkit/ServerBox/tree/main/crates/sbm_cloudflare)
was also tested end to end on an iOS simulator and an Android emulator
([ServerBox#2177](https://github.com/lollipopkit/ServerBox/pull/2177)).

## Command

```sh
cargo install --git https://github.com/rock2z/flarepass --features cli
ssh -o ProxyCommand='flarepass ssh %h' user@ssh.example.com
```

The first connection to a protected host opens the browser; the token is kept
in `~/.flarepass` until it expires. For a service token, set
`FLAREPASS_SERVICE_TOKEN_ID` and `FLAREPASS_SERVICE_TOKEN_SECRET`.

## Library

```rust
use flarepass::{Auth, Client, Error};

let client = Client::new()?;
let url = flarepass::origin("ssh.example.com")?;
let stream = match client.connect(&url, &Auth::None).await {
    Err(Error::LoginRequired) => {
        let app = client.discover(&url).await?.ok_or(Error::LoginRequired)?;
        let login = client.login(&app, &url)?;
        println!("Open {}", login.url());
        let tokens = login.wait().await?;
        client.connect(&url, &Auth::Token(tokens.app_token)).await?
    }
    other => other?,
};
// `stream` is a tokio AsyncRead + AsyncWrite.
```

- No browser is opened and no file written by the library; the caller shows the
  URL and stores the tokens.
- `connect` never starts a login, so a background connection fails with
  `Error::LoginRequired` and nothing pops up.
- Dropping `Login::wait` cancels it.
- Application metadata is verified against the team's signing keys, and tokens
  are only sent over TLS.

## Not covered yet

HTTP proxies, short-lived SSH certificates (`ssh-gen`), reusing the org token
across applications, and UDP.

## License

Apache-2.0. See [NOTICE](NOTICE).
