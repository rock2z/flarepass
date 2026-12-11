//! The whole flow against a stand-in for Cloudflare on loopback.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use crypto_box::aead::Aead;
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use flarepass::{App, Auth, Client, Error, Url};
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const GOOD: &str = "good-token";

fn key() -> &'static RsaPrivateKey {
    static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
    KEY.get_or_init(|| RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap())
}

#[derive(Clone)]
struct Fake {
    claims: serde_json::Value,
    alg: &'static str,
    tamper: bool,
    polls: Arc<AtomicUsize>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

impl Fake {
    fn new() -> Self {
        Fake {
            claims: serde_json::json!({
                "type": "match",
                "hostname": "127.0.0.1",
                "auth_domain": "team.cloudflareaccess.com",
                "aud": "abc",
                "app_hostname": "*.example.com",
                "iat": now(),
            }),
            alg: "RS256",
            tamper: false,
            polls: Arc::default(),
        }
    }

    fn jwt(&self) -> String {
        let encode = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let head = encode(&serde_json::json!({ "alg": self.alg, "kid": "k1" }));
        let body = encode(&self.claims);
        let signed = format!("{head}.{body}");
        let signature = SigningKey::<Sha256>::new(key().clone()).sign(signed.as_bytes());
        let body = if self.tamper {
            let mut claims = self.claims.clone();
            claims["aud"] = "other".into();
            encode(&claims)
        } else {
            body
        };
        format!("{head}.{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    async fn start(self) -> (Client, Url) {
        let router = Router::new()
            .route("/", get(tunnel).head(metadata))
            .route("/certs", get(certs))
            .route("/transfer/{key}", get(transfer))
            .with_state(self);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let client = Client::builder()
            .test_endpoints(base.join("certs").unwrap(), base.clone())
            .login_timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        (client, base)
    }
}

async fn metadata(State(fake): State<Fake>) -> impl IntoResponse {
    [("cf-access-metadata", fake.jwt())]
}

async fn certs() -> String {
    let public = key().to_public_key();
    serde_json::json!({ "keys": [{
        "kid": "k1",
        "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
    }]})
    .to_string()
}

async fn tunnel(headers: HeaderMap, upgrade: WebSocketUpgrade) -> Response {
    let value = |name| headers.get(name).and_then(|v| v.to_str().ok());
    if value("cf-access-client-id") == Some("id") {
        return match value("cf-access-client-secret") {
            Some("secret") => upgrade.on_upgrade(echo),
            _ => StatusCode::FORBIDDEN.into_response(),
        };
    }
    if value("cf-access-token") != Some(GOOD) {
        let to = [(header::LOCATION, "/cdn-cgi/access/login/127.0.0.1?x=1")];
        return (StatusCode::FOUND, to).into_response();
    }
    upgrade.on_upgrade(echo)
}

async fn echo(mut socket: WebSocket) {
    while let Some(Ok(message)) = socket.recv().await {
        if let Message::Binary(data) = message {
            let _ = socket.send(Message::Ping(Default::default())).await;
            if socket.send(Message::Binary(data)).await.is_err() {
                break;
            }
        }
    }
}

/// Not ready on the first poll, then the tokens sealed to the caller's key.
async fn transfer(State(fake): State<Fake>, Path(public): Path<String>) -> Response {
    if fake.polls.fetch_add(1, Ordering::SeqCst) == 0 {
        return StatusCode::NOT_FOUND.into_response();
    }
    let public: [u8; 32] = URL_SAFE.decode(public).unwrap().try_into().unwrap();
    let service = SecretKey::from([7u8; 32]);
    let nonce = [9u8; 24];
    let plain = serde_json::json!({ "app_token": GOOD, "org_token": "org" }).to_string();
    let mut sealed = nonce.to_vec();
    sealed.extend(
        SalsaBox::new(&PublicKey::from(public), &service)
            .encrypt(&nonce.into(), plain.as_bytes())
            .unwrap(),
    );
    (
        [("service-public-key", URL_SAFE.encode(service.public_key().as_bytes()))],
        STANDARD.encode(sealed),
    )
        .into_response()
}

#[tokio::test]
async fn signs_in_and_carries_bytes_both_ways() {
    let (client, url) = Fake::new().start().await;
    assert!(matches!(
        client.connect(&url, &Auth::None).await,
        Err(Error::LoginRequired)
    ));

    let app = client.discover(&url).await.unwrap().unwrap();
    assert_eq!(app.aud, "abc");
    assert_eq!(app.hostname, "*.example.com");
    assert_eq!(app.auth_domain, "team.cloudflareaccess.com");

    let login = client.login(&app, &url).unwrap();
    let page = login.url();
    assert_eq!(page.path(), "/cdn-cgi/access/cli");
    let query: std::collections::HashMap<_, _> = page.query_pairs().collect();
    assert_eq!(query["aud"], "abc");
    assert_eq!(query["send_org_token"], "true");
    assert_eq!(query["edge_token_transfer"], "true");
    assert!(query["redirect_url"].contains(query["token"].trim_end_matches('=')));

    let tokens = login.wait().await.unwrap();
    assert_eq!(tokens.org_token, "org");
    assert_eq!(format!("{tokens:?}"), "Tokens(..)");

    let mut stream = client
        .connect(&url, &Auth::Token(tokens.app_token))
        .await
        .unwrap();
    // Larger than one message, so it is split and read back in pieces.
    let sent: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let (mut read, mut write) = tokio::io::split(&mut stream);
    let mut received = vec![0; sent.len()];
    tokio::join!(
        async {
            write.write_all(&sent).await.unwrap();
            write.flush().await.unwrap();
        },
        async { read.read_exact(&mut received).await.unwrap() },
    );
    assert_eq!(sent, received);
}

#[tokio::test]
async fn service_token() {
    let (client, url) = Fake::new().start().await;
    let auth = |secret: &str| Auth::Service {
        id: "id".into(),
        secret: secret.into(),
    };
    assert!(client.connect(&url, &auth("secret")).await.is_ok());
    assert!(matches!(
        client.connect(&url, &auth("wrong")).await,
        Err(Error::Denied)
    ));
}

async fn rejected(fake: Fake) {
    let (client, url) = fake.start().await;
    let result: Result<Option<App>, Error> = client.discover(&url).await;
    assert!(matches!(result, Err(Error::Metadata(_))), "{result:?}");
}

#[tokio::test]
async fn forged_metadata_is_refused() {
    let mut tampered = Fake::new();
    tampered.tamper = true;
    rejected(tampered).await;

    let mut unsigned = Fake::new();
    unsigned.alg = "none";
    rejected(unsigned).await;

    for (claim, value) in [
        ("hostname", serde_json::json!("elsewhere.example")),
        ("type", "other".into()),
        ("aud", "".into()),
        ("auth_domain", "evil.example".into()),
        ("iat", (now() - 2 * 24 * 60 * 60).into()),
        ("iat", (now() + 60 * 60).into()),
    ] {
        let mut fake = Fake::new();
        fake.claims[claim] = value;
        rejected(fake).await;
    }
}

#[tokio::test]
async fn refuses_to_send_a_token_in_the_clear() {
    let client = Client::new().unwrap();
    let url = Url::parse("http://example.com").unwrap();
    assert!(matches!(
        client.connect(&url, &Auth::Token("t".into())).await,
        Err(Error::Url(_))
    ));
}
