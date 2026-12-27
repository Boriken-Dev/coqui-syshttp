#![cfg(feature = "stream")]

//! An encrypted connection for a protocol of the caller's, straight to a loopback origin and through a proxy.

mod support;

use std::io::ErrorKind;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use coqui_syshttp::proxy::Error as Proxied;
use coqui_syshttp::stream::Dialer;
use coqui_syshttp::tls::{ClientCertificates, Problem, Tls, Trust};
use coqui_syshttp::{Credentials, Environment, Error, ProxySetting, Resolver};
use support::pki::Ca;
use support::tls_server::{ClientAuth, TlsServer};
use support::{Require, StandInProxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HOST: &str = "app.internal.test";

fn trusting(trust: Trust) -> Arc<Tls> {
    let builder = Tls::builder().client_certificates(ClientCertificates::None);
    Arc::new(builder.trust(trust).build().unwrap())
}

fn origin(ca: &Ca) -> TlsServer {
    let names = [HOST, "localhost"];
    TlsServer::start(&ca.issue_server_for(&names), &[], ClientAuth::Off)
}

fn direct() -> Dialer {
    Dialer::new().with_resolver(Resolver::builder().proxy(ProxySetting::Direct).build())
}

async fn ask(dialer: &Dialer, host: &str, port: u16, tls: &Arc<Tls>) -> Result<String, Error> {
    let mut stream = dialer.connect(host, port, tls).await?;
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

#[tokio::test]
async fn a_look_and_what_follows_go_through_the_proxy() {
    let ca = Ca::new("Server CA");
    let server = origin(&ca);
    let proxy = StandInProxy::start(Require::Basic("ada", "s3cret"), server.addr);
    let resolver = Resolver::builder()
        .environment(Environment::from_pairs([(
            "HTTPS_PROXY",
            proxy.proxy_url(),
        )]))
        .credentials(Credentials::new("ada", "s3cret"))
        .build();
    let dialer = Dialer::new().with_resolver(resolver);

    let known = trusting(Trust::Roots(vec![ca.der()]));
    let shown = dialer.look(HOST, 8006, &known).await.unwrap();
    assert_eq!(shown.problem, None);
    let answer = ask(&dialer, HOST, 8006, &known).await.unwrap();
    assert!(answer.ends_with("no client certificate"), "{answer}");
    let seen = proxy.seen();
    assert_eq!(seen.len(), 2);
    for connect in seen {
        assert_eq!(
            connect.request_line,
            "CONNECT app.internal.test:8006 HTTP/1.1"
        );
    }
}

#[tokio::test]
async fn a_certificate_nobody_vouches_for_is_refused_until_it_is_the_trusted_one() {
    let (ca, other) = (Ca::new("Server CA"), Ca::new("Another CA"));
    let server = origin(&ca);
    let port = server.addr.port();
    let strangers = trusting(Trust::Roots(vec![other.der()]));
    let refused = ask(&direct(), "localhost", port, &strangers).await;
    assert!(matches!(refused, Err(Error::Proxy(_))), "{refused:?}");

    let shown = direct().look("localhost", port, &strangers).await.unwrap();
    assert_eq!(shown.problem, Some(Problem::UnknownIssuer));
    let accepted = trusting(Trust::Certificate(shown.certificate));
    let answer = ask(&direct(), "localhost", port, &accepted).await.unwrap();
    assert!(answer.ends_with("no client certificate"), "{answer}");
}

#[tokio::test]
async fn why_there_is_no_connection_is_said() {
    let tls = trusting(Trust::Disabled);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let hasty = direct().with_handshake_timeout(Duration::from_millis(200));
    let silent = hasty.look("127.0.0.1", port, &tls).await.unwrap_err();
    assert!(
        matches!(&silent, Error::Proxy(Proxied::Io(why)) if why.kind() == ErrorKind::TimedOut),
        "{silent:?}"
    );

    drop(listener);
    let nobody = direct().look("[127.0.0.1]", port, &tls).await.unwrap_err();
    assert!(matches!(nobody, Error::Proxy(Proxied::Io(_))), "{nobody:?}");

    let nameless = direct().look("no name", 443, &tls).await.unwrap_err();
    assert!(matches!(nameless, Error::Http(_)), "{nameless:?}");
}
