use std::time::Duration;

use ldap3::{LdapConnAsync, Scope, StreamState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn unadapted_search_reaches_done() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let (conn, mut ldap) = LdapConnAsync::new(&url).await.unwrap();
    ldap3::drive!(conn);
    let (mut socket, _) = listener.accept().await.unwrap();

    let mut stream = ldap
        .streaming_search("", Scope::Base, "(objectClass=*)", vec!["cn"])
        .await
        .unwrap();
    assert_eq!(stream.state(), StreamState::Active);

    // This small request uses a short-form length and a one-byte message ID.
    let mut header = [0; 5];
    socket.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[2..4], &[2, 1]);
    // SearchResultDone with success, empty matched DN and empty diagnostic.
    let mut response = *b"\x30\x0c\x02\x01\x00\x65\x07\x0a\x01\x00\x04\x00\x04\x00";
    response[4] = header[4];
    socket.write_all(&response).await.unwrap();

    let next = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .unwrap();
    assert!(next.unwrap().is_none());
    assert_eq!(stream.state(), StreamState::Done);
    assert!(stream.next().await.unwrap().is_none());
    stream.finish().await.success().unwrap();
    assert_eq!(stream.state(), StreamState::Closed);
}
