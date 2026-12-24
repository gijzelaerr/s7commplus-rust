//! What a client does when the connection breaks, against a server that plays back the
//! replies s7commplus's emulator gave to `s7commplus-cli HOST PORT read 1 0 4` on a plain
//! V1 session.
#![cfg(feature = "std")]

use s7commplus::client::{Client, ConnectOptions};
use s7commplus::error::Error;
use s7commplus::transport::{IsoConnection, REMOTE_TSAP};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

/// COTP confirm, CreateObject, SessionSetup, protection level (refused), the read's value.
const REPLIES: [&str; 5] = [
    "0300000e09d00001000100c0010a",
    "0300004002f0807201003132000004ca00000000000002018780808001a100000001000000a38231000401a38232000201a38232000401a20000000072010000",
    "0300001c02f0807201000d3200000542000000010000000072010000",
    "0300001f02f080720100103200000586000000020000001002000072010000",
    "0300002602f08072010017320000054c00000003000001001400040001020300000072010000",
];

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn read_tpkt(stream: &mut TcpStream) -> bool {
    let mut header = [0u8; 4];
    if stream.read_exact(&mut header).is_err() {
        return false;
    }
    let mut rest = vec![0u8; usize::from(u16::from_be_bytes([header[2], header[3]])) - 4];
    stream.read_exact(&mut rest).is_ok()
}

/// Answers the requests of one connection with `replies`, then drops it when `close` is set,
/// or else keeps it open until the client leaves.
fn play(stream: &mut TcpStream, replies: &[Vec<u8>], close: bool) {
    for reply in replies {
        if !read_tpkt(stream) {
            return;
        }
        stream.write_all(reply).unwrap();
    }
    while !close && read_tpkt(stream) {}
}

/// Serves one connection per element: its replies, and whether to close it after them.
fn serve(connections: Vec<(Vec<Vec<u8>>, bool)>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for (replies, close) in connections {
            play(&mut listener.accept().unwrap().0, &replies, close);
        }
    });
    port
}

fn replies(count: usize) -> Vec<Vec<u8>> {
    REPLIES[..count].iter().map(|r| unhex(r)).collect()
}

fn options(port: u16) -> ConnectOptions {
    ConnectOptions {
        port,
        timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..ConnectOptions::default()
    }
}

#[test]
fn a_stream_out_of_step_ends_the_session() {
    // a data TPDU without an S7CommPlus header instead of the read's reply
    let mut garbled = replies(4);
    garbled.push(unhex("0300000f02f0805555555555555555"));
    let port = serve(vec![(garbled, false), (replies(5), false)]);
    let mut client = Client::connect("127.0.0.1", &options(port)).unwrap();
    let error = client.db_read(1, 0, 4).unwrap_err();
    assert!(!matches!(error, Error::Io(_) | Error::Timeout), "{error}");
    assert!(!client.is_connected());
    client.set_auto_reconnect(true);
    assert_eq!(client.db_read(1, 0, 4).unwrap(), [0, 1, 2, 3]);
    assert_eq!(client.connection_generation(), 1);
}

#[test]
fn a_connection_closed_during_a_notification_wait_is_lost() {
    let port = serve(vec![(replies(4), true)]);
    let mut client = Client::connect("127.0.0.1", &options(port)).unwrap();
    let error = client
        .receive_notification(Duration::from_secs(5))
        .unwrap_err();
    assert!(matches!(error, Error::Io(_)), "{error}");
    assert!(!client.is_connected());
}

#[test]
fn an_idle_notification_wait_keeps_the_session() {
    let port = serve(vec![(replies(5), false)]);
    let mut client = Client::connect("127.0.0.1", &options(port)).unwrap();
    let error = client
        .receive_notification(Duration::from_millis(100))
        .unwrap_err();
    assert!(matches!(error, Error::Timeout), "{error}");
    assert_eq!(client.db_read(1, 0, 4).unwrap(), [0, 1, 2, 3]);
}

#[test]
fn every_address_of_a_name_is_tried() {
    // the server listens on 127.0.0.1 only; localhost may resolve to ::1 first
    let port = serve(vec![(replies(5), false)]);
    let mut client = Client::connect("localhost", &options(port)).unwrap();
    assert_eq!(client.db_read(1, 0, 4).unwrap(), [0, 1, 2, 3]);
}

#[test]
fn debug_output_has_no_password() {
    let options = ConnectOptions {
        password: Some("hunter2".into()),
        ..ConnectOptions::default()
    };
    let text = format!("{options:?}");
    assert!(
        !text.contains("hunter2") && text.contains("redacted"),
        "{text}"
    );
}

/// Each byte comes within the timeout, the whole frame does not.
#[test]
fn a_frame_that_trickles_in_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        stream.write_all(&unhex(REPLIES[0])).unwrap();
        stream.write_all(&[3, 0, 1, 0]).unwrap();
        while stream.write_all(&[0]).is_ok() {
            thread::sleep(Duration::from_millis(100));
        }
    });
    let mut iso =
        IsoConnection::connect("127.0.0.1", port, Duration::from_secs(5), REMOTE_TSAP).unwrap();
    iso.set_timeout(Duration::from_millis(500)).unwrap();
    let start = Instant::now();
    assert!(matches!(iso.receive(), Err(Error::Timeout)));
    assert!(start.elapsed() < Duration::from_secs(5));
}
