//! What a client does when the connection breaks, against a server that plays back the
//! replies s7commplus's emulator gave to `s7commplus-cli HOST PORT read 1 0 4` on a plain
//! V1 session.
#![cfg(feature = "std")]

use s7commplus::client::{Client, ConnectOptions, DbRange};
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

/// What a browse gets after the session setup: the data blocks (DB1 alone), the type-info RID
/// of DB1, and the type objects.
const BROWSE_REPLIES: [&str; 3] = [
    "0300006402f0807201005532000004bb000000030000a10000000393580000a381690015140050004c004300500072006f006700720061006da18a0e0001940e0000a38169001506004400420031a39359000401a30200048800a2a20000000072010000",
    "0300002402f08072010015320000054c0000000400000100129200000100000072010000",
    "030000c002f080720100b132000004bb000000050000a10000021984163000a38169001500a192000001837f2000a38169001500a38308000c80000003a38314000400a3841100058ca1cea58fb7f48000a38b5e000404a38b5f000801a384630017000006068c070004048c080004008c0900040400a3831a00058ca1cea58fb7f48000a3831c000b0001a3831d000400ab0014020000800900000000000000078ac008000000000000ac00070576616c7565000000a2a20000000072010000",
];

/// A read that the PLC refused as a whole.
const REFUSAL: &str = "0300001d02f0807201000e320000054c00000003001100000072010000";

/// `reply` with another sequence number.
fn numbered(reply: &str, sequence: u8) -> Vec<u8> {
    let mut reply = unhex(reply);
    reply[19] = sequence;
    reply
}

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
    ConnectOptions::new().port(port)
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
    let options = ConnectOptions::new().password("hunter2");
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

/// An S7-1200 on FW V4.1 resets the connection after the first symbolic read of a session.
#[test]
fn a_browse_reconnects_only_with_auto_reconnect() {
    let first = || {
        let mut replies = replies(4);
        replies.push(unhex(BROWSE_REPLIES[0]));
        replies
    };
    let mut second = replies(4);
    second.push(numbered(BROWSE_REPLIES[1], 3));
    second.push(numbered(BROWSE_REPLIES[2], 4));

    let port = serve(vec![(first(), true)]);
    let mut client = Client::connect("127.0.0.1", &options(port)).unwrap();
    let error = client.browse().unwrap_err();
    assert!(matches!(error, Error::Io(_)), "{error}");
    assert!(!client.is_connected());
    assert_eq!(client.connection_generation(), 0);

    let port = serve(vec![(first(), true), (second, false)]);
    let options = options(port).auto_reconnect(true);
    let mut client = Client::connect("127.0.0.1", &options).unwrap();
    let names: Vec<String> = client
        .browse()
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(names, ["DB1.value"]);
    assert_eq!(client.connection_generation(), 1);
}

/// The data blocks DB1 and DB2, and a read of the type-info RID of both that the PLC answers
/// for DB1 and refuses for DB2, as for a data block in load memory only.
const TWO_BLOCKS: &str = "0300008602f0807201007732000004bb000000030000a10000000393580000a381690015140050004c004300500072006f006700720061006da18a0e0001940e0000a38169001506004400420031a39359000401a30200048800a2a18a0e0002940e0000a38169001506004400420032a39359000402a30200048800a2a20000000072010000";
const TWO_TYPE_INFOS: &str =
    "0300002602f08072010017320000054c00000004000001001292000001000211000072010000";

fn browse_names(replies_after_setup: Vec<Vec<u8>>) -> Vec<String> {
    let mut all = replies(4);
    all.extend(replies_after_setup);
    let port = serve(vec![(all, false)]);
    let mut client = Client::connect("127.0.0.1", &options(port)).unwrap();
    client
        .browse()
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect()
}

#[test]
fn a_browse_asks_for_all_data_blocks_in_one_request() {
    let names = browse_names(vec![
        unhex(TWO_BLOCKS),
        unhex(TWO_TYPE_INFOS),
        unhex(BROWSE_REPLIES[2]),
    ]);
    assert_eq!(names, ["DB1.value"]);
}

#[test]
fn a_browse_asks_for_each_data_block_when_the_plc_refuses_the_request() {
    let names = browse_names(vec![
        unhex(TWO_BLOCKS),
        numbered(REFUSAL, 4),
        numbered(BROWSE_REPLIES[1], 5),
        numbered(REFUSAL, 6),
        numbered(BROWSE_REPLIES[2], 7),
    ]);
    assert_eq!(names, ["DB1.value"]);
}

#[test]
fn an_error_gives_its_cause() {
    use s7commplus::values::{TagValue, ValueError};
    use std::error::Error as _;

    let mut all = replies(4);
    all.extend(BROWSE_REPLIES.map(unhex));
    let port = serve(vec![(all, true)]);
    let mut client = Client::connect("127.0.0.1", &options(port)).unwrap();
    let error = client
        .write_value("DB1.value", &TagValue::String("x".into()))
        .unwrap_err();
    assert!(matches!(error, Error::Argument(_)), "{error}");
    let cause = error.source().expect("a cause");
    assert!(cause.is::<ValueError>(), "{cause:?}");
    assert!(error.to_string().contains(&cause.to_string()), "{error}");

    let error = client.db_read(1, 0, 4).unwrap_err();
    assert!(error.source().expect("a cause").is::<std::io::Error>());
    let error = client.db_read(1, 0, 4).unwrap_err();
    assert!(matches!(error, Error::NotConnected) && error.source().is_none());
}

#[cfg(feature = "tls")]
#[test]
fn tls_needs_a_way_to_check_the_certificate() {
    use s7commplus::tls::TlsOptions;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let options = options(listener.local_addr().unwrap().port()).tls(TlsOptions::new());
    let error = Client::connect("127.0.0.1", &options).err().unwrap();
    assert!(matches!(error, Error::Tls(_)), "{error}");
    assert!(listener.accept().is_err(), "it connected before the check");
}

/// The read's reply with another sequence number and first byte.
fn value(sequence: u8, first: u8) -> Vec<u8> {
    let mut reply = numbered(REPLIES[4], sequence);
    reply[27] = first;
    reply
}

/// Serves one connection: the session setup, then `script`.
fn serve_script(
    script: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        for reply in replies(4) {
            assert!(read_tpkt(&mut stream));
            stream.write_all(&reply).unwrap();
        }
        script(&mut stream);
    });
    (port, server)
}

fn one_item_each(port: u16) -> Client {
    let options = options(port).max_items_per_request(1).max_parallel(2);
    Client::connect("127.0.0.1", &options).unwrap()
}

#[test]
fn a_large_read_sends_at_most_max_parallel_requests_ahead() {
    let (port, server) = serve_script(|stream| {
        assert!(read_tpkt(stream) && read_tpkt(stream));
        stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(
            stream.read(&mut [0]).is_err(),
            "a third request came before the first reply"
        );
        stream.set_read_timeout(None).unwrap();
        stream.write_all(&value(3, 10)).unwrap();
        assert!(read_tpkt(stream));
        stream.write_all(&value(4, 11)).unwrap();
        stream.write_all(&value(5, 12)).unwrap();
    });
    let ranges = [0, 4, 8].map(|start| DbRange {
        db: 1,
        start,
        size: 4,
    });
    let values = one_item_each(port).db_read_multi(&ranges).unwrap();
    let first: Vec<_> = values.iter().map(|v| v.as_ref().unwrap()[0]).collect();
    assert_eq!(first, [10, 11, 12]);
    server.join().unwrap();
}

#[test]
fn a_refused_request_leaves_the_session_usable() {
    let (port, server) = serve_script(|stream| {
        assert!(read_tpkt(stream) && read_tpkt(stream));
        stream.write_all(&numbered(REFUSAL, 3)).unwrap();
        stream.write_all(&value(4, 11)).unwrap();
        assert!(read_tpkt(stream));
        stream.write_all(&value(5, 12)).unwrap();
    });
    let mut client = one_item_each(port);
    let ranges = [0, 4].map(|start| DbRange {
        db: 1,
        start,
        size: 4,
    });
    let values = client.db_read_multi(&ranges).unwrap();
    assert_eq!(values, [Err(0x11), Ok(vec![11, 1, 2, 3])]);
    assert_eq!(client.db_read(1, 8, 4).unwrap()[0], 12);
    server.join().unwrap();
}
