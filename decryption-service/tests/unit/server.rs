//! Enclave HTTP server lifecycle tests over real sockets: one request per connection, header and connection deadlines, shutdown drain, and background clock refresh (INV-08, INV-24, INV-25).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use qos_nsm::NsmProvider;
use qos_p256::P256Pair;
use serde_json::value::RawValue;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::enclave::clock::{NsmClock, NSM_MAX_STALENESS};
use crate::enclave::Service;
use crate::http::limits::ConcurrencyLimits;
use crate::http::serve_until;
use crate::tests::self_attestation_and_limits::{public_keys_body, ControllableNsm};
use crate::tests::testing;

/// Small enough that a multi-megabyte response cannot hide in the kernel.
const SOCKET_BUFFER_BYTES: u32 = 16 * 1024;

struct Server {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    done: JoinHandle<io::Result<()>>,
}

fn start(service: Arc<Service>) -> Server {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(SOCKET_BUFFER_BYTES).unwrap();
    socket.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let listener = socket.listen(16).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let done = tokio::spawn(serve_until(listener, service, async {
        let _ = stopped.await;
    }));
    Server { addr, stop, done }
}

fn service() -> Service {
    let quorum = P256Pair::generate().unwrap();
    let ephemeral = P256Pair::generate().unwrap();
    testing::service(testing::release(), ephemeral, quorum)
}

async fn connect(addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(SOCKET_BUFFER_BYTES).unwrap();
    socket.connect(addr).await.unwrap()
}

async fn write_all(stream: &TcpStream, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        stream.writable().await.unwrap();
        match stream.try_write(bytes) {
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("write: {error}"),
        }
    }
}

/// Everything the server sends before it closes or resets the connection.
async fn read_to_close(stream: &TcpStream) -> Vec<u8> {
    let mut received = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        stream.readable().await.unwrap();
        match stream.try_read(&mut chunk) {
            Ok(0) => return received,
            Ok(read) => received.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return received,
        }
    }
}

/// Bounds a wait in real time, so a broken server fails the test instead of hanging it.
async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("the server did not act in time")
}

/// Waits in real time, whatever the tokio clock does.
async fn until(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "condition not reached in time");
        std::thread::sleep(Duration::from_millis(1));
        tokio::task::yield_now().await;
    }
}

fn operations_head(content_length: usize) -> String {
    format!(
        "POST /v1/decryption/operations HTTP/1.1\r\nhost: enclave\r\n\
         content-type: application/json\r\ncontent-length: {content_length}\r\n\r\n"
    )
}

/// A server with one in-flight slot, and a connection whose request holds it waiting for a body.
async fn with_a_request_in_flight() -> (Server, TcpStream) {
    let limits = ConcurrencyLimits {
        max_in_flight: 1,
        max_in_flight_per_project: 1,
    };
    let service = Arc::new(service().with_concurrency_limits(limits).unwrap());
    let server = start(Arc::clone(&service));
    let stream = connect(server.addr).await;
    write_all(&stream, operations_head(2).as_bytes()).await;
    until(|| service.limits.try_acquire(None).is_none()).await;
    (server, stream)
}

#[tokio::test]
async fn a_connection_serves_one_request_and_closes() {
    let server = start(Arc::new(service()));
    let stream = connect(server.addr).await;
    let health = "GET /health HTTP/1.1\r\nhost: enclave\r\n\r\n";
    write_all(&stream, health.repeat(2).as_bytes()).await;
    let reply = String::from_utf8(soon(read_to_close(&stream)).await).unwrap();
    assert_eq!(reply.matches("HTTP/1.1 200 OK").count(), 1, "{reply}");
    assert!(reply.contains("connection: close\r\n"), "{reply}");
    assert!(reply.ends_with(r#"{"status":"Healthy"}"#), "{reply}");
}

/// One complete request on a fresh connection. The runtime is single-threaded and polls tasks
/// in order, so it returns only after every connection accepted earlier has been polled at
/// the current tokio time.
async fn health_round_trip(addr: SocketAddr) {
    let stream = connect(addr).await;
    write_all(&stream, b"GET /health HTTP/1.1\r\nhost: enclave\r\n\r\n").await;
    assert!(read_to_close(&stream).await.starts_with(b"HTTP/1.1 200"));
}

#[tokio::test(start_paused = true)]
async fn unfinished_headers_close_the_connection_after_30_seconds() {
    // A pending blocking task stops the paused clock from advancing by itself, which it
    // otherwise does whenever the runtime is idle, including while a socket event is in flight.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let hold = tokio::task::spawn_blocking(move || held.recv());

    let server = start(Arc::new(service()));
    let stream = connect(server.addr).await;
    write_all(&stream, b"GET /health HTTP/1.1\r\nhost: enc").await;
    health_round_trip(server.addr).await;

    tokio::time::advance(Duration::from_secs(30) - Duration::from_millis(1)).await;
    health_round_trip(server.addr).await;
    let mut byte = [0u8; 1];
    let still_open = stream.try_read(&mut byte);
    assert_eq!(
        still_open.map_err(|error| error.kind()),
        Err(io::ErrorKind::WouldBlock)
    );

    tokio::time::advance(Duration::from_millis(1)).await;
    // The clock no longer moves, so a server that has not closed by now never will: `until`
    // fails in real time where waiting for the close would hang.
    until(|| !matches!(stream.try_read(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock))
        .await;
    assert_ne!(byte[0], b'H', "the server answered an unfinished request");

    drop(release);
    let _ = hold.await;
    drop(server);
}

/// Sends a request whose response is far larger than the socket buffers, leaves it unread for
/// `idle` on the server's clock, then reads. Returns the body bytes received and promised.
async fn body_read_after(idle: Duration) -> (usize, usize) {
    const BOOT_PROOF_BYTES: usize = 4 * 1024 * 1024;
    let mut service = service();
    let boot_proof = format!("\"{}\"", "a".repeat(BOOT_PROOF_BYTES));
    service.boot_proof = Some(Arc::from(RawValue::from_string(boot_proof).unwrap()));
    let body = public_keys_body(&service, &[0x99; 32]);
    let server = start(Arc::new(service));
    let stream = connect(server.addr).await;
    write_all(&stream, operations_head(body.len()).as_bytes()).await;
    write_all(&stream, body.as_bytes()).await;
    // The response has started, so only the connection deadline is still running.
    soon(stream.readable()).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(idle).await;
    tokio::time::resume();

    let reply = soon(read_to_close(&stream)).await;
    let head_end = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = std::str::from_utf8(&reply[..head_end]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    let promised: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    assert!(promised > BOOT_PROOF_BYTES);
    (reply.len() - head_end, promised)
}

#[tokio::test]
async fn a_connection_lives_for_120_seconds() {
    let (received, promised) = body_read_after(Duration::from_secs(115)).await;
    assert_eq!(received, promised);

    let (received, promised) = body_read_after(Duration::from_secs(121)).await;
    assert!(received < promised, "{received} of {promised}");
}

#[tokio::test]
async fn shutdown_waits_for_the_request_in_flight() {
    let (mut server, stream) = with_a_request_in_flight().await;
    server.stop.send(()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut server.done)
            .await
            .is_err(),
        "serve returned with a request in flight"
    );

    write_all(&stream, b"{}").await;
    let reply = String::from_utf8(soon(read_to_close(&stream)).await).unwrap();
    assert!(reply.starts_with("HTTP/1.1 400 Bad Request"), "{reply}");
    assert!(reply.ends_with(r#"{"error":"InvalidRequest"}"#), "{reply}");
    soon(server.done).await.unwrap().unwrap();
}

#[tokio::test]
async fn shutdown_stops_waiting_after_10_seconds() {
    let (server, _stream) = with_a_request_in_flight().await;
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    server.stop.send(()).unwrap();
    server.done.await.unwrap().unwrap();
    assert_eq!(started.elapsed().as_secs(), 10);
}

#[tokio::test(start_paused = true)]
async fn serving_refreshes_the_clock_every_60_seconds() {
    const BASE_MS: u64 = 1_700_000_000_000;
    const HOUR_MS: u64 = 3_600_000;
    let nsm = Arc::new(ControllableNsm::new(BASE_MS));
    let clock = NsmClock::new(
        Arc::clone(&nsm) as Arc<dyn NsmProvider>,
        BASE_MS,
        Instant::now(),
        NSM_MAX_STALENESS,
    )
    .unwrap();
    let service = Arc::new(Service {
        clock: Arc::new(clock),
        ..service()
    });
    let _server = start(Arc::clone(&service));
    // Let the refresh task start its interval.
    tokio::time::sleep(Duration::from_millis(1)).await;

    nsm.now_ms.store(BASE_MS + HOUR_MS, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(58)).await;
    assert!(service.clock.now_ms().unwrap() < BASE_MS + HOUR_MS);
    tokio::time::sleep(Duration::from_secs(2)).await;
    until(|| service.clock.now_ms().unwrap() >= BASE_MS + HOUR_MS).await;
}
