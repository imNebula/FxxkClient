use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::env;
use std::io::{self, ErrorKind, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

mod dns;
mod service;
mod udp;

const DEFAULT_LISTEN: &str = "127.0.0.1:1080";
pub(crate) const MAX_CONNECT_HOST: usize = 255;
const MAX_CLIENT_HELLO: usize = 1024 * 1024;
const TLS_RECORD_HEADER: usize = 5;
const TLS_MAX_FRAGMENT: usize = 16_384;
const DEFAULT_FRAGMENT_SIZE: usize = 100;
pub(crate) const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const HAPPY_EYEBALLS_MAX_INFLIGHT: usize = 4;
const CONNECT_PER_ADDR_TIMEOUT: Duration = Duration::from_secs(5);
const FAILED_IP_PENALTY: Duration = Duration::from_secs(60);
const FAILED_IPS_MAX: usize = 2048;
const RELAY_BUFFER_SIZE: usize = 64 * 1024;
const THREAD_LOCAL_BUF_POOL_CAP: usize = 8;
const MAX_CONCURRENT_CONNECTIONS: usize = 4096;

static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("service") {
        return service::run(&args[1..]);
    }
    let Some(options) = Options::parse_cli(&args)? else {
        print_help();
        return Ok(());
    };
    dns::use_system_dns(options.system_dns);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_server(options))
}

async fn run_server(options: Options) -> io::Result<()> {
    let listener = TcpListener::bind(options.listen).await?;
    eprintln!(
        "SOCKS5 (TCP + UDP) listening on {}; TLS ClientHello record fragment size: {} bytes; DNS: {}",
        listener.local_addr()?,
        options.fragment_size,
        if options.system_dns {
            "system"
        } else {
            "encrypted"
        }
    );

    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                let Some(conn_guard) = ActiveConnectionGuard::try_acquire() else {
                    eprintln!(
                        "rejecting connection: reached limit of {MAX_CONCURRENT_CONNECTIONS} active connections"
                    );
                    continue;
                };
                let options = options.clone();
                tokio::spawn(async move {
                    let _guard = conn_guard;
                    if let Err(error) = handle_client(client, &options).await {
                        if !is_benign_disconnect(&error) {
                            eprintln!("client error: {error}");
                        }
                    }
                });
            }
            Err(error) => {
                eprintln!("accept error: {error}");
                // Back off briefly if EMFILE/ENFILE occurs to avoid spinning.
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

fn is_benign_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
    )
}

struct ActiveConnectionGuard;

impl ActiveConnectionGuard {
    fn try_acquire() -> Option<Self> {
        let mut current = ACTIVE_CONNECTIONS.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_CONNECTIONS {
                return None;
            }
            match ACTIVE_CONNECTIONS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        ACTIVE_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) listen: SocketAddr,
    pub(crate) fragment_size: usize,
    pub(crate) system_dns: bool,
}

impl Options {
    /// Parses CLI proxy options. Returns `Ok(None)` when `-h`/`--help` is requested.
    fn parse_cli(args: &[String]) -> io::Result<Option<Self>> {
        Self::parse_inner(args, true)
    }

    /// Parses proxy options for `service install`, disallowing `--help`.
    pub(crate) fn parse_service_args(args: &[String]) -> io::Result<Self> {
        Ok(Self::parse_inner(args, false)?.expect("help disabled"))
    }

    fn parse_inner(args: &[String], allow_help: bool) -> io::Result<Option<Self>> {
        let mut listen: SocketAddr = DEFAULT_LISTEN
            .parse()
            .expect("valid default listen address");
        let mut fragment_size = DEFAULT_FRAGMENT_SIZE;
        let mut system_dns = false;
        let mut index = 0;

        while index < args.len() {
            match args[index].as_str() {
                "-l" | "--listen" => {
                    index += 1;
                    listen = args
                        .get(index)
                        .ok_or_else(|| usage("missing value for --listen"))?
                        .parse()
                        .map_err(|_| {
                            usage("--listen must be a valid address, e.g. 127.0.0.1:1080")
                        })?;
                }
                "-s" | "--fragment-size" => {
                    index += 1;
                    fragment_size = args
                        .get(index)
                        .ok_or_else(|| usage("missing value for --fragment-size"))?
                        .parse()
                        .map_err(|_| usage("--fragment-size must be a positive integer"))?;
                    if !(1..=TLS_MAX_FRAGMENT).contains(&fragment_size) {
                        return Err(usage("--fragment-size must be between 1 and 16384"));
                    }
                }
                "--dns" => {
                    index += 1;
                    system_dns = match args.get(index).map(String::as_str) {
                        Some("encrypted") => false,
                        Some("system") => true,
                        _ => return Err(usage("--dns must be 'encrypted' or 'system'")),
                    };
                }
                "-h" | "--help" if allow_help => return Ok(None),
                other => return Err(usage(&format!("unknown argument: {other}"))),
            }
            index += 1;
        }

        if !listen.ip().is_loopback() {
            return Err(usage(
                "--listen must use a loopback address; this proxy is local-only",
            ));
        }

        Ok(Some(Self {
            listen,
            fragment_size,
            system_dns,
        }))
    }
}

fn usage(message: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, format!("{message}\ntry --help"))
}

fn print_help() {
    println!(
        "Usage: fxxk-client [OPTIONS]\n\n\
         Local SOCKS5 proxy. Only 127.0.0.1 is used by default.\n\n\
         Options:\n\
           -l, --listen ADDR          listen address [default: 127.0.0.1:1080]\n\
           -s, --fragment-size BYTES split ClientHello handshake payloads [default: 100]\n\
               --dns MODE            encrypted (DoT/DoH, cached) or system [default: encrypted]\n\
           -h, --help                show this help\n\n\
         Commands:\n\
           service install [OPTIONS]  install and start a systemd service\n\
                                      (OPTIONS are the proxy options above)\n\
           service uninstall          stop and remove the systemd service\n\
           service status             show systemd service status"
    );
}

struct SocksFailure {
    reply_code: u8,
    error: io::Error,
}

impl SocksFailure {
    fn new(reply_code: u8, error: io::Error) -> Self {
        Self { reply_code, error }
    }

    fn from_io(error: io::Error) -> Self {
        let reply_code = socks5_reply_code(&error);
        Self { reply_code, error }
    }
}

/// Stack-allocated reader for the SOCKS5 handshake & CONNECT negotiation so
/// typical client frames are parsed in 1-2 `read` syscalls with zero heap
/// allocation, while preserving any pipelined application bytes.
struct HandshakeReader<'a> {
    stream: &'a mut TcpStream,
    buf: [u8; 512],
    pos: usize,
    len: usize,
}

impl<'a> HandshakeReader<'a> {
    fn new(stream: &'a mut TcpStream) -> Self {
        Self {
            stream,
            buf: [0u8; 512],
            pos: 0,
            len: 0,
        }
    }

    async fn ensure(&mut self, needed: usize) -> io::Result<()> {
        debug_assert!(needed <= self.buf.len());
        while self.len - self.pos < needed {
            if self.pos > 0 {
                self.buf.copy_within(self.pos..self.len, 0);
                self.len -= self.pos;
                self.pos = 0;
            }
            let bytes = self.stream.read(&mut self.buf[self.len..]).await?;
            if bytes == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF during SOCKS5 negotiation",
                ));
            }
            self.len += bytes;
        }
        Ok(())
    }

    fn take(&mut self, count: usize) -> &[u8] {
        let start = self.pos;
        self.pos += count;
        &self.buf[start..self.pos]
    }

    fn remaining(&self) -> &[u8] {
        &self.buf[self.pos..self.len]
    }
}

enum SocksRequest {
    Connect(Vec<SocketAddr>),
    UdpAssociate,
}

enum ClientRequest {
    Connect {
        targets: Vec<SocketAddr>,
        prefetched: Vec<u8>,
    },
    UdpAssociate,
}

pub(crate) async fn handle_client(mut client: TcpStream, options: &Options) -> io::Result<()> {
    let _ = client.set_nodelay(true);

    let request = {
        let mut reader = HandshakeReader::new(&mut client);
        timeout(DEFAULT_IO_TIMEOUT, socks5_handshake(&mut reader))
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "SOCKS5 handshake timed out"))??;

        let parsed = match timeout(
            DEFAULT_IO_TIMEOUT,
            socks5_read_request(&mut reader, options.system_dns),
        )
        .await
        {
            Ok(Ok(parsed)) => parsed,
            Ok(Err(failure)) => {
                // Tell the client why instead of just closing the socket.
                let _ = socks5_failure(reader.stream, failure.reply_code).await;
                return Err(failure.error);
            }
            Err(_) => {
                let _ = socks5_failure(reader.stream, 0x04).await;
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "SOCKS5 request timed out",
                ));
            }
        };

        match parsed {
            SocksRequest::Connect(targets) => {
                let remaining = reader.remaining();
                let prefetched = if remaining.is_empty() {
                    Vec::new()
                } else {
                    remaining.to_vec()
                };
                ClientRequest::Connect {
                    targets,
                    prefetched,
                }
            }
            SocksRequest::UdpAssociate => ClientRequest::UdpAssociate,
        }
    };

    match request {
        ClientRequest::Connect {
            targets,
            prefetched,
        } => {
            let upstream = match connect_any(&targets).await {
                Ok(upstream) => upstream,
                Err(error) => {
                    let _ = socks5_failure(&mut client, socks5_reply_code(&error)).await;
                    return Err(error);
                }
            };
            let _ = upstream.set_nodelay(true);

            timeout(
                DEFAULT_IO_TIMEOUT,
                socks5_success(&mut client, &upstream.local_addr()?),
            )
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "SOCKS5 reply write timed out"))??;

            relay_with_fragmented_client_hello(
                client,
                upstream,
                options.fragment_size,
                prefetched,
            )
            .await
        }
        ClientRequest::UdpAssociate => udp::handle_udp_associate(client).await,
    }
}

async fn socks5_handshake(reader: &mut HandshakeReader<'_>) -> io::Result<()> {
    reader.ensure(2).await?;
    let header = reader.take(2);
    if header[0] != 0x05 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "SOCKS version is not 5",
        ));
    }
    let methods_len = header[1] as usize;
    if methods_len == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "SOCKS5 client sent no methods",
        ));
    }
    reader.ensure(methods_len).await?;
    let has_no_auth = reader.take(methods_len).contains(&0x00);
    if !has_no_auth {
        reader.stream.write_all(&[0x05, 0xff]).await?;
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "SOCKS5 requires no-auth method",
        ));
    }
    reader.stream.write_all(&[0x05, 0x00]).await
}

// ---------------------------------------------------------------------------
// Happy Eyeballs (RFC 8305) concurrent upstream connection with short-lived
// penalty for recently failed IPs.

fn failed_ips() -> &'static Mutex<HashMap<IpAddr, Instant>> {
    static FAILED: OnceLock<Mutex<HashMap<IpAddr, Instant>>> = OnceLock::new();
    FAILED.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn mark_ip_failed(ip: IpAddr) {
    let mut map = lock_mutex(failed_ips());
    let now = Instant::now();
    if map.len() >= FAILED_IPS_MAX {
        map.retain(|_, until| *until > now);
        if map.len() >= FAILED_IPS_MAX {
            map.clear();
        }
    }
    map.insert(ip, now + FAILED_IP_PENALTY);
}

fn clear_ip_failed(ip: IpAddr) {
    let mut map = lock_mutex(failed_ips());
    map.remove(&ip);
}

/// Picks the first non-unspecified, non-penalized IP from `ips` in a single
/// lock acquisition, falling back to the first non-unspecified IP if all are
/// penalized.
pub(crate) fn pick_healthy_ip(ips: &[IpAddr]) -> Option<IpAddr> {
    let now = Instant::now();
    let map = lock_mutex(failed_ips());
    let mut fallback = None;
    for &ip in ips {
        if ip.is_unspecified() {
            continue;
        }
        if fallback.is_none() {
            fallback = Some(ip);
        }
        if map.get(&ip).is_none_or(|until| *until <= now) {
            return Some(ip);
        }
    }
    fallback
}

/// Orders resolved addresses: healthy addresses first (interleaving address
/// families per RFC 8305 when both IPv4 and IPv6 are present), followed by
/// recently failed addresses.
pub(crate) fn order_targets(targets: &[SocketAddr]) -> Vec<SocketAddr> {
    if targets.len() <= 1 {
        return targets.to_vec();
    }
    let now = Instant::now();
    let (healthy, penalized): (Vec<SocketAddr>, Vec<SocketAddr>) = {
        let map = lock_mutex(failed_ips());
        targets.iter().copied().partition(|addr| {
            map.get(&addr.ip())
                .is_none_or(|until| *until <= now)
        })
    };

    let mut v4 = Vec::with_capacity(healthy.len());
    let mut v6 = Vec::with_capacity(healthy.len());
    let prefer_v6 = healthy.first().is_some_and(SocketAddr::is_ipv6);
    for addr in healthy {
        if addr.is_ipv4() {
            v4.push(addr);
        } else {
            v6.push(addr);
        }
    }

    let mut ordered = Vec::with_capacity(targets.len());
    let (mut first, mut second) = if prefer_v6 {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    loop {
        let a = first.next();
        let b = second.next();
        if let Some(addr) = a {
            ordered.push(addr);
        }
        if let Some(addr) = b {
            ordered.push(addr);
        }
        if a.is_none() && b.is_none() {
            break;
        }
    }
    ordered.extend(penalized);
    ordered
}

/// Connects to the fastest reachable address using staggered concurrent attempts
/// (Happy Eyeballs) so a single blackholed/slow IP does not stall the request
/// for 5 seconds.
async fn connect_any(targets: &[SocketAddr]) -> io::Result<TcpStream> {
    if targets.is_empty() {
        return Err(io::Error::new(ErrorKind::NotFound, "no address to connect to"));
    }
    // Fast path for single address: no JoinSet or timer overhead.
    if targets.len() == 1 {
        let target = targets[0];
        let result = timeout(DEFAULT_IO_TIMEOUT, TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "upstream connect timed out"))?;
        match result {
            Ok(stream) => {
                clear_ip_failed(target.ip());
                return Ok(stream);
            }
            Err(error) => {
                mark_ip_failed(target.ip());
                return Err(error);
            }
        }
    }

    let ordered = order_targets(targets);
    let mut next_index = 0usize;
    let mut in_flight: JoinSet<(SocketAddr, io::Result<TcpStream>)> = JoinSet::new();
    let mut last_error = None;

    let spawn_next = |index: &mut usize, set: &mut JoinSet<(SocketAddr, io::Result<TcpStream>)>| {
        if *index < ordered.len() {
            let addr = ordered[*index];
            let is_last = *index + 1 == ordered.len();
            *index += 1;
            let per_timeout = if is_last {
                DEFAULT_IO_TIMEOUT
            } else {
                CONNECT_PER_ADDR_TIMEOUT
            };
            set.spawn(async move {
                let res = match timeout(per_timeout, TcpStream::connect(addr)).await {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "upstream connect timed out",
                    )),
                };
                (addr, res)
            });
        }
    };

    spawn_next(&mut next_index, &mut in_flight);

    while !in_flight.is_empty() {
        let can_stagger =
            next_index < ordered.len() && in_flight.len() < HAPPY_EYEBALLS_MAX_INFLIGHT;
        let completed = if can_stagger {
            tokio::select! {
                res = in_flight.join_next() => res,
                _ = sleep(HAPPY_EYEBALLS_DELAY) => {
                    spawn_next(&mut next_index, &mut in_flight);
                    continue;
                }
            }
        } else {
            in_flight.join_next().await
        };

        let Some(joined) = completed else {
            break;
        };
        match joined {
            Ok((addr, Ok(stream))) => {
                clear_ip_failed(addr.ip());
                // Dropping `in_flight` cancels all remaining racing attempts.
                return Ok(stream);
            }
            Ok((addr, Err(error))) => {
                mark_ip_failed(addr.ip());
                last_error = Some(error);
                // On fast failure (e.g. ECONNREFUSED), immediately launch the
                // next candidate instead of waiting HAPPY_EYEBALLS_DELAY.
                if next_index < ordered.len() && in_flight.len() < HAPPY_EYEBALLS_MAX_INFLIGHT {
                    spawn_next(&mut next_index, &mut in_flight);
                }
            }
            Err(join_err) => {
                last_error = Some(io::Error::other(format!("connect task failed: {join_err}")));
            }
        }
    }

    Err(last_error
        .unwrap_or_else(|| io::Error::new(ErrorKind::NotFound, "no address to connect to")))
}

pub(crate) fn socks5_reply_code(error: &io::Error) -> u8 {
    match error.kind() {
        ErrorKind::NetworkUnreachable => 0x03, // network unreachable
        ErrorKind::HostUnreachable | ErrorKind::NotFound | ErrorKind::TimedOut => 0x04, // host unreachable
        ErrorKind::ConnectionRefused => 0x05, // connection refused
        _ => 0x01,                            // general SOCKS server failure
    }
}

pub(crate) async fn socks5_failure(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}

async fn socks5_read_request(
    reader: &mut HandshakeReader<'_>,
    system_dns: bool,
) -> Result<SocksRequest, SocksFailure> {
    reader.ensure(4).await.map_err(SocksFailure::from_io)?;
    let header = reader.take(4);
    let ver = header[0];
    let cmd = header[1];
    let rsv = header[2];
    let atyp = header[3];

    if ver != 0x05 || rsv != 0x00 {
        return Err(SocksFailure::new(
            0x01,
            io::Error::new(ErrorKind::InvalidData, "unsupported SOCKS5 request"),
        ));
    }
    if cmd != 0x01 && cmd != 0x03 {
        // 0x02 BIND and any unknown commands are not implemented.
        return Err(SocksFailure::new(
            0x07,
            io::Error::new(
                ErrorKind::Unsupported,
                format!("unsupported SOCKS5 command 0x{cmd:02x}"),
            ),
        ));
    }

    match atyp {
        0x01 => {
            reader.ensure(6).await.map_err(SocksFailure::from_io)?;
            let data = reader.take(6);
            if cmd == 0x03 {
                return Ok(SocksRequest::UdpAssociate);
            }
            let ip = IpAddr::from([data[0], data[1], data[2], data[3]]);
            let port = u16::from_be_bytes([data[4], data[5]]);
            Ok(SocksRequest::Connect(vec![SocketAddr::new(ip, port)]))
        }
        0x04 => {
            reader.ensure(18).await.map_err(SocksFailure::from_io)?;
            let data = reader.take(18);
            if cmd == 0x03 {
                return Ok(SocksRequest::UdpAssociate);
            }
            let mut address = [0u8; 16];
            address.copy_from_slice(&data[..16]);
            let port = u16::from_be_bytes([data[16], data[17]]);
            Ok(SocksRequest::Connect(vec![SocketAddr::new(
                IpAddr::from(address),
                port,
            )]))
        }
        0x03 => {
            reader.ensure(1).await.map_err(SocksFailure::from_io)?;
            let length = reader.take(1)[0] as usize;
            if length == 0 || length > MAX_CONNECT_HOST {
                return Err(SocksFailure::new(
                    0x01,
                    io::Error::new(ErrorKind::InvalidInput, "invalid SOCKS5 domain length"),
                ));
            }
            reader
                .ensure(length + 2)
                .await
                .map_err(SocksFailure::from_io)?;
            let raw = reader.take(length + 2);
            let mut domain_buf = [0u8; MAX_CONNECT_HOST];
            domain_buf[..length].copy_from_slice(&raw[..length]);
            let port = u16::from_be_bytes([raw[length], raw[length + 1]]);
            let domain = std::str::from_utf8(&domain_buf[..length]).map_err(|_| {
                SocksFailure::new(
                    0x01,
                    io::Error::new(ErrorKind::InvalidInput, "SOCKS5 domain is not UTF-8"),
                )
            })?;
            if cmd == 0x03 {
                // For UDP ASSOCIATE, DST.ADDR is only the client's local source
                // hint, not a remote destination to resolve externally.
                return Ok(SocksRequest::UdpAssociate);
            }
            let addresses = dns::Resolver
                .resolve(domain, port)
                .await
                .map_err(SocksFailure::from_io)?;
            if addresses.is_empty() {
                let kind_label = if system_dns {
                    "system DNS"
                } else {
                    "encrypted DNS"
                };
                return Err(SocksFailure::new(
                    0x04,
                    io::Error::new(
                        ErrorKind::NotFound,
                        format!("{kind_label} returned no address"),
                    ),
                ));
            }
            Ok(SocksRequest::Connect(addresses))
        }
        other => Err(SocksFailure::new(
            0x08,
            io::Error::new(
                ErrorKind::InvalidInput,
                format!("unsupported SOCKS5 address type 0x{other:02x}"),
            ),
        )),
    }
}

pub(crate) async fn socks5_success(stream: &mut TcpStream, bind: &SocketAddr) -> io::Result<()> {
    let mut response = [0u8; 22];
    response[0] = 0x05;
    let len = match bind.ip() {
        IpAddr::V4(address) => {
            response[3] = 0x01;
            response[4..8].copy_from_slice(&address.octets());
            response[8..10].copy_from_slice(&bind.port().to_be_bytes());
            10
        }
        IpAddr::V6(address) => {
            response[3] = 0x04;
            response[4..20].copy_from_slice(&address.octets());
            response[20..22].copy_from_slice(&bind.port().to_be_bytes());
            22
        }
    };
    stream.write_all(&response[..len]).await
}

// ---------------------------------------------------------------------------
// Thread-local 64 KiB buffer pool: zero contention across worker threads, and
// idle connections return their buffer before suspending on `.await` so 4,000+
// idle tunnels consume almost zero heap memory.

thread_local! {
    static RELAY_BUF_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) struct PooledBuf(Option<Box<[u8]>>);

impl PooledBuf {
    pub(crate) fn take() -> Self {
        let buf = RELAY_BUF_POOL
            .with(|pool| pool.borrow_mut().pop())
            .unwrap_or_else(|| vec![0u8; RELAY_BUFFER_SIZE].into_boxed_slice());
        Self(Some(buf))
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        self.0.as_deref().expect("buffer present")
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_deref_mut().expect("buffer present")
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.0.take() {
            let _ = RELAY_BUF_POOL.try_with(|pool| {
                let mut pool = pool.borrow_mut();
                if pool.len() < THREAD_LOCAL_BUF_POOL_CAP {
                    pool.push(buf);
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Zero-overhead bidirectional relay with symmetric half-close idle timeout and
// Linux splice(2) zero-copy support.

struct Signal {
    triggered: AtomicBool,
    notify: Notify,
}

impl Signal {
    fn new() -> Self {
        Self {
            triggered: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn is_triggered(&self) -> bool {
        self.triggered.load(Ordering::Acquire)
    }

    fn trigger(&self) {
        if !self.triggered.swap(true, Ordering::AcqRel) {
            self.notify.notify_waiters();
        }
    }

    async fn wait(&self) {
        if self.is_triggered() {
            return;
        }
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_triggered() {
            return;
        }
        notified.await;
    }
}

enum WaitOutcome {
    Ready,
    HalfCloseTimedOut,
    Aborted,
}

enum RelayOutcome {
    Eof,
    HalfCloseTimedOut,
    Aborted,
}

/// Waits for `stream` to become readable (or writable when `is_read == false`).
///
/// - During full-duplex steady state (`!peer_closed`), runs with zero timer
///   overhead and no clock syscalls.
/// - Once the peer direction half-closes (`peer_closed` triggers), switches
///   immediately to an idle timeout (`half_close_timeout`). As long as data
///   keeps flowing, each readiness wait gets a fresh window.
async fn wait_socket_ready(
    stream: &TcpStream,
    is_read: bool,
    peer_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<WaitOutcome> {
    loop {
        if abort.is_triggered() {
            return Ok(WaitOutcome::Aborted);
        }
        if peer_closed.is_triggered() {
            let ready = async {
                if is_read {
                    stream.readable().await
                } else {
                    stream.writable().await
                }
            };
            tokio::select! {
                biased;
                _ = abort.wait() => return Ok(WaitOutcome::Aborted),
                res = timeout(half_close_timeout, ready) => {
                    return match res {
                        Ok(Ok(())) => Ok(WaitOutcome::Ready),
                        Ok(Err(error)) => Err(error),
                        Err(_) => Ok(WaitOutcome::HalfCloseTimedOut),
                    };
                }
            }
        } else {
            let ready = async {
                if is_read {
                    stream.readable().await
                } else {
                    stream.writable().await
                }
            };
            tokio::select! {
                biased;
                _ = abort.wait() => return Ok(WaitOutcome::Aborted),
                res = ready => {
                    res?;
                    return Ok(WaitOutcome::Ready);
                }
                _ = peer_closed.wait() => {
                    // Peer just half-closed: loop around and enforce
                    // `half_close_timeout` on this wait.
                    continue;
                }
            }
        }
    }
}

async fn relay_with_fragmented_client_hello(
    client: TcpStream,
    upstream: TcpStream,
    fragment_size: usize,
    prefetched: Vec<u8>,
) -> io::Result<()> {
    relay_with_fragmented_client_hello_with_timeout(
        client,
        upstream,
        fragment_size,
        prefetched,
        HALF_CLOSE_IDLE_TIMEOUT,
    )
    .await
}

async fn relay_with_fragmented_client_hello_with_timeout(
    client: TcpStream,
    upstream: TcpStream,
    fragment_size: usize,
    prefetched: Vec<u8>,
    half_close_timeout: Duration,
) -> io::Result<()> {
    // `into_split()` shares the underlying `TcpStream` via `Arc` without
    // calling `dup()`, keeping each connection to exactly 2 OS file descriptors.
    let (mut client_read, mut client_write) = client.into_split();
    let (mut upstream_read, mut upstream_write) = upstream.into_split();

    let upload_closed = Signal::new();
    let download_closed = Signal::new();
    let abort = Signal::new();

    let upload_fut = async {
        let outcome = run_upload(
            &mut client_read,
            &mut upstream_write,
            fragment_size,
            prefetched,
            &download_closed,
            &abort,
            half_close_timeout,
        )
        .await;

        match &outcome {
            Ok(RelayOutcome::Eof) => {
                let _ = upstream_write.shutdown().await;
                upload_closed.trigger();
            }
            Ok(RelayOutcome::HalfCloseTimedOut) | Ok(RelayOutcome::Aborted) | Err(_) => {
                abort.trigger();
            }
        }
        outcome
    };

    let download_fut = async {
        let outcome = relay_direction(
            &mut upstream_read,
            &mut client_write,
            &upload_closed,
            &abort,
            half_close_timeout,
        )
        .await;

        match &outcome {
            Ok(RelayOutcome::Eof) => {
                let _ = client_write.shutdown().await;
                download_closed.trigger();
            }
            Ok(RelayOutcome::HalfCloseTimedOut) | Ok(RelayOutcome::Aborted) | Err(_) => {
                abort.trigger();
            }
        }
        outcome
    };

    let (upload_res, download_res) = tokio::join!(upload_fut, download_fut);

    match (upload_res, download_res) {
        (Ok(_), Ok(_)) => Ok(()),
        (Ok(RelayOutcome::HalfCloseTimedOut), Err(_))
        | (Err(_), Ok(RelayOutcome::HalfCloseTimedOut)) => Ok(()),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

async fn run_upload(
    client_read: &mut OwnedReadHalf,
    upstream_write: &mut OwnedWriteHalf,
    fragment_size: usize,
    prefetched: Vec<u8>,
    download_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<RelayOutcome> {
    // Handle the initial ClientHello inside its own scope so any temporary
    // assembly buffer is dropped immediately before steady-state forwarding.
    let initial_outcome = forward_initial_client_hello(
        client_read,
        upstream_write,
        fragment_size,
        prefetched,
        download_closed,
        abort,
        half_close_timeout,
    )
    .await?;

    match initial_outcome {
        InitialOutcome::Continue => {
            relay_direction(
                client_read,
                upstream_write,
                download_closed,
                abort,
                half_close_timeout,
            )
            .await
        }
        InitialOutcome::Done(outcome) => Ok(outcome),
    }
}

enum InitialOutcome {
    Continue,
    Done(RelayOutcome),
}

async fn forward_initial_client_hello(
    client_read: &mut OwnedReadHalf,
    upstream_write: &mut OwnedWriteHalf,
    fragment_size: usize,
    mut initial: Vec<u8>,
    download_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<InitialOutcome> {
    let mut hello_deadline: Option<tokio::time::Instant> = None;

    loop {
        if !initial.is_empty() {
            match fragment_client_hello_plan(&initial, fragment_size)? {
                Some(InitialPlan::Passthrough) => {
                    write_all_with_timeout(
                        upstream_write,
                        &initial,
                        download_closed,
                        abort,
                        half_close_timeout,
                    )
                    .await?;
                    return Ok(InitialOutcome::Continue);
                }
                Some(InitialPlan::Fragmented {
                    version,
                    hello,
                    trailing_record,
                    tail_offset,
                }) => {
                    // Emit each ClientHello fragment as its own TLS record
                    // using vectored I/O (zero per-record heap allocation).
                    for chunk in hello.chunks(fragment_size) {
                        let len = chunk.len() as u16;
                        let header = [
                            22u8,
                            version[0],
                            version[1],
                            (len >> 8) as u8,
                            (len & 0xff) as u8,
                        ];
                        write_vectored_pair(
                            upstream_write,
                            &header,
                            chunk,
                            download_closed,
                            abort,
                            half_close_timeout,
                        )
                        .await?;
                    }
                    if let Some((ct, ver, start, end)) = trailing_record {
                        let leftover = &initial[start..end];
                        let len = leftover.len() as u16;
                        let header = [ct, ver[0], ver[1], (len >> 8) as u8, (len & 0xff) as u8];
                        write_vectored_pair(
                            upstream_write,
                            &header,
                            leftover,
                            download_closed,
                            abort,
                            half_close_timeout,
                        )
                        .await?;
                    }
                    if tail_offset < initial.len() {
                        write_all_with_timeout(
                            upstream_write,
                            &initial[tail_offset..],
                            download_closed,
                            abort,
                            half_close_timeout,
                        )
                        .await?;
                    }
                    return Ok(InitialOutcome::Continue);
                }
                None => {
                    if hello_deadline.is_none() {
                        hello_deadline = Some(tokio::time::Instant::now() + CLIENT_HELLO_TIMEOUT);
                    }
                }
            }
        }

        if initial.len() > MAX_CLIENT_HELLO {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "TLS ClientHello exceeds 1 MiB",
            ));
        }

        // Wait for client bytes before borrowing any buffer.
        let wait_result = if let Some(deadline) = hello_deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "timed out waiting for complete TLS ClientHello",
                ));
            }
            match timeout(
                remaining,
                wait_socket_ready(
                    client_read.as_ref(),
                    true,
                    download_closed,
                    abort,
                    half_close_timeout,
                ),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => {
                    return Err(io::Error::new(
                        ErrorKind::TimedOut,
                        "timed out waiting for complete TLS ClientHello",
                    ));
                }
            }
        } else {
            wait_socket_ready(
                client_read.as_ref(),
                true,
                download_closed,
                abort,
                half_close_timeout,
            )
            .await?
        };

        match wait_result {
            WaitOutcome::Ready => {}
            WaitOutcome::HalfCloseTimedOut => {
                return Ok(InitialOutcome::Done(RelayOutcome::HalfCloseTimedOut));
            }
            WaitOutcome::Aborted => {
                return Ok(InitialOutcome::Done(RelayOutcome::Aborted));
            }
        }

        let mut stack_buf = [0u8; 4096];
        match client_read.try_read(&mut stack_buf) {
            Ok(0) => {
                if !initial.is_empty() {
                    write_all_with_timeout(
                        upstream_write,
                        &initial,
                        download_closed,
                        abort,
                        half_close_timeout,
                    )
                    .await?;
                }
                return Ok(InitialOutcome::Done(RelayOutcome::Eof));
            }
            Ok(bytes) => {
                initial.extend_from_slice(&stack_buf[..bytes]);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

async fn write_all_with_timeout(
    writer: &mut OwnedWriteHalf,
    mut data: &[u8],
    peer_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<()> {
    while !data.is_empty() {
        match writer.try_write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                match wait_socket_ready(
                    writer.as_ref(),
                    false,
                    peer_closed,
                    abort,
                    half_close_timeout,
                )
                .await?
                {
                    WaitOutcome::Ready => continue,
                    WaitOutcome::HalfCloseTimedOut | WaitOutcome::Aborted => {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "write timed out after half-close",
                        ));
                    }
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Writes `first` followed by `second` via `writev` (`try_write_vectored`),
/// handling partial writes without allocating a combined buffer.
async fn write_vectored_pair(
    writer: &mut OwnedWriteHalf,
    mut first: &[u8],
    mut second: &[u8],
    peer_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<()> {
    while !first.is_empty() || !second.is_empty() {
        let res = if first.is_empty() {
            writer.try_write(second)
        } else if second.is_empty() {
            writer.try_write(first)
        } else {
            let slices = [IoSlice::new(first), IoSlice::new(second)];
            writer.try_write_vectored(&slices)
        };
        match res {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write vectored TLS record",
                ));
            }
            Ok(mut written) => {
                if !first.is_empty() {
                    let take = written.min(first.len());
                    first = &first[take..];
                    written -= take;
                }
                if written > 0 {
                    second = &second[written..];
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                match wait_socket_ready(
                    writer.as_ref(),
                    false,
                    peer_closed,
                    abort,
                    half_close_timeout,
                )
                .await?
                {
                    WaitOutcome::Ready => continue,
                    WaitOutcome::HalfCloseTimedOut | WaitOutcome::Aborted => {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "vectored write timed out after half-close",
                        ));
                    }
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn relay_direction(
    src: &mut OwnedReadHalf,
    dst: &mut OwnedWriteHalf,
    peer_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<RelayOutcome> {
    #[cfg(target_os = "linux")]
    {
        match linux_splice::relay_splice(src, dst, peer_closed, abort, half_close_timeout).await {
            Ok(Some(outcome)) => return Ok(outcome),
            Ok(None) => {
                // `splice` unavailable or pool exhausted; seamlessly fall back
                // to the userspace buffer pool below.
            }
            Err(error) => return Err(error),
        }
    }
    relay_userspace(src, dst, peer_closed, abort, half_close_timeout).await
}

/// Steady-state userspace relay using a thread-local 64 KiB buffer pool.
/// Buffers are only held while actively pumping data and immediately returned
/// before suspending on `readable()`, keeping idle connections near 0 bytes.
async fn relay_userspace(
    src: &mut OwnedReadHalf,
    dst: &mut OwnedWriteHalf,
    peer_closed: &Signal,
    abort: &Signal,
    half_close_timeout: Duration,
) -> io::Result<RelayOutcome> {
    const MAX_SYNC_ITERS_BEFORE_YIELD: usize = 16;

    loop {
        match wait_socket_ready(src.as_ref(), true, peer_closed, abort, half_close_timeout).await? {
            WaitOutcome::Ready => {}
            WaitOutcome::HalfCloseTimedOut => return Ok(RelayOutcome::HalfCloseTimedOut),
            WaitOutcome::Aborted => return Ok(RelayOutcome::Aborted),
        }

        // Borrow a 64 KiB buffer only while data is actively flowing.
        let mut buf = PooledBuf::take();
        let mut sync_iters = 0usize;

        loop {
            let n = match src.try_read(buf.as_mut_slice()) {
                Ok(0) => return Ok(RelayOutcome::Eof),
                Ok(n) => n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    // Socket drained: drop `buf` (returning it to the
                    // thread-local pool) before awaiting `readable()`.
                    break;
                }
                Err(error) => return Err(error),
            };

            let mut written = 0usize;
            while written < n {
                match dst.try_write(&buf.as_slice()[written..n]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            ErrorKind::WriteZero,
                            "failed to write relayed bytes",
                        ));
                    }
                    Ok(k) => written += k,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        match wait_socket_ready(
                            dst.as_ref(),
                            false,
                            peer_closed,
                            abort,
                            half_close_timeout,
                        )
                        .await?
                        {
                            WaitOutcome::Ready => continue,
                            WaitOutcome::HalfCloseTimedOut => {
                                return Ok(RelayOutcome::HalfCloseTimedOut);
                            }
                            WaitOutcome::Aborted => return Ok(RelayOutcome::Aborted),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }

            sync_iters += 1;
            if sync_iters >= MAX_SYNC_ITERS_BEFORE_YIELD {
                // Periodically yield so a single saturated stream cannot starve
                // sibling tasks on the same worker thread.
                drop(buf);
                tokio::task::yield_now().await;
                break;
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_splice {
    use super::{RelayOutcome, Signal, WaitOutcome, wait_socket_ready};
    use std::io::{self, ErrorKind};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;
    use tokio::io::Interest;
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

    const SPLICE_CHUNK: usize = 256 * 1024;
    const MAX_POOLED_PIPES: usize = 64;
    const MAX_SYNC_ITERS_BEFORE_YIELD: usize = 16;

    struct Pipe {
        read: OwnedFd,
        write: OwnedFd,
        buffered: usize,
    }

    impl Pipe {
        fn new() -> io::Result<Self> {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: `fds` is a valid 2-element output array for `pipe2`.
            let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            // Best-effort pipe enlargement for high-BDP links; unprivileged
            // kernels clamp or reject above /proc/sys/fs/pipe-max-size.
            // SAFETY: `fds[1]` is a freshly created valid pipe fd.
            unsafe {
                libc::fcntl(fds[1], libc::F_SETPIPE_SZ, SPLICE_CHUNK as libc::c_int);
            }
            // SAFETY: both descriptors are exclusively owned by this `Pipe`.
            let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            Ok(Self {
                read,
                write,
                buffered: 0,
            })
        }
    }

    fn pipe_pool() -> &'static Mutex<Vec<Pipe>> {
        static POOL: OnceLock<Mutex<Vec<Pipe>>> = OnceLock::new();
        POOL.get_or_init(|| Mutex::new(Vec::new()))
    }

    struct PooledPipe(Option<Pipe>);

    impl PooledPipe {
        fn acquire() -> io::Result<Self> {
            if let Some(pipe) = pipe_pool()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .pop()
            {
                debug_assert_eq!(pipe.buffered, 0);
                return Ok(Self(Some(pipe)));
            }
            Ok(Self(Some(Pipe::new()?)))
        }

        fn as_mut(&mut self) -> &mut Pipe {
            self.0.as_mut().expect("pipe present")
        }
    }

    impl Drop for PooledPipe {
        fn drop(&mut self) {
            if let Some(pipe) = self.0.take() {
                // Only return strictly empty pipes to the pool; a pipe with
                // undrained bytes is closed on drop so data can never cross
                // between connections.
                if pipe.buffered == 0 {
                    let mut pool = pipe_pool().lock().unwrap_or_else(|p| p.into_inner());
                    if pool.len() < MAX_POOLED_PIPES {
                        pool.push(pipe);
                    }
                }
            }
        }
    }

    fn splice_once(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
        let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
        // SAFETY: valid open descriptors; null offsets required for sockets/pipes.
        let rc = unsafe {
            libc::splice(
                fd_in,
                std::ptr::null_mut(),
                fd_out,
                std::ptr::null_mut(),
                len,
                flags,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    /// Zero-copy socket-to-socket relay using `splice(2)`.
    ///
    /// Pipes are borrowed only while bytes are actively moving and returned
    /// immediately once drained before awaiting `readable()`, so idle tunnels
    /// hold 0 pipe FDs. Returns `Ok(None)` if `splice` is unsupported so the
    /// caller can fall back to userspace copying.
    pub(super) async fn relay_splice(
        src: &mut OwnedReadHalf,
        dst: &mut OwnedWriteHalf,
        peer_closed: &Signal,
        abort: &Signal,
        half_close_timeout: Duration,
    ) -> io::Result<Option<RelayOutcome>> {
        let src_stream = src.as_ref();
        let dst_stream = dst.as_ref();
        let src_fd = src_stream.as_raw_fd();
        let dst_fd = dst_stream.as_raw_fd();

        loop {
            match wait_socket_ready(src_stream, true, peer_closed, abort, half_close_timeout)
                .await?
            {
                WaitOutcome::Ready => {}
                WaitOutcome::HalfCloseTimedOut => {
                    return Ok(Some(RelayOutcome::HalfCloseTimedOut));
                }
                WaitOutcome::Aborted => return Ok(Some(RelayOutcome::Aborted)),
            }

            let mut pipe = match PooledPipe::acquire() {
                Ok(p) => p,
                Err(_) => return Ok(None),
            };
            let mut sync_iters = 0usize;

            loop {
                let pipe_w = pipe.as_mut().write.as_raw_fd();
                let read_res =
                    src_stream.try_io(Interest::READABLE, || splice_once(src_fd, pipe_w, SPLICE_CHUNK));
                let n = match read_res {
                    Ok(0) => return Ok(Some(RelayOutcome::Eof)),
                    Ok(n) => n,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => {
                        // Pipe is empty (`buffered == 0`); dropping `pipe`
                        // returns it to the pool while awaiting `readable()`.
                        break;
                    }
                    Err(error)
                        if matches!(error.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) =>
                    {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                };
                pipe.as_mut().buffered = n;

                let pipe_r = pipe.as_mut().read.as_raw_fd();
                while pipe.as_mut().buffered > 0 {
                    let rem = pipe.as_mut().buffered;
                    let write_res =
                        dst_stream.try_io(Interest::WRITABLE, || splice_once(pipe_r, dst_fd, rem));
                    match write_res {
                        Ok(0) => {
                            return Err(io::Error::new(
                                ErrorKind::WriteZero,
                                "splice wrote 0 bytes",
                            ));
                        }
                        Ok(written) => pipe.as_mut().buffered -= written,
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            match wait_socket_ready(
                                dst_stream,
                                false,
                                peer_closed,
                                abort,
                                half_close_timeout,
                            )
                            .await?
                            {
                                WaitOutcome::Ready => continue,
                                WaitOutcome::HalfCloseTimedOut => {
                                    return Ok(Some(RelayOutcome::HalfCloseTimedOut));
                                }
                                WaitOutcome::Aborted => return Ok(Some(RelayOutcome::Aborted)),
                            }
                        }
                        Err(error) => return Err(error),
                    }
                }

                sync_iters += 1;
                if sync_iters >= MAX_SYNC_ITERS_BEFORE_YIELD {
                    drop(pipe);
                    tokio::task::yield_now().await;
                    break;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TLS ClientHello parser & zero-allocation fragmentation planner.

enum InitialPlan<'a> {
    Passthrough,
    Fragmented {
        version: [u8; 2],
        hello: Cow<'a, [u8]>,
        /// Optional leftover handshake bytes in the same TLS record that
        /// completed the ClientHello: `(content_type, version, start, end)`.
        trailing_record: Option<(u8, [u8; 2], usize, usize)>,
        /// Byte offset in `input` of any bytes following the completing record.
        tail_offset: usize,
    },
}

/// Inspects buffered initial client bytes.
///
/// - Returns `Ok(Some(Passthrough))` immediately as soon as the prefix cannot
///   be a TLS Handshake ClientHello (even on a 1-byte non-TLS prefix).
/// - Returns `Ok(None)` when the prefix looks like a TLS ClientHello that has
///   not yet arrived in full.
/// - Returns `Ok(Some(Fragmented { .. }))` once the first complete ClientHello
///   has arrived. In the common single-record case, `hello` borrows directly
///   from `input` with zero heap allocation.
fn fragment_client_hello_plan<'a>(
    input: &'a [u8],
    fragment_size: usize,
) -> io::Result<Option<InitialPlan<'a>>> {
    if fragment_size == 0 || fragment_size > TLS_MAX_FRAGMENT {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "invalid TLS fragment size",
        ));
    }
    if input.is_empty() {
        return Ok(None);
    }
    // Fail fast on non-TLS traffic so short protocols (e.g. 4-byte "PING") are
    // never stalled waiting for a 5-byte TLS record header.
    if input[0] != 22 {
        return Ok(Some(InitialPlan::Passthrough));
    }
    if input.len() >= 2 && input[1] != 3 {
        return Ok(Some(InitialPlan::Passthrough));
    }
    if input.len() >= 3 && input[2] > 4 {
        return Ok(Some(InitialPlan::Passthrough));
    }
    if input.len() < TLS_RECORD_HEADER {
        return Ok(None);
    }
    let first_length = u16::from_be_bytes([input[3], input[4]]) as usize;
    if first_length > TLS_MAX_FRAGMENT {
        return Ok(Some(InitialPlan::Passthrough));
    }

    // Fast path: single record containing the complete ClientHello (99.9% of
    // TLS connections) — zero heap allocation.
    let first_end = TLS_RECORD_HEADER + first_length;
    if first_end <= input.len() && first_length >= 4 {
        let payload = &input[TLS_RECORD_HEADER..first_end];
        if payload[0] != 1 {
            return Ok(Some(InitialPlan::Passthrough));
        }
        let handshake_length =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | payload[3] as usize;
        let total = 4usize.checked_add(handshake_length).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidData, "TLS handshake length overflow")
        })?;
        if total > MAX_CLIENT_HELLO {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "TLS ClientHello exceeds 1 MiB",
            ));
        }
        if payload.len() >= total {
            let version = [input[1], input[2]];
            let trailing_record = if payload.len() > total {
                Some((22u8, version, TLS_RECORD_HEADER + total, first_end))
            } else {
                None
            };
            return Ok(Some(InitialPlan::Fragmented {
                version,
                hello: Cow::Borrowed(&payload[..total]),
                trailing_record,
                tail_offset: first_end,
            }));
        }
    }

    // Multi-record ClientHello path.
    let mut offset = 0usize;
    let mut hello = Vec::new();
    let mut hello_version = None;
    let mut hello_total = None;

    while offset < input.len() {
        if input.len() - offset < TLS_RECORD_HEADER {
            return Ok(None);
        }
        let content_type = input[offset];
        let version = [input[offset + 1], input[offset + 2]];
        let length = u16::from_be_bytes([input[offset + 3], input[offset + 4]]) as usize;
        if length > TLS_MAX_FRAGMENT {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "TLS record is larger than 16384 bytes",
            ));
        }
        let record_end = offset
            .checked_add(TLS_RECORD_HEADER + length)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "TLS record length overflow"))?;
        if record_end > input.len() {
            return Ok(None);
        }
        let payload_start = offset + TLS_RECORD_HEADER;
        let payload = &input[payload_start..record_end];
        offset = record_end;

        if content_type != 22 {
            // Interleaved non-handshake record before ClientHello finishes is
            // unexpected; fall back to passthrough without altering framing.
            return Ok(Some(InitialPlan::Passthrough));
        }
        if hello_version.is_none() && !payload.is_empty() {
            hello_version = Some(version);
        }
        let prev_len = hello.len();
        hello.extend_from_slice(payload);
        if hello.len() >= 4 {
            if hello[0] != 1 {
                return Ok(Some(InitialPlan::Passthrough));
            }
            let total = match hello_total {
                Some(total) => total,
                None => {
                    let handshake_length = ((hello[1] as usize) << 16)
                        | ((hello[2] as usize) << 8)
                        | hello[3] as usize;
                    let total = 4usize.checked_add(handshake_length).ok_or_else(|| {
                        io::Error::new(ErrorKind::InvalidData, "TLS handshake length overflow")
                    })?;
                    if total > MAX_CLIENT_HELLO {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "TLS ClientHello exceeds 1 MiB",
                        ));
                    }
                    hello_total = Some(total);
                    total
                }
            };
            if hello.len() >= total {
                let consumed_in_last = total - prev_len;
                let trailing_record = if consumed_in_last < payload.len() {
                    Some((
                        content_type,
                        version,
                        payload_start + consumed_in_last,
                        record_end,
                    ))
                } else {
                    None
                };
                hello.truncate(total);
                return Ok(Some(InitialPlan::Fragmented {
                    version: hello_version.unwrap_or([3, 1]),
                    hello: Cow::Owned(hello),
                    trailing_record,
                    tail_offset: offset,
                }));
            }
        }
    }

    Ok(None)
}

#[cfg(test)]
fn append_record(output: &mut Vec<u8>, content_type: u8, version: [u8; 2], payload: &[u8]) {
    output.push(content_type);
    output.extend_from_slice(&version);
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
}

#[cfg(test)]
fn fragment_client_hello(input: &[u8], fragment_size: usize) -> io::Result<Option<Vec<u8>>> {
    match fragment_client_hello_plan(input, fragment_size)? {
        None => Ok(None),
        Some(InitialPlan::Passthrough) => Ok(Some(input.to_vec())),
        Some(InitialPlan::Fragmented {
            version,
            hello,
            trailing_record,
            tail_offset,
        }) => {
            let mut output = Vec::with_capacity(input.len() + hello.len());
            for chunk in hello.chunks(fragment_size) {
                append_record(&mut output, 22, version, chunk);
            }
            if let Some((ct, ver, start, end)) = trailing_record {
                append_record(&mut output, ct, ver, &input[start..end]);
            }
            output.extend_from_slice(&input[tail_offset..]);
            Ok(Some(output))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        append_record(&mut result, 22, [3, 1], payload);
        result
    }

    #[test]
    fn waits_for_complete_record_and_client_hello() {
        let hello = [1, 0, 0, 3, 0xaa, 0xbb, 0xcc];
        let input = record(&hello);
        assert!(fragment_client_hello(&input[..6], 2).unwrap().is_none());
        assert!(fragment_client_hello(&input, 2).unwrap().is_some());
    }

    #[test]
    fn fragments_only_client_hello_and_preserves_following_records() {
        let hello = [1, 0, 0, 7, 1, 2, 3, 4, 5, 6, 7];
        let second = {
            let mut value = Vec::new();
            append_record(&mut value, 20, [3, 3], &[9, 8]);
            value
        };
        let mut input = record(&hello);
        input.extend_from_slice(&second);
        let output = fragment_client_hello(&input, 3).unwrap().unwrap();

        let mut offset = 0;
        let expected = [[1, 0, 0], [7, 1, 2], [3, 4, 5], [6, 7, 0]];
        for (index, expected_chunk) in expected.iter().enumerate() {
            let length = if index == 3 { 2 } else { 3 };
            assert_eq!(&output[offset..offset + 5], &[22, 3, 1, 0, length as u8]);
            assert_eq!(
                &output[offset + 5..offset + 5 + length],
                &expected_chunk[..length]
            );
            offset += 5 + length;
        }
        assert_eq!(&output[offset..], &second);
    }

    #[test]
    fn fragments_multi_record_client_hello_and_preserves_trailing_bytes() {
        let mut input = record(&[1, 0, 0, 5, 0x11, 0x22]);
        let mut second = Vec::new();
        append_record(&mut second, 22, [3, 1], &[0x33, 0x44, 0x55, 0x99]);
        input.extend_from_slice(&second);

        let output = fragment_client_hello(&input, 4).unwrap().unwrap();
        // ClientHello is 9 bytes -> 4 + 4 + 1 bytes across 3 TLS records,
        // followed by a 1-byte leftover record [0x99].
        let mut expected = Vec::new();
        append_record(&mut expected, 22, [3, 1], &[1, 0, 0, 5]);
        append_record(&mut expected, 22, [3, 1], &[0x11, 0x22, 0x33, 0x44]);
        append_record(&mut expected, 22, [3, 1], &[0x55]);
        append_record(&mut expected, 22, [3, 1], &[0x99]);
        assert_eq!(output, expected);
    }

    #[test]
    fn leaves_non_client_hello_and_non_tls_traffic_unchanged() {
        let mut input = Vec::new();
        append_record(&mut input, 22, [3, 1], &[2, 0, 0, 0]);
        assert_eq!(fragment_client_hello(&input, 10).unwrap().unwrap(), input);
        assert_eq!(
            fragment_client_hello(b"GET / HTTP/1.1\r\n", 10)
                .unwrap()
                .unwrap(),
            b"GET / HTTP/1.1\r\n"
        );
        // Even a 1-byte or 4-byte non-TLS message passes through immediately.
        assert_eq!(fragment_client_hello(b"PING", 10).unwrap().unwrap(), b"PING");
        assert_eq!(fragment_client_hello(b"A", 10).unwrap().unwrap(), b"A");
    }

    #[test]
    fn non_handshake_tls_record_passes_through_without_waiting() {
        let partial_app_data = [23, 3, 3, 0, 100, 1, 2];
        assert_eq!(
            fragment_client_hello(&partial_app_data, 10)
                .unwrap()
                .unwrap(),
            partial_app_data
        );
    }

    #[test]
    fn order_targets_deprioritizes_failed_ips_and_interleaves_families() {
        let bad_v4: SocketAddr = "198.51.100.1:443".parse().unwrap();
        let good_v4: SocketAddr = "198.51.100.2:443".parse().unwrap();
        let good_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        mark_ip_failed(bad_v4.ip());

        let ordered = order_targets(&[bad_v4, good_v4, good_v6]);
        assert_eq!(ordered, vec![good_v4, good_v6, bad_v4]);
        clear_ip_failed(bad_v4.ip());
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn server_speaks_first_protocol_does_not_deadlock() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            let (mut conn, _) = upstream_listener.accept().await.unwrap();
            conn.write_all(b"SSH-2.0-TestBanner\r\n").await.unwrap();
            let mut reply = [0u8; 4];
            conn.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"PING");
            conn.write_all(b"PONG").await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_handle = tokio::spawn(async move {
            let (client, _) = proxy_listener.accept().await.unwrap();
            let options = Options {
                listen: proxy_addr,
                fragment_size: 100,
                system_dns: true,
            };
            handle_client(client, &options).await.unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        let IpAddr::V4(ip) = upstream_addr.ip() else {
            unreachable!()
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip.octets());
        req.extend_from_slice(&upstream_addr.port().to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00);

        let mut banner = [0u8; 20];
        timeout(Duration::from_secs(3), client.read_exact(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&banner, b"SSH-2.0-TestBanner\r\n");

        client.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        timeout(Duration::from_secs(3), client.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"PONG");
        drop(client);

        server_handle.await.unwrap();
        proxy_handle.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_reports_correct_error_codes() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_handle = tokio::spawn(async move {
            for _ in 0..2 {
                let (client, _) = proxy_listener.accept().await.unwrap();
                let options = Options {
                    listen: proxy_addr,
                    fragment_size: 100,
                    system_dns: true,
                };
                let _ = handle_client(client, &options).await;
            }
        });

        // 1. Unsupported command (BIND = 0x02) -> 0x07
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut r = [0u8; 2];
        c1.read_exact(&mut r).await.unwrap();
        c1.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut fail = [0u8; 10];
        c1.read_exact(&mut fail).await.unwrap();
        assert_eq!(fail[1], 0x07);
        drop(c1);

        // 2. Unsupported ATYP (0x09) -> 0x08
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        c2.read_exact(&mut r).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00, 0x09]).await.unwrap();
        c2.read_exact(&mut fail).await.unwrap();
        assert_eq!(fail[1], 0x08);
        drop(c2);

        proxy_handle.await.unwrap();
    }

    #[tokio::test]
    async fn happy_eyeballs_fails_over_immediately_from_refused_port() {
        // Reserve a closed port and a live port on loopback.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live_listener.accept().await.unwrap() });

        let start = Instant::now();
        let stream = connect_any(&[dead_addr, live_addr]).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        assert!(start.elapsed() < Duration::from_secs(1));
        accept_task.await.unwrap();
        clear_ip_failed(dead_addr.ip());
    }

    #[tokio::test]
    async fn half_close_reclaims_stalled_upstream_after_idle_timeout() {
        let (mut client_peer, proxy_client) = tcp_pair().await;
        let (proxy_upstream, mut upstream_peer) = tcp_pair().await;
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let upstream_handle = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let n = upstream_peer.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"HELLO");
            assert_eq!(upstream_peer.read(&mut buf).await.unwrap(), 0);
            // Intentionally keep upstream open and silent after half-close.
            let _ = release_rx.await;
        });

        let relay_start = Instant::now();
        let relay_handle = tokio::spawn(async move {
            relay_with_fragmented_client_hello_with_timeout(
                proxy_client,
                proxy_upstream,
                100,
                Vec::new(),
                Duration::from_millis(150),
            )
            .await
        });

        client_peer.write_all(b"HELLO").await.unwrap();
        drop(client_peer);

        let result = relay_handle.await.unwrap();
        let elapsed = relay_start.elapsed();
        assert!(result.is_ok(), "expected clean timeout reclamation: {result:?}");
        assert!(
            elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(2),
            "relay should reclaim shortly after half-close timeout, took {elapsed:?}"
        );

        let _ = release_tx.send(());
        upstream_handle.await.unwrap();
    }

    #[tokio::test]
    async fn half_close_keeps_streaming_while_upstream_sends_data() {
        let (mut client_peer, proxy_client) = tcp_pair().await;
        let (proxy_upstream, mut upstream_peer) = tcp_pair().await;

        let upstream_handle = tokio::spawn(async move {
            let mut req = [0u8; 3];
            upstream_peer.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET");
            assert_eq!(upstream_peer.read(&mut req).await.unwrap(), 0);

            // Stream 5 chunks spaced 60ms apart (total 300ms > 150ms idle timeout).
            for _ in 0..5 {
                sleep(Duration::from_millis(60)).await;
                upstream_peer.write_all(b"chunk").await.unwrap();
            }
        });

        let relay_handle = tokio::spawn(async move {
            relay_with_fragmented_client_hello_with_timeout(
                proxy_client,
                proxy_upstream,
                100,
                Vec::new(),
                Duration::from_millis(150),
            )
            .await
        });

        client_peer.write_all(b"GET").await.unwrap();
        client_peer.shutdown().await.unwrap();

        let mut response = Vec::new();
        client_peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"chunkchunkchunkchunkchunk");

        relay_handle.await.unwrap().unwrap();
        upstream_handle.await.unwrap();
    }

    #[tokio::test]
    async fn half_close_reclaims_stalled_client_after_upstream_closes() {
        let (mut client_peer, proxy_client) = tcp_pair().await;
        let (proxy_upstream, mut upstream_peer) = tcp_pair().await;
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();

        let client_handle = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let n = client_peer.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"BYE");
            assert_eq!(client_peer.read(&mut buf).await.unwrap(), 0);
            // Keep client socket open and silent after upstream closed.
            let _ = release_rx.await;
        });

        let relay_start = Instant::now();
        let relay_handle = tokio::spawn(async move {
            relay_with_fragmented_client_hello_with_timeout(
                proxy_client,
                proxy_upstream,
                100,
                Vec::new(),
                Duration::from_millis(150),
            )
            .await
        });

        upstream_peer.write_all(b"BYE").await.unwrap();
        drop(upstream_peer);

        let result = relay_handle.await.unwrap();
        let elapsed = relay_start.elapsed();
        assert!(result.is_ok(), "expected clean timeout reclamation: {result:?}");
        assert!(
            elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(2),
            "relay should reclaim shortly after half-close timeout, took {elapsed:?}"
        );

        let _ = release_tx.send(());
        client_handle.await.unwrap();
    }
}
