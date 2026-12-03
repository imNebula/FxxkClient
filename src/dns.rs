use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const DOT_PORT: u16 = 853;
const DOH_PORT: u16 = 443;
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Read timeout used on a pooled (reused) TLS connection. A server that
/// silently dropped an idle connection must not cost the full DNS_TIMEOUT.
const REUSED_READ_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_DNS_PACKET: usize = 4096;
const MAX_DOH_HEADER: usize = 16 * 1024;
const MAX_DOH_BODY: usize = 64 * 1024;

// Cache policy. TTLs from the answer are clamped to [MIN, MAX]; negative
// answers (NXDOMAIN / no address) are cached for NEGATIVE_TTL.
const CACHE_MIN_TTL: u64 = 60;
const CACHE_MAX_TTL: u64 = 3600;
const NEGATIVE_TTL: u64 = 30;
const CACHE_MAX_ENTRIES: usize = 4096;
// A pooled TLS connection older than this (idle) is discarded rather than
// reused; public resolvers close idle sessions after a few seconds.
const POOL_MAX_IDLE: Duration = Duration::from_secs(10);
const POOL_MAX_PER_SERVER: usize = 4;
// After a transport failure a server is moved to the end of the try order
// for this long, so a blocked port 853 costs the timeout once, not per lookup.
const SERVER_PENALTY_MS: u64 = 60_000;

// All resolver addresses are numeric on purpose: bootstrap never calls the
// system resolver. The TLS/HTTP hostname is still sent as SNI and used for
// certificate validation.
const DOT_SERVERS: &[(&str, &str)] = &[
    ("1.1.1.1", "cloudflare-dns.com"),
    ("1.0.0.1", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google"),
    ("8.8.4.4", "dns.google"),
];
const DOH_SERVERS: &[(&str, &str, &str)] = &[
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
    ("8.8.8.8", "dns.google", "/dns-query"),
];
const SERVER_COUNT: usize = DOT_SERVERS.len() + DOH_SERVERS.len();

const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;

static USE_SYSTEM_DNS: AtomicBool = AtomicBool::new(false);

/// Switch to the operating-system resolver (getaddrinfo) instead of
/// encrypted DNS. Called once before starting the proxy loop.
pub fn use_system_dns(enabled: bool) {
    USE_SYSTEM_DNS.store(enabled, Ordering::Relaxed);
}

#[derive(Debug, Clone, Copy)]
pub struct Resolver;

/// A finished lookup that can be shared between the cache and every caller
/// waiting on the same in-flight query.
type Lookup = Result<Arc<Vec<IpAddr>>, (ErrorKind, String)>;

struct CacheEntry {
    result: Lookup,
    expires: Instant,
}

#[derive(Default)]
struct Pending {
    done: Mutex<Option<Lookup>>,
    ready: Condvar,
}

#[derive(Default)]
struct State {
    cache: HashMap<String, CacheEntry>,
    inflight: HashMap<String, Arc<Pending>>,
}

fn state() -> &'static Mutex<State> {
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(State::default()))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Ensures an in-flight single-flight entry is always removed and all waiters
/// are woken even if the lookup thread unwinds due to a panic.
struct InflightGuard<'a> {
    key: &'a str,
    pending: Arc<Pending>,
    finished: bool,
}

impl<'a> InflightGuard<'a> {
    fn finish(mut self, result: Lookup, ttl: Option<u64>) -> Lookup {
        self.finished = true;
        {
            let mut guard = lock(state());
            guard.inflight.remove(self.key);
            if let Some(ttl) = ttl {
                insert_cache(
                    &mut guard.cache,
                    self.key,
                    result.clone(),
                    Instant::now() + Duration::from_secs(ttl),
                    Instant::now(),
                );
            }
        }
        *lock(&self.pending.done) = Some(result.clone());
        self.pending.ready.notify_all();
        result
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        {
            let mut guard = lock(state());
            guard.inflight.remove(self.key);
        }
        let fallback = Err((ErrorKind::Other, "DNS lookup panicked".to_owned()));
        *lock(&self.pending.done) = Some(fallback);
        self.pending.ready.notify_all();
    }
}

fn insert_cache(
    cache: &mut HashMap<String, CacheEntry>,
    key: &str,
    result: Lookup,
    expires: Instant,
    now: Instant,
) {
    if cache.len() >= CACHE_MAX_ENTRIES && !cache.contains_key(key) {
        cache.retain(|_, entry| entry.expires > now);
        if cache.len() >= CACHE_MAX_ENTRIES {
            // Evict roughly the oldest-expiring 25% instead of clearing the
            // entire cache and triggering a stampede.
            let mut expiries: Vec<Instant> = cache.values().map(|entry| entry.expires).collect();
            let evict_count = (expiries.len() / 4).max(1);
            let (_, cutoff, _) = expiries.select_nth_unstable(evict_count - 1);
            let cutoff = *cutoff;
            cache.retain(|_, entry| entry.expires > cutoff);
            if cache.len() >= CACHE_MAX_ENTRIES {
                let target = CACHE_MAX_ENTRIES.saturating_sub(evict_count);
                let keys_to_remove: Vec<String> = cache
                    .keys()
                    .take(cache.len().saturating_sub(target))
                    .cloned()
                    .collect();
                for k in keys_to_remove {
                    cache.remove(&k);
                }
            }
        }
    }
    cache.insert(key.to_owned(), CacheEntry { result, expires });
}

impl Resolver {
    pub fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        // Some SOCKS clients send a literal IP as a domain name.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if USE_SYSTEM_DNS.load(Ordering::Relaxed) {
            return (host, port).to_socket_addrs().map(|a| a.collect());
        }
        let key = normalize_host(host);
        let lookup = cached_or_coalesced(&key);
        match lookup {
            Ok(addresses) => Ok(addresses
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect()),
            Err((kind, message)) => Err(io::Error::new(kind, message)),
        }
    }
}

fn normalize_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

fn cached_or_coalesced(key: &str) -> Lookup {
    let pending = {
        let mut guard = lock(state());
        let now = Instant::now();
        if let Some(entry) = guard.cache.get(key) {
            if entry.expires > now {
                return entry.result.clone();
            }
        }
        if let Some(pending) = guard.inflight.get(key) {
            // Someone is already resolving this name: wait for its answer
            // instead of opening another encrypted DNS connection.
            let pending = Arc::clone(pending);
            drop(guard);
            let mut done = lock(&pending.done);
            while done.is_none() {
                done = pending
                    .ready
                    .wait(done)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            return done.clone().expect("checked above");
        }
        let pending = Arc::new(Pending::default());
        guard.inflight.insert(key.to_owned(), Arc::clone(&pending));
        pending
    };

    let guard = InflightGuard {
        key,
        pending,
        finished: false,
    };

    let (result, ttl) = match lookup_uncached(key) {
        Ok((addresses, ttl)) => (Ok(Arc::new(addresses)), Some(ttl)),
        Err(LookupError::Negative(message)) => {
            (Err((ErrorKind::NotFound, message)), Some(NEGATIVE_TTL))
        }
        // Transport failures are not cached; coalescing still applies.
        Err(LookupError::Transport(message)) => (Err((ErrorKind::Other, message)), None),
    };

    guard.finish(result, ttl)
}

enum LookupError {
    /// Authoritative "does not exist / no address": cacheable, no failover.
    Negative(String),
    /// Every resolver failed to answer: not cached.
    Transport(String),
}

fn lookup_uncached(host: &str) -> Result<(Vec<IpAddr>, u64), LookupError> {
    let mut errors = Vec::new();
    // Prefer IPv4 because it avoids an unnecessary second encrypted DNS
    // transaction on networks where IPv6 is unavailable. AAAA is used
    // when A has no usable answer.
    let mut transport_failed = false;
    for query_type in [1u16, 28u16] {
        let query = build_query(host, query_type)
            .map_err(|error| LookupError::Negative(error.to_string()))?;
        match exchange(&query) {
            Ok(packet) => match parse_answer(&packet) {
                Ok(answer) if answer.rcode == RCODE_NXDOMAIN => {
                    // NXDOMAIN applies to every record type: stop here.
                    return Err(LookupError::Negative(format!(
                        "encrypted DNS: {host} does not exist (NXDOMAIN)"
                    )));
                }
                Ok(answer) if !answer.addresses.is_empty() => {
                    let ttl = u64::from(answer.min_ttl).clamp(CACHE_MIN_TTL, CACHE_MAX_TTL);
                    return Ok((answer.addresses, ttl));
                }
                Ok(_) => errors.push(format!("DNS type {query_type} returned no address")),
                Err(error) => {
                    transport_failed = true;
                    errors.push(error.to_string());
                }
            },
            Err(error) => {
                // All upstream servers already failed for this query; do not
                // waste another full timeout cycle retrying AAAA.
                return Err(LookupError::Transport(format!(
                    "encrypted DNS failed for {host}: {error}"
                )));
            }
        }
    }
    let message = format!(
        "encrypted DNS returned no address for {host}: {}",
        errors.join("; ")
    );
    if transport_failed {
        Err(LookupError::Transport(message))
    } else {
        Err(LookupError::Negative(message))
    }
}

// ---------------------------------------------------------------------------
// Server selection: remember the last server that answered and push servers
// that just failed to the back of the list for SERVER_PENALTY_MS.

static LAST_GOOD: AtomicUsize = AtomicUsize::new(0);
static FAIL_UNTIL: [AtomicU64; SERVER_COUNT] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static QUERY_ID: AtomicU16 = AtomicU16::new(0x4f91);

fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

fn server_order() -> [usize; SERVER_COUNT] {
    server_order_at(now_ms(), LAST_GOOD.load(Ordering::Relaxed))
}

fn server_order_at(now: u64, last_good: usize) -> [usize; SERVER_COUNT] {
    let first = last_good % SERVER_COUNT;
    let mut order = [0usize; SERVER_COUNT];
    let mut head = 0;
    let mut penalized = [0usize; SERVER_COUNT];
    let mut penalized_len = 0;

    for offset in 0..SERVER_COUNT {
        let index = (first + offset) % SERVER_COUNT;
        if FAIL_UNTIL[index].load(Ordering::Relaxed) <= now {
            order[head] = index;
            head += 1;
        } else {
            penalized[penalized_len] = index;
            penalized_len += 1;
        }
    }
    order[head..head + penalized_len].copy_from_slice(&penalized[..penalized_len]);
    order
}

fn exchange(template: &[u8]) -> io::Result<Vec<u8>> {
    let mut query = template.to_vec();
    let id = QUERY_ID.fetch_add(0x9e37, Ordering::Relaxed);
    query[..2].copy_from_slice(&id.to_be_bytes());

    let mut errors = Vec::new();
    for index in server_order() {
        let (label, result) = if index < DOT_SERVERS.len() {
            let (ip, server_name) = DOT_SERVERS[index];
            (
                format!("DoT {ip}"),
                query_dot(index, ip, server_name, &query),
            )
        } else {
            let (ip, server_name, path) = DOH_SERVERS[index - DOT_SERVERS.len()];
            (
                format!("DoH {ip}"),
                query_doh(index, ip, server_name, path, &query),
            )
        };
        match result {
            Ok(response) if valid_dns_response(&response, id) => {
                LAST_GOOD.store(index, Ordering::Relaxed);
                FAIL_UNTIL[index].store(0, Ordering::Relaxed);
                return Ok(response);
            }
            Ok(response) => {
                // SERVFAIL / REFUSED / mismatched id: try the next server,
                // but the transport itself works, so no penalty.
                errors.push(format!(
                    "{label}: invalid DNS response ({})",
                    response_summary(&response)
                ))
            }
            Err(error) => {
                FAIL_UNTIL[index].store(now_ms() + SERVER_PENALTY_MS, Ordering::Relaxed);
                errors.push(format!("{label}: {error}"))
            }
        }
    }
    Err(io::Error::other(format!(
        "encrypted DNS failed: {}",
        errors.join("; ")
    )))
}

// ---------------------------------------------------------------------------
// Unified TLS connection pool for DoT (RFC 7858) and HTTP/1.1 Keep-Alive DoH.

type TlsStream = StreamOwned<ClientConnection, TcpStream>;
type TlsPool = Vec<Vec<(TlsStream, Instant)>>;

fn pool() -> &'static Mutex<TlsPool> {
    static POOL: OnceLock<Mutex<TlsPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new((0..SERVER_COUNT).map(|_| Vec::new()).collect()))
}

fn pool_take(index: usize) -> Option<TlsStream> {
    let mut guard = lock(pool());
    let idle = &mut guard[index];
    while let Some((stream, since)) = idle.pop() {
        if since.elapsed() < POOL_MAX_IDLE {
            return Some(stream);
        }
    }
    None
}

fn pool_put(index: usize, stream: TlsStream) {
    let mut guard = lock(pool());
    let idle = &mut guard[index];
    idle.retain(|(_, since)| since.elapsed() < POOL_MAX_IDLE);
    if idle.len() < POOL_MAX_PER_SERVER {
        idle.push((stream, Instant::now()));
    }
}

fn query_dot(index: usize, ip: &str, server_name: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    if let Some(mut tls) = pool_take(index) {
        if tls.sock.set_read_timeout(Some(REUSED_READ_TIMEOUT)).is_ok() {
            if let Ok(response) = dot_exchange(&mut tls, query) {
                if tls.sock.set_read_timeout(Some(DNS_TIMEOUT)).is_ok() {
                    pool_put(index, tls);
                }
                return Ok(response);
            }
        }
        // The server closed the idle session; fall through to a new one.
    }
    let mut tls = tls_connect(ip, DOT_PORT, server_name)?;
    let response = dot_exchange(&mut tls, query)?;
    pool_put(index, tls);
    Ok(response)
}

fn tls_connect(ip: &str, port: u16, server_name: &str) -> io::Result<TlsStream> {
    let stream = connect_ip(ip, port)?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid DNS TLS server name"))?;
    let connection = ClientConnection::new(tls_config(), name)
        .map_err(|error| io::Error::other(format!("DNS TLS setup: {error}")))?;
    let mut tls = StreamOwned::new(connection, stream);
    complete_tls_handshake(&mut tls)?;
    Ok(tls)
}

fn complete_tls_handshake(tls: &mut TlsStream) -> io::Result<()> {
    while tls.conn.is_handshaking() {
        match tls.conn.complete_io(&mut tls.sock) {
            Ok((0, 0)) => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "DNS TLS handshake closed",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn dot_exchange(tls: &mut TlsStream, query: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(query.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "DNS query is too large"))?;
    let mut request = Vec::with_capacity(2 + query.len());
    request.extend_from_slice(&length.to_be_bytes());
    request.extend_from_slice(query);
    write_all_interrupt_safe(tls, &request)?;
    flush_interrupt_safe(tls)?;

    let mut response_length = [0u8; 2];
    read_exact_interrupt_safe(tls, &mut response_length)?;
    let length = u16::from_be_bytes(response_length) as usize;
    if !(12..=MAX_DNS_PACKET).contains(&length) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid DoT DNS response length",
        ));
    }
    let mut response = vec![0u8; length];
    read_exact_interrupt_safe(tls, &mut response)?;
    Ok(response)
}

fn build_query(host: &str, query_type: u16) -> io::Result<Vec<u8>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS name"));
    }
    let mut query = Vec::with_capacity(12 + host.len() + 6);
    // Placeholder transaction ID; `exchange` overwrites bytes 0..2 with a
    // unique per-request ID before sending.
    query.extend_from_slice(&[0x4f, 0x91, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || !label.bytes().all(is_dns_label_byte) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid DNS name"));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&[0, 1]); // IN
    Ok(query)
}

fn is_dns_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

fn tls_config() -> Arc<ClientConfig> {
    // Built once: avoids re-parsing the root store per lookup and lets
    // rustls resume TLS sessions (its default in-memory session cache lives
    // in the shared config).
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

fn connect_ip(ip: &str, port: u16) -> io::Result<TcpStream> {
    let address: IpAddr = ip
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "resolver address is not an IP"))?;
    let stream = TcpStream::connect_timeout(&SocketAddr::new(address, port), DNS_TIMEOUT)?;
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(DNS_TIMEOUT))?;
    stream.set_write_timeout(Some(DNS_TIMEOUT))?;
    Ok(stream)
}

/// Write all bytes to a blocking stream. Only retries on `EINTR`;
/// `WouldBlock`/`TimedOut` from `SO_SNDTIMEO` are returned immediately.
fn write_all_interrupt_safe<W: Write>(writer: &mut W, data: &[u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < data.len() {
        match writer.write(&data[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "DNS connection closed while writing",
                ));
            }
            Ok(bytes) => offset += bytes,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn flush_interrupt_safe<W: Write>(writer: &mut W) -> io::Result<()> {
    loop {
        match writer.flush() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn read_interrupt_safe<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn read_exact_interrupt_safe<R: Read>(reader: &mut R, mut output: &mut [u8]) -> io::Result<()> {
    while !output.is_empty() {
        match read_interrupt_safe(reader, output)? {
            0 => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "DNS connection closed",
                ));
            }
            bytes => output = &mut output[bytes..],
        }
    }
    Ok(())
}

fn query_doh(
    index: usize,
    ip: &str,
    server_name: &str,
    path: &str,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let mut request = Vec::with_capacity(256 + query.len());
    request.extend_from_slice(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {server_name}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            query.len()
        )
        .as_bytes(),
    );
    request.extend_from_slice(query);

    if let Some(mut tls) = pool_take(index) {
        if tls.sock.set_read_timeout(Some(REUSED_READ_TIMEOUT)).is_ok() {
            if let Ok((response, reusable)) = doh_exchange(&mut tls, &request) {
                if reusable && tls.sock.set_read_timeout(Some(DNS_TIMEOUT)).is_ok() {
                    pool_put(index, tls);
                }
                return Ok(response);
            }
        }
    }

    let mut tls = tls_connect(ip, DOH_PORT, server_name)?;
    let (response, reusable) = doh_exchange(&mut tls, &request)?;
    if reusable {
        pool_put(index, tls);
    }
    Ok(response)
}

fn doh_exchange(tls: &mut TlsStream, request: &[u8]) -> io::Result<(Vec<u8>, bool)> {
    write_all_interrupt_safe(tls, request)?;
    flush_interrupt_safe(tls)?;
    read_doh_response(tls)
}

fn read_doh_response<R: Read>(reader: &mut R) -> io::Result<(Vec<u8>, bool)> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        if data.len() > MAX_DOH_HEADER {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH headers are too large",
            ));
        }
        let bytes = read_interrupt_safe(reader, &mut buffer)?;
        if bytes == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "DoH response ended in headers",
            ));
        }
        data.extend_from_slice(&buffer[..bytes]);
        if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };

    let header = std::str::from_utf8(&data[..header_end])
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "DoH headers are not UTF-8"))?;
    let status_line = header.lines().next().unwrap_or("");
    let status_ok = status_line.starts_with("HTTP/1.")
        && status_line.split_whitespace().nth(1) == Some("200");
    if !status_ok {
        return Err(io::Error::other("DoH server returned non-200"));
    }

    let is_http_1_1 = status_line.starts_with("HTTP/1.1");
    let connection_close = header.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    });
    let connection_keep_alive = header.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("keep-alive"))
        })
    });
    let keep_alive = !connection_close && (is_http_1_1 || connection_keep_alive);

    let content_length = header.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    let chunked = header.lines().any(|line| {
        line.split_once(':').is_some_and(|(key, value)| {
            key.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        })
    });

    let mut body = data[header_end..].to_vec();
    if chunked {
        let (decoded, clean) = decode_chunked(reader, &mut body)?;
        return Ok((decoded, keep_alive && clean));
    }
    if let Some(length) = content_length {
        if length > MAX_DOH_BODY {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH response is too large",
            ));
        }
        read_until(reader, &mut body, length)?;
        let clean = body.len() == length;
        body.truncate(length);
        return Ok((body, keep_alive && clean));
    }
    while body.len() <= MAX_DOH_BODY {
        let bytes = read_interrupt_safe(reader, &mut buffer)?;
        if bytes == 0 {
            return Ok((body, false));
        }
        body.extend_from_slice(&buffer[..bytes]);
    }
    Err(io::Error::new(
        ErrorKind::InvalidData,
        "DoH response is too large",
    ))
}

fn read_until<R: Read>(reader: &mut R, data: &mut Vec<u8>, length: usize) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    while data.len() < length {
        let to_read = (length - data.len()).min(buffer.len());
        let bytes = read_interrupt_safe(reader, &mut buffer[..to_read])?;
        if bytes == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "DoH response body is incomplete",
            ));
        }
        data.extend_from_slice(&buffer[..bytes]);
    }
    Ok(())
}

fn decode_chunked<R: Read>(reader: &mut R, data: &mut Vec<u8>) -> io::Result<(Vec<u8>, bool)> {
    let mut decoded = Vec::new();
    loop {
        let line_end = loop {
            if let Some(position) = data.windows(2).position(|window| window == b"\r\n") {
                break position;
            }
            read_more(reader, data)?;
        };
        let size_line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid DoH chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid DoH chunk size"))?;
        data.drain(..line_end + 2);
        if size == 0 {
            // Consume trailing CRLF (or optional trailer headers + CRLF) so the
            // connection stays clean for keep-alive reuse.
            let mut trailer_bytes = 0usize;
            loop {
                if data.starts_with(b"\r\n") {
                    data.drain(..2);
                    break;
                }
                if let Some(pos) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                    data.drain(..pos + 4);
                    break;
                }
                if data.len() >= 2 && !data.starts_with(b"\r\n") && trailer_bytes > MAX_DOH_HEADER {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "DoH chunk trailers are too large",
                    ));
                }
                let before = data.len();
                read_more(reader, data)?;
                trailer_bytes = trailer_bytes.saturating_add(data.len().saturating_sub(before));
            }
            return Ok((decoded, data.is_empty()));
        }
        let next_total = decoded.len().checked_add(size).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidData, "DoH chunk size overflow")
        })?;
        if next_total > MAX_DOH_BODY {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH response is too large",
            ));
        }
        let needed = size.checked_add(2).ok_or_else(|| {
            io::Error::new(ErrorKind::InvalidData, "DoH chunk size overflow")
        })?;
        read_until(reader, data, needed)?;
        if data.len() < needed || &data[size..needed] != b"\r\n" {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid DoH chunk"));
        }
        decoded.extend_from_slice(&data[..size]);
        data.drain(..needed);
    }
}

fn read_more<R: Read>(reader: &mut R, data: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    let bytes = read_interrupt_safe(reader, &mut buffer)?;
    if bytes == 0 {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "DoH response ended",
        ));
    }
    data.extend_from_slice(&buffer[..bytes]);
    if data.len() > MAX_DOH_BODY + MAX_DOH_HEADER {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "DoH response is too large",
        ));
    }
    Ok(())
}

fn response_summary(packet: &[u8]) -> String {
    let prefix = packet
        .iter()
        .take(12)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("");
    format!("len={}, prefix={prefix}", packet.len())
}

fn valid_dns_response(packet: &[u8], id: u16) -> bool {
    if packet.len() < 12 || u16::from_be_bytes([packet[0], packet[1]]) != id {
        return false;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    // NOERROR and NXDOMAIN are both definitive answers; asking another
    // resolver would only repeat them. SERVFAIL/REFUSED are not.
    flags & 0x8000 != 0 && matches!(flags & 0x000f, RCODE_NOERROR | RCODE_NXDOMAIN)
}

struct Answer {
    rcode: u16,
    addresses: Vec<IpAddr>,
    min_ttl: u32,
}

fn parse_answer(packet: &[u8]) -> io::Result<Answer> {
    if packet.len() < 12 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid DNS response",
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000f;
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        skip_name(packet, &mut offset)?;
        ensure(packet, offset, 4)?;
        offset += 4;
    }
    let mut addresses = Vec::new();
    let mut min_ttl = u32::MAX;
    if rcode == RCODE_NOERROR {
        for _ in 0..answers {
            skip_name(packet, &mut offset)?;
            ensure(packet, offset, 10)?;
            let record_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            let ttl = u32::from_be_bytes([
                packet[offset + 4],
                packet[offset + 5],
                packet[offset + 6],
                packet[offset + 7],
            ]);
            let length = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
            offset += 10;
            ensure(packet, offset, length)?;
            let address = if class == 1 && record_type == 1 && length == 4 {
                Some(IpAddr::from([
                    packet[offset],
                    packet[offset + 1],
                    packet[offset + 2],
                    packet[offset + 3],
                ]))
            } else if class == 1 && record_type == 28 && length == 16 {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(&packet[offset..offset + 16]);
                Some(IpAddr::from(bytes))
            } else {
                None
            };
            if class == 1 && matches!(record_type, 1 | 5 | 28) {
                // A CNAME's TTL bounds the whole chain.
                min_ttl = min_ttl.min(ttl);
            }
            if let Some(address) = address {
                addresses.push(address);
            }
            offset += length;
        }
    }
    if min_ttl == u32::MAX {
        min_ttl = 0;
    }
    Ok(Answer {
        rcode,
        addresses,
        min_ttl,
    })
}

fn skip_name(packet: &[u8], offset: &mut usize) -> io::Result<()> {
    let mut position = *offset;
    let mut jumps = 0;
    loop {
        ensure(packet, position, 1)?;
        let length = packet[position];
        if length & 0xc0 == 0xc0 {
            ensure(packet, position, 2)?;
            position += 2;
            break;
        }
        if length == 0 {
            position += 1;
            break;
        }
        if length & 0xc0 != 0 || length > 63 {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid DNS name"));
        }
        position += 1 + length as usize;
        jumps += 1;
        if jumps > 127 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DNS name is too deep",
            ));
        }
    }
    *offset = position;
    Ok(())
}

fn ensure(data: &[u8], offset: usize, length: usize) -> io::Result<()> {
    if offset
        .checked_add(length)
        .is_none_or(|end| end > data.len())
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "truncated DNS response",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn builds_a_query_without_system_dns() {
        let query = build_query("example.com", 1).unwrap();
        assert_eq!(&query[..2], &[0x4f, 0x91]);
        assert_eq!(query[12], 7);
        assert_eq!(&query[13..20], b"example");

        // Trailing dot FQDN produces identical wire query.
        let fqdn = build_query("example.com.", 1).unwrap();
        assert_eq!(fqdn, query);
        assert!(build_query("example.com..", 1).is_err());
        assert!(build_query("", 1).is_err());
    }

    #[test]
    fn parses_compressed_a_answer() {
        let mut packet = vec![
            0x4f, 0x91, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1,
            2, 3, 4,
        ];
        assert!(valid_dns_response(&packet, 0x4f91));
        let result = parse_answer(&packet).unwrap();
        assert_eq!(result.rcode, RCODE_NOERROR);
        assert_eq!(result.addresses, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(result.min_ttl, 30);

        packet[3] = 0x83; // NXDOMAIN
        let nx = parse_answer(&packet).unwrap();
        assert_eq!(nx.rcode, RCODE_NXDOMAIN);
        assert!(nx.addresses.is_empty());
    }

    #[test]
    fn doh_parses_content_length_and_no_reason_phrase() {
        let raw = b"HTTP/1.1 200\r\nContent-Length: 4\r\n\r\n\x01\x02\x03\x04";
        let (body, reusable) = read_doh_response(&mut Cursor::new(&raw[..])).unwrap();
        assert_eq!(body, b"\x01\x02\x03\x04");
        assert!(reusable);

        let closed = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
        let (body, reusable) = read_doh_response(&mut Cursor::new(&closed[..])).unwrap();
        assert_eq!(body, b"hi");
        assert!(!reusable);
    }

    #[test]
    fn doh_decodes_chunked_with_extensions_and_rejects_oversized() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let (body, reusable) = read_doh_response(&mut Cursor::new(&raw[..])).unwrap();
        assert_eq!(body, b"abcde");
        assert!(reusable);

        let oversized =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        let err = read_doh_response(&mut Cursor::new(&oversized[..])).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn wouldblock_is_not_retried_forever() {
        struct WouldBlockReader;
        impl Read for WouldBlockReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(ErrorKind::WouldBlock, "timed out"))
            }
        }
        let mut buf = [0u8; 4];
        let err = read_exact_interrupt_safe(&mut WouldBlockReader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;

    #[test]
    fn nxdomain_is_a_definitive_answer() {
        let packet = [
            0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1,
        ];
        assert!(valid_dns_response(&packet, 0x1234));
        assert!(!valid_dns_response(&packet, 0x4f91));
        let answer = parse_answer(&packet).unwrap();
        assert_eq!(answer.rcode, RCODE_NXDOMAIN);
        assert!(answer.addresses.is_empty());
        let mut servfail = packet;
        servfail[3] = 0x82;
        assert!(!valid_dns_response(&servfail, 0x1234));
    }

    #[test]
    fn answer_ttl_is_the_minimum_record_ttl() {
        let packet = vec![
            0x4f, 0x91, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
            b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 1,
            2, 3, 4, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 45, 0, 4, 5, 6, 7, 8,
        ];
        let answer = parse_answer(&packet).unwrap();
        assert_eq!(answer.addresses.len(), 2);
        assert_eq!(answer.min_ttl, 45);
    }

    #[test]
    fn ip_literal_skips_dns() {
        let result = Resolver.resolve("192.0.2.7", 80).unwrap();
        assert_eq!(result, vec!["192.0.2.7:80".parse().unwrap()]);
    }

    #[test]
    fn cache_evicts_partially_instead_of_clearing_all() {
        let mut cache = HashMap::new();
        let now = Instant::now();
        let lookup: Lookup = Ok(Arc::new(vec!["1.2.3.4".parse().unwrap()]));
        for i in 0..CACHE_MAX_ENTRIES {
            cache.insert(
                format!("host-{i}.example"),
                CacheEntry {
                    result: lookup.clone(),
                    expires: now + Duration::from_secs(60 + i as u64),
                },
            );
        }
        insert_cache(
            &mut cache,
            "new.example",
            lookup,
            now + Duration::from_secs(5000),
            now,
        );
        assert!(cache.contains_key("new.example"));
        assert!(cache.len() < CACHE_MAX_ENTRIES);
        assert!(cache.len() > CACHE_MAX_ENTRIES / 2);
        // Earliest-expiring entry was evicted while newest remained.
        assert!(!cache.contains_key("host-0.example"));
        assert!(cache.contains_key(&format!("host-{}.example", CACHE_MAX_ENTRIES - 1)));
    }

    #[test]
    fn inflight_guard_wakes_waiters_on_drop_without_finish() {
        let key = "panic-guard-test.invalid";
        let pending = Arc::new(Pending::default());
        {
            let mut guard = lock(state());
            guard.inflight.insert(key.to_owned(), Arc::clone(&pending));
        }
        {
            let _guard = InflightGuard {
                key,
                pending: Arc::clone(&pending),
                finished: false,
            };
        }
        assert!(!lock(state()).inflight.contains_key(key));
        let done = lock(&pending.done);
        assert!(done.is_some());
    }
}
