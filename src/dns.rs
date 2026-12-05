use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const DOT_PORT: u16 = 853;
const DOH_PORT: u16 = 443;
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
/// Timeout used on a pooled (reused) TLS connection. A server that silently
/// dropped an idle connection must not cost the full DNS_TIMEOUT.
const REUSED_READ_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_DNS_PACKET: usize = 4096;
const MAX_DOH_HEADER: usize = 16 * 1024;
const MAX_DOH_BODY: usize = 64 * 1024;

// Cache policy. TTLs from the answer are clamped to [MIN, MAX]; negative
// answers (NXDOMAIN / no address) are cached for NEGATIVE_TTL. Positive
// entries support Stale-While-Revalidate: after 80% of TTL (and up to
// STALE_GRACE past TTL), hits return immediately while a background task
// refreshes the entry.
const CACHE_MIN_TTL: u64 = 60;
const CACHE_MAX_TTL: u64 = 3600;
const NEGATIVE_TTL: u64 = 30;
const STALE_GRACE: Duration = Duration::from_secs(60);
const CACHE_MAX_ENTRIES: usize = 4096;

// A pooled TLS connection older than this (idle) is discarded rather than
// reused; public resolvers close idle sessions after a few seconds.
const POOL_MAX_IDLE: Duration = Duration::from_secs(10);
const POOL_MAX_PER_SERVER: usize = 4;

// After a transport failure a server is moved to the end of the try order
// for this long, so a blocked port 853 costs the timeout once, not per lookup.
const SERVER_PENALTY_SECS: u32 = 60;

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

/// Switch to the operating-system resolver (`getaddrinfo`) instead of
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
    refresh_after: Instant,
    expires: Instant,
}

fn cache() -> &'static RwLock<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<RwLock<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn inflight() -> &'static Mutex<HashMap<String, watch::Receiver<Option<Lookup>>>> {
    static INFLIGHT: OnceLock<Mutex<HashMap<String, watch::Receiver<Option<Lookup>>>>> =
        OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_mutex<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn read_cache() -> std::sync::RwLockReadGuard<'static, HashMap<String, CacheEntry>> {
    cache()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_cache() -> std::sync::RwLockWriteGuard<'static, HashMap<String, CacheEntry>> {
    cache()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Ensures an in-flight single-flight entry is always removed even if the
/// spawned lookup task panics or is cancelled.
struct InflightGuard {
    key: String,
    tx: Option<watch::Sender<Option<Lookup>>>,
}

impl InflightGuard {
    fn finish(mut self, result: Lookup, ttl: Option<u64>, positive: bool) {
        {
            let mut map = lock_mutex(inflight());
            map.remove(&self.key);
        }
        if let Some(ttl) = ttl {
            let now = Instant::now();
            let (refresh_after, expires) = if positive {
                let soft = Duration::from_secs((ttl * 4 / 5).max(1));
                (now + soft, now + Duration::from_secs(ttl) + STALE_GRACE)
            } else {
                let hard = now + Duration::from_secs(ttl);
                (hard, hard)
            };
            let mut map = write_cache();
            insert_cache(&mut map, &self.key, result.clone(), refresh_after, expires, now);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(result));
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            {
                let mut map = lock_mutex(inflight());
                map.remove(&self.key);
            }
            let _ = tx.send(Some(Err((
                ErrorKind::Other,
                "DNS lookup aborted".to_owned(),
            ))));
        }
    }
}

fn insert_cache(
    map: &mut HashMap<String, CacheEntry>,
    key: &str,
    result: Lookup,
    refresh_after: Instant,
    expires: Instant,
    now: Instant,
) {
    if map.len() >= CACHE_MAX_ENTRIES && !map.contains_key(key) {
        map.retain(|_, entry| entry.expires > now);
        if map.len() >= CACHE_MAX_ENTRIES {
            // Evict roughly the oldest-expiring 25% instead of clearing the
            // entire cache and triggering a stampede.
            let mut expiries: Vec<Instant> = map.values().map(|entry| entry.expires).collect();
            let evict_count = (expiries.len() / 4).max(1);
            let (_, cutoff, _) = expiries.select_nth_unstable(evict_count - 1);
            let cutoff = *cutoff;
            map.retain(|_, entry| entry.expires > cutoff);
            if map.len() >= CACHE_MAX_ENTRIES {
                let target = CACHE_MAX_ENTRIES.saturating_sub(evict_count);
                let keys_to_remove: Vec<String> = map
                    .keys()
                    .take(map.len().saturating_sub(target))
                    .cloned()
                    .collect();
                for k in keys_to_remove {
                    map.remove(&k);
                }
            }
        }
    }
    map.insert(
        key.to_owned(),
        CacheEntry {
            result,
            refresh_after,
            expires,
        },
    );
}

#[derive(Debug)]
pub enum CachedIps {
    Literal(IpAddr),
    Cached(Arc<Vec<IpAddr>>),
}

impl Resolver {
    /// Synchronous fast-path DNS lookup for hot UDP forwarding.
    ///
    /// Returns `Some(Ok(..))` on literal IPs or positive encrypted-DNS cache
    /// hits (triggering background SWR refresh if stale), `Some(Err(..))` on
    /// cached negative answers, or `None` when an async lookup is required.
    pub fn resolve_cached_ips(&self, host: &str) -> Option<io::Result<CachedIps>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Ok(CachedIps::Literal(ip)));
        }
        if USE_SYSTEM_DNS.load(Ordering::Relaxed) {
            return None;
        }
        let key = normalize_host(host);
        lookup_cache_hit(key.as_ref()).map(|lookup| match lookup {
            Ok(addresses) => Ok(CachedIps::Cached(addresses)),
            Err((kind, message)) => Err(io::Error::new(kind, message)),
        })
    }

    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        // Some SOCKS clients send a literal IP as a domain name.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if USE_SYSTEM_DNS.load(Ordering::Relaxed) {
            return lookup_host((host, port)).await.map(|addrs| addrs.collect());
        }
        let key = normalize_host(host);
        let lookup = cached_or_coalesced(key.as_ref()).await;
        match lookup {
            Ok(addresses) => Ok(addresses
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect()),
            Err((kind, message)) => Err(io::Error::new(kind, message)),
        }
    }
}

/// Zero-allocation fast path when `host` is already lowercase without a
/// trailing dot (the overwhelming majority of SOCKS5 requests).
fn normalize_host(host: &str) -> Cow<'_, str> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

fn lookup_cache_hit(key: &str) -> Option<Lookup> {
    // Fast path: concurrent read lock, zero heap allocation on hit.
    let now = Instant::now();
    let hit = {
        let map = read_cache();
        map.get(key).and_then(|entry| {
            if entry.expires > now {
                Some((entry.result.clone(), now >= entry.refresh_after))
            } else {
                None
            }
        })
    };

    if let Some((result, needs_refresh)) = hit {
        if needs_refresh {
            // Stale-While-Revalidate: return cached answer immediately and
            // refresh in the background without blocking the caller.
            let _ = start_or_join_inflight(key);
        }
        return Some(result);
    }
    None
}

async fn cached_or_coalesced(key: &str) -> Lookup {
    if let Some(result) = lookup_cache_hit(key) {
        return result;
    }

    let mut rx = start_or_join_inflight(key);
    let result = match rx.wait_for(|value| value.is_some()).await {
        Ok(value) => value.clone().expect("checked above"),
        Err(_) => Err((ErrorKind::Other, "DNS lookup cancelled".to_owned())),
    };
    result
}

/// Joins an existing in-flight lookup for `key` or spawns a detached task so
/// cancelling one client connection does not abort shared DNS resolution for
/// other waiters.
fn start_or_join_inflight(key: &str) -> watch::Receiver<Option<Lookup>> {
    let mut map = lock_mutex(inflight());
    if let Some(existing) = map.get(key) {
        return existing.clone();
    }
    let (tx, rx) = watch::channel(None);
    let owned_key = key.to_owned();
    map.insert(owned_key.clone(), rx.clone());
    drop(map);

    tokio::spawn(async move {
        let guard = InflightGuard {
            key: owned_key.clone(),
            tx: Some(tx),
        };
        let (result, ttl, positive) = match lookup_uncached(&owned_key).await {
            Ok((addresses, ttl)) => (Ok(Arc::new(addresses)), Some(ttl), true),
            Err(LookupError::Negative(message)) => {
                (Err((ErrorKind::NotFound, message)), Some(NEGATIVE_TTL), false)
            }
            // Transport failures are not cached; coalescing still applies.
            Err(LookupError::Transport(message)) => (Err((ErrorKind::Other, message)), None, false),
        };
        guard.finish(result, ttl, positive);
    });

    rx
}

enum LookupError {
    /// Authoritative "does not exist / no address": cacheable, no failover.
    Negative(String),
    /// Every resolver failed to answer: not cached.
    Transport(String),
}

async fn lookup_uncached(host: &str) -> Result<(Vec<IpAddr>, u64), LookupError> {
    let mut errors = Vec::new();
    // Prefer IPv4 because it avoids an unnecessary second encrypted DNS
    // transaction on networks where IPv6 is unavailable. AAAA is used when A
    // has no usable answer.
    let mut transport_failed = false;
    for query_type in [1u16, 28u16] {
        let query = build_query(host, query_type)
            .map_err(|error| LookupError::Negative(error.to_string()))?;
        match exchange(&query).await {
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
// Uses AtomicU32 (seconds since startup) for full compatibility with 32-bit
// targets that lack 64-bit atomics (e.g. ARMv6).
static FAIL_UNTIL: [AtomicU32; SERVER_COUNT] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static QUERY_ID: AtomicU16 = AtomicU16::new(0x4f91);

fn now_secs() -> u32 {
    static START: OnceLock<Instant> = OnceLock::new();
    START
        .get_or_init(Instant::now)
        .elapsed()
        .as_secs()
        .min(u32::MAX as u64 - 1) as u32
        + 1
}

fn server_order() -> [usize; SERVER_COUNT] {
    server_order_at(now_secs(), LAST_GOOD.load(Ordering::Relaxed))
}

fn server_order_at(now: u32, last_good: usize) -> [usize; SERVER_COUNT] {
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

async fn exchange(template: &[u8]) -> io::Result<Vec<u8>> {
    let mut query = template.to_vec();
    let id = QUERY_ID.fetch_add(0x9e37, Ordering::Relaxed);
    query[..2].copy_from_slice(&id.to_be_bytes());

    let mut errors = Vec::new();
    for index in server_order() {
        let (label, result) = if index < DOT_SERVERS.len() {
            let (ip, server_name) = DOT_SERVERS[index];
            (
                format!("DoT {ip}"),
                query_dot(index, ip, server_name, &query).await,
            )
        } else {
            let (ip, server_name, path) = DOH_SERVERS[index - DOT_SERVERS.len()];
            (
                format!("DoH {ip}"),
                query_doh(index, ip, server_name, path, &query).await,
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
                FAIL_UNTIL[index].store(
                    now_secs().saturating_add(SERVER_PENALTY_SECS),
                    Ordering::Relaxed,
                );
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
// Unified async TLS connection pool for DoT (RFC 7858) and Keep-Alive DoH.

type PooledTls = TlsStream<TcpStream>;
type TlsPool = Vec<Vec<(PooledTls, Instant)>>;

fn pool() -> &'static Mutex<TlsPool> {
    static POOL: OnceLock<Mutex<TlsPool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new((0..SERVER_COUNT).map(|_| Vec::new()).collect()))
}

fn pool_take(index: usize) -> Option<PooledTls> {
    let mut guard = lock_mutex(pool());
    let now = Instant::now();
    let idle = &mut guard[index];
    while let Some((stream, since)) = idle.pop() {
        if now.saturating_duration_since(since) < POOL_MAX_IDLE {
            return Some(stream);
        }
    }
    None
}

fn pool_put(index: usize, stream: PooledTls) {
    let mut guard = lock_mutex(pool());
    let now = Instant::now();
    for slot in guard.iter_mut() {
        slot.retain(|(_, since)| now.saturating_duration_since(*since) < POOL_MAX_IDLE);
    }
    let idle = &mut guard[index];
    if idle.len() < POOL_MAX_PER_SERVER {
        idle.push((stream, now));
    }
}

async fn query_dot(index: usize, ip: &str, server_name: &str, query: &[u8]) -> io::Result<Vec<u8>> {
    if let Some(mut tls) = pool_take(index) {
        if let Ok(Ok(response)) = timeout(REUSED_READ_TIMEOUT, dot_exchange(&mut tls, query)).await
        {
            pool_put(index, tls);
            return Ok(response);
        }
        // The server closed the idle session; fall through to a new one.
    }
    let mut tls = tls_connect(ip, DOT_PORT, server_name).await?;
    let response = timeout(DNS_TIMEOUT, dot_exchange(&mut tls, query))
        .await
        .map_err(|_| io::Error::new(ErrorKind::TimedOut, "DoT query timed out"))??;
    pool_put(index, tls);
    Ok(response)
}

async fn tls_connect(ip: &str, port: u16, server_name: &str) -> io::Result<PooledTls> {
    let address: IpAddr = ip
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "resolver address is not an IP"))?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid DNS TLS server name"))?;
    let connector = TlsConnector::from(tls_config());

    timeout(DNS_TIMEOUT, async {
        let stream = TcpStream::connect(SocketAddr::new(address, port)).await?;
        let _ = stream.set_nodelay(true);
        connector.connect(name, stream).await
    })
    .await
    .map_err(|_| io::Error::new(ErrorKind::TimedOut, "DNS TLS connect timed out"))?
}

async fn dot_exchange(tls: &mut PooledTls, query: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(query.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "DNS query is too large"))?;
    let mut request = Vec::with_capacity(2 + query.len());
    request.extend_from_slice(&length.to_be_bytes());
    request.extend_from_slice(query);
    tls.write_all(&request).await?;
    tls.flush().await?;

    let mut response_length = [0u8; 2];
    tls.read_exact(&mut response_length).await?;
    let length = u16::from_be_bytes(response_length) as usize;
    if !(12..=MAX_DNS_PACKET).contains(&length) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid DoT DNS response length",
        ));
    }
    let mut response = vec![0u8; length];
    tls.read_exact(&mut response).await?;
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

async fn query_doh(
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
        if let Ok(Ok((response, reusable))) =
            timeout(REUSED_READ_TIMEOUT, doh_exchange(&mut tls, &request)).await
        {
            if reusable {
                pool_put(index, tls);
            }
            return Ok(response);
        }
    }

    let mut tls = tls_connect(ip, DOH_PORT, server_name).await?;
    let (response, reusable) = timeout(DNS_TIMEOUT, doh_exchange(&mut tls, &request))
        .await
        .map_err(|_| io::Error::new(ErrorKind::TimedOut, "DoH query timed out"))??;
    if reusable {
        pool_put(index, tls);
    }
    Ok(response)
}

async fn doh_exchange(tls: &mut PooledTls, request: &[u8]) -> io::Result<(Vec<u8>, bool)> {
    tls.write_all(request).await?;
    tls.flush().await?;
    read_doh_response(tls).await
}

async fn read_doh_response<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(Vec<u8>, bool)> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    let header_end = loop {
        if data.len() > MAX_DOH_HEADER {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH headers are too large",
            ));
        }
        let bytes = reader.read(&mut buffer).await?;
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
        let (decoded, clean) = decode_chunked(reader, &mut body).await?;
        return Ok((decoded, keep_alive && clean));
    }
    if let Some(length) = content_length {
        if length > MAX_DOH_BODY {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "DoH response is too large",
            ));
        }
        read_until(reader, &mut body, length).await?;
        let clean = body.len() == length;
        body.truncate(length);
        return Ok((body, keep_alive && clean));
    }
    while body.len() <= MAX_DOH_BODY {
        let bytes = reader.read(&mut buffer).await?;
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

async fn read_until<R: AsyncRead + Unpin>(
    reader: &mut R,
    data: &mut Vec<u8>,
    length: usize,
) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    while data.len() < length {
        let to_read = (length - data.len()).min(buffer.len());
        let bytes = reader.read(&mut buffer[..to_read]).await?;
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

async fn decode_chunked<R: AsyncRead + Unpin>(
    reader: &mut R,
    data: &mut Vec<u8>,
) -> io::Result<(Vec<u8>, bool)> {
    let mut decoded = Vec::new();
    loop {
        let line_end = loop {
            if let Some(position) = data.windows(2).position(|window| window == b"\r\n") {
                break position;
            }
            read_more(reader, data).await?;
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
                read_more(reader, data).await?;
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
        read_until(reader, data, needed).await?;
        if data.len() < needed || &data[size..needed] != b"\r\n" {
            return Err(io::Error::new(ErrorKind::InvalidData, "invalid DoH chunk"));
        }
        decoded.extend_from_slice(&data[..size]);
        data.drain(..needed);
    }
}

async fn read_more<R: AsyncRead + Unpin>(reader: &mut R, data: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0u8; 4096];
    let bytes = reader.read(&mut buffer).await?;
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
    fn normalize_host_avoids_allocation_on_lowercase() {
        assert!(matches!(normalize_host("example.com"), Cow::Borrowed("example.com")));
        assert!(matches!(normalize_host("example.com."), Cow::Borrowed("example.com")));
        assert!(matches!(normalize_host("Example.COM."), Cow::Owned(ref s) if s == "example.com"));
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

    #[tokio::test]
    async fn doh_parses_content_length_and_no_reason_phrase() {
        let raw = b"HTTP/1.1 200\r\nContent-Length: 4\r\n\r\n\x01\x02\x03\x04";
        let (body, reusable) = read_doh_response(&mut Cursor::new(&raw[..])).await.unwrap();
        assert_eq!(body, b"\x01\x02\x03\x04");
        assert!(reusable);

        let closed = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi";
        let (body, reusable) = read_doh_response(&mut Cursor::new(&closed[..]))
            .await
            .unwrap();
        assert_eq!(body, b"hi");
        assert!(!reusable);
    }

    #[tokio::test]
    async fn doh_decodes_chunked_with_extensions_and_rejects_oversized() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        let (body, reusable) = read_doh_response(&mut Cursor::new(&raw[..])).await.unwrap();
        assert_eq!(body, b"abcde");
        assert!(reusable);

        let oversized =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
        let err = read_doh_response(&mut Cursor::new(&oversized[..]))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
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

    #[tokio::test]
    async fn ip_literal_skips_dns() {
        let result = Resolver.resolve("192.0.2.7", 80).await.unwrap();
        assert_eq!(result, vec!["192.0.2.7:80".parse().unwrap()]);
    }

    #[test]
    fn cache_evicts_partially_instead_of_clearing_all() {
        let mut map = HashMap::new();
        let now = Instant::now();
        let lookup: Lookup = Ok(Arc::new(vec!["1.2.3.4".parse().unwrap()]));
        for i in 0..CACHE_MAX_ENTRIES {
            let exp = now + Duration::from_secs(60 + i as u64);
            map.insert(
                format!("host-{i}.example"),
                CacheEntry {
                    result: lookup.clone(),
                    refresh_after: exp,
                    expires: exp,
                },
            );
        }
        let exp = now + Duration::from_secs(5000);
        insert_cache(&mut map, "new.example", lookup, exp, exp, now);
        assert!(map.contains_key("new.example"));
        assert!(map.len() < CACHE_MAX_ENTRIES);
        assert!(map.len() > CACHE_MAX_ENTRIES / 2);
        assert!(!map.contains_key("host-0.example"));
        assert!(map.contains_key(&format!("host-{}.example", CACHE_MAX_ENTRIES - 1)));
    }

    #[tokio::test]
    async fn inflight_guard_wakes_waiters_on_drop_without_finish() {
        let key = "panic-guard-test.invalid".to_owned();
        let (tx, mut rx) = watch::channel(None);
        {
            let mut map = lock_mutex(inflight());
            map.insert(key.clone(), rx.clone());
        }
        {
            let _guard = InflightGuard {
                key: key.clone(),
                tx: Some(tx),
            };
        }
        assert!(!lock_mutex(inflight()).contains_key(&key));
        let done = rx.wait_for(|v| v.is_some()).await.unwrap();
        assert!(done.is_some());
    }

    #[test]
    fn resolve_cached_ips_handles_literals_hits_negative_and_misses() {
        let lit = Resolver.resolve_cached_ips("127.0.0.1").unwrap().unwrap();
        assert!(matches!(lit, CachedIps::Literal(ip) if ip == "127.0.0.1".parse::<IpAddr>().unwrap()));

        let lit6 = Resolver.resolve_cached_ips("::1").unwrap().unwrap();
        assert!(matches!(lit6, CachedIps::Literal(ip) if ip == "::1".parse::<IpAddr>().unwrap()));

        let pos_host = "cached-ips-pos.invalid";
        let neg_host = "cached-ips-neg.invalid";
        let miss_host = "cached-ips-miss.invalid";
        let now = Instant::now();
        {
            let mut map = write_cache();
            map.insert(
                pos_host.to_owned(),
                CacheEntry {
                    result: Ok(Arc::new(vec!["198.51.100.9".parse().unwrap()])),
                    refresh_after: now + Duration::from_secs(300),
                    expires: now + Duration::from_secs(600),
                },
            );
            map.insert(
                neg_host.to_owned(),
                CacheEntry {
                    result: Err((ErrorKind::NotFound, "NXDOMAIN".to_owned())),
                    refresh_after: now + Duration::from_secs(300),
                    expires: now + Duration::from_secs(300),
                },
            );
        }

        let hit = Resolver.resolve_cached_ips("Cached-IPs-Pos.Invalid.").unwrap().unwrap();
        assert!(matches!(hit, CachedIps::Cached(ref ips) if ips.as_slice() == ["198.51.100.9".parse::<IpAddr>().unwrap()]));

        let neg = Resolver.resolve_cached_ips(neg_host).unwrap().unwrap_err();
        assert_eq!(neg.kind(), ErrorKind::NotFound);

        assert!(Resolver.resolve_cached_ips(miss_host).is_none());

        let mut map = write_cache();
        map.remove(pos_host);
        map.remove(neg_host);
    }
}

#[cfg(test)]
pub(crate) struct TestCacheGuard {
    key: String,
}

#[cfg(test)]
impl Drop for TestCacheGuard {
    fn drop(&mut self) {
        write_cache().remove(&self.key);
    }
}

#[cfg(test)]
pub(crate) fn insert_test_cache(host: &str, ips: Vec<IpAddr>) -> TestCacheGuard {
    let key = normalize_host(host).into_owned();
    let now = Instant::now();
    write_cache().insert(
        key.clone(),
        CacheEntry {
            result: Ok(Arc::new(ips)),
            refresh_after: now + Duration::from_secs(300),
            expires: now + Duration::from_secs(600),
        },
    );
    TestCacheGuard { key }
}

#[cfg(test)]
pub(crate) struct TestInflightHandle {
    key: String,
    tx: Option<watch::Sender<Option<Lookup>>>,
}

#[cfg(test)]
impl TestInflightHandle {
    pub(crate) fn complete(mut self, ips: Vec<IpAddr>) {
        lock_mutex(inflight()).remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(Ok(Arc::new(ips))));
        }
    }
}

#[cfg(test)]
impl Drop for TestInflightHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            lock_mutex(inflight()).remove(&self.key);
            let _ = tx.send(Some(Err((
                ErrorKind::NotFound,
                "test inflight dropped".to_owned(),
            ))));
        }
    }
}

#[cfg(test)]
pub(crate) fn register_test_inflight(host: &str) -> TestInflightHandle {
    let key = normalize_host(host).into_owned();
    write_cache().remove(&key);
    let (tx, rx) = watch::channel(None);
    lock_mutex(inflight()).insert(key.clone(), rx);
    TestInflightHandle { key, tx: Some(tx) }
}
