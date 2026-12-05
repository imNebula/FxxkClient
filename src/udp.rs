use crate::dns::{self, CachedIps};
use crate::{DEFAULT_IO_TIMEOUT, MAX_CONNECT_HOST, PooledBuf, socks5_failure, socks5_reply_code, socks5_success};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

/// Headroom reserved at the front of a `PooledBuf` when receiving from an
/// upstream UDP socket so the SOCKS5 UDP reply header (10 bytes for IPv4,
/// 22 bytes for IPv6) can be prepended in-place without copying the payload.
const UDP_REPLY_HEADROOM: usize = 22;
const MAX_UDP_BATCH: usize = 16;
const MAX_PENDING_UDP_DNS: usize = 64;
const UDP_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STRAY_TCP_BYTES: usize = 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UdpTarget<'a> {
    Addr(SocketAddr),
    Domain(&'a str, u16),
}

struct ResolvedDatagram {
    addrs: Vec<SocketAddr>,
    payload: Vec<u8>,
}

enum UpstreamSendError {
    FamilyUnavailable,
    RoutingError,
    Other,
}

/// Handles a SOCKS5 `UDP ASSOCIATE` session (RFC 1928 Sections 4, 6, 7).
///
/// - Binds the client-facing UDP relay socket on the same loopback IP as the
///   TCP control connection (preserving local-only security).
/// - Lazily creates at most one IPv4 and one IPv6 upstream UDP socket per
///   association, providing Endpoint-Independent Mapping (Full-Cone NAT) and
///   cross-family relaying (IPv4 <-> IPv6).
/// - Uses zero-copy header prepending and returns 64 KiB pooled buffers before
///   suspending so idle associations consume near-zero heap memory.
/// - Terminates cleanly as soon as the TCP control connection closes.
pub(crate) async fn handle_udp_associate(mut client_tcp: TcpStream) -> io::Result<()> {
    let tcp_local = client_tcp.local_addr()?;
    let tcp_peer = client_tcp.peer_addr()?;
    let allowed_client_ip = tcp_peer.ip();

    let client_udp = match UdpSocket::bind(SocketAddr::new(tcp_local.ip(), 0)).await {
        Ok(socket) => socket,
        Err(error) => {
            let _ = socks5_failure(&mut client_tcp, socks5_reply_code(&error)).await;
            return Err(error);
        }
    };
    let relay_addr = client_udp.local_addr()?;

    timeout(
        DEFAULT_IO_TIMEOUT,
        socks5_success(&mut client_tcp, &relay_addr),
    )
    .await
    .map_err(|_| io::Error::new(ErrorKind::TimedOut, "SOCKS5 UDP reply write timed out"))??;

    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut upstream_v4: Option<UdpSocket> = None;
    let mut upstream_v6: Option<UdpSocket> = None;
    let (resolved_tx, mut resolved_rx) = mpsc::channel::<ResolvedDatagram>(MAX_PENDING_UDP_DNS);
    let mut tcp_buf = [0u8; 64];
    let mut stray_tcp_bytes = 0usize;

    loop {
        tokio::select! {
            tcp_res = client_tcp.read(&mut tcp_buf) => {
                match tcp_res {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        stray_tcp_bytes = stray_tcp_bytes.saturating_add(n);
                        if stray_tcp_bytes > MAX_STRAY_TCP_BYTES {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "unexpected data on SOCKS5 UDP ASSOCIATE TCP control stream",
                            ));
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            res = client_udp.readable() => {
                res?;
                let hit_batch = drain_client_udp(
                    &client_udp,
                    allowed_client_ip,
                    &mut client_udp_addr,
                    &mut upstream_v4,
                    &mut upstream_v6,
                    &resolved_tx,
                )
                .await?;
                if hit_batch {
                    tokio::task::yield_now().await;
                }
            }
            res = wait_optional_readable(upstream_v4.as_ref()), if upstream_v4.is_some() => {
                res?;
                if let Some(sock) = upstream_v4.as_ref() {
                    let hit_batch = drain_upstream_udp(sock, &client_udp, client_udp_addr).await?;
                    if hit_batch {
                        tokio::task::yield_now().await;
                    }
                }
            }
            res = wait_optional_readable(upstream_v6.as_ref()), if upstream_v6.is_some() => {
                res?;
                if let Some(sock) = upstream_v6.as_ref() {
                    let hit_batch = drain_upstream_udp(sock, &client_udp, client_udp_addr).await?;
                    if hit_batch {
                        tokio::task::yield_now().await;
                    }
                }
            }
            Some(resolved) = resolved_rx.recv() => {
                send_upstream_addrs(
                    &mut upstream_v4,
                    &mut upstream_v6,
                    &resolved.addrs,
                    &resolved.payload,
                )
                .await;
            }
        }
    }
}

async fn wait_optional_readable(socket: Option<&UdpSocket>) -> io::Result<()> {
    match socket {
        Some(sock) => sock.readable().await,
        None => std::future::pending().await,
    }
}

/// Drains up to `MAX_UDP_BATCH` datagrams from the client-facing UDP socket.
/// Returns `Ok(true)` if the batch limit was reached (caller should yield).
async fn drain_client_udp(
    client_udp: &UdpSocket,
    allowed_client_ip: IpAddr,
    client_udp_addr: &mut Option<SocketAddr>,
    upstream_v4: &mut Option<UdpSocket>,
    upstream_v6: &mut Option<UdpSocket>,
    resolved_tx: &mpsc::Sender<ResolvedDatagram>,
) -> io::Result<bool> {
    let mut buf = PooledBuf::take();
    for _ in 0..MAX_UDP_BATCH {
        let (len, src) = match client_udp.try_recv_from(buf.as_mut_slice()) {
            Ok(packet) => packet,
            Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(error) if is_transient_udp_recv_error(&error) => continue,
            Err(error) => return Err(error),
        };

        // RFC 1928 Section 7: drop datagrams from any source IP other than the
        // client IP associated with the TCP control connection.
        if src.ip() != allowed_client_ip || src.port() == 0 {
            continue;
        }

        let Some((target, payload)) = parse_udp_request(&buf.as_slice()[..len]) else {
            continue;
        };

        *client_udp_addr = Some(src);

        match target {
            UdpTarget::Addr(dest) => {
                let _ = send_upstream(upstream_v4, upstream_v6, dest, payload).await;
            }
            UdpTarget::Domain(domain, port) => {
                forward_domain_datagram(
                    upstream_v4,
                    upstream_v6,
                    resolved_tx,
                    domain,
                    port,
                    payload,
                )
                .await;
            }
        }
    }
    Ok(true)
}

async fn forward_domain_datagram(
    upstream_v4: &mut Option<UdpSocket>,
    upstream_v6: &mut Option<UdpSocket>,
    resolved_tx: &mpsc::Sender<ResolvedDatagram>,
    domain: &str,
    port: u16,
    payload: &[u8],
) {
    match dns::Resolver.resolve_cached_ips(domain) {
        Some(Ok(CachedIps::Literal(ip))) => {
            if !ip.is_unspecified() {
                let _ = send_upstream(
                    upstream_v4,
                    upstream_v6,
                    SocketAddr::new(ip, port),
                    payload,
                )
                .await;
            }
        }
        Some(Ok(CachedIps::Cached(ips))) => {
            send_upstream_ips(upstream_v4, upstream_v6, &ips, port, payload).await;
        }
        Some(Err(_)) => {
            // Cached negative DNS result (e.g. NXDOMAIN): drop silently.
        }
        None => {
            // Cache miss or system DNS: resolve asynchronously without
            // stalling the UDP relay loop, bounded by channel capacity.
            let Ok(permit) = resolved_tx.clone().try_reserve_owned() else {
                return;
            };
            let domain = domain.to_owned();
            let payload = payload.to_vec();
            tokio::spawn(async move {
                if let Ok(Ok(addrs)) =
                    timeout(UDP_DNS_TIMEOUT, dns::Resolver.resolve(&domain, port)).await
                {
                    if !addrs.is_empty() {
                        permit.send(ResolvedDatagram { addrs, payload });
                    }
                }
            });
        }
    }
}

/// Drains up to `MAX_UDP_BATCH` reply datagrams from an upstream UDP socket,
/// prepends the SOCKS5 UDP header in-place, and forwards to the client.
async fn drain_upstream_udp(
    upstream: &UdpSocket,
    client_udp: &UdpSocket,
    client_udp_addr: Option<SocketAddr>,
) -> io::Result<bool> {
    let mut buf = PooledBuf::take();
    for _ in 0..MAX_UDP_BATCH {
        let (len, remote) =
            match upstream.try_recv_from(&mut buf.as_mut_slice()[UDP_REPLY_HEADROOM..]) {
                Ok(packet) => packet,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(error) if is_transient_udp_recv_error(&error) => continue,
                Err(error) => return Err(error),
            };

        let Some(client_addr) = client_udp_addr else {
            continue;
        };

        let start = write_udp_reply_header(buf.as_mut_slice(), remote);
        let _ = send_datagram(
            client_udp,
            &buf.as_slice()[start..UDP_REPLY_HEADROOM + len],
            client_addr,
        )
        .await;
    }
    Ok(true)
}

async fn send_upstream_ips(
    upstream_v4: &mut Option<UdpSocket>,
    upstream_v6: &mut Option<UdpSocket>,
    ips: &[IpAddr],
    port: u16,
    payload: &[u8],
) {
    if ips.is_empty() {
        return;
    }
    if ips.len() == 1 {
        let ip = ips[0];
        if !ip.is_unspecified() {
            let _ = send_upstream(
                upstream_v4,
                upstream_v6,
                SocketAddr::new(ip, port),
                payload,
            )
            .await;
        }
        return;
    }

    let Some(first_ip) = crate::pick_healthy_ip(ips) else {
        return;
    };

    match send_upstream(
        upstream_v4,
        upstream_v6,
        SocketAddr::new(first_ip, port),
        payload,
    )
    .await
    {
        Ok(()) => {}
        Err(err @ (UpstreamSendError::FamilyUnavailable | UpstreamSendError::RoutingError)) => {
            crate::mark_ip_failed(first_ip);
            // Prefer an alternate IP family first; on routing errors, also
            // allow falling back to a different IP of the same family.
            let fallback_ip = ips
                .iter()
                .copied()
                .find(|ip| !ip.is_unspecified() && ip.is_ipv6() != first_ip.is_ipv6())
                .or_else(|| {
                    matches!(err, UpstreamSendError::RoutingError).then(|| {
                        ips.iter()
                            .copied()
                            .find(|ip| !ip.is_unspecified() && *ip != first_ip)
                    })?
                });
            if let Some(fallback_ip) = fallback_ip {
                let _ = send_upstream(
                    upstream_v4,
                    upstream_v6,
                    SocketAddr::new(fallback_ip, port),
                    payload,
                )
                .await;
            }
        }
        Err(UpstreamSendError::Other) => {}
    }
}

async fn send_upstream_addrs(
    upstream_v4: &mut Option<UdpSocket>,
    upstream_v6: &mut Option<UdpSocket>,
    addrs: &[SocketAddr],
    payload: &[u8],
) {
    let ordered = crate::order_targets(addrs);
    let Some(first) = ordered
        .iter()
        .copied()
        .find(|addr| !addr.ip().is_unspecified() && addr.port() != 0)
    else {
        return;
    };

    match send_upstream(upstream_v4, upstream_v6, first, payload).await {
        Ok(()) => {}
        Err(err @ (UpstreamSendError::FamilyUnavailable | UpstreamSendError::RoutingError)) => {
            crate::mark_ip_failed(first.ip());
            let fallback = ordered
                .iter()
                .copied()
                .find(|addr| {
                    !addr.ip().is_unspecified()
                        && addr.port() != 0
                        && addr.is_ipv6() != first.is_ipv6()
                })
                .or_else(|| {
                    matches!(err, UpstreamSendError::RoutingError).then(|| {
                        ordered.iter().copied().find(|addr| {
                            !addr.ip().is_unspecified() && addr.port() != 0 && *addr != first
                        })
                    })?
                });
            if let Some(fallback) = fallback {
                let _ = send_upstream(upstream_v4, upstream_v6, fallback, payload).await;
            }
        }
        Err(UpstreamSendError::Other) => {}
    }
}

async fn send_upstream(
    upstream_v4: &mut Option<UdpSocket>,
    upstream_v6: &mut Option<UdpSocket>,
    target: SocketAddr,
    payload: &[u8],
) -> Result<(), UpstreamSendError> {
    let socket = match target {
        SocketAddr::V4(_) => ensure_upstream(upstream_v4, false).await?,
        SocketAddr::V6(_) => ensure_upstream(upstream_v6, true).await?,
    };
    send_datagram(socket, payload, target).await.map_err(|error| {
        if matches!(
            error.kind(),
            ErrorKind::NetworkUnreachable
                | ErrorKind::HostUnreachable
                | ErrorKind::AddrNotAvailable
                | ErrorKind::Unsupported
        ) {
            UpstreamSendError::RoutingError
        } else {
            UpstreamSendError::Other
        }
    })
}

async fn ensure_upstream(
    slot: &mut Option<UdpSocket>,
    ipv6: bool,
) -> Result<&UdpSocket, UpstreamSendError> {
    if slot.is_none() {
        let bind_addr = if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = UdpSocket::bind(bind_addr)
            .await
            .map_err(|_| UpstreamSendError::FamilyUnavailable)?;
        *slot = Some(sock);
    }
    Ok(slot.as_ref().expect("upstream socket initialized"))
}

async fn send_datagram(socket: &UdpSocket, data: &[u8], target: SocketAddr) -> io::Result<()> {
    match socket.try_send_to(data, target) {
        Ok(_) => Ok(()),
        Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
            timeout(UDP_SEND_TIMEOUT, socket.send_to(data, target))
                .await
                .map_err(|_| io::Error::new(ErrorKind::TimedOut, "UDP send timed out"))??;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

fn is_transient_udp_recv_error(error: &io::Error) -> bool {
    // On Windows, an ICMP Port Unreachable for a prior `send_to` surfaces as
    // `WSAECONNRESET` (ConnectionReset) on the next `recv_from`, and oversized
    // datagrams surface as `WSAEMSGSIZE` (10040).
    let is_windows_msgsize = cfg!(windows) && error.raw_os_error() == Some(10040);
    is_windows_msgsize
        || matches!(
            error.kind(),
            ErrorKind::Interrupted
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionRefused
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::PermissionDenied
        )
}

/// Parses a SOCKS5 UDP request datagram (RFC 1928 Section 7).
///
/// Drops any datagram with non-zero `RSV` or `FRAG`, unsupported `ATYP`,
/// invalid domain encoding, unspecified IP destination, or destination port 0.
pub(crate) fn parse_udp_request(packet: &[u8]) -> Option<(UdpTarget<'_>, &[u8])> {
    if packet.len() < 4 || packet[0] != 0x00 || packet[1] != 0x00 || packet[2] != 0x00 {
        return None;
    }
    match packet[3] {
        0x01 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = IpAddr::from([packet[4], packet[5], packet[6], packet[7]]);
            let port = u16::from_be_bytes([packet[8], packet[9]]);
            if port == 0 || ip.is_unspecified() {
                return None;
            }
            Some((UdpTarget::Addr(SocketAddr::new(ip, port)), &packet[10..]))
        }
        0x04 => {
            if packet.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = packet[4..20].try_into().ok()?;
            let ip = IpAddr::from(octets);
            let port = u16::from_be_bytes([packet[20], packet[21]]);
            if port == 0 || ip.is_unspecified() {
                return None;
            }
            Some((UdpTarget::Addr(SocketAddr::new(ip, port)), &packet[22..]))
        }
        0x03 => {
            if packet.len() < 5 {
                return None;
            }
            let domain_len = packet[4] as usize;
            if domain_len == 0 || domain_len > MAX_CONNECT_HOST {
                return None;
            }
            let header_len = 5 + domain_len + 2;
            if packet.len() < header_len {
                return None;
            }
            let domain = std::str::from_utf8(&packet[5..5 + domain_len]).ok()?;
            let port = u16::from_be_bytes([packet[5 + domain_len], packet[6 + domain_len]]);
            if port == 0 {
                return None;
            }
            Some((UdpTarget::Domain(domain, port), &packet[header_len..]))
        }
        _ => None,
    }
}

/// Writes the SOCKS5 UDP reply header immediately before `buf[UDP_REPLY_HEADROOM..]`
/// and returns the starting offset of the encapsulated datagram.
pub(crate) fn write_udp_reply_header(buf: &mut [u8], remote: SocketAddr) -> usize {
    debug_assert!(buf.len() >= UDP_REPLY_HEADROOM);
    match remote {
        SocketAddr::V4(v4) => {
            let start = UDP_REPLY_HEADROOM - 10;
            buf[start] = 0x00;
            buf[start + 1] = 0x00;
            buf[start + 2] = 0x00;
            buf[start + 3] = 0x01;
            buf[start + 4..start + 8].copy_from_slice(&v4.ip().octets());
            buf[start + 8..start + 10].copy_from_slice(&v4.port().to_be_bytes());
            start
        }
        SocketAddr::V6(v6) => {
            let start = UDP_REPLY_HEADROOM - 22;
            buf[start] = 0x00;
            buf[start + 1] = 0x00;
            buf[start + 2] = 0x00;
            buf[start + 3] = 0x04;
            buf[start + 4..start + 20].copy_from_slice(&v6.ip().octets());
            buf[start + 20..start + 22].copy_from_slice(&v6.port().to_be_bytes());
            start
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Options, handle_client};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn build_udp_packet_addr(dest: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x00, 0x00, 0x00];
        match dest {
            SocketAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    fn build_udp_packet_domain(domain: &str, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x00, 0x00, 0x00, 0x03, domain.len() as u8];
        out.extend_from_slice(domain.as_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    async fn socks5_udp_associate(
        proxy_addr: SocketAddr,
        req_body: &[u8],
    ) -> (TcpStream, SocketAddr) {
        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut auth = [0u8; 2];
        tcp.read_exact(&mut auth).await.unwrap();
        assert_eq!(auth, [0x05, 0x00]);

        tcp.write_all(req_body).await.unwrap();
        let mut head = [0u8; 4];
        tcp.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x05);
        assert_eq!(head[1], 0x00);
        assert_eq!(head[2], 0x00);

        let relay_addr = match head[3] {
            0x01 => {
                let mut rest = [0u8; 6];
                tcp.read_exact(&mut rest).await.unwrap();
                let ip = IpAddr::from([rest[0], rest[1], rest[2], rest[3]]);
                let port = u16::from_be_bytes([rest[4], rest[5]]);
                SocketAddr::new(ip, port)
            }
            0x04 => {
                let mut rest = [0u8; 18];
                tcp.read_exact(&mut rest).await.unwrap();
                let ip = IpAddr::from(<[u8; 16]>::try_from(&rest[..16]).unwrap());
                let port = u16::from_be_bytes([rest[16], rest[17]]);
                SocketAddr::new(ip, port)
            }
            other => panic!("unexpected BND ATYP 0x{other:02x}"),
        };
        (tcp, relay_addr)
    }

    async fn spawn_proxy_once(bind: &str) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind(bind).await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (client, _) = listener.accept().await.unwrap();
            let options = Options {
                listen: proxy_addr,
                fragment_size: 100,
                system_dns: false,
            };
            handle_client(client, &options).await
        });
        (proxy_addr, handle)
    }

    #[test]
    fn parses_ipv4_ipv6_domain_and_empty_udp_packets() {
        let v4_dest: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let pkt = build_udp_packet_addr(v4_dest, b"hello");
        assert_eq!(parse_udp_request(&pkt), Some((UdpTarget::Addr(v4_dest), b"hello".as_slice())));

        // Empty (0-byte) UDP datagrams are valid (e.g., NAT keepalives).
        let empty_pkt = build_udp_packet_addr(v4_dest, b"");
        assert_eq!(parse_udp_request(&empty_pkt), Some((UdpTarget::Addr(v4_dest), b"".as_slice())));

        let v6_dest: SocketAddr = "[2001:db8::42]:443".parse().unwrap();
        let v6_pkt = build_udp_packet_addr(v6_dest, b"quic");
        assert_eq!(parse_udp_request(&v6_pkt), Some((UdpTarget::Addr(v6_dest), b"quic".as_slice())));

        let dom_pkt = build_udp_packet_domain("example.com", 53, b"\x12\x34");
        assert_eq!(
            parse_udp_request(&dom_pkt),
            Some((UdpTarget::Domain("example.com", 53), b"\x12\x34".as_slice()))
        );
    }

    #[test]
    fn rejects_malformed_and_fragmented_udp_packets() {
        // Truncated
        assert!(parse_udp_request(&[]).is_none());
        assert!(parse_udp_request(&[0, 0, 0]).is_none());
        assert!(parse_udp_request(&[0, 0, 0, 0x01, 127, 0, 0, 1, 0]).is_none());
        assert!(parse_udp_request(&[0, 0, 0, 0x04, 0, 0, 0, 0]).is_none());
        assert!(parse_udp_request(&[0, 0, 0, 0x03, 5, b'a', b'b']).is_none());

        // Non-zero RSV or FRAG (RFC 1928 Section 7 MUST drop FRAG != 0)
        assert!(parse_udp_request(&[0x01, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0, 53]).is_none());
        assert!(parse_udp_request(&[0x00, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0, 53]).is_none());
        assert!(parse_udp_request(&[0x00, 0x00, 0x01, 0x01, 1, 2, 3, 4, 0, 53]).is_none());

        // Unknown ATYP
        assert!(parse_udp_request(&[0x00, 0x00, 0x00, 0x09, 1, 2, 3, 4, 0, 53]).is_none());

        // Unspecified IP or port 0
        assert!(parse_udp_request(&[0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 53]).is_none());
        assert!(parse_udp_request(&[0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).is_none());
        let mut v6_unspec = vec![0x00, 0x00, 0x00, 0x04];
        v6_unspec.extend_from_slice(&[0u8; 16]);
        v6_unspec.extend_from_slice(&53u16.to_be_bytes());
        assert!(parse_udp_request(&v6_unspec).is_none());

        // Invalid domain (zero length, port 0, invalid UTF-8)
        assert!(parse_udp_request(&[0x00, 0x00, 0x00, 0x03, 0, 0, 53]).is_none());
        assert!(parse_udp_request(&[0x00, 0x00, 0x00, 0x03, 1, b'a', 0, 0]).is_none());
        assert!(parse_udp_request(&[0x00, 0x00, 0x00, 0x03, 2, 0xff, 0xfe, 0, 53]).is_none());
    }

    #[test]
    fn encodes_udp_reply_headers_in_place_for_v4_and_v6() {
        let mut buf = [0u8; 64];
        buf[UDP_REPLY_HEADROOM..UDP_REPLY_HEADROOM + 4].copy_from_slice(b"PONG");

        let v4: SocketAddr = "198.51.100.7:8053".parse().unwrap();
        let start = write_udp_reply_header(&mut buf, v4);
        assert_eq!(start, 12);
        assert_eq!(
            parse_udp_request(&buf[start..UDP_REPLY_HEADROOM + 4]),
            Some((UdpTarget::Addr(v4), b"PONG".as_slice()))
        );

        let v6: SocketAddr = "[2001:db8::99]:443".parse().unwrap();
        let start = write_udp_reply_header(&mut buf, v6);
        assert_eq!(start, 0);
        assert_eq!(
            parse_udp_request(&buf[start..UDP_REPLY_HEADROOM + 4]),
            Some((UdpTarget::Addr(v6), b"PONG".as_slice()))
        );
    }

    #[tokio::test]
    async fn udp_associate_ipv4_bidirectional_and_empty_datagram_and_teardown() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            for _ in 0..2 {
                let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let (proxy_addr, proxy_task) = spawn_proxy_once("127.0.0.1:0").await;
        let (tcp, relay_addr) =
            socks5_udp_associate(proxy_addr, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        assert_eq!(relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(relay_addr.port(), 0);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Normal payload
        let req = build_udp_packet_addr(echo_addr, b"hello udp");
        client_udp.send_to(&req, relay_addr).await.unwrap();
        let mut resp = [0u8; 1024];
        let (n, from) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, relay_addr);
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_addr), b"hello udp".as_slice()))
        );

        // 2. Empty 0-byte payload
        let empty_req = build_udp_packet_addr(echo_addr, b"");
        client_udp.send_to(&empty_req, relay_addr).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_addr), b"".as_slice()))
        );

        // Closing the TCP control connection terminates the UDP association.
        drop(tcp);
        timeout(Duration::from_secs(3), proxy_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_associate_full_cone_nat_reuses_upstream_port_and_accepts_third_party() {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s1_addr = s1.local_addr().unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s2_addr = s2.local_addr().unwrap();
        let s3 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s3_addr = s3.local_addr().unwrap();

        let (proxy_addr, proxy_task) = spawn_proxy_once("127.0.0.1:0").await;
        let (tcp, relay_addr) =
            socks5_udp_associate(proxy_addr, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Send to S1 and S2 via the same association.
        client_udp
            .send_to(&build_udp_packet_addr(s1_addr, b"one"), relay_addr)
            .await
            .unwrap();
        client_udp
            .send_to(&build_udp_packet_addr(s2_addr, b"two"), relay_addr)
            .await
            .unwrap();

        let mut b1 = [0u8; 64];
        let (n1, seen_by_s1) = timeout(Duration::from_secs(3), s1.recv_from(&mut b1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b1[..n1], b"one");

        let mut b2 = [0u8; 64];
        let (n2, seen_by_s2) = timeout(Duration::from_secs(3), s2.recv_from(&mut b2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b2[..n2], b"two");

        // Endpoint-Independent Mapping: both servers see the exact same source socket.
        assert_eq!(seen_by_s1, seen_by_s2);

        // Full-Cone: a third peer S3 sending to that mapped address reaches the client.
        s3.send_to(b"from-s3", seen_by_s1).await.unwrap();
        let mut resp = [0u8; 128];
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(s3_addr), b"from-s3".as_slice()))
        );

        drop(tcp);
        proxy_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn udp_associate_resolves_domain_literal_cached_and_nonblocking_async() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            for _ in 0..4 {
                let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let (proxy_addr, proxy_task) = spawn_proxy_once("127.0.0.1:0").await;
        let (tcp, relay_addr) =
            socks5_udp_associate(proxy_addr, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut resp = [0u8; 1024];

        // 1. Literal IP encoded as ATYP=0x03 domain
        client_udp
            .send_to(
                &build_udp_packet_domain("127.0.0.1", echo_addr.port(), b"literal"),
                relay_addr,
            )
            .await
            .unwrap();
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_addr), b"literal".as_slice()))
        );

        // 2. Cached encrypted-DNS domain fast path
        let _cache_guard =
            dns::insert_test_cache("udp-cached-domain.invalid", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        client_udp
            .send_to(
                &build_udp_packet_domain("UDP-Cached-Domain.Invalid.", echo_addr.port(), b"cached"),
                relay_addr,
            )
            .await
            .unwrap();
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_addr), b"cached".as_slice()))
        );

        // 3. Async cache-miss path: must NOT block other UDP traffic while pending.
        let inflight = dns::register_test_inflight("udp-async-domain.invalid");
        client_udp
            .send_to(
                &build_udp_packet_domain("udp-async-domain.invalid", echo_addr.port(), b"async"),
                relay_addr,
            )
            .await
            .unwrap();

        // While DNS is still unresolved, an IPv4 packet must flow immediately.
        client_udp
            .send_to(&build_udp_packet_addr(echo_addr, b"fast-bypass"), relay_addr)
            .await
            .unwrap();
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_addr), b"fast-bypass".as_slice()))
        );

        // Complete the async DNS lookup and verify the queued datagram arrives.
        inflight.complete(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_addr), b"async".as_slice()))
        );

        drop(tcp);
        proxy_task.await.unwrap().unwrap();
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_associate_handles_ipv6_and_cross_family_relay() {
        // Gracefully skip on environments without IPv6 loopback.
        let Ok(echo_v6) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let echo_v6_addr = echo_v6.local_addr().unwrap();
        let echo_v6_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = echo_v6.recv_from(&mut buf).await.unwrap();
            echo_v6.send_to(&buf[..n], peer).await.unwrap();
        });

        // 1. IPv4 TCP control -> IPv6 UDP upstream
        let (proxy_v4, task_v4) = spawn_proxy_once("127.0.0.1:0").await;
        let (tcp_v4, relay_v4) =
            socks5_udp_associate(proxy_v4, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        let client_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_v4
            .send_to(&build_udp_packet_addr(echo_v6_addr, b"v4-to-v6"), relay_v4)
            .await
            .unwrap();
        let mut resp = [0u8; 256];
        let (n, _) = timeout(Duration::from_secs(3), client_v4.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_v6_addr), b"v4-to-v6".as_slice()))
        );
        drop(tcp_v4);
        task_v4.await.unwrap().unwrap();
        echo_v6_task.await.unwrap();

        // 2. IPv6 TCP control ([::1]) -> IPv4 UDP upstream
        let echo_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_v4_addr = echo_v4.local_addr().unwrap();
        let echo_v4_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = echo_v4.recv_from(&mut buf).await.unwrap();
            echo_v4.send_to(&buf[..n], peer).await.unwrap();
        });

        let (proxy_v6, task_v6) = spawn_proxy_once("[::1]:0").await;
        let mut req_v6 = vec![0x05, 0x03, 0x00, 0x04];
        req_v6.extend_from_slice(&[0u8; 18]);
        let (tcp_v6, relay_v6) = socks5_udp_associate(proxy_v6, &req_v6).await;
        assert_eq!(relay_v6.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));

        let client_v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        client_v6
            .send_to(&build_udp_packet_addr(echo_v4_addr, b"v6-to-v4"), relay_v6)
            .await
            .unwrap();
        let (n, _) = timeout(Duration::from_secs(3), client_v6.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            parse_udp_request(&resp[..n]),
            Some((UdpTarget::Addr(echo_v4_addr), b"v6-to-v4".as_slice()))
        );
        drop(tcp_v6);
        task_v6.await.unwrap().unwrap();
        echo_v4_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_associate_survives_malformed_packets_unreachable_port_and_bursts() {
        // Reserve a closed UDP port to trigger ICMP Port Unreachable / WSAECONNRESET.
        let dead_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_udp.local_addr().unwrap();
        drop(dead_udp);

        const BURST: usize = 36; // > MAX_UDP_BATCH (16)
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for _ in 0..BURST {
                let (n, peer) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let (proxy_addr, proxy_task) = spawn_proxy_once("127.0.0.1:0").await;
        // Also test ATYP=0x03 domain hint in the UDP ASSOCIATE TCP request itself.
        let mut req = vec![0x05, 0x03, 0x00, 0x03, 9];
        req.extend_from_slice(b"localhost");
        req.extend_from_slice(&0u16.to_be_bytes());
        let (tcp, relay_addr) = socks5_udp_associate(proxy_addr, &req).await;

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let intruder_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Send a malformed FRAG=1 packet from another local socket first, plus
        // a packet to a dead UDP port.
        let mut bad_frag = build_udp_packet_addr(echo_addr, b"drop-me");
        bad_frag[2] = 0x01;
        intruder_udp.send_to(&bad_frag, relay_addr).await.unwrap();
        client_udp
            .send_to(&build_udp_packet_addr(dead_addr, b"icmp"), relay_addr)
            .await
            .unwrap();

        // Send a burst exceeding MAX_UDP_BATCH and verify all datagrams arrive.
        for i in 0..BURST {
            let msg = format!("pkt-{i:02}");
            client_udp
                .send_to(&build_udp_packet_addr(echo_addr, msg.as_bytes()), relay_addr)
                .await
                .unwrap();
        }

        let mut received = Vec::with_capacity(BURST);
        let mut resp = [0u8; 256];
        for _ in 0..BURST {
            let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut resp))
                .await
                .unwrap()
                .unwrap();
            let (target, payload) = parse_udp_request(&resp[..n]).unwrap();
            assert_eq!(target, UdpTarget::Addr(echo_addr));
            received.push(String::from_utf8(payload.to_vec()).unwrap());
        }
        received.sort();
        let expected: Vec<String> = (0..BURST).map(|i| format!("pkt-{i:02}")).collect();
        assert_eq!(received, expected);

        drop(tcp);
        proxy_task.await.unwrap().unwrap();
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_associate_rejects_bad_atyp_and_excessive_tcp_control_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let options = Options {
                listen: proxy_addr,
                fragment_size: 100,
                system_dns: false,
            };
            let (c1, _) = listener.accept().await.unwrap();
            let r1 = handle_client(c1, &options).await;
            let (c2, _) = listener.accept().await.unwrap();
            let r2 = handle_client(c2, &options).await;
            (r1, r2)
        });

        // 1. Invalid ATYP=0x09 in UDP ASSOCIATE -> reply 0x08
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut r = [0u8; 2];
        c1.read_exact(&mut r).await.unwrap();
        c1.write_all(&[0x05, 0x03, 0x00, 0x09]).await.unwrap();
        let mut fail = [0u8; 10];
        c1.read_exact(&mut fail).await.unwrap();
        assert_eq!(fail[1], 0x08);
        drop(c1);

        // 2. Flooding TCP control stream after UDP ASSOCIATE closes cleanly with InvalidData
        let (mut c2, _relay) =
            socks5_udp_associate(proxy_addr, &[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        let junk = vec![0x41u8; MAX_STRAY_TCP_BYTES + 128];
        let _ = c2.write_all(&junk).await;
        drop(c2);

        let (r1, r2) = timeout(Duration::from_secs(3), proxy_task)
            .await
            .unwrap()
            .unwrap();
        assert!(r1.is_err());
        assert_eq!(r2.unwrap_err().kind(), ErrorKind::InvalidData);
    }
}
