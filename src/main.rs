use std::env;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

mod dns;
mod service;

const DEFAULT_LISTEN: &str = "127.0.0.1:1080";
const MAX_CONNECT_HOST: usize = 255;
const MAX_CLIENT_HELLO: usize = 1024 * 1024;
const TLS_RECORD_HEADER: usize = 5;
const TLS_MAX_FRAGMENT: usize = 16_384;
const DEFAULT_FRAGMENT_SIZE: usize = 100;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const RELAY_BUFFER_SIZE: usize = 64 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 512;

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
    let listener = TcpListener::bind(options.listen)?;
    eprintln!(
        "SOCKS5 listening on {}; TLS ClientHello record fragment size: {} bytes; DNS: {}",
        listener.local_addr()?,
        options.fragment_size,
        if options.system_dns {
            "system"
        } else {
            "encrypted"
        }
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(client) => {
                let Some(conn_guard) = ActiveConnectionGuard::try_acquire() else {
                    eprintln!(
                        "rejecting connection: reached limit of {MAX_CONCURRENT_CONNECTIONS} active connections"
                    );
                    continue;
                };
                let options = options.clone();
                if let Err(error) = thread::Builder::new().spawn(move || {
                    let _guard = conn_guard;
                    if let Err(error) = handle_client(client, &options) {
                        eprintln!("client error: {error}");
                    }
                }) {
                    eprintln!("spawn error: {error}");
                }
            }
            Err(error) => eprintln!("accept error: {error}"),
        }
    }
    Ok(())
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

fn handle_client(mut client: TcpStream, options: &Options) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    client.set_read_timeout(Some(DEFAULT_IO_TIMEOUT))?;
    client.set_write_timeout(Some(DEFAULT_IO_TIMEOUT))?;

    socks5_handshake(&mut client)?;
    let targets = match socks5_connect(&mut client, options.system_dns) {
        Ok(targets) => targets,
        Err(failure) => {
            // Tell the client why instead of just closing the socket, so it
            // can fall back quickly (e.g. QUIC -> TCP on 0x07).
            let _ = socks5_failure(&mut client, failure.reply_code);
            return Err(failure.error);
        }
    };
    let upstream = match connect_any(&targets) {
        Ok(upstream) => upstream,
        Err(error) => {
            let _ = socks5_failure(&mut client, socks5_reply_code(&error));
            return Err(error);
        }
    };
    let _ = upstream.set_nodelay(true);

    socks5_success(&mut client, &upstream.local_addr()?)?;
    // Timeouts protect only SOCKS negotiation and the initial ClientHello
    // assembly. Once the tunnel is established, idle long-lived connections
    // are allowed.
    client.set_read_timeout(None)?;
    client.set_write_timeout(None)?;
    upstream.set_read_timeout(None)?;
    upstream.set_write_timeout(None)?;
    relay_with_fragmented_client_hello(client, upstream, options.fragment_size)
}

fn socks5_handshake(stream: &mut TcpStream) -> io::Result<()> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;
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
    let mut methods = [0u8; 255];
    stream.read_exact(&mut methods[..methods_len])?;
    if !methods[..methods_len].contains(&0x00) {
        stream.write_all(&[0x05, 0xff])?;
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "SOCKS5 requires no-auth method",
        ));
    }
    stream.write_all(&[0x05, 0x00])
}

/// Try every resolved address in order (IPv4 first); an unreachable IPv6
/// address or a dead A record no longer fails the whole request.
fn connect_any(targets: &[SocketAddr]) -> io::Result<TcpStream> {
    let mut last_error = None;
    for (position, target) in targets.iter().enumerate() {
        let timeout = if position + 1 == targets.len() {
            DEFAULT_IO_TIMEOUT
        } else {
            Duration::from_secs(5)
        };
        match TcpStream::connect_timeout(target, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error
        .unwrap_or_else(|| io::Error::new(ErrorKind::NotFound, "no address to connect to")))
}

fn socks5_reply_code(error: &io::Error) -> u8 {
    match error.kind() {
        ErrorKind::NetworkUnreachable => 0x03, // network unreachable
        ErrorKind::HostUnreachable | ErrorKind::NotFound | ErrorKind::TimedOut => 0x04, // host unreachable
        ErrorKind::ConnectionRefused => 0x05, // connection refused
        _ => 0x01,                            // general SOCKS server failure
    }
}

fn socks5_failure(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
}

fn socks5_connect(stream: &mut TcpStream, system_dns: bool) -> Result<Vec<SocketAddr>, SocksFailure> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .map_err(SocksFailure::from_io)?;
    if header[0] != 0x05 || header[2] != 0x00 {
        return Err(SocksFailure::new(
            0x01,
            io::Error::new(ErrorKind::InvalidData, "unsupported SOCKS5 request"),
        ));
    }
    if header[1] != 0x01 {
        // 0x02 BIND, 0x03 UDP ASSOCIATE: only CONNECT is implemented.
        return Err(SocksFailure::new(
            0x07,
            io::Error::new(
                ErrorKind::Unsupported,
                format!("unsupported SOCKS5 command 0x{:02x}", header[1]),
            ),
        ));
    }

    let target = match header[3] {
        0x01 => {
            let mut address = [0u8; 4];
            stream
                .read_exact(&mut address)
                .map_err(SocksFailure::from_io)?;
            IpAddr::from(address)
        }
        0x04 => {
            let mut address = [0u8; 16];
            stream
                .read_exact(&mut address)
                .map_err(SocksFailure::from_io)?;
            IpAddr::from(address)
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream
                .read_exact(&mut length)
                .map_err(SocksFailure::from_io)?;
            let length = length[0] as usize;
            if length == 0 || length > MAX_CONNECT_HOST {
                return Err(SocksFailure::new(
                    0x01,
                    io::Error::new(ErrorKind::InvalidInput, "invalid SOCKS5 domain length"),
                ));
            }
            let mut domain_buf = [0u8; MAX_CONNECT_HOST];
            stream
                .read_exact(&mut domain_buf[..length])
                .map_err(SocksFailure::from_io)?;
            let domain = std::str::from_utf8(&domain_buf[..length]).map_err(|_| {
                SocksFailure::new(
                    0x01,
                    io::Error::new(ErrorKind::InvalidInput, "SOCKS5 domain is not UTF-8"),
                )
            })?;
            let port = read_port(stream).map_err(SocksFailure::from_io)?;
            let addresses = dns::Resolver
                .resolve(domain, port)
                .map_err(SocksFailure::from_io)?;
            if addresses.is_empty() {
                let kind_label = if system_dns {
                    "system DNS"
                } else {
                    "encrypted DNS"
                };
                return Err(SocksFailure::new(
                    0x04,
                    io::Error::new(ErrorKind::NotFound, format!("{kind_label} returned no address")),
                ));
            }
            return Ok(addresses);
        }
        atyp => {
            return Err(SocksFailure::new(
                0x08,
                io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("unsupported SOCKS5 address type 0x{atyp:02x}"),
                ),
            ));
        }
    };
    let port = read_port(stream).map_err(SocksFailure::from_io)?;
    Ok(vec![SocketAddr::new(target, port)])
}

fn read_port(stream: &mut TcpStream) -> io::Result<u16> {
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok(u16::from_be_bytes(port))
}

fn socks5_success(stream: &mut TcpStream, bind: &SocketAddr) -> io::Result<()> {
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
    stream.write_all(&response[..len])
}

fn relay_with_fragmented_client_hello(
    mut client: TcpStream,
    mut upstream: TcpStream,
    fragment_size: usize,
) -> io::Result<()> {
    // Start the server-to-client pump immediately so server-speaks-first
    // protocols (SSH, SMTP, MySQL, etc.) never deadlock waiting for the client
    // to send bytes first. Running the upload path on the current thread also
    // keeps each connection to 2 OS threads instead of 3.
    let mut upstream_read = upstream.try_clone()?;
    let mut client_write = client.try_clone()?;
    let download = thread::spawn(move || -> io::Result<()> {
        let result = relay_copy(&mut upstream_read, &mut client_write);
        match &result {
            Ok(()) => {
                let _ = client_write.shutdown(Shutdown::Write);
            }
            Err(_) => {
                let _ = client_write.shutdown(Shutdown::Both);
                let _ = upstream_read.shutdown(Shutdown::Both);
            }
        }
        result
    });

    let upload_result = (|| -> io::Result<()> {
        let mut initial = Vec::with_capacity(4096);
        let mut buffer = [0u8; 16 * 1024];
        let mut hello_timeout_set = false;

        let eof_before_complete = loop {
            if initial.len() > MAX_CLIENT_HELLO {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "TLS ClientHello exceeds 1 MiB",
                ));
            }
            let bytes = match client.read(&mut buffer) {
                Ok(n) => n,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if bytes == 0 {
                break true;
            }
            initial.extend_from_slice(&buffer[..bytes]);
            match fragment_client_hello_parts(&initial, fragment_size)? {
                Some(InitialPayload::Passthrough) => {
                    write_all_interrupt_safe(&mut upstream, &initial)?;
                    break false;
                }
                Some(InitialPayload::Fragmented { records, tail }) => {
                    // Write each TLS record separately (with TCP_NODELAY) so
                    // records are less likely to be coalesced into a single TCP
                    // segment.
                    for record in records {
                        write_all_interrupt_safe(&mut upstream, &record)?;
                    }
                    if !tail.is_empty() {
                        write_all_interrupt_safe(&mut upstream, &tail)?;
                    }
                    break false;
                }
                None => {
                    if !hello_timeout_set {
                        client.set_read_timeout(Some(CLIENT_HELLO_TIMEOUT))?;
                        hello_timeout_set = true;
                    }
                }
            }
        };

        if hello_timeout_set {
            client.set_read_timeout(None)?;
        }

        if eof_before_complete {
            if !initial.is_empty() {
                write_all_interrupt_safe(&mut upstream, &initial)?;
            }
        } else {
            relay_copy(&mut client, &mut upstream)?;
        }
        let _ = upstream.shutdown(Shutdown::Write);
        Ok(())
    })();

    if upload_result.is_err() {
        let _ = client.shutdown(Shutdown::Both);
        let _ = upstream.shutdown(Shutdown::Both);
    }

    // Always join the download thread to prevent leaking threads/FDs.
    let download_result = join_io(download, "upstream-to-client relay");
    upload_result?;
    download_result
}

fn relay_copy<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    let mut buffer = [0u8; RELAY_BUFFER_SIZE];
    loop {
        let bytes = match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        write_all_interrupt_safe(writer, &buffer[..bytes])?;
    }
}

fn write_all_interrupt_safe<W: Write>(writer: &mut W, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match writer.write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn join_io(handle: thread::JoinHandle<io::Result<()>>, label: &str) -> io::Result<()> {
    match handle.join() {
        Ok(result) => result,
        Err(_) => Err(io::Error::other(format!("{label} thread panicked"))),
    }
}

enum InitialPayload {
    Passthrough,
    Fragmented {
        records: Vec<Vec<u8>>,
        tail: Vec<u8>,
    },
}

/// Inspects buffered initial client bytes.
///
/// - Returns `Ok(Some(Passthrough))` immediately as soon as the prefix cannot
///   be a TLS Handshake ClientHello (even on a 1-byte non-TLS prefix).
/// - Returns `Ok(None)` when the prefix looks like a TLS ClientHello that has
///   not yet arrived in full.
/// - Returns `Ok(Some(Fragmented { records, tail }))` once the first complete
///   ClientHello has been received, splitting only that ClientHello into
///   `fragment_size`-byte TLS records and preserving all following bytes
///   verbatim.
fn fragment_client_hello_parts(
    input: &[u8],
    fragment_size: usize,
) -> io::Result<Option<InitialPayload>> {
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
        return Ok(Some(InitialPayload::Passthrough));
    }
    if input.len() >= 2 && input[1] != 3 {
        return Ok(Some(InitialPayload::Passthrough));
    }
    if input.len() >= 3 && input[2] > 4 {
        return Ok(Some(InitialPayload::Passthrough));
    }
    if input.len() < TLS_RECORD_HEADER {
        return Ok(None);
    }
    let first_length = u16::from_be_bytes([input[3], input[4]]) as usize;
    if first_length > TLS_MAX_FRAGMENT {
        return Ok(Some(InitialPayload::Passthrough));
    }

    let mut records: Vec<(u8, [u8; 2], &[u8])> = Vec::new();
    let mut offset = 0;
    let mut hello = Vec::new();
    let mut hello_record_end = None;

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
        let payload = &input[offset + TLS_RECORD_HEADER..record_end];
        records.push((content_type, version, payload));
        offset = record_end;

        if content_type == 22 && hello_record_end.is_none() {
            hello.extend_from_slice(payload);
            if hello.len() >= 4 {
                if hello[0] != 1 {
                    // The first record was TLS handshake data, but not a ClientHello.
                    return Ok(Some(InitialPayload::Passthrough));
                }
                let handshake_length =
                    ((hello[1] as usize) << 16) | ((hello[2] as usize) << 8) | hello[3] as usize;
                let total = 4usize.checked_add(handshake_length).ok_or_else(|| {
                    io::Error::new(ErrorKind::InvalidData, "TLS handshake length overflow")
                })?;
                if total > MAX_CLIENT_HELLO {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "TLS ClientHello exceeds 1 MiB",
                    ));
                }
                if hello.len() >= total {
                    hello_record_end = Some((offset, total));
                }
            }
        }

        if hello_record_end.is_some() {
            break;
        }
    }

    let Some((records_end, hello_len)) = hello_record_end else {
        return Ok(None);
    };

    let hello_version = records
        .iter()
        .find(|(content_type, _, payload)| *content_type == 22 && !payload.is_empty())
        .or_else(|| records.iter().find(|(content_type, _, _)| *content_type == 22))
        .map(|(_, version, _)| *version)
        .unwrap_or([3, 1]);

    let mut out_records = Vec::new();
    let mut tail = Vec::new();
    let mut hello_offset = 0;
    let mut emitted_hello = false;

    for (content_type, version, payload) in records {
        if !emitted_hello && content_type == 22 {
            let remaining_hello = hello_len.saturating_sub(hello_offset);
            if payload.len() < remaining_hello {
                hello_offset += payload.len();
                continue;
            }

            emit_fragmented_records(
                &mut out_records,
                hello_version,
                &hello[..hello_len],
                fragment_size,
            );
            emitted_hello = true;
            let leftover = &payload[remaining_hello..];
            if !leftover.is_empty() {
                append_record(&mut tail, content_type, version, leftover);
            }
        } else {
            append_record(&mut tail, content_type, version, payload);
        }
    }
    if !emitted_hello {
        emit_fragmented_records(
            &mut out_records,
            hello_version,
            &hello[..hello_len],
            fragment_size,
        );
    }
    tail.extend_from_slice(&input[records_end..]);

    Ok(Some(InitialPayload::Fragmented {
        records: out_records,
        tail,
    }))
}

#[cfg(test)]
fn fragment_client_hello(input: &[u8], fragment_size: usize) -> io::Result<Option<Vec<u8>>> {
    match fragment_client_hello_parts(input, fragment_size)? {
        None => Ok(None),
        Some(InitialPayload::Passthrough) => Ok(Some(input.to_vec())),
        Some(InitialPayload::Fragmented { records, tail }) => {
            let total_len: usize =
                records.iter().map(Vec::len).sum::<usize>() + tail.len();
            let mut output = Vec::with_capacity(total_len);
            for record in records {
                output.extend_from_slice(&record);
            }
            output.extend_from_slice(&tail);
            Ok(Some(output))
        }
    }
}

fn emit_fragmented_records(
    records: &mut Vec<Vec<u8>>,
    version: [u8; 2],
    payload: &[u8],
    fragment_size: usize,
) {
    for chunk in payload.chunks(fragment_size) {
        let mut record = Vec::with_capacity(TLS_RECORD_HEADER + chunk.len());
        append_record(&mut record, 22, version, chunk);
        records.push(record);
    }
}

fn append_record(output: &mut Vec<u8>, content_type: u8, version: [u8; 2], payload: &[u8]) {
    output.push(content_type);
    output.extend_from_slice(&version);
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(payload);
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
        // Content type 23 (application data) with incomplete body must not stall.
        let partial_app_data = [23, 3, 3, 0, 100, 1, 2];
        assert_eq!(
            fragment_client_hello(&partial_app_data, 10)
                .unwrap()
                .unwrap(),
            partial_app_data
        );
    }

    #[test]
    fn server_speaks_first_protocol_does_not_deadlock() {
        // Spin up a mock server that sends a banner BEFORE reading anything.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let server_handle = thread::spawn(move || {
            let (mut conn, _) = upstream_listener.accept().unwrap();
            conn.write_all(b"SSH-2.0-TestBanner\r\n").unwrap();
            let mut reply = [0u8; 4];
            conn.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"PING");
            conn.write_all(b"PONG").unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_handle = thread::spawn(move || {
            let (client, _) = proxy_listener.accept().unwrap();
            let options = Options {
                listen: proxy_addr,
                fragment_size: 100,
                system_dns: true,
            };
            handle_client(client, &options).unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        // SOCKS5 no-auth handshake
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut resp = [0u8; 2];
        client.read_exact(&mut resp).unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        // SOCKS5 CONNECT to upstream IPv4
        let IpAddr::V4(ip) = upstream_addr.ip() else {
            unreachable!()
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&ip.octets());
        req.extend_from_slice(&upstream_addr.port().to_be_bytes());
        client.write_all(&req).unwrap();
        let mut connect_resp = [0u8; 10];
        client.read_exact(&mut connect_resp).unwrap();
        assert_eq!(connect_resp[1], 0x00);

        // Wait for server banner before sending a single client byte.
        let mut banner = [0u8; 20];
        client.read_exact(&mut banner).unwrap();
        assert_eq!(&banner, b"SSH-2.0-TestBanner\r\n");

        // Now send a 4-byte non-TLS message (< 5 bytes).
        client.write_all(b"PING").unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"PONG");
        drop(client);

        server_handle.join().unwrap();
        proxy_handle.join().unwrap();
    }

    #[test]
    fn socks5_reports_correct_error_codes() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_handle = thread::spawn(move || {
            for _ in 0..2 {
                let (client, _) = proxy_listener.accept().unwrap();
                let options = Options {
                    listen: proxy_addr,
                    fragment_size: 100,
                    system_dns: true,
                };
                let _ = handle_client(client, &options);
            }
        });

        // 1. Unsupported command (UDP ASSOCIATE = 0x03) -> 0x07
        let mut c1 = TcpStream::connect(proxy_addr).unwrap();
        c1.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut r = [0u8; 2];
        c1.read_exact(&mut r).unwrap();
        c1.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut fail = [0u8; 10];
        c1.read_exact(&mut fail).unwrap();
        assert_eq!(fail[1], 0x07);
        drop(c1);

        // 2. Unsupported ATYP (0x09) -> 0x08
        let mut c2 = TcpStream::connect(proxy_addr).unwrap();
        c2.write_all(&[0x05, 0x01, 0x00]).unwrap();
        c2.read_exact(&mut r).unwrap();
        c2.write_all(&[0x05, 0x01, 0x00, 0x09]).unwrap();
        c2.read_exact(&mut fail).unwrap();
        assert_eq!(fail[1], 0x08);
        drop(c2);

        proxy_handle.join().unwrap();
    }
}
