use std::env;
use std::fs;
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

pub const SERVICE_NAME: &str = "fxxk-client";
const UNIT_PATH: &str = "/etc/systemd/system/fxxk-client.service";

/// Handles `fxxk-client service install|uninstall|status`.
/// Arguments after `install` are the proxy options baked into the unit.
pub fn run(args: &[String]) -> io::Result<()> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::other(
            "systemd service management is only supported on Linux",
        ));
    }
    match args.first().map(String::as_str) {
        Some("install") => install(&args[1..]),
        Some("uninstall") => uninstall(),
        Some("status") => status(),
        Some(other) => Err(usage(&format!("unknown service command: {other}"))),
        None => Err(usage(
            "missing service command: install | uninstall | status",
        )),
    }
}

fn install(extra: &[String]) -> io::Result<()> {
    let options = crate::Options::parse_service_args(extra)?;
    let exec = env::current_exe()?;
    let exec = exec
        .to_str()
        .ok_or_else(|| io::Error::other("executable path is not valid UTF-8"))?;
    let unit = render_unit(exec, extra, options.listen.port() < 1024)?;

    if let Some(parent) = Path::new(UNIT_PATH).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(UNIT_PATH, &unit).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot write {UNIT_PATH}: {error}; are you root?"),
        )
    })?;
    #[cfg(unix)]
    fs::set_permissions(UNIT_PATH, fs::Permissions::from_mode(0o644))?;

    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", unit_name()])?;
    println!("installed {UNIT_PATH}");
    println!(
        "service is enabled and running; use 'systemctl status {}' to check",
        SERVICE_NAME
    );
    Ok(())
}

fn uninstall() -> io::Result<()> {
    // Stopping a not-installed service is not an error for uninstall.
    if let Err(error) = systemctl(&["disable", "--now", unit_name()]) {
        eprintln!("note: systemctl disable failed: {error}");
    }
    if Path::new(UNIT_PATH).exists() {
        fs::remove_file(UNIT_PATH).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot remove {UNIT_PATH}: {error}; are you root?"),
            )
        })?;
    }
    systemctl(&["daemon-reload"])?;
    println!("removed {UNIT_PATH}");
    Ok(())
}

fn status() -> io::Result<()> {
    let code = Command::new("systemctl")
        .arg("status")
        .arg(unit_name())
        .status()
        .map_err(|error| io::Error::new(error.kind(), format!("cannot run systemctl: {error}")))?
        .code()
        .unwrap_or(1);
    // Propagate systemctl's exit code (3 = not running is normal).
    std::process::exit(code);
}

fn systemctl(args: &[&str]) -> io::Result<()> {
    let output = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|error| io::Error::new(error.kind(), format!("cannot run systemctl: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(io::Error::other(format!(
        "systemctl {} failed: {}{}",
        args.join(" "),
        stderr.trim(),
        stdout.trim()
    )))
}

fn unit_name() -> &'static str {
    concat!("fxxk-client", ".service")
}

fn render_unit(exec: &str, args: &[String], privileged_port: bool) -> io::Result<String> {
    let mut exec_start = format!("ExecStart={}", quote(exec)?);
    for argument in args {
        exec_start.push(' ');
        exec_start.push_str(&quote(argument)?);
    }
    let caps = if privileged_port {
        "CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE"
    } else {
        "CapabilityBoundingSet="
    };
    Ok(format!(
        "[Unit]\n\
         Description=fxxk-client local SOCKS5 proxy (TLS ClientHello fragmentation)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         {exec_start}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         LimitNOFILE=16384\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectControlGroups=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         {caps}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

/// systemd ExecStart quoting: rejects control characters, escapes `%`
/// specifiers as `%%`, and double-quotes values containing spaces or shell
/// metacharacters.
fn quote(value: &str) -> io::Result<String> {
    if value.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "systemd ExecStart value must not contain newlines or NUL bytes",
        ));
    }
    let specifier_safe = value.replace('%', "%%");
    if specifier_safe.is_empty()
        || specifier_safe
            .chars()
            .any(|c| c.is_whitespace() || c == '"' || c == '\\' || c == '\'' || c == '$')
    {
        let escaped = specifier_safe.replace('\\', "\\\\").replace('"', "\\\"");
        Ok(format!("\"{escaped}\""))
    } else {
        Ok(specifier_safe)
    }
}

fn usage(message: &str) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        format!(
            "{message}\nusage: fxxk-client service install [PROXY OPTIONS] | uninstall | status"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_complete_hardened_unit() {
        let unit = render_unit(
            "/usr/local/bin/fxxk-client",
            &[
                "--listen".to_string(),
                "127.0.0.1:1080".to_string(),
                "--dns".to_string(),
                "encrypted".to_string(),
            ],
            false,
        )
        .unwrap();
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/fxxk-client --listen 127.0.0.1:1080 --dns encrypted"
        ));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("LimitNOFILE=16384"));
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("CapabilityBoundingSet=\n"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.starts_with("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(unit.contains("[Install]"));

        let privileged = render_unit("/usr/local/bin/fxxk-client", &[], true).unwrap();
        assert!(privileged.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"));
    }

    #[test]
    fn quotes_paths_with_spaces_and_specifiers() {
        assert_eq!(
            quote("/opt/my tools/fxxk-client").unwrap(),
            "\"/opt/my tools/fxxk-client\""
        );
        assert_eq!(
            quote("/usr/bin/fxxk-client").unwrap(),
            "/usr/bin/fxxk-client"
        );
        assert_eq!(quote("a\"b").unwrap(), "\"a\\\"b\"");
        assert_eq!(quote("/opt/100%/fxxk-client").unwrap(), "/opt/100%%/fxxk-client");
        assert!(quote("/opt/bad\npath").is_err());
    }

    #[test]
    fn validates_service_options_via_shared_parser() {
        let opts = crate::Options::parse_service_args(&[
            "--listen".to_string(),
            "127.0.0.1:1080".to_string(),
            "-s".to_string(),
            "100".to_string(),
            "--dns".to_string(),
            "system".to_string(),
        ])
        .unwrap();
        assert_eq!(opts.fragment_size, 100);
        assert!(opts.system_dns);
        assert!(crate::Options::parse_service_args(&[
            "--listen".to_string(),
            "0.0.0.0:1080".to_string()
        ])
        .is_err());
        assert!(crate::Options::parse_service_args(&["--daemonize".to_string()]).is_err());
        assert!(crate::Options::parse_service_args(&["--help".to_string()]).is_err());
        assert!(crate::Options::parse_service_args(&["-s".to_string(), "0".to_string()]).is_err());
        assert!(
            crate::Options::parse_service_args(&["--dns".to_string(), "bogus".to_string()]).is_err()
        );
    }
}
