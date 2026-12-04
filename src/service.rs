use std::env;
use std::fs;
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

pub const SERVICE_NAME: &str = "fxxk-client";
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/fxxk-client.service";
const OPENRC_SCRIPT_PATH: &str = "/etc/init.d/fxxk-client";
const OPENRC_LOG_PATH: &str = "/var/log/fxxk-client.log";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitSystem {
    Systemd,
    OpenRc,
}

/// Handles `fxxk-client service install|uninstall|status`.
/// Arguments after `install` are the proxy options baked into the service.
pub fn run(args: &[String]) -> io::Result<()> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::other(
            "service management is only supported on Linux (systemd / OpenRC)",
        ));
    }
    let init = detect_init_system()?;
    match args.first().map(String::as_str) {
        Some("install") => install(init, &args[1..]),
        Some("uninstall") => uninstall(init),
        Some("status") => status(init),
        Some(other) => Err(usage(&format!("unknown service command: {other}"))),
        None => Err(usage(
            "missing service command: install | uninstall | status",
        )),
    }
}

fn detect_init_system() -> io::Result<InitSystem> {
    if Path::new("/run/systemd/system").exists() || command_exists("systemctl") {
        return Ok(InitSystem::Systemd);
    }
    if Path::new("/sbin/openrc-run").exists() || command_exists("rc-update") {
        return Ok(InitSystem::OpenRc);
    }
    Err(io::Error::other(
        "no supported init system found (expected systemd or OpenRC)",
    ))
}

fn command_exists(name: &str) -> bool {
    env::var_os("PATH")
        .map(|paths| {
            env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(name);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

fn install(init: InitSystem, extra: &[String]) -> io::Result<()> {
    let options = crate::Options::parse_service_args(extra)?;
    let exec = env::current_exe()?;
    let exec = exec
        .to_str()
        .ok_or_else(|| io::Error::other("executable path is not valid UTF-8"))?;

    match init {
        InitSystem::Systemd => {
            let unit = render_unit(exec, extra, options.listen.port() < 1024)?;
            write_service_file(SYSTEMD_UNIT_PATH, &unit, 0o644)?;
            run_cmd("systemctl", &["daemon-reload"])?;
            run_cmd("systemctl", &["enable", "--now", unit_name()])?;
            println!("installed {SYSTEMD_UNIT_PATH}");
            println!(
                "service is enabled and running; use 'systemctl status {}' to check",
                SERVICE_NAME
            );
        }
        InitSystem::OpenRc => {
            let script = render_openrc(exec, extra)?;
            write_service_file(OPENRC_SCRIPT_PATH, &script, 0o755)?;
            run_cmd("rc-update", &["add", SERVICE_NAME, "default"])?;
            run_cmd("rc-service", &[SERVICE_NAME, "restart"])?;
            println!("installed {OPENRC_SCRIPT_PATH}");
            println!(
                "service is enabled and running; use 'rc-service {} status' to check",
                SERVICE_NAME
            );
        }
    }
    Ok(())
}

fn write_service_file(path: &str, content: &str, mode: u32) -> io::Result<()> {
    if let Some(parent) = Path::new(path).parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot write {path}: {error}; are you root?"),
        )
    })?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn uninstall(init: InitSystem) -> io::Result<()> {
    match init {
        InitSystem::Systemd => {
            if let Err(error) = run_cmd("systemctl", &["disable", "--now", unit_name()]) {
                eprintln!("note: systemctl disable failed: {error}");
            }
            remove_if_exists(SYSTEMD_UNIT_PATH)?;
            run_cmd("systemctl", &["daemon-reload"])?;
            println!("removed {SYSTEMD_UNIT_PATH}");
        }
        InitSystem::OpenRc => {
            if let Err(error) = run_cmd("rc-service", &[SERVICE_NAME, "stop"]) {
                eprintln!("note: rc-service stop failed: {error}");
            }
            if let Err(error) = run_cmd("rc-update", &["del", SERVICE_NAME, "default"]) {
                eprintln!("note: rc-update del failed: {error}");
            }
            remove_if_exists(OPENRC_SCRIPT_PATH)?;
            println!("removed {OPENRC_SCRIPT_PATH}");
        }
    }
    Ok(())
}

fn remove_if_exists(path: &str) -> io::Result<()> {
    if Path::new(path).exists() {
        fs::remove_file(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot remove {path}: {error}; are you root?"),
            )
        })?;
    }
    Ok(())
}

fn status(init: InitSystem) -> io::Result<()> {
    let (program, args): (&str, &[&str]) = match init {
        InitSystem::Systemd => ("systemctl", &["status", unit_name()]),
        InitSystem::OpenRc => ("rc-service", &[SERVICE_NAME, "status"]),
    };
    let code = Command::new(program)
        .args(args)
        .status()
        .map_err(|error| io::Error::new(error.kind(), format!("cannot run {program}: {error}")))?
        .code()
        .unwrap_or(1);
    // Propagate the init manager's exit code (3 = not running is normal).
    std::process::exit(code);
}

fn run_cmd(program: &str, args: &[&str]) -> io::Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|error| io::Error::new(error.kind(), format!("cannot run {program}: {error}")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(io::Error::other(format!(
        "{program} {} failed: {}{}",
        args.join(" "),
        stderr.trim(),
        stdout.trim()
    )))
}

fn unit_name() -> &'static str {
    concat!("fxxk-client", ".service")
}

/// Renders a systemd unit compatible across Debian, Ubuntu, RHEL, and CentOS
/// (including older systemd 219+ releases).
fn render_unit(exec: &str, args: &[String], privileged_port: bool) -> io::Result<String> {
    let mut exec_start = format!("ExecStart={}", quote_systemd(exec)?);
    for argument in args {
        exec_start.push(' ');
        exec_start.push_str(&quote_systemd(argument)?);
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
         ProtectSystem=full\n\
         {caps}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    ))
}

/// Renders an OpenRC init script for Alpine Linux and other OpenRC distros.
fn render_openrc(exec: &str, args: &[String]) -> io::Result<String> {
    let quoted_exec = quote_posix_shell(exec)?;
    let mut quoted_args = Vec::with_capacity(args.len());
    for arg in args {
        quoted_args.push(quote_posix_shell(arg)?);
    }
    let command_args = quoted_args.join(" ");
    let command_args_escaped = quote_posix_shell(&command_args)?;
    Ok(format!(
        "#!/sbin/openrc-run\n\
         name=\"{SERVICE_NAME}\"\n\
         description=\"fxxk-client local SOCKS5 proxy (TLS ClientHello fragmentation)\"\n\
         command={quoted_exec}\n\
         command_args={command_args_escaped}\n\
         command_background=true\n\
         pidfile=\"/run/${{RC_SVCNAME}}.pid\"\n\
         rc_ulimit=\"-n 16384\"\n\
         output_log=\"{OPENRC_LOG_PATH}\"\n\
         error_log=\"{OPENRC_LOG_PATH}\"\n\
         \n\
         depend() {{\n\
         \tneed net\n\
         \tafter firewall\n\
         }}\n"
    ))
}

/// systemd ExecStart quoting: rejects control characters, escapes `%`
/// specifiers as `%%`, and double-quotes values containing spaces or shell
/// metacharacters.
fn quote_systemd(value: &str) -> io::Result<String> {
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

/// POSIX single-quote escaping for OpenRC init scripts.
fn quote_posix_shell(value: &str) -> io::Result<String> {
    if value.chars().any(|c| matches!(c, '\n' | '\r' | '\0')) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "OpenRC value must not contain newlines or NUL bytes",
        ));
    }
    let escaped = value.replace('\'', "'\\''");
    Ok(format!("'{escaped}'"))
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
        assert!(unit.contains("ProtectSystem=full"));
        assert!(unit.contains("CapabilityBoundingSet=\n"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.starts_with("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(unit.contains("[Install]"));

        let privileged = render_unit("/usr/local/bin/fxxk-client", &[], true).unwrap();
        assert!(privileged.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"));
    }

    #[test]
    fn renders_an_openrc_script() {
        let script = render_openrc(
            "/usr/local/bin/fxxk-client",
            &["--listen".to_string(), "127.0.0.1:1080".to_string()],
        )
        .unwrap();
        assert!(script.starts_with("#!/sbin/openrc-run\n"));
        assert!(script.contains("command='/usr/local/bin/fxxk-client'"));
        assert!(script.contains("rc_ulimit=\"-n 16384\""));
        assert!(script.contains("command_background=true"));
        assert!(script.contains("need net"));
    }

    #[test]
    fn quotes_paths_with_spaces_and_specifiers() {
        assert_eq!(
            quote_systemd("/opt/my tools/fxxk-client").unwrap(),
            "\"/opt/my tools/fxxk-client\""
        );
        assert_eq!(
            quote_systemd("/usr/bin/fxxk-client").unwrap(),
            "/usr/bin/fxxk-client"
        );
        assert_eq!(quote_systemd("a\"b").unwrap(), "\"a\\\"b\"");
        assert_eq!(
            quote_systemd("/opt/100%/fxxk-client").unwrap(),
            "/opt/100%%/fxxk-client"
        );
        assert!(quote_systemd("/opt/bad\npath").is_err());
        assert_eq!(quote_posix_shell("a'b").unwrap(), "'a'\\''b'");
        assert!(quote_posix_shell("bad\nval").is_err());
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
