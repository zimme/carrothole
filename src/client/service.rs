//! User background service installer (`launchd` on macOS, `systemd --user` on Linux)
//! for `carrothole connector`.

use crate::cli::ServiceTransport;
use serde::Serialize;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

pub const LAUNCHD_LABEL: &str = "dev.carrothole.connector";
pub const LAUNCHD_PLIST_FILENAME: &str = "dev.carrothole.connector.plist";
pub const SYSTEMD_UNIT_NAME: &str = "carrothole-connector.service";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceInstallOutcome {
    pub ok: bool,
    pub platform: &'static str,
    pub definition_path: String,
    pub state_dir: String,
    pub transport: &'static str,
    pub args: Vec<String>,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceUninstallOutcome {
    pub ok: bool,
    pub platform: &'static str,
    pub definition_path: String,
    pub was_installed: bool,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatusOutcome {
    pub ok: bool,
    pub platform: &'static str,
    pub installed: bool,
    pub enabled: bool,
    pub running: bool,
    pub definition_path: String,
    pub detail: String,
}

pub fn transport_name(transport: ServiceTransport) -> &'static str {
    match transport {
        ServiceTransport::Auto => "auto",
        ServiceTransport::Quic => "quic",
        ServiceTransport::Wss => "wss",
    }
}

/// Build the exact argument vector for `carrothole connector`.
/// `carrothole connector` accepts `connector`, `connector --quic`, or `connector --wss`.
pub fn connector_args(exe: &str, transport: ServiceTransport) -> Vec<String> {
    match transport {
        ServiceTransport::Auto => vec![exe.to_owned(), "connector".to_owned()],
        ServiceTransport::Quic => vec![exe.to_owned(), "connector".to_owned(), "--quic".to_owned()],
        ServiceTransport::Wss => vec![exe.to_owned(), "connector".to_owned(), "--wss".to_owned()],
    }
}

/// Validate a path for safe inclusion in launchd XML plists and systemd unit files.
/// Rejects relative paths, non-UTF-8 paths, control characters, XML metacharacters,
/// systemd `%` specifiers, `$`, and `\`.
pub fn validate_service_path(path: &Path, label: &'static str) -> Result<String, String> {
    if !path.is_absolute() {
        return Err(format!("{label} must be an absolute path"));
    }
    let text = path
        .to_str()
        .ok_or_else(|| format!("{label} must be valid UTF-8"))?;
    if text.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    for ch in text.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | '&' | '"' | '\'' | '%' | '$' | '\\') {
            return Err(format!("{label} contains disallowed characters"));
        }
    }
    Ok(text.to_owned())
}

fn normalize_lexical_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("path must be absolute".to_owned());
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Prefix(_) => return Err("unsupported path prefix".to_owned()),
        }
    }
    Ok(normalized)
}

pub fn resolve_state_dir_with(
    requested: Option<&str>,
    cwd: &Path,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<PathBuf, String> {
    let raw_path = match requested {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err("state directory path must not be empty".to_owned());
            }
            for ch in raw.chars() {
                if ch.is_control() || matches!(ch, '<' | '>' | '&' | '"' | '\'' | '%' | '$' | '\\')
                {
                    return Err("state directory contains disallowed characters".to_owned());
                }
            }
            let candidate = Path::new(raw);
            if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                cwd.join(candidate)
            }
        }
        None => {
            crate::config::ConnectorConfig::from_lookup_or_default(lookup)
                .map_err(|_| "unable to resolve default CARROTHOLE_STATE_DIR".to_owned())?
                .state_dir
        }
    };
    let normalized = normalize_lexical_path(&raw_path)?;
    validate_service_path(&normalized, "state directory")?;
    Ok(normalized)
}

pub fn launchd_plist_path(lookup: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    let home = lookup("HOME")
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| "HOME must be set to locate LaunchAgents".to_owned())?;
    let home_path = PathBuf::from(home);
    validate_service_path(&home_path, "HOME")?;
    let path = home_path
        .join("Library")
        .join("LaunchAgents")
        .join(LAUNCHD_PLIST_FILENAME);
    validate_service_path(&path, "launchd plist path")?;
    Ok(path)
}

pub fn systemd_unit_path(lookup: impl Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    let base = if let Some(xdg) = lookup("XDG_CONFIG_HOME").filter(|v| !v.trim().is_empty()) {
        let p = PathBuf::from(xdg);
        validate_service_path(&p, "XDG_CONFIG_HOME")?;
        p
    } else {
        let home = lookup("HOME")
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| "HOME or XDG_CONFIG_HOME must be set".to_owned())?;
        let p = PathBuf::from(home);
        validate_service_path(&p, "HOME")?;
        p.join(".config")
    };
    let path = base.join("systemd").join("user").join(SYSTEMD_UNIT_NAME);
    validate_service_path(&path, "systemd unit path")?;
    Ok(path)
}

pub fn render_launchd_plist(
    exe: &str,
    state_dir: &str,
    transport: ServiceTransport,
) -> Result<String, String> {
    let exe = validate_service_path(Path::new(exe), "executable path")?;
    let state_dir = validate_service_path(Path::new(state_dir), "state directory")?;
    let log_path = Path::new(&state_dir).join("connector.log");
    let log_path = validate_service_path(&log_path, "log path")?;
    let args = connector_args(&exe, transport);
    let mut arg_lines = String::new();
    for arg in args {
        arg_lines.push_str("    <string>");
        arg_lines.push_str(&arg);
        arg_lines.push_str("</string>\n");
    }
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \x20 <key>Label</key>\n\
         \x20 <string>{LAUNCHD_LABEL}</string>\n\
         \x20 <key>ProgramArguments</key>\n\
         \x20 <array>\n\
         {arg_lines}\
         \x20 </array>\n\
         \x20 <key>EnvironmentVariables</key>\n\
         \x20 <dict>\n\
         \x20   <key>CARROTHOLE_STATE_DIR</key>\n\
         \x20   <string>{state_dir}</string>\n\
         \x20 </dict>\n\
         \x20 <key>RunAtLoad</key>\n\
         \x20 <true/>\n\
         \x20 <key>KeepAlive</key>\n\
         \x20 <dict>\n\
         \x20   <key>SuccessfulExit</key>\n\
         \x20   <false/>\n\
         \x20 </dict>\n\
         \x20 <key>StandardOutPath</key>\n\
         \x20 <string>{log_path}</string>\n\
         \x20 <key>StandardErrorPath</key>\n\
         \x20 <string>{log_path}</string>\n\
         </dict>\n\
         </plist>\n"
    ))
}

pub fn render_systemd_unit(
    exe: &str,
    state_dir: &str,
    transport: ServiceTransport,
) -> Result<String, String> {
    let exe = validate_service_path(Path::new(exe), "executable path")?;
    let state_dir = validate_service_path(Path::new(state_dir), "state directory")?;
    let args = connector_args(&exe, transport);
    let exec_start = if args.len() > 1 {
        format!("\"{}\" {}", args[0], args[1..].join(" "))
    } else {
        format!("\"{}\"", args[0])
    };
    Ok(format!(
        "[Unit]\n\
         Description=Carrothole Connector\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         Environment=\"CARROTHOLE_STATE_DIR={state_dir}\"\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    ))
}

#[cfg(unix)]
fn write_service_file_atomic(target: &Path, content: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let parent = target
        .parent()
        .ok_or_else(|| "service definition path has no parent directory".to_owned())?;
    let filename = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "service definition filename is invalid".to_owned())?;

    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("unable to create service directory: {e}"))?;
    }
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("unable to inspect service directory: {e}"))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err("service directory must be a real directory, not a symlink".to_owned());
    }
    if Some(parent_meta.uid()) != crate::fs_private::effective_uid() {
        return Err("service directory is not owned by the current user".to_owned());
    }

    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing to overwrite symlink service definition".to_owned());
            }
            if !meta.is_file() {
                return Err("service definition target is not a regular file".to_owned());
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("unable to inspect service definition: {err}")),
    }

    crate::fs_private::write_private_atomic(parent, filename, content)
        .map_err(|e| format!("unable to write service definition: {e}"))
}

#[cfg(unix)]
fn remove_service_file_nofollow(target: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing to remove symlink service definition".to_owned());
            }
            if !meta.is_file() {
                return Err("service definition target is not a regular file".to_owned());
            }
            fs::remove_file(target)
                .map_err(|e| format!("unable to remove service definition: {e}"))?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("unable to inspect service definition: {err}")),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn command_error(tool: &str, output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        match output.status.code() {
            Some(code) => format!("exit code {code}"),
            None => "terminated by signal".to_owned(),
        }
    };
    format!("{tool} failed: {detail}")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn resolve_current_exe() -> Result<String, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("unable to locate current executable: {e}"))?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    validate_service_path(&exe, "executable path")
}

#[cfg(target_os = "macos")]
pub fn install(
    state_dir: Option<&str>,
    transport: ServiceTransport,
) -> Result<ServiceInstallOutcome, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("unable to resolve working directory: {e}"))?;
    let state_dir_path = resolve_state_dir_with(state_dir, &cwd, |k| std::env::var(k).ok())?;
    let state_dir_str = validate_service_path(&state_dir_path, "state directory")?;
    crate::fs_private::ensure_private_dir(&state_dir_path, true)
        .map_err(|e| format!("unable to prepare private state directory: {e}"))?;

    let exe = resolve_current_exe()?;
    let args = connector_args(&exe, transport);
    let plist_path = launchd_plist_path(|k| std::env::var(k).ok())?;
    let plist = render_launchd_plist(&exe, &state_dir_str, transport)?;

    let uid = rustix::process::geteuid().as_raw();
    let domain = format!("gui/{uid}");
    let service_target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &service_target])
        .output();

    write_service_file_atomic(&plist_path, plist.as_bytes())?;

    let output = std::process::Command::new("launchctl")
        .args(["bootstrap", &domain])
        .arg(&plist_path)
        .output()
        .map_err(|e| format!("unable to run launchctl bootstrap: {e}"))?;
    if !output.status.success() {
        return Err(command_error("launchctl bootstrap", &output));
    }

    let definition_path = validate_service_path(&plist_path, "launchd plist path")?;
    Ok(ServiceInstallOutcome {
        ok: true,
        platform: "launchd",
        definition_path: definition_path.clone(),
        state_dir: state_dir_str,
        transport: transport_name(transport),
        args,
        message: format!("Installed and started launchd service ({definition_path})"),
    })
}

#[cfg(target_os = "macos")]
pub fn uninstall() -> Result<ServiceUninstallOutcome, String> {
    let plist_path = launchd_plist_path(|k| std::env::var(k).ok())?;
    let definition_path = validate_service_path(&plist_path, "launchd plist path")?;
    let uid = rustix::process::geteuid().as_raw();
    let service_target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let _ = std::process::Command::new("launchctl")
        .args(["bootout", &service_target])
        .output();
    let was_installed = remove_service_file_nofollow(&plist_path)?;
    let message = if was_installed {
        format!("Uninstalled launchd service ({definition_path})")
    } else {
        format!("launchd service was not installed ({definition_path})")
    };
    Ok(ServiceUninstallOutcome {
        ok: true,
        platform: "launchd",
        definition_path,
        was_installed,
        message,
    })
}

#[cfg(target_os = "macos")]
pub fn status() -> Result<ServiceStatusOutcome, String> {
    let plist_path = launchd_plist_path(|k| std::env::var(k).ok())?;
    let definition_path = validate_service_path(&plist_path, "launchd plist path")?;
    let installed = match fs::symlink_metadata(&plist_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("service definition is a symlink".to_owned());
            }
            meta.is_file()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(format!("unable to inspect service definition: {err}")),
    };
    let uid = rustix::process::geteuid().as_raw();
    let service_target = format!("gui/{uid}/{LAUNCHD_LABEL}");
    let output = std::process::Command::new("launchctl")
        .args(["print", &service_target])
        .output()
        .map_err(|e| format!("unable to run launchctl print: {e}"))?;
    let enabled = output.status.success();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let running = enabled && stdout.contains("state = running");
    let detail = if running {
        "running".to_owned()
    } else if enabled {
        "loaded (not currently running)".to_owned()
    } else if installed {
        "installed (not loaded in launchd)".to_owned()
    } else {
        "not installed".to_owned()
    };
    Ok(ServiceStatusOutcome {
        ok: true,
        platform: "launchd",
        installed,
        enabled,
        running,
        definition_path,
        detail,
    })
}

#[cfg(target_os = "linux")]
pub fn install(
    state_dir: Option<&str>,
    transport: ServiceTransport,
) -> Result<ServiceInstallOutcome, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("unable to resolve working directory: {e}"))?;
    let state_dir_path = resolve_state_dir_with(state_dir, &cwd, |k| std::env::var(k).ok())?;
    let state_dir_str = validate_service_path(&state_dir_path, "state directory")?;
    crate::fs_private::ensure_private_dir(&state_dir_path, true)
        .map_err(|e| format!("unable to prepare private state directory: {e}"))?;

    let exe = resolve_current_exe()?;
    let args = connector_args(&exe, transport);
    let unit_path = systemd_unit_path(|k| std::env::var(k).ok())?;
    let unit = render_systemd_unit(&exe, &state_dir_str, transport)?;

    write_service_file_atomic(&unit_path, unit.as_bytes())?;

    let reload = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output()
        .map_err(|e| format!("unable to run systemctl --user daemon-reload: {e}"))?;
    if !reload.status.success() {
        return Err(command_error("systemctl --user daemon-reload", &reload));
    }

    let enable = std::process::Command::new("systemctl")
        .args(["--user", "enable", "--now", SYSTEMD_UNIT_NAME])
        .output()
        .map_err(|e| format!("unable to run systemctl --user enable --now: {e}"))?;
    if !enable.status.success() {
        return Err(command_error("systemctl --user enable --now", &enable));
    }

    let definition_path = validate_service_path(&unit_path, "systemd unit path")?;
    Ok(ServiceInstallOutcome {
        ok: true,
        platform: "systemd",
        definition_path: definition_path.clone(),
        state_dir: state_dir_str,
        transport: transport_name(transport),
        args,
        message: format!("Installed and started systemd user service ({definition_path})"),
    })
}

#[cfg(target_os = "linux")]
pub fn uninstall() -> Result<ServiceUninstallOutcome, String> {
    let unit_path = systemd_unit_path(|k| std::env::var(k).ok())?;
    let definition_path = validate_service_path(&unit_path, "systemd unit path")?;
    let exists = match fs::symlink_metadata(&unit_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("refusing to remove symlink service definition".to_owned());
            }
            meta.is_file()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(format!("unable to inspect service definition: {err}")),
    };
    if exists {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "disable", "--now", SYSTEMD_UNIT_NAME])
            .output();
    }
    let was_installed = remove_service_file_nofollow(&unit_path)?;
    if was_installed {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
    }
    let message = if was_installed {
        format!("Uninstalled systemd user service ({definition_path})")
    } else {
        format!("systemd user service was not installed ({definition_path})")
    };
    Ok(ServiceUninstallOutcome {
        ok: true,
        platform: "systemd",
        definition_path,
        was_installed,
        message,
    })
}

#[cfg(target_os = "linux")]
pub fn status() -> Result<ServiceStatusOutcome, String> {
    let unit_path = systemd_unit_path(|k| std::env::var(k).ok())?;
    let definition_path = validate_service_path(&unit_path, "systemd unit path")?;
    let installed = match fs::symlink_metadata(&unit_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err("service definition is a symlink".to_owned());
            }
            meta.is_file()
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(format!("unable to inspect service definition: {err}")),
    };
    let enabled_out = std::process::Command::new("systemctl")
        .args(["--user", "is-enabled", SYSTEMD_UNIT_NAME])
        .output();
    let active_out = std::process::Command::new("systemctl")
        .args(["--user", "is-active", SYSTEMD_UNIT_NAME])
        .output();
    let enabled = enabled_out.as_ref().is_ok_and(|o| o.status.success());
    let running = active_out.as_ref().is_ok_and(|o| o.status.success());
    let detail = match active_out {
        Ok(out) => {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if !state.is_empty() {
                state
            } else if installed {
                String::from_utf8_lossy(&out.stderr).trim().to_owned()
            } else {
                "not installed".to_owned()
            }
        }
        Err(err) => {
            if installed {
                format!("installed (systemctl unavailable: {err})")
            } else {
                "not installed".to_owned()
            }
        }
    };
    let detail = if detail.is_empty() {
        if installed {
            "installed (inactive)".to_owned()
        } else {
            "not installed".to_owned()
        }
    } else {
        detail
    };
    Ok(ServiceStatusOutcome {
        ok: true,
        platform: "systemd",
        installed,
        enabled,
        running,
        definition_path,
        detail,
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn install(
    _state_dir: Option<&str>,
    _transport: ServiceTransport,
) -> Result<ServiceInstallOutcome, String> {
    Err(
        "service installation is only supported on macOS (launchd) and Linux (systemd --user)"
            .to_owned(),
    )
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn uninstall() -> Result<ServiceUninstallOutcome, String> {
    Err(
        "service uninstallation is only supported on macOS (launchd) and Linux (systemd --user)"
            .to_owned(),
    )
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn status() -> Result<ServiceStatusOutcome, String> {
    Err("service status is only supported on macOS (launchd) and Linux (systemd --user)".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn connector_args_match_connector_cli_syntax() {
        let exe = "/usr/local/bin/carrothole";
        assert_eq!(
            connector_args(exe, ServiceTransport::Auto),
            vec!["/usr/local/bin/carrothole", "connector"]
        );
        assert_eq!(
            connector_args(exe, ServiceTransport::Quic),
            vec!["/usr/local/bin/carrothole", "connector", "--quic"]
        );
        assert_eq!(
            connector_args(exe, ServiceTransport::Wss),
            vec!["/usr/local/bin/carrothole", "connector", "--wss"]
        );
        for transport in [
            ServiceTransport::Auto,
            ServiceTransport::Quic,
            ServiceTransport::Wss,
        ] {
            assert!(
                !connector_args(exe, transport)
                    .iter()
                    .any(|arg| arg == "--transport")
            );
        }
    }

    #[test]
    fn renders_launchd_plist_for_all_transports() {
        let exe = "/opt/homebrew/bin/carrothole";
        let state = "/Users/alice/.config/carrothole";
        let auto = render_launchd_plist(exe, state, ServiceTransport::Auto).unwrap();
        assert!(auto.contains("<key>Label</key>\n  <string>dev.carrothole.connector</string>"));
        assert!(auto.contains(
            "<key>ProgramArguments</key>\n  <array>\n    <string>/opt/homebrew/bin/carrothole</string>\n    <string>connector</string>\n  </array>"
        ));
        assert!(auto.contains(
            "<key>CARROTHOLE_STATE_DIR</key>\n    <string>/Users/alice/.config/carrothole</string>"
        ));
        assert!(auto.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(auto.contains("<key>SuccessfulExit</key>\n    <false/>"));
        assert!(auto.contains("<string>/Users/alice/.config/carrothole/connector.log</string>"));

        let quic = render_launchd_plist(exe, state, ServiceTransport::Quic).unwrap();
        assert!(quic.contains("<string>connector</string>\n    <string>--quic</string>"));

        let wss = render_launchd_plist(exe, state, ServiceTransport::Wss).unwrap();
        assert!(wss.contains("<string>connector</string>\n    <string>--wss</string>"));
    }

    #[test]
    fn renders_systemd_unit_for_all_transports() {
        let exe = "/usr/local/bin/carrothole";
        let state = "/home/alice/.config/carrothole";
        let auto = render_systemd_unit(exe, state, ServiceTransport::Auto).unwrap();
        assert!(auto.contains("ExecStart=\"/usr/local/bin/carrothole\" connector\n"));
        assert!(
            auto.contains("Environment=\"CARROTHOLE_STATE_DIR=/home/alice/.config/carrothole\"\n")
        );
        assert!(auto.contains("Restart=on-failure\n"));
        assert!(auto.contains("RestartSec=5\n"));
        assert!(auto.contains("NoNewPrivileges=yes\n"));
        assert!(auto.contains("WantedBy=default.target\n"));

        let quic = render_systemd_unit(exe, state, ServiceTransport::Quic).unwrap();
        assert!(quic.contains("ExecStart=\"/usr/local/bin/carrothole\" connector --quic\n"));

        let wss = render_systemd_unit(exe, state, ServiceTransport::Wss).unwrap();
        assert!(wss.contains("ExecStart=\"/usr/local/bin/carrothole\" connector --wss\n"));
    }

    #[test]
    fn rejects_unsafe_characters_and_relative_paths() {
        for bad in [
            "relative/path",
            "/tmp/with\nnewline",
            "/tmp/with\rcr",
            "/tmp/with\x07bell",
            "/tmp/with<xml>",
            "/tmp/with>xml",
            "/tmp/with&amp",
            "/tmp/with\"quote",
            "/tmp/with'quote",
            "/tmp/with%hspecifier",
            "/tmp/with$var",
            "/tmp/with\\slash",
        ] {
            assert!(
                validate_service_path(Path::new(bad), "test path").is_err(),
                "expected rejection for {bad:?}"
            );
            assert!(render_launchd_plist("/bin/carrothole", bad, ServiceTransport::Auto).is_err());
            assert!(render_systemd_unit("/bin/carrothole", bad, ServiceTransport::Auto).is_err());
        }
    }

    #[test]
    fn resolves_explicit_relative_and_default_state_dirs() {
        let mut env = HashMap::new();
        env.insert("HOME", "/home/alice");

        let cwd = Path::new("/home/alice/work");
        assert_eq!(
            resolve_state_dir_with(Some("./state/../carrothole-state"), cwd, |k| {
                env.get(k).map(|v| (*v).to_owned())
            })
            .unwrap(),
            PathBuf::from("/home/alice/work/carrothole-state")
        );
        assert_eq!(
            resolve_state_dir_with(Some("/var/lib/carrothole"), cwd, |k| {
                env.get(k).map(|v| (*v).to_owned())
            })
            .unwrap(),
            PathBuf::from("/var/lib/carrothole")
        );
        #[cfg(unix)]
        {
            assert_eq!(
                resolve_state_dir_with(None, cwd, |k| env.get(k).map(|v| (*v).to_owned())).unwrap(),
                PathBuf::from("/home/alice/.config/carrothole")
            );
            env.insert("XDG_CONFIG_HOME", "/home/alice/xdg");
            assert_eq!(
                resolve_state_dir_with(None, cwd, |k| env.get(k).map(|v| (*v).to_owned())).unwrap(),
                PathBuf::from("/home/alice/xdg/carrothole")
            );
            env.insert("CARROTHOLE_STATE_DIR", "/srv/carrothole");
            assert_eq!(
                resolve_state_dir_with(None, cwd, |k| env.get(k).map(|v| (*v).to_owned())).unwrap(),
                PathBuf::from("/srv/carrothole")
            );
        }
    }

    #[test]
    fn computes_launchd_and_systemd_definition_paths() {
        let mut env = HashMap::new();
        env.insert("HOME", "/Users/alice");
        assert_eq!(
            launchd_plist_path(|k| env.get(k).map(|v| (*v).to_owned())).unwrap(),
            PathBuf::from("/Users/alice/Library/LaunchAgents/dev.carrothole.connector.plist")
        );
        assert_eq!(
            systemd_unit_path(|k| env.get(k).map(|v| (*v).to_owned())).unwrap(),
            PathBuf::from("/Users/alice/.config/systemd/user/carrothole-connector.service")
        );
        env.insert("XDG_CONFIG_HOME", "/tmp/custom-xdg");
        assert_eq!(
            systemd_unit_path(|k| env.get(k).map(|v| (*v).to_owned())).unwrap(),
            PathBuf::from("/tmp/custom-xdg/systemd/user/carrothole-connector.service")
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_writer_creates_0600_file_and_refuses_symlinks() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let root =
            std::env::temp_dir().join(format!("carrothole-svc-{}", crate::identity::hex(&nonce)));
        let svc_dir = root.join("systemd").join("user");
        let target = svc_dir.join(SYSTEMD_UNIT_NAME);
        write_service_file_atomic(&target, b"[Unit]\n").unwrap();

        let meta = fs::symlink_metadata(&target).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        assert!(!meta.file_type().is_symlink());

        assert!(remove_service_file_nofollow(&target).unwrap());
        assert!(!remove_service_file_nofollow(&target).unwrap());

        let decoy = root.join("decoy");
        fs::write(&decoy, b"keep").unwrap();
        symlink(&decoy, &target).unwrap();
        assert!(write_service_file_atomic(&target, b"overwrite").is_err());
        assert!(remove_service_file_nofollow(&target).is_err());
        assert_eq!(fs::read(&decoy).unwrap(), b"keep");

        let _ = fs::remove_dir_all(&root);
    }
}
