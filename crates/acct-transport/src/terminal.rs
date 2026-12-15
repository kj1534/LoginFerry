//! Opening an interactive terminal on a managed node.
//!
//! Windows launches the requested executable in a new console. Remote login
//! arguments are quoted for the target shell.

use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

use acct_protocol::{AccountProvider, AccountScope};

use crate::{
    client::{provider_name, scope_name},
    posix_acct_command,
    process::{self, powershell_encode},
    remote_acct_bin, ssh_interactive_arguments, windows_remote_launch, wsl_distribution_arguments,
    LocalTransport, ManagedNode, NodeTarget, TransportError,
};

/// What the new terminal should run once it is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalAction {
    /// Guide the user through `acct accounts login <provider> <alias> [--scope <scope>]`.
    LoginAccount {
        provider: AccountProvider,
        alias: String,
        scope: Option<AccountScope>,
    },
}

impl TerminalAction {
    pub fn login(
        provider: AccountProvider,
        alias: impl Into<String>,
        scope: Option<AccountScope>,
    ) -> Self {
        Self::LoginAccount {
            provider,
            alias: alias.into(),
            scope,
        }
    }

    fn acct_args(&self) -> Result<Vec<String>, TransportError> {
        match self {
            Self::LoginAccount {
                provider,
                alias,
                scope,
            } => {
                let alias = validate_alias(alias)?;
                let mut args = vec![
                    "accounts".to_owned(),
                    "login".to_owned(),
                    provider_name(*provider).to_owned(),
                    alias.to_owned(),
                ];
                if let Some(scope) = scope {
                    args.push("--scope".to_owned());
                    args.push(scope_name(*scope).to_owned());
                }
                Ok(args)
            }
        }
    }
}

/// Accept an account alias that is safe to pass as one argument on every platform.
///
/// Desktop slots are user-named, so spaces and non-ASCII text are allowed; the value is always
/// quoted by [`shell_quote`](crate::process::shell_quote) or
/// [`windows_arg`](crate::process::windows_arg). Only an empty value, an option prefix and
/// control characters (including NUL) are refused.
pub(crate) fn validate_alias(alias: &str) -> Result<&str, TransportError> {
    let valid =
        !alias.trim().is_empty() && !alias.starts_with('-') && !alias.chars().any(char::is_control);
    if valid {
        Ok(alias)
    } else {
        Err(TransportError::invalid_target("invalid account alias"))
    }
}

/// Build the login command and keep the shell open afterwards, so the user can see the result
/// and stay in the same session.
fn login_script(binary: &str, args: &[String]) -> String {
    let command = posix_acct_command(binary, args);
    // Run acct in a subshell so the interactive shell is still available afterwards.
    format!(r#"({command}); exec "${{SHELL:-/bin/sh}}" -i"#)
}

/// Build the program and arguments that open a terminal for `node`.
///
/// `None` opens a plain interactive shell; `Some(action)` runs the guided command first.
/// `local_acct_bin` is the desktop-configured `acct` path used for the local target only.
pub fn terminal_command(
    node: &ManagedNode,
    action: Option<&TerminalAction>,
    local_acct_bin: Option<&Path>,
) -> Result<(OsString, Vec<OsString>), TransportError> {
    let login = action.map(TerminalAction::acct_args).transpose()?;
    match &node.target {
        NodeTarget::Local => {
            let shell = process::system_program("cmd.exe", "cmd.exe").into_os_string();
            let Some(args) = login else {
                return Ok((shell, vec![OsString::from("/d")]));
            };
            let binary = LocalTransport::new(local_acct_bin.map(Path::to_path_buf))
                .resolve(node.acct_bin_path().as_deref())
                .map_err(|error| TransportError::terminal_failed(error.to_string()))?;
            let binary = process::command_text(binary.as_os_str())?;
            Ok((
                process::powershell_program().into_os_string(),
                vec![
                    OsString::from("-NoLogo"),
                    OsString::from("-NoProfile"),
                    OsString::from("-NoExit"),
                    OsString::from("-EncodedCommand"),
                    OsString::from(powershell_encode(&process::powershell_process(
                        binary, &args,
                    ))),
                ],
            ))
        }
        NodeTarget::Wsl { .. } => {
            let mut args = wsl_distribution_arguments(&node.target)?;
            if let Some(login) = login {
                let path = node.acct_bin_path();
                let binary = remote_acct_bin(path.as_deref(), false)?;
                args.extend(
                    ["--exec", "/bin/sh", "-c", &login_script(binary, &login)]
                        .into_iter()
                        .map(OsString::from),
                );
            }
            Ok((process::wsl_program().into_os_string(), args))
        }
        NodeTarget::Ssh { .. } => {
            let mut args = ssh_interactive_arguments(&node.target)?;
            if let Some(login) = login {
                let path = node.acct_bin_path();
                let binary = crate::ssh_acct_bin(path.as_deref(), node.os_hint.as_deref())?;
                let command = if node.windows_hint() {
                    windows_remote_launch(binary, &login, true)
                } else {
                    process::posix_remote_script(&login_script(binary, &login))
                };
                args.push(OsString::from(if crate::via_wsl(node.os_hint.as_deref()) {
                    crate::windows_via_wsl(&command)
                } else {
                    command
                }));
            } else if crate::via_wsl(node.os_hint.as_deref()) {
                args.push(OsString::from(crate::windows_via_wsl(
                    "powershell.exe -NoLogo -NoProfile -NoExit",
                )));
            }
            Ok((process::ssh_program().into_os_string(), args))
        }
    }
}

/// Open a terminal window for `node`.
pub fn open_node_terminal(
    node: &ManagedNode,
    action: Option<&TerminalAction>,
    local_acct_bin: Option<&Path>,
) -> Result<(), TransportError> {
    let (program, args) = terminal_command(node, action, local_acct_bin)?;
    open_process(&program, &args)
}

/// Launch the executable in a new Windows console (using the system's default terminal host).
pub fn open_process(program: &OsStr, args: &[OsString]) -> Result<(), TransportError> {
    #[cfg(windows)]
    {
        process::spawn_console(program, args)?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (program, args);
        Err(TransportError::UnsupportedTarget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(target: NodeTarget) -> ManagedNode {
        ManagedNode::new("node", "node", target)
    }

    fn wsl_target() -> NodeTarget {
        NodeTarget::Wsl {
            distribution: "Ubuntu".into(),
            user: Some("fixture".into()),
        }
    }

    fn ssh_target() -> NodeTarget {
        NodeTarget::Ssh {
            host: "office".into(),
            user: Some("fixture".into()),
        }
    }

    fn strings(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn local_terminals_run_acct_through_powershell_without_shell_injection() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp
            .path()
            .join(if cfg!(windows) { "acct.exe" } else { "acct" });
        std::fs::write(&binary, b"fixture").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut node = node(NodeTarget::Local);
        node.acct_bin = Some(binary.to_string_lossy().into_owned());

        let (_, args) = terminal_command(&node, None, None).unwrap();
        assert_eq!(args, [OsString::from("/d")]);

        let action = TerminalAction::login(
            AccountProvider::Codex,
            "primary",
            Some(AccountScope::Headless),
        );
        let (program, args) = terminal_command(&node, Some(&action), None).unwrap();
        assert!(program.to_string_lossy().contains("powershell"));
        let args = strings(&args);
        assert_eq!(
            args[..4],
            ["-NoLogo", "-NoProfile", "-NoExit", "-EncodedCommand"]
        );
        assert_eq!(
            args[4],
            powershell_encode(&process::powershell_process(
                &binary.to_string_lossy(),
                &[
                    "accounts".to_owned(),
                    "login".to_owned(),
                    "codex".to_owned(),
                    "primary".to_owned(),
                    "--scope".to_owned(),
                    "headless".to_owned(),
                ]
            ))
        );

        // The desktop-configured path is used when the node names none.
        let unconfigured = ManagedNode::new("local", "local", NodeTarget::Local);
        let (_, args) =
            terminal_command(&unconfigured, Some(&action), Some(binary.as_path())).unwrap();
        assert_eq!(strings(&args)[4], args_for(&binary, "primary"));

        let missing = temp.path().join("missing").join("acct.exe");
        let error =
            terminal_command(&unconfigured, Some(&action), Some(missing.as_path())).unwrap_err();
        assert!(error.to_string().contains("configured acct executable"));
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "opens a short-lived console for a Windows smoke test"]
    fn windows_console_runs_encoded_login_shell_arguments() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("terminal launch.txt");
        let path = marker.to_str().unwrap().replace('\'', "''");
        let payload = powershell_encode(&format!(
            "if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) {{ exit 9 }}; \
             [IO.File]::WriteAllText('{path}', 'terminal-ok'); exit 0"
        ));
        let args = [
            "-NoLogo",
            "-NoProfile",
            "-NoExit",
            "-EncodedCommand",
            &payload,
        ]
        .map(OsString::from);
        let child =
            process::spawn_console(process::powershell_program().as_os_str(), &args).unwrap();
        assert_eq!(process::wait_for_console(&child).unwrap(), 0);
        assert_eq!(std::fs::read(marker).unwrap(), b"terminal-ok");
    }

    /// Encoded PowerShell payload for `acct accounts login codex <alias> --scope headless`.
    fn args_for(binary: &Path, alias: &str) -> String {
        powershell_encode(&process::powershell_process(
            &binary.to_string_lossy(),
            &[
                "accounts".to_owned(),
                "login".to_owned(),
                "codex".to_owned(),
                alias.to_owned(),
                "--scope".to_owned(),
                "headless".to_owned(),
            ],
        ))
    }

    #[test]
    fn wsl_terminals_quote_the_login_command_and_keep_the_shell_open() {
        let node = node(wsl_target());
        let (program, args) = terminal_command(&node, None, None).unwrap();
        assert!(program.to_string_lossy().ends_with("wsl.exe"));
        assert_eq!(strings(&args), ["-d", "Ubuntu", "-u", "fixture"]);

        let action = TerminalAction::login(AccountProvider::Agy, "work", None);
        let (_, args) = terminal_command(&node, Some(&action), None).unwrap();
        let args = strings(&args);
        assert_eq!(&args[..4], ["-d", "Ubuntu", "-u", "fixture"]);
        assert_eq!(&args[4..7], ["--exec", "/bin/sh", "-c"]);
        let script = &args[7];
        assert_eq!(
            script,
            r#"(PATH="$HOME/.local/bin:$PATH" exec 'acct' 'accounts' 'login' 'agy' 'work'); exec "${SHELL:-/bin/sh}" -i"#
        );
    }

    #[test]
    fn ssh_terminals_allocate_a_tty_and_quote_the_remote_command() {
        let mut node = node(ssh_target());
        let (program, args) = terminal_command(&node, None, None).unwrap();
        assert!(program.to_string_lossy().contains("ssh"));
        let args = strings(&args);
        assert_eq!(args[0], "-t");
        assert!(!args.iter().any(|arg| arg == "-T"));
        assert!(
            !args.iter().any(|arg| arg == "BatchMode=yes"),
            "an interactive login must still be able to prompt for a password"
        );
        for option in [
            "StrictHostKeyChecking=yes",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "EscapeChar=none",
        ] {
            assert!(args.iter().any(|arg| arg == option), "missing {option}");
        }
        assert_eq!(&args[args.len() - 2..], ["--", "office"]);
        let user_at = args.iter().position(|arg| arg == "-l").unwrap();
        assert_eq!(args[user_at + 1], "fixture");

        let action = TerminalAction::login(AccountProvider::Codex, "primary", None);
        let (_, args) = terminal_command(&node, Some(&action), None).unwrap();
        let args = strings(&args);
        let remote = args.last().unwrap();
        assert!(remote.starts_with("exec /bin/sh -c"));
        assert!(!remote.contains("primary"));
        node.os_hint = Some("windows".into());
        let (_, args) = terminal_command(&node, Some(&action), None).unwrap();
        assert!(args
            .last()
            .unwrap()
            .to_string_lossy()
            .starts_with("powershell.exe -NoLogo -NoProfile -NoExit -EncodedCommand "));
    }

    #[test]
    fn wsl_windows_terminal_uses_windows_for_shell_and_login() {
        let mut node = node(ssh_target());
        node.os_hint = Some("wsl-windows".into());
        let action = TerminalAction::login(AccountProvider::Agy, "sample-account", None);
        for request in [None, Some(&action)] {
            let (_, args) = terminal_command(&node, request, None).unwrap();
            let command = args.last().unwrap().to_string_lossy();
            assert!(command.contains(" wsl-windows -NoLogo -NoProfile -NoExit"));
            assert_eq!(command.contains("-EncodedCommand"), request.is_some());
            assert!(!command.contains("sample-account"));
        }
    }

    #[test]
    fn rejects_only_aliases_that_could_extend_the_command() {
        for alias in [
            "", "-x", "--scope", "a\nb", "a\rb", "a\tb", "a\0b", "a\u{7f}b",
        ] {
            let action = TerminalAction::login(AccountProvider::Codex, alias, None);
            assert!(
                terminal_command(&node(wsl_target()), Some(&action), None).is_err(),
                "{alias:?} must be rejected"
            );
        }
        // Desktop slots are user-named: spaces, punctuation and non-ASCII text stay a single
        // quoted argument on every platform.
        for alias in [
            "primary-2.v3@host",
            "工作 账号",
            "a b",
            "a;b",
            "$(id)",
            "a&b",
            "a'b",
        ] {
            let action = TerminalAction::login(AccountProvider::Codex, alias, None);
            let (_, args) = terminal_command(&node(ssh_target()), Some(&action), None).unwrap();
            let script = args.last().unwrap().to_string_lossy().into_owned();
            assert!(
                !script.contains(alias),
                "{alias} must be quoted, not spliced in"
            );
        }
        let action = TerminalAction::login(AccountProvider::Codex, "工作 账号", None);
        let (_, args) = terminal_command(&node(wsl_target()), Some(&action), None).unwrap();
        let script = args.last().unwrap().to_string_lossy().into_owned();
        assert!(script.contains("'工作 账号'"), "{script}");
    }

    #[test]
    fn the_powershell_payload_quotes_program_and_arguments() {
        let payload = process::powershell_process(
            r"C:\Program Files\acct\acct.exe",
            &["accounts".into(), r#"a "quoted" arg"#.into()],
        );
        assert!(payload.contains(r#"$info.FileName = 'C:\Program Files\acct\acct.exe'"#));
        assert!(payload.contains(r#"$info.Arguments = 'accounts "a \"quoted\" arg"'"#));
        let wsl = process::powershell_process(
            "wsl.exe",
            &["-d".into(), "Ubuntu".into(), "--exec".into()],
        );
        assert!(wsl.contains("$info.Arguments = '-d Ubuntu --exec'"));
        assert!(payload.contains("$info.UseShellExecute = $false"));
    }
}
