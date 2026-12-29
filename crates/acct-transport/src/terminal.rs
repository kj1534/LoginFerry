//! Opening an interactive terminal on a managed node.
//!
//! Windows launches the requested executable in a new console. Remote login
//! arguments are quoted for the target shell.

use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

use acct_protocol::{
    valid_agy_credential_identity, AccountProvider, AccountScope, AgyLoginBilling,
    SharedLoginIntent,
};

use crate::{
    client::{provider_name, scope_name},
    posix_acct_command,
    process::{self, powershell_encode},
    remote_acct_bin, ssh_interactive_arguments, windows_remote_launch_selected,
    wsl_distribution_arguments, ExecRequest, LocalTransport, ManagedNode, MultiTransport,
    NodeTarget, Transport, TransportError,
};

/// What the new terminal should run once it is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalAction {
    /// Start a previously reviewed Host in its own current-user foreground terminal.
    HostRun {
        host_id: String,
        endpoint: std::net::SocketAddr,
        discoverable: bool,
    },
    /// Run the locally enrolled Agent in a current-user foreground terminal.
    AgentRun { binding: acct_peer::AgentBinding },
    /// Guide the user through `acct accounts login <provider> <alias> [--scope <scope>]`.
    LoginAccount {
        provider: AccountProvider,
        alias: String,
        scope: Option<AccountScope>,
        intent: Option<acct_protocol::SharedLoginIntent>,
        agy_attempt: Option<String>,
    },
}

impl TerminalAction {
    pub fn login(
        provider: AccountProvider,
        alias: impl Into<String>,
        scope: Option<AccountScope>,
    ) -> Self {
        Self::login_bound(provider, alias, scope, None)
    }
    pub fn login_bound(
        provider: AccountProvider,
        alias: impl Into<String>,
        scope: Option<AccountScope>,
        intent: Option<acct_protocol::SharedLoginIntent>,
    ) -> Self {
        Self::login_with_attempt(provider, alias, scope, intent, None)
    }
    pub fn login_with_attempt(
        provider: AccountProvider,
        alias: impl Into<String>,
        scope: Option<AccountScope>,
        intent: Option<SharedLoginIntent>,
        agy_attempt: Option<String>,
    ) -> Self {
        Self::LoginAccount {
            provider,
            alias: alias.into(),
            scope,
            intent,
            agy_attempt,
        }
    }

    /// Remote Codex login uses the provider's native device-code route rather
    /// than a callback bound to the target's localhost. SSH AGY subscription
    /// login retains its separate native manual-browser route; GCP and local
    /// login semantics are unchanged.
    fn acct_args_for_target(&self, target: &NodeTarget) -> Result<Vec<String>, TransportError> {
        let mut args = self.acct_args()?;
        if self.remote_codex_device_auth(target) {
            args.push("--codex-device-auth".into());
        }
        if matches!(target, NodeTarget::Ssh { .. })
            && matches!(
                self,
                Self::LoginAccount {
                    provider: AccountProvider::Agy,
                    intent: None
                        | Some(SharedLoginIntent::Agy {
                            billing: AgyLoginBilling::Subscription,
                            ..
                        }),
                    ..
                }
            )
        {
            args.push("--no-browser".into());
        }
        Ok(args)
    }

    fn remote_codex_device_auth(&self, target: &NodeTarget) -> bool {
        matches!(target, NodeTarget::Ssh { .. } | NodeTarget::Wsl { .. })
            && matches!(
                self,
                Self::LoginAccount {
                    provider: AccountProvider::Codex,
                    ..
                }
            )
    }

    fn acct_args(&self) -> Result<Vec<String>, TransportError> {
        match self {
            Self::AgentRun { binding } => {
                if [
                    &binding.device_id,
                    &binding.host_id,
                    &binding.host_fingerprint,
                    &binding.client_fingerprint,
                ]
                .into_iter()
                .any(|id| id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(TransportError::invalid_target(
                        "invalid Agent enrollment identity",
                    ));
                }
                Ok(vec![
                    "agent".into(),
                    "run".into(),
                    "--expect-device-id".into(),
                    binding.device_id.clone(),
                    "--expect-host-id".into(),
                    binding.host_id.clone(),
                    "--expect-endpoint".into(),
                    binding.endpoint.to_string(),
                    "--expect-host-pin".into(),
                    binding.host_fingerprint.clone(),
                    "--expect-client-fingerprint".into(),
                    binding.client_fingerprint.clone(),
                ])
            }
            Self::HostRun {
                host_id,
                endpoint,
                discoverable,
            } => {
                if host_id.len() != 64 || !host_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(TransportError::invalid_target("invalid Host identity"));
                }
                let mut args = vec![
                    "host".into(),
                    "run".into(),
                    "--expect-host-id".into(),
                    host_id.clone(),
                    "--expect-listen".into(),
                    endpoint.to_string(),
                ];
                if *discoverable {
                    args.push("--discoverable".into());
                }
                Ok(args)
            }
            Self::LoginAccount {
                provider,
                alias,
                scope,
                intent,
                agy_attempt,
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
                args.extend(login_intent_args(*provider, *scope, intent.as_ref(), true)?);
                args.extend(login_attempt_args(
                    *provider,
                    *scope,
                    intent.as_ref(),
                    agy_attempt.as_deref(),
                )?);
                Ok(args)
            }
        }
    }
}

/// Build the same explicit login preconditions for both JSON and terminal
/// calls; never silently fall back to unbound login when a peer is too old.
pub(crate) fn login_intent_args(
    provider: AccountProvider,
    scope: Option<AccountScope>,
    intent: Option<&SharedLoginIntent>,
    interactive: bool,
) -> Result<Vec<String>, TransportError> {
    let shared = scope.is_none_or(|scope| scope == AccountScope::Desktop);
    let args = match intent {
        None => vec![],
        Some(SharedLoginIntent::New | SharedLoginIntent::Reauthorize(_))
            if provider != AccountProvider::Codex || !shared =>
        {
            return Err(TransportError::invalid_target(
                "bound Codex login requires the shared Codex scope",
            ));
        }
        Some(SharedLoginIntent::New) => vec!["--expect-new".into()],
        Some(SharedLoginIntent::Reauthorize(owner)) => {
            if owner.len() != 64 || !owner.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(TransportError::invalid_target(
                    "invalid expected Codex owner",
                ));
            }
            vec!["--expected-owner".into(), owner.clone()]
        }
        Some(SharedLoginIntent::AgyRegion {
            billing,
            source_identity,
        }) => {
            if !matches!(
                billing,
                AgyLoginBilling::Gcp {
                    location: Some(_),
                    ..
                }
            ) || !valid_agy_credential_identity(source_identity)
            {
                return Err(TransportError::invalid_target(
                    "invalid AGY source credential or destination region",
                ));
            }
            let mut args = agy_billing_args(provider, scope, billing, None, interactive)?;
            args.extend(["--agy-region-from".into(), source_identity.clone()]);
            args
        }
        Some(SharedLoginIntent::Agy {
            billing,
            expected_identity,
        }) => agy_billing_args(
            provider,
            scope,
            billing,
            expected_identity.as_deref(),
            interactive,
        )?,
    };
    Ok(args)
}

fn agy_billing_args(
    provider: AccountProvider,
    scope: Option<AccountScope>,
    billing: &AgyLoginBilling,
    expected_identity: Option<&str>,
    interactive: bool,
) -> Result<Vec<String>, TransportError> {
    if provider != AccountProvider::Agy || scope == Some(AccountScope::Headless) {
        return Err(TransportError::invalid_target(
            "AGY billing options require the shared AGY login",
        ));
    }
    if !billing.is_valid() || expected_identity.is_some_and(|v| !valid_agy_credential_identity(v)) {
        return Err(TransportError::invalid_target(
            "invalid AGY billing route or credential identity",
        ));
    }
    let mut args = match billing {
        AgyLoginBilling::Subscription => {
            vec!["--agy-billing".into(), "subscription".into()]
        }
        AgyLoginBilling::Gcp {
            project_id,
            location,
        } => {
            if !interactive {
                return Err(TransportError::invalid_target(
                    "AGY GCP billing login requires an interactive terminal",
                ));
            }
            let mut args = vec![
                "--agy-billing".into(),
                "gcp".into(),
                "--agy-project".into(),
                project_id.clone(),
            ];
            if let Some(region) = location {
                args.extend(["--agy-location".into(), region.clone()]);
            }
            args
        }
    };
    if let Some(identity) = expected_identity {
        args.extend(["--agy-expected-identity".into(), identity.to_owned()]);
    }
    Ok(args)
}
pub(crate) fn login_attempt_args(
    provider: AccountProvider,
    scope: Option<AccountScope>,
    intent: Option<&SharedLoginIntent>,
    attempt: Option<&str>,
) -> Result<Vec<String>, TransportError> {
    let Some(id) = attempt else { return Ok(vec![]) };
    if provider != AccountProvider::Agy
        || scope == Some(AccountScope::Headless)
        || !matches!(
            intent,
            Some(SharedLoginIntent::Agy { .. } | SharedLoginIntent::AgyRegion { .. })
        )
        || !valid_agy_credential_identity(id)
    {
        return Err(TransportError::invalid_target(
            "an AGY login attempt requires a valid explicit AGY billing selection",
        ));
    }
    Ok(vec!["--agy-attempt".into(), id.into()])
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
    if matches!(
        action,
        Some(TerminalAction::HostRun { .. } | TerminalAction::AgentRun { .. })
    ) && !matches!(node.target, NodeTarget::Local)
    {
        return Err(TransportError::invalid_target(
            "Host launch requires this local device",
        ));
    }
    let login = action
        .map(|action| action.acct_args_for_target(&node.target))
        .transpose()?;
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
                    windows_remote_launch_selected(path.as_ref().map(|_| binary), &login, true)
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

// Version numbers alone do not establish a peer's capability (an older
// peer can have the same package version). Probe exactly the selected
// acct executable before opening a login terminal. Clap --help does not
// start a provider, read a device code or alter its login state.
fn require_remote_codex_login_capability(
    node: &ManagedNode,
    action: Option<&TerminalAction>,
    transport: &dyn Transport,
) -> Result<(), TransportError> {
    if !action.is_some_and(|action| action.remote_codex_device_auth(&node.target)) {
        return Ok(());
    }
    let request = ExecRequest::new(["accounts", "login", "--help"])
        .with_acct_bin(node.acct_bin_path())
        .with_timeout(Some(10));
    let unavailable = || {
        TransportError::invalid_target(
        "Could not check the selected device's acct login capability. Check that device's connection and CLI path; no login terminal was opened",
    )
    };
    let reply = transport
        .exec_on(node, &request)
        .map_err(|_| unavailable())?;
    if !reply.success() {
        return Err(unavailable());
    }
    let advertises = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .lines()
            .any(|line| line.split_ascii_whitespace().next() == Some("--codex-device-auth"))
    };
    if !advertises(&reply.stdout) && !advertises(&reply.stderr) {
        return Err(TransportError::invalid_target(
            "The selected device's acct does not support native Codex device-code login. Update acct on that device, refresh its status, then try again; no login terminal was opened",
        ));
    }
    Ok(())
}

/// Open a terminal window for `node`.
pub fn open_node_terminal(
    node: &ManagedNode,
    action: Option<&TerminalAction>,
    local_acct_bin: Option<&Path>,
) -> Result<TerminalSession, TransportError> {
    let (program, args) = terminal_command(node, action, local_acct_bin)?;
    require_remote_codex_login_capability(node, action, &MultiTransport::default())?;
    open_process(&program, &args)
}

/// A dropped observation handle never terminates the user's console.
#[derive(Clone)]
pub struct TerminalSession {
    #[cfg(windows)]
    process: std::sync::Arc<std::os::windows::io::OwnedHandle>,
}
impl std::fmt::Debug for TerminalSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TerminalSession")
    }
}
impl TerminalSession {
    pub fn exited(&self) -> Result<bool, TransportError> {
        #[cfg(windows)]
        {
            process::console_exited(&self.process).map_err(|_| {
                TransportError::terminal_failed("Could not check the terminal process")
            })
        }
        #[cfg(not(windows))]
        {
            Err(TransportError::UnsupportedTarget)
        }
    }
}

/// Launch the executable in a new Windows console (using the system's default terminal host).
pub fn open_process(program: &OsStr, args: &[OsString]) -> Result<TerminalSession, TransportError> {
    #[cfg(windows)]
    {
        Ok(TerminalSession {
            process: std::sync::Arc::new(process::spawn_console(program, args)?),
        })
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
    fn terminal_shared_login_preserves_explicit_bound_intent() {
        let a = TerminalAction::login_bound(
            AccountProvider::Codex,
            "new slot",
            Some(AccountScope::Desktop),
            Some(acct_protocol::SharedLoginIntent::New),
        );
        assert_eq!(
            a.acct_args().unwrap(),
            [
                "accounts",
                "login",
                "codex",
                "new slot",
                "--scope",
                "desktop",
                "--expect-new"
            ]
        );
        let owner = "a".repeat(64);
        let b = TerminalAction::login_bound(
            AccountProvider::Codex,
            "existing",
            Some(AccountScope::Desktop),
            Some(acct_protocol::SharedLoginIntent::Reauthorize(owner.clone())),
        );
        assert_eq!(
            &b.acct_args().unwrap()[6..],
            ["--expected-owner", owner.as_str()]
        );
        let unsafe_arg = TerminalAction::login_bound(
            AccountProvider::Codex,
            "existing",
            Some(AccountScope::Desktop),
            Some(acct_protocol::SharedLoginIntent::Reauthorize(
                "not-a-hash".into(),
            )),
        );
        assert!(unsafe_arg.acct_args().is_err());
    }

    #[test]
    fn agy_terminal_login_keeps_selected_billing_route_and_original_identity() {
        let id = "12345678-1234-4321-abcd-1234567890ab".to_owned();
        let intent = SharedLoginIntent::Agy {
            billing: AgyLoginBilling::Gcp {
                project_id: "test-project".into(),
                location: Some("eu".into()),
            },
            expected_identity: Some(id.clone()),
        };
        let action = TerminalAction::login_bound(
            AccountProvider::Agy,
            "fixture",
            None,
            Some(intent.clone()),
        );
        assert_eq!(
            action.acct_args().unwrap(),
            [
                "accounts",
                "login",
                "agy",
                "fixture",
                "--agy-billing",
                "gcp",
                "--agy-project",
                "test-project",
                "--agy-location",
                "eu",
                "--agy-expected-identity",
                &id
            ]
        );
        let (_, args) = terminal_command(&node(wsl_target()), Some(&action), None).unwrap();
        let command = strings(&args).join(" ");
        assert!(
            command.contains("--agy-billing")
                && command.contains("test-project")
                && command.contains(&id)
        );
        for (provider, scope, bad) in [
            (AccountProvider::Codex, None, intent.clone()),
            (AccountProvider::Agy, Some(AccountScope::Headless), intent),
            (
                AccountProvider::Agy,
                None,
                SharedLoginIntent::Agy {
                    billing: AgyLoginBilling::Gcp {
                        project_id: "--bad".into(),
                        location: None,
                    },
                    expected_identity: None,
                },
            ),
            (
                AccountProvider::Agy,
                None,
                SharedLoginIntent::Agy {
                    billing: AgyLoginBilling::Subscription,
                    expected_identity: Some("not-an-id".into()),
                },
            ),
        ] {
            assert!(
                TerminalAction::login_bound(provider, "fixture", scope, Some(bad))
                    .acct_args()
                    .is_err()
            );
        }
        assert_eq!(
            TerminalAction::login_bound(
                AccountProvider::Agy,
                "fixture",
                None,
                Some(SharedLoginIntent::Agy {
                    billing: AgyLoginBilling::Subscription,
                    expected_identity: None
                })
            )
            .acct_args()
            .unwrap(),
            [
                "accounts",
                "login",
                "agy",
                "fixture",
                "--agy-billing",
                "subscription"
            ]
        );
        assert_eq!(
            TerminalAction::login(AccountProvider::Agy, "fixture", None)
                .acct_args()
                .unwrap(),
            ["accounts", "login", "agy", "fixture"]
        );
    }

    #[test]
    fn region_terminal_passes_source_uuid_and_exact_attempt_without_legacy_fallback() {
        let source = "12345678-1234-4321-abcd-1234567890ab";
        let attempt = "11111111-1111-4111-abcd-111111111111";
        let intent = SharedLoginIntent::AgyRegion {
            billing: AgyLoginBilling::Gcp {
                project_id: "test-project".into(),
                location: Some("eu".into()),
            },
            source_identity: source.into(),
        };
        let action = TerminalAction::login_with_attempt(
            AccountProvider::Agy,
            "new-eu",
            None,
            Some(intent.clone()),
            Some(attempt.into()),
        );
        assert_eq!(
            action.acct_args().unwrap(),
            [
                "accounts",
                "login",
                "agy",
                "new-eu",
                "--agy-billing",
                "gcp",
                "--agy-project",
                "test-project",
                "--agy-location",
                "eu",
                "--agy-region-from",
                source,
                "--agy-attempt",
                attempt
            ]
        );
        let (_, args) = terminal_command(&node(wsl_target()), Some(&action), None).unwrap();
        let text = strings(&args).join(" ");
        assert!(
            text.contains(source) && text.contains(attempt) && text.contains("--agy-region-from")
        );
        assert!(TerminalAction::login_with_attempt(
            AccountProvider::Codex,
            "new",
            None,
            Some(intent.clone()),
            Some(attempt.into())
        )
        .acct_args()
        .is_err());
        assert!(TerminalAction::login_with_attempt(
            AccountProvider::Agy,
            "new",
            None,
            Some(intent),
            Some("bad".into())
        )
        .acct_args()
        .is_err());
        assert!(TerminalAction::login_with_attempt(
            AccountProvider::Agy,
            "legacy",
            None,
            None,
            Some(attempt.into())
        )
        .acct_args()
        .is_err());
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
    fn windows_ssh_terminal_distinguishes_unset_and_explicit_bare_acct() {
        use base64::Engine as _;
        let mut remote = node(ssh_target());
        remote.os_hint = Some("windows".into());
        let action = TerminalAction::login(AccountProvider::Codex, "fixture", None);
        let payload = |remote: &ManagedNode| {
            let (_, args) = terminal_command(remote, Some(&action), None).unwrap();
            let command = args.last().unwrap().to_str().unwrap();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(command.rsplit(' ').next().unwrap())
                .unwrap();
            let (units, remainder) = bytes.as_chunks::<2>();
            assert!(remainder.is_empty());
            String::from_utf16(
                &units
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        assert!(payload(&remote).contains("$acctBin = $null"));
        remote.acct_bin = Some("acct.exe".into());
        assert!(payload(&remote).contains("$acctBin = 'acct.exe'"));
    }

    #[test]
    fn ssh_agy_manual_browser_flag_is_target_and_billing_specific() {
        let id = "12345678-1234-4321-abcd-1234567890ab";
        let subscription = TerminalAction::login_bound(
            AccountProvider::Agy,
            "fixture",
            None,
            Some(SharedLoginIntent::Agy {
                billing: AgyLoginBilling::Subscription,
                expected_identity: Some(id.into()),
            }),
        );
        let unbound = TerminalAction::login(AccountProvider::Agy, "fixture", None);
        let gcp = TerminalAction::login_bound(
            AccountProvider::Agy,
            "fixture",
            None,
            Some(SharedLoginIntent::Agy {
                billing: AgyLoginBilling::Gcp {
                    project_id: "fixture-project".into(),
                    location: Some("eu".into()),
                },
                expected_identity: Some(id.into()),
            }),
        );
        let region = TerminalAction::login_bound(
            AccountProvider::Agy,
            "fixture",
            None,
            Some(SharedLoginIntent::AgyRegion {
                billing: AgyLoginBilling::Gcp {
                    project_id: "fixture-project".into(),
                    location: Some("us".into()),
                },
                source_identity: id.into(),
            }),
        );
        for (action, manual) in [
            (&subscription, true),
            (&unbound, true),
            (&gcp, false),
            (&region, false),
        ] {
            let original = action.acct_args().unwrap();
            let mut expected = original.clone();
            if manual {
                expected.push("--no-browser".into());
            }
            assert_eq!(
                action.acct_args_for_target(&ssh_target()).unwrap(),
                expected
            );
            assert_eq!(
                action.acct_args_for_target(&NodeTarget::Local).unwrap(),
                original
            );
            assert_eq!(
                action.acct_args_for_target(&wsl_target()).unwrap(),
                original
            );
            let mut remote = node(ssh_target());
            let (_, args) = terminal_command(&remote, Some(action), None).unwrap();
            // Exactly one acct attempt, then the shell stays open. An old CLI
            // rejecting the new flag never retries without it.
            let script = login_script("acct", &expected);
            assert_eq!(
                args.last().unwrap().to_string_lossy(),
                process::posix_remote_script(&script)
            );
            assert_eq!(script.matches("'accounts' 'login'").count(), 1);
            remote.os_hint = Some("windows".into());
            let (_, args) = terminal_command(&remote, Some(action), None).unwrap();
            assert_eq!(
                args.last().unwrap().to_string_lossy(),
                crate::windows_remote_launch("acct.exe", &expected, true)
            );
            remote.os_hint = Some("wsl-windows".into());
            let (_, args) = terminal_command(&remote, Some(action), None).unwrap();
            assert_eq!(
                args.last().unwrap().to_string_lossy(),
                crate::windows_via_wsl(&crate::windows_remote_launch("acct.exe", &expected, true))
            );
        }
        assert_eq!(
            unbound.acct_args_for_target(&ssh_target()).unwrap(),
            ["accounts", "login", "agy", "fixture", "--no-browser"]
        );
        assert_eq!(
            subscription.acct_args_for_target(&ssh_target()).unwrap(),
            [
                "accounts",
                "login",
                "agy",
                "fixture",
                "--agy-billing",
                "subscription",
                "--agy-expected-identity",
                id,
                "--no-browser"
            ]
        );
    }

    #[test]
    fn remote_codex_capability_checks_exact_peer_before_terminal_launch() {
        use crate::test_support::MockTransport;
        let action = TerminalAction::login(
            AccountProvider::Codex,
            "fixture",
            Some(AccountScope::Headless),
        );
        for target in [ssh_target(), wsl_target()] {
            let remote = node(target.clone());
            for (code, help, allowed, expected) in [
                (0, "Options:\n      --codex-device-auth", true, ""),
                (
                    0,
                    "Options:\n      --codex-device-auth-other",
                    false,
                    "Update acct on that device",
                ),
                (1, "fixture nonzero help", false, "Could not check"),
            ] {
                let transport = MockTransport::static_output(code, help, "");
                let result =
                    require_remote_codex_login_capability(&remote, Some(&action), &transport);
                assert_eq!(result.is_ok(), allowed);
                if !allowed {
                    assert!(result.unwrap_err().to_string().contains(expected));
                }
                let calls = transport.calls();
                assert_eq!(calls.len(), 1);
                assert_eq!(calls[0].0, target);
                assert_eq!(strings(&calls[0].1.args), ["accounts", "login", "--help"]);
                assert_eq!(calls[0].1.acct_bin, remote.acct_bin_path());
            }
        }
        let never =
            MockTransport::new(|_, _| panic!("unrelated terminal must not probe Codex login"));
        require_remote_codex_login_capability(&node(NodeTarget::Local), Some(&action), &never)
            .unwrap();
        require_remote_codex_login_capability(&node(ssh_target()), None, &never).unwrap();
        let agy = TerminalAction::login(AccountProvider::Agy, "fixture", None);
        require_remote_codex_login_capability(&node(ssh_target()), Some(&agy), &never).unwrap();
        assert!(never.calls().is_empty());
    }

    #[test]
    fn remote_codex_login_uses_one_native_device_auth_attempt_only() {
        let actions = [
            TerminalAction::login_bound(
                AccountProvider::Codex,
                "fixture",
                Some(AccountScope::Desktop),
                Some(SharedLoginIntent::New),
            ),
            TerminalAction::login_bound(
                AccountProvider::Codex,
                "fixture",
                Some(AccountScope::Desktop),
                Some(SharedLoginIntent::Reauthorize("a".repeat(64))),
            ),
            TerminalAction::login(
                AccountProvider::Codex,
                "fixture",
                Some(AccountScope::Headless),
            ),
        ];
        for action in actions {
            let local = action.acct_args().unwrap();
            assert_eq!(
                action.acct_args_for_target(&NodeTarget::Local).unwrap(),
                local
            );
            let mut expected = local.clone();
            expected.push("--codex-device-auth".into());
            assert_eq!(
                action.acct_args_for_target(&ssh_target()).unwrap(),
                expected
            );
            assert_eq!(
                action.acct_args_for_target(&wsl_target()).unwrap(),
                expected
            );
            let (_, wsl) = terminal_command(&node(wsl_target()), Some(&action), None).unwrap();
            assert_eq!(
                wsl.last().unwrap().to_string_lossy(),
                login_script("acct", &expected)
            );
            let script = login_script("acct", &expected);
            assert_eq!(script.matches("'accounts' 'login'").count(), 1);
            let mut remote = node(ssh_target());
            let (_, args) = terminal_command(&remote, Some(&action), None).unwrap();
            assert_eq!(
                args.last().unwrap().to_string_lossy(),
                process::posix_remote_script(&script)
            );
            remote.os_hint = Some("windows".into());
            let (_, args) = terminal_command(&remote, Some(&action), None).unwrap();
            assert_eq!(
                args.last().unwrap().to_string_lossy(),
                crate::windows_remote_launch("acct.exe", &expected, true)
            );
            remote.os_hint = Some("wsl-windows".into());
            let (_, args) = terminal_command(&remote, Some(&action), None).unwrap();
            assert_eq!(
                args.last().unwrap().to_string_lossy(),
                crate::windows_via_wsl(&crate::windows_remote_launch("acct.exe", &expected, true))
            );
        }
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
