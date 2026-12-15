use chrono::{DateTime, Local, TimeDelta};
use serde_json::Value;

pub fn show(command: &str, data: &Value) {
    match command {
        "status" => status(data),
        "quota" => quota(data, Local::now()),
        "doctor" => table(
            ["Check", "Status", "Message"],
            items(&data["checks"]).map(|row| {
                [
                    cell(&row["check"]),
                    cell(&row["status"]),
                    cell(&row["message"]),
                ]
            }),
        ),
        "warmup" => {
            let now = Local::now();
            table(
                ["Account", "5h left", "7d left", "Error"],
                items(&data["results"]).map(|row| {
                    let [five_hour, seven_day] = codex_windows(&row["windows"], now);
                    [cell(&row["alias"]), five_hour, seven_day, failure(row)]
                }),
            );
        }
        "jobs" if data["candidates"].is_array() => {
            table(
                [
                    "Thread",
                    "Interrupted turn",
                    "Folder",
                    "Interrupted at",
                    "Confirmation",
                ],
                items(&data["candidates"]).map(|r| {
                    [
                        cell(&r["thread_id"]),
                        cell(&r["turn_id"]),
                        cell(&r["cwd"]),
                        cell(&r["interrupted_at"]),
                        cell(&r["confirmation"]),
                    ]
                }),
            );
            if data["skipped"].is_array() {
                table(
                    ["Thread", "Cannot continue"],
                    items(&data["skipped"]).map(|r| [cell(&r["thread_id"]), cell(&r["reason"])]),
                );
            }
        }
        "jobs" if data["confirmed"].is_boolean() => {
            if data["confirmed"] == true {
                println!("A new turn started in thread {}", cell(&data["thread_id"]));
            } else {
                println!("Continuation launched but not confirmed. Check the original thread before taking further action.");
            }
        }
        "jobs" if data["bindings"].is_array() => table(
            ["Job", "Provider", "Account", "Home", "Created"],
            items(&data["bindings"]).map(|row| {
                let provider = row["provider"]
                    .as_str()
                    .filter(|provider| !provider.is_empty())
                    .unwrap_or("codex");
                let home = if row["home_dir"].is_string() {
                    &row["home_dir"]
                } else {
                    &row["codex_home"]
                };
                [
                    cell(&row["job_id"]),
                    provider.into(),
                    cell(&row["alias"]),
                    cell(home),
                    cell(&row["created_at"]),
                ]
            }),
        ),
        "jobs" if data["action"] == "recovered" => {
            println!("Recovered AGY slot {}", cell(&data["alias"]))
        }
        "jobs" if data["conversation_id"].is_string() => {
            table(
                ["Conversation", "From", "To", "Action"],
                [[
                    cell(&data["conversation_id"]),
                    cell(&data["from"]),
                    cell(&data["to"]),
                    cell(&data["action"]),
                ]],
            );
            if data["resume_argv"].is_array() {
                println!(
                    "Resume in the original workspace (argv): {}",
                    data["resume_argv"]
                );
            }
        }
        "jobs" => job_resume(data),
        "backup" if data["files"].is_array() => {
            println!("Backup directory: {}", cell(&data["directory"]));
            table(
                ["File", "Bytes", "Modified"],
                items(&data["files"]).map(|row| {
                    [
                        cell(&row["name"]),
                        cell(&row["bytes"]),
                        cell(&row["modified_at"]),
                    ]
                }),
            );
        }
        "backup" => table(
            ["File", "Provider", "Credentials", "Skipped", "Restored"],
            [[
                cell(&data["name"]),
                cell(&data["provider"]),
                cell(&data["accounts"]),
                cell(&data["skipped"]),
                cell(&data["restored"]),
            ]],
        ),
        "settings" => table(
            ["AGY retry timer", "Timeout (seconds)"],
            [[yes(&data["enabled"]), cell(&data["timeout_secs"])]],
        ),
        "schedule" => schedule(data),
        "wakeup" => wakeup(data),
        "accounts" if data["accounts"].is_array() => table(
            ["Provider", "Account", "Scope", "Email", "Active"],
            items(&data["accounts"]).map(|row| {
                [
                    cell(&row["provider"]),
                    cell(&row["alias"]),
                    cell(&row["scope"]),
                    cell(&row["email"]),
                    yes(&row["active"]),
                ]
            }),
        ),
        "accounts" if data["saved"].is_boolean() => {
            if data["saved"] == true {
                println!("Saved new account {}", cell(&data["alias"]));
            } else {
                println!("No new account to save.");
            }
        }
        "accounts" => {
            table(
                ["Action", "Provider", "Account", "Scope"],
                [[
                    cell(&data["action"]),
                    cell(&data["provider"]),
                    cell(&data["alias"]),
                    cell(&data["scope"]),
                ]],
            );
            // Verification links are only useful when a human can click them.
            if data["action_url"]
                .as_str()
                .is_some_and(|url| !url.is_empty())
            {
                println!("Action URL: {}", cell(&data["action_url"]));
                if data["action_email"]
                    .as_str()
                    .is_some_and(|email| !email.is_empty())
                {
                    println!("Action email: {}", cell(&data["action_email"]));
                }
            }
        }
        "switch" => table(
            ["Account", "Scope", "Dry run", "Action"],
            items(&data["actions"]).map(|action| {
                [
                    cell(&data["target_alias"]),
                    cell(&data["scope"]),
                    yes(&data["dry_run"]),
                    cell(action),
                ]
            }),
        ),
        "recover" => table(
            ["Provider", "Status", "Message"],
            [[
                cell(&data["provider"]),
                cell(&data["status"]),
                cell(&data["message"]),
            ]],
        ),
        "service" => service(data),
        _ => (),
    }
}

fn service(data: &Value) {
    table(
        ["Service", "Action", "Running"],
        [[
            cell(&data["service"]["name"]),
            cell(&data["action"]),
            yes(&data["service"]["running"]),
        ]],
    );
    for line in items(&data["logs"]).filter_map(Value::as_str) {
        println!("{line}");
    }
    let details = &data["details"];
    if let Some(enabled) = details["linger_enabled"].as_bool() {
        println!("Linger: {}", if enabled { "enabled" } else { "disabled" });
    }
    if details["sources"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        table(
            ["Owner", "Alias", "Local", "Remote"],
            items(&details["sources"]).map(|row| {
                [
                    cell(&row["owner"]),
                    cell(&row["alias"]),
                    cell(&row["local_projects"]),
                    cell(&row["remote_projects"]),
                ]
            }),
        );
    }
    let sync = &details["credential_sync"];
    if sync.is_object() {
        table(
            [
                "Credentials in sync",
                "Credential Manager",
                "Jetski",
                "CLI token",
            ],
            [[
                yes(&sync["in_sync"]),
                cell(&sync["credential_manager"]),
                cell(&sync["jetski"]["state"]),
                cell(&sync["cli_token"]["state"]),
            ]],
        );
    }
}

fn status(data: &Value) {
    let providers = &data["providers"];
    let slots = items(&providers["codex"]["headless_slots"])
        .map(|slot| cell(&slot["alias"]))
        .collect::<Vec<_>>();
    let magpie = &providers["magpie"];
    table(
        ["Provider", "Active or configured", "Details"],
        [
            [
                "Codex".into(),
                cell(&providers["codex"]["active"]),
                if slots.is_empty() {
                    "No headless slots".into()
                } else {
                    format!("Headless: {}", slots.join(", "))
                },
            ],
            [
                "AGY".into(),
                cell(&providers["agy"]["active"]),
                match providers["agy"]["linger_enabled"].as_bool() {
                    Some(true) => "Linger: enabled".into(),
                    Some(false) => "Linger: disabled".into(),
                    None => "-".into(),
                },
            ],
            [
                "Magpie".into(),
                yes(&magpie["configured"]),
                if magpie["error"].is_null() {
                    cell(&magpie["gateway"])
                } else {
                    failure(magpie)
                },
            ],
        ],
    );
    if data["services"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        table(
            ["Service", "Running"],
            items(&data["services"]).map(|row| [cell(&row["name"]), yes(&row["running"])]),
        );
    }
    let processes = items(&data["processes"]).map(|row| {
        [
            cell(&row["name"]),
            yes(&row["running"]),
            items(&row["pids"]).map(cell).collect::<Vec<_>>().join(", "),
        ]
    });
    table(["Process", "Running", "PIDs"], processes);
    if data["recovery_required"] == true {
        table(
            ["Pending transaction", "Stage"],
            items(&data["pending_transactions"]).map(|row| [cell(&row["id"]), cell(&row["stage"])]),
        );
    }
}

fn quota(data: &Value, now: DateTime<Local>) {
    for (provider, field) in [("Codex", "codex_error"), ("AGY", "agy_error")] {
        if let Some(error) = data[field].as_object() {
            table(
                ["Provider", "Code", "Error"],
                [[
                    provider.into(),
                    cell(&error["code"]),
                    cell(&error["message"]),
                ]],
            );
        }
    }
    if data["codex"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        table(
            [
                "Codex account",
                "Scope",
                "Source",
                "5h left",
                "7d left",
                "Reset cards",
                "Error",
            ],
            items(&data["codex"]).map(|row| {
                let [five_hour, seven_day] = codex_windows(&row["windows"], now);
                [
                    cell(&row["alias"]),
                    cell(&row["scope"]),
                    cell(&row["source"]),
                    five_hour,
                    seven_day,
                    reset_cards(&row["rate_limit_reset_credits"]),
                    failure(row),
                ]
            }),
        );
    }
    if data["agy"].as_array().is_some_and(|rows| !rows.is_empty()) {
        table(
            [
                "AGY account",
                "Gemini 5h",
                "Gemini week",
                "3p 5h",
                "3p week",
                "Error / note",
            ],
            items(&data["agy"]).map(|row| {
                let [gemini_5h, gemini_weekly, third_party_5h, third_party_weekly] =
                    agy_buckets(&row["buckets"], now);
                [
                    cell(&row["alias"]),
                    gemini_5h,
                    gemini_weekly,
                    third_party_5h,
                    third_party_weekly,
                    agy_note(row),
                ]
            }),
        );
    }
    if let Some(gateways) = data["magpie_gateways"]
        .as_array()
        .filter(|rows| rows.len() > 1)
    {
        for gateway in gateways {
            magpie_quota(gateway, now, true);
        }
    } else if !data["magpie"].is_null() {
        magpie_quota(&data["magpie"], now, false);
    }
}

fn magpie_quota(magpie: &Value, now: DateTime<Local>, show_name: bool) {
    let gateway = cell(&magpie["gateway"]);
    let label = if show_name
        && magpie["gateway_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    {
        format!("{} ({gateway})", cell(&magpie["gateway_name"]))
    } else {
        gateway
    };
    table(
        ["Magpie gateway", "Models", "Error"],
        [[
            label,
            items(&magpie["models"]).count().to_string(),
            failure(magpie),
        ]],
    );
    let rows = magpie_rows(&magpie["quotas"], now);
    if !rows.is_empty() {
        table(
            ["Magpie provider", "Window", "Quota", "Reset", "Error"],
            rows,
        );
    }
    if items(&magpie["annotations"]).next().is_some() {
        table(
            ["Annotated model", "Multiplier", "Promo until", "Note"],
            items(&magpie["annotations"]).map(|row| {
                [
                    cell(&row["model"]),
                    cell(&row["multiplier"]),
                    cell(&row["promo_until"]),
                    cell(&row["note"]),
                ]
            }),
        );
    }
}

fn codex_windows(windows: &Value, now: DateTime<Local>) -> [String; 2] {
    ["5h", "7d"].map(|name| {
        let window = &windows[name];
        let reset = format_reset(
            window["reset_at"].as_str(),
            window["reset_in_secs"].as_u64(),
            now,
        );
        format_window(window, reset)
    })
}

fn agy_buckets(buckets: &Value, now: DateTime<Local>) -> [String; 4] {
    [
        "gemini_5h",
        "gemini_weekly",
        "third_party_5h",
        "third_party_weekly",
    ]
    .map(|name| {
        let bucket = &buckets[name];
        let reset = bucket["reset_at"]
            .as_str()
            .filter(|at| !at.is_empty())
            .and_then(|at| format_reset(Some(at), bucket["reset_in_secs"].as_u64(), now));
        format_window(bucket, reset)
    })
}

fn magpie_rows(quotas: &Value, now: DateTime<Local>) -> Vec<[String; 5]> {
    let mut rows = Vec::new();
    for provider in items(quotas) {
        let name = format!(
            "{}/{}",
            cell(&provider["provider"]),
            cell(&provider["name"])
        );
        if items(&provider["windows"]).next().is_none() {
            rows.push([name, "-".into(), "-".into(), "-".into(), failure(provider)]);
            continue;
        }
        rows.extend(items(&provider["windows"]).map(|window| {
            [
                name.clone(),
                cell(&window["name"]),
                cell(&window["display"]),
                format_reset(window["resets_at"].as_str(), None, now).unwrap_or_else(|| "-".into()),
                failure(provider),
            ]
        }));
    }
    rows
}

fn job_resume(data: &Value) {
    table(
        ["Job", "Provider", "Account", "Ready", "Wait", "Resume"],
        [[
            cell(&data["job_id"]),
            cell(&data["provider"]),
            cell(&data["alias"]),
            yes(&data["slot_available"]),
            reset_cell(&data["earliest_reset_at"], &data["wait_secs"]),
            cell(&data["resume_command"]),
        ]],
    );
    if data["alternative_alias"]
        .as_str()
        .is_some_and(|alias| !alias.is_empty())
    {
        println!("Alternative account: {}", cell(&data["alternative_alias"]));
    }
    if let Some(hint) = data["restart_hint"]
        .as_str()
        .filter(|hint| !hint.is_empty())
    {
        println!("Restart hint: {hint}");
    }
}

fn schedule(data: &Value) {
    let cadence = match data["interval_mins"].as_u64() {
        Some(mins) => format!("every {mins} min"),
        None => data["cron"]
            .as_str()
            .filter(|cron| !cron.is_empty())
            .map_or_else(|| "-".into(), str::to_owned),
    };
    let accounts = if data["all"].as_bool() == Some(true) {
        "all headless accounts".into()
    } else if items(&data["accounts"]).next().is_some() {
        items(&data["accounts"])
            .map(cell)
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        "-".into()
    };
    table(
        [
            "Enabled",
            "Backend",
            "Schedule",
            "Max delay (min)",
            "Accounts",
            "Command",
        ],
        [[
            yes(&data["enabled"]),
            cell(&data["backend"]),
            cadence,
            data["jitter_mins"].as_u64().unwrap_or_default().to_string(),
            accounts,
            cell(&data["command"]),
        ]],
    );
    if let Some(warning) = data["warning"]
        .as_str()
        .filter(|warning| !warning.is_empty())
    {
        println!("Warning: {warning}");
    }
}

fn wakeup(data: &Value) {
    table(
        ["Job", "Provider", "Account", "Ready", "Wait", "Alternative"],
        items(&data["jobs"]).map(|row| {
            [
                cell(&row["job_id"]),
                cell(&row["provider"]),
                cell(&row["alias"]),
                yes(&row["slot_available"]),
                reset_cell(&row["earliest_reset_at"], &row["wait_secs"]),
                cell(&row["alternative_alias"]),
            ]
        }),
    );
    table(
        [
            "Account",
            "Provider",
            "Scope",
            "Available",
            "Left",
            "Reset",
            "Error",
        ],
        items(&data["accounts"]).map(|row| {
            [
                cell(&row["alias"]),
                cell(&row["provider"]),
                cell(&row["scope"]),
                yes(&row["available"]),
                percent(&row["remaining_pct"]),
                reset_cell(&row["reset_at"], &row["reset_in_secs"]),
                cell(&row["error"]),
            ]
        }),
    );
}

fn reset_cards(summary: &Value) -> String {
    let Some(count) = summary["available_count"].as_u64() else {
        return "-".into();
    };
    let mut text = count.to_string();
    for card in items(&summary["credits"]) {
        text.push_str(&format!(
            " [{} / {}]",
            cell(&card["name"]),
            cell(&card["expires_at"])
        ));
    }
    text
}

fn reset_cell(reset_at: &Value, reset_in_secs: &Value) -> String {
    let reset = reset_at.as_str().filter(|at| !at.is_empty());
    match reset_in_secs.as_u64() {
        Some(0) => "ready now".into(),
        Some(secs) => match reset {
            Some(at) => format!("{} ({at})", format_countdown(secs)),
            None => format_countdown(secs),
        },
        None => reset.map_or_else(|| "-".into(), str::to_owned),
    }
}

fn percent(value: &Value) -> String {
    let Some(remaining) = value.as_f64() else {
        return "-".into();
    };
    let remaining = format!("{remaining:.2}");
    format!("{}%", remaining.trim_end_matches('0').trim_end_matches('.'))
}

/// AGY business credentials bill through GCP and have no consumer windows; show the
/// note where a quota error would otherwise sit.
fn agy_note(row: &Value) -> String {
    let error = failure(row);
    if error != "-" {
        return error;
    }
    let Some(note) = row["billing_note"].as_str().filter(|note| !note.is_empty()) else {
        return "-".into();
    };
    match row["project_id"].as_str().filter(|id| !id.is_empty()) {
        Some(project) => format!("{note} ({project})"),
        None => note.to_string(),
    }
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn cell(value: &Value) -> String {
    match value {
        Value::Null => "-".into(),
        Value::String(s) if s.is_empty() => "-".into(),
        Value::String(s) => s
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect(),
        _ => value.to_string(),
    }
}

fn yes(value: &Value) -> String {
    if value == true {
        "yes".into()
    } else {
        "no".into()
    }
}

fn failure(row: &Value) -> String {
    cell(&row["error"]["message"])
}

fn format_window(window: &Value, reset: Option<String>) -> String {
    let Some(remaining) = window["remaining_pct"].as_f64() else {
        return "-".into();
    };
    let remaining = format!("{remaining:.2}");
    let remaining = remaining.trim_end_matches('0').trim_end_matches('.');
    match reset {
        Some(reset) => format!("{remaining}% ({reset})"),
        None => format!("{remaining}%"),
    }
}

fn format_reset(
    reset_at: Option<&str>,
    reset_in_secs: Option<u64>,
    now: DateTime<Local>,
) -> Option<String> {
    let Some(reset_at) = reset_at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()) else {
        return reset_in_secs.map(format_countdown);
    };
    let until_reset = reset_at.signed_duration_since(now);
    let countdown =
        format_countdown(reset_in_secs.unwrap_or(until_reset.num_seconds().max(0) as u64));
    let time_format = if until_reset > TimeDelta::days(1) {
        "%m-%d %H:%M"
    } else {
        "%H:%M"
    };
    let reset_at = reset_at.with_timezone(&Local);
    Some(format!("{countdown} / {}", reset_at.format(time_format)))
}

fn format_countdown(seconds: u64) -> String {
    let minutes = seconds / 60;
    let hours = minutes / 60;
    let (major, major_unit, minor, minor_unit) = match seconds {
        86400.. => (hours / 24, 'd', hours % 24, 'h'),
        3600.. => (hours, 'h', minutes % 60, 'm'),
        60.. => (minutes, 'm', 0, 's'),
        0 => return "0m".into(),
        _ => (seconds, 's', 0, 's'),
    };
    if minor == 0 {
        format!("{major}{major_unit}")
    } else {
        format!("{major}{major_unit}{minor}{minor_unit}")
    }
}

fn table<const N: usize>(headers: [&str; N], rows: impl IntoIterator<Item = [String; N]>) {
    let rows: Vec<_> = rows.into_iter().collect();
    let mut widths = headers.map(|header| header.chars().count());
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let print_row = |row: &[String; N]| {
        for (i, value) in row.iter().enumerate() {
            if i + 1 < N {
                print!("{value:<width$}  ", width = widths[i]);
            } else {
                println!("{value}");
            }
        }
    };
    print_row(&headers.map(str::to_owned));
    if rows.is_empty() {
        println!("(none)");
    }
    for row in &rows {
        print_row(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> DateTime<Local> {
        DateTime::parse_from_rfc3339("2026-12-10T15:39:00Z")
            .unwrap()
            .with_timezone(&Local)
    }

    #[test]
    fn codex_quota_and_warmup_window_cells() {
        let now = now();
        let windows = json!({
            "5h": {
                "remaining_pct": 95.0,
                "reset_at": "2026-12-10T17:17:00+01:00",
                "reset_in_secs": 2220
            },
            "7d": {"remaining_pct": 83.70, "reset_at": "2026-12-15T02:39:00Z"}
        });
        let short_reset = now + TimeDelta::minutes(38);
        let long_reset = now + TimeDelta::hours(107);
        assert_eq!(
            codex_windows(&windows, now),
            [
                format!("95% (37m / {})", short_reset.format("%H:%M")),
                format!("83.7% (4d11h / {})", long_reset.format("%m-%d %H:%M")),
            ]
        );

        let windows = json!({
            "5h": {"remaining_pct": 100.0},
            "7d": {"remaining_pct": null, "reset_at": "2026-12-15T02:39:00Z"}
        });
        assert_eq!(codex_windows(&windows, now), ["100%", "-"]);
        let windows = json!({"5h": {"remaining_pct": 50.0, "reset_in_secs": 45}});
        assert_eq!(codex_windows(&windows, now), ["50% (45s)", "-"]);
    }

    #[test]
    fn agy_formats_all_buckets_with_optional_resets() {
        let now = now();
        let buckets = json!({
            "gemini_5h": {"remaining_pct": 96.5, "reset_at": "2026-12-10T17:54:00Z"},
            "gemini_weekly": {"remaining_pct": 100.0, "reset_at": null, "reset_in_secs": 45},
            "third_party_5h": {"remaining_pct": 100.0, "reset_at": ""},
            "third_party_weekly": {"remaining_pct": 66.79, "reset_at": "2026-12-11T15:39:00Z"}
        });
        let short_reset = now + TimeDelta::minutes(135);
        let daily_reset = now + TimeDelta::days(1);
        assert_eq!(
            agy_buckets(&buckets, now),
            [
                format!("96.5% (2h15m / {})", short_reset.format("%H:%M")),
                "100%".into(),
                "100%".into(),
                format!("66.79% (1d / {})", daily_reset.format("%H:%M")),
            ]
        );
    }

    #[test]
    fn magpie_rows_show_resets_or_a_dash() {
        let now = now();
        let quotas = json!([{
            "provider": "codex",
            "name": "work",
            "windows": [
                {"name": "5h", "display": "42 / 100", "resets_at": "2026-12-10T15:39:45Z"},
                {"name": "7d", "display": "80 / 100", "resets_at": null},
                {"name": "monthly", "display": "100 / 100", "resets_at": ""},
                {"name": "yearly", "display": "100 / 100"}
            ]
        }]);
        let reset = now + TimeDelta::seconds(45);
        assert_eq!(
            magpie_rows(&quotas, now),
            [
                [
                    "codex/work".into(),
                    "5h".into(),
                    "42 / 100".into(),
                    format!("45s / {}", reset.format("%H:%M")),
                    "-".into(),
                ],
                ["codex/work", "7d", "80 / 100", "-", "-"].map(str::to_owned),
                ["codex/work", "monthly", "100 / 100", "-", "-"].map(str::to_owned),
                ["codex/work", "yearly", "100 / 100", "-", "-"].map(str::to_owned),
            ]
        );
    }

    #[test]
    fn elapsed_resets_use_zero_countdown() {
        let now = now();
        let reset = now - TimeDelta::minutes(1);
        assert_eq!(
            format_reset(Some("2026-12-10T15:38:00Z"), None, now),
            Some(format!("0m / {}", reset.format("%H:%M")))
        );
    }

    #[test]
    fn reset_cells_cover_ready_countdowns_and_absolute_times() {
        assert_eq!(reset_cell(&json!(""), &json!(0)), "ready now");
        assert_eq!(reset_cell(&json!(null), &json!(5400)), "1h30m");
        assert_eq!(
            reset_cell(&json!("2026-12-11T00:00:00Z"), &json!(null)),
            "2026-12-11T00:00:00Z"
        );
        assert_eq!(reset_cell(&json!(null), &json!(null)), "-");
        assert_eq!(
            reset_cell(&json!("2026-12-11T00:00:00Z"), &json!(90)),
            "1m (2026-12-11T00:00:00Z)"
        );
    }

    #[test]
    fn percent_formats_remaining_values() {
        assert_eq!(percent(&json!(82.0)), "82%");
        assert_eq!(percent(&json!(66.79)), "66.79%");
        assert_eq!(percent(&json!(null)), "-");
    }

    #[test]
    fn agy_notes_surface_billing_notes_only_without_an_error() {
        assert_eq!(
            agy_note(&json!({
                "error": null,
                "billing_note": "GCP project billing (fallback)",
                "project_id": "gcp-project-1",
            })),
            "GCP project billing (fallback) (gcp-project-1)"
        );
        assert_eq!(
            agy_note(&json!({ "error": null, "billing_note": "GCP project billing (fallback)" })),
            "GCP project billing (fallback)"
        );
        assert_eq!(
            agy_note(&json!({
                "error": { "message": "boom" },
                "billing_note": "GCP project billing (fallback)",
            })),
            "boom"
        );
        assert_eq!(
            agy_note(&json!({ "error": null, "billing_note": null })),
            "-"
        );
    }
}
