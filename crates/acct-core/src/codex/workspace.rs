use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::SystemTime,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::identity::Identity;
use crate::{vault::read_bytes, CoreError};

pub type State = Map<String, Value>;
pub const CONTENT_OWNER: &str = "electron-renderer-content-owner";
pub const ATOMS: &str = "electron-persisted-atom-state";
pub const OWNER_ATOMS: &str = "electron-owner-atoms:";
pub const OWNER_VALUE: &str = "electron-owner-value:";
pub const REMOTE_PREFERENCE: &str = "electron-account-remote-preference:";
pub const REMOTE_GLOBALS: &[&str] = &[
    "selected-remote-host-id",
    "active-remote-project-id",
    "connection-group-order",
    "remote-cwds-by-host-and-workspace",
    "host-id-remote-control-allowed",
    "added-remote-control-env-ids",
    "remote-project-connection-backfill-completed",
    "remote-connection-auto-connect-by-host-id",
];
const LOCAL_ACCOUNT_GLOBALS: &[&str] = &[
    "open-in-target-preferences",
    "worktree-repository-preferences",
    "selected-project",
    "app-server-pending-project-deletions-by-host",
    "app-server-projects-migration-by-host",
    "app-server-migrated-pinned-thread-ids-by-host",
    "thread-writable-roots",
    "thread-workspace-root-hints",
    "thread-projectless-output-directories",
    "project-writable-roots",
    "active-workspace-roots",
    "electron-saved-workspace-roots",
    "electron-workspace-root-labels",
];
pub const PROJECT_GLOBALS: &[&str] = &[
    "local-projects",
    "remote-projects",
    "app-server-project-id-by-legacy-project-id-by-host",
    "project-appearances",
    "project-files",
    "pinned-thread-ids",
    "pinned-project-ids",
    "sidebar-project-thread-orders",
    "sidebar-thread-metadata",
    "thread-project-assignments",
    "thread-project-membership-host-ids",
    "projectless-thread-ids",
    "project-order",
];
const PRIVATE_GLOBALS: &[&str] = &[
    "open-in-target-preferences",
    "worktree-repository-preferences",
    "app-server-pending-project-deletions-by-host",
    "project-writable-roots",
    "thread-writable-roots",
    "host-id-remote-control-allowed",
    "added-remote-control-env-ids",
];
const SHARED_ATOMS: &[&str] = &[
    "flat-project-sidebar-preferences-v1",
    "sidebar-project-list-expanded-v1",
    "sidebar-collapsed-sections-v1",
    "unified-sidebar-project-order-v1",
    "sidebar-width",
];
pub const EXPANDED_PREFIX: &str = "sidebar-project-expanded-v1-codex:";
pub const SECTIONS: &str = "sidebar-custom-sections-v3";
const MACHINE_ATOMS: &[&str] = &[
    "last_completed_onboarding",
    "electron:onboarding-projectless-completed",
    "electron:bedrock-govcloud-guidance-acknowledged",
    "ctrl-tab-shortcut-notice-shown",
    "number-shortcut-notice-shown",
    "thread-sort-key",
];
const LIVE_ATOMS: &[&str] = &[
    "prompt-history",
    "composer-retained-documents-v1",
    "image-text-editing-requests",
    "codex-dictation-feedback-messages-v1",
    "chatgpt-dictation-feedback-messages-v1",
    "pinned-content-tabs-v1",
    "pinned-content-tab-presentation-v1",
    "settings-workspace-tabs-v1",
];

fn account_globals() -> impl Iterator<Item = &'static str> {
    LOCAL_ACCOUNT_GLOBALS.iter().chain(REMOTE_GLOBALS).copied()
}

fn shared_atom(key: &str) -> bool {
    SHARED_ATOMS.contains(&key) || key.starts_with(EXPANDED_PREFIX)
}

pub fn owner_atom(key: &str) -> bool {
    !MACHINE_ATOMS.contains(&key)
        && !LIVE_ATOMS.contains(&key)
        && !key
            .split([':', '-'])
            .any(|word| matches!(word, "draft" | "drafts"))
        && !key.starts_with("thread-browser-tabs-v1:")
        && !key.starts_with("thread-tab-routes-v1:")
}

pub fn storage_key(key: &str, owner: &str) -> String {
    let prefix = if REMOTE_GLOBALS.contains(&key) {
        REMOTE_PREFERENCE
    } else {
        OWNER_VALUE
    };
    format!("{prefix}{key}:{owner}")
}

pub fn valid_owner(owner: &str) -> bool {
    owner == "signed-out"
        || (owner.len() == 64
            && owner
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
}

fn invalid_state() -> CoreError {
    CoreError::InvalidConfig("Unsupported Codex desktop workspace state".into())
}

fn scoped_owner(key: &str) -> Result<Option<&str>, CoreError> {
    if let Some(owner) = key.strip_prefix(OWNER_ATOMS) {
        return if valid_owner(owner) {
            Ok(Some(owner))
        } else {
            Err(invalid_state())
        };
    }
    for prefix in [OWNER_VALUE, REMOTE_PREFERENCE] {
        if let Some(suffix) = key.strip_prefix(prefix) {
            let (name, owner) = suffix
                .rsplit_once(':')
                .filter(|(_, owner)| valid_owner(owner))
                .ok_or_else(invalid_state)?;
            return if !account_globals().any(|known| name == known)
                || key == storage_key(name, owner)
            {
                Ok(Some(owner))
            } else {
                Err(invalid_state())
            };
        }
    }
    Ok(None)
}

fn is_cloud_id(value: &str) -> bool {
    value.starts_with("g-p-") || value.starts_with("chatgpt:")
}

pub fn cloud_id(value: &Value) -> bool {
    value.as_str().is_some_and(is_cloud_id)
}

pub fn cloud_reference(value: &Value) -> bool {
    cloud_id(value)
        || value.as_object().is_some_and(|obj| {
            obj.get("projectKind").is_some_and(|kind| kind == "cloud")
                || obj.values().any(cloud_reference)
        })
}

pub fn clean(value: &Value) -> Value {
    match value {
        Value::Object(obj) => Value::Object(
            obj.iter()
                .filter(|(key, value)| {
                    !is_cloud_id(key)
                        && !matches!(
                            key.as_str(),
                            "chatGptBacking" | "chatGptBackingCreation" | "retiredChatGptBacking"
                        )
                        && (!cloud_reference(value)
                            || value.get("rootPaths").is_some_and(Value::is_array))
                })
                .map(|(key, value)| (key.clone(), clean(value)))
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .iter()
                .filter(|value| !cloud_reference(value))
                .map(clean)
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn validate(state: &State) -> Result<(), CoreError> {
    if state.contains_key("electron-account-renderer-state-v1")
        || !state
            .get(CONTENT_OWNER)
            .and_then(Value::as_str)
            .is_some_and(valid_owner)
        || state.get(ATOMS).is_some_and(|value| !value.is_object())
    {
        return Err(invalid_state());
    }
    for (key, value) in state {
        scoped_owner(key)?;
        if key.starts_with(OWNER_ATOMS) && !value.is_object() {
            return Err(invalid_state());
        }
    }
    if let Some(local) = state.get("local-projects") {
        let local = local.as_object().ok_or_else(invalid_state)?;
        if !local
            .values()
            .all(|v| v.get("rootPaths").is_some_and(Value::is_array))
        {
            return Err(invalid_state());
        }
    }
    if let Some(remote) = state.get("remote-projects") {
        let remote = remote.as_array().ok_or_else(invalid_state)?;
        if !remote.iter().all(|v| {
            ["id", "hostId", "remotePath"]
                .iter()
                .all(|key| v.get(key).is_some_and(Value::is_string))
        }) {
            return Err(invalid_state());
        }
    }
    Ok(())
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct View {
    pub globals: State,
    pub atoms: State,
}

pub fn views(state: &State) -> Result<BTreeMap<String, View>, CoreError> {
    validate(state)?;
    let active = state[CONTENT_OWNER].as_str().expect("validated owner");
    let mut owners = BTreeSet::from([active]);
    for key in state.keys() {
        if let Some(owner) = scoped_owner(key)? {
            owners.insert(owner);
        }
    }
    let catalog: State = PROJECT_GLOBALS
        .iter()
        .filter_map(|&key| Some((key.to_owned(), state.get(key)?.clone())))
        .collect();
    let mut result = BTreeMap::new();
    for owner in owners {
        let mut globals = catalog.clone();
        for key in account_globals() {
            if let Some(value) = state
                .get(&storage_key(key, owner))
                .or_else(|| (owner == active).then(|| state.get(key)).flatten())
            {
                globals.insert(key.into(), value.clone());
            }
        }
        let mut atoms = state
            .get(&format!("{OWNER_ATOMS}{owner}"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if let Some(live) = state
            .get(ATOMS)
            .and_then(Value::as_object)
            .filter(|_| owner == active)
        {
            atoms.extend(live.clone());
        }
        result.insert(owner.into(), View { globals, atoms });
    }
    Ok(result)
}

pub fn snapshot(view: &View, account_id: Option<&str>) -> View {
    let globals = view
        .globals
        .iter()
        .filter(|(key, value)| {
            let key = key.as_str();
            (PROJECT_GLOBALS.contains(&key)
                || (account_globals().any(|known| key == known) && !PRIVATE_GLOBALS.contains(&key)))
                && !(key == "selected-project" && cloud_reference(value))
        })
        .map(|(key, value)| (key.clone(), clean(value)))
        .collect();
    let mut atoms: State = view
        .atoms
        .iter()
        .filter(|(key, _)| shared_atom(key))
        .map(|(key, value)| (key.clone(), clean(value)))
        .collect();
    if let Some(sections) = view.atoms.get(SECTIONS).and_then(Value::as_object) {
        let selected = account_id
            .and_then(|id| sections.get(id))
            .filter(|v| !v.is_null())
            .or_else(|| {
                (sections.len() == 1)
                    .then(|| sections.values().next())
                    .flatten()
            });
        if let Some(selected) = selected.filter(|value| value.is_object()) {
            atoms.insert("@codex-sections".into(), clean(selected));
        }
    }
    View { globals, atoms }
}

pub fn counts(shared: &View) -> (usize, usize) {
    (
        shared
            .globals
            .get("local-projects")
            .and_then(Value::as_object)
            .map_or(0, Map::len),
        shared
            .globals
            .get("remote-projects")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
    )
}

pub fn candidates(state: &State) -> Result<Vec<(String, usize, usize)>, CoreError> {
    let mut all = views(state)?;
    let active = state[CONTENT_OWNER].as_str().expect("validated owner");
    let view = all.remove(active).expect("active owner view");
    let (local, remote) = counts(&snapshot(&view, None));
    Ok(std::iter::once(active.to_owned())
        .chain(all.into_keys())
        .map(|owner| (owner, local, remote))
        .collect())
}

pub fn apply_shared(view: &View, shared: &View, account_id: &str) -> Result<View, CoreError> {
    let mut result = view.clone();
    for key in account_globals().filter(|key| !PRIVATE_GLOBALS.contains(key)) {
        let old = result.globals.remove(key);
        let new = shared.globals.get(key);
        let merged = match old {
            Some(Value::Object(mut private)) => {
                private.retain(|key, value| is_cloud_id(key) || cloud_reference(value));
                if private.is_empty() {
                    new.cloned()
                } else {
                    if let Some(Value::Object(new)) = new {
                        private.extend(new.clone());
                    }
                    Some(Value::Object(private))
                }
            }
            Some(Value::Array(mut private)) => {
                private.retain(cloud_reference);
                if private.is_empty() {
                    new.cloned()
                } else {
                    let mut merged = new.and_then(Value::as_array).cloned().unwrap_or_default();
                    merged.extend(private);
                    Some(Value::Array(merged))
                }
            }
            _ => new.cloned(),
        };
        if let Some(value) = merged {
            result.globals.insert(key.into(), value);
        }
    }
    result.atoms.retain(|key, _| !shared_atom(key));
    for (key, value) in &shared.atoms {
        if key == "@codex-sections" {
            result
                .atoms
                .entry(SECTIONS)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .ok_or_else(invalid_state)?
                .insert(account_id.into(), value.clone());
        } else {
            result.atoms.insert(key.clone(), value.clone());
        }
    }
    Ok(result)
}

pub struct Prepared {
    pub state: State,
    pub workspace: View,
    pub source_owner: String,
}

pub fn prepare(
    state: &State,
    current: &Identity,
    target: &Identity,
    source_owner: Option<&str>,
) -> Result<Prepared, CoreError> {
    let all = views(state)?;
    let active = state[CONTENT_OWNER].as_str().expect("validated owner");
    let current_owner = current.owner();
    let target_owner = target.owner();
    let source = source_owner.filter(|owner| !owner.is_empty()).unwrap_or(
        if all.contains_key(&current_owner) {
            &current_owner
        } else {
            active
        },
    );
    let source_view = all.get(source).ok_or_else(|| {
        CoreError::blocked("Selected workspace owner changed; refresh available sources")
    })?;
    let shared = snapshot(
        source_view,
        (source == current_owner).then_some(current.account_id.as_str()),
    );
    let empty = View::default();
    let destination = apply_shared(
        all.get(&target_owner).unwrap_or(&empty),
        &shared,
        &target.account_id,
    )?;
    let mut result = state.clone();
    for (owner, view) in [(active, &all[active]), (&target_owner, &destination)] {
        for key in account_globals() {
            let stored = storage_key(key, owner);
            if let Some(value) = view.globals.get(key) {
                result.insert(stored, value.clone());
            } else {
                result.remove(&stored);
            }
        }
        let atoms = view
            .atoms
            .iter()
            .filter(|(key, _)| owner_atom(key))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        result.insert(format!("{OWNER_ATOMS}{owner}"), Value::Object(atoms));
    }
    for key in account_globals() {
        result.remove(key);
    }
    let switching = active != target_owner;
    let live = state
        .get(ATOMS)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(key, _)| {
            if switching {
                MACHINE_ATOMS.contains(&key.as_str())
            } else {
                !owner_atom(key)
            }
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    result.insert(ATOMS.into(), Value::Object(live));
    if switching {
        result.remove("queued-follow-ups");
    }
    result.insert(CONTENT_OWNER.into(), Value::String(target_owner));
    validate(&result)?;
    Ok(Prepared {
        state: result,
        workspace: shared,
        source_owner: source.into(),
    })
}

/// SystemTime preserves the filesystem's full modification timestamp precision.
pub fn config_version(home: &Path) -> Result<Option<(Vec<u8>, SystemTime)>, CoreError> {
    let path = home.join("config.toml");
    let Some(raw) = read_bytes(&path, true)? else {
        return Ok(None);
    };
    Ok(Some((raw, fs::metadata(path)?.modified()?)))
}
