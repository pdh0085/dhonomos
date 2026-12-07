//! Task kinds: what operators ask devices to do. Independent of the queue.

use dhonomos_cwmp_codec::{
    AddObject, CancelTransfer, ChangeDUState, DeleteObject, Download, DuOperation, FactoryReset,
    GetAllQueuedTransfers, GetParameterAttributes, GetParameterNames, GetParameterValues,
    InstallOp, ParameterValue, Reboot, Rpc, ScheduleDownload, ScheduleInform,
    SetParameterAttributes, SetParameterAttributesStruct, SetParameterValues, TimeWindow,
    UninstallOp, UpdateOp, Upload,
};
use dhonomos_store::NewTask;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Firmware images of a TR-181 device. Read again at each boot (ADR-108).
pub(crate) const FIRMWARE_IMAGES: &str = "Device.DeviceInfo.FirmwareImage.";

/// Task queued at boot -> read firmware images again (ADR-108).
/// Fallback to the other image changes neither firmware version nor full-read data
/// -> only this read shows it.
/// `boot` = boot ID (Inform CurrentTime, Notify `msg_id`) -> same boot read once.
pub(crate) fn boot_firmware_read(tenant_id: Uuid, device_id: Uuid, boot: &str) -> NewTask {
    let (kind, payload) = TaskKind::GetParameterValues {
        names: vec![FIRMWARE_IMAGES.into()],
    }
    .to_row();
    NewTask {
        priority: -10,
        idempotency_key: Some(format!("boot-fwimage:{device_id}:{boot}")),
        created_by: Some("system:boot".into()),
        ..NewTask::new(tenant_id, device_id, kind, payload)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetValue {
    /// Parameter path.
    pub name: String,
    pub value: String,
    /// XML Schema type, e.g. `unsignedInt`. Default `string`.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub xsd_type: Option<String>,
    /// Password or key -> stored encrypted in queue (needs `--secrets-key`), shown as `********`.
    /// Value starting with `enc:` -> refused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
}

/// TR-106 primitive type names, bare (no `xsd:`). Copy of `dhonomos_datamodel::BaseType` names;
/// core has no datamodel dependency.
const XSD_TYPES: [&str; 10] = [
    "string",
    "int",
    "unsignedInt",
    "long",
    "unsignedLong",
    "boolean",
    "dateTime",
    "base64",
    "hexBinary",
    "decimal",
];

/// Drop one leading `xsd:` -> codec adds its own (else `xsd:xsd:boolean`, CPE fault 9006).
fn bare_xsd_type(t: &str) -> &str {
    t.strip_prefix("xsd:").unwrap_or(t)
}

/// Every `type` = TR-106 name, with or without `xsd:`. Case-sensitive. `None` = `string`.
fn check_xsd_types(values: &[SetValue]) -> Result<(), String> {
    let Some((name, t)) = values.iter().find_map(|v| {
        v.xsd_type
            .as_deref()
            .filter(|t| !XSD_TYPES.contains(&bare_xsd_type(t)))
            .map(|t| (&v.name, t))
    }) else {
        return Ok(());
    };
    let (last, head) = XSD_TYPES.split_last().unwrap_or((&"", &[]));
    Err(format!(
        "unknown type {t:?} for {name} (want {} or {last})",
        head.join(", ")
    ))
}

/// Controller role table (TR-181 `Device.LocalAgent.ControllerTrust.Role.{i}.`).
const ROLE_PREFIX: &str = "Device.LocalAgent.ControllerTrust.Role.";
/// Params of `Role.{i}.Permission.{i}.` holding `rwxn` permission strings.
const PERMISSION_PARAMS: [&str; 4] = ["Param", "Obj", "InstantiatedObj", "CommandEvent"];

/// Permission string = 4 chars in `rwxn` order, `-` for absent (design 18 sec. 2).
fn is_permission(value: &str) -> bool {
    let b = value.as_bytes();
    b.len() == 4
        && matches!(b[0], b'r' | b'-')
        && matches!(b[1], b'w' | b'-')
        && matches!(b[2], b'x' | b'-')
        && matches!(b[3], b'n' | b'-')
}

fn permission_error(name: &str) -> String {
    format!("{name} must be four characters r/w/x/n or '-' (e.g. \"r--n\")")
}

/// `Role.<i>.Permission.<i>.(Param|Obj|InstantiatedObj|CommandEvent)` -> value must be `rwxn`
/// (design 18 sec. 3 item 4). Instance parts not checked -> `*`, aliases, search exprs too.
fn check_permissions(values: &[SetValue]) -> Result<(), String> {
    let is_permission_param = |name: &str| {
        name.strip_prefix(ROLE_PREFIX).is_some_and(|rest| {
            rest.contains(".Permission.")
                && rest
                    .rsplit_once('.')
                    .is_some_and(|(_, last)| PERMISSION_PARAMS.contains(&last))
        })
    };
    match values
        .iter()
        .find(|v| is_permission_param(&v.name) && !is_permission(&v.value))
    {
        Some(v) => Err(permission_error(&v.name)),
        None => Ok(()),
    }
}

/// AddObject: params relative to `object`. Object under `Role.` + param one of the 4
/// -> value must be `rwxn` (USP Add sets only direct params -> object = a Permission table).
fn check_add_permissions(object: &str, params: &[SetValue]) -> Result<(), String> {
    if !object.starts_with(ROLE_PREFIX) {
        return Ok(());
    }
    match params
        .iter()
        .find(|p| PERMISSION_PARAMS.contains(&p.name.as_str()) && !is_permission(&p.value))
    {
        Some(p) => Err(permission_error(&format!("{object}{}", p.name))),
        None => Ok(()),
    }
}

/// Notification attribute change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetNotification {
    /// Parameter path.
    pub name: String,
    /// 0 = off, 1 = passive, 2 = active.
    pub notification: i32,
}

/// ScheduleDownload time window (CW-05). Times = s from now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeWindowSpec {
    /// Window start, s from now.
    pub start: u32,
    /// Window end, s from now. `start` < `end`.
    pub end: u32,
    /// One of [`WINDOW_MODES`].
    pub mode: String,
    /// Text shown to the user, mode `4 Confirmation Needed`.
    #[serde(default)]
    pub user_message: String,
    /// Retries in this window, -1 = CPE decides.
    #[serde(default = "default_max_retries")]
    pub max_retries: i32,
}

fn default_max_retries() -> i32 {
    -1
}

/// TR-069 WindowMode values.
pub const WINDOW_MODES: [&str; 4] = [
    "1 At Any Time",
    "2 Immediately",
    "3 When Idle",
    "4 Confirmation Needed",
];

/// Last window end, s. Waiting transfer fails 24 h after send (`fail_stale_waiting`)
/// -> 20 h leaves 4 h for a transfer started late in the window.
const MAX_WINDOW_END: u32 = 72_000;

/// 1-2 windows, `start` < `end`, no overlap, known mode, end within 20 h.
fn check_time_windows(windows: &[TimeWindowSpec]) -> Result<(), String> {
    if windows.is_empty() || windows.len() > 2 {
        return Err("schedule_download needs 1 or 2 time windows".into());
    }
    for w in windows {
        if w.start >= w.end {
            return Err(format!(
                "time window start ({}) must be before its end ({})",
                w.start, w.end
            ));
        }
        if !WINDOW_MODES.contains(&w.mode.as_str()) {
            return Err(format!(
                "unknown time window mode {:?} (want one of {})",
                w.mode,
                WINDOW_MODES.join(", ")
            ));
        }
    }
    if let [first, second] = windows
        && second.start < first.end
    {
        return Err("the second time window must start at or after the end of the first".into());
    }
    if windows.last().is_some_and(|w| w.end > MAX_WINDOW_END) {
        return Err(
            "time windows must end within 20 hours (a waiting transfer expires 24 h after it is sent)".into(),
        );
    }
    Ok(())
}

/// Kinds a `cancel_transfer` may name: end by TransferComplete.
pub(crate) const TRANSFER_KINDS: [&str; 3] = ["download", "schedule_download", "upload"];

/// Can `cancel_transfer` name `target` for `device`? `None` = ok.
/// Target = transfer task of the same device, waiting for TransferComplete.
/// Other device's task -> same text as missing (no cross-device leak).
pub fn cancel_target_error(target: Option<&dhonomos_store::Task>, device: Uuid) -> Option<String> {
    let t = match target {
        Some(t) if t.device_id == device => t,
        _ => return Some(not_found_text(target.map(|t| t.id))),
    };
    if !TRANSFER_KINDS.contains(&t.kind.as_str()) {
        return Some(format!("task {} is not a transfer", t.id));
    }
    // Waiting = running + interim result (`mark_task_waiting`).
    if t.state != dhonomos_store::TaskState::Running || t.result.is_none() {
        return Some(format!(
            "task {id} is not waiting for its transfer \
             (cancel a pending task with DELETE /api/v1/tasks/{id})",
            id = t.id
        ));
    }
    None
}

fn not_found_text(id: Option<Uuid>) -> String {
    id.map_or_else(
        || "task not found".into(),
        |id| format!("task {id} not found"),
    )
}

/// What a task does. Task table: `kind` + JSON `payload`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum TaskKind {
    /// Read values. Path ending in `.` -> subtree.
    GetParameterValues {
        /// Parameter or object paths.
        names: Vec<String>,
    },
    /// Write values.
    SetParameterValues {
        values: Vec<SetValue>,
    },
    /// Get names under a path.
    GetParameterNames {
        /// Object path.
        path: String,
        /// Only direct children.
        #[serde(default)]
        next_level: bool,
    },
    /// Read notification attributes.
    GetParameterAttributes {
        /// Parameter paths.
        names: Vec<String>,
    },
    /// Change notification attributes (CW-18).
    SetParameterAttributes {
        changes: Vec<SetNotification>,
    },
    /// Create object instance.
    AddObject {
        /// Table path (parent of `{i}.`), e.g. `Device.NAT.PortMapping.`.
        object: String,
        /// Params of the new instance, names relative to it (e.g. `Alias`).
        /// USP only: CWMP AddObject RPC has none.
        /// Never secret: only SetParameterValues `values` are sealed + hidden.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        params: Vec<SetValue>,
    },
    /// Delete object instance.
    DeleteObject {
        /// Instance path, e.g. `Device.NAT.PortMapping.3.`.
        object: String,
    },
    Reboot,
    FactoryReset,
    /// Download a file (firmware, config).
    /// Needs `file_id` (uploaded to Dhonomos -> sent as signed URL) or `url` (external server).
    Download {
        /// File stored in Dhonomos -> fills `url`, `file_size` + defaults at send.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_id: Option<uuid::Uuid>,
        /// TR-069 file type, e.g. `1 Firmware Upgrade Image`. Default: type of stored file.
        #[serde(default)]
        file_type: String,
        /// URL of an external file.
        #[serde(default)]
        url: String,
        /// File server credentials.
        #[serde(default)]
        username: String,
        /// File server credentials.
        #[serde(default)]
        password: String,
        /// Size in bytes, 0 = unknown.
        #[serde(default)]
        file_size: u32,
        /// SHA-256, lowercase hex (from stored file for `file_id`).
        /// USP device checks download against it. CWMP Download RPC: no such argument.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        sha256: String,
        /// File name on device.
        #[serde(default)]
        target_file_name: String,
        /// Delay before starting.
        #[serde(default)]
        delay_seconds: u32,
    },
    /// Diagnostic test, protocol-neutral inputs (DG-01).
    Diagnostic {
        test: crate::diagnostics::DiagTest,
        /// Inputs, e.g. `host`, `count` (docs/design/06-diagnostics.md).
        #[serde(default)]
        params: std::collections::BTreeMap<String, String>,
    },
    /// Internal (CWMP): read results of diagnostic `task` after 8 DIAGNOSTICS COMPLETE.
    DiagnosticResult {
        /// Diagnostic task it completes.
        task: uuid::Uuid,
        test: crate::diagnostics::DiagTest,
        /// Diagnostics object path.
        object: String,
    },
    /// Run USP command (USP only), e.g. `Device.IP.Diagnostics.IPPing()`.
    Operate {
        /// Command path ending in `()`.
        command: String,
        #[serde(default)]
        input: std::collections::BTreeMap<String, String>,
    },
    /// Upload a file (configuration, log).
    Upload {
        /// TR-069 file type, e.g. `1 Vendor Configuration File`.
        file_type: String,
        url: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        /// Delay before starting.
        #[serde(default)]
        delay_seconds: u32,
    },
    /// CWMP only (CW-05): CPE sends an Inform after `delay_seconds`, event `M ScheduleInform`.
    ScheduleInform {
        /// Delay, s, at least 1.
        delay_seconds: u32,
    },
    /// CWMP only (CW-05): download inside 1-2 time windows.
    /// File fields as [`TaskKind::Download`]. Response -> waiting -> TransferComplete.
    ScheduleDownload {
        /// File stored in Dhonomos -> fills `url`, `file_size` + defaults at send.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_id: Option<uuid::Uuid>,
        /// TR-069 file type, e.g. `1 Firmware Upgrade Image`. Default: type of stored file.
        #[serde(default)]
        file_type: String,
        /// URL of an external file.
        #[serde(default)]
        url: String,
        /// File server credentials.
        #[serde(default)]
        username: String,
        /// File server credentials.
        #[serde(default)]
        password: String,
        /// Size in bytes, 0 = unknown.
        #[serde(default)]
        file_size: u32,
        /// File name on device.
        #[serde(default)]
        target_file_name: String,
        /// 1-2 windows, s from now, end within 20 h.
        time_windows: Vec<TimeWindowSpec>,
    },
    /// CWMP only (CW-05): cancel a transfer the CPE still holds.
    /// Target = download / schedule_download / upload task waiting for TransferComplete.
    /// Response -> target task failed (no `cancelled` state for running tasks).
    CancelTransfer {
        /// Transfer task to cancel.
        task: uuid::Uuid,
    },
    /// CWMP only (CW-05): GetAllQueuedTransfers -> result `transfers`.
    GetQueuedTransfers,
    /// SMM (CW-14): install a deployment unit. CWMP: ChangeDUState(InstallOp)
    /// -> waiting -> DUStateChangeComplete. USP mapping: T117.
    InstallDu {
        /// File stored in Dhonomos -> fills `url` at send.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_id: Option<uuid::Uuid>,
        /// URL of an external file.
        #[serde(default)]
        url: String,
        /// File server credentials.
        #[serde(default)]
        username: String,
        /// File server credentials.
        #[serde(default)]
        password: String,
        /// DU UUID, empty = device picks.
        #[serde(default)]
        uuid: String,
        /// ExecutionEnvRef path, empty = device default.
        #[serde(default)]
        execution_env: String,
    },
    /// SMM (CW-14): update the deployment unit `uuid`. Completion as [`TaskKind::InstallDu`].
    UpdateDu {
        /// DU to update.
        uuid: String,
        /// File stored in Dhonomos -> fills `url` at send.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_id: Option<uuid::Uuid>,
        /// New file URL, empty = device's own source.
        #[serde(default)]
        url: String,
        /// File server credentials.
        #[serde(default)]
        username: String,
        /// File server credentials.
        #[serde(default)]
        password: String,
        /// Version to update, empty = any.
        #[serde(default)]
        version: String,
    },
    /// SMM (CW-14): uninstall the deployment unit `uuid`. Completion as [`TaskKind::InstallDu`].
    UninstallDu {
        /// DU to remove.
        uuid: String,
        /// Version to remove, empty = all.
        #[serde(default)]
        version: String,
        /// ExecutionEnvRef path, empty = any.
        #[serde(default)]
        execution_env: String,
    },
    /// USP only (US-08, design 18 sec. 3 item 2): `ControllerTrust.RequestChallenge()`
    /// -> result: instruction + challenge ID for [`TaskKind::ChallengeResponse`].
    RequestChallenge {
        /// `Device.LocalAgent.ControllerTrust.Challenge.<n>.` path or that instance's Alias
        /// (Alias -> live Get before sending).
        challenge: String,
        /// RequestExpiration, s (1..=3600); `None` -> device default.
        #[serde(default)]
        expiration_seconds: Option<u32>,
    },
    /// USP only: `ControllerTrust.ChallengeResponse()`; accepted + `add_my_certificate`
    /// -> `AddMyCertificate()` in the same task, then trust state read again.
    ChallengeResponse {
        /// ChallengeID from the `request_challenge` result.
        challenge_id: String,
        /// Operator's answer. Secret: sealed at rest, redacted in API output.
        value: String,
        #[serde(default = "default_true")]
        add_my_certificate: bool,
    },
    /// USP only: `Controller.<n>.AddMyCertificate()` with the Controller's current TLS
    /// certificate (e.g. after renewal). Gives no role.
    AddMyCertificate,
}

fn default_true() -> bool {
    true
}

/// Max RequestExpiration of `request_challenge`, s.
const MAX_CHALLENGE_EXPIRATION: u32 = 3600;

impl TaskKind {
    /// `kind` string in the queue.
    pub fn name(&self) -> &'static str {
        match self {
            Self::GetParameterValues { .. } => "get_parameter_values",
            Self::SetParameterValues { .. } => "set_parameter_values",
            Self::GetParameterNames { .. } => "get_parameter_names",
            Self::GetParameterAttributes { .. } => "get_parameter_attributes",
            Self::SetParameterAttributes { .. } => "set_parameter_attributes",
            Self::AddObject { .. } => "add_object",
            Self::DeleteObject { .. } => "delete_object",
            Self::Reboot => "reboot",
            Self::FactoryReset => "factory_reset",
            Self::Download { .. } => "download",
            Self::Upload { .. } => "upload",
            Self::Operate { .. } => "operate",
            Self::Diagnostic { .. } => "diagnostic",
            Self::DiagnosticResult { .. } => "diagnostic_result",
            Self::ScheduleInform { .. } => "schedule_inform",
            Self::ScheduleDownload { .. } => "schedule_download",
            Self::CancelTransfer { .. } => "cancel_transfer",
            Self::GetQueuedTransfers => "get_queued_transfers",
            Self::InstallDu { .. } => "install_du",
            Self::UpdateDu { .. } => "update_du",
            Self::UninstallDu { .. } => "uninstall_du",
            Self::RequestChallenge { .. } => "request_challenge",
            Self::ChallengeResponse { .. } => "challenge_response",
            Self::AddMyCertificate => "add_my_certificate",
        }
    }

    /// No USP mapping -> CWMP devices only.
    pub fn cwmp_only(&self) -> bool {
        matches!(
            self,
            Self::ScheduleInform { .. }
                | Self::ScheduleDownload { .. }
                | Self::CancelTransfer { .. }
                | Self::GetQueuedTransfers
        )
    }

    /// Stored file the task sends to the device.
    pub fn file_id(&self) -> Option<Uuid> {
        match self {
            Self::Download { file_id, .. }
            | Self::ScheduleDownload { file_id, .. }
            | Self::InstallDu { file_id, .. }
            | Self::UpdateDu { file_id, .. } => *file_id,
            _ => None,
        }
    }

    /// Split into queue columns `(kind, payload)`.
    pub fn to_row(&self) -> (String, serde_json::Value) {
        let v = serde_json::to_value(self).unwrap_or_default();
        let payload = v.get("payload").cloned().unwrap_or(serde_json::json!({}));
        (self.name().to_owned(), payload)
    }

    /// Rebuild from queue columns.
    pub fn from_row(kind: &str, payload: &serde_json::Value) -> Result<Self, serde_json::Error> {
        let unit = matches!(
            kind,
            "reboot" | "factory_reset" | "get_queued_transfers" | "add_my_certificate"
        );
        let v = if unit {
            serde_json::json!({ "kind": kind })
        } else {
            serde_json::json!({ "kind": kind, "payload": payload })
        };
        serde_json::from_value(v)
    }

    /// Check a task an operator asks for (API, preset, job).
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Diagnostic { test, params } => test.validate(params),
            Self::DiagnosticResult { .. } => Err("diagnostic_result is internal".into()),
            // Only SetParameterValues `values` are sealed + hidden as secrets.
            Self::AddObject { params, .. } if params.iter().any(|p| p.secret) => {
                Err("AddObject parameters cannot be secret".into())
            }
            Self::AddObject { object, params } => {
                check_xsd_types(params)?;
                check_add_permissions(object, params)
            }
            Self::SetParameterValues { values } => {
                check_xsd_types(values)?;
                check_permissions(values)
            }
            Self::Operate { command, .. } if !command.ends_with("()") => Err(format!(
                "{command:?} is not a command path (must end in \"()\")"
            )),
            Self::Download { sha256, .. }
                if !sha256.is_empty()
                    && (sha256.len() != 64
                        || !sha256
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))) =>
            {
                Err("sha256 must be 64 lowercase hex digits".into())
            }
            Self::ScheduleInform { delay_seconds: 0 } => {
                Err("schedule_inform delay_seconds must be at least 1".into())
            }
            Self::ScheduleDownload {
                file_id: None, url, ..
            } if url.is_empty() => Err("schedule_download needs file_id or url".into()),
            Self::ScheduleDownload { time_windows, .. } => check_time_windows(time_windows),
            Self::InstallDu {
                file_id: None, url, ..
            } if url.is_empty() => Err("install_du needs file_id or url".into()),
            Self::UpdateDu { uuid, .. } if uuid.is_empty() => Err("update_du needs uuid".into()),
            Self::UninstallDu { uuid, .. } if uuid.is_empty() => {
                Err("uninstall_du needs uuid".into())
            }
            Self::RequestChallenge { challenge, .. } if challenge.trim().is_empty() => {
                Err("request_challenge needs challenge".into())
            }
            Self::RequestChallenge {
                expiration_seconds: Some(s),
                ..
            } if !(1..=MAX_CHALLENGE_EXPIRATION).contains(s) => Err(format!(
                "request_challenge expiration_seconds must be 1 to {MAX_CHALLENGE_EXPIRATION}"
            )),
            Self::ChallengeResponse { challenge_id, .. } if challenge_id.is_empty() => {
                Err("challenge_response needs challenge_id".into())
            }
            Self::ChallengeResponse { value, .. } if value.is_empty() => {
                Err("challenge_response needs value".into())
            }
            _ => Ok(()),
        }
    }

    /// CWMP request, TR-181 (`Device`) root. See [`Self::to_cwmp_in`].
    pub fn to_cwmp(&self, key: &str) -> Result<Rpc, String> {
        self.to_cwmp_in(key, "Device")
    }

    /// CWMP request for this task, data model root `root`.
    /// `key` -> ParameterKey / CommandKey -> TransferComplete matched to task.
    /// USP-only task -> error.
    pub fn to_cwmp_in(&self, key: &str, root: &str) -> Result<Rpc, String> {
        Ok(match self.clone() {
            Self::Diagnostic { test, params } => {
                let object = test.cwmp_object(root).ok_or_else(|| {
                    format!("{test:?} diagnostics are not available on {root} devices")
                })?;
                let unsigned = [
                    "NumberOfRepetitions",
                    "Timeout",
                    "DataBlockSize",
                    "DSCP",
                    "NumberOfTries",
                    "MaxHopCount",
                    "TestFileLength",
                ];
                let mut list: Vec<ParameterValue> = test
                    .device_inputs(&params)
                    .into_iter()
                    .map(|(name, value)| {
                        let ty = if unsigned.contains(&name.as_str()) {
                            "unsignedInt"
                        } else {
                            "string"
                        };
                        ParameterValue::new(format!("{object}{name}"), value, ty)
                    })
                    .collect();
                list.push(ParameterValue::new(
                    format!("{object}DiagnosticsState"),
                    "Requested",
                    "string",
                ));
                SetParameterValues {
                    parameter_list: list,
                    parameter_key: key.to_owned(),
                }
                .into()
            }
            Self::DiagnosticResult { object, .. } => GetParameterValues {
                parameter_names: vec![object],
            }
            .into(),
            Self::GetParameterValues { names } => GetParameterValues {
                parameter_names: names,
            }
            .into(),
            Self::SetParameterValues { values } => SetParameterValues {
                parameter_list: values
                    .into_iter()
                    .map(|v| ParameterValue {
                        name: v.name,
                        value: v.value,
                        // Bare name -> codec writes exactly one `xsd:`.
                        xsd_type: Some(
                            v.xsd_type
                                .as_deref()
                                .map_or("string", bare_xsd_type)
                                .to_owned(),
                        ),
                    })
                    .collect(),
                parameter_key: key.to_owned(),
            }
            .into(),
            Self::GetParameterNames { path, next_level } => GetParameterNames {
                parameter_path: path,
                next_level,
            }
            .into(),
            Self::GetParameterAttributes { names } => GetParameterAttributes {
                parameter_names: names,
            }
            .into(),
            Self::SetParameterAttributes { changes } => SetParameterAttributes {
                parameter_list: changes
                    .into_iter()
                    .map(|c| SetParameterAttributesStruct {
                        name: c.name,
                        notification_change: true,
                        notification: c.notification,
                        access_list_change: false,
                        access_list: Vec::new(),
                    })
                    .collect(),
            }
            .into(),
            Self::AddObject { params, .. } if !params.is_empty() => {
                return Err("AddObject parameters are not supported over CWMP".into());
            }
            Self::AddObject { object, .. } => AddObject {
                object_name: object,
                parameter_key: key.to_owned(),
            }
            .into(),
            Self::DeleteObject { object } => DeleteObject {
                object_name: object,
                parameter_key: key.to_owned(),
            }
            .into(),
            Self::Reboot => Reboot {
                command_key: key.to_owned(),
            }
            .into(),
            Self::FactoryReset => FactoryReset {}.into(),
            Self::Download {
                file_id: _,
                file_type,
                url,
                username,
                password,
                file_size,
                target_file_name,
                // CWMP Download: no checksum argument.
                sha256: _,
                delay_seconds,
            } => Download {
                command_key: key.to_owned(),
                file_type,
                url,
                username,
                password,
                file_size,
                target_file_name,
                delay_seconds,
                ..Download::default()
            }
            .into(),
            Self::Upload {
                file_type,
                url,
                username,
                password,
                delay_seconds,
            } => Upload {
                command_key: key.to_owned(),
                file_type,
                url,
                username,
                password,
                delay_seconds,
            }
            .into(),
            Self::Operate { .. } => {
                return Err("operate is only supported for USP devices".into());
            }
            Self::RequestChallenge { .. }
            | Self::ChallengeResponse { .. }
            | Self::AddMyCertificate => {
                return Err(format!("{} is only supported for USP devices", self.name()));
            }
            Self::ScheduleInform { delay_seconds } => ScheduleInform {
                delay_seconds,
                command_key: key.to_owned(),
            }
            .into(),
            Self::ScheduleDownload {
                file_id: _,
                file_type,
                url,
                username,
                password,
                file_size,
                target_file_name,
                time_windows,
            } => ScheduleDownload {
                command_key: key.to_owned(),
                file_type,
                url,
                username,
                password,
                file_size,
                target_file_name,
                time_window_list: time_windows
                    .into_iter()
                    .map(|w| TimeWindow {
                        window_start: w.start,
                        window_end: w.end,
                        window_mode: w.mode,
                        user_message: w.user_message,
                        max_retries: w.max_retries,
                    })
                    .collect(),
            }
            .into(),
            // CommandKey of the target = its task ID (as sent in its Download / Upload).
            Self::CancelTransfer { task } => CancelTransfer {
                command_key: task.simple().to_string(),
            }
            .into(),
            Self::GetQueuedTransfers => GetAllQueuedTransfers {}.into(),
            // One operation per ChangeDUState; CommandKey -> DUStateChangeComplete matched to task.
            Self::InstallDu {
                file_id: _,
                url,
                username,
                password,
                uuid,
                execution_env,
            } => change_du_state(
                key,
                DuOperation::Install(InstallOp {
                    url,
                    uuid: non_empty(uuid),
                    username: non_empty(username),
                    password: non_empty(password),
                    execution_env_ref: non_empty(execution_env),
                }),
            ),
            Self::UpdateDu {
                uuid,
                file_id: _,
                url,
                username,
                password,
                version,
            } => change_du_state(
                key,
                DuOperation::Update(UpdateOp {
                    uuid: non_empty(uuid),
                    version: non_empty(version),
                    url: non_empty(url),
                    username: non_empty(username),
                    password: non_empty(password),
                }),
            ),
            Self::UninstallDu {
                uuid,
                version,
                execution_env,
            } => change_du_state(
                key,
                DuOperation::Uninstall(UninstallOp {
                    uuid,
                    version: non_empty(version),
                    execution_env_ref: non_empty(execution_env),
                }),
            ),
        })
    }
}

fn change_du_state(key: &str, op: DuOperation) -> Rpc {
    ChangeDUState {
        operations: vec![op],
        command_key: key.to_owned(),
    }
    .into()
}

/// Empty payload string -> argument left out.
fn non_empty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permission_set(name: &str, value: &str) -> TaskKind {
        TaskKind::SetParameterValues {
            values: vec![SetValue {
                name: name.into(),
                value: value.into(),
                xsd_type: None,
                secret: false,
            }],
        }
    }

    const PERMISSION_PARAM: &str = "Device.LocalAgent.ControllerTrust.Role.2.Permission.1.Param";

    #[test]
    fn permission_valid_values_pass() {
        for v in ["rwxn", "r--n", "----", "-w--", "r---"] {
            assert_eq!(
                permission_set(PERMISSION_PARAM, v).validate(),
                Ok(()),
                "{v}"
            );
        }
        for last in ["Obj", "InstantiatedObj", "CommandEvent"] {
            let name = format!("Device.LocalAgent.ControllerTrust.Role.*.Permission.3.{last}");
            assert_eq!(permission_set(&name, "r-x-").validate(), Ok(()));
        }
        // Other params of the table + elsewhere -> free text.
        let targets = "Device.LocalAgent.ControllerTrust.Role.2.Permission.1.Targets";
        assert_eq!(permission_set(targets, "Device.").validate(), Ok(()));
        assert_eq!(
            permission_set("Device.Foo.Param", "anything").validate(),
            Ok(())
        );
    }

    #[test]
    fn permission_wrong_length_refused() {
        let want = Err(format!(
            "{PERMISSION_PARAM} must be four characters r/w/x/n or '-' (e.g. \"r--n\")"
        ));
        for v in ["", "rwx", "rwxnn", "r--n ", "rw\u{e9}"] {
            assert_eq!(
                permission_set(PERMISSION_PARAM, v).validate(),
                want,
                "{v:?}"
            );
        }
    }

    #[test]
    fn permission_wrong_letter_order_refused() {
        for v in ["nxwr", "wrxn", "rwnx", "RWXN", "r-x?"] {
            assert!(
                permission_set(PERMISSION_PARAM, v).validate().is_err(),
                "{v}"
            );
        }
        let obj = "Device.LocalAgent.ControllerTrust.Role.1.Permission.1.CommandEvent";
        assert_eq!(
            permission_set(obj, "x---").validate(),
            Err(format!(
                "{obj} must be four characters r/w/x/n or '-' (e.g. \"r--n\")"
            ))
        );
    }

    #[test]
    fn permission_add_object_params_checked() {
        let add = |object: &str, name: &str, value: &str| TaskKind::AddObject {
            object: object.into(),
            params: vec![SetValue {
                name: name.into(),
                value: value.into(),
                xsd_type: None,
                secret: false,
            }],
        };
        let table = "Device.LocalAgent.ControllerTrust.Role.2.Permission.";
        assert_eq!(add(table, "Obj", "r---").validate(), Ok(()));
        assert_eq!(add(table, "Targets", "Device.").validate(), Ok(()));
        assert_eq!(
            add(table, "InstantiatedObj", "rw").validate(),
            Err(format!(
                "{table}InstantiatedObj must be four characters r/w/x/n or '-' (e.g. \"r--n\")"
            ))
        );
        // Not under Role. -> not a permission.
        assert_eq!(
            add("Device.NAT.PortMapping.", "Param", "x").validate(),
            Ok(())
        );
    }

    #[test]
    fn add_object_parameters_cannot_be_secret() {
        let add = |secret: bool| TaskKind::AddObject {
            object: "Device.WireGuard.Peer.".into(),
            params: vec![SetValue {
                name: "PresharedKey".into(),
                value: "k".into(),
                xsd_type: None,
                secret,
            }],
        };
        assert_eq!(
            add(true).validate().err().as_deref(),
            Some("AddObject parameters cannot be secret")
        );
        assert!(add(false).validate().is_ok());
    }

    #[test]
    fn cwmp_has_no_add_object_parameters() {
        let with = TaskKind::AddObject {
            object: "Device.WireGuard.Peer.".into(),
            params: vec![SetValue {
                name: "Alias".into(),
                value: "a".into(),
                xsd_type: None,
                secret: false,
            }],
        };
        assert_eq!(
            with.to_cwmp("k").err().as_deref(),
            Some("AddObject parameters are not supported over CWMP")
        );
        let without = TaskKind::AddObject {
            object: "Device.WireGuard.Peer.".into(),
            params: vec![],
        };
        assert!(matches!(
            without.to_cwmp("k"),
            Ok(Rpc::AddObject(a)) if a.object_name == "Device.WireGuard.Peer."
        ));
    }

    #[test]
    fn download_checksum_is_hex_sha256() {
        let dl = |sha256: &str| {
            let Ok(kind) = TaskKind::from_row(
                "download",
                &serde_json::json!({"url": "http://f/fw.bin", "sha256": sha256}),
            ) else {
                panic!("not a download payload")
            };
            kind
        };
        assert!(dl("").validate().is_ok());
        assert!(dl(&"0a".repeat(32)).validate().is_ok());
        assert!(dl(&"0A".repeat(32)).validate().is_err(), "uppercase");
        assert!(dl("abc").validate().is_err(), "length");
        // Empty checksum -> not in stored payload.
        assert!(dl("").to_row().1.get("sha256").is_none());
    }

    #[test]
    fn row_round_trip() {
        let kinds = [
            TaskKind::Reboot,
            TaskKind::FactoryReset,
            TaskKind::GetParameterValues {
                names: vec!["Device.".into()],
            },
            TaskKind::SetParameterValues {
                values: vec![SetValue {
                    name: "Device.X".into(),
                    value: "1".into(),
                    xsd_type: Some("unsignedInt".into()),
                    secret: false,
                }],
            },
            TaskKind::Download {
                file_id: None,
                file_type: "1 Firmware Upgrade Image".into(),
                url: "http://f/fw.bin".into(),
                username: String::new(),
                password: String::new(),
                file_size: 0,
                target_file_name: String::new(),
                sha256: String::new(),
                delay_seconds: 0,
            },
        ];
        for k in kinds {
            let (kind, payload) = k.to_row();
            assert_eq!(kind, k.name());
            assert_eq!(TaskKind::from_row(&kind, &payload).ok(), Some(k));
        }
        // Missing optional fields -> defaults.
        let gpn = TaskKind::from_row(
            "get_parameter_names",
            &serde_json::json!({"path": "Device."}),
        );
        assert_eq!(
            gpn.ok(),
            Some(TaskKind::GetParameterNames {
                path: "Device.".into(),
                next_level: false
            })
        );
        assert!(TaskKind::from_row("frobnicate", &serde_json::json!({})).is_err());
    }

    #[test]
    fn cwmp_mapping_uses_key() {
        let Ok(Rpc::Reboot(r)) = TaskKind::Reboot.to_cwmp("task-1") else {
            panic!()
        };
        assert_eq!(r.command_key, "task-1");
        let Ok(Rpc::SetParameterValues(s)) = (TaskKind::SetParameterValues {
            values: vec![SetValue {
                name: "Device.X".into(),
                value: "v".into(),
                xsd_type: None,
                secret: false,
            }],
        })
        .to_cwmp("k") else {
            panic!()
        };
        assert_eq!(s.parameter_key, "k");
        assert_eq!(s.parameter_list[0].xsd_type.as_deref(), Some("string"));
        let op = TaskKind::Operate {
            command: "Device.IP.Diagnostics.IPPing()".into(),
            input: [("Host".to_owned(), "192.0.2.1".to_owned())].into(),
        };
        assert!(op.to_cwmp("k").is_err(), "USP only");
        let (kind, payload) = op.to_row();
        assert_eq!(kind, "operate");
        assert_eq!(TaskKind::from_row(&kind, &payload).ok(), Some(op));
    }

    fn spv(xsd_type: Option<&str>) -> TaskKind {
        TaskKind::SetParameterValues {
            values: vec![SetValue {
                name: "Device.Users.User.1.Enable".into(),
                value: "true".into(),
                xsd_type: xsd_type.map(str::to_owned),
                secret: false,
            }],
        }
    }

    fn cwmp_type(kind: TaskKind) -> Option<String> {
        let Ok(Rpc::SetParameterValues(s)) = kind.to_cwmp("k") else {
            panic!("not an SPV")
        };
        s.parameter_list[0].xsd_type.clone()
    }

    #[test]
    fn xsd_prefix_accepted_and_dropped_for_cwmp() {
        // Lab 11-10 (LTE572): "xsd:boolean" -> "xsd:xsd:boolean" -> CPE 9006.
        let k = spv(Some("xsd:boolean"));
        assert!(k.validate().is_ok());
        assert_eq!(cwmp_type(k).as_deref(), Some("boolean"));
        let k = spv(Some("unsignedInt"));
        assert!(k.validate().is_ok());
        assert_eq!(cwmp_type(k).as_deref(), Some("unsignedInt"));
        // No type -> string.
        let k = spv(None);
        assert!(k.validate().is_ok());
        assert_eq!(cwmp_type(k).as_deref(), Some("string"));
        for t in XSD_TYPES {
            assert!(spv(Some(t)).validate().is_ok(), "{t}");
            assert!(spv(Some(&format!("xsd:{t}"))).validate().is_ok(), "xsd:{t}");
        }
    }

    #[test]
    fn unknown_xsd_type_refused() {
        for t in [
            "foo",
            "xsd:foo",
            "Boolean",
            "xsd:xsd:boolean",
            "xs:boolean",
            "",
        ] {
            let e = spv(Some(t)).validate().err().unwrap_or_default();
            assert!(e.contains("Device.Users.User.1.Enable"), "{t}: {e}");
            assert!(e.contains(&format!("{t:?}")), "{t}: {e}");
        }
        assert_eq!(
            spv(Some("foo")).validate().err().as_deref(),
            Some(
                "unknown type \"foo\" for Device.Users.User.1.Enable (want string, int, \
                 unsignedInt, long, unsignedLong, boolean, dateTime, base64, hexBinary or decimal)"
            )
        );
        let add = TaskKind::AddObject {
            object: "Device.NAT.PortMapping.".into(),
            params: vec![SetValue {
                name: "Enable".into(),
                value: "1".into(),
                xsd_type: Some("bool".into()),
                secret: false,
            }],
        };
        let e = add.validate().err().unwrap_or_default();
        assert!(e.starts_with("unknown type \"bool\" for Enable"), "{e}");
    }

    fn window(start: u32, end: u32, mode: &str) -> TimeWindowSpec {
        TimeWindowSpec {
            start,
            end,
            mode: mode.into(),
            user_message: String::new(),
            max_retries: -1,
        }
    }

    fn schedule_download(time_windows: Vec<TimeWindowSpec>) -> TaskKind {
        TaskKind::ScheduleDownload {
            file_id: None,
            file_type: "1 Firmware Upgrade Image".into(),
            url: "http://files/fw.bin".into(),
            username: String::new(),
            password: String::new(),
            file_size: 0,
            target_file_name: String::new(),
            time_windows,
        }
    }

    #[test]
    fn schedule_inform_needs_a_delay() {
        let zero = TaskKind::ScheduleInform { delay_seconds: 0 };
        assert_eq!(
            zero.validate().err().as_deref(),
            Some("schedule_inform delay_seconds must be at least 1")
        );
        assert!(
            TaskKind::ScheduleInform { delay_seconds: 1 }
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn schedule_download_window_rules() {
        let any = "1 At Any Time";
        assert!(
            schedule_download(vec![window(0, 60, any)])
                .validate()
                .is_ok()
        );
        assert!(
            schedule_download(vec![window(0, 60, any), window(60, 120, "3 When Idle")])
                .validate()
                .is_ok()
        );
        // Count.
        assert!(schedule_download(vec![]).validate().is_err());
        let three = vec![window(0, 1, any), window(2, 3, any), window(4, 5, any)];
        assert!(schedule_download(three).validate().is_err());
        // start < end.
        let err = schedule_download(vec![window(60, 60, any)]).validate();
        assert!(
            err.err()
                .unwrap_or_default()
                .contains("must be before its end")
        );
        // Order + overlap.
        let err = schedule_download(vec![window(0, 60, any), window(30, 90, any)]).validate();
        assert!(err.err().unwrap_or_default().contains("second time window"));
        let err = schedule_download(vec![window(100, 200, any), window(0, 50, any)]).validate();
        assert!(err.err().unwrap_or_default().contains("second time window"));
        // Mode list.
        let err = schedule_download(vec![window(0, 60, "At Any Time")]).validate();
        assert!(
            err.err()
                .unwrap_or_default()
                .starts_with("unknown time window mode")
        );
        for mode in WINDOW_MODES {
            assert!(
                schedule_download(vec![window(0, 60, mode)])
                    .validate()
                    .is_ok()
            );
        }
        // 20 h limit.
        assert!(
            schedule_download(vec![window(0, 72_000, any)])
                .validate()
                .is_ok()
        );
        assert_eq!(
            schedule_download(vec![window(0, 72_001, any)])
                .validate()
                .err()
                .as_deref(),
            Some(
                "time windows must end within 20 hours (a waiting transfer expires 24 h after it is sent)"
            )
        );
        // File source.
        let TaskKind::ScheduleDownload { time_windows, .. } =
            schedule_download(vec![window(0, 60, any)])
        else {
            unreachable!()
        };
        let no_source = TaskKind::ScheduleDownload {
            file_id: None,
            file_type: String::new(),
            url: String::new(),
            username: String::new(),
            password: String::new(),
            file_size: 0,
            target_file_name: String::new(),
            time_windows,
        };
        assert_eq!(
            no_source.validate().err().as_deref(),
            Some("schedule_download needs file_id or url")
        );
    }

    #[test]
    fn time_window_defaults() {
        let w = serde_json::from_value::<TimeWindowSpec>(
            serde_json::json!({"start": 0, "end": 60, "mode": "2 Immediately"}),
        );
        assert_eq!(w.ok(), Some(window(0, 60, "2 Immediately")));
    }

    #[test]
    fn transfer_kinds_round_trip_and_map_to_cwmp() {
        let target = Uuid::now_v7();
        let kinds = [
            TaskKind::ScheduleInform { delay_seconds: 5 },
            schedule_download(vec![window(10, 70, "1 At Any Time")]),
            TaskKind::CancelTransfer { task: target },
            TaskKind::GetQueuedTransfers,
        ];
        for k in kinds {
            assert!(k.cwmp_only());
            let (kind, payload) = k.to_row();
            assert_eq!(TaskKind::from_row(&kind, &payload).ok(), Some(k.clone()));
            assert!(k.to_cwmp("key").is_ok());
        }
        // Unit kind: payload may be absent.
        assert_eq!(
            TaskKind::from_row("get_queued_transfers", &serde_json::Value::Null).ok(),
            Some(TaskKind::GetQueuedTransfers)
        );
        let Ok(Rpc::CancelTransfer(c)) = TaskKind::CancelTransfer { task: target }.to_cwmp("own")
        else {
            panic!("expected CancelTransfer")
        };
        assert_eq!(c.command_key, target.simple().to_string());
        let Ok(Rpc::ScheduleDownload(d)) =
            schedule_download(vec![window(10, 70, "1 At Any Time")]).to_cwmp("k")
        else {
            panic!("expected ScheduleDownload")
        };
        assert_eq!(d.command_key, "k");
        assert_eq!(d.time_window_list.len(), 1);
        assert_eq!(d.time_window_list[0].window_end, 70);
        assert_eq!(d.time_window_list[0].max_retries, -1);
        assert!(!TaskKind::Reboot.cwmp_only());
    }

    fn install_du(file_id: Option<Uuid>, url: &str) -> TaskKind {
        TaskKind::InstallDu {
            file_id,
            url: url.into(),
            username: String::new(),
            password: String::new(),
            uuid: String::new(),
            execution_env: String::new(),
        }
    }

    #[test]
    fn validate_du_kinds() {
        assert_eq!(
            install_du(None, "").validate().err().as_deref(),
            Some("install_du needs file_id or url")
        );
        assert!(
            install_du(None, "http://files.example/a.ipk")
                .validate()
                .is_ok()
        );
        assert!(install_du(Some(Uuid::now_v7()), "").validate().is_ok());
        let update = |uuid: &str| TaskKind::UpdateDu {
            uuid: uuid.into(),
            file_id: None,
            url: String::new(),
            username: String::new(),
            password: String::new(),
            version: String::new(),
        };
        assert_eq!(
            update("").validate().err().as_deref(),
            Some("update_du needs uuid")
        );
        assert!(update("u-1").validate().is_ok());
        let uninstall = |uuid: &str| TaskKind::UninstallDu {
            uuid: uuid.into(),
            version: String::new(),
            execution_env: String::new(),
        };
        assert_eq!(
            uninstall("").validate().err().as_deref(),
            Some("uninstall_du needs uuid")
        );
        assert!(uninstall("u-1").validate().is_ok());
    }

    #[test]
    fn serde_names_of_du_kinds_and_required_uuid() {
        let k = serde_json::from_value::<TaskKind>(serde_json::json!({
            "kind": "install_du", "payload": {"url": "http://files.example/a.ipk"}
        }));
        assert_eq!(k.ok(), Some(install_du(None, "http://files.example/a.ipk")));
        // uuid required on update / uninstall.
        for kind in ["update_du", "uninstall_du"] {
            let k = serde_json::from_value::<TaskKind>(
                serde_json::json!({"kind": kind, "payload": {}}),
            );
            assert!(k.is_err(), "{kind} without uuid must not parse");
            let k = serde_json::from_value::<TaskKind>(
                serde_json::json!({"kind": kind, "payload": {"uuid": "u-1"}}),
            );
            assert_eq!(k.map(|k| k.name()).ok(), Some(kind));
        }
    }

    #[test]
    fn each_du_kind_round_trips_and_maps_to_one_change_du_state() {
        let file = Uuid::now_v7();
        let kinds = [
            TaskKind::InstallDu {
                file_id: Some(file),
                url: "http://files.example/a.ipk".into(),
                username: "user".into(),
                password: "invented-pw".into(),
                uuid: "u-1".into(),
                execution_env: "Device.SoftwareModules.ExecEnv.1".into(),
            },
            TaskKind::UpdateDu {
                uuid: "u-1".into(),
                file_id: Some(file),
                url: "http://files.example/b.ipk".into(),
                username: "user".into(),
                password: "invented-pw".into(),
                version: "2.0".into(),
            },
            TaskKind::UninstallDu {
                uuid: "u-1".into(),
                version: "2.0".into(),
                execution_env: "Device.SoftwareModules.ExecEnv.1".into(),
            },
        ];
        let mut ops = Vec::new();
        for k in kinds {
            assert!(!k.cwmp_only());
            let (kind, payload) = k.to_row();
            assert_eq!(TaskKind::from_row(&kind, &payload).ok(), Some(k.clone()));
            let Ok(Rpc::ChangeDUState(c)) = k.to_cwmp("key") else {
                panic!("expected ChangeDUState")
            };
            assert_eq!(c.command_key, "key");
            assert_eq!(c.operations.len(), 1);
            ops.extend(c.operations);
        }
        let some = |s: &str| Some(s.to_owned());
        assert_eq!(
            ops,
            vec![
                DuOperation::Install(InstallOp {
                    url: "http://files.example/a.ipk".into(),
                    uuid: some("u-1"),
                    username: some("user"),
                    password: some("invented-pw"),
                    execution_env_ref: some("Device.SoftwareModules.ExecEnv.1"),
                }),
                DuOperation::Update(UpdateOp {
                    uuid: some("u-1"),
                    version: some("2.0"),
                    url: some("http://files.example/b.ipk"),
                    username: some("user"),
                    password: some("invented-pw"),
                }),
                DuOperation::Uninstall(UninstallOp {
                    uuid: "u-1".into(),
                    version: some("2.0"),
                    execution_env_ref: some("Device.SoftwareModules.ExecEnv.1"),
                }),
            ]
        );
    }

    #[test]
    fn empty_du_strings_map_to_none() {
        let Ok(Rpc::ChangeDUState(c)) = install_du(None, "http://files.example/a.ipk").to_cwmp("k")
        else {
            panic!("expected ChangeDUState")
        };
        assert_eq!(
            c.operations,
            vec![DuOperation::Install(InstallOp {
                url: "http://files.example/a.ipk".into(),
                uuid: None,
                username: None,
                password: None,
                execution_env_ref: None,
            })]
        );
        let update = TaskKind::UpdateDu {
            uuid: "u-1".into(),
            file_id: None,
            url: String::new(),
            username: String::new(),
            password: String::new(),
            version: String::new(),
        };
        let Ok(Rpc::ChangeDUState(c)) = update.to_cwmp("k") else {
            panic!("expected ChangeDUState")
        };
        assert_eq!(
            c.operations,
            vec![DuOperation::Update(UpdateOp {
                uuid: Some("u-1".into()),
                version: None,
                url: None,
                username: None,
                password: None,
            })]
        );
        let uninstall = TaskKind::UninstallDu {
            uuid: "u-1".into(),
            version: String::new(),
            execution_env: String::new(),
        };
        let Ok(Rpc::ChangeDUState(c)) = uninstall.to_cwmp("k") else {
            panic!("expected ChangeDUState")
        };
        assert_eq!(
            c.operations,
            vec![DuOperation::Uninstall(UninstallOp {
                uuid: "u-1".into(),
                version: None,
                execution_env_ref: None,
            })]
        );
    }

    #[test]
    fn file_id_of_du_kinds() {
        let id = Uuid::now_v7();
        assert_eq!(install_du(Some(id), "").file_id(), Some(id));
        let uninstall = TaskKind::UninstallDu {
            uuid: "u-1".into(),
            version: String::new(),
            execution_env: String::new(),
        };
        assert_eq!(uninstall.file_id(), None);
    }

    #[test]
    fn file_id_of_download_kinds() {
        let id = Uuid::now_v7();
        let TaskKind::ScheduleDownload {
            file_type,
            url,
            username,
            password,
            file_size,
            target_file_name,
            time_windows,
            ..
        } = schedule_download(vec![window(0, 60, "1 At Any Time")])
        else {
            unreachable!()
        };
        let sd = TaskKind::ScheduleDownload {
            file_id: Some(id),
            file_type,
            url,
            username,
            password,
            file_size,
            target_file_name,
            time_windows,
        };
        assert_eq!(sd.file_id(), Some(id));
        assert_eq!(TaskKind::Reboot.file_id(), None);
    }

    fn stored_task(
        device: Uuid,
        kind: &str,
        state: dhonomos_store::TaskState,
        waiting: bool,
    ) -> dhonomos_store::Task {
        dhonomos_store::Task {
            id: Uuid::now_v7(),
            device_id: device,
            kind: kind.into(),
            payload: serde_json::json!({}),
            state,
            attempts: 1,
            max_attempts: 3,
            result: waiting.then(|| serde_json::json!({ "status": 1 })),
            error: None,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            priority: 0,
            created_by: None,
            job_id: None,
            trace: serde_json::json!([]),
        }
    }

    #[test]
    fn cancel_target_rules() {
        use dhonomos_store::TaskState::{Pending, Running};
        let device = Uuid::now_v7();
        assert_eq!(
            cancel_target_error(None, device).as_deref(),
            Some("task not found")
        );
        // Other device -> same text as missing.
        let other = stored_task(Uuid::now_v7(), "download", Running, true);
        assert_eq!(
            cancel_target_error(Some(&other), device),
            Some(format!("task {} not found", other.id))
        );
        let reboot = stored_task(device, "reboot", Running, true);
        assert_eq!(
            cancel_target_error(Some(&reboot), device),
            Some(format!("task {} is not a transfer", reboot.id))
        );
        let pending = stored_task(device, "download", Pending, false);
        assert_eq!(
            cancel_target_error(Some(&pending), device),
            Some(format!(
                "task {id} is not waiting for its transfer \
                 (cancel a pending task with DELETE /api/v1/tasks/{id})",
                id = pending.id
            ))
        );
        // Running, no interim result -> request in flight, not waiting.
        let sending = stored_task(device, "upload", Running, false);
        assert!(cancel_target_error(Some(&sending), device).is_some());
        for kind in ["download", "schedule_download", "upload"] {
            let waiting = stored_task(device, kind, Running, true);
            assert_eq!(cancel_target_error(Some(&waiting), device), None);
        }
    }

    #[test]
    fn challenge_kinds_validate() {
        let req = |challenge: &str, expiration_seconds| TaskKind::RequestChallenge {
            challenge: challenge.into(),
            expiration_seconds,
        };
        assert_eq!(
            req("Device.LocalAgent.ControllerTrust.Challenge.1.", None).validate(),
            Ok(())
        );
        assert_eq!(req("pin", Some(1)).validate(), Ok(()));
        assert_eq!(req("pin", Some(3600)).validate(), Ok(()));
        assert!(req("", None).validate().is_err());
        assert!(req("  ", None).validate().is_err());
        assert!(req("pin", Some(0)).validate().is_err());
        assert!(req("pin", Some(3601)).validate().is_err());
        let resp = |challenge_id: &str, value: &str| TaskKind::ChallengeResponse {
            challenge_id: challenge_id.into(),
            value: value.into(),
            add_my_certificate: true,
        };
        assert_eq!(resp("c1", "1234").validate(), Ok(()));
        assert!(resp("", "1234").validate().is_err());
        assert!(resp("c1", "").validate().is_err());
        assert_eq!(TaskKind::AddMyCertificate.validate(), Ok(()));
    }

    #[test]
    fn challenge_kinds_are_usp_only_and_round_trip() {
        let kinds = [
            TaskKind::RequestChallenge {
                challenge: "pin".into(),
                expiration_seconds: Some(60),
            },
            TaskKind::ChallengeResponse {
                challenge_id: "c1".into(),
                value: "1234".into(),
                add_my_certificate: false,
            },
            TaskKind::AddMyCertificate,
        ];
        for kind in kinds {
            assert!(!kind.cwmp_only());
            assert_eq!(
                kind.to_cwmp("k"),
                Err(format!("{} is only supported for USP devices", kind.name()))
            );
            let (name, payload) = kind.to_row();
            assert_eq!(TaskKind::from_row(&name, &payload).ok(), Some(kind));
        }
    }

    #[test]
    fn challenge_payload_defaults() {
        let resp = TaskKind::from_row(
            "challenge_response",
            &serde_json::json!({"challenge_id": "c1", "value": "1234"}),
        );
        assert!(matches!(
            resp,
            Ok(TaskKind::ChallengeResponse {
                add_my_certificate: true,
                ..
            })
        ));
        let req = TaskKind::from_row(
            "request_challenge",
            &serde_json::json!({"challenge": "pin"}),
        );
        assert!(matches!(
            req,
            Ok(TaskKind::RequestChallenge {
                expiration_seconds: None,
                ..
            })
        ));
        // Queue row: empty payload or none at all.
        for payload in [serde_json::json!({}), serde_json::Value::Null] {
            assert_eq!(
                TaskKind::from_row("add_my_certificate", &payload).ok(),
                Some(TaskKind::AddMyCertificate)
            );
        }
        // API body: unit variant like `reboot` -> no `payload`.
        let bare: Result<TaskKind, _> =
            serde_json::from_value(serde_json::json!({"kind": "add_my_certificate"}));
        assert_eq!(bare.ok(), Some(TaskKind::AddMyCertificate));
    }
}
