//! Task kinds -> USP requests, USP responses -> task results.

use std::collections::BTreeMap;

use dhonomos_store::ParamUpdate;
use dhonomos_usp_proto::msg::{self, request::ReqType, response::RespType};
use serde_json::{Value, json};

use crate::task::TaskKind;

/// USP request for a task. `key` -> Operate CommandKey.
pub fn to_request(kind: &TaskKind, key: &str) -> Result<ReqType, String> {
    Ok(match kind {
        TaskKind::GetParameterValues { names } => ReqType::Get(msg::Get {
            param_paths: names.clone(),
            max_depth: 0,
        }),
        TaskKind::SetParameterValues { values } => {
            // Group by object, keep first-seen order.
            let mut objs: Vec<msg::set::UpdateObject> = Vec::new();
            for v in values {
                let (obj, param) = split_param(&v.name)?;
                let setting = msg::set::UpdateParamSetting {
                    param: param.to_owned(),
                    value: v.value.clone(),
                    required: true,
                };
                match objs.iter_mut().find(|o| o.obj_path == obj) {
                    Some(o) => o.param_settings.push(setting),
                    None => objs.push(msg::set::UpdateObject {
                        obj_path: obj.to_owned(),
                        param_settings: vec![setting],
                    }),
                }
            }
            ReqType::Set(msg::Set {
                allow_partial: false,
                update_objs: objs,
            })
        }
        TaskKind::AddObject { object, params } => ReqType::Add(msg::Add {
            allow_partial: false,
            create_objs: vec![msg::add::CreateObject {
                obj_path: object.clone(),
                param_settings: params
                    .iter()
                    .map(|p| msg::add::CreateParamSetting {
                        param: p.name.clone(),
                        value: p.value.clone(),
                        required: true,
                    })
                    .collect(),
            }],
        }),
        TaskKind::DeleteObject { object } => ReqType::Delete(msg::Delete {
            allow_partial: false,
            obj_paths: vec![object.clone()],
        }),
        TaskKind::Reboot => operate("Device.Reboot()", key),
        TaskKind::FactoryReset => operate("Device.FactoryReset()", key),
        TaskKind::Diagnostic { test, params } => ReqType::Operate(msg::Operate {
            command: test.usp_command().into(),
            command_key: key.into(),
            send_resp: true,
            input_args: test.device_inputs(params).into_iter().collect(),
        }),
        TaskKind::Operate { command, input } => {
            if !command.ends_with("()") {
                return Err(format!(
                    "{command:?} is not a command path (must end in \"()\")"
                ));
            }
            ReqType::Operate(msg::Operate {
                command: command.clone(),
                command_key: key.into(),
                send_resp: true,
                input_args: input.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            })
        }
        TaskKind::RequestChallenge {
            challenge,
            expiration_seconds,
        } => match challenge_instance(challenge)? {
            Some(path) => request_challenge(&path, *expiration_seconds, key),
            None => return Err("the challenge Alias was not resolved to a path".into()),
        },
        // Several requests -> `UspService::trust_task`, not one request.
        TaskKind::ChallengeResponse { .. } | TaskKind::AddMyCertificate => {
            return Err(format!("{} is not a single USP request", kind.name()));
        }
        other => return Err(format!("{} is not supported for USP devices", other.name())),
    })
}

fn operate(command: &str, key: &str) -> ReqType {
    ReqType::Operate(msg::Operate {
        command: command.into(),
        command_key: key.into(),
        send_resp: true,
        input_args: Default::default(),
    })
}

fn split_param(path: &str) -> Result<(&str, &str), String> {
    match path.rfind('.') {
        Some(i) if i + 1 < path.len() => Ok((&path[..=i], &path[i + 1..])),
        _ => Err(format!("{path:?} is not a parameter path")),
    }
}

/// Agent error code + message -> task failure text `"<code> <msg>"`.
/// 7006 -> hint at the role the Agent gave us (design 18 sec. 3 item 3):
/// Add/Set/Delete/Operate without permission -> 7006, else easy to misread as a bad path.
pub fn failure_text(code: u32, msg: &str) -> String {
    if code == 7006 {
        format!("7006 permission denied by the device (check the Controller's role): {msg}")
    } else {
        format!("{code} {msg}")
    }
}

/// Max entries kept per role list of [`trust_state`] (device answer = untrusted).
const TRUST_MAX_ROLES: usize = 32;
/// Max chars kept per role path / UntrustedRole value of [`trust_state`].
const TRUST_MAX_PATH: usize = 256;

/// First `max` chars of `s` (char boundary safe).
fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Role list param (`AssignedRole`, `InheritedRole`) -> trimmed, non-empty paths, capped.
fn role_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .take(TRUST_MAX_ROLES)
        .map(|r| clip(r, TRUST_MAX_PATH))
        .collect()
}

/// Trust state of the Controller on the Agent (US-08, design 18 sec. 3 item 1).
/// Input: Get of `Device.LocalAgent.Controller.`, `ControllerTrust.UntrustedRole`,
/// `ControllerTrust.TOFUAllowed`.
/// `known` = Controller entry with `EndpointID` = `controller_eid` found (1st by instance).
/// `untrusted` = roles we got = only `UntrustedRole` (or none); `null` -> cannot judge
/// (entry not readable, neither role param returned, or no UntrustedRole). Get hides unreadable paths (7026) -> unknown,
/// not an error.
pub fn trust_state(params: &[ParamUpdate], controller_eid: &str) -> Value {
    const TRUST: &str = "Device.LocalAgent.ControllerTrust.";
    let value = |path: &str| {
        params
            .iter()
            .find(|p| p.path == path)
            .and_then(|p| p.value.as_deref())
    };
    let entry = controller_entry(params, controller_eid);
    // `None` = param not returned (role can hide single params) != empty list.
    let roles = |name: &str| {
        entry
            .as_ref()
            .and_then(|e| value(&format!("{e}{name}")))
            .map(role_list)
    };
    let (assigned, inherited) = (roles("AssignedRole"), roles("InheritedRole"));
    let roles_read = assigned.is_some() || inherited.is_some();
    let (assigned, inherited) = (assigned.unwrap_or_default(), inherited.unwrap_or_default());
    let untrusted_role = value(&format!("{TRUST}UntrustedRole"))
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(|r| clip(r, TRUST_MAX_PATH));
    let tofu_allowed = match value(&format!("{TRUST}TOFUAllowed")).map(str::trim) {
        Some("true" | "1") => Some(true),
        Some("false" | "0") => Some(false),
        _ => None,
    };
    let known = entry.is_some();
    // Role refs with or without trailing `.` -> same role.
    let norm = |r: &str| r.trim_end_matches('.').to_owned();
    // No role param returned -> roles unknown -> cannot judge.
    let untrusted = match (&untrusted_role, known && roles_read) {
        (Some(u), true) => {
            let u = norm(u);
            Some(assigned.iter().chain(&inherited).all(|r| norm(r) == u))
        }
        _ => None,
    };
    json!({
        "assigned_role": assigned,
        "inherited_role": inherited,
        "untrusted_role": untrusted_role,
        "tofu_allowed": tofu_allowed,
        "untrusted": untrusted,
        "known": known,
    })
}

/// API limits on device attributes (`crates/api/src/lib.rs` `MAX_ATTRIBUTES`,
/// `MAX_ATTRIBUTE_VALUE`). UI resends the whole map on each label save -> over a limit
/// = 422 for the operator -> trust attributes stay inside both.
const MAX_ATTRIBUTES: usize = 50;
/// Max bytes per attribute value.
const MAX_ATTRIBUTE_VALUE: usize = 256;

/// [`trust_state`] -> device attribute patch, string -> string like all attributes
/// (UI labels + PATCH /devices take strings only).
/// `existing_keys` = attribute keys of the device now, without `usp_trust` +
/// `usp_trust_roles`.
/// `usp_trust` = `trusted` | `untrusted` | `unknown` (`untrusted` null).
/// `usp_trust_roles` = AssignedRole + InheritedRole paths, no duplicates, `,`-joined,
/// whole paths dropped from the end until <= 256 bytes; `""` when none.
/// Room for 1 key only -> `usp_trust` + old `usp_trust_roles` removed (`null`).
/// No room -> `None` = write nothing.
pub fn trust_attributes(state: &Value, existing_keys: usize) -> Option<Value> {
    let room = MAX_ATTRIBUTES.saturating_sub(existing_keys);
    let trust = match state["untrusted"].as_bool() {
        Some(true) => "untrusted",
        Some(false) => "trusted",
        None => "unknown",
    };
    match room {
        0 => return None,
        1 => return Some(json!({ "usp_trust": trust, "usp_trust_roles": null })),
        _ => {}
    }
    let mut roles: Vec<&str> = Vec::new();
    for key in ["assigned_role", "inherited_role"] {
        for r in state[key].as_array().into_iter().flatten() {
            if let Some(r) = r.as_str()
                && !roles.contains(&r)
            {
                roles.push(r);
            }
        }
    }
    let mut joined = roles.join(",");
    // Never cut a path: half a path = another path.
    while joined.len() > MAX_ATTRIBUTE_VALUE && roles.pop().is_some() {
        joined = roles.join(",");
    }
    Some(json!({ "usp_trust": trust, "usp_trust_roles": joined }))
}

/// Controller table of the Agent (trust state, AddMyCertificate).
pub const CONTROLLER_TABLE: &str = "Device.LocalAgent.Controller.";
/// Challenge table of the Agent (`request_challenge` by Alias).
pub const CHALLENGE_TABLE: &str = "Device.LocalAgent.ControllerTrust.Challenge.";
/// Max chars kept per string of a challenge result (device answer = untrusted).
const MAX_CHALLENGE_TEXT: usize = 1024;

/// Our entry in [`CONTROLLER_TABLE`] (`EndpointID` = `controller_eid`), from a Get of it.
/// Lowest instance; numbers parsed -> "10" after "9".
pub fn controller_entry(params: &[ParamUpdate], controller_eid: &str) -> Option<String> {
    params
        .iter()
        .filter(|p| p.value.as_deref() == Some(controller_eid))
        .filter_map(|p| {
            let i = p
                .path
                .strip_prefix(CONTROLLER_TABLE)?
                .strip_suffix(".EndpointID")?;
            Some((i.parse::<u64>().ok()?, i))
        })
        .min_by_key(|(n, _)| *n)
        .map(|(_, i)| format!("{CONTROLLER_TABLE}{i}."))
}

/// `request_challenge` `challenge` -> `Some(instance path)`, `None` = Alias (look it up).
/// `Device.` prefix -> must be `Challenge.<n>.` (trailing `.` optional), else `Err`.
pub fn challenge_instance(challenge: &str) -> Result<Option<String>, String> {
    let challenge = challenge.trim();
    if !challenge.starts_with("Device.") {
        return Ok(None);
    }
    match challenge
        .strip_prefix(CHALLENGE_TABLE)
        .map(|i| i.trim_end_matches('.'))
    {
        Some(i) if !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(Some(format!("{CHALLENGE_TABLE}{i}.")))
        }
        _ => Err(format!(
            "{:?} is not a {CHALLENGE_TABLE}<n>. path",
            clip(challenge, TRUST_MAX_PATH)
        )),
    }
}

/// Challenge instance with `Alias` = `alias`, from a Get of [`CHALLENGE_TABLE`].
/// Lowest instance if the device has duplicates.
pub fn challenge_by_alias(params: &[ParamUpdate], alias: &str) -> Result<String, String> {
    params
        .iter()
        .filter(|p| p.value.as_deref() == Some(alias))
        .filter_map(|p| {
            let i = p
                .path
                .strip_prefix(CHALLENGE_TABLE)?
                .strip_suffix(".Alias")?;
            Some((i.parse::<u64>().ok()?, i))
        })
        .min_by_key(|(n, _)| *n)
        .map(|(_, i)| format!("{CHALLENGE_TABLE}{i}."))
        .ok_or_else(|| {
            format!(
                "challenge {} not found on the device",
                clip(alias, TRUST_MAX_PATH)
            )
        })
}

/// `ControllerTrust.RequestChallenge()`; `challenge` = instance path.
pub fn request_challenge(challenge: &str, expiration_seconds: Option<u32>, key: &str) -> ReqType {
    let mut input = std::collections::HashMap::new();
    input.insert("ChallengeRef".to_owned(), challenge.to_owned());
    if let Some(s) = expiration_seconds {
        input.insert("RequestExpiration".to_owned(), s.to_string());
    }
    trust_operate(
        "Device.LocalAgent.ControllerTrust.RequestChallenge()",
        input,
        key,
    )
}

/// `ControllerTrust.ChallengeResponse()`. `value` = secret -> never in errors/logs.
pub fn challenge_response(challenge_id: &str, value: &str, key: &str) -> ReqType {
    let input = [
        ("ChallengeID".to_owned(), challenge_id.to_owned()),
        ("Value".to_owned(), value.to_owned()),
    ]
    .into();
    trust_operate(
        "Device.LocalAgent.ControllerTrust.ChallengeResponse()",
        input,
        key,
    )
}

/// `<controller>AddMyCertificate()`; `controller` = our entry ([`controller_entry`]),
/// `certificate` = leaf PEM. No Alias input: device picks.
pub fn add_my_certificate(controller: &str, certificate: &str, key: &str) -> ReqType {
    let input = [("Certificate".to_owned(), certificate.to_owned())].into();
    trust_operate(&format!("{controller}AddMyCertificate()"), input, key)
}

fn trust_operate(
    command: &str,
    input_args: std::collections::HashMap<String, String>,
    key: &str,
) -> ReqType {
    ReqType::Operate(msg::Operate {
        command: command.to_owned(),
        command_key: key.into(),
        send_resp: true,
        input_args,
    })
}

/// RequestChallenge output -> task result. `challenge` = instance path asked for.
/// No ChallengeID -> nothing to answer -> `Err`. Every string capped.
pub fn challenge_result(
    output: &std::collections::HashMap<String, String>,
    challenge: &str,
) -> Result<Value, String> {
    let get = |name: &str| {
        clip(
            output.get(name).map_or("", String::as_str),
            MAX_CHALLENGE_TEXT,
        )
    };
    let challenge_id = get("ChallengeID");
    if challenge_id.is_empty() {
        return Err("the device returned no ChallengeID".into());
    }
    Ok(json!({
        "challenge_id": challenge_id,
        "instruction": get("Instruction"),
        "instruction_type": get("InstructionType"),
        "value_type": get("ValueType"),
        "challenge": clip(challenge, MAX_CHALLENGE_TEXT),
    }))
}

/// Answer to one Operate of a `challenge_response` / `add_my_certificate` step.
#[derive(Debug, PartialEq)]
pub enum OperateAnswer {
    /// Ran synchronously.
    Done,
    /// Runs asynchronously; `Device.LocalAgent.Request.<n>.` path, capped.
    Pending(String),
}

/// OperateResp -> step outcome. CmdFailure -> [`failure_text`].
pub fn operate_answer(resp: &msg::Response) -> Result<OperateAnswer, String> {
    use msg::operate_resp::operation_result::OperationResp;
    let Some(RespType::OperateResp(o)) = resp.resp_type.as_ref() else {
        return Err("unexpected response to the Operate".into());
    };
    match o
        .operation_results
        .first()
        .and_then(|r| r.operation_resp.as_ref())
    {
        Some(OperationResp::CmdFailure(f)) => Err(failure_text(f.err_code, &f.err_msg)),
        Some(OperationResp::ReqObjPath(p)) => {
            Ok(OperateAnswer::Pending(clip(p, MAX_CHALLENGE_TEXT)))
        }
        Some(OperationResp::ReqOutputArgs(_)) => Ok(OperateAnswer::Done),
        None => Err("the device returned no operation result".into()),
    }
}

/// `challenge_response` result after an accepted challenge.
/// `certificate`: `None` = not asked; `Some(Err)` = AddMyCertificate failed (role still
/// granted -> task succeeds). `trust` = [`trust_state`] read afterwards; `None` -> not
/// readable -> `assigned_role` null.
pub fn challenge_response_result(
    certificate: Option<Result<String, String>>,
    trust: Option<&Value>,
) -> Value {
    let assigned_role = trust.map_or(Value::Null, |t| t["assigned_role"].clone());
    let mut out =
        json!({ "accepted": true, "certificate_added": false, "assigned_role": assigned_role });
    match certificate {
        Some(Ok(_)) => out["certificate_added"] = true.into(),
        Some(Err(e)) => out["certificate_error"] = clip(&e, MAX_CHALLENGE_TEXT).into(),
        None => {}
    }
    out
}

/// `add_my_certificate` result. `controller` = our entry the certificate went to.
pub fn add_my_certificate_result(controller: &str) -> Value {
    json!({ "certificate_added": true, "controller": controller })
}

/// Async `challenge_response` / `add_my_certificate` done (OperationComplete, success).
/// Async path skips the later steps: no AddMyCertificate after the challenge, no trust
/// state read -> `certificate_added` false, `assigned_role` null.
/// `obj_path` = object of the command (device answer -> capped).
pub fn async_trust_result(kind: &TaskKind, obj_path: &str) -> Value {
    match kind {
        TaskKind::AddMyCertificate => {
            add_my_certificate_result(&clip(obj_path, MAX_CHALLENGE_TEXT))
        }
        _ => challenge_response_result(None, None),
    }
}

/// Response -> effect on task + snapshot.
#[derive(Debug, Default, PartialEq)]
pub struct Applied {
    /// Task result (stored as JSON).
    pub result: Value,
    /// Parameters to store.
    pub params: Vec<ParamUpdate>,
    /// Object subtrees to drop from the snapshot (Delete).
    pub deleted: Vec<String>,
    /// Operation still running -> completed by OperationComplete.
    pub pending: bool,
    /// OK object reads of a GetParameterValues Get (ADR-111).
    /// (requested path, all returned paths = params + their objects).
    /// Only requested paths that may drop stored rows the Agent no longer has.
    pub reads: Vec<(String, Vec<String>)>,
}

/// Interpret a response. `Err` = failure message for the task.
pub fn apply(kind: &TaskKind, resp: &msg::Response) -> Result<Applied, String> {
    let fail = |code: u32, msg: &str| Err(failure_text(code, msg));
    match resp.resp_type.as_ref() {
        Some(RespType::GetResp(g)) => {
            let mut params = Vec::new();
            let mut errors = Vec::new();
            let mut reads = Vec::new();
            for r in &g.req_path_results {
                if r.err_code != 0 {
                    errors.push(format!(
                        "{}: {} {}",
                        r.requested_path, r.err_code, r.err_msg
                    ));
                } else if matches!(kind, TaskKind::GetParameterValues { .. })
                    && crate::param_prune::prunable(&r.requested_path)
                {
                    let mut paths = Vec::new();
                    for res in &r.resolved_path_results {
                        paths.push(res.resolved_path.clone());
                        paths.extend(
                            res.result_params
                                .keys()
                                .map(|name| format!("{}{name}", res.resolved_path)),
                        );
                    }
                    reads.push((r.requested_path.clone(), paths));
                }
                for res in &r.resolved_path_results {
                    let sorted: BTreeMap<_, _> = res.result_params.iter().collect();
                    for (name, value) in sorted {
                        params.push(ParamUpdate {
                            path: format!("{}{name}", res.resolved_path),
                            value: Some(value.clone()),
                            ..ParamUpdate::default()
                        });
                    }
                }
            }
            if params.is_empty() && !errors.is_empty() {
                return Err(errors.join("; "));
            }
            Ok(Applied {
                result: json!({ "parameters": params.len(), "errors": errors }),
                params,
                reads,
                ..Applied::default()
            })
        }
        Some(RespType::SetResp(s)) => {
            use msg::set_resp::updated_object_result::operation_status::OperStatus;
            let mut params = Vec::new();
            for r in &s.updated_obj_results {
                match r.oper_status.as_ref().and_then(|o| o.oper_status.as_ref()) {
                    Some(OperStatus::OperFailure(f)) => {
                        let mut msg = f.err_msg.clone();
                        for inst in &f.updated_inst_failures {
                            for p in &inst.param_errs {
                                msg.push_str(&format!(
                                    " | {}{}: {}",
                                    inst.affected_path,
                                    p.param,
                                    failure_text(p.err_code, &p.err_msg)
                                ));
                            }
                        }
                        return fail(f.err_code, &msg);
                    }
                    Some(OperStatus::OperSuccess(ok)) => {
                        for inst in &ok.updated_inst_results {
                            for (name, value) in &inst.updated_params {
                                params.push(ParamUpdate {
                                    path: format!("{}{name}", inst.affected_path),
                                    value: Some(value.clone()),
                                    writable: Some(true),
                                    ..ParamUpdate::default()
                                });
                            }
                        }
                    }
                    None => {}
                }
            }
            // Agents may omit updated_params -> use requested values.
            if params.is_empty()
                && let TaskKind::SetParameterValues { values } = kind
            {
                params = values
                    .iter()
                    .map(|v| ParamUpdate {
                        path: v.name.clone(),
                        value: Some(v.value.clone()),
                        writable: Some(true),
                        ..ParamUpdate::default()
                    })
                    .collect();
            }
            // Secrets never in the snapshot, requested or echoed by the Agent.
            // Same rule as CWMP SetParameterValuesResponse.
            if let TaskKind::SetParameterValues { values } = kind {
                for p in &mut params {
                    if values.iter().any(|v| v.secret && v.name == p.path) {
                        p.value = Some(String::new());
                    }
                }
            }
            Ok(Applied {
                result: json!({ "updated": params.len() }),
                params,
                ..Applied::default()
            })
        }
        Some(RespType::AddResp(a)) => {
            use msg::add_resp::created_object_result::operation_status::OperStatus;
            let mut created = Vec::new();
            for r in &a.created_obj_results {
                match r.oper_status.as_ref().and_then(|o| o.oper_status.as_ref()) {
                    Some(OperStatus::OperFailure(f)) => return fail(f.err_code, &f.err_msg),
                    Some(OperStatus::OperSuccess(ok)) => created.push(ok.instantiated_path.clone()),
                    None => {}
                }
            }
            Ok(Applied {
                result: json!({ "instantiated_paths": created }),
                ..Applied::default()
            })
        }
        Some(RespType::DeleteResp(d)) => {
            use msg::delete_resp::deleted_object_result::operation_status::OperStatus;
            let mut deleted = Vec::new();
            for r in &d.deleted_obj_results {
                match r.oper_status.as_ref().and_then(|o| o.oper_status.as_ref()) {
                    Some(OperStatus::OperFailure(f)) => return fail(f.err_code, &f.err_msg),
                    Some(OperStatus::OperSuccess(ok)) => {
                        deleted.extend(ok.affected_paths.iter().cloned())
                    }
                    None => {}
                }
            }
            Ok(Applied {
                result: json!({ "affected_paths": deleted }),
                deleted,
                ..Applied::default()
            })
        }
        Some(RespType::OperateResp(o)) => {
            use msg::operate_resp::operation_result::OperationResp;
            let mut pending = false;
            let mut outputs = Vec::new();
            for r in &o.operation_results {
                match &r.operation_resp {
                    Some(OperationResp::CmdFailure(f)) => return fail(f.err_code, &f.err_msg),
                    Some(OperationResp::ReqObjPath(p)) => {
                        pending = true;
                        outputs.push(json!({ "command": r.executed_command, "request": p }));
                    }
                    Some(OperationResp::ReqOutputArgs(a)) => {
                        if let TaskKind::RequestChallenge { challenge, .. } = kind {
                            return challenge_result(&a.output_args, challenge).map(|result| {
                                Applied {
                                    result,
                                    ..Applied::default()
                                }
                            });
                        }
                        // Synchronous diagnostic -> normalize now (DG-01).
                        if let TaskKind::Diagnostic { test, .. } = kind {
                            let raw = a
                                .output_args
                                .iter()
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect();
                            return crate::diagnostics::outcome(*test, &raw).map(|result| {
                                Applied {
                                    result,
                                    ..Applied::default()
                                }
                            });
                        }
                        outputs.push(
                            json!({ "command": r.executed_command, "output": a.output_args }),
                        );
                    }
                    None => {}
                }
            }
            Ok(Applied {
                result: json!({ "operations": outputs }),
                pending,
                ..Applied::default()
            })
        }
        other => Err(format!("unexpected response {other:?}")),
    }
}

/// Firmware image slot to download into (FW-05).
/// First `Device.DeviceInfo.FirmwareImage.{i}.` != `ActiveFirmwareImage`.
/// Input: Get of `Device.DeviceInfo.FirmwareImage.` + `Device.DeviceInfo.ActiveFirmwareImage`.
pub fn firmware_bank(params: &[ParamUpdate]) -> Result<String, String> {
    const PREFIX: &str = "Device.DeviceInfo.FirmwareImage.";
    let active = params
        .iter()
        .find(|p| p.path == "Device.DeviceInfo.ActiveFirmwareImage")
        .and_then(|p| p.value.clone())
        .map(|v| format!("{}.", v.trim_end_matches('.')))
        .unwrap_or_default();
    let mut banks: Vec<u32> = params
        .iter()
        .filter_map(|p| p.path.strip_prefix(PREFIX))
        .filter_map(|rest| rest.split('.').next()?.parse().ok())
        .collect();
    banks.sort_unstable();
    banks.dedup();
    banks
        .into_iter()
        .map(|i| format!("{PREFIX}{i}."))
        .find(|bank| *bank != active)
        .ok_or_else(|| "the device has no inactive firmware image slot".into())
}

/// `{bank}Download()` for a resolved Download task.
/// AutoActivate -> device reboots into the new image.
pub fn firmware_download(bank: &str, kind: &TaskKind, key: &str) -> Result<ReqType, String> {
    let TaskKind::Download {
        file_type,
        url,
        username,
        password,
        file_size,
        sha256,
        ..
    } = kind
    else {
        return Err("not a download".into());
    };
    if !file_type.starts_with("1 ") {
        return Err(format!(
            "{file_type:?} downloads are not supported for USP devices (firmware and vendor configuration files only)"
        ));
    }
    if url.is_empty() {
        return Err("the download has no URL".into());
    }
    let mut input = std::collections::HashMap::from([
        ("URL".to_owned(), url.clone()),
        ("AutoActivate".to_owned(), "true".to_owned()),
    ]);
    if *file_size > 0 {
        input.insert("FileSize".into(), file_size.to_string());
    }
    // Checksum via the authenticated USP channel -> device can reject an image swapped
    // on the plain HTTP path from the file server.
    if !sha256.is_empty() {
        input.insert("CheckSumAlgorithm".into(), "SHA-256".into());
        input.insert("CheckSum".into(), sha256.clone());
    }
    if !username.is_empty() {
        input.insert("Username".into(), username.clone());
        input.insert("Password".into(), password.clone());
    }
    Ok(ReqType::Operate(msg::Operate {
        command: format!("{bank}Download()"),
        command_key: key.into(),
        send_resp: true,
        input_args: input,
    }))
}

/// Deployment unit path for SMM update/uninstall (US-15).
/// Input: Get of `Device.SoftwareModules.DeploymentUnit.`.
/// Match `.UUID` (+ `.Version` when `version` non-empty); several -> lowest instance.
pub fn deployment_unit(
    params: &[ParamUpdate],
    uuid: &str,
    version: &str,
) -> Result<String, String> {
    const PREFIX: &str = "Device.SoftwareModules.DeploymentUnit.";
    // Instance -> (UUID, Version) from `{PREFIX}{i}.UUID` / `{PREFIX}{i}.Version`.
    let mut units: BTreeMap<u32, (Option<&str>, Option<&str>)> = BTreeMap::new();
    for p in params {
        let Some((i, leaf)) = p.path.strip_prefix(PREFIX).and_then(|r| r.split_once('.')) else {
            continue;
        };
        let Ok(i) = i.parse::<u32>() else { continue };
        let value = p.value.as_deref();
        match leaf {
            "UUID" => units.entry(i).or_default().0 = value,
            "Version" => units.entry(i).or_default().1 = value,
            _ => {}
        }
    }
    // BTreeMap order -> instance order.
    let hits: Vec<(u32, Option<&str>)> = units
        .into_iter()
        .filter(|(_, (u, v))| *u == Some(uuid) && (version.is_empty() || *v == Some(version)))
        .map(|(i, (_, v))| (i, v))
        .collect();
    // No version + several units of the UUID -> refuse; a silent pick may hit the wrong one.
    if version.is_empty() && hits.len() > 1 {
        // Device-driven list -> cap the error text.
        const SHOWN: usize = 10;
        let mut versions: Vec<&str> = hits
            .iter()
            .take(SHOWN)
            .map(|(_, v)| v.unwrap_or("?"))
            .collect();
        if hits.len() > SHOWN {
            versions.push("...");
        }
        return Err(format!(
            "deployment unit {uuid} has several versions ({}); give version",
            versions.join(", ")
        ));
    }
    // Version given and still several -> lowest instance.
    hits.first()
        .map(|(i, _)| format!("{PREFIX}{i}."))
        .ok_or_else(|| format!("deployment unit {uuid} not found on the device"))
}

/// SMM Operate for `install_du` / `update_du` / `uninstall_du` (US-15).
/// `du` = path from [`deployment_unit`]; required for update/uninstall, ignored for install.
/// Optional inputs only when non-empty -> device defaults otherwise.
pub fn du_request(kind: &TaskKind, du: Option<&str>, key: &str) -> Result<ReqType, String> {
    let mut input = std::collections::HashMap::new();
    let mut put = |name: &str, value: &str| {
        if !value.is_empty() {
            input.insert(name.to_owned(), value.to_owned());
        }
    };
    let command = match kind {
        TaskKind::InstallDu {
            url,
            username,
            password,
            uuid,
            execution_env,
            ..
        } => {
            if url.is_empty() {
                return Err("the install has no URL".into());
            }
            put("URL", url);
            put("UUID", uuid);
            put("Username", username);
            put("Password", password);
            put("ExecutionEnvRef", execution_env);
            "Device.SoftwareModules.InstallDU()".to_owned()
        }
        TaskKind::UpdateDu {
            url,
            username,
            password,
            ..
        } => {
            // Empty URL -> device re-fetches from its own source.
            put("URL", url);
            put("Username", username);
            put("Password", password);
            format!(
                "{}Update()",
                du.ok_or("no deployment unit path for the update")?
            )
        }
        TaskKind::UninstallDu { .. } => {
            format!(
                "{}Uninstall()",
                du.ok_or("no deployment unit path for the uninstall")?
            )
        }
        other => return Err(format!("{} is not a deployment unit task", other.name())),
    };
    Ok(ReqType::Operate(msg::Operate {
        command,
        command_key: key.into(),
        send_resp: true,
        input_args: input,
    }))
}

/// Parameter writability from a USP supported data model (GetSupportedDM, US-11).
/// `read_write` + `write_only` -> writable.
/// Instances by pattern: `Device.IP.Interface.3.Name` = `Device.IP.Interface.{i}.Name`.
#[derive(Debug, Default)]
pub struct Writability(std::collections::HashMap<String, bool>);

impl Writability {
    /// From a stored model (`{"objects": [{"path", "params": [{"name", "access"}]}]}`).
    pub fn from_model(model: &serde_json::Value) -> Self {
        let mut map = std::collections::HashMap::new();
        for object in model["objects"].as_array().into_iter().flatten() {
            let Some(path) = object["path"].as_str() else {
                continue;
            };
            for param in object["params"].as_array().into_iter().flatten() {
                if let (Some(name), Some(access)) =
                    (param["name"].as_str(), param["access"].as_str())
                {
                    map.insert(format!("{path}{name}"), access != "read_only");
                }
            }
        }
        Self(map)
    }

    /// Writability of `path` (with instance numbers). `None` -> model does not know it.
    pub fn of(&self, path: &str) -> Option<bool> {
        let pattern: Vec<&str> = path
            .split('.')
            .map(|s| {
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    "{i}"
                } else {
                    s
                }
            })
            .collect();
        self.0.get(&pattern.join(".")).copied()
    }

    /// Fill unknown writability of `params`.
    pub fn fill(&self, params: &mut [ParamUpdate]) {
        for p in params.iter_mut().filter(|p| p.writable.is_none()) {
            p.writable = self.of(&p.path);
        }
    }
}

/// TR-181 table for a file transfer on a USP device (CO-08).
/// Vendor config file backup/restore, vendor log upload.
pub fn transfer_table(kind: &TaskKind) -> Option<&'static str> {
    match kind {
        TaskKind::Upload { file_type, .. } if file_type.starts_with("1 ") => {
            Some("Device.DeviceInfo.VendorConfigFile.")
        }
        TaskKind::Upload { file_type, .. } if file_type.starts_with("2 ") => {
            Some("Device.DeviceInfo.VendorLogFile.")
        }
        TaskKind::Download { file_type, .. } if file_type.starts_with("3 ") => {
            Some("Device.DeviceInfo.VendorConfigFile.")
        }
        _ => None,
    }
}

/// Lowest instance of `table` (e.g. `Device.DeviceInfo.VendorConfigFile.`) in a Get result.
/// Result: `table{i}.`.
pub fn first_instance(params: &[ParamUpdate], table: &str) -> Result<String, String> {
    params
        .iter()
        .filter_map(|p| p.path.strip_prefix(table))
        .filter_map(|rest| rest.split('.').next()?.parse::<u32>().ok())
        .min()
        .map(|i| format!("{table}{i}."))
        .ok_or_else(|| format!("the device reports no {table}{{i}} instance"))
}

/// Upload task -> `{entry}Backup()` / `{entry}Upload()`; config Download -> `{entry}Restore()`.
/// `entry` = instance of [`transfer_table`].
pub fn file_transfer(entry: &str, kind: &TaskKind, key: &str) -> Result<ReqType, String> {
    let (command, url, username, password, extra) = match kind {
        TaskKind::Upload {
            file_type,
            url,
            username,
            password,
            ..
        } => {
            let command = if file_type.starts_with("2 ") {
                "Upload()"
            } else {
                "Backup()"
            };
            (command, url, username, password, Vec::new())
        }
        TaskKind::Download {
            url,
            username,
            password,
            file_size,
            target_file_name,
            sha256,
            ..
        } => {
            let mut extra = Vec::new();
            if *file_size > 0 {
                extra.push(("FileSize".to_owned(), file_size.to_string()));
            }
            if !target_file_name.is_empty() {
                extra.push(("TargetFileName".to_owned(), target_file_name.clone()));
            }
            // Same as firmware: device checks the fetched file against it.
            if !sha256.is_empty() {
                extra.push(("CheckSumAlgorithm".to_owned(), "SHA-256".to_owned()));
                extra.push(("CheckSum".to_owned(), sha256.clone()));
            }
            ("Restore()", url, username, password, extra)
        }
        other => return Err(format!("{} is not a file transfer", other.name())),
    };
    if url.is_empty() {
        return Err("the transfer has no URL".into());
    }
    let mut input: std::collections::HashMap<String, String> = [("URL".to_owned(), url.clone())]
        .into_iter()
        .chain(extra)
        .collect();
    if !username.is_empty() {
        input.insert("Username".into(), username.clone());
        input.insert("Password".into(), password.clone());
    }
    Ok(ReqType::Operate(msg::Operate {
        command: format!("{entry}{command}"),
        command_key: key.into(),
        send_resp: true,
        input_args: input,
    }))
}

/// `PARAM_READ_WRITE` -> `read_write` for a prost enum value.
fn enum_name(name: Option<&str>, prefix: &str) -> String {
    name.map(|n| n.strip_prefix(prefix).unwrap_or(n).to_ascii_lowercase())
        .unwrap_or_else(|| "unknown".into())
}

/// Supported data model document stored per firmware (US-11).
/// One entry per object: parameters, commands, events.
pub fn supported_model(resp: &msg::GetSupportedDmResp) -> Result<Value, String> {
    use msg::get_supported_dm_resp::{
        CmdType, ObjAccessType, ParamAccessType, ParamValueType, ValueChangeType,
    };
    let mut objects = Vec::new();
    let mut errors = Vec::new();
    for r in &resp.req_obj_results {
        if r.err_code != 0 {
            errors.push(format!("{}: {} {}", r.req_obj_path, r.err_code, r.err_msg));
            continue;
        }
        for o in &r.supported_objs {
            let access = ObjAccessType::try_from(o.access).ok();
            objects.push(json!({
                "path": o.supported_obj_path,
                "access": enum_name(access.map(|a| a.as_str_name()), "OBJ_"),
                "multi_instance": o.is_multi_instance,
                "params": o.supported_params.iter().map(|p| json!({
                    "name": p.param_name,
                    "access": enum_name(ParamAccessType::try_from(p.access).ok().map(|a| a.as_str_name()), "PARAM_"),
                    "type": enum_name(ParamValueType::try_from(p.value_type).ok().map(|a| a.as_str_name()), "PARAM_"),
                    "value_change": enum_name(ValueChangeType::try_from(p.value_change).ok().map(|a| a.as_str_name()), "VALUE_CHANGE_"),
                })).collect::<Vec<_>>(),
                "commands": o.supported_commands.iter().map(|c| json!({
                    "name": c.command_name,
                    "type": enum_name(CmdType::try_from(c.command_type).ok().map(|a| a.as_str_name()), "CMD_"),
                    "inputs": c.input_arg_names,
                    "outputs": c.output_arg_names,
                })).collect::<Vec<_>>(),
                "events": o.supported_events.iter().map(|e| json!({
                    "name": e.event_name, "args": e.arg_names,
                })).collect::<Vec<_>>(),
                "unique_keys": o.unique_key_sets.iter().map(|k| &k.key_names).collect::<Vec<_>>(),
            }));
        }
    }
    if objects.is_empty() {
        return Err(if errors.is_empty() {
            "the agent reported no supported objects".into()
        } else {
            errors.join("; ")
        });
    }
    Ok(json!({ "objects": objects, "errors": errors }))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::task::SetValue;

    #[test]
    fn add_object_parameters_go_into_the_create_object() {
        let kind = TaskKind::AddObject {
            object: "Device.WireGuard.Peer.".into(),
            params: vec![SetValue {
                name: "Alias".into(),
                value: "dhonomos-wg-x".into(),
                xsd_type: Some("string".into()),
                secret: false,
            }],
        };
        let Ok(ReqType::Add(add)) = to_request(&kind, "k") else {
            panic!("not an Add");
        };
        assert_eq!(
            add,
            msg::Add {
                allow_partial: false,
                create_objs: vec![msg::add::CreateObject {
                    obj_path: "Device.WireGuard.Peer.".into(),
                    param_settings: vec![msg::add::CreateParamSetting {
                        param: "Alias".into(),
                        value: "dhonomos-wg-x".into(),
                        required: true,
                    }],
                }],
            }
        );
        // No parameters, as before -> stored payload has no `params`.
        let plain = TaskKind::AddObject {
            object: "Device.NAT.PortMapping.".into(),
            params: vec![],
        };
        let Ok(ReqType::Add(add)) = to_request(&plain, "k") else {
            panic!("not an Add");
        };
        assert!(add.create_objs[0].param_settings.is_empty());
        assert_eq!(
            plain.to_row().1,
            json!({ "object": "Device.NAT.PortMapping." })
        );
        assert_eq!(
            TaskKind::from_row(
                "add_object",
                &json!({ "object": "Device.NAT.PortMapping." })
            )
            .ok(),
            Some(plain)
        );
    }

    #[test]
    fn supported_model_document() {
        use msg::get_supported_dm_resp as g;
        let resp = msg::GetSupportedDmResp {
            req_obj_results: vec![g::RequestedObjectResult {
                req_obj_path: "Device.".into(),
                supported_objs: vec![g::SupportedObjectResult {
                    supported_obj_path: "Device.IP.Diagnostics.".into(),
                    access: g::ObjAccessType::ObjReadOnly as i32,
                    supported_commands: vec![g::SupportedCommandResult {
                        command_name: "IPPing()".into(),
                        input_arg_names: vec!["Host".into()],
                        output_arg_names: vec!["Status".into()],
                        command_type: g::CmdType::CmdAsync as i32,
                    }],
                    supported_params: vec![g::SupportedParamResult {
                        param_name: "IPv4PingSupported".into(),
                        access: g::ParamAccessType::ParamReadOnly as i32,
                        value_type: g::ParamValueType::ParamBoolean as i32,
                        value_change: g::ValueChangeType::ValueChangeAllowed as i32,
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let Ok(m) = supported_model(&resp) else {
            panic!()
        };
        let o = &m["objects"][0];
        assert_eq!(o["access"], "read_only");
        assert_eq!(o["commands"][0]["type"], "async");
        assert_eq!(o["commands"][0]["inputs"][0], "Host");
        assert_eq!(o["params"][0]["type"], "boolean");
        assert_eq!(o["params"][0]["value_change"], "allowed");
        assert!(supported_model(&msg::GetSupportedDmResp::default()).is_err());
    }

    #[test]
    fn writability_comes_from_the_supported_model() {
        let model = json!({ "objects": [
            { "path": "Device.Time.", "params": [
                { "name": "Enable", "access": "read_write" },
                { "name": "Status", "access": "read_only" },
            ]},
            { "path": "Device.IP.Interface.{i}.IPv4Address.{i}.", "params": [
                { "name": "IPAddress", "access": "read_write" },
            ]},
        ]});
        let w = Writability::from_model(&model);
        assert_eq!(w.of("Device.Time.Enable"), Some(true));
        assert_eq!(w.of("Device.Time.Status"), Some(false));
        assert_eq!(
            w.of("Device.IP.Interface.12.IPv4Address.1.IPAddress"),
            Some(true)
        );
        assert_eq!(w.of("Device.Time.Unknown"), None);
        let mut params = vec![
            ParamUpdate {
                path: "Device.Time.Status".into(),
                ..ParamUpdate::default()
            },
            // Known writability kept.
            ParamUpdate {
                path: "Device.Time.Enable".into(),
                writable: Some(false),
                ..ParamUpdate::default()
            },
        ];
        w.fill(&mut params);
        assert_eq!(
            (params[0].writable, params[1].writable),
            (Some(false), Some(false))
        );
    }

    #[test]
    fn firmware_goes_to_the_inactive_bank() {
        let p = |path: &str, value: &str| ParamUpdate {
            path: path.into(),
            value: Some(value.into()),
            ..ParamUpdate::default()
        };
        let params = [
            p(
                "Device.DeviceInfo.ActiveFirmwareImage",
                "Device.DeviceInfo.FirmwareImage.1",
            ),
            p("Device.DeviceInfo.FirmwareImage.1.Status", "Active"),
            p("Device.DeviceInfo.FirmwareImage.2.Status", "Available"),
        ];
        assert_eq!(
            firmware_bank(&params).as_deref(),
            Ok("Device.DeviceInfo.FirmwareImage.2.")
        );
        assert!(firmware_bank(&params[..2]).is_err(), "single bank");
        let dl = TaskKind::Download {
            file_id: None,
            file_type: "1 Firmware Upgrade Image".into(),
            url: "http://f/fw.bin".into(),
            username: String::new(),
            password: String::new(),
            file_size: 9,
            target_file_name: String::new(),
            sha256: String::new(),
            delay_seconds: 0,
        };
        let Ok(ReqType::Operate(o)) =
            firmware_download("Device.DeviceInfo.FirmwareImage.2.", &dl, "t")
        else {
            panic!()
        };
        assert_eq!(o.command, "Device.DeviceInfo.FirmwareImage.2.Download()");
        assert_eq!(
            (
                o.input_args["AutoActivate"].as_str(),
                o.input_args["FileSize"].as_str()
            ),
            ("true", "9")
        );
        assert!(!o.input_args.contains_key("CheckSum"), "no checksum known");
        // Stored file SHA-256 -> sent for the device to check the image.
        let mut checked = dl.clone();
        if let TaskKind::Download { sha256, .. } = &mut checked {
            *sha256 = "ab".repeat(32);
        }
        let Ok(ReqType::Operate(o)) =
            firmware_download("Device.DeviceInfo.FirmwareImage.2.", &checked, "t")
        else {
            panic!()
        };
        assert_eq!(
            (
                o.input_args["CheckSumAlgorithm"].as_str(),
                o.input_args["CheckSum"].as_str()
            ),
            ("SHA-256", "ab".repeat(32).as_str())
        );
        let mut cfg = dl.clone();
        if let TaskKind::Download { file_type, .. } = &mut cfg {
            *file_type = "3 Vendor Configuration File".into();
        }
        assert!(firmware_download("x.", &cfg, "t").is_err());
    }

    fn du_params() -> Vec<ParamUpdate> {
        let p = |path: &str, value: &str| ParamUpdate {
            path: format!("Device.SoftwareModules.DeploymentUnit.{path}"),
            value: Some(value.into()),
            ..ParamUpdate::default()
        };
        vec![
            p("10.UUID", "u-a"),
            p("10.Version", "2.0"),
            p("2.UUID", "u-b"),
            p("2.Version", "1.0"),
            p("3.UUID", "u-a"),
            p("3.Version", "1.0"),
            p("3.Name", "app"),
        ]
    }

    #[test]
    fn deployment_unit_found_by_uuid() {
        assert_eq!(
            deployment_unit(&du_params(), "u-b", "").as_deref(),
            Ok("Device.SoftwareModules.DeploymentUnit.2.")
        );
    }

    #[test]
    fn deployment_unit_found_by_uuid_and_version() {
        assert_eq!(
            deployment_unit(&du_params(), "u-a", "2.0").as_deref(),
            Ok("Device.SoftwareModules.DeploymentUnit.10.")
        );
        assert_eq!(
            deployment_unit(&du_params(), "u-b", "2.0"),
            Err("deployment unit u-b not found on the device".to_owned())
        );
    }

    #[test]
    fn deployment_unit_not_found() {
        assert_eq!(
            deployment_unit(&du_params(), "u-x", ""),
            Err("deployment unit u-x not found on the device".to_owned())
        );
        assert!(deployment_unit(&[], "u-a", "").is_err(), "no units");
    }

    #[test]
    fn deployment_unit_several_need_a_version() {
        // 3 and 10 both u-a, no version -> refused, versions in numeric instance order.
        assert_eq!(
            deployment_unit(&du_params(), "u-a", ""),
            Err("deployment unit u-a has several versions (1.0, 2.0); give version".to_owned())
        );
        // Same UUID + version twice (7 and 3) -> lowest instance.
        let mut params = du_params();
        for (leaf, value) in [("UUID", "u-a"), ("Version", "1.0")] {
            params.push(ParamUpdate {
                path: format!("Device.SoftwareModules.DeploymentUnit.7.{leaf}"),
                value: Some(value.into()),
                ..ParamUpdate::default()
            });
        }
        assert_eq!(
            deployment_unit(&params, "u-a", "1.0").as_deref(),
            Ok("Device.SoftwareModules.DeploymentUnit.3.")
        );
    }

    #[test]
    fn deployment_unit_commands_carry_only_given_inputs() {
        let op = |kind: &TaskKind, du: Option<&str>| match du_request(kind, du, "k") {
            Ok(ReqType::Operate(o)) => o,
            other => panic!("{other:?}"),
        };
        let keys = |o: &msg::Operate| {
            let mut k: Vec<String> = o.input_args.keys().cloned().collect();
            k.sort();
            k
        };
        let install = TaskKind::InstallDu {
            file_id: None,
            url: "http://f/app.ipk".into(),
            username: String::new(),
            password: String::new(),
            uuid: String::new(),
            execution_env: String::new(),
        };
        let o = op(&install, None);
        assert_eq!(o.command, "Device.SoftwareModules.InstallDU()");
        assert_eq!((o.command_key.as_str(), o.send_resp), ("k", true));
        assert_eq!(keys(&o), ["URL"]);
        let full = TaskKind::InstallDu {
            file_id: None,
            url: "http://f/app.ipk".into(),
            username: "user".into(),
            password: "invented".into(),
            uuid: "u-a".into(),
            execution_env: "Device.SoftwareModules.ExecEnv.1".into(),
        };
        let o = op(&full, None);
        assert_eq!(
            keys(&o),
            ["ExecutionEnvRef", "Password", "URL", "UUID", "Username"]
        );
        assert_eq!(o.input_args["UUID"], "u-a");
        let no_url = TaskKind::InstallDu {
            file_id: None,
            url: String::new(),
            username: String::new(),
            password: String::new(),
            uuid: String::new(),
            execution_env: String::new(),
        };
        assert_eq!(
            du_request(&no_url, None, "k").err().as_deref(),
            Some("the install has no URL")
        );

        let du = "Device.SoftwareModules.DeploymentUnit.3.";
        let update = TaskKind::UpdateDu {
            uuid: "u-a".into(),
            file_id: None,
            url: String::new(),
            username: String::new(),
            password: String::new(),
            version: String::new(),
        };
        let o = op(&update, Some(du));
        assert_eq!(
            o.command,
            "Device.SoftwareModules.DeploymentUnit.3.Update()"
        );
        assert!(o.input_args.is_empty(), "device's own source");
        let update_url = TaskKind::UpdateDu {
            uuid: "u-a".into(),
            file_id: None,
            url: "http://f/app2.ipk".into(),
            username: "user".into(),
            password: "invented".into(),
            version: "1.0".into(),
        };
        assert_eq!(
            keys(&op(&update_url, Some(du))),
            ["Password", "URL", "Username"]
        );
        assert!(du_request(&update, None, "k").is_err(), "no path");

        let uninstall = TaskKind::UninstallDu {
            uuid: "u-a".into(),
            version: String::new(),
            execution_env: String::new(),
        };
        let o = op(&uninstall, Some(du));
        assert_eq!(
            o.command,
            "Device.SoftwareModules.DeploymentUnit.3.Uninstall()"
        );
        assert!(o.input_args.is_empty());
        assert!(du_request(&uninstall, None, "k").is_err(), "no path");
        assert!(du_request(&TaskKind::Reboot, None, "k").is_err());
    }

    #[test]
    fn vendor_file_transfers() {
        let p = |path: &str| ParamUpdate {
            path: path.into(),
            value: Some(String::new()),
            ..ParamUpdate::default()
        };
        let params = vec![
            p("Device.DeviceInfo.VendorConfigFile.3.Name"),
            p("Device.DeviceInfo.VendorConfigFile.2.Name"),
            p("Device.DeviceInfo.VendorLogFile.1.Name"),
        ];
        let table = "Device.DeviceInfo.VendorConfigFile.";
        assert_eq!(
            first_instance(&params, table).as_deref(),
            Ok("Device.DeviceInfo.VendorConfigFile.2.")
        );
        assert!(first_instance(&params[2..], table).is_err());

        let backup = TaskKind::Upload {
            file_type: "1 Vendor Configuration File".into(),
            url: "http://f/uploads/d/u".into(),
            username: String::new(),
            password: String::new(),
            delay_seconds: 0,
        };
        assert_eq!(transfer_table(&backup), Some(table));
        let Ok(ReqType::Operate(o)) =
            file_transfer("Device.DeviceInfo.VendorConfigFile.2.", &backup, "k")
        else {
            panic!()
        };
        assert_eq!(o.command, "Device.DeviceInfo.VendorConfigFile.2.Backup()");
        assert_eq!(o.input_args.len(), 1);
        assert_eq!(o.input_args["URL"], "http://f/uploads/d/u");

        let log = TaskKind::Upload {
            file_type: "2 Vendor Log File".into(),
            url: "http://f/uploads/d/u".into(),
            username: String::new(),
            password: String::new(),
            delay_seconds: 0,
        };
        assert_eq!(
            transfer_table(&log),
            Some("Device.DeviceInfo.VendorLogFile.")
        );
        let Ok(ReqType::Operate(o)) =
            file_transfer("Device.DeviceInfo.VendorLogFile.1.", &log, "k")
        else {
            panic!()
        };
        assert_eq!(o.command, "Device.DeviceInfo.VendorLogFile.1.Upload()");

        let restore = TaskKind::Download {
            file_id: None,
            file_type: "3 Vendor Configuration File".into(),
            url: "http://f/files/x".into(),
            username: "u".into(),
            password: "p".into(),
            file_size: 12,
            target_file_name: String::new(),
            sha256: "cd".repeat(32),
            delay_seconds: 0,
        };
        assert_eq!(transfer_table(&restore), Some(table));
        let Ok(ReqType::Operate(o)) =
            file_transfer("Device.DeviceInfo.VendorConfigFile.2.", &restore, "k")
        else {
            panic!()
        };
        assert_eq!(o.command, "Device.DeviceInfo.VendorConfigFile.2.Restore()");
        assert_eq!(
            (
                o.input_args["FileSize"].as_str(),
                o.input_args["Username"].as_str()
            ),
            ("12", "u")
        );
        assert_eq!(
            (
                o.input_args["CheckSumAlgorithm"].as_str(),
                o.input_args["CheckSum"].as_str()
            ),
            ("SHA-256", "cd".repeat(32).as_str())
        );
        let firmware = TaskKind::Download {
            file_id: None,
            file_type: "1 Firmware Upgrade Image".into(),
            url: "http://f/files/x".into(),
            username: String::new(),
            password: String::new(),
            file_size: 12,
            target_file_name: String::new(),
            sha256: String::new(),
            delay_seconds: 0,
        };
        assert_eq!(transfer_table(&firmware), None);
    }

    #[test]
    fn synchronous_diagnostics_are_normalized() {
        use crate::diagnostics::DiagTest;
        use msg::operate_resp::{
            OperationResult,
            operation_result::{OperationResp, OutputArgs},
        };
        let kind = TaskKind::Diagnostic {
            test: DiagTest::IpPing,
            params: [("host".to_owned(), "h".to_owned())].into(),
        };
        let Ok(ReqType::Operate(o)) = to_request(&kind, "t") else {
            panic!()
        };
        assert_eq!(o.command, "Device.IP.Diagnostics.IPPing()");
        assert_eq!(o.input_args["Host"], "h");
        let reply = |status: &str| msg::Response {
            resp_type: Some(RespType::OperateResp(msg::OperateResp {
                operation_results: vec![OperationResult {
                    executed_command: o.command.clone(),
                    operation_resp: Some(OperationResp::ReqOutputArgs(OutputArgs {
                        output_args: [("Status", status), ("SuccessCount", "2")]
                            .into_iter()
                            .map(|(k, v)| (k.to_owned(), v.to_owned()))
                            .collect(),
                    })),
                }],
            })),
        };
        let Ok(ok) = apply(&kind, &reply("Complete")) else {
            panic!()
        };
        assert_eq!(ok.result["result"]["success_count"], 2);
        assert!(!ok.pending);
        assert!(apply(&kind, &reply("Error_Other")).is_err());
    }

    #[test]
    fn operate_requires_a_command_path() {
        let op = |c: &str| TaskKind::Operate {
            command: c.into(),
            input: [("Host".to_owned(), "h".to_owned())].into(),
        };
        let Ok(ReqType::Operate(o)) = to_request(&op("Device.IP.Diagnostics.IPPing()"), "t") else {
            panic!()
        };
        assert_eq!(
            (o.command_key.as_str(), o.input_args["Host"].as_str()),
            ("t", "h")
        );
        assert!(to_request(&op("Device.IP.Diagnostics."), "t").is_err());
    }

    /// Set secret -> stored empty, echoed by the Agent or not. Other values stored as set.
    #[test]
    fn set_response_keeps_secrets_out_of_the_snapshot() {
        use msg::set_resp::updated_object_result::{OperationStatus, operation_status};
        let kind = TaskKind::SetParameterValues {
            values: vec![
                SetValue {
                    name: "Device.WiFi.AccessPoint.1.Security.KeyPassphrase".into(),
                    value: "invented-passphrase".into(),
                    xsd_type: None,
                    secret: true,
                },
                SetValue {
                    name: "Device.WiFi.SSID.1.SSID".into(),
                    value: "home".into(),
                    xsd_type: None,
                    secret: false,
                },
            ],
        };
        let stored = |resp: msg::SetResp| -> Vec<(String, Option<String>)> {
            let resp = msg::Response {
                resp_type: Some(RespType::SetResp(resp)),
            };
            let mut params: Vec<_> = apply(&kind, &resp)
                .unwrap_or_else(|e| panic!("{e}"))
                .params
                .into_iter()
                .map(|p| (p.path, p.value))
                .collect();
            params.sort();
            params
        };
        let expected = vec![
            (
                "Device.WiFi.AccessPoint.1.Security.KeyPassphrase".to_owned(),
                Some(String::new()),
            ),
            (
                "Device.WiFi.SSID.1.SSID".to_owned(),
                Some("home".to_owned()),
            ),
        ];
        // No updated_params -> requested values.
        assert_eq!(stored(msg::SetResp::default()), expected);
        // Agent echoes both.
        let echo = |path: &str, name: &str, value: &str| msg::set_resp::UpdatedObjectResult {
            requested_path: path.into(),
            oper_status: Some(OperationStatus {
                oper_status: Some(operation_status::OperStatus::OperSuccess(
                    operation_status::OperationSuccess {
                        updated_inst_results: vec![msg::set_resp::UpdatedInstanceResult {
                            affected_path: path.into(),
                            param_errs: vec![],
                            updated_params: HashMap::from([(name.into(), value.into())]),
                        }],
                    },
                )),
            }),
        };
        let resp = msg::SetResp {
            updated_obj_results: vec![
                echo(
                    "Device.WiFi.AccessPoint.1.Security.",
                    "KeyPassphrase",
                    "invented-passphrase",
                ),
                echo("Device.WiFi.SSID.1.", "SSID", "home"),
            ],
        };
        assert_eq!(stored(resp), expected);
    }

    #[test]
    fn set_groups_by_object() {
        let kind = TaskKind::SetParameterValues {
            values: vec![
                SetValue {
                    name: "Device.WiFi.SSID.1.SSID".into(),
                    value: "a".into(),
                    xsd_type: None,
                    secret: false,
                },
                SetValue {
                    name: "Device.Time.Enable".into(),
                    value: "true".into(),
                    xsd_type: None,
                    secret: false,
                },
                SetValue {
                    name: "Device.WiFi.SSID.1.Enable".into(),
                    value: "1".into(),
                    xsd_type: None,
                    secret: false,
                },
            ],
        };
        let Ok(ReqType::Set(s)) = to_request(&kind, "k") else {
            panic!()
        };
        let objs: Vec<_> = s
            .update_objs
            .iter()
            .map(|o| (o.obj_path.as_str(), o.param_settings.len()))
            .collect();
        assert_eq!(objs, [("Device.WiFi.SSID.1.", 2), ("Device.Time.", 1)]);
        assert!(
            to_request(
                &TaskKind::SetParameterValues {
                    values: vec![SetValue {
                        name: "Device.".into(),
                        value: String::new(),
                        xsd_type: None,
                        secret: false
                    }]
                },
                "k"
            )
            .is_err()
        );
        assert!(to_request(&TaskKind::GetParameterAttributes { names: vec![] }, "k").is_err());
        let Ok(ReqType::Operate(o)) = to_request(&TaskKind::Reboot, "task-1") else {
            panic!()
        };
        assert_eq!(
            (o.command.as_str(), o.command_key.as_str(), o.send_resp),
            ("Device.Reboot()", "task-1", true)
        );
    }

    #[test]
    fn get_response_becomes_parameters() {
        let resp = msg::Response {
            resp_type: Some(RespType::GetResp(msg::GetResp {
                req_path_results: vec![msg::get_resp::RequestedPathResult {
                    requested_path: "Device.DeviceInfo.".into(),
                    err_code: 0,
                    err_msg: String::new(),
                    resolved_path_results: vec![msg::get_resp::ResolvedPathResult {
                        resolved_path: "Device.DeviceInfo.".into(),
                        result_params: HashMap::from([
                            ("SerialNumber".into(), "SN".into()),
                            ("UpTime".into(), "5".into()),
                        ]),
                    }],
                }],
            })),
        };
        let a = apply(&TaskKind::GetParameterValues { names: vec![] }, &resp)
            .unwrap_or_else(|e| panic!("{e}"));
        let paths: Vec<_> = a.params.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            paths,
            ["Device.DeviceInfo.SerialNumber", "Device.DeviceInfo.UpTime"]
        );
    }

    #[test]
    fn a_get_with_some_failed_paths_keeps_the_values_of_the_others() {
        let ok = |param: &str, value: &str| msg::get_resp::RequestedPathResult {
            requested_path: format!("Device.DeviceInfo.{param}"),
            err_code: 0,
            err_msg: String::new(),
            resolved_path_results: vec![msg::get_resp::ResolvedPathResult {
                resolved_path: "Device.DeviceInfo.".into(),
                result_params: HashMap::from([(param.to_owned(), value.to_owned())]),
            }],
        };
        let failed = |param: &str| msg::get_resp::RequestedPathResult {
            requested_path: format!("Device.DeviceInfo.{param}"),
            err_code: 7026,
            err_msg: "Invalid path".into(),
            resolved_path_results: Vec::new(),
        };
        let get = |results| msg::Response {
            resp_type: Some(RespType::GetResp(msg::GetResp {
                req_path_results: results,
            })),
        };
        let kind = TaskKind::GetParameterValues { names: vec![] };
        let a = apply(
            &kind,
            &get(vec![
                ok("Manufacturer", "Acme"),
                failed("HardwareVersion"),
                ok("SerialNumber", "SN"),
            ]),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let stored: Vec<_> = a
            .params
            .iter()
            .map(|p| (p.path.as_str(), p.value.as_deref()))
            .collect();
        assert_eq!(
            stored,
            [
                ("Device.DeviceInfo.Manufacturer", Some("Acme")),
                ("Device.DeviceInfo.SerialNumber", Some("SN"))
            ]
        );
        assert_eq!(
            a.result["errors"],
            json!(["Device.DeviceInfo.HardwareVersion: 7026 Invalid path"])
        );
        // Whole Get fails only when no path gave anything.
        let none = apply(
            &kind,
            &get(vec![failed("HardwareVersion"), failed("ModelName")]),
        );
        assert_eq!(
            none,
            Err("Device.DeviceInfo.HardwareVersion: 7026 Invalid path; \
                 Device.DeviceInfo.ModelName: 7026 Invalid path"
                .into())
        );
    }

    #[test]
    fn failures_and_async_operations() {
        use msg::operate_resp::operation_result::{CommandFailure, OperationResp};
        let op = |r: OperationResp| msg::Response {
            resp_type: Some(RespType::OperateResp(msg::OperateResp {
                operation_results: vec![msg::operate_resp::OperationResult {
                    executed_command: "Device.Reboot()".into(),
                    operation_resp: Some(r),
                }],
            })),
        };
        let failed = apply(
            &TaskKind::Reboot,
            &op(OperationResp::CmdFailure(CommandFailure {
                err_code: 7022,
                err_msg: "busy".into(),
            })),
        );
        assert_eq!(failed, Err("7022 busy".into()));
        let started = apply(
            &TaskKind::Reboot,
            &op(OperationResp::ReqObjPath(
                "Device.LocalAgent.Request.1.".into(),
            )),
        );
        assert!(started.is_ok_and(|a| a.pending));
    }

    #[test]
    fn successful_object_reads_list_what_the_agent_returned() {
        let result = |path: &str, code: u32, resolved: Vec<(&str, &[&str])>| {
            msg::get_resp::RequestedPathResult {
                requested_path: path.into(),
                err_code: code,
                err_msg: if code == 0 { "" } else { "Invalid path" }.into(),
                resolved_path_results: resolved
                    .into_iter()
                    .map(|(obj, names)| msg::get_resp::ResolvedPathResult {
                        resolved_path: obj.into(),
                        result_params: names
                            .iter()
                            .map(|n| ((*n).to_owned(), "v".to_owned()))
                            .collect(),
                    })
                    .collect(),
            }
        };
        let resp = msg::Response {
            resp_type: Some(RespType::GetResp(msg::GetResp {
                req_path_results: vec![
                    result(
                        "Device.Ethernet.",
                        0,
                        vec![
                            ("Device.Ethernet.", &["InterfaceNumberOfEntries"]),
                            ("Device.Ethernet.Interface.1.", &["Name"]),
                        ],
                    ),
                    result("Device.Foo.", 7026, vec![]),
                    result(
                        "Device.WiFi.SSID.[Enable==true].",
                        0,
                        vec![("Device.WiFi.SSID.1.", &["Enable"])],
                    ),
                ],
            })),
        };
        let a = apply(
            &TaskKind::GetParameterValues {
                names: vec!["Device.Ethernet.".into(), "Device.Foo.".into()],
            },
            &resp,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let reads: Vec<_> = a
            .reads
            .into_iter()
            .map(|(path, mut seen)| {
                seen.sort();
                (path, seen)
            })
            .collect();
        assert_eq!(
            reads,
            [(
                "Device.Ethernet.".to_owned(),
                vec![
                    "Device.Ethernet.".to_owned(),
                    "Device.Ethernet.Interface.1.".to_owned(),
                    "Device.Ethernet.Interface.1.Name".to_owned(),
                    "Device.Ethernet.InterfaceNumberOfEntries".to_owned(),
                ]
            )]
        );
    }

    const TRUST_CTRL: &str = "self::dhonomos-controller";
    const TRUST_UNTRUSTED: &str = "Device.LocalAgent.ControllerTrust.Role.9";

    fn trust_params(pairs: &[(&str, &str)]) -> Vec<ParamUpdate> {
        pairs
            .iter()
            .map(|(path, value)| ParamUpdate {
                path: (*path).to_owned(),
                value: Some((*value).to_owned()),
                ..ParamUpdate::default()
            })
            .collect()
    }

    /// Other Controller at 1, ours at 2 + Agent UntrustedRole / TOFUAllowed.
    fn trust_read(assigned: &str, inherited: &str) -> Vec<ParamUpdate> {
        trust_params(&[
            ("Device.LocalAgent.Controller.1.EndpointID", "proto::other"),
            (
                "Device.LocalAgent.Controller.1.AssignedRole",
                "Device.LocalAgent.ControllerTrust.Role.1",
            ),
            ("Device.LocalAgent.Controller.2.EndpointID", TRUST_CTRL),
            ("Device.LocalAgent.Controller.2.AssignedRole", assigned),
            ("Device.LocalAgent.Controller.2.InheritedRole", inherited),
            (
                "Device.LocalAgent.ControllerTrust.UntrustedRole",
                TRUST_UNTRUSTED,
            ),
            ("Device.LocalAgent.ControllerTrust.TOFUAllowed", "true"),
        ])
    }

    #[test]
    fn trust_state_our_entry_found() {
        let state = trust_state(
            &trust_read(
                "Device.LocalAgent.ControllerTrust.Role.2, Device.LocalAgent.ControllerTrust.Role.3.",
                "",
            ),
            TRUST_CTRL,
        );
        assert_eq!(
            state,
            json!({
                "assigned_role": [
                    "Device.LocalAgent.ControllerTrust.Role.2",
                    "Device.LocalAgent.ControllerTrust.Role.3.",
                ],
                "inherited_role": [],
                "untrusted_role": TRUST_UNTRUSTED,
                "tofu_allowed": true,
                "untrusted": false,
                "known": true,
            })
        );
    }

    #[test]
    fn trust_state_our_entry_not_found() {
        // Entry hidden (7026 -> absent) or no entry for our EID -> unknown, not untrusted.
        let state = trust_state(&trust_read("", ""), "self::someone-else");
        assert_eq!(state["known"], json!(false));
        assert_eq!(state["untrusted"], Value::Null);
        assert_eq!(state["assigned_role"], json!([]));
        assert_eq!(state["untrusted_role"], json!(TRUST_UNTRUSTED));
        let empty = trust_state(&[], TRUST_CTRL);
        assert_eq!(
            empty,
            json!({
                "assigned_role": [],
                "inherited_role": [],
                "untrusted_role": null,
                "tofu_allowed": null,
                "untrusted": null,
                "known": false,
            })
        );
    }

    #[test]
    fn trust_state_untrusted_only() {
        // Trailing `.` on one side -> same role.
        let state = trust_state(
            &trust_read("Device.LocalAgent.ControllerTrust.Role.9.", ""),
            TRUST_CTRL,
        );
        assert_eq!(state["untrusted"], json!(true));
        assert_eq!(state["known"], json!(true));
        // No role at all + UntrustedRole set -> untrusted.
        let none = trust_state(&trust_read("", " "), TRUST_CTRL);
        assert_eq!(none["untrusted"], json!(true));
        assert_eq!(none["assigned_role"], json!([]));
        // No UntrustedRole -> cannot judge.
        let mut params = trust_read(TRUST_UNTRUSTED, "");
        params.retain(|p| !p.path.ends_with("UntrustedRole"));
        assert_eq!(trust_state(&params, TRUST_CTRL)["untrusted"], Value::Null);
    }

    #[test]
    fn trust_state_role_params_hidden() {
        // EndpointID readable, AssignedRole + InheritedRole hidden -> roles unknown.
        let mut params = trust_read("", "");
        params.retain(|p| !p.path.ends_with("AssignedRole") && !p.path.ends_with("InheritedRole"));
        let state = trust_state(&params, TRUST_CTRL);
        assert_eq!(state["known"], json!(true));
        assert_eq!(state["untrusted"], Value::Null);
        assert_eq!(state["assigned_role"], json!([]));
        // Only InheritedRole returned (empty) -> enough to judge.
        let mut params = trust_read("", "");
        params.retain(|p| !p.path.ends_with("Controller.2.AssignedRole"));
        assert_eq!(trust_state(&params, TRUST_CTRL)["untrusted"], json!(true));
    }

    #[test]
    fn trust_attributes_are_strings() {
        let attrs = |assigned: &str, inherited: &str| {
            trust_attributes(
                &trust_state(&trust_read(assigned, inherited), TRUST_CTRL),
                3,
            )
        };
        assert_eq!(
            attrs(TRUST_UNTRUSTED, ""),
            Some(json!({ "usp_trust": "untrusted", "usp_trust_roles": TRUST_UNTRUSTED }))
        );
        // Union, duplicates dropped, assigned first.
        assert_eq!(
            attrs("Device.A,Device.B", "Device.B,Device.C"),
            Some(
                json!({ "usp_trust": "trusted", "usp_trust_roles": "Device.A,Device.B,Device.C" })
            )
        );
        assert_eq!(
            trust_attributes(&trust_state(&[], TRUST_CTRL), 0),
            Some(json!({ "usp_trust": "unknown", "usp_trust_roles": "" }))
        );
    }

    #[test]
    fn trust_attributes_roles_fit_256_bytes_whole_paths() {
        // 2-byte chars -> bytes != chars. Each path 7 + 2x30 + 2 = 69 bytes.
        let many: Vec<String> = (10..42)
            .map(|i| format!("Device.{}{i}", "\u{e9}".repeat(30)))
            .collect();
        let Some(attrs) = trust_attributes(
            &trust_state(&trust_read(&many.join(","), ""), TRUST_CTRL),
            0,
        ) else {
            panic!("no attributes");
        };
        let roles = attrs["usp_trust_roles"].as_str().unwrap_or_default();
        assert!(roles.len() <= 256, "{} bytes", roles.len());
        // 3 whole paths fit (3x69 + 2 = 209), 4th would not.
        assert_eq!(roles, many[..3].join(","));
        assert!(
            attrs
                .as_object()
                .is_some_and(|o| o.values().all(Value::is_string))
        );
        // Single path > 256 bytes -> dropped, not cut.
        let huge = format!("Device.{}", "\u{e9}".repeat(200));
        let one = trust_attributes(&trust_state(&trust_read(&huge, ""), TRUST_CTRL), 0);
        assert_eq!(one.map(|a| a["usp_trust_roles"].clone()), Some(json!("")));
    }

    #[test]
    fn trust_attributes_respect_the_50_key_limit() {
        let state = trust_state(&trust_read(TRUST_UNTRUSTED, ""), TRUST_CTRL);
        let both = trust_attributes(&state, 48);
        assert_eq!(
            both,
            Some(json!({ "usp_trust": "untrusted", "usp_trust_roles": TRUST_UNTRUSTED }))
        );
        // Room for 1 -> only `usp_trust`, stale roles key removed.
        assert_eq!(
            trust_attributes(&state, 49),
            Some(json!({ "usp_trust": "untrusted", "usp_trust_roles": null }))
        );
        assert_eq!(trust_attributes(&state, 50), None);
        assert_eq!(trust_attributes(&state, 70), None);
    }

    #[test]
    fn trust_state_assigned_plus_untrusted() {
        let state = trust_state(
            &trust_read(
                "Device.LocalAgent.ControllerTrust.Role.9,Device.LocalAgent.ControllerTrust.Role.2",
                "",
            ),
            TRUST_CTRL,
        );
        assert_eq!(state["untrusted"], json!(false));
        assert_eq!(
            state["assigned_role"],
            json!([TRUST_UNTRUSTED, "Device.LocalAgent.ControllerTrust.Role.2"])
        );
    }

    #[test]
    fn trust_state_inherited_only() {
        let state = trust_state(
            &trust_read("", "Device.LocalAgent.ControllerTrust.Role.4"),
            TRUST_CTRL,
        );
        assert_eq!(state["untrusted"], json!(false));
        assert_eq!(state["assigned_role"], json!([]));
        assert_eq!(
            state["inherited_role"],
            json!(["Device.LocalAgent.ControllerTrust.Role.4"])
        );
        // TOFUAllowed "0" -> false, junk -> null.
        let mut params = trust_read("", "");
        params
            .iter_mut()
            .filter(|p| p.path.ends_with("TOFUAllowed"))
            .for_each(|p| p.value = Some("0".into()));
        assert_eq!(
            trust_state(&params, TRUST_CTRL)["tofu_allowed"],
            json!(false)
        );
        params
            .iter_mut()
            .filter(|p| p.path.ends_with("TOFUAllowed"))
            .for_each(|p| p.value = Some("maybe".into()));
        assert_eq!(
            trust_state(&params, TRUST_CTRL)["tofu_allowed"],
            Value::Null
        );
    }

    #[test]
    fn trust_state_caps() {
        // Multi-byte chars -> cut on a char boundary, no panic.
        let long = format!("Device.{}", "\u{e9}".repeat(400));
        let many: Vec<String> = (0..100)
            .map(|i| format!("Device.LocalAgent.ControllerTrust.Role.{i}"))
            .collect();
        let mut params = trust_read(&many.join(","), &long);
        params
            .iter_mut()
            .filter(|p| p.path.ends_with("UntrustedRole"))
            .for_each(|p| p.value = Some(long.clone()));
        let state = trust_state(&params, TRUST_CTRL);
        let assigned = state["assigned_role"].as_array().map(Vec::len);
        assert_eq!(assigned, Some(32));
        let inherited = state["inherited_role"][0].as_str().unwrap_or_default();
        assert_eq!(inherited.chars().count(), 256);
        let untrusted = state["untrusted_role"].as_str().unwrap_or_default();
        assert_eq!(untrusted.chars().count(), 256);
        // Lowest instance wins, numeric order ("10" after "2").
        let twice = trust_params(&[
            ("Device.LocalAgent.Controller.10.EndpointID", TRUST_CTRL),
            ("Device.LocalAgent.Controller.10.AssignedRole", "Device.A"),
            ("Device.LocalAgent.Controller.2.EndpointID", TRUST_CTRL),
            ("Device.LocalAgent.Controller.2.AssignedRole", "Device.B"),
        ]);
        assert_eq!(
            trust_state(&twice, TRUST_CTRL)["assigned_role"],
            json!(["Device.B"])
        );
    }

    #[test]
    fn trust_permission_denied_text_for_7006() {
        use msg::operate_resp::operation_result::{CommandFailure, OperationResp};
        use msg::set_resp::updated_object_result::{OperationStatus, operation_status};
        assert_eq!(
            failure_text(7006, "no"),
            "7006 permission denied by the device (check the Controller's role): no"
        );
        assert_eq!(failure_text(7022, "busy"), "7022 busy");
        let op = msg::Response {
            resp_type: Some(RespType::OperateResp(msg::OperateResp {
                operation_results: vec![msg::operate_resp::OperationResult {
                    executed_command: "Device.Reboot()".into(),
                    operation_resp: Some(OperationResp::CmdFailure(CommandFailure {
                        err_code: 7006,
                        err_msg: "Permission denied".into(),
                    })),
                }],
            })),
        };
        assert_eq!(
            apply(&TaskKind::Reboot, &op),
            Err(
                "7006 permission denied by the device (check the Controller's role): Permission denied"
                    .into()
            )
        );
        // Set: top-level code + nested param errors.
        let set = msg::Response {
            resp_type: Some(RespType::SetResp(msg::SetResp {
                updated_obj_results: vec![msg::set_resp::UpdatedObjectResult {
                    requested_path: "Device.WiFi.SSID.1.".into(),
                    oper_status: Some(OperationStatus {
                        oper_status: Some(operation_status::OperStatus::OperFailure(
                            operation_status::OperationFailure {
                                err_code: 7004,
                                err_msg: "failed".into(),
                                updated_inst_failures: vec![
                                    msg::set_resp::UpdatedInstanceFailure {
                                        affected_path: "Device.WiFi.SSID.1.".into(),
                                        param_errs: vec![msg::set_resp::ParameterError {
                                            param: "SSID".into(),
                                            err_code: 7006,
                                            err_msg: "denied".into(),
                                        }],
                                    },
                                ],
                            },
                        )),
                    }),
                }],
            })),
        };
        assert_eq!(
            apply(&TaskKind::SetParameterValues { values: vec![] }, &set),
            Err("7004 failed | Device.WiFi.SSID.1.SSID: 7006 permission denied by the device (check the Controller's role): denied".into())
        );
    }

    fn challenge_params(pairs: &[(&str, &str)]) -> Vec<ParamUpdate> {
        pairs
            .iter()
            .map(|(path, value)| ParamUpdate {
                path: (*path).into(),
                value: Some((*value).into()),
                ..ParamUpdate::default()
            })
            .collect()
    }

    fn challenge_operate(req: ReqType) -> msg::Operate {
        match req {
            ReqType::Operate(o) => o,
            other => panic!("not an Operate: {other:?}"),
        }
    }

    fn challenge_reply(r: msg::operate_resp::operation_result::OperationResp) -> msg::Response {
        msg::Response {
            resp_type: Some(RespType::OperateResp(msg::OperateResp {
                operation_results: vec![msg::operate_resp::OperationResult {
                    executed_command: "Device.LocalAgent.ControllerTrust.RequestChallenge()".into(),
                    operation_resp: Some(r),
                }],
            })),
        }
    }

    #[test]
    fn challenge_reference_path_or_alias() {
        let one = Some("Device.LocalAgent.ControllerTrust.Challenge.1.".to_owned());
        assert_eq!(
            challenge_instance("Device.LocalAgent.ControllerTrust.Challenge.1."),
            Ok(one.clone())
        );
        assert_eq!(
            challenge_instance(" Device.LocalAgent.ControllerTrust.Challenge.1"),
            Ok(one)
        );
        assert_eq!(challenge_instance("pin"), Ok(None));
        assert!(challenge_instance("Device.LocalAgent.ControllerTrust.Challenge.").is_err());
        assert!(challenge_instance("Device.LocalAgent.ControllerTrust.Challenge.x.").is_err());
        assert!(challenge_instance("Device.LocalAgent.Controller.1.").is_err());
        let params = challenge_params(&[
            (
                "Device.LocalAgent.ControllerTrust.Challenge.10.Alias",
                "pin",
            ),
            ("Device.LocalAgent.ControllerTrust.Challenge.9.Alias", "pin"),
            (
                "Device.LocalAgent.ControllerTrust.Challenge.2.Alias",
                "other",
            ),
            (
                "Device.LocalAgent.ControllerTrust.Challenge.3.Description",
                "pin",
            ),
        ]);
        assert_eq!(
            challenge_by_alias(&params, "pin"),
            Ok("Device.LocalAgent.ControllerTrust.Challenge.9.".into())
        );
        assert_eq!(
            challenge_by_alias(&params, "nope"),
            Err("challenge nope not found on the device".into())
        );
        // Alias = request_challenge payload -> to_request only takes a resolved path.
        let alias = TaskKind::RequestChallenge {
            challenge: "pin".into(),
            expiration_seconds: None,
        };
        assert!(to_request(&alias, "k").is_err());
    }

    #[test]
    fn challenge_operates_carry_only_their_inputs() {
        let kind = TaskKind::RequestChallenge {
            challenge: "Device.LocalAgent.ControllerTrust.Challenge.2.".into(),
            expiration_seconds: Some(120),
        };
        let o = challenge_operate(to_request(&kind, "t").unwrap_or_else(|e| panic!("{e}")));
        assert_eq!(
            o.command,
            "Device.LocalAgent.ControllerTrust.RequestChallenge()"
        );
        assert_eq!((o.command_key.as_str(), o.send_resp), ("t", true));
        assert_eq!(
            o.input_args,
            [
                (
                    "ChallengeRef".to_owned(),
                    "Device.LocalAgent.ControllerTrust.Challenge.2.".to_owned()
                ),
                ("RequestExpiration".to_owned(), "120".to_owned()),
            ]
            .into()
        );
        let o = challenge_operate(request_challenge(
            "Device.LocalAgent.ControllerTrust.Challenge.2.",
            None,
            "t",
        ));
        assert_eq!(o.input_args.len(), 1);
        let o = challenge_operate(challenge_response("c1", "4711", "t"));
        assert_eq!(
            o.command,
            "Device.LocalAgent.ControllerTrust.ChallengeResponse()"
        );
        assert_eq!(
            o.input_args,
            [
                ("ChallengeID".to_owned(), "c1".to_owned()),
                ("Value".to_owned(), "4711".to_owned())
            ]
            .into()
        );
        assert!(o.send_resp);
        let o = challenge_operate(add_my_certificate(
            "Device.LocalAgent.Controller.3.",
            "PEM",
            "t",
        ));
        assert_eq!(
            o.command,
            "Device.LocalAgent.Controller.3.AddMyCertificate()"
        );
        assert_eq!(
            o.input_args,
            [("Certificate".to_owned(), "PEM".to_owned())].into()
        );
        assert!(o.send_resp);
        for kind in [
            TaskKind::ChallengeResponse {
                challenge_id: "c1".into(),
                value: "4711".into(),
                add_my_certificate: true,
            },
            TaskKind::AddMyCertificate,
        ] {
            assert!(to_request(&kind, "t").is_err());
        }
    }

    #[test]
    fn challenge_controller_entry_by_endpoint_id() {
        let params = challenge_params(&[
            ("Device.LocalAgent.Controller.10.EndpointID", "proto::ctrl"),
            ("Device.LocalAgent.Controller.4.EndpointID", "proto::ctrl"),
            ("Device.LocalAgent.Controller.1.EndpointID", "proto::other"),
            ("Device.LocalAgent.Controller.2.Alias", "proto::ctrl"),
        ]);
        assert_eq!(
            controller_entry(&params, "proto::ctrl"),
            Some("Device.LocalAgent.Controller.4.".into())
        );
        assert_eq!(controller_entry(&params, "proto::none"), None);
    }

    #[test]
    fn challenge_result_maps_and_caps_outputs() {
        use msg::operate_resp::operation_result::{CommandFailure, OperationResp, OutputArgs};
        let kind = TaskKind::RequestChallenge {
            challenge: "Device.LocalAgent.ControllerTrust.Challenge.1.".into(),
            expiration_seconds: None,
        };
        let long = "x".repeat(5000);
        let out = |pairs: &[(&str, &str)]| {
            OperationResp::ReqOutputArgs(OutputArgs {
                output_args: pairs
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            })
        };
        let Ok(ok) = apply(
            &kind,
            &challenge_reply(out(&[
                ("ChallengeID", "c1"),
                ("Instruction", &long),
                ("InstructionType", "text/plain"),
                ("ValueType", "text/plain"),
            ])),
        ) else {
            panic!()
        };
        assert!(!ok.pending);
        assert_eq!(ok.result["challenge_id"], "c1");
        assert_eq!(ok.result["instruction"].as_str().map(str::len), Some(1024));
        assert_eq!(ok.result["instruction_type"], "text/plain");
        assert_eq!(ok.result["value_type"], "text/plain");
        assert_eq!(
            ok.result["challenge"],
            "Device.LocalAgent.ControllerTrust.Challenge.1."
        );
        // Multi-byte chars -> cap counts chars, never splits one.
        let wide = "\u{00e9}".repeat(2000);
        let Ok(r) = challenge_result(&[("ChallengeID".to_owned(), wide)].into(), "c") else {
            panic!()
        };
        assert_eq!(
            r["challenge_id"].as_str().map(|s| s.chars().count()),
            Some(1024)
        );
        assert_eq!(
            apply(&kind, &challenge_reply(out(&[("Instruction", "x")]))),
            Err("the device returned no ChallengeID".into())
        );
        let denied = challenge_reply(OperationResp::CmdFailure(CommandFailure {
            err_code: 7006,
            err_msg: "no".into(),
        }));
        assert_eq!(
            apply(&kind, &denied),
            Err("7006 permission denied by the device (check the Controller's role): no".into())
        );
        let started = challenge_reply(OperationResp::ReqObjPath(
            "Device.LocalAgent.Request.1.".into(),
        ));
        assert!(apply(&kind, &started).is_ok_and(|a| a.pending));
    }

    #[test]
    fn challenge_step_answers() {
        use msg::operate_resp::operation_result::{CommandFailure, OperationResp, OutputArgs};
        assert_eq!(
            operate_answer(&challenge_reply(OperationResp::ReqOutputArgs(
                OutputArgs::default()
            ))),
            Ok(OperateAnswer::Done)
        );
        assert_eq!(
            operate_answer(&challenge_reply(OperationResp::ReqObjPath(
                "Device.LocalAgent.Request.2.".into()
            ))),
            Ok(OperateAnswer::Pending(
                "Device.LocalAgent.Request.2.".into()
            ))
        );
        assert_eq!(
            operate_answer(&challenge_reply(OperationResp::CmdFailure(
                CommandFailure {
                    err_code: 7004,
                    err_msg: "wrong value".into(),
                }
            ))),
            Err("7004 wrong value".into())
        );
        assert!(operate_answer(&msg::Response::default()).is_err());
        let empty = msg::Response {
            resp_type: Some(RespType::OperateResp(msg::OperateResp::default())),
        };
        assert!(operate_answer(&empty).is_err());
    }

    #[test]
    fn challenge_response_results() {
        let trust = json!({ "assigned_role": ["Device.LocalAgent.ControllerTrust.Role.1."] });
        assert_eq!(
            challenge_response_result(
                Some(Ok("Device.LocalAgent.Controller.1.".into())),
                Some(&trust)
            ),
            json!({
                "accepted": true,
                "certificate_added": true,
                "assigned_role": ["Device.LocalAgent.ControllerTrust.Role.1."],
            })
        );
        assert_eq!(
            challenge_response_result(None, None),
            json!({ "accepted": true, "certificate_added": false, "assigned_role": null })
        );
        let failed = challenge_response_result(Some(Err("y".repeat(3000))), Some(&trust));
        assert_eq!(failed["accepted"], true);
        assert_eq!(failed["certificate_added"], false);
        assert_eq!(
            failed["certificate_error"].as_str().map(str::len),
            Some(1024)
        );
        assert_eq!(
            async_trust_result(
                &TaskKind::AddMyCertificate,
                "Device.LocalAgent.Controller.2."
            ),
            add_my_certificate_result("Device.LocalAgent.Controller.2.")
        );
        let response = TaskKind::ChallengeResponse {
            challenge_id: "c1".into(),
            value: "4711".into(),
            add_my_certificate: true,
        };
        assert_eq!(
            async_trust_result(&response, "Device.LocalAgent.ControllerTrust."),
            challenge_response_result(None, None)
        );
        assert_eq!(
            add_my_certificate_result("Device.LocalAgent.Controller.2."),
            json!({ "certificate_added": true, "controller": "Device.LocalAgent.Controller.2." })
        );
    }
}
