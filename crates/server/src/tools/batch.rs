//! Batch execution engine: sequential step dispatch, variable piping,
//! rich filtering, aggregation, fan-out (`for_each`), and conditional `when`
//! (`T-10.3`, `T-15.5`, `AUD-15`, `AUD-16`).

use serde_json::{Value, json};

use mcp_studio_core::queue::ToolFailure;

use super::ToolRuntime;

impl ToolRuntime {
    /// Execute multiple MCP tool steps sequentially inside a single request (`T-10.3`, `T-15.5`).
    ///
    /// Supports inter-step variable piping (`$step.<id>.<field_path>`, `$prev.<field_path>`,
    /// and `${step.<id>.<field_path>}` string templates) as well as per-step `filter` and
    /// `project` field projections to minimize context token consumption.
    pub(super) fn handle_batch_exec(
        &self,
        workspace_id: &str,
        agent_id: &str,
        session_id: Option<&str>,
        args: &Value,
        call_id: &str,
    ) -> Result<Value, ToolFailure> {
        const MAX_BATCH_STEPS: usize = 16;
        const MAX_BATCH_FANOUT: usize = 64;
        let steps = args
            .get("steps")
            .and_then(|v| v.as_array())
            .ok_or_else(|| ToolFailure::new("invalid_params", "steps array is required"))?;
        if steps.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                "steps array must contain at least one tool step",
            ));
        }
        if steps.len() > MAX_BATCH_STEPS {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("batch.exec supports at most {MAX_BATCH_STEPS} steps per request"),
            ));
        }
        let return_only_final = args
            .get("return_only_final")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let stop_on_error = args
            .get("stop_on_error")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let default_ticket_id = args.get("ticket_id").and_then(|v| v.as_str());
        let top_project = parse_projection_paths(args.get("project"))?;
        let top_aggregate = args.get("aggregate");

        let mut step_outputs: std::collections::HashMap<String, Value> =
            std::collections::HashMap::new();
        let mut results: Vec<Value> = Vec::with_capacity(steps.len());
        let mut last_result = Value::Null;
        let mut all_ok = true;

        for (idx, step) in steps.iter().enumerate() {
            let Some(step_obj) = step.as_object() else {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("step {idx} must be an object with 'name' and optional 'arguments'"),
                ));
            };
            let step_id_opt = step_obj
                .get("id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let step_tool = step_obj
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolFailure::new("invalid_params", format!("step {idx} missing 'name'"))
                })?;
            if step_tool == "batch.exec" {
                return Err(ToolFailure::new(
                    "invalid_params",
                    "nested batch.exec is not allowed",
                ));
            }
            if matches!(step_tool, "web.fetch" | "web.crawl") {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!(
                        "step {idx} tool '{step_tool}' cannot be invoked inside batch.exec; call it directly via group.web"
                    ),
                ));
            }
            if step_tool.starts_with(super::groups::GROUP_PREFIX) {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!(
                        "step {idx} tool '{step_tool}' cannot invoke a group.* facade inside batch.exec; use canonical tool names"
                    ),
                ));
            }
            if !self.is_tool_allowed(workspace_id, step_tool) {
                return Err(ToolFailure::new(
                    "tool_denied",
                    format!("step {idx} tool '{step_tool}' is not allowed by workspace policy"),
                ));
            }

            if let Some(when_spec) = step_obj.get("when")
                && !eval_batch_when(when_spec, &step_outputs, &last_result, idx)?
            {
                let skip_val = json!({ "skipped": true });
                step_outputs.insert(idx.to_string(), skip_val.clone());
                if let Some(ref sid) = step_id_opt {
                    step_outputs.insert(sid.clone(), skip_val.clone());
                }
                last_result = skip_val.clone();
                if !return_only_final {
                    let mut entry = json!({
                        "step": idx,
                        "name": step_tool,
                        "ok": true,
                        "skipped": true,
                        "result": skip_val,
                    });
                    if let Some(ref sid) = step_id_opt
                        && let Some(obj) = entry.as_object_mut()
                    {
                        obj.insert("id".to_string(), json!(sid));
                    }
                    results.push(entry);
                }
                continue;
            }

            let raw_step_args = step_obj
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let step_project = parse_projection_paths(step_obj.get("project"))?;
            let step_filter = step_obj.get("filter");
            let step_aggregate = step_obj.get("aggregate");

            if let Some(for_each_spec) = step_obj.get("for_each") {
                let items = resolve_batch_for_each_items(
                    for_each_spec,
                    &step_outputs,
                    &last_result,
                    idx,
                    MAX_BATCH_FANOUT,
                )?;
                let item_alias = step_obj
                    .get("as")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("item");

                let mut fanout_items: Vec<Value> = Vec::with_capacity(items.len());
                let mut step_had_error = false;
                for (item_idx, item_val) in items.iter().enumerate() {
                    let loop_ctx = BatchLoopCtx {
                        alias: item_alias,
                        item: item_val,
                        index: item_idx,
                    };
                    let mut iter_args = interpolate_batch_value_with_loop(
                        &raw_step_args,
                        &step_outputs,
                        &last_result,
                        Some(&loop_ctx),
                        idx,
                    )?;
                    if let Some(tid) = default_ticket_id
                        && let Some(obj) = iter_args.as_object_mut()
                        && !obj.contains_key("ticket_id")
                    {
                        obj.insert("ticket_id".to_string(), json!(tid));
                    }

                    let iter_call_id = format!("{call_id}_s{idx}_i{item_idx}");
                    match self.dispatch_args(
                        workspace_id,
                        step_tool,
                        agent_id,
                        session_id,
                        &iter_args,
                        &iter_call_id,
                    ) {
                        Ok(mut val) => {
                            if let Some(filter_spec) = step_filter {
                                val = apply_batch_filter(val, filter_spec, idx)?;
                            }
                            if let Some(ref paths) = step_project {
                                val = apply_batch_projection(&val, paths);
                            }
                            fanout_items.push(val);
                        }
                        Err(e) => {
                            all_ok = false;
                            step_had_error = true;
                            if stop_on_error {
                                return Err(ToolFailure::new(
                                    &e.code,
                                    format!(
                                        "batch step {idx} ('{step_tool}') item {item_idx} failed: {}",
                                        e.message
                                    ),
                                ));
                            }
                            fanout_items.push(json!({ "error": e.code, "message": e.message }));
                        }
                    }
                }

                let mut combined = Value::Array(fanout_items);
                if let Some(agg_spec) = step_aggregate {
                    combined = apply_batch_aggregate(combined, agg_spec, idx)?;
                }

                step_outputs.insert(idx.to_string(), combined.clone());
                if let Some(ref sid) = step_id_opt {
                    step_outputs.insert(sid.clone(), combined.clone());
                }
                last_result = combined.clone();
                if !return_only_final {
                    let mut entry = json!({
                        "step": idx,
                        "name": step_tool,
                        "ok": !step_had_error,
                        "fanout_count": items.len(),
                        "result": combined,
                    });
                    if let Some(ref sid) = step_id_opt
                        && let Some(obj) = entry.as_object_mut()
                    {
                        obj.insert("id".to_string(), json!(sid));
                    }
                    results.push(entry);
                }
                continue;
            }

            let mut step_args =
                interpolate_batch_value(&raw_step_args, &step_outputs, &last_result, idx)?;
            if let Some(tid) = default_ticket_id
                && let Some(obj) = step_args.as_object_mut()
                && !obj.contains_key("ticket_id")
            {
                obj.insert("ticket_id".to_string(), json!(tid));
            }

            let step_call_id = format!("{call_id}_s{idx}");
            match self.dispatch_args(
                workspace_id,
                step_tool,
                agent_id,
                session_id,
                &step_args,
                &step_call_id,
            ) {
                Ok(mut val) => {
                    if let Some(filter_spec) = step_filter {
                        val = apply_batch_filter(val, filter_spec, idx)?;
                    }
                    if let Some(ref paths) = step_project {
                        val = apply_batch_projection(&val, paths);
                    }
                    if let Some(agg_spec) = step_aggregate {
                        val = apply_batch_aggregate(val, agg_spec, idx)?;
                    }
                    step_outputs.insert(idx.to_string(), val.clone());
                    if let Some(ref sid) = step_id_opt {
                        step_outputs.insert(sid.clone(), val.clone());
                    }
                    last_result = val.clone();
                    if !return_only_final {
                        let mut entry = json!({
                            "step": idx,
                            "name": step_tool,
                            "ok": true,
                            "result": val,
                        });
                        if let Some(ref sid) = step_id_opt
                            && let Some(obj) = entry.as_object_mut()
                        {
                            obj.insert("id".to_string(), json!(sid));
                        }
                        results.push(entry);
                    }
                }
                Err(e) => {
                    all_ok = false;
                    if stop_on_error {
                        return Err(ToolFailure::new(
                            &e.code,
                            format!("batch step {idx} ('{step_tool}') failed: {}", e.message),
                        ));
                    }
                    let err_val = json!({ "error": e.code, "message": e.message });
                    step_outputs.insert(idx.to_string(), err_val.clone());
                    if let Some(ref sid) = step_id_opt {
                        step_outputs.insert(sid.clone(), err_val.clone());
                    }
                    last_result = err_val;
                    if !return_only_final {
                        let mut entry = json!({
                            "step": idx,
                            "name": step_tool,
                            "ok": false,
                            "error": e.code,
                            "message": e.message,
                        });
                        if let Some(ref sid) = step_id_opt
                            && let Some(obj) = entry.as_object_mut()
                        {
                            obj.insert("id".to_string(), json!(sid));
                        }
                        results.push(entry);
                    }
                }
            }
        }

        if let Some(ref paths) = top_project {
            last_result = apply_batch_projection(&last_result, paths);
        }
        if let Some(agg_spec) = top_aggregate {
            last_result = apply_batch_aggregate(last_result, agg_spec, steps.len())?;
        }

        let executed = steps.len();
        if return_only_final {
            Ok(json!({
                "ok": all_ok,
                "steps_executed": executed,
                "result": last_result,
            }))
        } else {
            Ok(json!({
                "ok": all_ok,
                "steps_executed": executed,
                "results": results,
                "result": last_result,
            }))
        }
    }
}

// ---------------------------------------------------------------------------
// Batch output piping, rich filtering, aggregation, fan-out & conditions
// (`T-15.5`, `AUD-15`, `AUD-16`)
// ---------------------------------------------------------------------------

enum BatchPathSeg {
    Key(String),
    Index(usize),
    Each,
}

struct BatchLoopCtx<'a> {
    alias: &'a str,
    item: &'a Value,
    index: usize,
}

fn parse_batch_path(raw: &str) -> Result<Vec<BatchPathSeg>, String> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() {
            return Err(format!("empty segment in path '{raw}'"));
        }
        let mut rest = part;
        if let Some(br_idx) = rest.find('[') {
            let key = &rest[..br_idx];
            if !key.is_empty() {
                segs.push(BatchPathSeg::Key(key.to_string()));
            }
            rest = &rest[br_idx..];
            while !rest.is_empty() {
                if !rest.starts_with('[') {
                    return Err(format!("invalid bracket syntax in path '{raw}'"));
                }
                let Some(close_idx) = rest.find(']') else {
                    return Err(format!("unclosed '[' in path '{raw}'"));
                };
                let inner = rest[1..close_idx].trim();
                if inner.is_empty() {
                    segs.push(BatchPathSeg::Each);
                } else {
                    let idx: usize = inner
                        .parse()
                        .map_err(|_| format!("invalid array index '[{inner}]' in path '{raw}'"))?;
                    segs.push(BatchPathSeg::Index(idx));
                }
                rest = &rest[close_idx + 1..];
            }
        } else {
            segs.push(BatchPathSeg::Key(part.to_string()));
        }
    }
    Ok(segs)
}

fn extract_batch_path_opt(root: &Value, subpath: &str) -> Result<Option<Value>, String> {
    let segs = parse_batch_path(subpath)?;
    let mut cur = root;
    for seg in &segs {
        match seg {
            BatchPathSeg::Key(k) => {
                let Some(next) = cur.get(k.as_str()) else {
                    return Ok(None);
                };
                cur = next;
            }
            BatchPathSeg::Index(i) => {
                let Some(next) = cur.as_array().and_then(|a| a.get(*i)) else {
                    return Ok(None);
                };
                cur = next;
            }
            BatchPathSeg::Each => {
                return Err("wildcard '[]' is not valid in scalar path lookup".to_string());
            }
        }
    }
    Ok(Some(cur.clone()))
}

fn resolve_batch_ref_with_loop(
    expr: &str,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    loop_ctx: Option<&BatchLoopCtx<'_>>,
    step_idx: usize,
    allow_missing: bool,
) -> Result<Option<Value>, ToolFailure> {
    let index_val;
    let (root_val, subpath) = if let Some(ctx) = loop_ctx
        && (expr == "index"
            || expr == ctx.alias
            || expr.starts_with(&format!("{}.", ctx.alias))
            || expr.starts_with(&format!("{}[", ctx.alias)))
    {
        if expr == "index" {
            index_val = json!(ctx.index);
            (&index_val, "")
        } else {
            let tail = &expr[ctx.alias.len()..];
            (ctx.item, tail.strip_prefix('.').unwrap_or(tail))
        }
    } else if let Some(rest) = expr.strip_prefix("prev") {
        if step_idx == 0 {
            return Err(ToolFailure::new(
                "invalid_params",
                "step 0 cannot reference '$prev'",
            ));
        }
        let sub = rest.strip_prefix('.').unwrap_or(rest);
        (prev_result, sub)
    } else if let Some(rest) = expr.strip_prefix("step.") {
        let (id_part, sub) = match rest.find(['.', '[']) {
            Some(pos) => {
                let id = &rest[..pos];
                let tail = &rest[pos..];
                (id, tail.strip_prefix('.').unwrap_or(tail))
            }
            None => (rest, ""),
        };
        if id_part.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} has empty step reference '${expr}'"),
            ));
        }
        let target = step_outputs.get(id_part).ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} references unknown or future step '{id_part}'"),
            )
        })?;
        (target, sub)
    } else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("invalid batch reference '${expr}'"),
        ));
    };

    let segs = parse_batch_path(subpath).map_err(|e| {
        ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} invalid reference '${expr}': {e}"),
        )
    })?;
    let mut cur = root_val;
    for seg in &segs {
        match seg {
            BatchPathSeg::Key(k) => match cur.get(k.as_str()) {
                Some(next) => cur = next,
                None if allow_missing => return Ok(None),
                None => {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} reference '${expr}': missing field '{k}'"),
                    ));
                }
            },
            BatchPathSeg::Index(i) => match cur.as_array().and_then(|a| a.get(*i)) {
                Some(next) => cur = next,
                None if allow_missing => return Ok(None),
                None => {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} reference '${expr}': index [{i}] out of bounds"),
                    ));
                }
            },
            BatchPathSeg::Each => {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!(
                        "step {step_idx} reference '${expr}': wildcard '[]' is only valid in 'project', not '$step' argument references"
                    ),
                ));
            }
        }
    }
    Ok(Some(cur.clone()))
}

fn resolve_batch_ref(
    expr: &str,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, false)?.ok_or_else(
        || {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} reference '${expr}' resolved to nothing"),
            )
        },
    )
}

fn is_batch_ref_expr(expr: &str, loop_ctx: Option<&BatchLoopCtx<'_>>) -> bool {
    if expr == "prev"
        || expr.starts_with("prev.")
        || expr.starts_with("prev[")
        || expr.starts_with("step.")
    {
        return true;
    }
    if let Some(ctx) = loop_ctx {
        return expr == "index"
            || expr == ctx.alias
            || expr.starts_with(&format!("{}.", ctx.alias))
            || expr.starts_with(&format!("{}[", ctx.alias));
    }
    false
}

fn value_to_inline_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn interpolate_batch_value(
    val: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    interpolate_batch_value_with_loop(val, step_outputs, prev_result, None, step_idx)
}

fn interpolate_batch_value_with_loop(
    val: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    loop_ctx: Option<&BatchLoopCtx<'_>>,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    match val {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    interpolate_batch_value_with_loop(
                        v,
                        step_outputs,
                        prev_result,
                        loop_ctx,
                        step_idx,
                    )?,
                );
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(interpolate_batch_value_with_loop(
                    item,
                    step_outputs,
                    prev_result,
                    loop_ctx,
                    step_idx,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(expr) = trimmed.strip_prefix('$')
                && is_batch_ref_expr(expr, loop_ctx)
            {
                return resolve_batch_ref_with_loop(
                    expr,
                    step_outputs,
                    prev_result,
                    loop_ctx,
                    step_idx,
                    false,
                )?
                .ok_or_else(|| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} reference '${expr}' resolved to nothing"),
                    )
                });
            }
            if !s.contains("${") {
                return Ok(Value::String(s.clone()));
            }
            let mut rendered = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${") {
                rendered.push_str(&rest[..start]);
                let after = &rest[start + 2..];
                let Some(end) = after.find('}') else {
                    return Err(ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} has unclosed '${{' template in '{s}'"),
                    ));
                };
                let expr = after[..end].trim();
                if is_batch_ref_expr(expr, loop_ctx) {
                    let resolved = resolve_batch_ref_with_loop(
                        expr,
                        step_outputs,
                        prev_result,
                        loop_ctx,
                        step_idx,
                        false,
                    )?
                    .ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("step {step_idx} reference '${expr}' resolved to nothing"),
                        )
                    })?;
                    rendered.push_str(&value_to_inline_string(&resolved));
                } else {
                    rendered.push_str("${");
                    rendered.push_str(&after[..end]);
                    rendered.push('}');
                }
                rest = &after[end + 1..];
            }
            rendered.push_str(rest);
            Ok(Value::String(rendered))
        }
        other => Ok(other.clone()),
    }
}

fn resolve_batch_for_each_items(
    spec: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
    max_fanout: usize,
) -> Result<Vec<Value>, ToolFailure> {
    let resolved = match spec {
        Value::Array(arr) => Value::Array(arr.clone()),
        Value::String(s) => {
            let trimmed = s.trim();
            let Some(expr) = trimmed.strip_prefix('$') else {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!(
                        "step {step_idx} for_each string must be a '$step.<id>.<path>' or '$prev' reference"
                    ),
                ));
            };
            resolve_batch_ref(expr, step_outputs, prev_result, step_idx)?
        }
        _ => {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} for_each must be an array or '$step'/'$prev' reference"),
            ));
        }
    };
    let Some(items) = resolved.as_array() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} for_each target did not resolve to an array"),
        ));
    };
    if items.len() > max_fanout {
        return Err(ToolFailure::new(
            "invalid_params",
            format!(
                "step {step_idx} for_each exceeds maximum fan-out of {max_fanout} items (got {})",
                items.len()
            ),
        ));
    }
    Ok(items.clone())
}

pub(super) fn compile_capture_where_predicates(
    raw: Option<&Value>,
) -> Result<Vec<(String, CompiledBatchPred)>, ToolFailure> {
    let Some(v) = raw else {
        return Ok(Vec::new());
    };
    let Some(map) = v.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            "'where' must be an object mapping capture names to match predicates",
        ));
    };
    let mut out = Vec::with_capacity(map.len());
    for (k, spec) in map {
        let clean = k.trim().trim_start_matches('@');
        if clean.is_empty() {
            return Err(ToolFailure::new(
                "invalid_params",
                "where capture key cannot be empty",
            ));
        }
        let pred = compile_batch_predicate(spec, &format!("symbol.transform where['{clean}']"))?;
        out.push((clean.to_string(), pred));
    }
    Ok(out)
}

pub(super) fn eval_capture_where(
    preds: &[(String, CompiledBatchPred)],
    captures: &std::collections::BTreeMap<String, String>,
) -> bool {
    preds.iter().all(|(key, pred)| {
        let val = captures.get(key).map(|s| Value::String(s.clone()));
        eval_compiled_pred(pred, val.as_ref())
    })
}

fn parse_projection_paths(raw: Option<&Value>) -> Result<Option<Vec<String>>, ToolFailure> {
    let Some(v) = raw else {
        return Ok(None);
    };
    let arr = v.as_array().ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            "project must be an array of field path strings",
        )
    })?;
    let mut paths = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolFailure::new(
                    "invalid_params",
                    "project entries must be non-empty field path strings",
                )
            })?;
        parse_batch_path(s).map_err(|e| ToolFailure::new("invalid_params", e))?;
        paths.push(s.to_string());
    }
    Ok(Some(paths))
}

pub(super) enum CompiledBatchPred {
    Equals(Value),
    Operators(Vec<BatchOpClause>),
}

pub(super) enum BatchOpClause {
    Eq(Value),
    Ne(Value),
    Contains(Value),
    Regex(regex::Regex),
    In(Vec<Value>),
    Gt(Value),
    Gte(Value),
    Lt(Value),
    Lte(Value),
    Exists(bool),
}

const BATCH_PRED_OP_KEYS: &[&str] = &[
    "eq", "ne", "contains", "regex", "in", "gt", "gte", "lt", "lte", "exists",
];

fn compile_batch_predicate(spec: &Value, context: &str) -> Result<CompiledBatchPred, ToolFailure> {
    if let Some(map) = spec.as_object()
        && !map.is_empty()
        && map.keys().all(|k| BATCH_PRED_OP_KEYS.contains(&k.as_str()))
    {
        let mut clauses = Vec::with_capacity(map.len());
        for (op, arg) in map {
            match op.as_str() {
                "eq" => clauses.push(BatchOpClause::Eq(arg.clone())),
                "ne" => clauses.push(BatchOpClause::Ne(arg.clone())),
                "contains" => clauses.push(BatchOpClause::Contains(arg.clone())),
                "regex" => {
                    let pat = arg.as_str().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("{context}: 'regex' operator requires a string pattern"),
                        )
                    })?;
                    let re = regex::RegexBuilder::new(pat)
                        .size_limit(256 * 1024)
                        .build()
                        .map_err(|e| {
                            ToolFailure::new(
                                "invalid_params",
                                format!("{context}: invalid regex '{pat}': {e}"),
                            )
                        })?;
                    clauses.push(BatchOpClause::Regex(re));
                }
                "in" => {
                    let list = arg.as_array().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("{context}: 'in' operator requires an array"),
                        )
                    })?;
                    clauses.push(BatchOpClause::In(list.clone()));
                }
                "gt" => clauses.push(BatchOpClause::Gt(arg.clone())),
                "gte" => clauses.push(BatchOpClause::Gte(arg.clone())),
                "lt" => clauses.push(BatchOpClause::Lt(arg.clone())),
                "lte" => clauses.push(BatchOpClause::Lte(arg.clone())),
                "exists" => {
                    let flag = arg.as_bool().ok_or_else(|| {
                        ToolFailure::new(
                            "invalid_params",
                            format!("{context}: 'exists' operator requires a boolean"),
                        )
                    })?;
                    clauses.push(BatchOpClause::Exists(flag));
                }
                _ => {}
            }
        }
        return Ok(CompiledBatchPred::Operators(clauses));
    }
    Ok(CompiledBatchPred::Equals(spec.clone()))
}

fn compare_json_scalars(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    if let (Some(na), Some(nb)) = (a.as_f64(), b.as_f64()) {
        return na.partial_cmp(&nb);
    }
    if let (Some(sa), Some(sb)) = (a.as_str(), b.as_str()) {
        return Some(sa.cmp(sb));
    }
    if let (Some(ba), Some(bb)) = (a.as_bool(), b.as_bool()) {
        return Some(ba.cmp(&bb));
    }
    None
}

fn eval_compiled_pred(pred: &CompiledBatchPred, actual: Option<&Value>) -> bool {
    match pred {
        CompiledBatchPred::Equals(expected) => actual.is_some_and(|v| v == expected),
        CompiledBatchPred::Operators(clauses) => clauses.iter().all(|clause| match clause {
            BatchOpClause::Exists(want) => {
                let present = actual.is_some_and(|v| !v.is_null());
                present == *want
            }
            BatchOpClause::Eq(expected) => actual.is_some_and(|v| v == expected),
            BatchOpClause::Ne(expected) => actual.is_none_or(|v| v != expected),
            BatchOpClause::Contains(needle) => match actual {
                Some(Value::String(text)) => needle.as_str().is_some_and(|sub| text.contains(sub)),
                Some(Value::Array(arr)) => arr.iter().any(|el| el == needle),
                _ => false,
            },
            BatchOpClause::Regex(re) => actual
                .and_then(|v| v.as_str())
                .is_some_and(|text| re.is_match(text)),
            BatchOpClause::In(list) => actual.is_some_and(|v| list.iter().any(|item| item == v)),
            BatchOpClause::Gt(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| ord == std::cmp::Ordering::Greater),
            BatchOpClause::Gte(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| {
                    matches!(ord, std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
                }),
            BatchOpClause::Lt(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| ord == std::cmp::Ordering::Less),
            BatchOpClause::Lte(bound) => actual
                .and_then(|v| compare_json_scalars(v, bound))
                .is_some_and(|ord| {
                    matches!(ord, std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
                }),
        }),
    }
}

fn is_json_truthy(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(m)) => !m.is_empty(),
    }
}

fn eval_batch_when(
    when_spec: &Value,
    step_outputs: &std::collections::HashMap<String, Value>,
    prev_result: &Value,
    step_idx: usize,
) -> Result<bool, ToolFailure> {
    let Some(obj) = when_spec.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} 'when' condition must be an object"),
        ));
    };
    if let Some(all_arr) = obj.get("all").and_then(|v| v.as_array()) {
        for sub in all_arr {
            if !eval_batch_when(sub, step_outputs, prev_result, step_idx)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }
    if let Some(any_arr) = obj.get("any").and_then(|v| v.as_array()) {
        for sub in any_arr {
            if eval_batch_when(sub, step_outputs, prev_result, step_idx)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if let Some(not_sub) = obj.get("not") {
        return Ok(!eval_batch_when(
            not_sub,
            step_outputs,
            prev_result,
            step_idx,
        )?);
    }

    // Shorthand: { "exists": "$step.scan.symbol" } or { "truthy": "$step.scan.found" }
    if obj.len() == 1
        && let Some(ref_str) = obj.get("exists").and_then(|v| v.as_str())
    {
        let expr = ref_str.trim().strip_prefix('$').ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} when.exists string must start with '$'"),
            )
        })?;
        let resolved =
            resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, true)?;
        return Ok(resolved.is_some_and(|v| !v.is_null()));
    }
    if obj.len() == 1
        && let Some(ref_str) = obj.get("truthy").and_then(|v| v.as_str())
    {
        let expr = ref_str.trim().strip_prefix('$').ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} when.truthy string must start with '$'"),
            )
        })?;
        let resolved =
            resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, true)?;
        return Ok(is_json_truthy(resolved.as_ref()));
    }

    let ref_raw = obj.get("ref").and_then(|v| v.as_str()).ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} 'when' requires 'ref' (e.g. '$step.<id>.<path>') or combinator ('all'/'any'/'not')"),
        )
    })?;
    let expr = ref_raw.trim().strip_prefix('$').ok_or_else(|| {
        ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} when.ref must start with '$step.' or '$prev'"),
        )
    })?;
    let resolved =
        resolve_batch_ref_with_loop(expr, step_outputs, prev_result, None, step_idx, true)?;

    if let Some(truthy_want) = obj.get("truthy").and_then(|v| v.as_bool()) {
        return Ok(is_json_truthy(resolved.as_ref()) == truthy_want);
    }

    let mut op_map = serde_json::Map::new();
    for (k, v) in obj {
        if k == "ref" || k == "truthy" {
            continue;
        }
        if !BATCH_PRED_OP_KEYS.contains(&k.as_str()) {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} unsupported 'when' operator '{k}'"),
            ));
        }
        op_map.insert(k.clone(), v.clone());
    }
    if op_map.is_empty() {
        return Ok(is_json_truthy(resolved.as_ref()));
    }
    let pred = compile_batch_predicate(&Value::Object(op_map), &format!("step {step_idx} when"))?;
    Ok(eval_compiled_pred(&pred, resolved.as_ref()))
}

fn apply_batch_filter(
    val: Value,
    filter_spec: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    let Some(fobj) = filter_spec.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} filter must be an object"),
        ));
    };
    let field_opt = fobj
        .get("field")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let where_map = fobj.get("where").and_then(|v| v.as_object());
    let limit_opt = fobj
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    let mut compiled_conds: Vec<(String, CompiledBatchPred)> = Vec::new();
    if let Some(conds) = where_map {
        compiled_conds.reserve(conds.len());
        for (path, expected) in conds {
            parse_batch_path(path).map_err(|e| {
                ToolFailure::new(
                    "invalid_params",
                    format!("step {step_idx} invalid filter path '{path}': {e}"),
                )
            })?;
            let pred = compile_batch_predicate(
                expected,
                &format!("step {step_idx} filter.where['{path}']"),
            )?;
            compiled_conds.push((path.clone(), pred));
        }
    }

    let filter_slice = |items: &[Value]| -> Result<Vec<Value>, ToolFailure> {
        let mut matched: Vec<Value> = Vec::new();
        for item in items {
            let mut ok = true;
            for (path, pred) in &compiled_conds {
                let actual = extract_batch_path_opt(item, path).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} filter path '{path}': {e}"),
                    )
                })?;
                if !eval_compiled_pred(pred, actual.as_ref()) {
                    ok = false;
                    break;
                }
            }
            if ok {
                matched.push(item.clone());
                if let Some(lim) = limit_opt
                    && matched.len() >= lim
                {
                    break;
                }
            }
        }
        Ok(matched)
    };

    if let Some(field) = field_opt {
        let mut out = val;
        let Some(obj) = out.as_object_mut() else {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} filter field '{field}' requires an object result"),
            ));
        };
        let Some(arr) = obj.get(field).and_then(|v| v.as_array()) else {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} filter field '{field}' is not an array"),
            ));
        };
        let filtered = filter_slice(arr)?;
        let new_len = filtered.len();
        obj.insert(field.to_string(), Value::Array(filtered));
        if obj.contains_key("total") {
            obj.insert("total".to_string(), json!(new_len));
        }
        Ok(out)
    } else if let Some(arr) = val.as_array() {
        Ok(Value::Array(filter_slice(arr)?))
    } else {
        Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} filter requires 'field' when result is not an array"),
        ))
    }
}

fn apply_batch_aggregate(
    val: Value,
    agg_spec: &Value,
    step_idx: usize,
) -> Result<Value, ToolFailure> {
    let Some(aobj) = agg_spec.as_object() else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} aggregate must be an object"),
        ));
    };
    let field_opt = aobj
        .get("field")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit_opt = aobj
        .get("limit")
        .and_then(|v| v.as_u64())
        .map(|n| n as usize);

    let (op, by_opt) = if let Some(op_str) = aobj.get("op").and_then(|v| v.as_str()) {
        let by = aobj
            .get("by")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        (op_str.trim().to_string(), by)
    } else if aobj.get("count").and_then(|v| v.as_bool()) == Some(true) {
        ("count".to_string(), None)
    } else if let Some(by) = aobj.get("group_by").and_then(|v| v.as_str()) {
        ("group_by".to_string(), Some(by.trim().to_string()))
    } else if let Some(by) = aobj.get("distinct").and_then(|v| v.as_str()) {
        ("distinct".to_string(), Some(by.trim().to_string()))
    } else if let Some(by) = aobj.get("sort_by").and_then(|v| v.as_str()) {
        ("sort_by".to_string(), Some(by.trim().to_string()))
    } else if let Some(by) = aobj.get("pluck").and_then(|v| v.as_str()) {
        ("pluck".to_string(), Some(by.trim().to_string()))
    } else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!(
                "step {step_idx} aggregate requires 'op' ('count' | 'group_by' | 'distinct' | 'sort_by' | 'pluck')"
            ),
        ));
    };

    let target_items: Vec<Value> = if let Some(field) = field_opt {
        let extracted = extract_batch_path_opt(&val, field).map_err(|e| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} aggregate field '{field}': {e}"),
            )
        })?;
        let Some(arr) = extracted.as_ref().and_then(|v| v.as_array()) else {
            return Err(ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} aggregate field '{field}' is not an array"),
            ));
        };
        arr.clone()
    } else if let Some(arr) = val.as_array() {
        arr.clone()
    } else {
        return Err(ToolFailure::new(
            "invalid_params",
            format!("step {step_idx} aggregate requires 'field' when result is not an array"),
        ));
    };

    let require_by = || -> Result<&str, ToolFailure> {
        by_opt.as_deref().filter(|s| !s.is_empty()).ok_or_else(|| {
            ToolFailure::new(
                "invalid_params",
                format!("step {step_idx} aggregate op '{op}' requires non-empty 'by' field path"),
            )
        })
    };

    match op.as_str() {
        "count" => Ok(json!({ "count": target_items.len() })),
        "group_by" => {
            let by = require_by()?;
            let mode = aobj.get("mode").and_then(|v| v.as_str()).unwrap_or("count");
            if mode != "count" && mode != "items" {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("step {step_idx} group_by mode must be 'count' or 'items'"),
                ));
            }
            let mut grouped: std::collections::BTreeMap<String, Vec<Value>> =
                std::collections::BTreeMap::new();
            for item in &target_items {
                let extracted = extract_batch_path_opt(item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} group_by path '{by}': {e}"),
                    )
                })?;
                let key = match extracted {
                    None | Some(Value::Null) => "null".to_string(),
                    Some(Value::String(s)) => s,
                    Some(other) => value_to_inline_string(&other),
                };
                grouped.entry(key).or_default().push(item.clone());
            }
            let total_groups = grouped.len();
            let mut groups_map = serde_json::Map::new();
            for (k, items) in grouped.into_iter().take(limit_opt.unwrap_or(usize::MAX)) {
                if mode == "items" {
                    groups_map.insert(k, Value::Array(items));
                } else {
                    groups_map.insert(k, json!(items.len()));
                }
            }
            Ok(json!({
                "groups": Value::Object(groups_map),
                "total_groups": total_groups,
                "total_items": target_items.len(),
            }))
        }
        "distinct" => {
            let by = require_by()?;
            let mut unique: Vec<Value> = Vec::new();
            for item in &target_items {
                let extracted = extract_batch_path_opt(item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} distinct path '{by}': {e}"),
                    )
                })?;
                let Some(v) = extracted.filter(|v| !v.is_null()) else {
                    continue;
                };
                if !unique.iter().any(|existing| existing == &v) {
                    unique.push(v);
                    if let Some(lim) = limit_opt
                        && unique.len() >= lim
                    {
                        break;
                    }
                }
            }
            let count = unique.len();
            Ok(json!({
                "values": Value::Array(unique),
                "count": count,
            }))
        }
        "sort_by" => {
            let by = require_by()?;
            let order = aobj.get("order").and_then(|v| v.as_str()).unwrap_or("asc");
            if order != "asc" && order != "desc" {
                return Err(ToolFailure::new(
                    "invalid_params",
                    format!("step {step_idx} sort_by order must be 'asc' or 'desc'"),
                ));
            }
            let mut keyed: Vec<(Option<Value>, Value)> = Vec::with_capacity(target_items.len());
            for item in target_items {
                let k = extract_batch_path_opt(&item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} sort_by path '{by}': {e}"),
                    )
                })?;
                keyed.push((k, item));
            }
            keyed.sort_by(|(ka, _), (kb, _)| {
                let ord = match (ka, kb) {
                    (None, None) | (Some(Value::Null), Some(Value::Null)) => {
                        std::cmp::Ordering::Equal
                    }
                    (None | Some(Value::Null), _) => std::cmp::Ordering::Greater,
                    (_, None | Some(Value::Null)) => std::cmp::Ordering::Less,
                    (Some(a), Some(b)) => compare_json_scalars(a, b).unwrap_or_else(|| {
                        value_to_inline_string(a).cmp(&value_to_inline_string(b))
                    }),
                };
                if order == "desc" { ord.reverse() } else { ord }
            });
            let mut sorted: Vec<Value> = keyed.into_iter().map(|(_, item)| item).collect();
            if let Some(lim) = limit_opt {
                sorted.truncate(lim);
            }
            if let Some(field) = field_opt
                && !field.contains('.')
                && !field.contains('[')
            {
                let mut out = val;
                if let Some(obj) = out.as_object_mut() {
                    let new_len = sorted.len();
                    obj.insert(field.to_string(), Value::Array(sorted));
                    if obj.contains_key("total") {
                        obj.insert("total".to_string(), json!(new_len));
                    }
                    return Ok(out);
                }
            }
            Ok(Value::Array(sorted))
        }
        "pluck" => {
            let by = require_by()?;
            let mut plucked: Vec<Value> = Vec::with_capacity(target_items.len());
            for item in &target_items {
                let extracted = extract_batch_path_opt(item, by).map_err(|e| {
                    ToolFailure::new(
                        "invalid_params",
                        format!("step {step_idx} pluck path '{by}': {e}"),
                    )
                })?;
                plucked.push(extracted.unwrap_or(Value::Null));
                if let Some(lim) = limit_opt
                    && plucked.len() >= lim
                {
                    break;
                }
            }
            Ok(Value::Array(plucked))
        }
        other => Err(ToolFailure::new(
            "invalid_params",
            format!(
                "step {step_idx} unsupported aggregate op '{other}' (expected count, group_by, distinct, sort_by, or pluck)"
            ),
        )),
    }
}

fn apply_batch_projection(val: &Value, paths: &[String]) -> Value {
    if let Some(arr) = val.as_array() {
        let projected_items: Vec<Value> = arr
            .iter()
            .map(|item| apply_batch_projection(item, paths))
            .collect();
        return Value::Array(projected_items);
    }
    let mut dst = Value::Object(serde_json::Map::new());
    for raw in paths {
        if let Ok(segs) = parse_batch_path(raw)
            && !segs.is_empty()
        {
            project_into(val, &mut dst, &segs);
        }
    }
    dst
}

fn project_into(src: &Value, dst: &mut Value, segs: &[BatchPathSeg]) {
    if segs.is_empty() {
        *dst = src.clone();
        return;
    }
    match &segs[0] {
        BatchPathSeg::Key(k) => {
            let Some(src_child) = src.get(k.as_str()) else {
                return;
            };
            if !dst.is_object() {
                *dst = Value::Object(serde_json::Map::new());
            }
            if let Some(map) = dst.as_object_mut() {
                let entry = map.entry(k.clone()).or_insert(Value::Null);
                project_into(src_child, entry, &segs[1..]);
            }
        }
        BatchPathSeg::Index(idx) => {
            let Some(src_arr) = src.as_array() else {
                return;
            };
            let Some(src_item) = src_arr.get(*idx) else {
                return;
            };
            if !dst.is_array() {
                *dst = Value::Array(Vec::new());
            }
            if let Some(dst_arr) = dst.as_array_mut() {
                while dst_arr.len() <= *idx {
                    dst_arr.push(Value::Null);
                }
                project_into(src_item, &mut dst_arr[*idx], &segs[1..]);
            }
        }
        BatchPathSeg::Each => {
            let Some(src_arr) = src.as_array() else {
                return;
            };
            if !dst.is_array() {
                *dst = Value::Array(vec![Value::Null; src_arr.len()]);
            }
            if let Some(dst_arr) = dst.as_array_mut() {
                while dst_arr.len() < src_arr.len() {
                    dst_arr.push(Value::Null);
                }
                for (i, src_item) in src_arr.iter().enumerate() {
                    project_into(src_item, &mut dst_arr[i], &segs[1..]);
                }
            }
        }
    }
}
