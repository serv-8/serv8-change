// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface for Serv8:Change (`DESIGN.md` section 4).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use serv8::change::contracts::{events, ChangeState, ChangeType, HealthVerdict, RiskLevel};

use crate::store;

/// Shared handler state.
#[derive(Clone)]
pub struct AppState {
    /// The capped pool, owned by the shell.
    pub pool: PgPool,
    /// The ShellConfig, needed for token verification.
    pub shell_config: Arc<sentin8::shell::ShellConfig>,
    /// Workload registry for the certificate-first path.
    pub workload_registry: sentin8::auth::workload_registry::WorkloadMap,
    /// The Shield policy engine.
    pub policy: Arc<sentin8::shield::PolicyEngine>,
    /// The shared policy admin surface.
    pub admin: sentin8::shield::admin::SharedAdminState,
    /// Where Serv8:CMDB listens, for target-CI validation.
    pub cmdb_url: String,
    /// A short-timeout client for the composition checks.
    pub http: reqwest::Client,
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.admin
    }
}

/// Standard database error mapping - never leaks SQL internals.
pub(crate) fn err_db<E: std::fmt::Display>(e: E) -> (StatusCode, String) {
    // The cause is logged, not discarded: a swallowed error turned every
    // storage failure into an opaque 500 and made the defect invisible in the
    // service log. The response body stays generic; the operator keeps the
    // reason.
    tracing::error!(error = %e, "database error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "database error".to_string(),
    )
}

/// Liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<serde_json::Value> {
    // Report the build identity so captain's VERSION column is
    // populated and an operator can verify WHICH binary runs
    // (sentin8-build-info README §2). `id()` is version+git-hash;
    // `build_hash()` is the raw hash captain collapses against.
    Json(serde_json::json!({
        "status": "ok",
        "service": "serv8:change",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

/// A change as the API exposes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeView {
    /// The change.
    pub id: Uuid,
    /// `standard`, `normal` or `emergency`.
    pub change_type: String,
    /// Where it is.
    pub state: String,
    /// Its summary.
    pub title: String,
    /// The assessed risk.
    pub risk_level: Option<String>,
    /// The service it concerns.
    pub item_id: Option<Uuid>,
    /// Whether its stored blast radius is stale.
    pub radius_stale: bool,
    /// The CMDB revision its radius was computed against.
    pub radius_revision: Option<i64>,
}

/// The body for submitting a change.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateChangeBody {
    /// `standard`, `normal` or `emergency`.
    pub change_type: String,
    /// A summary.
    pub title: String,
    /// How it will be done.
    pub implementation_plan: Option<String>,
    /// How it will be undone.
    pub rollback_plan: Option<String>,
    /// The service it concerns.
    pub item_id: Option<Uuid>,
    /// The CIs it targets.
    #[serde(default)]
    pub target_cis: Vec<Uuid>,
}

/// Submit a change. It enters `submitted`, ready for assessment.
#[utoipa::path(post, path = "/v1/changes", tag = "changes",
    request_body = CreateChangeBody,
    responses(
        (status = 201, description = "Submitted"),
        (status = 400, description = "Unknown change type"),
    ),
    security(("serv8:change:change:create" = [])))]
pub async fn create_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateChangeBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:change:create"),
    )
    .await?;

    if !matches!(
        req.change_type.as_str(),
        "standard" | "normal" | "emergency"
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            "change_type must be standard, normal or emergency".to_string(),
        ));
    }

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO change.changes
             (env_id, change_type, state, title, implementation_plan, rollback_plan,
              item_id, target_cis, requested_by)
           VALUES ($1, $2, 'submitted', $3, $4, $5, $6, $7, $8) RETURNING id"#,
    )
    .bind(env_id)
    .bind(&req.change_type)
    .bind(&req.title)
    .bind(&req.implementation_plan)
    .bind(&req.rollback_plan)
    .bind(req.item_id)
    .bind(serde_json::json!(req.target_cis))
    .bind(&a.claims.sub)
    .fetch_one(&mut *conn)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "change_id": id,
        "change_type": req.change_type,
        "target_cis": req.target_cis,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *conn,
        env_id,
        "serv8-change",
        events::CHANGE_SUBMITTED,
        &payload,
    )
    .await
    .map_err(err_db)?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// List changes.
#[utoipa::path(get, path = "/v1/changes", tag = "changes",
    responses((status = 200, description = "Changes")),
    security(("serv8:change:change:read" = [])))]
pub async fn list_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ChangeView>>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:change:read"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;

    let rows = sqlx::query_as::<_, (Uuid, String, String, String, Option<String>, Option<Uuid>)>(
        r#"SELECT id, change_type, state, title, risk_level, item_id
           FROM change.changes WHERE env_id = $1 ORDER BY created_at DESC"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;

    let mut out = Vec::with_capacity(rows.len());
    for (id, change_type, state, title, risk_level, item_id) in rows {
        let radius = sqlx::query_as::<_, (bool, i64)>(
            "SELECT stale, cmdb_revision FROM change.blast_radius WHERE env_id = $1 AND change_id = $2",
        )
        .bind(env_id)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(err_db)?;
        out.push(ChangeView {
            id,
            change_type,
            state,
            title,
            risk_level,
            item_id,
            radius_stale: radius.map(|(s, _)| s).unwrap_or(false),
            radius_revision: radius.map(|(_, r)| r),
        });
    }
    conn.commit().await.map_err(err_db)?;
    Ok(Json(out))
}

/// The body for recording an assessment.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AssessBody {
    /// `low`, `medium` or `high`.
    pub risk_level: String,
    /// The written risk brief.
    pub risk_brief: Option<String>,
    /// The CMDB revision the radius was computed against.
    pub cmdb_revision: i64,
    /// The affected CIs.
    #[serde(default)]
    pub affected_cis: Vec<Uuid>,
    /// Whether the walk was capped.
    #[serde(default)]
    pub truncated: bool,
    /// Whether every path reached a real endpoint.
    #[serde(default = "default_true")]
    pub is_complete: bool,
    /// Whether a path crossed a breakout.
    #[serde(default)]
    pub is_split: bool,
    /// How far the walk reached.
    #[serde(default)]
    pub max_depth: u8,
}

fn default_true() -> bool {
    true
}

/// Record the assessment and its blast radius.
#[utoipa::path(post, path = "/v1/changes/{id}/assess", tag = "changes",
    request_body = AssessBody,
    params(("id" = Uuid, Path, description = "Change id")),
    responses(
        (status = 200, description = "Assessed"),
        (status = 409, description = "The change is not awaiting assessment"),
    ),
    security(("serv8:change:change:assess" = [])))]
pub async fn assess_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(change_id): Path<Uuid>,
    Json(req): Json<AssessBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:change:assess"),
    )
    .await?;

    if !matches!(req.risk_level.as_str(), "low" | "medium" | "high") {
        return Err((
            StatusCode::BAD_REQUEST,
            "risk_level must be low, medium or high".to_string(),
        ));
    }

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let row = sqlx::query_as::<_, (String, String)>(
        "SELECT change_type, state FROM change.changes WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(change_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;

    let Some((change_type, current)) = row else {
        return Err((StatusCode::NOT_FOUND, "no such change".to_string()));
    };
    if current != "submitted" {
        return Err((
            StatusCode::CONFLICT,
            format!("a change in state '{current}' is not awaiting assessment"),
        ));
    }

    sqlx::query(
        r#"UPDATE change.changes
           SET state = 'assessed', risk_level = $3, risk_brief = $4, updated_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(change_id)
    .bind(&req.risk_level)
    .bind(&req.risk_brief)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    sqlx::query(
        r#"INSERT INTO change.blast_radius
             (env_id, change_id, cmdb_revision, affected_cis, max_depth,
              truncated, is_complete, is_split)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           ON CONFLICT (env_id, change_id) DO UPDATE
             SET cmdb_revision = EXCLUDED.cmdb_revision,
                 affected_cis = EXCLUDED.affected_cis,
                 max_depth = EXCLUDED.max_depth,
                 truncated = EXCLUDED.truncated,
                 is_complete = EXCLUDED.is_complete,
                 is_split = EXCLUDED.is_split,
                 stale = false,
                 computed_at = now()"#,
    )
    .bind(env_id)
    .bind(change_id)
    .bind(req.cmdb_revision)
    .bind(serde_json::json!(req.affected_cis))
    .bind(i16::from(req.max_depth))
    .bind(req.truncated)
    .bind(req.is_complete)
    .bind(req.is_split)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({
        "risk_level": req.risk_level,
        "change_type": change_type,
        "auto_approvable": crate::domain::may_auto_approve(
            parse_type(&change_type),
            parse_risk(&req.risk_level).unwrap_or(RiskLevel::High),
        ),
    })))
}

/// Approve a change.
///
/// A standard change assessed low risk is approved by the narrow automatic path
/// and records the revision its radius rested on. Every other change requires a
/// recorded human decision through the approval apply endpoint.
#[utoipa::path(post, path = "/v1/changes/{id}/auto-approve", tag = "changes",
    params(("id" = Uuid, Path, description = "Change id")),
    responses(
        (status = 200, description = "Approved by the narrow automatic path"),
        (status = 409, description = "This change needs a human decision"),
        (status = 422, description = "The blast radius is stale"),
    ),
    security(("serv8:change:change:assess" = [])))]
pub async fn auto_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(change_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:change:assess"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let row = sqlx::query_as::<_, (String, String, Option<String>)>(
        "SELECT change_type, state, risk_level FROM change.changes WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(change_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;

    let Some((change_type, current, risk)) = row else {
        return Err((StatusCode::NOT_FOUND, "no such change".to_string()));
    };

    let ctype = parse_type(&change_type);
    let risk_level = risk.as_deref().and_then(parse_risk);
    if !crate::domain::may_transition_typed(
        ctype,
        risk_level,
        parse_state(&current),
        ChangeState::Approved,
    ) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "a {change_type} change assessed {} cannot be approved without a human decision",
                risk.unwrap_or_else(|| "unassessed".to_string())
            ),
        ));
    }

    let radius = sqlx::query_as::<_, (bool, i64)>(
        "SELECT stale, cmdb_revision FROM change.blast_radius WHERE env_id = $1 AND change_id = $2",
    )
    .bind(env_id)
    .bind(change_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;

    let Some((stale, revision)) = radius else {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "the change has no blast radius; assess it first".to_string(),
        ));
    };
    if !crate::domain::radius_supports_approval(stale) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "the blast radius is stale; re-assess the change".to_string(),
        ));
    }

    sqlx::query(
        r#"INSERT INTO change.change_approvals
             (env_id, change_id, decision, decider_kind, blast_radius_revision)
           VALUES ($1, $2, 'approved', 'agent_auto', $3)"#,
    )
    .bind(env_id)
    .bind(change_id)
    .bind(revision)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    sqlx::query(
        "UPDATE change.changes SET state = 'approved', approved_at = now(), updated_at = now() WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(change_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "change_id": change_id,
        "decider_kind": "agent_auto",
        "blast_radius_revision": revision,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-change",
        events::CHANGE_APPROVED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok(Json(
        serde_json::json!({ "approved": true, "revision": revision }),
    ))
}

/// The body for the workflow's approval callback.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ApplyApprovalBody {
    /// Whether the CAB approved.
    pub approved: bool,
}

/// Apply a recorded human approval.
#[utoipa::path(post, path = "/v1/internal/approvals/{id}/apply", tag = "internal",
    request_body = ApplyApprovalBody,
    params(("id" = Uuid, Path, description = "Change id")),
    responses(
        (status = 200, description = "Recorded"),
        (status = 409, description = "The change is not awaiting a decision"),
        (status = 422, description = "The blast radius is stale"),
    ),
    security(("serv8:change:internal:execute" = [])))]
pub async fn apply_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(change_id): Path<Uuid>,
    Json(req): Json<ApplyApprovalBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:internal:execute"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let row = sqlx::query_as::<_, (String, String)>(
        "SELECT change_type, state FROM change.changes WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(change_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;

    let Some((_change_type, current)) = row else {
        return Err((StatusCode::NOT_FOUND, "no such change".to_string()));
    };
    if !matches!(current.as_str(), "assessed" | "cab_review") {
        return Err((
            StatusCode::CONFLICT,
            format!("a change in state '{current}' is not awaiting a decision"),
        ));
    }

    // A normal or emergency approval on a stale radius routes back to
    // assessment instead of approving on a graph that no longer holds.
    if req.approved {
        let stale: Option<bool> = sqlx::query_scalar(
            "SELECT stale FROM change.blast_radius WHERE env_id = $1 AND change_id = $2",
        )
        .bind(env_id)
        .bind(change_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(err_db)?;
        if matches!(stale, Some(true)) {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                "the blast radius is stale; re-assess the change before approval".to_string(),
            ));
        }
    }

    let decision = if req.approved { "approved" } else { "rejected" };
    sqlx::query(
        r#"INSERT INTO change.change_approvals
             (env_id, change_id, decision, decider_kind, decided_by, evidence_ref)
           VALUES ($1, $2, $3, 'human', $4, 'cab-decision')"#,
    )
    .bind(env_id)
    .bind(change_id)
    .bind(decision)
    .bind(&a.claims.sub)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    let new_state = if req.approved { "approved" } else { "rejected" };
    sqlx::query(
        r#"UPDATE change.changes
           SET state = $3, updated_at = now(),
               approved_at = CASE WHEN $3 = 'approved' THEN now() ELSE approved_at END
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(change_id)
    .bind(new_state)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    if req.approved {
        let payload = serde_json::json!({
            "change_id": change_id,
            "decider_kind": "human",
            "decided_by": a.claims.sub,
        });
        sentin8::bus::outbox::insert_outbox_row(
            &mut *tx,
            env_id,
            "serv8-change",
            events::CHANGE_APPROVED,
            &payload,
        )
        .await
        .map_err(err_db)?;
    }
    tx.commit().await.map_err(err_db)?;

    Ok(Json(serde_json::json!({ "state": new_state })))
}

// ---------------------------------------------------------------------------
// Release and deployment
// ---------------------------------------------------------------------------

/// The body for creating a release.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateReleaseBody {
    /// The version, unique per environment.
    pub version: String,
    /// The release notes.
    pub notes: Option<String>,
}

/// Create a release.
#[utoipa::path(post, path = "/v1/releases", tag = "release",
    request_body = CreateReleaseBody,
    responses((status = 201, description = "Created")),
    security(("serv8:change:release:write" = [])))]
pub async fn create_release(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateReleaseBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:release:write"),
    )
    .await?;

        // A transaction is REQUIRED: `set_tenant_context` sets the RLS context with
    // `set_config(..., true)` - transaction-local - so on an autocommit pooled
    // connection the context evaporates before the first statement and every
    // write violates row-level security.
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut conn, env_id, &a)
        .await
        .map_err(err_db)?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO change.releases (env_id, version, notes) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(env_id)
    .bind(&req.version)
    .bind(&req.notes)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            format!("release version '{}' already exists", req.version),
        ),
        other => err_db(other),
    })?;

    conn.commit().await.map_err(err_db)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// The body for recording a deployment.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateDeploymentBody {
    /// The release being delivered.
    pub release_id: Uuid,
    /// The approved change that authorises it.
    pub change_id: Uuid,
    /// The pipeline's own reference.
    pub pipeline_ref: String,
}

/// Record a deployment.
///
/// A deployment without an approved change is refused outright. The refuse is a
/// hard one, not a warning: a deployment the organisation did not approve is
/// exactly the unauthorised change the CMDB drift report is meant to surface.
#[utoipa::path(post, path = "/v1/deployments", tag = "release",
    request_body = CreateDeploymentBody,
    responses(
        (status = 201, description = "Deploying"),
        (status = 409, description = "No approved change, or a duplicate callback"),
    ),
    security(("serv8:change:deployment:create" = [])))]
pub async fn create_deployment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateDeploymentBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:deployment:create"),
    )
    .await?;

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let change_state: Option<String> =
        sqlx::query_scalar("SELECT state FROM change.changes WHERE env_id = $1 AND id = $2")
            .bind(env_id)
            .bind(req.change_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?;

    match change_state.as_deref() {
        Some("approved") | Some("scheduled") | Some("implementing") => {}
        Some(other) => {
            return Err((
                StatusCode::CONFLICT,
                format!("the change is '{other}'; a deployment requires an approved change"),
            ))
        }
        None => {
            return Err((StatusCode::NOT_FOUND, "no such change".to_string()));
        }
    }

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO change.deployments (env_id, release_id, change_id, pipeline_ref)
           VALUES ($1, $2, $3, $4) RETURNING id"#,
    )
    .bind(env_id)
    .bind(req.release_id)
    .bind(req.change_id)
    .bind(&req.pipeline_ref)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db) if db.is_unique_violation() => (
            StatusCode::CONFLICT,
            "this pipeline callback was already recorded".to_string(),
        ),
        other => err_db(other),
    })?;

    sqlx::query(
        "UPDATE change.changes SET state = 'implementing', updated_at = now() WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(req.change_id)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "deployment_id": id,
        "release_id": req.release_id,
        "change_id": req.change_id,
    });
    sentin8::bus::outbox::insert_outbox_row(
        &mut *tx,
        env_id,
        "serv8-change",
        events::RELEASE_DEPLOYED,
        &payload,
    )
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok((StatusCode::CREATED, Json(serde_json::json!({ "id": id }))))
}

/// One health check result.
#[derive(Debug, Deserialize, ToSchema)]
pub struct HealthCheckSpec {
    /// The check's name.
    pub name: String,
    /// `pass`, `fail` or `unknown`.
    pub verdict: String,
    /// Supporting detail.
    pub detail: Option<String>,
}

/// The body for recording health verification.
#[derive(Debug, Deserialize, ToSchema)]
pub struct HealthBody {
    /// One entry per declared check.
    pub checks: Vec<HealthCheckSpec>,
}

/// Record post-deployment verification.
///
/// A change cannot reach `completed` without at least one passing check, and an
/// unknown verdict leaves the deployment visibly open rather than passing by
/// omission. A failed check rolls the change back and emits the event the ticket
/// service consumes to raise an incident.
#[utoipa::path(post, path = "/v1/deployments/{id}/health", tag = "release",
    request_body = HealthBody,
    params(("id" = Uuid, Path, description = "Deployment id")),
    responses(
        (status = 200, description = "Recorded"),
        (status = 202, description = "Verdict incomplete: the deployment stays open"),
    ),
    security(("serv8:change:deployment:verify" = [])))]
pub async fn record_health(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(deployment_id): Path<Uuid>,
    Json(req): Json<HealthBody>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:deployment:verify"),
    )
    .await?;

    let verdicts: Vec<HealthVerdict> = req
        .checks
        .iter()
        .map(|c| match c.verdict.as_str() {
            "pass" => HealthVerdict::Pass,
            "fail" => HealthVerdict::Fail,
            _ => HealthVerdict::Unknown,
        })
        .collect();

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    store::set_tenant_context(&mut tx, env_id, &a)
        .await
        .map_err(err_db)?;

    let change_id: Option<Uuid> = sqlx::query_scalar(
        "SELECT change_id FROM change.deployments WHERE env_id = $1 AND id = $2",
    )
    .bind(env_id)
    .bind(deployment_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    let Some(change_id) = change_id else {
        return Err((StatusCode::NOT_FOUND, "no such deployment".to_string()));
    };

    for c in &req.checks {
        sqlx::query(
            r#"INSERT INTO change.health_checks (env_id, deployment_id, check_name, verdict, detail)
               VALUES ($1, $2, $3, $4, $5)"#,
        )
        .bind(env_id)
        .bind(deployment_id)
        .bind(&c.name)
        .bind(&c.verdict)
        .bind(&c.detail)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }

    let Some(passed) = crate::domain::next_deployment_state(&verdicts) else {
        // An incomplete verdict leaves the deployment verifying. It does not pass
        // by omission, and a human is expected to finish the check.
        tx.commit().await.map_err(err_db)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "deployment_state": "verifying",
                "reason": "verification incomplete; the deployment stays open",
            })),
        ));
    };

    let (deployment_state, change_state, event) = if passed {
        ("completed", "completed", events::CHANGE_COMPLETED)
    } else {
        ("rolled_back", "rolled_back", events::CHANGE_ROLLED_BACK)
    };

    sqlx::query(
        r#"UPDATE change.deployments SET state = $3, finished_at = now()
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(deployment_id)
    .bind(deployment_state)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    sqlx::query(
        r#"UPDATE change.changes
           SET state = $3, updated_at = now(),
               completed_at = CASE WHEN $3 = 'completed' THEN now() ELSE completed_at END
           WHERE env_id = $1 AND id = $2"#,
    )
    .bind(env_id)
    .bind(change_id)
    .bind(change_state)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;

    let payload = serde_json::json!({
        "change_id": change_id,
        "deployment_id": deployment_id,
        "verdicts": verdicts.iter().map(|v| format!("{v:?}").to_lowercase()).collect::<Vec<_>>(),
    });
    sentin8::bus::outbox::insert_outbox_row(&mut *tx, env_id, "serv8-change", event, &payload)
        .await
        .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "deployment_state": deployment_state,
            "change_state": change_state,
        })),
    ))
}

fn parse_type(raw: &str) -> ChangeType {
    match raw {
        "standard" => ChangeType::Standard,
        "emergency" => ChangeType::Emergency,
        _ => ChangeType::Normal,
    }
}

fn parse_risk(raw: &str) -> Option<RiskLevel> {
    match raw {
        "low" => Some(RiskLevel::Low),
        "medium" => Some(RiskLevel::Medium),
        "high" => Some(RiskLevel::High),
        _ => None,
    }
}

fn parse_state(raw: &str) -> ChangeState {
    use ChangeState::*;
    match raw {
        "draft" => Draft,
        "submitted" => Submitted,
        "assessed" => Assessed,
        "cab_review" => CabReview,
        "approved" => Approved,
        "rejected" => Rejected,
        "scheduled" => Scheduled,
        "implementing" => Implementing,
        "verifying" => Verifying,
        "completed" => Completed,
        "rolled_back" => RolledBack,
        // An unknown state is treated as `draft`, which can only move forward.
        _ => Draft,
    }
}
