// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
// SPDX-License-Identifier: Apache-2.0

//! Form-time validation for change submission.
//!
//! The same refusals the submission path performs, exposed as a projection so a
//! submitter sees what will be refused before the change is filed. See
//! `DESIGN.md` section 4 (the form-time plane).
//!
//! # A change with no rollback plan is a bet
//!
//! The plans are required for every change type, including a standard change. A
//! standard change is one whose plan is known in advance, which is exactly why it
//! must be written down: the point of the classification is that the plan was
//! agreed once and can be checked against. An empty rollback field on a standard
//! change means the field was skipped, not that the plan is obvious.
//!
//! # A target CI that does not exist is a change against nothing
//!
//! The targets are checked against the CMDB at composition time, by asking the
//! CMDB rather than by reading its tables. A change whose target has been retired
//! while the form was open is refused at submit, and the projection is what makes
//! that visible before the submitter has written the plan.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::handlers::AppState;

/// One problem a change composition has.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeProblem {
    /// The field at fault.
    pub field: String,
    /// What is wrong.
    pub problem: String,
}

/// The body for a change composition check.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ChangeCompositionBody {
    /// `standard`, `normal` or `emergency`.
    pub change_type: String,
    /// A summary.
    pub title: String,
    /// How it will be done.
    pub implementation_plan: Option<String>,
    /// How it will be undone.
    pub rollback_plan: Option<String>,
    /// The CIs it targets.
    #[serde(default)]
    pub target_cis: Vec<Uuid>,
    /// The window it would run in, as a start and an end.
    pub window: Option<WindowSpec>,
}

/// A proposed change window.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct WindowSpec {
    /// When it opens, RFC 3339.
    pub begins_at: String,
    /// When it closes, RFC 3339.
    pub ends_at: String,
}

/// The projection a submitter reads.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeProjection {
    /// The problems found. Empty when the change may be submitted.
    pub problems: Vec<ChangeProblem>,
    /// Whether the change may be submitted.
    pub acceptable: bool,
    /// How long the window is, in minutes, when one is proposed.
    pub window_minutes: Option<i64>,
}

/// The change types the service admits.
pub const CHANGE_TYPES: &[&str] = &["standard", "normal", "emergency"];

/// The shortest window worth opening.
///
/// A window shorter than a quarter of an hour cannot hold a deployment, a
/// verification and a rollback decision, and a change scheduled into one is a
/// change that will run past its own end.
pub const MINIMUM_WINDOW_MINUTES: i64 = 15;

/// Check a change composition before it is submitted.
#[utoipa::path(post, path = "/v1/validate/change", tag = "validation",
    request_body = ChangeCompositionBody,
    responses((status = 200, description = "The projection", body = ChangeProjection)),
    security(("serv8:change:change:read" = [])))]
pub async fn validate_change(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ChangeCompositionBody>,
) -> Result<Json<ChangeProjection>, (StatusCode, String)> {
    let a =
        crate::auth::verify_cert_or_token(&state.workload_registry, &state.shell_config, &headers)
            .await?;
    let _env_id = crate::auth::require_request_env(&headers, &a)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("serv8:change:change:read"),
    )
    .await?;

    let mut problems = composition_problems(&body);

    // Each target is confirmed with the CMDB, which owns the estate. Reading the
    // CMDB's tables would weld the two schemas together, and a change service that
    // cannot answer without the CMDB's schema reachable is a change service that
    // fails whenever the CMDB is redeployed.
    for (index, ci) in body.target_cis.iter().enumerate() {
        match confirm_target(&state, &headers, *ci).await {
            Ok(true) => {}
            Ok(false) => problems.push(ChangeProblem {
                field: format!("target_cis[{index}]"),
                problem: format!("{ci} is not a live configuration item"),
            }),
            Err(reason) => problems.push(ChangeProblem {
                field: format!("target_cis[{index}]"),
                problem: reason,
            }),
        }
    }

    Ok(Json(ChangeProjection {
        acceptable: problems.is_empty(),
        problems,
        window_minutes: body.window.as_ref().and_then(window_minutes),
    }))
}

/// The checks that need no other service.
///
/// Shared with the submission path so the projection cannot drift from what the
/// write enforces.
pub fn composition_problems(body: &ChangeCompositionBody) -> Vec<ChangeProblem> {
    let mut problems = Vec::new();

    if !CHANGE_TYPES.contains(&body.change_type.as_str()) {
        problems.push(ChangeProblem {
            field: "change_type".into(),
            problem: format!(
                "the types are {}; '{}' is not one",
                CHANGE_TYPES.join(", "),
                body.change_type
            ),
        });
    }

    if body.title.trim().is_empty() {
        problems.push(ChangeProblem {
            field: "title".into(),
            problem: "a change needs a summary".into(),
        });
    }

    // Both plans are required for every type. A standard change is one whose plan
    // is known in advance, which is exactly why it must be written down.
    if body
        .implementation_plan
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        problems.push(ChangeProblem {
            field: "implementation_plan".into(),
            problem: "a change needs a plan for what will be done".into(),
        });
    }
    if body
        .rollback_plan
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        problems.push(ChangeProblem {
            field: "rollback_plan".into(),
            problem: "a change with no way back is a bet; write the plan or cancel the change"
                .into(),
        });
    }

    if body.target_cis.is_empty() {
        problems.push(ChangeProblem {
            field: "target_cis".into(),
            problem: "a change targets something; name at least one configuration item".into(),
        });
    }

    if let Some(window) = &body.window {
        match window_minutes(window) {
            None => problems.push(ChangeProblem {
                field: "window".into(),
                problem: "expected an RFC 3339 start and end".into(),
            }),
            Some(minutes) if minutes <= 0 => problems.push(ChangeProblem {
                field: "window".into(),
                problem: "a window closes after it opens".into(),
            }),
            Some(minutes) if minutes < MINIMUM_WINDOW_MINUTES => problems.push(ChangeProblem {
                field: "window".into(),
                problem: format!(
                    "a window of {minutes} minutes cannot hold a deployment, a verification \
                     and a rollback decision; the shortest is {MINIMUM_WINDOW_MINUTES}"
                ),
            }),
            Some(_) => {}
        }
    }

    problems
}

/// How long a window is, in minutes.
fn window_minutes(window: &WindowSpec) -> Option<i64> {
    let begins = chrono::DateTime::parse_from_rfc3339(window.begins_at.trim()).ok()?;
    let ends = chrono::DateTime::parse_from_rfc3339(window.ends_at.trim()).ok()?;
    Some((ends - begins).num_minutes())
}

/// Ask the CMDB whether a CI is live.
///
/// An unreachable CMDB does not fail the projection: refusing here would block a
/// submitter because a service is restarting, and the submission path runs the same
/// check again where the refusal belongs.
async fn confirm_target(state: &AppState, headers: &HeaderMap, ci: Uuid) -> Result<bool, String> {
    if state.cmdb_url.is_empty() {
        return Ok(true);
    }
    let url = format!(
        "{}/v1/cis?lifecycle=live",
        state.cmdb_url.trim_end_matches('/')
    );
    let mut request = state.http.get(&url);
    if let Some(auth) = headers.get(axum::http::header::AUTHORIZATION) {
        request = request.header(axum::http::header::AUTHORIZATION, auth);
    }
    match request.send().await {
        Ok(resp) if resp.status().is_success() => {
            let rows: Vec<serde_json::Value> = resp.json().await.unwrap_or_default();
            Ok(rows.iter().any(|row| {
                row.get("id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|id| id == ci.to_string())
            }))
        }
        // The CMDB answered but not with a listing, or is unreachable. The submit
        // path decides; a preview does not.
        _ => Ok(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> ChangeCompositionBody {
        ChangeCompositionBody {
            change_type: "normal".into(),
            title: "Add an index".into(),
            implementation_plan: Some("CREATE INDEX CONCURRENTLY".into()),
            rollback_plan: Some("DROP INDEX".into()),
            target_cis: vec![Uuid::nil()],
            window: None,
        }
    }

    #[test]
    fn a_well_formed_change_has_no_problems() {
        assert!(composition_problems(&body()).is_empty());
    }

    #[test]
    fn a_missing_rollback_plan_is_refused_for_every_type() {
        // A standard change is one whose plan is known in advance, which is
        // exactly why it must be written down.
        for change_type in CHANGE_TYPES {
            let mut broken = body();
            broken.change_type = (*change_type).into();
            broken.rollback_plan = None;
            let problems = composition_problems(&broken);
            assert_eq!(problems.len(), 1, "{change_type}");
            assert_eq!(problems[0].field, "rollback_plan");
        }
    }

    #[test]
    fn a_blank_plan_is_not_a_plan() {
        let mut broken = body();
        broken.implementation_plan = Some("   ".into());
        assert_eq!(composition_problems(&broken).len(), 1);
    }

    #[test]
    fn an_unknown_change_type_is_refused() {
        let mut broken = body();
        broken.change_type = "routine".into();
        let problems = composition_problems(&broken);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].problem.contains("routine"));
    }

    #[test]
    fn a_change_with_no_target_is_refused() {
        // A change that targets nothing is a change against nothing.
        let mut broken = body();
        broken.target_cis.clear();
        assert_eq!(composition_problems(&broken).len(), 1);
    }

    #[test]
    fn a_window_shorter_than_the_floor_is_refused() {
        let mut broken = body();
        broken.window = Some(WindowSpec {
            begins_at: "2026-03-01T10:00:00Z".into(),
            ends_at: "2026-03-01T10:05:00Z".into(),
        });
        let problems = composition_problems(&broken);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].problem.contains("15"));
    }

    #[test]
    fn a_window_at_the_floor_is_accepted() {
        // The boundary belongs to the permitted side.
        let mut ok = body();
        ok.window = Some(WindowSpec {
            begins_at: "2026-03-01T10:00:00Z".into(),
            ends_at: "2026-03-01T10:15:00Z".into(),
        });
        assert!(composition_problems(&ok).is_empty());
    }

    #[test]
    fn a_window_that_closes_before_it_opens_is_refused() {
        let mut broken = body();
        broken.window = Some(WindowSpec {
            begins_at: "2026-03-01T12:00:00Z".into(),
            ends_at: "2026-03-01T10:00:00Z".into(),
        });
        assert_eq!(composition_problems(&broken).len(), 1);
    }

    #[test]
    fn an_unparseable_window_is_refused_rather_than_ignored() {
        // A window nobody can read is a window the scheduler cannot honour, and
        // ignoring it would schedule the change outside any window at all.
        let mut broken = body();
        broken.window = Some(WindowSpec {
            begins_at: "next tuesday".into(),
            ends_at: "2026-03-01T10:00:00Z".into(),
        });
        assert_eq!(composition_problems(&broken).len(), 1);
    }
}
