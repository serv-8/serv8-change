// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI document for Serv8:Change.

use utoipa::OpenApi;

/// The assembled OpenAPI document.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Serv8:Change",
        description = "Change classification, the one narrow conjunction that permits automatic approval, the stored blast radius stamped against a CMDB revision, and deployments that cannot exist without an approved change.",
        license(name = "Apache-2.0")
    ),
    paths(
        crate::handlers::health,
        crate::validate::validate_change,
        crate::status::operational_status,
        crate::admin::render_page,
        crate::handlers::list_changes,
        crate::handlers::create_change,
        crate::handlers::assess_change,
        crate::handlers::auto_approve,
        crate::handlers::create_release,
        crate::handlers::create_deployment,
        crate::handlers::record_health,
        crate::handlers::apply_approval,
    ),
    components(schemas(
        crate::validate::ChangeCompositionBody,
        crate::validate::ChangeProjection,
        crate::validate::ChangeProblem,
        crate::validate::WindowSpec,
        crate::status::OperationalStatus,
        crate::handlers::ChangeView,
        crate::handlers::CreateChangeBody,
        crate::handlers::AssessBody,
        crate::handlers::CreateReleaseBody,
        crate::handlers::CreateDeploymentBody,
        crate::handlers::HealthCheckSpec,
        crate::handlers::HealthBody,
        crate::handlers::ApplyApprovalBody,
    )),
    tags(
        (name = "health", description = "Liveness"),
        (name = "status", description = "Operational lags"),
        (name = "changes", description = "Changes, assessment and approval"),
        (name = "release", description = "Releases and deployments"),
        (name = "internal", description = "Workflow callbacks"),
    )
)]
pub struct ChangeOpenApi;

/// Serialize the OpenAPI document for the registration dump.
///
/// Returns `Value::Null` rather than panicking: this runs inside the CLI's
/// `--print-registration` path, where a panic would surface as an opaque
/// process crash instead of a diagnosable error.
pub fn dump() -> serde_json::Value {
    use utoipa::OpenApi as _;
    serde_json::to_value(ChangeOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}
