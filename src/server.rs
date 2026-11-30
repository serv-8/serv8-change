// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
// SPDX-License-Identifier: Apache-2.0

//! Axum state construction and the router.
//!
//! The shell owns the pool, the TLS posture, the middleware stack, the outbox
//! relay and the audit pusher. This module adds the Shield engine and the
//! workload registry the certificate path needs.
//!
//! See `DESIGN.md` section 2.

// Every router method the generated files may use; a service that does not
// need one would otherwise carry an unused-import warning.
#[allow(unused_imports)]
use axum::routing::{delete, get, patch, post, put};

use crate::handlers::{self, AppState};

/// Build the service state inside the shell's `with_state` closure.
///
/// # Errors
///
/// A failure here is fatal on purpose: a service that started without a Shield
/// engine would answer every read with a verdict it could not justify.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("serv8:change").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "serv8-change: workload registry unavailable at boot - \
                     certificate-workload calls fail closed until the next boot"
                );
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("serv8:change")
            }
        };

    let cfg = sentin8::config::Sentin8Config::from_env();

    Ok(AppState {
        pool: core.pool.clone(),
        shell_config: core.config.clone(),
        workload_registry,
        policy: core.admin.policy.clone(),
        admin: core.admin.clone(),
        cmdb_url: std::env::var("SERV8_CMDB_URL")
            .unwrap_or_else(|_| format!("https://{}", cfg.platform_domain("serv8-cmdb"))),
        http: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| anyhow::anyhow!("composition client: {e}"))?,
    })
}

/// Add this service's routes onto the shell-provided router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    use sentin8::shield::admin as adm;

    router
        .route("/v1/health", get(handlers::health))
        .route(
            "/v1/validate/change",
            post(crate::validate::validate_change),
        )
        .route(
            "/v1/internal/status",
            get(crate::status::operational_status),
        )
        .route("/v1/admin/ui/{page}", get(crate::admin::render_page))
        .route("/v1/admin/{resource}", get(crate::admin::render_rows))
        .route(
            "/v1/changes",
            get(handlers::list_changes).post(handlers::create_change),
        )
        .route("/v1/changes/{id}/assess", post(handlers::assess_change))
        .route(
            "/v1/changes/{id}/auto-approve",
            post(handlers::auto_approve),
        )
        .route("/v1/releases", post(handlers::create_release))
        .route("/v1/deployments", post(handlers::create_deployment))
        .route("/v1/deployments/{id}/health", post(handlers::record_health))
        .route(
            "/v1/internal/approvals/{id}/apply",
            post(handlers::apply_approval),
        )
        .route(
            "/v1/admin/policy-sets",
            get(adm::list_policy_sets::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(adm::get_policy_set::<AppState>)
                .put(adm::put_policy_set::<AppState>)
                .delete(adm::delete_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(adm::test_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/enforce",
            post(adm::admin_enforce_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/shadow",
            post(adm::admin_shadow_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/disable",
            post(adm::admin_disable_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/relations",
            get(adm::list_relations::<AppState>)
                .put(adm::put_relation::<AppState>)
                .delete(adm::delete_relation::<AppState>),
        )
        .route(
            "/v1/admin/relations/check",
            get(adm::check_relation::<AppState>),
        )
        .route(
            "/v1/admin/attributes",
            get(adm::list_attributes::<AppState>)
                .put(adm::put_attribute::<AppState>)
                .delete(adm::delete_attribute::<AppState>),
        )
}
