// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
// SPDX-License-Identifier: Apache-2.0

//! Service self-registration data for Serv8:Change.
//!
//! Output via `--print-registration`. `sentin8-cli vertical enroll` provisions
//! the platform and vertical rows from it.
//!
//! See `registry.md` and `DESIGN.md` section 4.

use sentin8::registration::{
    AdminScope, EventTriggerDecl, M2mGrant, PgRole, PolicySetDecl, Registration, SqlMigration,
};

/// The pages Sentin8:Dash renders for this service.
///
/// Declared rather than discovered: Dash builds its sidebar from this list,
/// so a page that is not here is unreachable no matter what the renderer knows
/// about. The icons are Material Icons code points.
const ADMIN_PAGES: &[sentin8::registration::AdminUiPage] = &[sentin8::registration::AdminUiPage {
    route: "changes",
    label: "Changes",
    ui_endpoint: "/v1/admin/ui/changes",
    data_endpoint: "/v1/admin/changes",
    icon: "0xe86c",
}];

const SQL_1_INIT: &str = include_str!("../sql/init.sql");

const PG_ROLES: &[PgRole] = &[PgRole {
    scope: "serv8:change:read,serv8:change:write",
    role: "serv8_change_service",
    bypass_rls: false,
    database: "serv8",
    cross_schema_grants: &[],
}];

const ADMIN_SCOPES: &[AdminScope] = &[
    AdminScope::Tuple("serv8:change:admin", "serv8:change:change:read"),
    AdminScope::Tuple("serv8:change:admin", "serv8:change:change:create"),
    AdminScope::Tuple("serv8:change:admin", "serv8:change:change:write"),
    AdminScope::Tuple("serv8:change:admin", "serv8:change:change:assess"),
    AdminScope::Tuple("serv8:change:admin", "serv8:change:release:write"),
    AdminScope::Tuple("serv8:change:admin", "serv8:change:deployment:create"),
    AdminScope::Tuple("serv8:change:admin", "serv8:change:deployment:verify"),
    AdminScope::Tuple("serv8:change:service", "serv8:change:internal:execute"),
];

const M2M_GRANTS: &[M2mGrant] = &[
    M2mGrant {
        workload: "serv8:change",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "change",
        scopes: &["sentin8:bus:produce", "sentin8:bus:consume"],
    },
    M2mGrant {
        workload: "serv8:change-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "change-policy",
        scopes: &["sentin8:bus:consume", "sentin8:stat:measure"],
    },
    M2mGrant {
        workload: "change-audit",
        scopes: &["sentin8:sys:audit:write"],
    },
    // The database-free HostContextResolver's resolve workload: on a
    // cache miss it calls Sys `GET /v1/resolve/hostname` with this
    // certificate identity (sentin8-tls context.rs `resolve_transport`).
    // Without it the resolve 401s and every tenant hostname answers 421
    // (Misdirected Request) - the app shows "Could not load".
    M2mGrant {
        workload: "serv8-change-tls",
        scopes: &["sentin8:sys:instances:read"],
    },

];

const POLICIES: &[PolicySetDecl] = &[PolicySetDecl {
    policy_set_name: "serv8-change-authorization",
    description: "Read in the environment; write behind the administrative scope.",
    policies: r#"
permit(
    principal,
    action == Action::"serv8:change:change:read",
    resource
) when {
    principal.env_id != ""
    && (principal.scopes.contains("serv8:change:change:read")
        || principal.scopes.contains("serv8:change:admin"))
};

permit(
    principal,
    action == Action::"serv8:change:change:create",
    resource
) when {
    principal.scopes.contains("serv8:change:change:create")
    || principal.scopes.contains("serv8:change:admin")
};

permit(
    principal,
    action == Action::"serv8:change:change:write",
    resource
) when {
    principal.scopes.contains("serv8:change:change:write")
    || principal.scopes.contains("serv8:change:admin")
};

permit(
    principal,
    action == Action::"serv8:change:change:assess",
    resource
) when {
    principal.scopes.contains("serv8:change:change:assess")
    || principal.scopes.contains("serv8:change:admin")
};

permit(
    principal,
    action == Action::"serv8:change:release:write",
    resource
) when {
    principal.scopes.contains("serv8:change:release:write")
    || principal.scopes.contains("serv8:change:admin")
};

permit(
    principal,
    action == Action::"serv8:change:deployment:create",
    resource
) when {
    principal.scopes.contains("serv8:change:deployment:create")
    || principal.scopes.contains("serv8:change:admin")
};

permit(
    principal,
    action == Action::"serv8:change:deployment:verify",
    resource
) when {
    principal.scopes.contains("serv8:change:deployment:verify")
    || principal.scopes.contains("serv8:change:admin")
};

permit(
    principal,
    action == Action::"serv8:change:internal:execute",
    resource
) when {
    principal.scopes.contains("serv8:change:internal:execute")
};
"#,
    schema: Some(
        r#"entity User { scopes: Set<String>, env_id: String };
entity Resource;
action "serv8:change:change:assess" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:change:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:change:read" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:change:write" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:deployment:create" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:deployment:verify" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:internal:execute" appliesTo { principal: [User], resource: [Resource] };
action "serv8:change:release:write" appliesTo { principal: [User], resource: [Resource] };"#,
    ),
    mode: "enforced",
    default_enabled: true,
}];

/// The events this service consumes.
///
/// A reaction this service owns is a direct consumer of the stream, not a
/// function: the vertical routes work to the service that owns it.
fn event_triggers() -> &'static [EventTriggerDecl] {
    use std::sync::OnceLock;
    static TRIGGERS: OnceLock<&'static [EventTriggerDecl]> = OnceLock::new();
    TRIGGERS.get_or_init(|| {
        let decls = vec![
            EventTriggerDecl {
                event_type: "serv8:cmdb:edge:changed",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-change-radius-invalidate",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
            EventTriggerDecl {
                event_type: "serv8:cmdb:ci:updated",
                target: serde_json::json!({ "kind": "direct" }),
                consumer_group: "serv8-change-radius-invalidate",
                retry: serde_json::json!({ "max_retries": 5, "backoff": "exponential" }),
            },
        ];
        Box::leak(decls.into_boxed_slice())
    })
}

/// Print the registration JSON for the CLI.
///
/// # Errors
///
/// Propagates a serialization failure rather than emitting a partial document.
pub fn print(section: Option<String>) -> anyhow::Result<()> {
    let reg = Registration {
        service_type: "serv8:change",
        subdomain: "change",
        health_path: "/v1/health",
        exposure: "internal",
        admin_scopes: ADMIN_SCOPES,
        error_codes: &[],
        consent_providers: &[],
        consent_flows: &[],
        admin_ui: Some(sentin8::registration::AdminUi {
            label: "Serv8 Change",
            icon: "0xe86c",
            service_flag: "serv8_change",
            pages: ADMIN_PAGES,
        }),
        sql_migrations: vec![SqlMigration {
            version: 1,
            name: "init",
            sql: SQL_1_INIT,
        }],
        pg_roles: PG_ROLES,
        policies: POLICIES,
        relations: &[],
        event_triggers: event_triggers(),
        schedules: &[],
        audit_findings: None,
        service_actions: None,
        m2m_grants: Some(M2M_GRANTS),
        openapi_url: "/openapi.json",
        openapi: crate::openapi::dump,
    };
    sentin8::registration::print_registration(section, &reg, crate::openapi::dump)
}
