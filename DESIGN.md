# Serv8:Change - Detailed Design Document

> Audience: maintainers and reviewers modifying Change Management and Release
> and Deployment Management. For the vertical context read `../DESIGN.md`; for
> business functionality read `BUSINESS.md`.

## 1. Scope & Context

Serv8:Change owns CHM and REL: change records with their type classification,
the assessment that consumes a blast radius, the approval record, the release
and deployment records, and the post-deployment health verification.

**Owns:** `change` schema - `changes`, `change_approvals`, `blast_radius`,
`releases`, `deployments`, `health_checks`, `outbox`, `audit_journal`.

**Does not own:** the CI graph (`serv8:cmdb`, called for traversal), the
catalogue item a change affects (`serv8-catalog`), the incident raised on a
failed verification (`serv8:ticket`, raised by event), the CI/CD pipeline itself
(external, calls in over M2M).

### System context

```mermaid
graph TD
    subgraph s8["serv8"]
        CHG["Serv8:Change"]
        CMDB["Serv8:CMDB"]
        CAT["Serv8:Catalog"]
        TKT["Serv8:Ticket"]
        OPS["Serv8:Ops"]
        AGT["Serv8:Agent"]
    end
    subgraph plat["platform"]
        AI["Sentin8:AI"]
        BUS["Sentin8:Bus"]
        FLOW["Sentin8:Flow"]
        BFF["Sentin8:BFF"]
        SYS["Sentin8:Sys"]
    end
    CICD["CI/CD pipeline<br/>Argo · GitHub Actions"]
    CAB["CAB member"]
    IMPL["Change implementer"]

    IMPL -->|"user token via BFF"| BFF
    CAB --> BFF
    BFF --> CHG
    CICD -->|"M2M: deployment record"| CHG
    AI -->|"M2M: risk brief, verify"| CHG
    CHG -->|"M2M: traverse CI graph"| CMDB
    CHG -->|"public API: item read"| CAT
    CHG -->|"approval workflow"| FLOW
    CHG -->|"outbox -> produce"| BUS
    BUS -->|"ci/edge changed (invalidate radius)"| CHG
    BUS -->|"change completed"| TKT
    BUS --> OPS
    CHG -->|"POST /v1/audit"| SYS
```

### Container view

```mermaid
graph TD
    subgraph api["API layer"]
        A1["/v1/changes"]
        A2["/v1/changes/{id}/assess"]
        A3["/v1/changes/{id}/approvals"]
        A4["/v1/releases"]
        A5["/v1/deployments"]
        A6["/v1/deployments/{id}/health"]
        A7["/v1/admin/*"]
    end
    subgraph dom["Domain layer"]
        D1["change type classification"]
        D2["blast radius orchestration<br/>(calls cmdb traverse)"]
        D3["approval gate<br/>(CAB bound)"]
        D4["release/deployment linkage"]
        D5["health verification verdict"]
    end
    subgraph store["Storage"]
        DB[("change schema")]
        OB["change.outbox"]
        AJ["change.audit_journal"]
    end
    subgraph workers["Workers"]
        INV["cmdb-change consumer<br/>radius invalidation"]
        REL["outbox relay"]
        AU["audit pusher"]
    end
    A1 & A2 & A3 & A4 & A5 & A6 & A7 --> D1 & D2 & D3 & D4 & D5
    D1 & D2 & D3 & D4 & D5 --> DB
    D2 --> DB
    D3 --> OB
    D5 --> OB
    INV --> DB
    REL --> OB
    AU --> AJ
```

## 2. Runtime Architecture

### Change assessment and approval

```mermaid
sequenceDiagram
    autonumber
    participant IMPL as Change implementer
    participant CHG as Serv8:Change
    participant CMDB as Serv8:CMDB
    participant AI as Sentin8:AI
    participant AGT as Serv8:Agent
    participant FLOW as Sentin8:Flow
    participant CAB as CAB member
    participant SYS as Sentin8:Sys

    IMPL->>CHG: POST /v1/changes {type, target_cis, plan}
    CHG->>CHG: classify (standard|normal|emergency)
    CHG->>CMDB: M2M POST /v1/traverse {ci_ids, depth}
    CMDB-->>CHG: blast set + revision
    CHG->>CHG: store blast_radius (revision-stamped)
    CHG->>AI: trigger change-risk agent (event)
    AI->>AGT: gate evaluate {risk_class: production}
    AGT-->>AI: allow (read-only assessment)
    AI->>CHG: M2M PATCH /v1/changes/{id} {risk_brief}
    alt standard + low risk
        CHG->>CHG: auto-approve (recorded as agent decision)
        CHG->>SYS: POST /v1/audit
    else normal or emergency
        CHG->>FLOW: CAB approval task
        FLOW->>CAB: review risk brief + blast radius
        CAB->>FLOW: approve / reject
        FLOW->>CHG: POST /v1/internal/approvals/{id}/apply
        CHG->>CHG: record change_approvals row
    end
    CHG->>CHG: state -> approved, outbox change:approved
```

The auto-approval path is narrow and explicit: only a change typed `standard`
whose computed risk is `low` is auto-approved, and the approval row records the
agent decision and the revision it was based on. Any other combination reaches a
human.

### Deployment and verification

```mermaid
sequenceDiagram
    autonumber
    participant PIPE as CI/CD pipeline
    participant CHG as Serv8:Change
    participant CMDB as Serv8:CMDB
    participant AI as Sentin8:AI
    participant BUS as Sentin8:Bus
    participant TKT as Serv8:Ticket
    participant OPS as Serv8:Ops

    PIPE->>CHG: M2M POST /v1/deployments {release_id, change_id}
    CHG->>CHG: verify change state = approved
    alt no approved change
        CHG-->>PIPE: 409 deployment_without_approval
    else approved
        CHG->>CHG: INSERT deployment state=deploying
        CHG->>BUS: outbox change:release:deployed
        BUS-->>CMDB: consume (record deployed state)
        BUS-->>OPS: consume (availability window)
        CHG->>AI: trigger release agent (verify)
        AI->>OPS: M2M GET /v1/signals?service=&window= (error rate)
        AI->>CHG: M2M POST /v1/deployments/{id}/health {checks, verdict}
        alt verdict pass
            CHG->>CHG: deployment completed, change -> completed
            CHG->>BUS: outbox change:completed
        else verdict fail
            CHG->>CHG: change -> rolled_back
            CHG->>BUS: outbox change:rolled_back
            CHG->>AI: trigger rollback execution
            AI->>PIPE: rollback (scoped credential)
            CHG->>TKT: raise incident via event (serv8:change:change:rolled_back)
        end
    end
```

## 3. Data Model

```mermaid
erDiagram
    CHANGES ||--o{ CHANGE_APPROVALS : "decided by"
    CHANGES ||--o| BLAST_RADIUS : "computes"
    RELEASES ||--o{ DEPLOYMENTS : "delivered as"
    CHANGES ||--o{ DEPLOYMENTS : "authorises"
    DEPLOYMENTS ||--o{ HEALTH_CHECKS : "verified by"

    CHANGES {
        uuid id PK
        text change_type "standard|normal|emergency"
        text state
        text title
        text implementation_plan
        text rollback_plan
        uuid item_id
        jsonb target_cis
        text risk_level "low|medium|high"
        text risk_brief
        text requested_by
        timestamptz window_start
        timestamptz window_end
        uuid env_id
    }
    CHANGE_APPROVALS {
        uuid id PK
        uuid change_id FK
        text decision "approved|rejected"
        text decided_by
        text decider_kind "human|agent_auto"
        text evidence_ref
        timestamptz at
        uuid env_id
    }
    BLAST_RADIUS {
        uuid id PK
        uuid change_id FK
        bigint cmdb_revision
        jsonb affected_cis
        int max_depth
        boolean truncated
        timestamptz computed_at
        boolean stale
        uuid env_id
    }
    RELEASES {
        uuid id PK
        text version
        text notes
        uuid env_id
    }
    DEPLOYMENTS {
        uuid id PK
        uuid release_id FK
        uuid change_id FK
        text state "deploying|verifying|completed|rolled_back|failed"
        text pipeline_ref
        timestamptz started_at
        timestamptz finished_at
        uuid env_id
    }
    HEALTH_CHECKS {
        uuid id PK
        uuid deployment_id FK
        text check_name
        text verdict "pass|fail|unknown"
        text detail
        uuid env_id
    }
```

| Table | RLS | Notes |
|---|---|---|
| `changes` | env-scoped | Type and state are separate; `risk_level` written by the assessment path only |
| `change_approvals` | env-scoped | Append-only; `decider_kind` distinguishes an agent auto-approval from a human CAB decision, so an audit can filter |
| `blast_radius` | env-scoped | `stale` flips on `edge:changed`; approval requires a non-stale radius |
| `releases` | env-scoped | Version unique per env |
| `deployments` | env-scoped | `change_id` must reference an approved change |
| `health_checks` | env-scoped | One row per declared check, so a partial pass is visible |

State machine: see `../DESIGN.md` §3 "Change lifecycle".

## 4. API Surface

| Method | Path | Audience | Authorization | Emits |
|---|---|---|---|---|
| POST | `/v1/changes` | implementer | `serv8:change:change:create` | `change:submitted` |
| GET | `/v1/changes` / `/{id}` | user, agent | `serv8:change:change:read` | - |
| PATCH | `/v1/changes/{id}` | implementer | `serv8:change:change:write` | `change:submitted` |
| POST | `/v1/changes/{id}/assess` | M2M (risk agent) | `serv8:change:change:assess` | - |
| POST | `/v1/changes/{id}/schedule` | implementer | `serv8:change:change:write` | - |
| POST | `/v1/internal/approvals/{id}/apply` | Flow only | `serv8:change:internal:execute` | `change:approved` |
| GET | `/v1/changes/{id}/blast-radius` | user, agent | `serv8:change:change:read` | - |
| POST | `/v1/releases` | implementer | `serv8:change:release:write` | - |
| POST | `/v1/deployments` | CI/CD (M2M) | `serv8:change:deployment:create` | `release:deployed` |
| POST | `/v1/deployments/{id}/health` | M2M (release agent) | `serv8:change:deployment:verify` | `change:completed` / `change:rolled_back` |
| GET | `/v1/admin/ui/{page}` | Dash | `serv8:change:admin:ui:read` | - |

## 5. Cross-Cutting Concerns

- **CI/CD authentication.** The pipeline presents an M2M token with
  `serv8:change:deployment:create` only. It cannot approve, cannot schedule, and
  cannot verify its own deployment: verification is the release agent's call.
- **Auto-approval narrowness.** The condition is a conjunction of the declared
  type and the computed risk level, checked in one place. There is no
  configuration that widens it to "all standard changes regardless of risk".
- **Radius staleness.** `edge:changed` and `ci:changed` events mark the radius
  `stale`. Approval of a normal or emergency change requires a non-stale radius;
  a stale radius routes back to assessment.
- **Audit.** The approval row plus the audit journal plus the agent run record
  together answer "who approved this, on what evidence, with what computed
  radius".
- **Idempotency.** `POST /v1/deployments` dedupes on `(pipeline_ref,
  release_id)`; a redelivered pipeline callback does not create a second
  deployment.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    A["POST /v1/deployments"] --> B{"change approved?"}
    B -->|no| C["409 deployment_without_approval"]
    B -->|yes| D["deployment deploying"]
    D --> E{"health verification"}
    E -->|"agent unreachable"| F["deployment state=verifying<br/>verdict unknown -> escalate to human"]
    E -->|pass| G["change completed<br/>outbox change:completed"]
    E -->|fail| H["change rolled_back<br/>trigger rollback + incident event"]
    H --> I{"rollback succeeded?"}
    I -->|no| J["incident severity raised<br/>human page"]
    I -->|yes| K["record post-rollback health"]
    L["edge:changed"] --> M["mark blast_radius stale"]
    M --> N{"change already approved?"}
    N -->|yes| O["audit warning: approved on stale radius"]
    N -->|no| P["route back to assessment"]
```

- **Verification unavailable.** A deployment with no verdict does not auto-pass.
  It escalates to a human and stays `verifying`; the health page shows it as
  open.
- **Rollback fails.** The incident raised for a failed verification is elevated
  and a human is paged. There is no automatic second rollback attempt.
- **Radius invalidated after approval.** The change remains approved, and an
  audit warning is written recording that the approval was based on a radius
  that later changed. The design prefers visibility over retroactive revocation.

## 7. Concurrency & Performance Model

- Capped pool of 3.
- One deployment per `(env_id, release_id, pipeline_ref)` by unique constraint.
- Change state transitions take the row lock; a concurrent approve and reject
  cannot both succeed.
- The traversal call to `serv8:cmdb` happens in the assessment path only, never
  on read.

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

1. A deployment cannot be created without an approved change (hard refuse, 409).
2. Only a `standard` change with computed `low` risk may be auto-approved.
3. A normal or emergency change requires a recorded human CAB decision.
4. An agent never approves a change it assessed; the assessment and the decision
   are separate authorities.
5. `change_approvals` is append-only.
6. Approval of a normal or emergency change requires a non-stale blast radius.
7. A deployment's verification verdict is written by the release agent or a
   human, never by the pipeline that deployed.
8. `blast_radius` records the CMDB revision it was computed against.
9. A change cannot reach `completed` without at least one health check row.

No `unsafe`.

## 9. Testing Strategy

| Layer | Covers |
|---|---|
| Unit | Type classification, auto-approval predicate, radius staleness transitions, deployment state machine, health verdict aggregation |
| Integration | RLS, deployment-without-approval refuse, radius invalidation on event, idempotent deployment callback, Flow approval application |
| Drift | Table parity; states match the design; approval kinds match the audit needs |
| E2E | Submit normal change, CAB approve with risk brief, deploy, fail health check, observe rollback and incident |

## 10. Open Questions

- Whether emergency changes need a distinct expedited approval surface (a
  two-person rule) rather than the normal CAB task.
- Change calendars and conflicting-window detection: not modelled; windows are
  free text timestamps.
- Whether a rollback should be modelled as a first-class change record (a new
  change that reverses the original) rather than a state on the deployment.
