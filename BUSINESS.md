# Serv8:Change - Business Requirements & Functionality

> Audience: product owners and business analysts. For architecture read
> `README.md`; for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

Serv8:Change makes production change safe enough to automate the parts that can be
automated and accountable where they cannot.

- No change reaches production without a risk assessment grounded in real
  dependencies.
- A CAB sees a written risk brief and a computed blast radius, not a guess.
- Only a pre-approved, low-risk standard change can proceed without a human.
- No deployment exists without an approved change.
- A failed deployment is detected and reversed without waiting for a customer to
  report it.

## 2. Business Scope (What the Service Provides)

| Capability | What the business gets |
|---|---|
| Change classification | Standard, normal, or emergency, with different gate requirements |
| Blast radius | The affected CIs, computed from the CMDB graph and stamped with the revision |
| Risk brief | An AI-written assessment for the CAB |
| Approval | A recorded human CAB decision, or a narrow auto-approval for standard low-risk changes |
| Release records | Versioned releases with notes |
| Deployment gate | Refusal of any deployment without an approved change |
| Health verification | Post-deployment checks with a recorded verdict |
| Automatic rollback | Rollback triggered by a failed verification, with an incident raised |

### What the service does NOT own (business boundary)

| Concern | Owner |
|---|---|
| The dependency graph and its traversal | Serv8:CMDB |
| The catalogue item a change affects | Serv8:Catalog |
| The incident raised on a failed verification | Serv8:Ticket |
| The CI/CD pipeline itself | External pipeline |

## 3. Business Capabilities

| Capability | Business rule |
|---|---|
| Submit a change | Type, plan, rollback plan, and target CIs are mandatory |
| Assess | Blast radius is computed once and stored against the CMDB revision |
| Auto-approve | Only standard plus computed low risk, recorded as an agent decision |
| CAB decision | Normal and emergency changes require a recorded human decision |
| Schedule | A window is required before implementation |
| Deploy | Refused without an approved change |
| Verify | A verdict comes from the release agent or a human, never the pipeline |
| Roll back | Triggered by a failed verification, with an incident raised |

## 4. Business Events (Outbound)

| Event | Fires when |
|---|---|
| `serv8:change:change:submitted` | A change enters assessment |
| `serv8:change:change:approved` | A CAB or auto-approval decision lands |
| `serv8:change:change:completed` | Verification passed |
| `serv8:change:change:rolled_back` | Verification failed and rollback ran |
| `serv8:change:release:deployed` | A deployment is recorded |

### Consumed

`serv8:cmdb:edge:changed`, `serv8:cmdb:ci:updated`,
`sentin8:sys:service:updated`.

## 5. Business Rules & Invariants

1. A deployment cannot be created without an approved change.
2. Only standard plus computed low risk auto-approves.
3. A normal or emergency change requires a recorded human decision.
4. An agent never approves a change it assessed.
5. Approvals are append-only.
6. Approval of a normal or emergency change requires a non-stale blast radius.
7. The verification verdict is never written by the deploying pipeline.
8. Blast radius records the CMDB revision it was computed against.
9. A change cannot complete without a health check.

## 6. Target-User Roles & Use Cases

| Role | Use case |
|---|---|
| Change implementer | Submit a change, schedule it, deploy it, execute rollback |
| CAB member | Review the risk brief and blast radius, record the decision |
| Change risk agent | Compute the blast radius and write the risk brief |
| Release agent | Verify post-deployment health and trigger rollback on failure |
| Process owner (CHM/REL) | Promote the risk and release agents; approve gated steps |

## 7. KPIs / Success Criteria

| KPI | Target |
|---|---|
| Deployments with a linked approved change | 100 percent |
| Normal changes with a recorded CAB decision | 100 percent |
| Auto-approvals outside standard plus low risk | Zero |
| Post-deploy failures detected by verification | Majority caught before user report |
| Changes approved on a stale blast radius | Zero |

## 8. Dependencies & Reliance on Other Services

| Dependency | Reliance | Degradation |
|---|---|---|
| Serv8:CMDB | Blast radius traversal and invalidation events | Assessment cannot complete; changes wait |
| Serv8:Agent | Gate evaluation for the risk and release agents | Assessment stops; human process continues |
| Sentin8:Flow | CAB approval task | Normal and emergency changes wait for approval |
| External pipeline | Deployment execution and rollback | No deployment is recorded; nothing ships silently |
| Serv8:Ticket | Incident raised on rollback | The incident is raised by event; a bus outage delays it |

## 9. Acceptance Criteria

1. A normal change cannot be approved without a CAB decision.
2. A standard change with low risk may be auto-approved and the approval records
   the agent decision and the CMDB revision.
3. A deployment without an approved change is refused.
4. A failed health check triggers rollback and raises an incident.
5. A stale blast radius routes a normal change back to assessment.
6. An agent cannot approve its own assessment.
7. Every approval carries an evidence reference.

## 10. Open Business Questions

- Whether emergency changes need a two-person rule.
- How conflicting change windows should be detected.
- Whether rollback is a state or a change record of its own.
