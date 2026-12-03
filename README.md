# Serv8:Change - Change & Release Management Service

**Website: [serv.sentin8.dev](https://serv.sentin8.dev/)** - the product pages, the design of record per service, and the security model.

## Summary

Serv8:Change implements CHM and REL. It holds change records, classifies them,
consumes a blast radius from the CMDB, produces a risk brief for the CAB, records
the approval decision, and links releases and deployments so that no deployment
exists without an approved change.

## Motivation

Change is where automation most often goes wrong, because the cost of a bad
autonomous decision is an outage. The design therefore makes the risky part
unautomatable: an agent computes the risk and writes the brief, but a human CAB
decides, and only a narrowly defined standard-and-low-risk combination can be
approved without one. Deployment is gated on the same record, so the pipeline
cannot ship without a change.

## Architecture & High-Level Design

```mermaid
graph TD
    IMPL["Change implementer"] -->|"submit"| CH["change<br/>type + plan + target CIs"]
    CH -->|"traverse"| CMDB["Serv8:CMDB"]
    CMDB -->|"blast set + revision"| BR["stored blast radius"]
    CH --> AI["Change Risk agent"]
    AI -->|"risk brief"| CH
    CH --> DEC{"standard + low risk?"}
    DEC -->|"yes"| AUTO["auto-approve (recorded)"]
    DEC -->|"no"| CAB["CAB approval via Sentin8:Flow"]
    AUTO --> DEP["deployment"]
    CAB --> DEP
    DEP --> VER["post-deploy verification"]
    VER -->|"pass"| DONE["change completed"]
    VER -->|"fail"| RB["rollback + incident"]
```

## Key Traits and Data Structures

- `Change`: type (standard, normal, emergency), state, plan, rollback plan, target
  CIs, risk level, risk brief, window.
- `ChangeApproval`: append-only decision record with `decider_kind` separating a
  human CAB decision from an agent auto-approval.
- `BlastRadius`: affected CI set, CMDB revision, truncation flag, staleness flag.
- `Release` + `Deployment` + `HealthCheck`: the delivery record and its
  verification.

## Rationale, Trade-offs, and Alternatives

**Why auto-approval is a narrow conjunction.** The obvious simplification - "auto-approve
all standard changes" - makes risk level decorative. Requiring both a standard
type and a computed low risk keeps the risk computation load-bearing; if the
assessment cannot run, the change waits.

**Why deployment refuses without an approved change.** The alternative is to warn
and allow, which produces deployments that exist in reality but not in the record
of authority. A hard 409 is the only version that survives contact with an
incident review.

**Why verification is separate from deployment.** The pipeline reporting its own
success is not evidence. The release agent (or a human) writes the verdict, which
is why a failed deployment cannot be self-certified.

## Internal Implementation & Invariants

- A deployment cannot be created without an approved change.
- Only standard plus computed low risk auto-approves.
- A normal or emergency change requires a recorded human CAB decision.
- An agent never approves the change it assessed.
- Approval of a normal or emergency change requires a non-stale blast radius.
- A change cannot complete without at least one health check row.

## Development

```bash
make build
make enroll
```

## Unresolved Questions / Future Designs

- A two-person rule for emergency changes.
- Change calendars and conflict detection between overlapping windows.
- Whether a rollback should be its own change record.
