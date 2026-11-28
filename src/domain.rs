// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Serv8:Change
// SPDX-License-Identifier: Apache-2.0

//! Pure domain logic for change and release.
//!
//! Three rules dominate, and each is a function here rather than prose:
//!
//! 1. **Auto-approval is a narrow conjunction.** Only a `standard` change
//!    assessed as `low` risk may be approved without a human. A configuration
//!    change that widened this to "all standard changes" would be a security
//!    defect, so the predicate lives in one place with no parameter that can
//!    relax it.
//! 2. **A deployment without an approved change is refused.**
//! 3. **A change cannot reach completed without at least one passing health
//!    check.** An unknown verdict is not a pass.
//!
//! See `DESIGN.md` section 2 and section 8.

use serv8::change::contracts::{ChangeState, ChangeType, HealthVerdict, RiskLevel};

/// Whether this type and risk combination may be approved without a human.
///
/// The conjunction is deliberate and closed. There is no argument, environment
/// flag, or caller that can widen it.
pub fn may_auto_approve(change_type: ChangeType, risk: RiskLevel) -> bool {
    matches!(change_type, ChangeType::Standard) && matches!(risk, RiskLevel::Low)
}

/// Whether a change may move from one state to another.
///
/// The machine is closed. A normal or emergency change cannot reach `approved`
/// from `assessed` without passing through `cab_review`, which is what makes a
/// recorded human decision structurally necessary for those two types.
pub fn may_transition(from: ChangeState, to: ChangeState) -> bool {
    use ChangeState::*;
    matches!(
        (from, to),
        (Draft, Submitted)
            | (Submitted, Assessed)
            | (Assessed, CabReview)
            | (Assessed, Approved)
            | (CabReview, Approved)
            | (CabReview, Rejected)
            | (Approved, Scheduled)
            | (Scheduled, Implementing)
            | (Implementing, Verifying)
            | (Verifying, Completed)
            | (Verifying, RolledBack)
    )
}

/// Whether the transition is available given the change's type and assessed
/// risk.
///
/// This is the guard that keeps the automatic path narrow at the moment a change
/// moves, rather than only when an approval row is written: a normal change has
/// no route from `assessed` to `approved` even if a caller asks for it.
pub fn may_transition_typed(
    change_type: ChangeType,
    risk: Option<RiskLevel>,
    from: ChangeState,
    to: ChangeState,
) -> bool {
    if !may_transition(from, to) {
        return false;
    }
    // The only edge whose legality depends on type and risk is assessed ->
    // approved, which is the automatic path.
    if from == ChangeState::Assessed && to == ChangeState::Approved {
        let Some(risk) = risk else {
            return false;
        };
        return may_auto_approve(change_type, risk);
    }
    true
}

/// Whether a stored blast radius may support an approval decision.
///
/// A radius invalidated by an intervening edge change routes the change back to
/// assessment rather than approving on a graph that no longer holds.
pub fn radius_supports_approval(stale: bool) -> bool {
    !stale
}

/// Whether a set of health-check verdicts permits completing the change.
///
/// No checks at all cannot complete a change, and a single unknown is not a
/// pass: an unverifiable deployment escalates to a human rather than passing by
/// omission.
pub fn checks_permit_completion(verdicts: &[HealthVerdict]) -> bool {
    !verdicts.is_empty() && verdicts.iter().all(|v| matches!(v, HealthVerdict::Pass))
}

/// The deployment's next state given its health verdicts.
///
/// `None` means the deployment stays where it is: an unknown verdict is not a
/// decision, and the record must remain visibly open rather than advancing.
pub fn next_deployment_state(verdicts: &[HealthVerdict]) -> Option<bool> {
    if verdicts.is_empty() {
        return None;
    }
    if verdicts.iter().any(|v| matches!(v, HealthVerdict::Unknown)) {
        return None;
    }
    if verdicts.iter().all(|v| matches!(v, HealthVerdict::Pass)) {
        Some(true)
    } else {
        Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_standard_and_low_may_auto_approve() {
        assert!(may_auto_approve(ChangeType::Standard, RiskLevel::Low));
        assert!(!may_auto_approve(ChangeType::Standard, RiskLevel::Medium));
        assert!(!may_auto_approve(ChangeType::Standard, RiskLevel::High));
        assert!(!may_auto_approve(ChangeType::Normal, RiskLevel::Low));
        assert!(!may_auto_approve(ChangeType::Emergency, RiskLevel::Low));
    }

    #[test]
    fn a_normal_change_cannot_skip_the_cab() {
        assert!(!may_transition_typed(
            ChangeType::Normal,
            Some(RiskLevel::Low),
            ChangeState::Assessed,
            ChangeState::Approved
        ));
        assert!(may_transition_typed(
            ChangeType::Normal,
            Some(RiskLevel::Low),
            ChangeState::CabReview,
            ChangeState::Approved
        ));
    }

    #[test]
    fn an_emergency_change_cannot_skip_the_cab_either() {
        assert!(!may_transition_typed(
            ChangeType::Emergency,
            Some(RiskLevel::Low),
            ChangeState::Assessed,
            ChangeState::Approved
        ));
    }

    #[test]
    fn a_standard_low_risk_change_may_take_the_automatic_path() {
        assert!(may_transition_typed(
            ChangeType::Standard,
            Some(RiskLevel::Low),
            ChangeState::Assessed,
            ChangeState::Approved
        ));
    }

    #[test]
    fn a_standard_medium_risk_change_may_not() {
        assert!(!may_transition_typed(
            ChangeType::Standard,
            Some(RiskLevel::Medium),
            ChangeState::Assessed,
            ChangeState::Approved
        ));
    }

    #[test]
    fn an_unassessed_risk_never_takes_the_automatic_path() {
        assert!(!may_transition_typed(
            ChangeType::Standard,
            None,
            ChangeState::Assessed,
            ChangeState::Approved
        ));
    }

    #[test]
    fn the_state_machine_refuses_unlisted_moves() {
        assert!(!may_transition(ChangeState::Draft, ChangeState::Approved));
        assert!(!may_transition(
            ChangeState::Submitted,
            ChangeState::Approved
        ));
        assert!(may_transition(
            ChangeState::Submitted,
            ChangeState::Assessed
        ));
    }

    #[test]
    fn no_verdict_never_completes_a_change() {
        assert!(!checks_permit_completion(&[]));
        assert!(!checks_permit_completion(&[HealthVerdict::Unknown]));
        assert!(!checks_permit_completion(&[
            HealthVerdict::Pass,
            HealthVerdict::Unknown
        ]));
    }

    #[test]
    fn a_failed_check_never_completes_a_change() {
        assert!(!checks_permit_completion(&[
            HealthVerdict::Pass,
            HealthVerdict::Fail
        ]));
    }

    #[test]
    fn every_passing_check_completes_a_change() {
        assert!(checks_permit_completion(&[
            HealthVerdict::Pass,
            HealthVerdict::Pass
        ]));
    }

    #[test]
    fn an_unknown_verdict_leaves_the_deployment_open() {
        assert_eq!(next_deployment_state(&[]), None);
        assert_eq!(next_deployment_state(&[HealthVerdict::Unknown]), None);
        assert_eq!(
            next_deployment_state(&[HealthVerdict::Pass, HealthVerdict::Unknown]),
            None
        );
    }

    #[test]
    fn a_clear_verdict_decides_the_deployment() {
        assert_eq!(next_deployment_state(&[HealthVerdict::Pass]), Some(true));
        assert_eq!(next_deployment_state(&[HealthVerdict::Fail]), Some(false));
    }

    #[test]
    fn a_stale_radius_does_not_support_approval() {
        assert!(!radius_supports_approval(true));
        assert!(radius_supports_approval(false));
    }
}
