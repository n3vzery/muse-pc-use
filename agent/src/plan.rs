//! Plan approval: one dashboard card approves a whole plan, then
//! matching mutating calls skip the per-call card until the plan
//! expires or its step budget runs out.
//!
//! This module is pure state and matching only: no IO, no clock,
//! no locks. The caller passes unix seconds in and owns storage
//! (one PlanBook in State), the dashboard card, and the gate order.
//!
//! Contract with the caller (server.rs approval_gate):
//! - Deny rules and the destructive detector run BEFORE the plan
//!   check and always override it. A plan only skips the card; it
//!   never overrides a deny rule, Observe mode, the allowlist or
//!   the hard-deny path checks inside run_tool.
//! - The subject passed to peek/try_consume is approval_subject
//!   (command text for shell tools, path for file tools, element
//!   id for click_element, comma-joined paths for batch_edit),
//!   never params_summary, which is redacted.
//! - peek does not consume. Consume exactly once, under the same
//!   state lock as the gate decision, and only when the plan is
//!   the reason the card is skipped: read tools, Turbo and calls
//!   Auto already allows must not burn plan budget. If consume
//!   returns false, fail closed and show the per-call card.
//!
//! A plan never covers delete_file, kill_process, job_cancel,
//! self_update, term_send, undo_last, undo_to, batch, text entry,
//! key combos, clipboard writes or raw GUI input: either the call
//! is destructive by definition, or its subject cannot identify
//! the target well enough for a pattern to mean anything. Shell
//! steps never cover interpreters, shell chaining or redirection,
//! and a dangerous flag (git push --force) never rides a plan.

// The dashboard and tool surfaces wire this API in stages, so
// not every accessor has a caller on day one. Drop this once the
// wiring is complete and let dead_code guard the module again.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

/// Default plan lifetime after approval: 30 minutes.
pub(crate) const PLAN_DEFAULT_TTL_SECS: u64 = 30 * 60;
/// Shortest plan lifetime the agent may request.
pub(crate) const PLAN_MIN_TTL_SECS: u64 = 60;
/// Longest plan lifetime the agent may request: 4 hours.
pub(crate) const PLAN_MAX_TTL_SECS: u64 = 4 * 60 * 60;
/// A submitted plan that nobody approves dies after 10 minutes,
/// so a stale card can never mint a grant later.
pub(crate) const PLAN_PENDING_TTL_SECS: u64 = 10 * 60;
pub(crate) const PLAN_MAX_STEPS: usize = 64;
pub(crate) const PLAN_MAX_TITLE_CHARS: usize = 120;
pub(crate) const PLAN_MAX_SUMMARY_CHARS: usize = 200;
pub(crate) const PLAN_MAX_PATTERN_CHARS: usize = 512;
pub(crate) const PLAN_MAX_BUDGET: u32 = 1000;
pub(crate) const PLAN_MAX_PENDING: usize = 8;
/// Budget share a reusable step with no explicit max_uses adds to
/// the default plan budget, so every plan has a finite total cap
/// the card can show even when a step itself is reusable.
pub(crate) const PLAN_DEFAULT_REUSABLE_USES: u32 = 10;

/// Tools a plan step may cover. Whitelist, not blacklist: a new
/// mutating tool is not plan-coverable until it is added here on
/// purpose, with a subject a pattern can bind to.
pub(crate) const PLAN_COVERABLE_TOOLS: &[&str] = &[
    "run_command",
    "job_start",
    "write_file",
    "edit_file",
    "create_dir",
    "batch_edit",
    "click_element",
    "term_start",
    "watch_start",
];

pub(crate) fn plan_coverable_tool(tool: &str) -> bool {
    PLAN_COVERABLE_TOOLS.contains(&tool)
}

/// Interpreters and shell wrappers never ride a plan: approving
/// "python *" once would approve arbitrary code. Same list as the
/// session-approval guard in server.rs; keep the two in sync.
const PLAN_INTERPRETERS: &[&str] = &[
    "bash",
    "bun",
    "bunx",
    "cmd",
    "command",
    "cscript",
    "deno",
    "env",
    "fish",
    "iex",
    "invoke-expression",
    "lua",
    "mshta",
    "node",
    "npx",
    "osascript",
    "perl",
    "php",
    "powershell",
    "pwsh",
    "py",
    "python",
    "python3",
    "regsvr32",
    "ruby",
    "runas",
    "rundll32",
    "sh",
    "start",
    "sudo",
    "wscript",
    "wsl",
    "xargs",
    "zsh",
];

/// One step as the agent submits it. The summary is display text
/// for the card; matching uses tool plus pattern only, so the
/// summary must honestly describe what the pattern covers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanStep {
    pub(crate) tool: String,
    pub(crate) summary: String,
    /// Glob matched against the call subject: `*` any run, `?`
    /// one char, case-insensitive, like approval rule patterns.
    pub(crate) pattern: String,
    /// True: the step may cover repeated calls until the plan
    /// expires or the plan budget runs out. False (default): the
    /// step is consumed by the first call it covers.
    /// Optional working directory binding for shell steps:
    /// when set, only calls from this cwd are covered.
    #[serde(default)]
    pub(crate) cwd: Option<String>,
    #[serde(default)]
    pub(crate) reusable: bool,
    /// Explicit per-step use cap. Wins over reusable when set:
    /// Some(3) covers at most three calls either way.
    #[serde(default)]
    pub(crate) max_uses: Option<u32>,
}

/// A plan as the agent submits it, before the dashboard card.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlanRequest {
    pub(crate) title: String,
    pub(crate) steps: Vec<PlanStep>,
    /// Lifetime after approval. None means PLAN_DEFAULT_TTL_SECS.
    #[serde(default)]
    pub(crate) ttl_secs: Option<u64>,
    /// Total covered calls across all steps. None means the sum
    /// of the step caps (reusable steps count
    /// PLAN_DEFAULT_REUSABLE_USES each).
    #[serde(default)]
    pub(crate) budget: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PlanStatus {
    /// Submitted, waiting for the dashboard card decision.
    Pending,
    /// Approved and (until expiry or budget) covering calls.
    Approved,
    Rejected,
    Revoked,
    /// Approved, then the expiry passed.
    Expired,
    /// Every step was consumed.
    Completed,
    /// The plan budget ran out with steps left over.
    Exhausted,
}

impl PlanStatus {
    pub(crate) fn is_terminal(self) -> bool {
        !matches!(self, PlanStatus::Pending | PlanStatus::Approved)
    }
}

/// One step of a stored plan, with its use counter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlanStepState {
    pub(crate) tool: String,
    pub(crate) summary: String,
    pub(crate) pattern: String,
    #[serde(default)]
    pub(crate) cwd: Option<String>,
    pub(crate) reusable: bool,
    pub(crate) max_uses: Option<u32>,
    pub(crate) used: u32,
}

impl PlanStepState {
    /// Uses left, or None for a reusable step with no cap (the
    /// plan budget and expiry still bound it).
    pub(crate) fn remaining(&self) -> Option<u32> {
        if let Some(max) = self.max_uses {
            Some(max.saturating_sub(self.used))
        } else if self.reusable {
            None
        } else {
            Some(1u32.saturating_sub(self.used))
        }
    }

    pub(crate) fn is_exhausted(&self) -> bool {
        self.remaining() == Some(0)
    }
}

/// A stored plan. Status is the stored base state; always gate
/// and display on effective_status(now), which folds in expiry
/// and budget, because time passes without anyone mutating this.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Plan {
    pub(crate) id: u64,
    pub(crate) title: String,
    pub(crate) steps: Vec<PlanStepState>,
    pub(crate) status: PlanStatus,
    pub(crate) submitted_unix: u64,
    pub(crate) approved_unix: Option<u64>,
    /// Approval time plus ttl. None while pending.
    pub(crate) expires_unix: Option<u64>,
    pub(crate) ttl_secs: u64,
    pub(crate) budget: u32,
    pub(crate) used: u32,
    /// When the plan reached a terminal state by an action
    /// (reject, revoke, last consume). Expiry has no action, so
    /// an expired plan keeps None here.
    pub(crate) finished_unix: Option<u64>,
    /// Client key id that submitted the plan; only that client
    /// (or master/admin) is covered by it.
    pub(crate) owner_id: String,
    pub(crate) owner_name: String,
}

impl Plan {
    pub(crate) fn effective_status(&self, now_unix: u64) -> PlanStatus {
        match self.status {
            PlanStatus::Pending => {
                if now_unix >= self.submitted_unix.saturating_add(PLAN_PENDING_TTL_SECS) {
                    PlanStatus::Expired
                } else {
                    PlanStatus::Pending
                }
            }
            PlanStatus::Approved => {
                if self.expires_unix.is_some_and(|expires| now_unix >= expires) {
                    PlanStatus::Expired
                } else if self.steps.iter().all(|step| step.is_exhausted()) {
                    PlanStatus::Completed
                } else if self.used >= self.budget {
                    PlanStatus::Exhausted
                } else {
                    PlanStatus::Approved
                }
            }
            terminal => terminal,
        }
    }

    pub(crate) fn is_active(&self, now_unix: u64) -> bool {
        self.effective_status(now_unix) == PlanStatus::Approved
    }

    pub(crate) fn remaining_budget(&self) -> u32 {
        self.budget.saturating_sub(self.used)
    }

    /// Seconds until an approved plan expires, None otherwise.
    pub(crate) fn seconds_left(&self, now_unix: u64) -> Option<u64> {
        if self.status != PlanStatus::Approved {
            return None;
        }
        self.expires_unix
            .map(|expires| expires.saturating_sub(now_unix))
    }

    /// Full text for the one dashboard card that approves the
    /// whole plan. Dashboard only, like the per-call card text:
    /// patterns can name paths the persisted log should not keep.
    pub(crate) fn card_text(&self) -> String {
        let mut out = format!(
            "plan #{}: {}\n{} step(s), budget {} covered call(s), expires {} min after approval\n",
            self.id,
            self.title,
            self.steps.len(),
            self.budget,
            self.ttl_secs / 60,
        );
        for (index, step) in self.steps.iter().enumerate() {
            let uses = match step.max_uses {
                Some(max) => format!("up to {max} use(s)"),
                None if step.reusable => "reusable".to_string(),
                None => "single use".to_string(),
            };
            out.push_str(&format!(
                "{}. {} {} ({}{})\n   {}\n",
                index + 1,
                step.tool,
                step.pattern,
                uses,
                step.cwd
                    .as_deref()
                    .map(|c| format!(", cwd {c}"))
                    .unwrap_or_default(),
                step.summary,
            ));
        }
        out.push_str(
            "matching calls skip the per-call card until expiry or budget. \
             Deny rules and destructive calls still ask or block as usual; \
             a plan never covers delete, kill, self update or terminal input.",
        );
        out
    }
}

/// A peek result: which plan step would cover a call. Carries the
/// subject so consume can revalidate instead of trusting a stale
/// peek, and the title so the caller can log what covered the call.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlanMatch {
    pub(crate) plan_id: u64,
    pub(crate) step_index: usize,
    pub(crate) title: String,
    pub(crate) tool: String,
    pub(crate) pattern: String,
    pub(crate) subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PlanError {
    /// The submitted plan is invalid; the text is agent-facing
    /// and says what to fix.
    Invalid(String),
    NotFound(u64),
    /// Approve or reject on a plan that is not pending anymore
    /// (already decided, revoked, or the pending window passed).
    NotPending(u64),
    /// Revoke on a plan that already reached a terminal state.
    NotActive(u64),
    TooManyPending,
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanError::Invalid(reason) => write!(f, "invalid plan: {reason}"),
            PlanError::NotFound(id) => write!(f, "plan #{id} not found"),
            PlanError::NotPending(id) => {
                write!(f, "plan #{id} is not waiting for approval")
            }
            PlanError::NotActive(id) => write!(f, "plan #{id} is already finished"),
            PlanError::TooManyPending => write!(
                f,
                "too many plans waiting for approval (max {PLAN_MAX_PENDING})"
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// All plans the agent has submitted and not yet pruned. Memory
/// only by design, like session approvals: plans die with the
/// agent, the kill switch and Observe (call revoke_all there).
/// Serde is for the dashboard payload and tests, not persistence.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlanBook {
    plans: Vec<Plan>,
    next_id: u64,
}

impl PlanBook {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn plans(&self) -> &[Plan] {
        &self.plans
    }

    pub(crate) fn get(&self, id: u64) -> Option<&Plan> {
        self.plans.iter().find(|plan| plan.id == id)
    }

    pub(crate) fn pending(&self, now_unix: u64) -> Vec<&Plan> {
        self.plans
            .iter()
            .filter(|plan| plan.effective_status(now_unix) == PlanStatus::Pending)
            .collect()
    }

    pub(crate) fn active(&self, now_unix: u64) -> Vec<&Plan> {
        self.plans
            .iter()
            .filter(|plan| plan.is_active(now_unix))
            .collect()
    }

    /// Validate and store a submitted plan as Pending. Returns
    /// the plan id for the dashboard card. Nothing is covered
    /// until approve.
    pub(crate) fn submit(&mut self, request: PlanRequest, now_unix: u64) -> Result<u64, PlanError> {
        self.submit_owned(request, now_unix, "master", "master")
    }

    pub(crate) fn submit_owned(
        &mut self,
        request: PlanRequest,
        now_unix: u64,
        owner_id: &str,
        owner_name: &str,
    ) -> Result<u64, PlanError> {
        let (title, steps, ttl_secs, budget) = validate_request(request)?;
        self.prune(now_unix);
        if self.pending(now_unix).len() >= PLAN_MAX_PENDING {
            return Err(PlanError::TooManyPending);
        }
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        self.plans.push(Plan {
            id,
            title,
            steps,
            status: PlanStatus::Pending,
            submitted_unix: now_unix,
            approved_unix: None,
            expires_unix: None,
            ttl_secs,
            budget,
            used: 0,
            finished_unix: None,
            owner_id: owner_id.to_string(),
            owner_name: owner_name.to_string(),
        });
        Ok(id)
    }

    /// The dashboard card said yes: expiry starts now, not at
    /// submit time, so a slow decision does not eat the window.
    pub(crate) fn approve(&mut self, id: u64, now_unix: u64) -> Result<(), PlanError> {
        let plan = self
            .plans
            .iter_mut()
            .find(|plan| plan.id == id)
            .ok_or(PlanError::NotFound(id))?;
        if plan.effective_status(now_unix) != PlanStatus::Pending {
            return Err(PlanError::NotPending(id));
        }
        plan.status = PlanStatus::Approved;
        plan.approved_unix = Some(now_unix);
        plan.expires_unix = Some(now_unix.saturating_add(plan.ttl_secs));
        Ok(())
    }

    pub(crate) fn reject(&mut self, id: u64, now_unix: u64) -> Result<(), PlanError> {
        let plan = self
            .plans
            .iter_mut()
            .find(|plan| plan.id == id)
            .ok_or(PlanError::NotFound(id))?;
        if plan.effective_status(now_unix) != PlanStatus::Pending {
            return Err(PlanError::NotPending(id));
        }
        plan.status = PlanStatus::Rejected;
        plan.finished_unix = Some(now_unix);
        Ok(())
    }

    /// Stop a pending or approved plan from covering anything
    /// further. Calls already covered are not undone.
    pub(crate) fn revoke_client(&mut self, client_id: &str, now_unix: u64) {
        for plan in self.plans.iter_mut() {
            if plan.owner_id == client_id && !plan.effective_status(now_unix).is_terminal() {
                plan.status = PlanStatus::Revoked;
                plan.finished_unix = Some(now_unix);
            }
        }
    }

    pub(crate) fn revoke(&mut self, id: u64, now_unix: u64) -> Result<(), PlanError> {
        let plan = self
            .plans
            .iter_mut()
            .find(|plan| plan.id == id)
            .ok_or(PlanError::NotFound(id))?;
        if plan.effective_status(now_unix).is_terminal() {
            return Err(PlanError::NotActive(id));
        }
        plan.status = PlanStatus::Revoked;
        plan.finished_unix = Some(now_unix);
        Ok(())
    }

    /// Kill switch and Observe: every pending and approved plan
    /// stops covering at once, like session approvals are cleared.
    pub(crate) fn revoke_all(&mut self, now_unix: u64) -> usize {
        let mut revoked = 0;
        for plan in &mut self.plans {
            if !plan.effective_status(now_unix).is_terminal() {
                plan.status = PlanStatus::Revoked;
                plan.finished_unix = Some(now_unix);
                revoked += 1;
            }
        }
        revoked
    }

    /// Which approved plan step would cover this call, without
    /// consuming it. Earliest approved plan first, earliest step
    /// with uses left first, so a single-use step is spent before
    /// a reusable twin. Pure: safe inside approval_gate.
    pub(crate) fn peek(&self, tool: &str, subject: &str, now_unix: u64) -> Option<PlanMatch> {
        self.peek_for(tool, subject, now_unix, "master")
    }

    pub(crate) fn peek_for(
        &self,
        tool: &str,
        subject: &str,
        now_unix: u64,
        client_id: &str,
    ) -> Option<PlanMatch> {
        if !plan_coverable_tool(tool) {
            return None;
        }
        for plan in &self.plans {
            if !plan.is_active(now_unix) || plan.owner_id != client_id {
                continue;
            }
            for (step_index, step) in plan.steps.iter().enumerate() {
                if step.tool != tool || step.is_exhausted() {
                    continue;
                }
                if plan_step_matches(tool, &step.pattern, subject) {
                    return Some(PlanMatch {
                        plan_id: plan.id,
                        step_index,
                        title: plan.title.clone(),
                        tool: tool.to_string(),
                        pattern: step.pattern.clone(),
                        subject: subject.to_string(),
                    });
                }
            }
        }
        None
    }

    /// Spend one use of the step a peek matched. Revalidates
    /// status, expiry, budget and the match itself, so a stale
    /// peek after a revoke, an expiry or a budget drain fails
    /// closed. Returns false when nothing was consumed.
    pub(crate) fn consume(&mut self, matched: &PlanMatch, now_unix: u64) -> bool {
        let Some(plan) = self
            .plans
            .iter_mut()
            .find(|plan| plan.id == matched.plan_id)
        else {
            return false;
        };
        if !plan.is_active(now_unix) {
            return false;
        }
        let Some(step) = plan.steps.get_mut(matched.step_index) else {
            return false;
        };
        if step.tool != matched.tool
            || step.pattern != matched.pattern
            || step.is_exhausted()
            || !plan_step_matches(&matched.tool, &step.pattern, &matched.subject)
        {
            return false;
        }
        step.used = step.used.saturating_add(1);
        plan.used = plan.used.saturating_add(1);
        if plan.effective_status(now_unix).is_terminal() {
            plan.finished_unix = Some(now_unix);
        }
        true
    }

    /// Peek and consume in one step, for callers that do not need
    /// the gate to see the match first.
    pub(crate) fn try_consume(
        &mut self,
        tool: &str,
        subject: &str,
        now_unix: u64,
    ) -> Option<PlanMatch> {
        let matched = self.peek(tool, subject, now_unix)?;
        if self.consume(&matched, now_unix) {
            Some(matched)
        } else {
            None
        }
    }

    /// Drop plans nobody needs anymore: expired ones at once,
    /// other terminal ones an hour after they finished, so the
    /// dashboard can still show a recent revoke or completion.
    /// Returns how many were dropped.
    pub(crate) fn prune(&mut self, now_unix: u64) -> usize {
        let before = self.plans.len();
        self.plans.retain(|plan| {
            let status = plan.effective_status(now_unix);
            if !status.is_terminal() {
                return true;
            }
            match plan.finished_unix {
                Some(finished) => now_unix < finished.saturating_add(60 * 60),
                None => false,
            }
        });
        before - self.plans.len()
    }
}

/// Validate a submitted plan and normalize it into stored state:
/// trimmed title and patterns, default ttl, default budget.
fn validate_request(
    request: PlanRequest,
) -> Result<(String, Vec<PlanStepState>, u64, u32), PlanError> {
    let invalid = |reason: String| PlanError::Invalid(reason);
    let title = request.title.trim().to_string();
    if title.is_empty() {
        return Err(invalid("title is empty".to_string()));
    }
    if title.chars().count() > PLAN_MAX_TITLE_CHARS {
        return Err(invalid(format!(
            "title is longer than {PLAN_MAX_TITLE_CHARS} chars"
        )));
    }
    if title.chars().any(|c| c.is_control()) {
        return Err(invalid("title contains control characters".to_string()));
    }
    if request.steps.is_empty() {
        return Err(invalid("plan has no steps".to_string()));
    }
    if request.steps.len() > PLAN_MAX_STEPS {
        return Err(invalid(format!(
            "plan has more than {PLAN_MAX_STEPS} steps"
        )));
    }
    let ttl_secs = request.ttl_secs.unwrap_or(PLAN_DEFAULT_TTL_SECS);
    if !(PLAN_MIN_TTL_SECS..=PLAN_MAX_TTL_SECS).contains(&ttl_secs) {
        return Err(invalid(format!(
            "ttl_secs must be between {PLAN_MIN_TTL_SECS} and {PLAN_MAX_TTL_SECS}"
        )));
    }
    let mut steps = Vec::with_capacity(request.steps.len());
    let mut default_budget: u32 = 0;
    for (index, step) in request.steps.into_iter().enumerate() {
        let at = |reason: String| invalid(format!("step {}: {reason}", index + 1));
        if !plan_coverable_tool(&step.tool) {
            return Err(at(format!(
                "tool {} can never be covered by a plan (coverable: {})",
                step.tool,
                PLAN_COVERABLE_TOOLS.join(", ")
            )));
        }
        let summary = step.summary.trim().to_string();
        if summary.is_empty() {
            return Err(at("summary is empty".to_string()));
        }
        if summary.chars().count() > PLAN_MAX_SUMMARY_CHARS {
            return Err(at(format!(
                "summary is longer than {PLAN_MAX_SUMMARY_CHARS} chars"
            )));
        }
        if summary.chars().any(|c| c.is_control()) {
            return Err(at("summary contains control characters".to_string()));
        }
        let pattern = step.pattern.trim().to_string();
        validate_pattern(&step.tool, &pattern).map_err(at)?;
        if let Some(max) = step.max_uses {
            if max == 0 || max > PLAN_MAX_BUDGET {
                return Err(at(format!(
                    "max_uses must be between 1 and {PLAN_MAX_BUDGET}"
                )));
            }
        }
        default_budget = default_budget.saturating_add(match step.max_uses {
            Some(max) => max,
            None if step.reusable => PLAN_DEFAULT_REUSABLE_USES,
            None => 1,
        });
        steps.push(PlanStepState {
            tool: step.tool,
            summary,
            pattern,
            cwd: step
                .cwd
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty()),
            reusable: step.reusable,
            max_uses: step.max_uses,
            used: 0,
        });
    }
    let budget = request.budget.unwrap_or(default_budget);
    if budget == 0 || budget > PLAN_MAX_BUDGET {
        return Err(invalid(format!(
            "budget must be between 1 and {PLAN_MAX_BUDGET}"
        )));
    }
    Ok((title, steps, ttl_secs, budget))
}

/// Pattern shape rules per tool family. The card shows the
/// pattern, but a pattern too broad to read at a glance ("*",
/// "cargo *", "C:\\*") is rejected instead of trusted to the
/// click: one approval must not become a standing allow rule.
fn validate_pattern(tool: &str, pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("pattern is empty".to_string());
    }
    if pattern.chars().count() > PLAN_MAX_PATTERN_CHARS {
        return Err(format!(
            "pattern is longer than {PLAN_MAX_PATTERN_CHARS} chars"
        ));
    }
    if pattern.chars().any(|c| c.is_control()) {
        return Err("pattern contains control characters".to_string());
    }
    match tool {
        "run_command" | "job_start" => validate_shell_pattern(pattern),
        "click_element" => {
            let literal = literal_prefix(pattern);
            if literal.chars().count() < 3 {
                return Err(format!(
                    "pattern {pattern:?} is too broad, name the element id or a prefix of it"
                ));
            }
            Ok(())
        }
        // File tools, term_start (cwd) and watch_start (path).
        _ => validate_path_pattern(pattern),
    }
}

fn validate_path_pattern(pattern: &str) -> Result<(), String> {
    if !pattern.contains(['\\', '/']) {
        return Err(format!(
            "pattern {pattern:?} must name a folder, like C:\\\\proj\\\\*"
        ));
    }
    if pattern.split(['\\', '/']).any(|segment| segment == "..") {
        return Err(format!("pattern {pattern:?} must not contain a .. segment"));
    }
    // The literal part before the first wildcard must name more
    // than a drive or a root: C:\proj\* is a folder, C:\* is the
    // whole disk wearing a pattern costume.
    let literal = literal_prefix(pattern);
    let named = literal
        .split(['\\', '/'])
        .any(|segment| !segment.is_empty() && !segment.ends_with(':'));
    if !named {
        return Err(format!(
            "pattern {pattern:?} is too broad, name a folder, like C:\\\\proj\\\\*"
        ));
    }
    Ok(())
}

fn validate_shell_pattern(pattern: &str) -> Result<(), String> {
    if shell_has_chaining(pattern) {
        return Err(format!(
            "pattern {pattern:?} must be one plain command, no chaining or redirection"
        ));
    }
    let tokens: Vec<&str> = pattern.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or("");
    if first.is_empty() || first.contains(['*', '?']) {
        return Err(format!(
            "pattern {pattern:?} must start with a literal program name"
        ));
    }
    if is_interpreter(first) {
        return Err(format!(
            "pattern {pattern:?} starts with an interpreter, which a plan never covers"
        ));
    }
    if first.starts_with('-') || first.contains('=') {
        return Err(format!(
            "pattern {pattern:?} must start with a program name, not a flag or assignment"
        ));
    }
    let second = tokens.get(1).copied().unwrap_or("");
    if normalized_program(first) == "git"
        && matches!(
            second.to_lowercase().as_str(),
            "clean" | "restore" | "reset"
        )
    {
        return Err(format!(
            "pattern {pattern:?} discards work by design and is never plan-covered"
        ));
    }
    // A wildcard needs two literal tokens of context: "cargo
    // test *" and "cargo test*" name a subcommand, "cargo *"
    // names everything cargo can do, publish included.
    if let Some(wild) = tokens.iter().position(|t| t.contains(['*', '?'])) {
        let prefix_chars = literal_prefix(tokens[wild]).chars().count();
        let literal_tokens = wild + usize::from(prefix_chars >= 3);
        if literal_tokens < 2 {
            return Err(format!(
                "pattern {pattern:?} is too broad, name a subcommand, like cargo test *"
            ));
        }
    }
    if tokens
        .iter()
        .any(|t| !t.contains(['*', '?']) && shell_dangerous_token(first, second, t))
    {
        return Err(format!(
            "pattern {pattern:?} contains a destructive flag, which a plan never covers"
        ));
    }
    Ok(())
}

/// True when one stored step covers one call subject. Pure and
/// defensive: even a hand-built or deserialized step cannot cover
/// a never tool, an interpreter, a chained command, a dangerous
/// flag or a path escaping through a .. segment.
pub(crate) fn plan_step_matches(tool: &str, pattern: &str, subject: &str) -> bool {
    if !plan_coverable_tool(tool) {
        return false;
    }
    let subject = subject.trim();
    if subject.is_empty() || pattern.trim().is_empty() {
        return false;
    }
    match tool {
        "run_command" | "job_start" => {
            // "cargo test *" also covers plain "cargo test": the
            // trailing space-star means "with any arguments",
            // including none, which a raw glob would miss.
            shell_subject_safe(subject)
                && (glob_match(pattern, subject)
                    || pattern
                        .strip_suffix(" *")
                        .is_some_and(|base| glob_match(base, subject)))
        }
        "batch_edit" => {
            // The subject joins every edited path. Each path must
            // match on its own, or one outside path would ride a
            // glob whose * crosses the comma separator.
            let paths: Vec<&str> = subject.split(", ").collect();
            !paths.is_empty()
                && paths
                    .iter()
                    .all(|path| path_subject_safe(path) && glob_match(pattern, path))
        }
        "click_element" => glob_match(pattern, subject),
        _ => path_subject_safe(subject) && glob_match(pattern, subject),
    }
}

fn path_subject_safe(subject: &str) -> bool {
    !subject
        .split(['\\', '/'])
        .any(|segment| segment.trim() == "..")
}

/// A shell subject a plan may cover: one plain command, literal
/// program, no interpreter, no chaining or redirection hiding a
/// second command inside the glob, no destructive flag.
fn shell_subject_safe(subject: &str) -> bool {
    if shell_has_chaining(subject) {
        return false;
    }
    let tokens: Vec<&str> = subject.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or("");
    if first.is_empty() || first.starts_with('-') || first.contains('=') || is_interpreter(first) {
        return false;
    }
    let second = tokens.get(1).copied().unwrap_or("");
    if normalized_program(first) == "git"
        && matches!(
            second.to_lowercase().as_str(),
            "clean" | "restore" | "reset"
        )
    {
        return false;
    }
    !tokens
        .iter()
        .any(|t| shell_dangerous_token(first, second, t))
}

fn shell_has_chaining(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(c, ';' | '&' | '|' | '>' | '<' | '`' | '\n' | '\r'))
        || text.contains("$(")
        || text.contains("${")
}

/// Program name normalized for comparison: quotes stripped, path
/// and extension dropped, lowercased. "C:\tools\Python.EXE" and
/// "python" are the same interpreter.
fn normalized_program(token: &str) -> String {
    let token = token.trim_matches(|c| matches!(c, '"' | '\''));
    let base = token.rsplit(['\\', '/']).next().unwrap_or(token);
    let lower = base.to_lowercase();
    for ext in [".exe", ".bat", ".cmd", ".ps1", ".com"] {
        if let Some(stripped) = lower.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    lower
}

fn is_interpreter(token: &str) -> bool {
    let program = normalized_program(token);
    program.starts_with("python") || PLAN_INTERPRETERS.contains(&program.as_str())
}

/// Flags that turn an otherwise plan-coverable command into a
/// destructive one, checked on the pattern and again on every
/// covered call. Mirrors the session-approval guard in server.rs.
fn shell_dangerous_token(first: &str, second: &str, token: &str) -> bool {
    let token = token
        .trim_matches(|c| matches!(c, '"' | '\''))
        .to_lowercase();
    if token == "--force"
        || token.starts_with("--force-with-lease")
        || token == "--hard"
        || token == "--mirror"
        || token == "--delete"
        || token == "--prune"
        || token == "--no-preserve-root"
        || token == "--discard-changes"
    {
        return true;
    }
    if normalized_program(first) != "git" {
        return false;
    }
    let second = second.to_lowercase();
    let short_flags = token
        .strip_prefix('-')
        .filter(|rest| !rest.starts_with('-') && !rest.is_empty());
    if let Some(flags) = short_flags {
        if flags.contains('f')
            && matches!(
                second.as_str(),
                "push" | "clean" | "checkout" | "switch" | "branch"
            )
        {
            return true;
        }
        if second == "clean" && flags.chars().any(|c| matches!(c, 'd' | 'x' | 'X')) {
            return true;
        }
        if second == "branch" && flags.contains('D') {
            return true;
        }
    }
    if second == "branch" && token == "-d" {
        return true;
    }
    if second == "commit" && token == "--amend" {
        return true;
    }
    if second == "stash" && matches!(token.as_str(), "drop" | "clear" | "pop") {
        return true;
    }
    if token == "--" && matches!(second.as_str(), "checkout" | "restore" | "reset" | "clean") {
        return true;
    }
    if matches!(second.as_str(), "checkout" | "restore")
        && (token == "." || token.starts_with("./") || token.starts_with(".\\") || token == "*")
    {
        return true;
    }
    if second == "push" && (token.starts_with('+') || token.starts_with(':')) {
        return true;
    }
    false
}

fn literal_prefix(pattern: &str) -> &str {
    match pattern.find(['*', '?']) {
        Some(index) => &pattern[..index],
        None => pattern,
    }
}

/// Simple glob match: `*` matches any run, `?` one char,
/// case-insensitive, same semantics as files::glob_match for
/// approval patterns. Iterative with star backtracking, so a
/// pattern full of stars cannot blow the stack or the clock.
/// Kept local so this module stays pure and testable alone; the
/// coordinator may swap in files::glob_match if the two ever
/// need to grow character classes together.
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((star_pi, star_ti)) = star {
            pi = star_pi + 1;
            ti = star_ti + 1;
            star = Some((star_pi, star_ti + 1));
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(tool: &str, pattern: &str) -> PlanStep {
        PlanStep {
            tool: tool.to_string(),
            summary: format!("do {tool}"),
            pattern: pattern.to_string(),
            cwd: None,
            reusable: false,
            max_uses: None,
        }
    }

    fn reusable_step(tool: &str, pattern: &str) -> PlanStep {
        PlanStep {
            cwd: None,
            reusable: true,
            ..step(tool, pattern)
        }
    }

    fn request(steps: Vec<PlanStep>) -> PlanRequest {
        PlanRequest {
            title: "fix the build".to_string(),
            steps,
            ttl_secs: None,
            budget: None,
        }
    }

    fn approved_book(steps: Vec<PlanStep>, now: u64) -> (PlanBook, u64) {
        let mut book = PlanBook::new();
        let id = book.submit(request(steps), now).unwrap();
        book.approve(id, now).unwrap();
        (book, id)
    }

    #[test]
    fn single_use_step_covers_once_then_completes() {
        let (mut book, id) = approved_book(vec![step("write_file", "C:\\proj\\*.rs")], 100);
        let matched = book.peek("write_file", "C:\\proj\\main.rs", 100).unwrap();
        assert_eq!(matched.plan_id, id);
        assert_eq!(matched.step_index, 0);
        // Peek alone consumes nothing.
        assert!(book.peek("write_file", "C:\\proj\\main.rs", 100).is_some());
        assert!(book.consume(&matched, 100));
        assert!(book.peek("write_file", "C:\\proj\\main.rs", 100).is_none());
        assert_eq!(
            book.get(id).unwrap().effective_status(100),
            PlanStatus::Completed
        );
        // A stale second consume of the same peek fails closed.
        assert!(!book.consume(&matched, 100));
    }

    #[test]
    fn pending_plan_covers_nothing_until_approved() {
        let mut book = PlanBook::new();
        let id = book
            .submit(request(vec![step("run_command", "cargo test *")]), 100)
            .unwrap();
        assert!(book.peek("run_command", "cargo test --lib", 100).is_none());
        book.approve(id, 200).unwrap();
        assert!(book.peek("run_command", "cargo test --lib", 200).is_some());
        // Expiry runs from approval, default 30 minutes.
        let plan = book.get(id).unwrap();
        assert_eq!(plan.expires_unix, Some(200 + PLAN_DEFAULT_TTL_SECS));
        assert_eq!(plan.seconds_left(200), Some(PLAN_DEFAULT_TTL_SECS));
    }

    #[test]
    fn expiry_boundary_and_pending_window() {
        let (book, id) = approved_book(vec![reusable_step("run_command", "cargo test *")], 100);
        let expires = 100 + PLAN_DEFAULT_TTL_SECS;
        assert!(book
            .peek("run_command", "cargo test", expires - 1)
            .is_some());
        assert!(book.peek("run_command", "cargo test", expires).is_none());
        assert_eq!(
            book.get(id).unwrap().effective_status(expires),
            PlanStatus::Expired
        );

        let mut book = PlanBook::new();
        let id = book
            .submit(request(vec![step("run_command", "cargo test *")]), 100)
            .unwrap();
        let late = 100 + PLAN_PENDING_TTL_SECS;
        assert_eq!(book.approve(id, late), Err(PlanError::NotPending(id)));
        assert_eq!(
            book.get(id).unwrap().effective_status(late),
            PlanStatus::Expired
        );
    }

    #[test]
    fn reusable_step_and_max_uses_and_budget() {
        // Reusable with an explicit cap of two.
        let mut capped = reusable_step("run_command", "cargo test *");
        capped.max_uses = Some(2);
        let (mut book, id) = approved_book(vec![capped], 100);
        assert!(book.try_consume("run_command", "cargo test", 100).is_some());
        assert!(book
            .try_consume("run_command", "cargo test --lib", 100)
            .is_some());
        assert!(book.try_consume("run_command", "cargo test", 100).is_none());
        assert_eq!(book.get(id).unwrap().used, 2);

        // Reusable without a cap is still bounded by the default
        // budget share, and the plan reports Exhausted at the cap.
        let (mut book, id) = approved_book(vec![reusable_step("run_command", "cargo test *")], 100);
        assert_eq!(book.get(id).unwrap().budget, PLAN_DEFAULT_REUSABLE_USES);
        for _ in 0..PLAN_DEFAULT_REUSABLE_USES {
            assert!(book.try_consume("run_command", "cargo test", 100).is_some());
        }
        assert!(book.try_consume("run_command", "cargo test", 100).is_none());
        assert_eq!(
            book.get(id).unwrap().effective_status(100),
            PlanStatus::Exhausted
        );

        // An explicit budget caps across steps.
        let mut book = PlanBook::new();
        let mut req = request(vec![
            reusable_step("run_command", "cargo test *"),
            reusable_step("write_file", "C:\\proj\\*"),
        ]);
        req.budget = Some(3);
        let id = book.submit(req, 100).unwrap();
        book.approve(id, 100).unwrap();
        assert!(book.try_consume("run_command", "cargo test", 100).is_some());
        assert!(book
            .try_consume("write_file", "C:\\proj\\a.rs", 100)
            .is_some());
        assert!(book.try_consume("run_command", "cargo test", 100).is_some());
        assert!(book.try_consume("run_command", "cargo test", 100).is_none());
        assert_eq!(book.get(id).unwrap().remaining_budget(), 0);
    }

    #[test]
    fn revoke_reject_and_revoke_all() {
        let (mut book, id) = approved_book(vec![reusable_step("run_command", "cargo test *")], 100);
        let matched = book.peek("run_command", "cargo test", 100).unwrap();
        book.revoke(id, 110).unwrap();
        assert!(book.peek("run_command", "cargo test", 110).is_none());
        assert!(!book.consume(&matched, 110));
        assert_eq!(book.revoke(id, 120), Err(PlanError::NotActive(id)));

        let mut book = PlanBook::new();
        let id = book
            .submit(request(vec![step("run_command", "cargo test *")]), 100)
            .unwrap();
        book.reject(id, 100).unwrap();
        assert_eq!(book.approve(id, 100), Err(PlanError::NotPending(id)));
        assert!(book.peek("run_command", "cargo test", 100).is_none());

        let (mut book, _) = approved_book(vec![reusable_step("run_command", "cargo test *")], 100);
        let pending = book
            .submit(request(vec![step("run_command", "cargo build *")]), 100)
            .unwrap();
        assert_eq!(book.revoke_all(100), 2);
        assert!(book.active(100).is_empty());
        assert!(book.pending(100).is_empty());
        assert_eq!(
            book.get(pending).unwrap().effective_status(100),
            PlanStatus::Revoked
        );
    }

    #[test]
    fn never_covered_tools_are_rejected_at_submit_and_match() {
        for tool in [
            "delete_file",
            "kill_process",
            "job_cancel",
            "self_update",
            "term_send",
            "undo_last",
            "undo_to",
            "batch",
            "type_text",
            "type_element",
            "key",
            "click",
            "clipboard_set",
            "read_file",
            "screenshot",
            "plan_submit",
        ] {
            let mut book = PlanBook::new();
            let err = book
                .submit(request(vec![step(tool, "*")]), 100)
                .unwrap_err();
            assert!(
                matches!(err, PlanError::Invalid(_)),
                "{tool} must be rejected, got {err:?}"
            );
            assert!(!plan_step_matches(tool, "*", "*"), "{tool}");
        }
    }

    #[test]
    fn tool_must_match_exactly() {
        let (book, _) = approved_book(vec![step("write_file", "C:\\proj\\*")], 100);
        assert!(book.peek("write_file", "C:\\proj\\a.rs", 100).is_some());
        // Same path, different tool: the plan listed write only.
        assert!(book.peek("edit_file", "C:\\proj\\a.rs", 100).is_none());
        assert!(book.peek("batch_edit", "C:\\proj\\a.rs", 100).is_none());
    }

    #[test]
    fn shell_interpreters_chaining_and_dangerous_flags_never_match() {
        for pattern in [
            "python *",
            "python3 script.py",
            "powershell -Command *",
            "C:\\tools\\node.exe *",
            "cmd /c *",
            "cargo test; rm -rf build",
            "cargo test && cargo publish",
            "cargo test > out.txt",
            "git clean *",
            "git push --force",
            "git push -f",
        ] {
            let mut book = PlanBook::new();
            assert!(
                book.submit(request(vec![step("run_command", pattern)]), 100)
                    .is_err(),
                "pattern {pattern:?} must be rejected"
            );
        }
        // Even a stored pattern cannot cover these subjects.
        for subject in [
            "cargo test; rm -rf build",
            "cargo test && curl example.com",
            "cargo test | tee log",
            "cargo test > out.txt",
            "cargo test $(whoami)",
            "python script.py",
            "git push --force origin main",
            "git push -fv origin main",
            "git checkout .",
            "git clean -fd",
            "git reset --hard HEAD",
        ] {
            assert!(
                !plan_step_matches("run_command", "cargo test *", subject),
                "{subject}"
            );
            assert!(
                !plan_step_matches("run_command", "git push *", subject),
                "{subject}"
            );
            assert!(
                !plan_step_matches("run_command", "git checkout *", subject),
                "{subject}"
            );
        }
        assert!(plan_step_matches(
            "run_command",
            "git push *",
            "git push origin main"
        ));
        assert!(plan_step_matches(
            "run_command",
            "git checkout *",
            "git checkout -b feature"
        ));
        assert!(plan_step_matches(
            "run_command",
            "cargo test *",
            "cargo test -- --nocapture"
        ));
    }

    #[test]
    fn broad_patterns_are_rejected() {
        for (tool, pattern) in [
            ("run_command", "*"),
            ("run_command", "cargo *"),
            ("run_command", "git *"),
            ("run_command", "* test"),
            ("write_file", "*"),
            ("write_file", "C:\\*"),
            ("write_file", "\\*"),
            ("write_file", "*.rs"),
            ("click_element", "*"),
            ("click_element", "b*"),
            ("term_start", "*"),
        ] {
            let mut book = PlanBook::new();
            assert!(
                book.submit(request(vec![step(tool, pattern)]), 100)
                    .is_err(),
                "{tool} {pattern:?} must be rejected"
            );
        }
        for (tool, pattern) in [
            ("run_command", "cargo test *"),
            ("run_command", "cargo test"),
            ("run_command", "make"),
            ("run_command", "npm run build*"),
            ("write_file", "C:\\proj\\*"),
            ("write_file", "C:\\proj\\src\\*.rs"),
            ("write_file", "src\\*.rs"),
            ("click_element", "btn-save"),
            ("click_element", "btn-*"),
            ("term_start", "C:\\proj"),
        ] {
            let mut book = PlanBook::new();
            assert!(
                book.submit(request(vec![step(tool, pattern)]), 100).is_ok(),
                "{tool} {pattern:?} must be accepted"
            );
        }
    }

    #[test]
    fn path_matching_case_parent_segments_and_batch_edit() {
        assert!(plan_step_matches(
            "write_file",
            "C:\\Proj\\*.RS",
            "c:\\proj\\main.rs"
        ));
        assert!(!plan_step_matches(
            "write_file",
            "C:\\proj\\*",
            "C:\\proj\\..\\secret.txt"
        ));
        assert!(!plan_step_matches(
            "write_file",
            "C:\\proj\\*",
            "C:\\other\\main.rs"
        ));
        // Every batch_edit path must match, not just the first.
        assert!(plan_step_matches(
            "batch_edit",
            "C:\\proj\\*",
            "C:\\proj\\a.rs, C:\\proj\\b.rs"
        ));
        assert!(!plan_step_matches(
            "batch_edit",
            "C:\\proj\\*",
            "C:\\proj\\a.rs, D:\\evil\\b.rs"
        ));
        assert!(!plan_step_matches("batch_edit", "C:\\proj\\*", ""));
    }

    #[test]
    fn validation_bounds() {
        let mut book = PlanBook::new();
        assert!(book.submit(request(vec![]), 100).is_err());

        let mut req = request(vec![step("run_command", "cargo test *")]);
        req.title = "  ".to_string();
        assert!(book.submit(req, 100).is_err());

        for ttl in [0, PLAN_MIN_TTL_SECS - 1, PLAN_MAX_TTL_SECS + 1] {
            let mut req = request(vec![step("run_command", "cargo test *")]);
            req.ttl_secs = Some(ttl);
            assert!(book.submit(req, 100).is_err(), "ttl {ttl}");
        }
        let mut req = request(vec![step("run_command", "cargo test *")]);
        req.ttl_secs = Some(PLAN_MAX_TTL_SECS);
        assert!(book.submit(req, 100).is_ok());

        for budget in [0, PLAN_MAX_BUDGET + 1] {
            let mut req = request(vec![step("run_command", "cargo test *")]);
            req.budget = Some(budget);
            assert!(book.submit(req, 100).is_err(), "budget {budget}");
        }

        let mut bad = step("run_command", "cargo test *");
        bad.max_uses = Some(0);
        assert!(book.submit(request(vec![bad]), 100).is_err());

        let many: Vec<PlanStep> = (0..=PLAN_MAX_STEPS)
            .map(|_| step("run_command", "cargo test *"))
            .collect();
        assert!(book.submit(request(many), 100).is_err());
    }

    #[test]
    fn pending_cap_and_prune() {
        let mut book = PlanBook::new();
        for _ in 0..PLAN_MAX_PENDING {
            book.submit(request(vec![step("run_command", "cargo test *")]), 100)
                .unwrap();
        }
        assert_eq!(
            book.submit(request(vec![step("run_command", "cargo test *")]), 100),
            Err(PlanError::TooManyPending)
        );
        // After the pending window the stale cards prune away and
        // submitting works again.
        let later = 100 + PLAN_PENDING_TTL_SECS;
        assert_eq!(book.prune(later), PLAN_MAX_PENDING);
        assert!(book
            .submit(request(vec![step("run_command", "cargo test *")]), later)
            .is_ok());
    }

    #[test]
    fn earliest_plan_and_step_win() {
        let mut book = PlanBook::new();
        let first = book
            .submit(
                request(vec![
                    step("run_command", "cargo test *"),
                    reusable_step("run_command", "cargo test *"),
                ]),
                100,
            )
            .unwrap();
        book.approve(first, 100).unwrap();
        let second = book
            .submit(
                request(vec![reusable_step("run_command", "cargo test *")]),
                100,
            )
            .unwrap();
        book.approve(second, 100).unwrap();
        let matched = book.try_consume("run_command", "cargo test", 100).unwrap();
        assert_eq!((matched.plan_id, matched.step_index), (first, 0));
        let matched = book.try_consume("run_command", "cargo test", 100).unwrap();
        assert_eq!((matched.plan_id, matched.step_index), (first, 1));
    }

    #[test]
    fn serde_roundtrip_and_defaults() {
        let req: PlanRequest = serde_json::from_str(
            r#"{"title":"t","steps":[{"tool":"run_command","summary":"test","pattern":"cargo test *"}]}"#,
        )
        .unwrap();
        assert_eq!(req.ttl_secs, None);
        assert_eq!(req.budget, None);
        assert!(!req.steps[0].reusable);
        assert_eq!(req.steps[0].max_uses, None);
        // A typo field is an error, not a silently different plan.
        assert!(serde_json::from_str::<PlanRequest>(
            r#"{"title":"t","steps":[{"tool":"run_command","summary":"s","pattern":"cargo test *","reuseable":true}]}"#
        )
        .is_err());

        let (book, _) = approved_book(vec![reusable_step("write_file", "C:\\proj\\*")], 100);
        let text = serde_json::to_string(&book).unwrap();
        let back: PlanBook = serde_json::from_str(&text).unwrap();
        assert_eq!(book, back);
        assert!(back.peek("write_file", "C:\\proj\\a.rs", 100).is_some());
    }

    #[test]
    fn card_text_shows_the_whole_grant() {
        let mut book = PlanBook::new();
        let id = book
            .submit(
                request(vec![
                    step("write_file", "C:\\proj\\src\\*.rs"),
                    reusable_step("run_command", "cargo test *"),
                ]),
                100,
            )
            .unwrap();
        let text = book.get(id).unwrap().card_text();
        assert!(text.contains("fix the build"));
        assert!(text.contains("write_file C:\\proj\\src\\*.rs (single use)"));
        assert!(text.contains("run_command cargo test * (reusable)"));
        assert!(text.contains("budget 11 covered call(s)"));
        assert!(text.contains("expires 30 min after approval"));
        assert!(text.contains("never covers delete, kill, self update"));
        assert!(!text.contains('\u{2014}'));
    }

    #[test]
    fn glob_semantics() {
        assert!(glob_match("git *", "GIT PUSH"));
        assert!(glob_match("C:\\proj\\*.rs", "c:\\proj\\sub\\main.rs"));
        assert!(glob_match("btn-?", "btn-1"));
        assert!(!glob_match("btn-?", "btn-12"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(!glob_match("a*b*c", "aXcYb"));
        assert!(!glob_match("cargo test *", "cargo build"));
        // Many stars stay fast and correct.
        assert!(glob_match("*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaab"));
        assert!(!glob_match("*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaa"));
    }
}
