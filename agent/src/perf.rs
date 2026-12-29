//! Tool latency budget and observed percentiles for health.
//! Budgets are targets for local agent work, excluding network,
//! approval wait and the command or GUI action itself where the
//! tool is inherently long. Health reports observed values; it
//! never claims the budget is met without samples.
//!
//! Samples are kept per class (health, read tool, screenshot,
//! other tool) so one slow class cannot hide inside another
//! class percentile. The legacy `record` entry point cannot know
//! the tool or the approval wait, so its samples land in the
//! generic tool series and do include approval wait; callers
//! that know both should use `record_excluding`, and the health
//! handler should use `record_health`. The health note states
//! this plainly instead of implying every series is measured
//! the same way.

use std::collections::VecDeque;

pub const API_VERSION: u32 = 1;
pub const HEALTH_BUDGET_MS: u64 = 250;
pub const READ_TOOL_BUDGET_MS: u64 = 1000;
pub const SCREENSHOT_BUDGET_MS: u64 = 2000;

const SERIES_CAP: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerfClass {
    Health,
    ReadTool,
    Screenshot,
    Tool,
}

impl PerfClass {
    /// Class by tool name. Long-poll reads (term_read,
    /// watch_poll, wait_for_visual_change) wait on purpose, so
    /// they count as generic tools, not read tools, and cannot
    /// blow the read budget by design. Unknown tools are
    /// generic tools.
    pub fn for_tool(tool: &str) -> PerfClass {
        match tool {
            "health" => PerfClass::Health,
            "screenshot" => PerfClass::Screenshot,
            "list_windows" | "list_dir" | "read_file" | "stat" | "search_files" | "grep_files"
            | "command_output" | "update_check" | "term_status" | "job_list" | "job_status"
            | "job_output" | "list_processes" | "ui_tree" | "find_element" | "clipboard_get"
            | "list_monitors" | "checkpoint_list" | "glob_files" | "repo_map" | "history"
            | "plan_status" => PerfClass::ReadTool,
            _ => PerfClass::Tool,
        }
    }
}

#[derive(Clone, Default)]
struct Series {
    samples_ms: VecDeque<u64>,
}

impl Series {
    fn record(&mut self, ms: u64) {
        if self.samples_ms.len() >= SERIES_CAP {
            self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(ms);
    }

    fn percentile(&self, pct: usize) -> Option<u64> {
        percentile_of(self.samples_ms.iter().copied(), pct)
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "samples": self.samples_ms.len(),
            "p50": self.percentile(50),
            "p95": self.percentile(95),
            "max": self.samples_ms.iter().max().copied()
        })
    }
}

fn percentile_of(samples: impl Iterator<Item = u64>, pct: usize) -> Option<u64> {
    let mut v: Vec<u64> = samples.collect();
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let idx = ((pct * v.len()).div_ceil(100)).saturating_sub(1);
    Some(v[idx])
}

#[derive(Clone, Default)]
pub struct Perf {
    health: Series,
    read_tool: Series,
    screenshot: Series,
    tool: Series,
    /// Samples recorded through `record_excluding`, whose value
    /// has the approval wait subtracted. Reported so the note
    /// can stay truthful about the mixed legacy samples.
    approval_excluded_samples: u64,
}

impl Perf {
    fn series_mut(&mut self, class: PerfClass) -> &mut Series {
        match class {
            PerfClass::Health => &mut self.health,
            PerfClass::ReadTool => &mut self.read_tool,
            PerfClass::Screenshot => &mut self.screenshot,
            PerfClass::Tool => &mut self.tool,
        }
    }

    /// Legacy entry point: no tool name, no approval split.
    /// The sample lands in the generic tool series and includes
    /// whatever approval wait the caller measured.
    pub fn record(&mut self, ms: u64) {
        self.tool.record(ms);
    }

    pub fn record_class(&mut self, class: PerfClass, ms: u64) {
        self.series_mut(class).record(ms);
    }

    /// One health call, measured by the health handler itself.
    /// Until a caller records these, the health series reports
    /// zero samples and null percentiles, not a borrowed value.
    pub fn record_health(&mut self, ms: u64) {
        self.health.record(ms);
    }

    /// One tool call with the approval-card wait subtracted, so
    /// the observed value is agent work, matching the budget
    /// definition. `total_ms` is wall time for the whole call,
    /// `approval_wait_ms` the part spent waiting for a human.
    pub fn record_excluding(&mut self, tool: &str, total_ms: u64, approval_wait_ms: u64) {
        let ms = total_ms.saturating_sub(approval_wait_ms);
        self.series_mut(PerfClass::for_tool(tool)).record(ms);
        self.approval_excluded_samples += 1;
    }

    pub fn health_json(&self) -> serde_json::Value {
        // Combined tool view kept for existing readers: read,
        // screenshot and generic tool samples together, health
        // excluded. The per-class series below are the honest
        // breakdown behind it.
        let combined: Vec<u64> = self
            .read_tool
            .samples_ms
            .iter()
            .chain(self.screenshot.samples_ms.iter())
            .chain(self.tool.samples_ms.iter())
            .copied()
            .collect();
        serde_json::json!({
            "budget_ms": {
                "health": HEALTH_BUDGET_MS,
                "read_tool": READ_TOOL_BUDGET_MS,
                "screenshot": SCREENSHOT_BUDGET_MS
            },
            "observed_tool_ms": {
                "samples": combined.len(),
                "p50": percentile_of(combined.iter().copied(), 50),
                "p95": percentile_of(combined.iter().copied(), 95),
                "max": combined.iter().max().copied()
            },
            "observed_ms": {
                "health": self.health.json(),
                "read_tool": self.read_tool.json(),
                "screenshot": self.screenshot.json(),
                "tool": self.tool.json()
            },
            "approval_excluded_samples": self.approval_excluded_samples,
            "note": "per-class observed values; health is measured only when the health handler records it, legacy record() samples include approval wait, record_excluding samples do not; network transport is outside the agent"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn percentiles_need_samples() {
        let mut p = Perf::default();
        assert_eq!(
            p.health_json()["observed_tool_ms"]["p95"],
            serde_json::Value::Null
        );
        assert_eq!(p.health_json()["observed_ms"]["health"]["samples"], 0);
        for ms in [10, 20, 30, 100] {
            p.record(ms);
        }
        assert_eq!(p.tool.percentile(50), Some(20));
        assert_eq!(p.tool.percentile(95), Some(100));
    }

    #[test]
    fn classes_are_separate_and_approval_wait_is_excluded() {
        let mut p = Perf::default();
        p.record_health(5);
        p.record_excluding("read_file", 120, 100);
        p.record_excluding("screenshot", 900, 0);
        // A minute on an approval card must not read as a
        // minute of agent work.
        p.record_excluding("run_command", 60_050, 60_000);
        // Long-poll reads are not read-tool samples.
        p.record_excluding("term_read", 5_000, 0);
        let json = p.health_json();
        assert_eq!(json["observed_ms"]["health"]["p95"], 5);
        assert_eq!(json["observed_ms"]["read_tool"]["p95"], 20);
        assert_eq!(json["observed_ms"]["screenshot"]["p95"], 900);
        assert_eq!(json["observed_ms"]["tool"]["samples"], 2);
        assert_eq!(json["observed_ms"]["tool"]["max"], 5_000);
        assert_eq!(json["approval_excluded_samples"], 4);
        // Combined view excludes health.
        assert_eq!(json["observed_tool_ms"]["samples"], 4);
    }
}
