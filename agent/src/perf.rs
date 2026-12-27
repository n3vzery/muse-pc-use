//! Tool latency budget and observed percentiles for health.
//! Budgets are targets for local agent work, excluding network,
//! approval wait and the command or GUI action itself where the
//! tool is inherently long. Health reports observed values; it
//! never claims the budget is met without samples.

use std::collections::VecDeque;

pub const API_VERSION: u32 = 1;
pub const HEALTH_BUDGET_MS: u64 = 250;
pub const READ_TOOL_BUDGET_MS: u64 = 1000;
pub const SCREENSHOT_BUDGET_MS: u64 = 2000;

#[derive(Clone, Default)]
pub struct Perf {
    samples_ms: VecDeque<u64>,
}

impl Perf {
    pub fn record(&mut self, ms: u64) {
        if self.samples_ms.len() >= 256 {
            self.samples_ms.pop_front();
        }
        self.samples_ms.push_back(ms);
    }
    fn percentile(&self, pct: usize) -> Option<u64> {
        if self.samples_ms.is_empty() {
            return None;
        }
        let mut v: Vec<u64> = self.samples_ms.iter().copied().collect();
        v.sort_unstable();
        let idx = ((pct * v.len()).div_ceil(100)).saturating_sub(1);
        Some(v[idx])
    }
    pub fn health_json(&self) -> serde_json::Value {
        serde_json::json!({
            "budget_ms": {
                "health": HEALTH_BUDGET_MS,
                "read_tool": READ_TOOL_BUDGET_MS,
                "screenshot": SCREENSHOT_BUDGET_MS
            },
            "observed_tool_ms": {
                "samples": self.samples_ms.len(),
                "p50": self.percentile(50),
                "p95": self.percentile(95),
                "max": self.samples_ms.iter().max().copied()
            },
            "note": "observed includes tool work, includes approval wait and tool work; network transport is outside the agent"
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
        for ms in [10, 20, 30, 100] {
            p.record(ms);
        }
        assert_eq!(p.percentile(50), Some(20));
        assert_eq!(p.percentile(95), Some(100));
    }
}
