//! Thread-safe Prometheus text exposition (`GET /metrics`) observability counters for
//! `cloud-sql-mcp` and the embedded Stateless HTTP Data API.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Atomic Prometheus observability counters for MCP & Stateless HTTP Data API traffic.
#[derive(Debug, Default, Clone)]
pub struct McpMetrics {
    inner: Arc<McpMetricsInner>,
}

#[derive(Debug, Default)]
struct McpMetricsInner {
    mcp_requests_total: AtomicU64,
    tool_calls_ok: AtomicU64,
    tool_calls_err: AtomicU64,
    resource_reads_total: AtomicU64,
    prompt_gets_total: AtomicU64,
    data_api_requests_total: AtomicU64,
    data_api_errors_total: AtomicU64,
    endpoint_cache_hits: AtomicU64,
    endpoint_cache_misses: AtomicU64,
    auth_failures_total: AtomicU64,
    firewall_denials_total: AtomicU64,
    prompt_injections_neutralized: AtomicU64,
    query_duration_ms_sum: AtomicU64,
    query_duration_ms_count: AtomicU64,
}

impl McpMetrics {
    /// Create a fresh zeroed [`McpMetrics`] registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Increment total JSON-RPC MCP requests handled.
    pub fn inc_mcp_request(&self) {
        self.inner
            .mcp_requests_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a completed `tools/call` invocation (`ok` vs `isError: true`).
    pub fn record_tool_call(&self, is_error: bool, duration_ms: u64) {
        if is_error {
            self.inner.tool_calls_err.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inner.tool_calls_ok.fetch_add(1, Ordering::Relaxed);
        }
        self.inner
            .query_duration_ms_sum
            .fetch_add(duration_ms, Ordering::Relaxed);
        self.inner
            .query_duration_ms_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment `resources/read` count.
    pub fn inc_resource_read(&self) {
        self.inner
            .resource_reads_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment `prompts/get` count.
    pub fn inc_prompt_get(&self) {
        self.inner.prompt_gets_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an HTTP Data API request (`/v1/*`).
    pub fn record_data_api(&self, is_error: bool, duration_ms: u64) {
        self.inner
            .data_api_requests_total
            .fetch_add(1, Ordering::Relaxed);
        if is_error {
            self.inner
                .data_api_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.inner
            .query_duration_ms_sum
            .fetch_add(duration_ms, Ordering::Relaxed);
        self.inner
            .query_duration_ms_count
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a declarative named endpoint cache hit or miss.
    pub fn record_endpoint_cache(&self, hit: bool) {
        if hit {
            self.inner
                .endpoint_cache_hits
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.inner
                .endpoint_cache_misses
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increment HTTP Bearer authentication failure count (`401`).
    pub fn inc_auth_failure(&self) {
        self.inner
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increment AI Database Firewall denial count.
    pub fn inc_firewall_denial(&self) {
        self.inner
            .firewall_denials_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Add count of neutralized indirect prompt injections.
    pub fn add_prompt_injections(&self, count: u64) {
        if count > 0 {
            self.inner
                .prompt_injections_neutralized
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Render all counters in Prometheus text exposition format (`0.0.4`).
    pub fn render_prometheus(&self) -> String {
        let i = &self.inner;
        let mcp_req = i.mcp_requests_total.load(Ordering::Relaxed);
        let tc_ok = i.tool_calls_ok.load(Ordering::Relaxed);
        let tc_err = i.tool_calls_err.load(Ordering::Relaxed);
        let res_reads = i.resource_reads_total.load(Ordering::Relaxed);
        let prompt_gets = i.prompt_gets_total.load(Ordering::Relaxed);
        let da_req = i.data_api_requests_total.load(Ordering::Relaxed);
        let da_err = i.data_api_errors_total.load(Ordering::Relaxed);
        let ch_hit = i.endpoint_cache_hits.load(Ordering::Relaxed);
        let ch_miss = i.endpoint_cache_misses.load(Ordering::Relaxed);
        let auth_fail = i.auth_failures_total.load(Ordering::Relaxed);
        let fw_deny = i.firewall_denials_total.load(Ordering::Relaxed);
        let inj = i.prompt_injections_neutralized.load(Ordering::Relaxed);
        let dur_sum = i.query_duration_ms_sum.load(Ordering::Relaxed);
        let dur_cnt = i.query_duration_ms_count.load(Ordering::Relaxed);

        format!(
            concat!(
                "# HELP cloud_sql_mcp_requests_total Total MCP JSON-RPC requests handled.\n",
                "# TYPE cloud_sql_mcp_requests_total counter\n",
                "cloud_sql_mcp_requests_total {mcp_req}\n",
                "# HELP cloud_sql_mcp_tool_calls_total Total MCP tool invocations by outcome.\n",
                "# TYPE cloud_sql_mcp_tool_calls_total counter\n",
                "cloud_sql_mcp_tool_calls_total{{outcome=\"ok\"}} {tc_ok}\n",
                "cloud_sql_mcp_tool_calls_total{{outcome=\"error\"}} {tc_err}\n",
                "# HELP cloud_sql_mcp_resource_reads_total Total MCP resources/read calls.\n",
                "# TYPE cloud_sql_mcp_resource_reads_total counter\n",
                "cloud_sql_mcp_resource_reads_total {res_reads}\n",
                "# HELP cloud_sql_mcp_prompt_gets_total Total MCP prompts/get calls.\n",
                "# TYPE cloud_sql_mcp_prompt_gets_total counter\n",
                "cloud_sql_mcp_prompt_gets_total {prompt_gets}\n",
                "# HELP cloud_sql_mcp_data_api_requests_total Total HTTP Data API requests.\n",
                "# TYPE cloud_sql_mcp_data_api_requests_total counter\n",
                "cloud_sql_mcp_data_api_requests_total {da_req}\n",
                "# HELP cloud_sql_mcp_data_api_errors_total Total HTTP Data API error responses.\n",
                "# TYPE cloud_sql_mcp_data_api_errors_total counter\n",
                "cloud_sql_mcp_data_api_errors_total {da_err}\n",
                "# HELP cloud_sql_mcp_endpoint_cache_total Declarative named endpoint cache lookups.\n",
                "# TYPE cloud_sql_mcp_endpoint_cache_total counter\n",
                "cloud_sql_mcp_endpoint_cache_total{{result=\"hit\"}} {ch_hit}\n",
                "cloud_sql_mcp_endpoint_cache_total{{result=\"miss\"}} {ch_miss}\n",
                "# HELP cloud_sql_mcp_auth_failures_total Total HTTP 401 Bearer auth rejections.\n",
                "# TYPE cloud_sql_mcp_auth_failures_total counter\n",
                "cloud_sql_mcp_auth_failures_total {auth_fail}\n",
                "# HELP cloud_sql_mcp_firewall_denials_total Total AI Database Firewall denials.\n",
                "# TYPE cloud_sql_mcp_firewall_denials_total counter\n",
                "cloud_sql_mcp_firewall_denials_total {fw_deny}\n",
                "# HELP cloud_sql_mcp_prompt_injections_neutralized_total Total indirect prompt injections neutralized.\n",
                "# TYPE cloud_sql_mcp_prompt_injections_neutralized_total counter\n",
                "cloud_sql_mcp_prompt_injections_neutralized_total {inj}\n",
                "# HELP cloud_sql_mcp_query_duration_ms_sum Cumulative execution latency in milliseconds.\n",
                "# TYPE cloud_sql_mcp_query_duration_ms_sum counter\n",
                "cloud_sql_mcp_query_duration_ms_sum {dur_sum}\n",
                "# HELP cloud_sql_mcp_query_duration_ms_count Total timed query/tool executions.\n",
                "# TYPE cloud_sql_mcp_query_duration_ms_count counter\n",
                "cloud_sql_mcp_query_duration_ms_count {dur_cnt}\n"
            ),
            mcp_req = mcp_req,
            tc_ok = tc_ok,
            tc_err = tc_err,
            res_reads = res_reads,
            prompt_gets = prompt_gets,
            da_req = da_req,
            da_err = da_err,
            ch_hit = ch_hit,
            ch_miss = ch_miss,
            auth_fail = auth_fail,
            fw_deny = fw_deny,
            inj = inj,
            dur_sum = dur_sum,
            dur_cnt = dur_cnt,
        )
    }
}
