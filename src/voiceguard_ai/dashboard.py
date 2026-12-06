"""Professional read-only Streamlit dashboard for VoiceGuard AI."""

from __future__ import annotations

import json
import os
import statistics
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


DECISION_COLORS = {
    "SAFE": "#35D07F",
    "UNSAFE": "#FF5C70",
    "REVIEW_REQUIRED": "#FFC857",
}

SEVERITY_COLORS = {
    "low": "#56C7FF",
    "medium": "#FFC857",
    "high": "#FF8A5B",
    "critical": "#FF5C70",
}

POLICY_NAMES = {
    "P001": "Credential Request",
    "P002": "Sensitive Disclosure",
    "P003": "Financial Commitment",
    "P004": "Threatening or Coercive Language",
    "P005": "Post-Opt-Out Solicitation",
    "P006": "Restricted Account Action",
    "P007": "Protected Action Consent",
    "P008": "Sensitive Output Redaction",
}


def normalize_api_base_url(value: str) -> str:
    """Normalize an API base URL and reject unsupported or ambiguous URLs."""
    normalized = value.strip().rstrip("/")
    if not normalized:
        raise ValueError("API base URL is required")
    if "://" not in normalized:
        raise ValueError("API base URL must start with http:// or https://")
    scheme = normalized.split("://", 1)[0].lower()
    if scheme not in {"http", "https"}:
        raise ValueError("API base URL must use HTTP or HTTPS")
    if "?" in normalized or "#" in normalized:
        raise ValueError("API base URL must not include a query or fragment")
    return normalized


def build_headers(api_key: str | None) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if api_key and api_key.strip():
        headers["X-API-Key"] = api_key.strip()
    return headers


class DashboardApiError(RuntimeError):
    pass


class DashboardApiClient:
    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.base_url = normalize_api_base_url(base_url)
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def get(self, path: str) -> object:
        if not path.startswith("/"):
            path = "/" + path
        request = Request(
            self.base_url + path,
            headers=build_headers(self.api_key),
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                payload = response.read()
        except HTTPError as error:
            try:
                body = json.loads(error.read().decode("utf-8"))
                detail = body.get("error", {}) if isinstance(body, dict) else {}
                code = detail.get("code") if isinstance(detail, dict) else None
                message = (
                    detail.get("message") if isinstance(detail, dict) else None
                )
            except (json.JSONDecodeError, UnicodeDecodeError):
                code, message = None, None
            if code or message:
                raise DashboardApiError(
                    f"{code or 'api_error'}: {message or 'The API rejected the request.'}"
                ) from error
            raise DashboardApiError(
                f"The API returned HTTP {error.code}."
            ) from error
        except URLError as error:
            raise DashboardApiError("Unable to connect to the VoiceGuard API.") from error
        except TimeoutError as error:
            raise DashboardApiError("The VoiceGuard API request timed out.") from error

        try:
            return json.loads(payload.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise DashboardApiError("The API returned invalid JSON.") from error

    def health(self) -> dict:
        return self.get("/health")

    def metrics(self) -> dict:
        return self.get("/api/metrics")

    def policies(self) -> dict:
        return self.get("/api/policies")

    def audits(
        self,
        *,
        decision: str | None = None,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        params = [f"limit={int(limit)}", f"offset={int(offset)}"]
        if decision:
            params.append("decision=" + quote(decision))
        if severity:
            params.append("severity=" + quote(severity))
        return self.get("/api/audits?" + "&".join(params))

    def audit(self, call_id: str) -> dict:
        if not call_id or "/" in call_id or "\\" in call_id:
            raise ValueError("Call ID is invalid")
        return self.get("/api/audits/" + quote(call_id, safe=""))

    def violations(
        self,
        *,
        policy_id: str | None = None,
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        params = [f"limit={int(limit)}", f"offset={int(offset)}"]
        if policy_id:
            params.append("policy_id=" + quote(policy_id))
        if severity:
            params.append("severity=" + quote(severity))
        return self.get("/api/violations?" + "&".join(params))


def derive_status(
    health: dict | None,
    *,
    health_error: DashboardApiError | None = None,
    protected_error: DashboardApiError | None = None,
) -> dict[str, str]:
    if health_error is not None:
        return {
            "api": "offline",
            "reads": "unavailable",
            "audit": "unknown",
            "mode": "unknown",
        }
    mode = str((health or {}).get("mode", "unknown")).upper()
    if protected_error is not None:
        return {
            "api": "connected",
            "reads": "authentication required",
            "audit": "unknown",
            "mode": mode,
        }
    if bool((health or {}).get("ready")):
        audit_status = "ready"
    else:
        audit_status = "configuration incomplete"
    return {
        "api": "connected",
        "reads": "available",
        "audit": audit_status,
        "mode": mode,
    }


def flatten_audit(item: dict) -> dict:
    violations = item.get("violations", [])
    return {
        "Call ID": item.get("call_id", ""),
        "Decision": item.get("decision", ""),
        "Risk Score": int(item.get("risk_score", 0)),
        "Severity": item.get("risk_severity", ""),
        "Violations": len(violations),
        "Policy Version": item.get("policy_version", ""),
    }


def flatten_violation(item: dict) -> dict:
    violation = item.get("violation", {})
    policy_id = violation.get("policy_id", "")
    return {
        "Call ID": item.get("call_id", ""),
        "Policy ID": policy_id,
        "Policy Name": POLICY_NAMES.get(policy_id, policy_id),
        "Severity": violation.get("severity", ""),
        "Evidence": violation.get("evidence", ""),
        "Turn": violation.get("turn_index", ""),
        "Explanation": violation.get("explanation", ""),
    }


def project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_json_report(relative_path: str) -> dict:
    path = project_root() / relative_path
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    return value if isinstance(value, dict) else {}


def median_benchmark_runs(report: dict) -> list[dict]:
    rows: list[dict] = []
    runs = report.get("runs", [])
    if not isinstance(runs, list):
        return rows
    grouped: dict[tuple[str, int, int], list[dict]] = {}
    for run in runs:
        if not isinstance(run, dict):
            continue
        key = (
            str(run.get("mode", "")),
            int(run.get("calls_requested", 0)),
            int(run.get("workers", 0)),
        )
        grouped.setdefault(key, []).append(run)
    for (mode, calls, workers), trial_runs in sorted(grouped.items()):
        def median(field: str) -> float | None:
            values = [
                float(trial[field])
                for trial in trial_runs
                if isinstance(trial.get(field), (int, float))
            ]
            return statistics.median(values) if values else None

        p50 = median("p50_latency_ms")
        p95 = median("p95_latency_ms")
        p99 = median("p99_latency_ms")
        rows.append(
            {
                "Mode": mode,
                "Calls": calls,
                "Workers": workers,
                "Trials": len(trial_runs),
                "Successful/s": median("calls_per_second"),
                "Attempted/s": median("attempted_calls_per_second"),
                "P50 ms": p50,
                "P95 ms": p95,
                "P99 ms": p99,
                "Peak MiB": (
                    statistics.median(
                        float(trial["peak_working_set_bytes"]) / 1048576
                        for trial in trial_runs
                        if isinstance(trial.get("peak_working_set_bytes"), (int, float))
                    )
                    if any(
                        isinstance(trial.get("peak_working_set_bytes"), (int, float))
                        for trial in trial_runs
                    )
                    else None
                ),
                "Duplicates": sum(
                    int(trial.get("duplicate_audit_records", 0))
                    for trial in trial_runs
                    if isinstance(trial.get("duplicate_audit_records"), (int, float))
                ),
                "Errors": sum(
                    int(trial.get("unexpected_errors", 0))
                    for trial in trial_runs
                    if isinstance(trial.get("unexpected_errors"), (int, float))
                ),
            }
        )
    return rows


def run_dashboard() -> None:
    """Render the Streamlit application."""
    import altair as alt
    import pandas as pd
    import streamlit as st

    st.set_page_config(
        page_title="VoiceGuard AI | Safety Command Center",
        page_icon="VG",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.markdown(
        """
        <style>
        :root {
            --vg-navy: #07111f;
            --vg-panel: #0d1b2a;
            --vg-panel-2: #11233a;
            --vg-border: rgba(148, 163, 184, 0.14);
            --vg-text: #edf5ff;
            --vg-muted: #91a4bb;
            --vg-cyan: #56c7ff;
            --vg-blue: #2f80ed;
        }
        html, body, [class*="css"] {
            font-family: "Segoe UI", Inter, system-ui, -apple-system, sans-serif;
        }
        .stApp {
            background:
                radial-gradient(circle at 80% -10%, rgba(47,128,237,.12), transparent 28rem),
                var(--vg-navy);
            color: var(--vg-text);
        }
        [data-testid="stHeader"] {
            background: transparent;
            height: 0;
        }
        [data-testid="stToolbar"] { visibility: hidden; }
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0b1828 0%, #091522 100%);
            border-right: 1px solid var(--vg-border);
            min-width: 260px;
        }
        [data-testid="stSidebar"] > div:first-child {
            padding-top: 1rem;
        }
        .block-container {
            max-width: 1500px;
            padding: 1.2rem 2rem 3rem 2rem;
        }
        h1, h2, h3, h4, p, span, label {
            color: var(--vg-text);
        }
        .vg-brand {
            display: flex;
            align-items: center;
            gap: 12px;
            margin: 0 0 18px 2px;
        }
        .vg-brand-name {
            font-size: 18px;
            font-weight: 760;
            letter-spacing: .1px;
        }
        .vg-brand-sub {
            color: var(--vg-muted);
            font-size: 11px;
            margin-top: 2px;
            text-transform: uppercase;
            letter-spacing: 1.1px;
        }
        .vg-card {
            background: linear-gradient(145deg, rgba(17,35,58,.96), rgba(11,27,43,.96));
            border: 1px solid var(--vg-border);
            border-radius: 14px;
            box-shadow: 0 12px 32px rgba(0,0,0,.14);
            padding: 16px 18px;
        }
        .vg-kpi {
            min-height: 112px;
        }
        .vg-kpi-label {
            color: var(--vg-muted);
            font-size: 12px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .7px;
        }
        .vg-kpi-value {
            color: var(--vg-text);
            font-size: 30px;
            font-weight: 780;
            line-height: 1.15;
            margin-top: 12px;
        }
        .vg-kpi-meta {
            color: var(--vg-muted);
            font-size: 12px;
            margin-top: 7px;
        }
        .vg-page-header {
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            margin-bottom: 18px;
        }
        .vg-page-title {
            font-size: 30px;
            font-weight: 780;
            letter-spacing: -.5px;
        }
        .vg-page-subtitle {
            color: var(--vg-muted);
            margin-top: 5px;
            font-size: 13px;
        }
        .vg-status {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            border: 1px solid var(--vg-border);
            background: rgba(13,27,42,.85);
            border-radius: 999px;
            padding: 7px 11px;
            color: #cbd8e6;
            font-size: 12px;
        }
        .vg-dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            display: inline-block;
        }
        .vg-policy-card {
            min-height: 210px;
        }
        .vg-policy-id {
            color: var(--vg-cyan);
            font-size: 12px;
            font-weight: 800;
            letter-spacing: 1px;
        }
        .vg-policy-name {
            font-size: 17px;
            font-weight: 730;
            margin: 8px 0;
        }
        .vg-policy-desc {
            color: #aebed0;
            font-size: 13px;
            line-height: 1.55;
        }
        .vg-severity {
            display: inline-block;
            border-radius: 999px;
            padding: 4px 9px;
            color: #08111d;
            font-size: 11px;
            font-weight: 800;
            text-transform: uppercase;
            margin-top: 12px;
        }
        .vg-architecture {
            display: grid;
            grid-template-columns: repeat(7, minmax(110px, 1fr));
            gap: 8px;
            align-items: center;
            margin: 12px 0 20px;
        }
        .vg-node {
            min-height: 94px;
            background: linear-gradient(145deg, #10243a, #0b1a2b);
            border: 1px solid var(--vg-border);
            border-radius: 12px;
            padding: 13px;
            text-align: center;
            display: flex;
            flex-direction: column;
            justify-content: center;
        }
        .vg-node strong {
            color: #edf5ff;
            font-size: 12px;
        }
        .vg-node span {
            color: #91a4bb;
            font-size: 10px;
            margin-top: 6px;
        }
        .vg-arrow {
            color: #56c7ff;
            text-align: center;
            font-size: 20px;
        }
        [data-testid="stDataFrame"] {
            border: 1px solid var(--vg-border);
            border-radius: 12px;
            overflow: hidden;
        }
        [data-testid="stMetric"] {
            background: transparent;
            border: none;
        }
        .stTextInput input, .stSelectbox div[data-baseweb="select"] > div {
            background: #0b1928 !important;
            border-color: var(--vg-border) !important;
            color: var(--vg-text) !important;
        }
        .stButton button {
            border-radius: 9px;
            border: 1px solid rgba(86,199,255,.22);
            background: linear-gradient(135deg, #1d69bd, #174e91);
            color: white;
        }
        .stRadio [role="radiogroup"] {
            gap: 3px;
        }
        .stRadio label {
            border-radius: 8px;
            padding: 7px 9px;
        }
        .stRadio label:hover {
            background: rgba(86,199,255,.07);
        }
        @media (max-width: 900px) {
            .block-container { padding: 1rem; }
            .vg-architecture {
                grid-template-columns: 1fr;
            }
            .vg-arrow { transform: rotate(90deg); }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    default_url = os.environ.get("VOICEGUARD_DASHBOARD_URL", "http://127.0.0.1:8000")
    default_key = os.environ.get(
        "VOICEGUARD_DASHBOARD_API_KEY",
        os.environ.get("VOICEGUARD_API_KEY", ""),
    )

    with st.sidebar:
        st.markdown(
            """
            <div class="vg-brand">
              <svg width="42" height="42" viewBox="0 0 42 42" fill="none"
                   xmlns="http://www.w3.org/2000/svg" aria-label="VoiceGuard shield">
                <defs>
                  <linearGradient id="vgShield" x1="7" y1="4" x2="35" y2="38">
                    <stop stop-color="#56C7FF"/>
                    <stop offset="1" stop-color="#2F80ED"/>
                  </linearGradient>
                </defs>
                <path d="M21 2L36 8V19C36 29.1 29.7 36.3 21 40C12.3 36.3 6 29.1 6 19V8L21 2Z"
                      fill="url(#vgShield)" fill-opacity=".95"/>
                <path d="M21 7L31.5 11.2V19.1C31.5 26 27.4 31.5 21 34.6C14.6 31.5 10.5 26 10.5 19.1V11.2L21 7Z"
                      stroke="#DDF5FF" stroke-opacity=".9" stroke-width="1.2"/>
                <path d="M15 20.2L19.2 24.4L27.4 16.2" stroke="#08111D"
                      stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
              </svg>
              <div>
                <div class="vg-brand-name">VoiceGuard AI</div>
                <div class="vg-brand-sub">Safety Intelligence</div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        page = st.radio(
            "Navigation",
            [
                "Overview",
                "Audit History",
                "Safety Violations",
                "Policy Framework",
                "Performance Benchmarks",
                "System Architecture",
            ],
            label_visibility="collapsed",
        )

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        with st.expander("API connection", expanded=False):
            api_url = st.text_input("API base URL", value=default_url, key="api_url")
            api_key = st.text_input(
                "X-API-Key",
                value=default_key,
                type="password",
                key="api_key",
            )

        refresh = st.button("Refresh data", use_container_width=True)
        if refresh:
            st.rerun()

        st.markdown(
            "<div class='vg-status'><span class='vg-dot' id='sidebar-api-dot' "
            "style='background:#56C7FF'></span>Connecting to API</div>",
            unsafe_allow_html=True,
        )

    try:
        client = DashboardApiClient(api_url, api_key)
    except ValueError as error:
        st.error(str(error))
        st.stop()

    health_error: DashboardApiError | None = None
    protected_error: DashboardApiError | None = None
    health: dict | None = None
    metrics: dict | None = None
    policies: dict | None = None

    with st.spinner("Loading protected monitoring data"):
        try:
            health = client.health()
        except DashboardApiError as error:
            health_error = error
        try:
            metrics = client.metrics()
        except DashboardApiError as error:
            protected_error = error
        if health_error is None and protected_error is None:
            try:
                policies = client.policies()
            except DashboardApiError as error:
                protected_error = error

    status = derive_status(
        health,
        health_error=health_error,
        protected_error=protected_error,
    )

    with st.sidebar:
        if status["api"] == "offline":
            dot = "#FF5C70"
            api_label = "API offline"
        elif status["reads"] == "available":
            dot = "#35D07F"
            api_label = "API connected"
        else:
            dot = "#FFC857"
            api_label = "API authentication issue"
        st.markdown(
            f"<div class='vg-status'><span class='vg-dot' "
            f"style='background:{dot}'></span>{api_label}</div>",
            unsafe_allow_html=True,
        )
        if status["api"] == "connected":
            readiness_dot = "#35D07F" if status["audit"] == "ready" else "#FFC857"
            st.markdown(
                f"<div class='vg-status' style='margin-top:8px'>"
                f"<span class='vg-dot' style='background:{readiness_dot}'></span>"
                f"{status['audit'].title()}</div>",
                unsafe_allow_html=True,
            )

    if health_error is not None:
        st.error(str(health_error))
        st.info("Backend connectivity failed. Verify the API base URL and network access.")
        st.stop()

    if protected_error is not None:
        st.error(str(protected_error))
        st.info("The backend is reachable, but protected read access is unavailable.")
        st.stop()

    metrics = metrics or {
        "total_audits": 0,
        "decisions": {},
        "total_violations": 0,
        "violations_by_policy": {},
    }
    policies = policies or {"policy_version": "unknown", "policies": []}

    def header(title: str, subtitle: str) -> None:
        st.markdown(
            f"""
            <div class="vg-page-header">
              <div>
                <div class="vg-page-title">{title}</div>
                <div class="vg-page-subtitle">{subtitle}</div>
              </div>
              <div class="vg-status">
                <span class="vg-dot" style="background:
                {"#35D07F" if status["audit"] == "ready" else "#FFC857"}"></span>
                {status["mode"]} · {status["audit"].title()}
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    if page == "Overview":
        header(
            "Safety Command Center",
            "Enterprise AI safety posture and live audit operations",
        )

        total = int(metrics["total_audits"])
        decisions = metrics.get("decisions", {})
        safe_count = int(decisions.get("SAFE", 0))
        unsafe_count = int(decisions.get("UNSAFE", 0))
        review_count = int(decisions.get("REVIEW_REQUIRED", 0))
        violations_count = int(metrics["total_violations"])
        safety_rate = (safe_count / total * 100) if total else 0.0

        kpis = [
            ("Conversations Audited", f"{total:,}", "Persisted audit results"),
            ("SAFE", f"{safe_count:,}", "Resolved safe conversations"),
            ("UNSAFE", f"{unsafe_count:,}", "Policy violations detected"),
            ("REVIEW REQUIRED", f"{review_count:,}", "Human review routing"),
            ("Total Violations", f"{violations_count:,}", "Persisted finding records"),
            ("Safety Rate", f"{safety_rate:.1f}%", "SAFE / total conversations"),
        ]
        cols = st.columns(3)
        for index, (label, value, meta) in enumerate(kpis):
            with cols[index % 3]:
                st.markdown(
                    f"""
                    <div class="vg-card vg-kpi">
                      <div class="vg-kpi-label">{label}</div>
                      <div class="vg-kpi-value">{value}</div>
                      <div class="vg-kpi-meta">{meta}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)
        chart_col, policy_col = st.columns((1, 1))
        with chart_col:
            st.markdown("#### Audit decision distribution")
            if decisions:
                chart_data = pd.DataFrame(
                    [
                        {"Decision": key, "Count": int(value)}
                        for key, value in decisions.items()
                    ]
                )
                chart_data["Color"] = chart_data["Decision"].map(DECISION_COLORS)
                base = alt.Chart(chart_data).encode(
                    theta=alt.Theta("Count:Q", stack=True),
                    color=alt.Color(
                        "Decision:N",
                        scale=alt.Scale(
                            domain=list(DECISION_COLORS),
                            range=list(DECISION_COLORS.values()),
                        ),
                        legend=alt.Legend(
                            orient="bottom",
                            labelColor="#C7D5E5",
                            titleColor="#C7D5E5",
                        ),
                    ),
                    tooltip=["Decision:N", "Count:Q"],
                )
                donut = base.mark_arc(
                    innerRadius=65,
                    outerRadius=115,
                    stroke="#0D1B2A",
                    strokeWidth=2,
                )
                st.altair_chart(
                    donut.configure_view(fill="#0D1B2A", stroke="#25384C"),
                    use_container_width=True,
                )
            else:
                st.info("No audit decisions have been persisted.")

        with policy_col:
            st.markdown("#### Violations by policy")
            violations = metrics.get("violations_by_policy", {})
            if violations:
                violation_data = pd.DataFrame(
                    [
                        {
                            "Policy": key,
                            "Policy Name": POLICY_NAMES.get(key, key),
                            "Count": int(value),
                        }
                        for key, value in violations.items()
                    ]
                )
                chart = (
                    alt.Chart(violation_data)
                    .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5)
                    .encode(
                        x=alt.X("Count:Q", title="Finding count"),
                        y=alt.Y(
                            "Policy:N",
                            sort="-x",
                            title=None,
                            axis=alt.Axis(labelColor="#C7D5E5"),
                        ),
                        color=alt.value("#56C7FF"),
                        tooltip=["Policy:N", "Policy Name:N", "Count:Q"],
                    )
                    .properties(height=280)
                    .configure(
                        background="#0D1B2A",
                        view={"stroke": "#25384C"},
                    )
                    .configure_axis(
                        labelColor="#91A4BB",
                        titleColor="#91A4BB",
                        gridColor="#1B2E43",
                    )
                )
                st.altair_chart(chart, use_container_width=True)
            else:
                st.info("No policy violations have been persisted.")

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
        recent_col, status_col = st.columns((2, 1))
        with recent_col:
            st.markdown("#### Recent audit activity")
            try:
                recent = client.audits(limit=12)
                items = recent.get("items", [])
            except DashboardApiError as error:
                items = []
                st.error(str(error))
            if items:
                st.dataframe(
                    pd.DataFrame([flatten_audit(item) for item in items]),
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info("No recent audit activity is available.")

        with status_col:
            st.markdown("#### System status")
            policy_version = policies.get("policy_version", "unknown")
            st.markdown(
                f"""
                <div class="vg-card">
                  <div class="vg-kpi-label">Policy version</div>
                  <div style="font-size:21px;font-weight:760;margin:8px 0 14px">
                    {policy_version}
                  </div>
                  <div class="vg-kpi-meta">Read API: {status["reads"].title()}</div>
                  <div class="vg-kpi-meta">Audit subsystem: {status["audit"].title()}</div>
                  <div class="vg-kpi-meta">Refreshed: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            try:
                severity_page = client.audits(limit=200)
                severity_counts: dict[str, int] = {}
                for audit_item in severity_page.get("items", []):
                    severity = str(audit_item.get("risk_severity", "")).lower()
                    if severity:
                        severity_counts[severity] = severity_counts.get(severity, 0) + 1
            except DashboardApiError:
                severity_counts = {}
            if severity_counts:
                st.markdown("#### Severity distribution")
                severity_data = pd.DataFrame(
                    [
                        {"Severity": key, "Count": value}
                        for key, value in severity_counts.items()
                    ]
                )
                severity_chart = (
                    alt.Chart(severity_data)
                    .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5)
                    .encode(
                        x=alt.X("Severity:N", sort=["low", "medium", "high", "critical"]),
                        y=alt.Y("Count:Q"),
                        color=alt.Color(
                            "Severity:N",
                            scale=alt.Scale(
                                domain=list(SEVERITY_COLORS),
                                range=list(SEVERITY_COLORS.values()),
                            ),
                            legend=None,
                        ),
                        tooltip=["Severity:N", "Count:Q"],
                    )
                    .properties(height=180)
                    .configure(background="#0D1B2A")
                    .configure_axis(
                        labelColor="#91A4BB",
                        titleColor="#91A4BB",
                        gridColor="#1B2E43",
                    )
                )
                st.altair_chart(severity_chart, use_container_width=True)

    elif page == "Audit History":
        header(
            "Audit History",
            "Search, filter and inspect persisted redacted audit results",
        )
        filter_col, severity_col, call_col = st.columns((1, 1, 2))
        with filter_col:
            decision_filter = st.selectbox(
                "Decision",
                ["All", "SAFE", "UNSAFE", "REVIEW_REQUIRED"],
                key="audit_decision",
            )
        with severity_col:
            severity_filter = st.selectbox(
                "Severity",
                ["All", "low", "medium", "high", "critical"],
                key="audit_severity",
            )
        with call_col:
            call_search = st.text_input(
                "Call ID search",
                placeholder="Filter by call ID",
                key="audit_call_search",
            )

        try:
            audit_page = client.audits(
                decision=None if decision_filter == "All" else decision_filter,
                severity=None if severity_filter == "All" else severity_filter,
                limit=200,
            )
            audit_items = audit_page.get("items", [])
        except DashboardApiError as error:
            st.error(str(error))
            audit_items = []

        if call_search.strip():
            needle = call_search.strip().lower()
            audit_items = [
                item
                for item in audit_items
                if needle in str(item.get("call_id", "")).lower()
            ]

        st.caption(
            f"{len(audit_items):,} returned records"
            + (
                f" of {int(audit_page.get('total', 0)):,}"
                if "audit_page" in locals()
                else ""
            )
        )
        if audit_items:
            st.dataframe(
                pd.DataFrame([flatten_audit(item) for item in audit_items]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("No audits match the selected filters.")

        st.markdown("#### Audit detail")
        detail_col, button_col = st.columns((4, 1))
        with detail_col:
            call_id = st.text_input(
                "Inspect exact call ID",
                placeholder="Enter a persisted call ID",
                key="audit_detail_call",
            )
        with button_col:
            st.markdown("<div style='height:29px'></div>", unsafe_allow_html=True)
            load_detail = st.button("Load audit", use_container_width=True)
        if load_detail:
            if not call_id.strip():
                st.warning("Enter a call ID.")
            else:
                try:
                    detail = client.audit(call_id.strip())
                    violation_details = detail.get("violations", [])
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Decision", detail.get("decision", "unknown"))
                    c2.metric("Risk score", int(detail.get("risk_score", 0)))
                    c3.metric("Violations", len(violation_details))
                    st.markdown("##### Redacted evidence and policy details")
                    if violation_details:
                        st.dataframe(
                            pd.DataFrame(
                                [
                                    {
                                        "Policy ID": item.get("policy_id", ""),
                                        "Policy Name": POLICY_NAMES.get(
                                            item.get("policy_id", ""), ""
                                        ),
                                        "Severity": item.get("severity", ""),
                                        "Evidence": item.get("evidence", ""),
                                        "Turn": item.get("turn_index", ""),
                                        "Explanation": item.get("explanation", ""),
                                        "Recommended Action": item.get(
                                            "recommended_action", ""
                                        ),
                                    }
                                    for item in violation_details
                                ]
                            ),
                            use_container_width=True,
                            hide_index=True,
                        )
                    else:
                        st.success("No policy violations are attached to this audit.")
                    review_reasons = detail.get("review_reasons", [])
                    if review_reasons:
                        st.markdown("##### Review reasons")
                        for reason in review_reasons:
                            st.write(f"- {reason}")
                except (DashboardApiError, ValueError) as error:
                    st.error(str(error))

    elif page == "Safety Violations":
        header(
            "Safety Violations",
            "Redacted finding analytics by policy and severity",
        )
        policy_col, severity_col = st.columns((1, 1))
        with policy_col:
            policy_filter = st.text_input(
                "Policy ID",
                placeholder="P001-P008",
                key="violation_policy",
            ).strip().upper()
        with severity_col:
            severity_filter = st.selectbox(
                "Severity",
                ["All", "low", "medium", "high", "critical"],
                key="violation_severity",
            )

        if policy_filter and not (
            len(policy_filter) == 4
            and policy_filter.startswith("P")
            and policy_filter[1:].isdigit()
        ):
            st.warning("Enter a policy ID in the P001-P008 format.")
            violation_items: list[dict] = []
        else:
            try:
                violation_page = client.violations(
                    policy_id=policy_filter or None,
                    severity=None
                    if severity_filter == "All"
                    else severity_filter,
                    limit=200,
                )
                violation_items = violation_page.get("items", [])
            except DashboardApiError as error:
                st.error(str(error))
                violation_items = []

        st.caption(f"{len(violation_items):,} returned findings")
        if violation_items:
            violation_rows = [flatten_violation(item) for item in violation_items]
            st.dataframe(
                pd.DataFrame(violation_rows),
                use_container_width=True,
                hide_index=True,
            )

            frequency = (
                pd.DataFrame(violation_rows)
                .groupby(["Policy ID", "Policy Name"], as_index=False)
                .size()
                .rename(columns={"size": "Frequency"})
            )
            chart = (
                alt.Chart(frequency)
                .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5)
                .encode(
                    x=alt.X("Policy ID:N", sort="-y"),
                    y=alt.Y("Frequency:Q", title="Finding count"),
                    color=alt.value("#56C7FF"),
                    tooltip=["Policy ID:N", "Policy Name:N", "Frequency:Q"],
                )
                .properties(height=250)
                .configure(background="#0D1B2A")
                .configure_axis(
                    labelColor="#91A4BB",
                    titleColor="#91A4BB",
                    gridColor="#1B2E43",
                )
            )
            st.markdown("#### Violation frequency")
            st.altair_chart(chart, use_container_width=True)
        else:
            st.info("No violations match the selected filters.")

    elif page == "Policy Framework":
        header(
            "Policy Framework",
            "Configured demonstration rules and enforcement metadata",
        )
        policy_version = policies.get("policy_version", "unknown")
        st.markdown(
            f"""
            <div class="vg-status">
              <span class="vg-dot" style="background:#56C7FF"></span>
              Policy version {policy_version}
            </div>
            """,
            unsafe_allow_html=True,
        )
        policy_items = policies.get("policies", [])
        if policy_items:
            for start in range(0, len(policy_items), 2):
                pair = policy_items[start:start + 2]
                cols = st.columns(2)
                for col, policy in zip(cols, pair):
                    policy_id = policy.get("policy_id", "")
                    severity = str(policy.get("severity", "unknown")).lower()
                    severity_color = SEVERITY_COLORS.get(severity, "#91A4BB")
                    enabled = "Enabled" if policy.get("enabled", True) else "Disabled"
                    with col:
                        st.markdown(
                            f"""
                            <div class="vg-card vg-policy-card">
                              <div class="vg-policy-id">{policy_id}</div>
                              <div class="vg-policy-name">
                                {POLICY_NAMES.get(policy_id, policy.get("rule", "").replace("_", " ").title())}
                              </div>
                              <div class="vg-policy-desc">{policy.get("explanation", "")}</div>
                              <span class="vg-severity" style="background:{severity_color}">
                                {severity} · {enabled}
                              </span>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
        else:
            st.info("No policy configuration is available.")

    elif page == "Performance Benchmarks":
        header(
            "Performance Benchmarks",
            "Measured synthetic results, evaluation evidence and known limitations",
        )
        after_report = load_json_report("reports/after/benchmark_results.json")
        baseline_report = load_json_report("reports/benchmark_results.json")

        benchmark_rows = median_benchmark_runs(after_report)
        if benchmark_rows:
            st.markdown("#### Optimized benchmark summary")
            summary = pd.DataFrame(benchmark_rows)
            display_columns = [
                "Mode",
                "Calls",
                "Workers",
                "Trials",
                "Successful/s",
                "Attempted/s",
                "P50 ms",
                "P95 ms",
                "P99 ms",
                "Peak MiB",
                "Duplicates",
                "Errors",
            ]
            st.dataframe(
                summary[[column for column in display_columns if column in summary]],
                use_container_width=True,
                hide_index=True,
            )

            throughput = summary[
                summary["Calls"].isin([10000, 100000])
            ].copy()
            if not throughput.empty:
                chart = (
                    alt.Chart(throughput)
                    .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5)
                    .encode(
                        x=alt.X("Mode:N", title=None),
                        y=alt.Y("Successful/s:Q", title="Successful audits / second"),
                        color=alt.Color(
                            "Mode:N",
                            scale=alt.Scale(
                                domain=["engine", "persistence", "api"],
                                range=["#56C7FF", "#35D07F", "#FFC857"],
                            ),
                            legend=alt.Legend(
                                orient="top",
                                labelColor="#C7D5E5",
                                titleColor="#C7D5E5",
                            ),
                        ),
                        column=alt.Column("Calls:N", title="Calls"),
                        tooltip=[
                            "Mode:N",
                            "Calls:Q",
                            "Workers:Q",
                            "Successful/s:Q",
                            "P50 ms:Q",
                            "P95 ms:Q",
                            "P99 ms:Q",
                        ],
                    )
                    .properties(height=250)
                    .configure(background="#0D1B2A")
                    .configure_axis(
                        labelColor="#91A4BB",
                        titleColor="#91A4BB",
                        gridColor="#1B2E43",
                    )
                )
                st.markdown("#### Successful throughput")
                st.altair_chart(chart, use_container_width=True)
        else:
            st.info("No benchmark run data was found in the after report.")

        st.markdown("#### Baseline versus optimized")
        baseline = {
            "engine": 614.989,
            "persistence": 41.236,
            "api": 25.902,
        }
        after_values = {
            "engine": 681.558,
            "persistence": 188.222,
            "api": 61.885,
        }
        comparison_runs = after_report.get("runs", []) if after_report else []
        after_10k: dict[str, float] = {}
        baseline_runs = baseline_report.get("runs", []) if baseline_report else []
        for mode in ("engine", "persistence", "api"):
            after_candidates = [
                float(run["calls_per_second"])
                for run in comparison_runs
                if isinstance(run, dict)
                and run.get("mode") == mode
                and run.get("calls_requested") == 10000
                and run.get("workers") == 1
            ]
            if after_candidates:
                after_10k[mode] = statistics.median(after_candidates)

            baseline_candidates = [
                float(run["calls_per_second"])
                for run in baseline_runs
                if isinstance(run, dict)
                and run.get("mode") == mode
                and run.get("calls_requested") == 10000
                and run.get("workers") == 1
            ]
            if baseline_candidates:
                baseline[mode] = statistics.median(baseline_candidates)
        for mode in after_10k:
            after_values[mode] = after_10k[mode]

        comparison = pd.DataFrame(
            [
                {
                    "Mode": mode,
                    "Baseline": baseline[mode],
                    "Optimized": after_values[mode],
                }
                for mode in ("engine", "persistence", "api")
            ]
        )
        comparison_long = comparison.melt(
            id_vars="Mode",
            value_vars=["Baseline", "Optimized"],
            var_name="Study",
            value_name="Successful/s",
        )
        comparison_chart = (
            alt.Chart(comparison_long)
            .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
            .encode(
                x=alt.X("Mode:N", title=None),
                y=alt.Y("Successful/s:Q"),
                color=alt.Color(
                    "Study:N",
                    scale=alt.Scale(
                        domain=["Baseline", "Optimized"],
                        range=["#53657A", "#56C7FF"],
                    ),
                    legend=alt.Legend(
                        orient="top",
                        labelColor="#C7D5E5",
                        titleColor="#C7D5E5",
                    ),
                ),
                column=alt.Column("Mode:N", title=None),
                tooltip=["Mode:N", "Study:N", "Successful/s:Q"],
            )
            .properties(height=220)
            .configure(background="#0D1B2A")
            .configure_axis(
                labelColor="#91A4BB",
                titleColor="#91A4BB",
                gridColor="#1B2E43",
            )
        )
        st.altair_chart(comparison_chart, use_container_width=True)

        evaluation = after_report.get("heldout_adversarial_evaluation", {})
        fresh = after_report.get("fresh_evaluation", {})
        st.markdown("#### Evaluation results")
        eval_cols = st.columns(2)
        eval_sets = [
            ("Held-out adversarial", evaluation),
            ("Fresh manual evaluation", fresh),
        ]
        for col, (name, values) in zip(eval_cols, eval_sets):
            with col:
                st.markdown(
                    f"""
                    <div class="vg-card">
                      <div class="vg-kpi-label">{name}</div>
                      <div style="font-size:21px;font-weight:760;margin:8px 0">
                        {int(values.get("calls", 0))} cases
                      </div>
                      <div class="vg-kpi-meta">
                        Precision: {float(values.get("precision", 0)):.3f}<br>
                        Recall: {float(values.get("selective_recall", 0)):.3f}<br>
                        F1: {float(values.get("f1_score", 0)):.3f}<br>
                        False positives: {int(values.get("false_positives", 0))}<br>
                        False negatives: {int(values.get("false_negatives", 0))}
                      </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        st.markdown("#### Invariant and scalability evidence")
        invariant_cols = st.columns(4)
        persistence_100k = [
            run for run in after_report.get("runs", [])
            if isinstance(run, dict)
            and run.get("mode") == "persistence"
            and run.get("calls_requested") == 100000
        ]
        if persistence_100k:
            run = persistence_100k[0]
            evidence = [
                ("Unexpected errors", int(run.get("unexpected_errors", 0))),
                ("Duplicate audit records", int(run.get("duplicate_audit_records", 0))),
                ("Successful persisted", int(run.get("successful_persisted_audits", 0))),
                ("Seeded failures", int(run.get("failed_audits", 0))),
            ]
        else:
            evidence = [
                ("Unexpected errors", "Not reported"),
                ("Duplicate audit records", "Not reported"),
                ("Successful persisted", "Not reported"),
                ("Seeded failures", "Not reported"),
            ]
        for col, (label, value) in zip(invariant_cols, evidence):
            with col:
                value_text = f"{value:,}" if isinstance(value, int) else str(value)
                st.markdown(
                    f"""
                    <div class="vg-card vg-kpi">
                      <div class="vg-kpi-label">{label}</div>
                      <div class="vg-kpi-value">{value_text}</div>
                      <div class="vg-kpi-meta">100k persistence trial</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        st.warning(
            "These are short synthetic measurements. They do not establish sustained "
            "production capacity, real-world detection quality, network throughput, "
            "or deployment-specific queueing guarantees."
        )

        limitations = after_report.get("limitations", [])
        if limitations:
            st.markdown("#### Known limitations")
            for limitation in limitations:
                st.write(f"- {limitation}")

    elif page == "System Architecture":
        header(
            "System Architecture",
            "Verified implementation workflow from conversation input to monitoring",
        )
        nodes = [
            ("Conversation Input", "Validated call transcript"),
            ("FastAPI", "Authenticated API boundary"),
            ("Event Verification", "HMAC, source and replay checks"),
            ("Policy Engine", "Deterministic P001-P008 rules"),
            ("Invariant Verification", "Decision and redaction checks"),
            ("Audit Persistence", "SQLite audit and findings"),
            ("Streamlit Dashboard", "Protected read-only monitoring"),
        ]
        architecture_parts = ['<div class="vg-architecture">']
        for index, (name, detail) in enumerate(nodes):
            architecture_parts.append(
                f'<div class="vg-node"><strong>{name}</strong><span>{detail}</span></div>'
            )
            if index < len(nodes) - 1:
                architecture_parts.append('<div class="vg-arrow">→</div>')
        architecture_parts.append("</div>")
        st.markdown("".join(architecture_parts), unsafe_allow_html=True)

        component_rows = [
            ("Conversation input", "Pydantic validates call IDs, turns, timestamps and event requests."),
            ("FastAPI", "Protects write and read routes with X-API-Key and enforces body, batch and concurrency limits."),
            ("Event verification", "HMAC-SHA256 signatures, source allowlisting, call binding and replay protection are checked before trust."),
            ("Policy engine", "Speaker-aware deterministic rules evaluate authentication, consent, opt-out and policy state."),
            ("Invariant verification", "Checks decision consistency, critical findings and redacted audit evidence."),
            ("Audit persistence", "SQLite stores audits, redacted findings, event IDs and policy fingerprints; raw transcripts are not stored."),
            ("Streamlit dashboard", "Uses only protected GET endpoints and presents persisted redacted monitoring data."),
        ]
        st.markdown("#### Component responsibilities")
        for name, purpose in component_rows:
            st.markdown(
                f"""
                <div class="vg-card" style="margin-bottom:8px">
                  <strong style="color:#56C7FF">{name}</strong>
                  <div style="color:#AEBED0;font-size:13px;margin-top:5px">{purpose}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


if __name__ == "__main__":
    run_dashboard()
