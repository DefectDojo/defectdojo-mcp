"""Read-only tools that answer "what should we fix first" style questions.

The DefectDojo API cannot sort by EPSS or CISA KEV, so these tools fetch a few
filtered candidate sets and rank them here. Newer filters (EPSS, KEV, SLA) are
only sent when the instance's OpenAPI schema lists them, because older
releases ignore unknown filters and the newest ones reject them. Ranking is
always computed from the fields on each returned finding, never from which
filter returned it, so an instance that ignores a filter cannot inflate a
finding's priority.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable
from typing import Annotated, Any

import anyio
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from defectdojo_mcp import shaping
from defectdojo_mcp.app import App
from defectdojo_mcp.tools.common import DEFAULT_PAGE, READ_ONLY, Limit, ObjectId, Offset, ShortText, describe
from defectdojo_mcp.tools.read import _finding_params
from defectdojo_mcp.untrusted import wrap_short

# Findings a team still has to deal with.
OPEN_FILTERS: dict[str, Any] = {
    "active": True,
    "false_p": False,
    "duplicate": False,
    "out_of_scope": False,
    "risk_accepted": False,
    "is_mitigated": False,
}

SEVERITY_RANK = {s: i for i, s in enumerate(shaping.SEVERITIES)}
CANDIDATE_POOL = 100
MAX_PARALLEL = 4

# Minimum DefectDojo release that has each filter, for error messages.
FILTER_RELEASE = {
    "outside_of_sla": "2.39",
    "epss_percentile_min": "2.42",
    "known_exploited": "2.42",
    "ransomware_used": "2.42",
    "fix_available": "2.49",
}

_JIRA_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,30}-\d{1,10}$")

Scope = dict[str, Any]


def _scope(
    product_id: int | None,
    product_name: str | None,
    product_type_id: int | None,
    engagement_id: int | None,
) -> Scope:
    params = _finding_params(
        product_id=product_id,
        product_name=product_name,
        product_type_id=product_type_id,
        engagement_id=engagement_id,
    )
    return {k: v for k, v in params.items() if v is not None}


def _supported(filters: frozenset[str] | None, name: str) -> bool | None:
    """True or False when the schema says, None when the schema is unavailable."""
    if filters is None:
        return None
    return name in filters


def _unsupported_note(name: str) -> str:
    release = FILTER_RELEASE.get(name)
    suffix = f" (added in DefectDojo {release})" if release else ""
    return f"This DefectDojo instance has no '{name}' filter{suffix}, so that part was skipped."


def _date(value: Any) -> dt.date | None:
    if not isinstance(value, str) or len(value) < 10:
        return None
    try:
        return dt.date.fromisoformat(value[:10])
    except ValueError:
        return None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def assess(record: dict[str, Any], today: dt.date, epss_threshold: float) -> tuple[int, tuple[Any, ...], list[str]]:
    """Priority tier, sort key and plain-language reasons for one finding.

    Tiers: 1 known exploited (CISA KEV), 2 Critical or High and past SLA,
    3 high EPSS, 4 other Critical or High, 5 anything else past SLA, 6 the rest.
    epss_threshold is a percentile from 0 to 1.
    """
    raw_severity = record.get("severity")
    # Only a known severity is echoed into the plain-text reasons; anything else is scanner-controlled.
    severity = raw_severity if isinstance(raw_severity, str) and raw_severity in SEVERITY_RANK else "Unknown"
    sev_rank = SEVERITY_RANK.get(severity, len(SEVERITY_RANK))
    kev = record.get("known_exploited") is True
    ransomware = record.get("ransomware_used") is True
    expiry = _date(record.get("sla_expiration_date"))
    overdue_days = (today - expiry).days if expiry and expiry < today else 0
    percentile = _number(record.get("epss_percentile"))
    score = _number(record.get("epss_score"))
    high_epss = percentile is not None and percentile >= epss_threshold
    severe = sev_rank <= SEVERITY_RANK["High"]

    reasons: list[str] = []
    if kev:
        since = _date(record.get("kev_date"))
        reasons.append("Known exploited: listed in CISA KEV" + (f" since {since.isoformat()}" if since else ""))
    if ransomware:
        reasons.append("Used in ransomware campaigns")
    if overdue_days:
        reasons.append(f"Past its SLA by {overdue_days} day{'s' if overdue_days != 1 else ''}")
    if percentile is not None and (high_epss or percentile >= 0.5):
        detail = f"EPSS percentile {percentile * 100:.0f}"
        if score is not None:
            detail += f" ({score * 100:.1f}% chance of exploitation in 30 days)"
        reasons.append(detail)
    reasons.append(f"{severity} severity")
    if record.get("fix_available") is True:
        reasons.append("A fix is available")

    if kev:
        tier = 1
    elif severe and overdue_days:
        tier = 2
    elif high_epss:
        tier = 3
    elif severe:
        tier = 4
    elif overdue_days:
        tier = 5
    else:
        tier = 6
    key = (
        tier,
        sev_rank,
        -(percentile or 0.0),
        -overdue_days,
        0 if record.get("fix_available") is True else 1,
        expiry or dt.date.max,
        record.get("id") or 0,
    )
    return tier, key, reasons


PRIORITY_EXTRA_KEYS = ("kev_date", "ransomware_used", "cvssv3_score", "cvssv4_score", "planned_remediation_date")


def finding_priority(record: dict[str, Any], tier: int, reasons: list[str]) -> dict[str, Any]:
    out = shaping.finding_summary(record)
    out.update({k: shaping.safe_value(k, record[k]) for k in PRIORITY_EXTRA_KEYS if record.get(k) is not None})
    out["priority_tier"] = tier
    out["reasons"] = reasons
    return out


def jira_issue(record: dict[str, Any], source: str) -> dict[str, Any]:
    key = record.get("jira_key")
    out: dict[str, Any] = {"source": source}
    if isinstance(key, str) and _JIRA_KEY_RE.match(key):
        out["jira_key"] = key
    elif key:
        out["jira_key"] = wrap_short(key)
    if record.get("url"):
        out["url"] = wrap_short(record["url"])
    for name in ("id", "jira_id", "jira_creation", "jira_change", "jira_project", "finding_group"):
        if record.get(name) is not None:
            out[name] = shaping.safe_value(name, record[name])
    return out


def register_insight_tools(mcp: MCPServer, app: App) -> None:  # noqa: C901, PLR0915 - one closure per tool
    async def fetch_counts(ctx: Context | None, queries: dict[str, dict[str, Any]]) -> dict[str, int]:
        results: dict[str, int] = {}
        limiter = anyio.Semaphore(MAX_PARALLEL)

        async def run(name: str, params: dict[str, Any]) -> None:
            async with limiter:
                data = await app.get(ctx, "findings/", {**params, "limit": 1}, resource="findings")
            results[name] = int(data.get("count", 0)) if isinstance(data, dict) else 0

        async with anyio.create_task_group() as tg:
            for name, params in queries.items():
                tg.start_soon(run, name, params)
        return results

    @mcp.tool(
        title="What to fix first",
        description=describe(
            "Answer 'what should we fix first?' or 'what are our riskiest vulnerabilities?'. Ranks open findings "
            "from any scanner imported into DefectDojo (Trivy, Snyk, Semgrep, ZAP, Burp, SonarQube, Checkmarx, "
            "Dependabot, SARIF and more) by real-world risk: known exploited in CISA KEV first, then Critical and "
            "High past their SLA, then high EPSS exploit probability, then remaining Critical and High. Each "
            "result carries a priority_tier and plain-language reasons. Scope it to a product, engagement or "
            "product type, or leave the scope empty for the whole instance."
        ),
        annotations=READ_ONLY,
    )
    async def prioritize_findings(
        product_id: Annotated[ObjectId | None, Field(description="Product (asset) id.")] = None,
        product_name: Annotated[ShortText | None, Field(description="Exact product name, case-insensitive.")] = None,
        product_type_id: Annotated[ObjectId | None, Field(description="Product type (organization) id.")] = None,
        engagement_id: Annotated[ObjectId | None, Field(description="Engagement id.")] = None,
        min_epss_percentile: Annotated[
            float, Field(ge=0, le=100, description="EPSS percentile (0 to 100) that counts as high. Default 90.")
        ] = 90,
        limit: Annotated[int, Field(ge=1, le=50, description="How many findings to return.")] = 15,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        scope = _scope(product_id, product_name, product_type_id, engagement_id)
        base = {**scope, **OPEN_FILTERS}
        filters = await app.finding_filters(ctx)
        notes: list[str] = []
        candidate_sets: dict[str, dict[str, Any]] = {
            "severe": {**base, "severity": ["Critical", "High"], "o": ["numerical_severity", "sla_expiration_date"]}
        }
        optional = {
            "known_exploited": {**base, "known_exploited": True, "o": ["numerical_severity"]},
            "outside_of_sla": {**base, "outside_of_sla": 1, "o": ["sla_expiration_date"]},
            "epss_percentile_min": {
                **base,
                "epss_percentile_min": min_epss_percentile,
                "o": ["numerical_severity"],
            },
        }
        for name, params in optional.items():
            if _supported(filters, name) is False:
                notes.append(_unsupported_note(name))
            else:
                candidate_sets[name] = params
        if filters is None:
            notes.append(
                "Could not read the instance's API schema, so newer filters were sent unchecked. Rankings still "
                "use each finding's own fields."
            )

        pool: dict[int, dict[str, Any]] = {}
        limiter = anyio.Semaphore(MAX_PARALLEL)

        async def run(params: dict[str, Any]) -> None:
            async with limiter:
                data = await app.get(ctx, "findings/", {**params, "limit": CANDIDATE_POOL}, resource="findings")
            rows = data.get("results") or [] if isinstance(data, dict) else []
            for row in rows:
                if isinstance(row, dict) and isinstance(row.get("id"), int):
                    pool[row["id"]] = row

        async with anyio.create_task_group() as tg:
            for params in candidate_sets.values():
                tg.start_soon(run, params)

        today = dt.date.today()
        threshold = min_epss_percentile / 100
        ranked = []
        for record in pool.values():
            tier, key, reasons = assess(record, today, threshold)
            ranked.append((key, tier, reasons, record))
        ranked.sort(key=lambda item: item[0])
        results = [finding_priority(record, tier, reasons) for _, tier, reasons, record in ranked[:limit]]
        tiers: dict[str, int] = {}
        for _, tier, _, _ in ranked:
            tiers[str(tier)] = tiers.get(str(tier), 0) + 1
        out: dict[str, Any] = {
            "filters": scope,
            "ranking": (
                "1 known exploited (CISA KEV), 2 Critical/High past SLA, 3 EPSS percentile >= "
                f"{min_epss_percentile:g}, 4 other Critical/High, 5 other past SLA, 6 the rest"
            ),
            "candidates_considered": len(pool),
            "candidates_by_tier": dict(sorted(tiers.items())),
            "returned": len(results),
            "results": results,
        }
        if notes:
            out["notes"] = notes
        return out

    @mcp.tool(
        title="Overdue findings",
        description=describe(
            "List open findings that are past their remediation SLA (overdue, SLA breached), most overdue first. "
            "Answers 'what is overdue?', 'which vulnerabilities broke SLA?' and 'what is about to miss its "
            "deadline?'. Each result includes sla_expiration_date and sla_days_remaining (negative when overdue). "
            "Needs SLAs to be enabled in DefectDojo.",
            paged=True,
        ),
        annotations=READ_ONLY,
    )
    async def list_overdue_findings(
        product_id: Annotated[ObjectId | None, Field(description="Product (asset) id.")] = None,
        product_name: Annotated[ShortText | None, Field(description="Exact product name, case-insensitive.")] = None,
        product_type_id: Annotated[ObjectId | None, Field(description="Product type (organization) id.")] = None,
        engagement_id: Annotated[ObjectId | None, Field(description="Engagement id.")] = None,
        limit: Limit = DEFAULT_PAGE,
        offset: Offset = 0,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        filters = await app.finding_filters(ctx)
        if _supported(filters, "outside_of_sla") is False:
            raise ToolError(_unsupported_note("outside_of_sla") + " Upgrade DefectDojo to use this tool.")
        scope = _scope(product_id, product_name, product_type_id, engagement_id)
        params = {**scope, **OPEN_FILTERS, "outside_of_sla": 1, "o": ["sla_expiration_date", "numerical_severity"]}
        result = await app.page(ctx, "findings/", params, limit, offset, _identity, "findings")
        today = dt.date.today()
        overdue = []
        for record in result["results"]:
            expiry = _date(record.get("sla_expiration_date"))
            if expiry is not None and expiry < today:
                overdue.append(shaping.finding_summary(record))
        dropped = len(result["results"]) - len(overdue)
        result["results"] = overdue
        result["returned"] = len(overdue)
        result["filters"] = scope
        if dropped:
            result["notes"] = [
                f"{dropped} result(s) were not past their SLA and were removed. This instance may not support the "
                "SLA filter, so count may be too high."
            ]
        return result

    @mcp.tool(
        title="Jira issue for a finding",
        description=describe(
            "Show the Jira ticket linked to a DefectDojo finding: issue key, link, and when it was created and "
            "last changed. Checks the finding's own issue and the issue of any finding group it belongs to. "
            "Answers 'is there a ticket for this?' and 'which Jira issue tracks this vulnerability?'."
        ),
        annotations=READ_ONLY,
    )
    async def get_finding_jira(finding_id: ObjectId, ctx: Context | None = None) -> dict[str, Any]:
        record = await app.get(ctx, f"findings/{finding_id}/", {"related_fields": True}, resource="finding")
        if not isinstance(record, dict):
            raise ToolError("DefectDojo returned an unexpected response for this finding.")
        issues: list[dict[str, Any]] = []
        related = record.get("related_fields")
        if isinstance(related, dict) and isinstance(related.get("jira"), dict):
            issues.append(jira_issue(related["jira"], "finding"))
        groups = record.get("finding_groups")
        if isinstance(groups, list):
            for group in groups[:20]:
                if isinstance(group, dict) and isinstance(group.get("jira_issue"), dict):
                    issue = jira_issue(group["jira_issue"], "finding_group")
                    if isinstance(group.get("id"), int):
                        issue["finding_group"] = group["id"]
                    issues.append(issue)
        out: dict[str, Any] = {"finding_id": finding_id, "linked": bool(issues), "issues": issues}
        for name in ("jira_creation", "jira_change"):
            if record.get(name):
                out[name] = shaping.safe_value(name, record[name])
        if not issues:
            out["note"] = "No Jira issue is linked to this finding or its finding groups."
        return out

    @mcp.tool(
        title="Security posture summary",
        description=describe(
            "One-call security posture summary for a product, engagement, product type or the whole instance: "
            "open findings by severity, how many are known exploited (CISA KEV) or used by ransomware, how many "
            "are past SLA, how many have a high EPSS score, how many have a fix available, and how many were "
            "found and fixed in the last 30 days. Counts only, no finding text. Use it for status updates, "
            "'how are we doing?' and risk overviews.",
            untrusted=False,
        ),
        annotations=READ_ONLY,
    )
    async def get_security_summary(
        product_id: Annotated[ObjectId | None, Field(description="Product (asset) id.")] = None,
        product_name: Annotated[ShortText | None, Field(description="Exact product name, case-insensitive.")] = None,
        product_type_id: Annotated[ObjectId | None, Field(description="Product type (organization) id.")] = None,
        engagement_id: Annotated[ObjectId | None, Field(description="Engagement id.")] = None,
        days: Annotated[int, Field(ge=1, le=365, description="Window for the new and fixed counts.")] = 30,
        ctx: Context | None = None,
    ) -> dict[str, Any]:
        scope = _scope(product_id, product_name, product_type_id, engagement_id)
        open_base = {**scope, **OPEN_FILTERS}
        since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
        filters = await app.finding_filters(ctx)
        queries: dict[str, dict[str, Any]] = {"open_total": open_base}
        for sev in shaping.SEVERITIES:
            queries[f"open_by_severity.{sev}"] = {**open_base, "severity": sev}
        queries[f"new_last_{days}_days"] = {**scope, "discovered_after": since}
        queries[f"fixed_last_{days}_days"] = {**scope, "is_mitigated": True, "mitigated_after": since}
        optional = {
            "known_exploited_open": ("known_exploited", {**open_base, "known_exploited": True}),
            "ransomware_open": ("ransomware_used", {**open_base, "ransomware_used": True}),
            "past_sla_open": ("outside_of_sla", {**open_base, "outside_of_sla": 1}),
            "high_epss_open": ("epss_percentile_min", {**open_base, "epss_percentile_min": 90}),
            "fix_available_open": ("fix_available", {**open_base, "fix_available": True}),
        }
        unavailable: list[str] = []
        for label, (name, params) in optional.items():
            if _supported(filters, name) is False:
                unavailable.append(label)
            else:
                queries[label] = params
        counts = await fetch_counts(ctx, queries)

        out: dict[str, Any] = {
            "filters": scope,
            "open_total": counts["open_total"],
            "open_by_severity": {s: counts[f"open_by_severity.{s}"] for s in shaping.SEVERITIES},
            f"new_last_{days}_days": counts[f"new_last_{days}_days"],
            f"fixed_last_{days}_days": counts[f"fixed_last_{days}_days"],
        }
        for label in optional:
            out[label] = counts.get(label)
        if unavailable:
            out["unavailable"] = unavailable
            out["notes"] = [_unsupported_note(optional[label][0]) for label in unavailable]
        if filters is None:
            out.setdefault("notes", []).append(
                "Could not read the instance's API schema. If a newer filter is unsupported, its count equals "
                "open_total; treat matching numbers with care."
            )
        out["high_epss_threshold"] = "EPSS percentile 90 or above"
        return out


_identity: Callable[[dict[str, Any]], dict[str, Any]] = dict
