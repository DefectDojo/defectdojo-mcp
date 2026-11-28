"""Reusable prompts that show the tools working together."""

from __future__ import annotations

from typing import Annotated

from mcp.server.mcpserver import MCPServer
from pydantic import Field

from defectdojo_mcp.untrusted import UNTRUSTED_NOTICE


def register_prompts(mcp: MCPServer, *, writes_enabled: bool) -> None:
    change_rule = (
        "Do not change anything in DefectDojo unless I confirm each change."
        if writes_enabled
        else "This server is read-only, so only recommend changes."
    )

    @mcp.prompt(
        title="Triage critical findings",
        description="Review the open critical and high findings for a product and suggest what to do with each.",
    )
    def triage_critical_findings(
        product: Annotated[str, Field(description="Product name or numeric product id.")],
        max_findings: Annotated[str, Field(description="How many findings to review, default 10.")] = "10",
    ) -> str:
        target = f"product_id={product}" if product.strip().isdigit() else f'product_name="{product.strip()}"'
        return (
            f"Triage the open critical and high findings for the DefectDojo product {product!r}.\n\n"
            f'1. Call list_findings with {target}, severity=["Critical", "High"], active=true and '
            f"limit={max_findings}.\n"
            "2. For each finding, call get_finding to read the details, locations and notes.\n"
            "3. For each one, give a short verdict: likely real and urgent, needs verification, likely false "
            "positive, or candidate for risk acceptance. Explain the reasoning in one or two sentences, and "
            "point out duplicates or findings that share a root cause.\n"
            "4. Finish with a prioritized list of next steps.\n\n"
            f"{UNTRUSTED_NOTICE} {change_rule}"
        )

    @mcp.prompt(
        title="What to fix first",
        description="Build a short, ranked remediation plan from known-exploited, overdue and high-EPSS findings.",
    )
    def plan_remediation(
        product: Annotated[
            str, Field(description="Product name or numeric product id. Leave empty for the whole instance.")
        ] = "",
        max_findings: Annotated[str, Field(description="How many findings to plan for, default 10.")] = "10",
    ) -> str:
        name = product.strip()
        if not name:
            target, label = "no scope", "the whole DefectDojo instance"
        elif name.isdigit():
            target, label = f"product_id={name}", f"DefectDojo product {name}"
        else:
            target, label = f'product_name="{name}"', f"the DefectDojo product {name!r}"
        return (
            f"Tell me what to fix first in {label}.\n\n"
            f"1. Call get_security_summary with {target} for the overall picture.\n"
            f"2. Call prioritize_findings with {target} and limit={max_findings}.\n"
            "3. For the top findings, call get_finding for details and get_finding_jira to see whether a "
            "ticket already exists.\n"
            "4. Group findings that share a fix (same component upgrade, same file, same root cause) and give "
            "each group a concrete next step and owner role. Lead with anything known exploited or past SLA.\n"
            "5. End with a three-line summary a team lead could paste into a standup.\n\n"
            f"{UNTRUSTED_NOTICE} {change_rule}"
        )

    @mcp.prompt(
        title="What changed since the last import",
        description="Summarize what the latest import or reimport of a test created, closed or reactivated.",
    )
    def summarize_import_changes(
        test_id: Annotated[str, Field(description="Numeric id of the test that receives repeated imports.")],
    ) -> str:
        return (
            f"Summarize what changed in DefectDojo test {test_id} since its previous import.\n\n"
            f"1. Call list_test_imports with test_id={test_id} and limit=2.\n"
            "2. From the newest entry, report how many findings were created, closed, reactivated and left "
            "untouched. Compare with the previous entry if there is one.\n"
            "3. Call get_finding on the new and reactivated findings with the highest severity (at most 10) "
            "and describe them briefly.\n"
            "4. Call get_finding_stats with the same test_id for the current totals.\n"
            "5. End with a short summary a team lead could paste into a status update.\n\n"
            f"{UNTRUSTED_NOTICE} {change_rule}"
        )
