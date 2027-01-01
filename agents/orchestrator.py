"""LangGraph multi-agent orchestrator with parallel fan-out, retries, and approval gate."""

from __future__ import annotations

import hashlib
import operator
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated, Any, TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph

from agents.provider import ModelProvider, ModelProviderError, ModelUsage
from agents.specialized import (
    AnalysisAgent,
    AttackSimulationAgent,
    CodeScannerAgent,
    FixAgent,
    PatchExecutor,
    ReconAgent,
    ReportingAgent,
    SolutionAgent,
    VerificationAgent,
)
from agents.state import (
    AgentEvent,
    AgentEventType,
    AgentTaskRecord,
    AnalysisResult,
    ApprovalRequest,
    PatchArtifact,
    ReconOutput,
    RemediationPlan,
    SecurityReportSummary,
    VerificationResult,
    WorkflowState,
)
from shared.enums import FindingProvenance, FindingStatus


def _merge_usage(left: dict[str, int], right: dict[str, int]) -> dict[str, int]:
    merged = dict(left)
    for key, val in right.items():
        merged[key] = merged.get(key, 0) + val
    return merged


class GraphState(TypedDict):
    workflow: WorkflowState
    recon: ReconOutput | None
    code_scan_notes: Annotated[list[str], operator.add]
    dynamic_scan_notes: Annotated[list[str], operator.add]
    analyses: list[AnalysisResult]
    remediations: list[RemediationPlan]
    approvals: list[ApprovalRequest]
    patches: list[PatchArtifact]
    verifications: list[VerificationResult]
    report: SecurityReportSummary | None
    tasks: Annotated[list[AgentTaskRecord], operator.add]
    events: Annotated[list[AgentEvent], operator.add]
    errors: Annotated[list[str], operator.add]
    token_usage_total: Annotated[dict[str, int], _merge_usage]
    awaiting_approval: bool


def _make_event(
    *,
    workflow: WorkflowState,
    event_type: AgentEventType,
    agent_name: str,
    message: str,
    payload: dict[str, Any] | None = None,
    dedup_key: str | None = None,
) -> AgentEvent:
    raw = f"{workflow.scan.scan_id}|{event_type.value}|{agent_name}|{dedup_key or message}"
    event_id = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return AgentEvent(
        event_id=event_id,
        event_type=event_type,
        organization_id=workflow.project.organization_id,
        scan_id=workflow.scan.scan_id,
        agent_name=agent_name,
        message=message,
        payload=payload or {},
    )


def _usage_dict(usage: ModelUsage) -> dict[str, int]:
    return {
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "total_tokens": usage.total_tokens,
    }


def _deduplicate_events(events: list[AgentEvent]) -> list[AgentEvent]:
    seen: set[str] = set()
    unique: list[AgentEvent] = []
    for event in events:
        if event.event_id not in seen:
            seen.add(event.event_id)
            unique.append(event)
    return unique


class VulFinderOrchestrator:
    """Central LangGraph workflow coordinating all 8 VulFinder agents.

    Graph topology:
        START -> validate_scope
              -> [recon, code_scanner, attack_simulation]   (parallel fan-out)
              -> analysis
              -> solution
              -> reporting
              -> approval_gate                              (pauses for human approval)
              -> END
    Post-approval resumption (`execute_approved_remediation`) invokes FixAgent
    and VerificationAgent strictly after explicit human approval.
    """

    def __init__(
        self,
        *,
        provider: ModelProvider,
        patch_executor: PatchExecutor | None = None,
        max_agent_retries: int = 1,
        checkpointer: MemorySaver | None = None,
    ) -> None:
        self._provider = provider
        self._recon = ReconAgent()
        self._code_scanner = CodeScannerAgent()
        self._attack_sim = AttackSimulationAgent()
        self._analysis = AnalysisAgent()
        self._solution = SolutionAgent()
        self._reporting = ReportingAgent()
        self._fix = FixAgent(patch_executor=patch_executor)
        self._verifier = VerificationAgent()
        self._max_retries = max_agent_retries
        self._checkpointer = checkpointer or MemorySaver()
        self._graph = self._compile_graph()

    def _run_with_retry(
        self,
        agent_name: str,
        fn: Callable[[], tuple[Any, ModelUsage]],
        workflow: WorkflowState,
    ) -> tuple[Any | None, AgentTaskRecord, list[AgentEvent], dict[str, int]]:
        started = datetime.now(UTC)
        events = [
            _make_event(
                workflow=workflow,
                event_type=AgentEventType.AGENT_STARTED,
                agent_name=agent_name,
                message=f"{agent_name} started.",
                dedup_key="start",
            )
        ]
        last_error: str | None = None
        for attempt in range(1, self._max_retries + 2):
            try:
                value, usage = fn()
                usage_map = _usage_dict(usage)
                task = AgentTaskRecord(
                    agent_name=agent_name,
                    status="completed",
                    attempt=attempt,
                    token_usage=usage_map,
                    started_at=started,
                    completed_at=datetime.now(UTC),
                )
                events.append(
                    _make_event(
                        workflow=workflow,
                        event_type=AgentEventType.AGENT_COMPLETED,
                        agent_name=agent_name,
                        message=f"{agent_name} completed.",
                        payload={"attempt": attempt, "tokens": usage_map["total_tokens"]},
                        dedup_key="complete",
                    )
                )
                return value, task, events, usage_map
            except (ModelProviderError, Exception) as exc:
                last_error = str(exc)
                if attempt <= self._max_retries:
                    events.append(
                        _make_event(
                            workflow=workflow,
                            event_type=AgentEventType.AGENT_PROGRESS,
                            agent_name=agent_name,
                            message=f"{agent_name} retrying after error (attempt {attempt}).",
                            dedup_key=f"retry-{attempt}",
                        )
                    )
                    continue

        task = AgentTaskRecord(
            agent_name=agent_name,
            status="failed",
            attempt=self._max_retries + 1,
            error_message=last_error,
            started_at=started,
            completed_at=datetime.now(UTC),
        )
        events.append(
            _make_event(
                workflow=workflow,
                event_type=AgentEventType.AGENT_FAILED,
                agent_name=agent_name,
                message=f"{agent_name} failed: {last_error}",
                payload={"error": last_error},
                dedup_key="failed",
            )
        )
        return None, task, events, {}

    def _compile_graph(self) -> Any:
        builder: StateGraph[GraphState] = StateGraph(GraphState)

        def validate_scope(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            events: list[AgentEvent] = [
                _make_event(
                    workflow=wf,
                    event_type=AgentEventType.AGENT_STARTED,
                    agent_name="orchestrator",
                    message="Workflow started and validated scope.",
                    payload={"authorized": wf.scan.authorized},
                    dedup_key="orchestrator-start",
                )
            ]
            for f in wf.findings:
                events.append(
                    _make_event(
                        workflow=wf,
                        event_type=AgentEventType.FINDING_DETECTED,
                        agent_name="security_engine",
                        message=f"Deterministic finding detected: {f.title}",
                        payload={"finding_id": str(f.finding_id), "scanner": f.scanner_name},
                        dedup_key=f"detected-{f.finding_id}",
                    )
                )
            return {"events": events}

        def node_recon(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            val, task, events, usage = self._run_with_retry(
                self._recon.name,
                lambda: self._recon.run(self._provider, wf.project, wf.scan),
                wf,
            )
            update: dict[str, Any] = {
                "tasks": [task],
                "events": events,
                "token_usage_total": usage,
            }
            if val is not None:
                update["recon"] = val
            elif task.error_message:
                update["errors"] = [f"recon_agent: {task.error_message}"]
            return update

        def node_code_scanner(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            val, task, events, usage = self._run_with_retry(
                self._code_scanner.name,
                lambda: self._code_scanner.run(self._provider, wf.scanner_results, wf.findings),
                wf,
            )
            update: dict[str, Any] = {
                "tasks": [task],
                "events": events,
                "token_usage_total": usage,
            }
            if val is not None:
                update["code_scan_notes"] = list(val)
            elif task.error_message:
                update["errors"] = [f"code_scanner_agent: {task.error_message}"]
            return update

        def node_attack_sim(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            val, task, events, usage = self._run_with_retry(
                self._attack_sim.name,
                lambda: self._attack_sim.run(self._provider, wf.scan, wf.findings),
                wf,
            )
            update: dict[str, Any] = {
                "tasks": [task],
                "events": events,
                "token_usage_total": usage,
            }
            if val is not None:
                update["dynamic_scan_notes"] = list(val)
            elif task.error_message:
                update["errors"] = [f"attack_simulation_agent: {task.error_message}"]
            return update

        def node_analysis(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            findings_by_id = {f.finding_id: f for f in wf.findings}
            val, task, events, usage = self._run_with_retry(
                self._analysis.name,
                lambda: self._analysis.run(
                    self._provider,
                    wf.findings,
                    recon=state.get("recon"),
                    code_scan_notes=state.get("code_scan_notes", []),
                    dynamic_scan_notes=state.get("dynamic_scan_notes", []),
                ),
                wf,
            )
            analyses: list[AnalysisResult] = list(val or [])
            for a in analyses:
                source_finding = findings_by_id.get(a.finding_id)
                # Never emit `finding_confirmed` solely from LLM classification — require
                # deterministic provenance AND confirmed status on the source DB finding.
                if (
                    source_finding is not None
                    and source_finding.provenance == FindingProvenance.DETERMINISTIC_SCAN
                    and source_finding.status == FindingStatus.CONFIRMED
                    and a.classification == "confirmed_deterministic"
                ):
                    events.append(
                        _make_event(
                            workflow=wf,
                            event_type=AgentEventType.FINDING_CONFIRMED,
                            agent_name=self._analysis.name,
                            message=f"Deterministic finding confirmed: {a.finding_id}",
                            payload={"finding_id": str(a.finding_id)},
                            dedup_key=f"confirmed-{a.finding_id}",
                        )
                    )
            update: dict[str, Any] = {
                "analyses": analyses,
                "tasks": [task],
                "events": events,
                "token_usage_total": usage,
            }
            if val is None and task.error_message:
                update["errors"] = [f"analysis_agent: {task.error_message}"]
            return update

        def node_solution(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            val, task, events, usage = self._run_with_retry(
                self._solution.name,
                lambda: self._solution.run(
                    self._provider,
                    wf.findings,
                    state.get("analyses", []),
                    recon=state.get("recon"),
                ),
                wf,
            )
            plans: list[RemediationPlan] = list(val or [])
            for plan in plans:
                events.append(
                    _make_event(
                        workflow=wf,
                        event_type=AgentEventType.REMEDIATION_GENERATED,
                        agent_name=self._solution.name,
                        message=f"Remediation proposed for {plan.finding_id} (not yet applied).",
                        payload={
                            "remediation_id": str(plan.remediation_id),
                            "finding_id": str(plan.finding_id),
                            "applied": False,
                        },
                        dedup_key=f"remediation-{plan.remediation_id}",
                    )
                )
            update: dict[str, Any] = {
                "remediations": plans,
                "tasks": [task],
                "events": events,
                "token_usage_total": usage,
            }
            if val is None and task.error_message:
                update["errors"] = [f"solution_agent: {task.error_message}"]
            return update

        def node_reporting(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"].model_copy(
                update={
                    "recon": state.get("recon"),
                    "code_scan_notes": state.get("code_scan_notes", []),
                    "dynamic_scan_notes": state.get("dynamic_scan_notes", []),
                    "analyses": state.get("analyses", []),
                    "remediations": state.get("remediations", []),
                    "tasks": state.get("tasks", []),
                }
            )
            summary = self._reporting.run(wf)
            now = datetime.now(UTC)
            task = AgentTaskRecord(
                agent_name=self._reporting.name,
                status="completed",
                started_at=now,
                completed_at=now,
            )
            event = _make_event(
                workflow=wf,
                event_type=AgentEventType.AGENT_COMPLETED,
                agent_name=self._reporting.name,
                message="Security report summary generated.",
                dedup_key="report-complete",
            )
            return {"report": summary, "tasks": [task], "events": [event]}

        def node_approval_gate(state: GraphState) -> dict[str, Any]:
            wf = state["workflow"]
            plans = state.get("remediations", [])
            if not plans:
                return {"approvals": [], "awaiting_approval": False}
            approvals = [
                ApprovalRequest(remediation_id=p.remediation_id, finding_id=p.finding_id)
                for p in plans
            ]
            events = [
                _make_event(
                    workflow=wf,
                    event_type=AgentEventType.APPROVAL_REQUIRED,
                    agent_name="orchestrator",
                    message=(
                        f"Human approval required before applying fix for finding {p.finding_id}."
                    ),
                    payload={
                        "remediation_id": str(p.remediation_id),
                        "finding_id": str(p.finding_id),
                    },
                    dedup_key=f"approval-{p.remediation_id}",
                )
                for p in plans
            ]
            return {"approvals": approvals, "events": events, "awaiting_approval": True}

        builder.add_node("validate_scope", validate_scope)
        builder.add_node("recon", node_recon)
        builder.add_node("code_scanner", node_code_scanner)
        builder.add_node("attack_simulation", node_attack_sim)
        builder.add_node("analysis", node_analysis)
        builder.add_node("solution", node_solution)
        builder.add_node("reporting", node_reporting)
        builder.add_node("approval_gate", node_approval_gate)

        # Parallel fan-out from validate_scope -> 3 independent agents -> analysis join.
        builder.add_edge(START, "validate_scope")
        builder.add_edge("validate_scope", "recon")
        builder.add_edge("validate_scope", "code_scanner")
        builder.add_edge("validate_scope", "attack_simulation")
        builder.add_edge(["recon", "code_scanner", "attack_simulation"], "analysis")
        builder.add_edge("analysis", "solution")
        builder.add_edge("solution", "reporting")
        builder.add_edge("reporting", "approval_gate")
        builder.add_edge("approval_gate", END)

        return builder.compile(checkpointer=self._checkpointer)

    def run(self, initial: WorkflowState) -> WorkflowState:
        """Execute workflow through the human-approval checkpoint."""
        initial_graph_state: GraphState = {
            "workflow": initial,
            "recon": None,
            "code_scan_notes": [],
            "dynamic_scan_notes": [],
            "analyses": [],
            "remediations": [],
            "approvals": [],
            "patches": [],
            "verifications": [],
            "report": None,
            "tasks": [],
            "events": [],
            "errors": [],
            "token_usage_total": {},
            "awaiting_approval": False,
        }
        config = {"configurable": {"thread_id": str(initial.scan.scan_id)}}
        final: GraphState = self._graph.invoke(initial_graph_state, config=config)
        return initial.model_copy(
            update={
                "recon": final.get("recon"),
                "code_scan_notes": final.get("code_scan_notes", []),
                "dynamic_scan_notes": final.get("dynamic_scan_notes", []),
                "analyses": final.get("analyses", []),
                "remediations": final.get("remediations", []),
                "approvals": final.get("approvals", []),
                "patches": final.get("patches", []),
                "verifications": final.get("verifications", []),
                "report": final.get("report"),
                "tasks": final.get("tasks", []),
                "events": _deduplicate_events(final.get("events", [])),
                "token_usage_total": final.get("token_usage_total", {}),
                "awaiting_approval": bool(final.get("awaiting_approval", False)),
                "errors": final.get("errors", []),
            }
        )

    def execute_approved_remediation(
        self,
        *,
        workflow: WorkflowState,
        remediation: RemediationPlan,
        approval: ApprovalRequest,
        pre_fix_count: int,
        rerun_check: Callable[[], tuple[int, bool, str]],
    ) -> tuple[PatchArtifact, VerificationResult, list[AgentEvent]]:
        """Run FixAgent + VerificationAgent strictly after explicit human approval."""
        patch = self._fix.run(remediation=remediation, approval=approval)
        events = [
            _make_event(
                workflow=workflow,
                event_type=AgentEventType.PATCH_CREATED,
                agent_name=self._fix.name,
                message=f"Reviewable patch created on branch {patch.branch_name}.",
                payload={
                    "remediation_id": str(remediation.remediation_id),
                    "branch_name": patch.branch_name,
                },
                dedup_key=f"patch-{remediation.remediation_id}",
            )
        ]
        verification = self._verifier.run(
            finding_id=remediation.finding_id,
            remediation_id=remediation.remediation_id,
            pre_fix_count=pre_fix_count,
            rerun_check=rerun_check,
        )
        events.append(
            _make_event(
                workflow=workflow,
                event_type=AgentEventType.VERIFICATION_COMPLETED,
                agent_name=self._verifier.name,
                message=f"Verification completed: {verification.outcome}.",
                payload={
                    "finding_id": str(remediation.finding_id),
                    "outcome": verification.outcome,
                    "reopened": verification.reopened,
                },
                dedup_key=f"verify-{remediation.remediation_id}-{verification.outcome}",
            )
        )
        return patch, verification, events
