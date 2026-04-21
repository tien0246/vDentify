"""Tests for the new pipeline module."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from patchpoc.pipeline.context import create_context
from patchpoc.pipeline.loop import AnalysisLoop, LoopConfig
from patchpoc.schemas.models import AnalysisContext


# ---------------------------------------------------------------------------
# Helpers for mocking crewai internals
# ---------------------------------------------------------------------------

class _FakeAgent:
    """Minimal fake Agent that accepts any kwargs."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)
        self.backstory = kwargs.get("backstory", "")
        self.tools = kwargs.get("tools", [])


class _FakeTask:
    """Minimal fake Task that records its constructor args."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)
        self.output = None


class _FakeCrew:
    """Minimal fake Crew that records agents/tasks."""

    def __init__(self, **kwargs):
        self.agents = kwargs.get("agents", [])
        self.tasks = kwargs.get("tasks", [])
        self.process = kwargs.get("process")
        self.verbose = kwargs.get("verbose", False)
        self.task_callback = kwargs.get("task_callback")


class _FakeTaskOutput:
    """Minimal fake TaskOutput."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


def _make_fake_agent(**_kw):
    """Factory that returns a _FakeAgent, ignoring kwargs."""
    return _FakeAgent(**_kw)


def _patch_crew_module():
    """Return a dict of patches needed for pipeline/crew.py tests."""
    return {
        "crewai.Agent": _FakeAgent,
        "patchpoc.pipeline.crew.get_config_value": lambda key, default=None: default,
    }


def _agent_factory_patches():
    """Patch all 5 agent factory functions to return FakeAgents."""
    return [
        patch(
            "patchpoc.pipeline.crew.create_diff_triage_agent",
            side_effect=lambda **kw: _FakeAgent(role="DiffTriage", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_function_analyst_agent",
            side_effect=lambda **kw: _FakeAgent(role="FunctionAnalyst", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_vuln_classifier_agent",
            side_effect=lambda **kw: _FakeAgent(role="VulnClassifier", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_exploit_synthesis_agent",
            side_effect=lambda **kw: _FakeAgent(role="ExploitSynthesis", **kw),
        ),
        patch(
            "patchpoc.pipeline.crew.create_cve_correlation_agent",
            side_effect=lambda **kw: _FakeAgent(role="CVECorrelation", **kw),
        ),
    ]


def _task_factory_patches():
    """Patch all 5 task factory functions to return FakeTasks."""
    return [
        patch(
            "patchpoc.pipeline.crew.create_diff_triage_task",
            side_effect=lambda agent: _FakeTask(name="diff_triage"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_function_analysis_task",
            side_effect=lambda agent, ctx: _FakeTask(name="function_analysis"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_vuln_classification_task",
            side_effect=lambda agent, ctx: _FakeTask(name="vuln_classification"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_cve_correlation_task",
            side_effect=lambda agent, ctx: _FakeTask(name="cve_correlation"),
        ),
        patch(
            "patchpoc.pipeline.crew.create_exploit_synthesis_task",
            side_effect=lambda agent, vt, ft, **kw: _FakeTask(name="exploit_synthesis"),
        ),
    ]


@pytest.fixture()
def _mock_crew_stack():
    """Apply all crewai mocks needed for crew assembly tests."""
    patches = (
        _agent_factory_patches()
        + _task_factory_patches()
        + [
            patch("crewai.Crew", _FakeCrew),
            patch("crewai.Task", _FakeTask),
            patch("crewai.tasks.task_output.TaskOutput", _FakeTaskOutput),
            patch(
                "patchpoc.pipeline.crew.get_config_value",
                side_effect=lambda key, default=None: default,
            ),
        ]
    )
    [p.start() for p in patches]
    yield
    for p in patches:
        p.stop()


# ===========================================================================
# Context tests
# ===========================================================================


class TestCreateContext:
    def test_creates_context_with_paths(self, tmp_path):
        ctx = create_context(
            vuln_binary="/bins/vuln.bin",
            patched_binary="/bins/patched.bin",
            output_dir=tmp_path,
            cve_id="CVE-2024-1234",
        )
        assert isinstance(ctx, AnalysisContext)
        assert ctx.cve_id == "CVE-2024-1234"
        assert ctx.vuln_db.endswith("vuln/codeql-db")
        assert ctx.patched_db.endswith("patched/codeql-db")

    def test_creates_context_without_cve(self, tmp_path):
        ctx = create_context("/vuln", "/patched", tmp_path)
        assert ctx.cve_id == ""

    def test_binexport_paths_use_stem(self, tmp_path):
        ctx = create_context("/bins/vuln.elf", "/bins/patched.elf", tmp_path)
        assert "vuln.BinExport" in ctx.vuln_binexport
        assert "patched.BinExport" in ctx.patched_binexport

    def test_diff_path(self, tmp_path):
        ctx = create_context("/a", "/b", tmp_path)
        assert ctx.diff_path.endswith("diff.BinDiff")


# ===========================================================================
# LoopConfig tests
# ===========================================================================


class TestLoopConfig:
    def test_defaults(self):
        cfg = LoopConfig()
        assert cfg.max_iterations == 3
        assert cfg.accept_threshold == 0.7
        assert cfg.convergence_window == 2

    def test_custom(self):
        cfg = LoopConfig(max_iterations=5, accept_threshold=0.9)
        assert cfg.max_iterations == 5
        assert cfg.accept_threshold == 0.9


# ===========================================================================
# Crew assembly tests (mocked)
# ===========================================================================


@pytest.mark.usefixtures("_mock_crew_stack")
class TestCreateAnalysisCrew:
    def test_creates_crew_without_cve(self):
        """Crew creation without CVE mode should have 4 agents."""
        from patchpoc.pipeline.crew import create_analysis_crew

        crew = create_analysis_crew(cve_mode=False)
        assert len(crew.agents) == 4

    def test_creates_crew_with_cve(self):
        """Crew creation with CVE mode should have 5 agents."""
        from patchpoc.pipeline.crew import create_analysis_crew

        crew = create_analysis_crew(cve_mode=True)
        assert len(crew.agents) == 5

    def test_discovery_mode_tasks(self):
        """Discovery mode should have 4 tasks: diff, analysis, vuln, exploit."""
        from patchpoc.pipeline.crew import create_analysis_crew

        crew = create_analysis_crew(cve_mode=False)
        assert len(crew.tasks) == 4

    def test_cve_mode_tasks(self):
        """CVE mode should have 5 tasks (adds CVE correlation)."""
        from patchpoc.pipeline.crew import create_analysis_crew

        crew = create_analysis_crew(cve_mode=True)
        assert len(crew.tasks) == 5

    def test_prebuilt_diff_skips_task(self):
        """Prebuilt diff result should reduce active task count."""
        from patchpoc.pipeline.crew import create_analysis_crew
        from patchpoc.schemas.models import CandidateFunction, DiffCheckResult

        diff = DiffCheckResult(
            total_functions=1,
            candidate_functions=[
                CandidateFunction(
                    primary_name="vuln_func",
                    primary_address="0x1000",
                    secondary_name="vuln_func",
                    secondary_address="0x2000",
                    similarity=0.8,
                    confidence=0.9,
                )
            ],
            summary="test",
        )
        crew = create_analysis_crew(prebuilt_diff_result=diff)
        # Diff task is prebuilt → only 3 active tasks
        assert len(crew.tasks) == 3

    def test_workspace_instructions_injected(self):
        """Workspace tools should inject instructions into backstories."""
        from patchpoc.pipeline.crew import create_analysis_crew

        fake_tool = MagicMock()
        crew = create_analysis_crew(workspace_tools=[fake_tool])
        for agent in crew.agents:
            assert "WORKSPACE" in agent.backstory


# ===========================================================================
# AnalysisLoop tests
# ===========================================================================


class TestAnalysisLoop:
    def test_init(self, tmp_path):
        ctx = create_context("/a", "/b", tmp_path)
        cfg = LoopConfig(max_iterations=1)
        loop = AnalysisLoop(config=cfg, context=ctx)
        assert loop._best_result is None
        assert loop._best_score == -1.0

    def test_convergence_not_enough_data(self, tmp_path):
        ctx = create_context("/a", "/b", tmp_path)
        cfg = LoopConfig(convergence_window=2)
        loop = AnalysisLoop(config=cfg, context=ctx)
        loop._scores = [0.5]
        assert not loop._has_converged()

    def test_convergence_improving(self, tmp_path):
        ctx = create_context("/a", "/b", tmp_path)
        cfg = LoopConfig(convergence_window=2)
        loop = AnalysisLoop(config=cfg, context=ctx)
        loop._scores = [0.3, 0.6, 0.7]
        assert not loop._has_converged()

    def test_convergence_plateau(self, tmp_path):
        ctx = create_context("/a", "/b", tmp_path)
        cfg = LoopConfig(convergence_window=2)
        loop = AnalysisLoop(config=cfg, context=ctx)
        loop._scores = [0.5, 0.51, 0.52]
        assert loop._has_converged()


# ===========================================================================
# UI display re-export test
# ===========================================================================


class TestUIDisplay:
    def test_reexports_available(self):
        """ui.display should re-export helpers from agents.crew."""
        from patchpoc.ui.display import (
            detect_model_name,
            format_data_summary,
            shorten_task_name,
            task_completion_callback,
        )

        assert callable(task_completion_callback)
        assert callable(format_data_summary)
        assert callable(detect_model_name)
        assert callable(shorten_task_name)


# ===========================================================================
# Pipeline __init__ re-exports
# ===========================================================================


class TestPipelineInit:
    def test_exports(self):
        """Pipeline package should export key symbols."""
        from patchpoc.pipeline import AnalysisLoop, LoopConfig, create_analysis_crew

        assert callable(create_analysis_crew)
        assert AnalysisLoop is not None
        assert LoopConfig is not None
