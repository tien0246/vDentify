from patchpoc.agents.console import ActivityLog, ToolEntry


def test_concurrent_tool_results_are_paired_by_event_id() -> None:
    activity = ActivityLog()
    activity.add(ToolEntry(name="compare", event_id="first"))
    activity.add(ToolEntry(name="compare", event_id="second"))

    activity.update_event("first", status="done", tool_result_str="first result")
    activity.update_event("second", status="done", tool_result_str="second result")

    entries = list(activity.entries)
    assert entries[0].tool_result_str == "first result"
    assert entries[1].tool_result_str == "second result"
