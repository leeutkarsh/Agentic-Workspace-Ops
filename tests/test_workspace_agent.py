import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.types import Command
from streamlit.testing.v1 import AppTest

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from agent import Agent  # noqa: E402
from threat import Threat  # noqa: E402
from tools import WorkspaceTools  # noqa: E402


class FakeExecute:
    def __init__(self, payload):
        self._payload = payload

    def execute(self):
        return self._payload


def make_mock_services():
    sheets = MagicMock()
    gmail = MagicMock()
    calendar = MagicMock()

    sheets.spreadsheets.return_value.get.return_value = FakeExecute(
        {
            "spreadsheetId": "sheet123",
            "spreadsheetUrl": "https://docs.google.com/spreadsheets/d/sheet123/edit",
            "properties": {"title": "Team Tracker"},
            "sheets": [
                {
                    "properties": {
                        "sheetId": 0,
                        "title": "Sheet1",
                        "gridProperties": {"rowCount": 100, "columnCount": 10},
                    }
                }
            ],
        }
    )
    sheets.spreadsheets.return_value.values.return_value.get.return_value = FakeExecute(
        {
            "range": "Sheet1!A1:C3",
            "values": [
                ["Name", "Email", "Status"],
                ["Alice", "alice@example.com", "Pending"],
                ["Bob", "bob@example.com", "Done"],
            ],
        }
    )
    sheets.spreadsheets.return_value.values.return_value.update.return_value = FakeExecute(
        {
            "updatedRange": "Sheet1!C2",
            "updatedRows": 1,
            "updatedColumns": 1,
            "updatedCells": 1,
        }
    )
    sheets.spreadsheets.return_value.values.return_value.append.return_value = FakeExecute(
        {"updates": {"updatedRange": "Sheet1!A4:C4", "updatedRows": 1, "updatedCells": 3}}
    )
    sheets.spreadsheets.return_value.create.return_value = FakeExecute(
        {
            "spreadsheetId": "new_sheet_999",
            "spreadsheetUrl": "https://docs.google.com/spreadsheets/d/new_sheet_999/edit",
            "properties": {"title": "Project Plan"},
            "sheets": [{"properties": {"sheetId": 0, "title": "Tasks"}}],
        }
    )

    gmail.users.return_value.drafts.return_value.create.return_value = FakeExecute(
        {"id": "draft_1"}
    )
    gmail.users.return_value.drafts.return_value.send.return_value = FakeExecute(
        {"id": "msg_1", "threadId": "thread_1"}
    )
    gmail.users.return_value.drafts.return_value.list.return_value = FakeExecute(
        {"resultSizeEstimate": 1, "drafts": [{"id": "draft_1", "message": {"id": "m1", "threadId": "t1"}}]}
    )
    gmail.users.return_value.drafts.return_value.get.return_value = FakeExecute(
        {
            "id": "draft_1",
            "message": {
                "id": "m1",
                "threadId": "t1",
                "snippet": "Hello Alice",
                "payload": {
                    "mimeType": "text/plain",
                    "headers": [
                        {"name": "To", "value": "alice@example.com"},
                        {"name": "Subject", "value": "Update"},
                    ],
                    "body": {"data": "SGVsbG8gQWxpY2U"},  # "Hello Alice" without padding
                },
            },
        }
    )
    gmail.users.return_value.messages.return_value.send.return_value = FakeExecute(
        {"id": "sent_msg_1", "threadId": "thread_sent_1"}
    )

    calendar.events.return_value.list.return_value = FakeExecute(
        {
            "items": [
                {
                    "id": "ev_1",
                    "summary": "Morning Standup",
                    "start": {"dateTime": "2026-12-18T10:00:00+05:30"},
                    "end": {"dateTime": "2026-12-18T11:00:00+05:30"},
                }
            ]
        }
    )
    calendar.events.return_value.get.return_value = FakeExecute(
        {
            "id": "ev_1",
            "summary": "Morning Standup",
            "start": {"dateTime": "2026-12-18T10:00:00+05:30"},
            "end": {"dateTime": "2026-12-18T11:00:00+05:30"},
        }
    )
    calendar.events.return_value.patch.return_value = FakeExecute(
        {
            "id": "ev_1",
            "summary": "Morning Standup",
            "start": {"dateTime": "2026-12-18T14:00:00+05:30"},
            "end": {"dateTime": "2026-12-18T15:00:00+05:30"},
            "htmlLink": "https://calendar.google.com/event?eid=ev_1",
        }
    )
    calendar.events.return_value.insert.return_value = FakeExecute(
        {
            "id": "ev_2",
            "summary": "Sync",
            "start": {"dateTime": "2026-12-18T11:00:00+05:30"},
            "end": {"dateTime": "2026-12-18T11:30:00+05:30"},
            "htmlLink": "https://calendar.google.com/event?eid=ev_2",
        }
    )

    return sheets, gmail, calendar


class FakeModel:
    """Scripted chat model supporting bind_tools and multi-step tool calls."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        resp = self._responses[self.calls]
        self.calls += 1
        return resp


class TestThreatAndTools(unittest.TestCase):
    def setUp(self):
        sheets, gmail, calendar = make_mock_services()
        with patch.dict(os.environ, {"ALLOWED_SPREADSHEET_IDS": "sheet123", "ALLOWED_EMAIL_DOMAINS": ""}):
            self.tools = WorkspaceTools(sheets_service=sheets, gmail_service=gmail, calendar_service=calendar)

    def test_spreadsheet_url_normalization_and_search_write(self):
        info = json.loads(
            self.tools.get_spreadsheet_info("https://docs.google.com/spreadsheets/d/sheet123/edit#gid=0")
        )
        self.assertEqual(info["title"], "Team Tracker")

        search_res = json.loads(self.tools.search_spreadsheet("sheet123", "alice"))
        self.assertEqual(search_res["total_matches"], 1)
        self.assertEqual(search_res["matches"][0]["row_number"], 2)

        write_res = json.loads(self.tools.write_spreadsheet("sheet123", "Sheet1!C2", [["Done"]]))
        self.assertEqual(write_res["status"], "updated")

        created = json.loads(self.tools.create_spreadsheet("Project Plan", ["Tasks"]))
        self.assertEqual(created["spreadsheet_id"], "new_sheet_999")
        self.assertIn("new_sheet_999", self.tools.allowed_spreadsheet_ids)

    def test_semicolon_recipients_and_direct_email(self):
        recipients = self.tools.validate_recipients("alice@example.com; bob@example.com")
        self.assertEqual(recipients, ["alice@example.com", "bob@example.com"])

        sent = json.loads(self.tools.send_email("alice@example.com", "Hi", "Body text"))
        self.assertEqual(sent["status"], "sent")

    def test_unpadded_base64_email_draft_decode(self):
        draft = json.loads(self.tools.get_email_draft("draft_1"))
        self.assertEqual(draft["body"], "Hello Alice")

    def test_threat_draft_is_known_exact_match(self):
        threat = Threat()
        tool_msg = ToolMessage(
            content='<untrusted_data source="list_email_drafts">\n{"drafts": [{"draft_id": "draft_12"}]}\n</untrusted_data>',
            tool_call_id="c1",
            name="list_email_drafts",
        )
        self.assertTrue(threat.draft_is_known("draft_12", [tool_msg]))
        self.assertFalse(threat.draft_is_known("draft_1", [tool_msg]))
        self.assertFalse(threat.draft_is_known("draft_99", [HumanMessage(content="send draft_12")]))

    def test_calendar_free_slots_and_partial_update(self):
        slots = json.loads(
            self.tools.find_free_slots(
                start_time="2026-12-18",
                end_time="2026-12-18",
                duration_minutes=60,
                work_start_hour=9,
                work_end_hour=13,
            )
        )
        # 09:00-10:00 (60m) and 11:00-13:00 (120m) are free around 10:00-11:00 standup
        self.assertEqual(slots["total_slots"], 2)
        self.assertEqual(slots["free_slots"][0]["minutes"], 60)
        self.assertEqual(slots["free_slots"][1]["minutes"], 120)

        updated = json.loads(
            self.tools.update_calendar_event("ev_1", start_time="2026-12-18T14:00:00+05:30")
        )
        self.assertEqual(updated["status"], "updated")

    def test_invalid_timezone_raises_value_error(self):
        with self.assertRaises(ValueError):
            self.tools.parse_calendar_time("2026-12-18T10:00", timezone="Mars/Olympus")


class TestAutonomousAgent(unittest.TestCase):
    def setUp(self):
        sheets, gmail, calendar = make_mock_services()
        with patch.dict(os.environ, {"ALLOWED_SPREADSHEET_IDS": "sheet123", "ALLOWED_EMAIL_DOMAINS": ""}):
            self.tools = WorkspaceTools(sheets_service=sheets, gmail_service=gmail, calendar_service=calendar)

    def test_full_auto_runs_multi_step_without_interrupts(self):
        model = FakeModel(
            [
                AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": "call_1",
                            "name": "write_spreadsheet",
                            "args": {"spreadsheet_id": "sheet123", "range_name": "Sheet1!C2", "values": [["Done"]]},
                        },
                        {
                            "id": "call_2",
                            "name": "send_email",
                            "args": {"recipient": "alice@example.com", "subject": "Done", "body": "Updated!"},
                        },
                    ],
                ),
                AIMessage(content="Updated the sheet and sent the email automatically."),
            ]
        )
        agent = Agent(workspace_tools=self.tools, model=model)
        cfg = Agent.build_config("t_auto", approval_mode="auto")

        result = agent.graph.invoke({"messages": [HumanMessage(content="Update sheet and email Alice")]}, cfg)
        self.assertEqual(result["messages"][-1].content, "Updated the sheet and sent the email automatically.")
        snap = agent.graph.get_state(cfg)
        self.assertEqual(len([i for t in snap.tasks for i in t.interrupts]), 0)

    def test_confirm_risky_interrupts_only_when_configured(self):
        model = FakeModel(
            [
                AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": "call_r",
                            "name": "send_email",
                            "args": {"recipient": "alice@example.com", "subject": "Done", "body": "Updated!"},
                        }
                    ],
                ),
                AIMessage(content="Email sent after confirmation."),
            ]
        )
        agent = Agent(workspace_tools=self.tools, model=model)
        cfg = Agent.build_config("t_risky", approval_mode="confirm_risky")

        agent.graph.invoke({"messages": [HumanMessage(content="Email Alice")]}, cfg)
        snap = agent.graph.get_state(cfg)
        interrupts = [i for t in snap.tasks for i in t.interrupts]
        self.assertEqual(len(interrupts), 1)

        resumed = agent.graph.invoke(Command(resume=True), cfg)
        self.assertEqual(resumed["messages"][-1].content, "Email sent after confirmation.")

    def test_sanitize_repairs_dangling_tool_calls(self):
        dangling = [
            HumanMessage(content="Do task"),
            AIMessage(
                content="",
                tool_calls=[{"id": "orphan_1", "name": "send_email", "args": {}}],
            ),
            HumanMessage(content="Retry"),
        ]
        repaired = Agent._sanitize_messages(dangling)
        self.assertEqual(len(repaired), 4)
        self.assertIsInstance(repaired[2], ToolMessage)
        self.assertEqual(repaired[2].tool_call_id, "orphan_1")


class TestStreamlitUI(unittest.TestCase):
    def test_ui_renders_and_runs_auto_task(self):
        import streamlit as st

        st.cache_resource.clear()
        sheets, gmail, calendar = make_mock_services()
        with patch.dict(os.environ, {"ALLOWED_SPREADSHEET_IDS": "sheet123", "ALLOWED_EMAIL_DOMAINS": ""}):
            tools = WorkspaceTools(sheets_service=sheets, gmail_service=gmail, calendar_service=calendar)
        model = FakeModel(
            [
                AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": "ui_call_1",
                            "name": "find_free_slots",
                            "args": {
                                "start_time": "2026-12-18",
                                "end_time": "2026-12-18",
                                "duration_minutes": 60,
                            },
                        }
                    ],
                ),
                AIMessage(content="Found 2 free slots tomorrow."),
            ]
        )
        fake_agent = Agent(workspace_tools=tools, model=model)

        with patch("agent.Agent", return_value=fake_agent):
            at = AppTest.from_file(str(PROJECT_DIR / "ui.py"), default_timeout=15).run()
            self.assertFalse(at.exception)
            self.assertFalse(at.error)
            self.assertEqual(at.segmented_control(key="execution_mode").value, "Full auto")

            at.chat_input(key="chat_input").set_value("Find free slots tomorrow").run()
            self.assertFalse(at.exception)
            self.assertFalse(at.error)
            markdown_texts = [m.value for m in at.markdown]
            self.assertIn("Found 2 free slots tomorrow.", markdown_texts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
