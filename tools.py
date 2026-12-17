import base64
import json
import os
import re
from datetime import datetime, time, timedelta
from email.message import EmailMessage
from email.utils import getaddresses
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dotenv import load_dotenv
from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from langchain_core.tools import StructuredTool

from threat import Threat


class WorkspaceTools:
    """Google Sheets, Gmail, and Google Calendar automation tools."""

    BASE_SCOPES = [
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/gmail.compose",
        "https://www.googleapis.com/auth/calendar.events.owned",
    ]
    GMAIL_READ_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
    SCOPES = list(BASE_SCOPES)

    _SHEET_URL_RE = re.compile(r"/spreadsheets/d/([a-zA-Z0-9-_]+)")
    _DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

    def __init__(
        self,
        sheets_service: Any = None,
        gmail_service: Any = None,
        calendar_service: Any = None,
    ):
        self.base_dir = Path(__file__).resolve().parent
        load_dotenv(dotenv_path=self.base_dir / ".env")

        self.threat = Threat()
        self.credentials_path = self.base_dir / "credentials.json"
        self.token_path = self.base_dir / "token.json"

        self.allowed_spreadsheet_ids = {
            self.normalize_spreadsheet_id(item)
            for item in (os.getenv("ALLOWED_SPREADSHEET_IDS") or "").split(",")
            if item.strip()
        }

        self.enable_gmail_read = (os.getenv("ENABLE_GMAIL_READ") or "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        self.scopes = list(self.BASE_SCOPES)
        if self.enable_gmail_read:
            self.scopes.append(self.GMAIL_READ_SCOPE)

        self.has_gmail_read = self.enable_gmail_read
        self.credentials = None

        if sheets_service is not None and gmail_service is not None and calendar_service is not None:
            self.sheets = sheets_service
            self.gmail = gmail_service
            self.calendar = calendar_service
        else:
            self.credentials = self.authenticate()
            if self.credentials and self.credentials.has_scopes([self.GMAIL_READ_SCOPE]):
                self.has_gmail_read = True
            self.sheets = sheets_service or build(
                "sheets", "v4", credentials=self.credentials, cache_discovery=False
            )
            self.gmail = gmail_service or build(
                "gmail", "v1", credentials=self.credentials, cache_discovery=False
            )
            self.calendar = calendar_service or build(
                "calendar", "v3", credentials=self.credentials, cache_discovery=False
            )

    def authenticate(self):
        if not self.credentials_path.exists():
            raise FileNotFoundError(
                f"credentials.json not found in {self.base_dir}."
            )

        credentials = None
        if self.token_path.exists():
            try:
                credentials = Credentials.from_authorized_user_file(str(self.token_path))
            except Exception:
                credentials = None

        if credentials and not credentials.has_scopes(self.scopes):
            credentials = None

        if credentials and credentials.expired:
            if credentials.refresh_token:
                try:
                    credentials.refresh(Request())
                except RefreshError:
                    credentials = None
            else:
                credentials = None

        if not credentials or not credentials.valid:
            flow = InstalledAppFlow.from_client_secrets_file(
                str(self.credentials_path),
                self.scopes,
            )
            credentials = flow.run_local_server(port=0, prompt="consent")

        with open(self.token_path, "w", encoding="utf-8") as token:
            token.write(credentials.to_json())

        return credentials

    def execute_request(self, request):
        try:
            return request.execute()
        except HttpError as error:
            try:
                details = (
                    json.loads(error.content.decode("utf-8"))
                    .get("error", {})
                    .get("message", "")
                )
            except Exception:
                details = str(error)
            raise RuntimeError(f"Google API error ({error.resp.status}): {details}") from error

    @classmethod
    def normalize_spreadsheet_id(cls, spreadsheet_id: str) -> str:
        raw = (spreadsheet_id or "").strip()
        if not raw:
            return ""
        if raw == "*":
            return "*"
        match = cls._SHEET_URL_RE.search(raw)
        if match:
            return match.group(1)
        return raw

    def check_spreadsheet_access(self, spreadsheet_id: str) -> str:
        normalized = self.normalize_spreadsheet_id(spreadsheet_id)
        if not normalized:
            raise ValueError("Spreadsheet ID is required.")
        if "*" in self.allowed_spreadsheet_ids or normalized in self.allowed_spreadsheet_ids:
            return normalized
        raise ValueError(
            "Spreadsheet not allowed. Add its ID to ALLOWED_SPREADSHEET_IDS in your .env file, "
            "or create a new spreadsheet in this session."
        )

    @staticmethod
    def _get_zoneinfo(timezone: str) -> ZoneInfo:
        tz_name = (timezone or "Asia/Kolkata").strip() or "Asia/Kolkata"
        try:
            return ZoneInfo(tz_name)
        except (ZoneInfoNotFoundError, ValueError) as error:
            raise ValueError(
                f"Unknown timezone '{tz_name}'. Use an IANA timezone like 'Asia/Kolkata' or 'UTC'."
            ) from error

    def parse_calendar_time(
        self,
        value: str,
        timezone: str = "Asia/Kolkata",
        end_of_day_if_date: bool = False,
    ) -> str:
        raw = (value or "").strip()
        if not raw:
            raise ValueError("Datetime value is required. Use ISO format, e.g. 2026-12-15T10:30.")

        tz = self._get_zoneinfo(timezone)

        if end_of_day_if_date and self._DATE_ONLY_RE.match(raw):
            raw = f"{raw}T23:59:59"

        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError as error:
            raise ValueError(
                "Use ISO datetime format, e.g. 2026-12-15T10:30."
            ) from error

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        else:
            dt = dt.astimezone(tz)

        return dt.isoformat()

    def extract_email_body(self, payload: dict[str, Any], mime_type: str):
        if payload.get("filename"):
            return None

        if payload.get("mimeType") == mime_type:
            data = payload.get("body", {}).get("data")
            if data:
                padded = data + "=" * (-len(data) % 4)
                decoded = base64.urlsafe_b64decode(padded.encode("utf-8"))
                return decoded.decode("utf-8", errors="replace")

        for part in payload.get("parts", []):
            result = self.extract_email_body(part, mime_type)
            if result:
                return result

        return None

    def validate_recipients(self, recipient_string: str) -> list[str]:
        raw = (recipient_string or "").strip()
        if not raw:
            raise ValueError("Recipient is required.")

        if "\r" in raw or "\n" in raw:
            raise ValueError("Invalid recipient format.")

        # Support semicolon-separated recipient lists common on Windows/Outlook
        normalized = raw.replace(";", ",")
        recipients = [address.strip() for _, address in getaddresses([normalized]) if address.strip()]

        if not recipients:
            raise ValueError("Invalid email address.")

        for address in recipients:
            if "@" not in address or " " in address:
                raise ValueError(f"Invalid email address: {address}")
            local, domain = address.rsplit("@", 1)
            if not local or not domain or "." not in domain:
                raise ValueError(f"Invalid email address: {address}")

        self.threat.check_recipients(recipients)
        return recipients

    def _build_raw_email(
        self,
        recipient: str,
        subject: str,
        body: str,
        cc: str = "",
        bcc: str = "",
    ) -> str:
        clean_subject = (subject or "").strip()
        clean_body = body or ""
        if not clean_subject:
            raise ValueError("Subject cannot be empty.")
        if not clean_body.strip():
            raise ValueError("Email body cannot be empty.")

        email = EmailMessage()
        email["To"] = ", ".join(self.validate_recipients(recipient))

        if (cc or "").strip():
            email["Cc"] = ", ".join(self.validate_recipients(cc))
        if (bcc or "").strip():
            email["Bcc"] = ", ".join(self.validate_recipients(bcc))

        email["Subject"] = clean_subject
        email.set_content(clean_body)

        return base64.urlsafe_b64encode(email.as_bytes()).decode("utf-8")

    # ------------------------------------------------------------------
    # Google Sheets Tools
    # ------------------------------------------------------------------

    def list_allowed_spreadsheets(self) -> str:
        """List configured spreadsheet IDs and fetch their titles and sheet tabs."""
        if not self.allowed_spreadsheet_ids:
            return json.dumps({
                "wildcard": False,
                "spreadsheets": [],
                "message": "No spreadsheet IDs configured in ALLOWED_SPREADSHEET_IDS.",
            })

        if "*" in self.allowed_spreadsheet_ids:
            specific_ids = sorted(sid for sid in self.allowed_spreadsheet_ids if sid != "*")
            return json.dumps({
                "wildcard": True,
                "spreadsheets": [{"spreadsheet_id": sid} for sid in specific_ids],
                "message": "Any spreadsheet ID or URL is allowed (wildcard '*' enabled).",
            })

        items = []
        for sid in sorted(self.allowed_spreadsheet_ids):
            try:
                info = json.loads(self.get_spreadsheet_info(sid))
                items.append(info)
            except Exception as error:
                items.append({"spreadsheet_id": sid, "error": str(error)})

        return json.dumps({"wildcard": False, "spreadsheets": items}, ensure_ascii=False)

    def create_spreadsheet(
        self,
        title: str,
        sheet_names: list[str] | None = None,
    ) -> str:
        """Create a new Google Spreadsheet and authorize it for this session."""
        clean_title = (title or "").strip()
        if not clean_title:
            raise ValueError("Spreadsheet title is required.")

        body: dict[str, Any] = {"properties": {"title": clean_title}}
        if sheet_names:
            cleaned_tabs = [name.strip() for name in sheet_names if (name or "").strip()]
            if cleaned_tabs:
                body["sheets"] = [{"properties": {"title": name}} for name in cleaned_tabs]

        created = self.execute_request(
            self.sheets.spreadsheets().create(
                body=body,
                fields="spreadsheetId,spreadsheetUrl,properties(title),sheets(properties(sheetId,title))",
            )
        )

        sid = created.get("spreadsheetId")
        if sid:
            self.allowed_spreadsheet_ids.add(sid)

        return json.dumps(
            {
                "status": "created",
                "spreadsheet_id": sid,
                "title": created.get("properties", {}).get("title"),
                "url": created.get("spreadsheetUrl"),
                "sheets": [
                    {
                        "sheet_id": s["properties"]["sheetId"],
                        "name": s["properties"]["title"],
                    }
                    for s in created.get("sheets", [])
                ],
            },
            ensure_ascii=False,
        )

    def get_spreadsheet_info(self, spreadsheet_id: str) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)

        result = self.execute_request(
            self.sheets.spreadsheets().get(
                spreadsheetId=sid,
                fields=(
                    "spreadsheetId,spreadsheetUrl,"
                    "properties(title),"
                    "sheets(properties(sheetId,title,gridProperties(rowCount,columnCount)))"
                ),
            )
        )

        spreadsheet_data = {
            "spreadsheet_id": result.get("spreadsheetId"),
            "title": result.get("properties", {}).get("title"),
            "url": result.get("spreadsheetUrl"),
            "sheets": [
                {
                    "sheet_id": sheet["properties"]["sheetId"],
                    "name": sheet["properties"]["title"],
                    "rows": sheet["properties"].get("gridProperties", {}).get("rowCount"),
                    "columns": sheet["properties"].get("gridProperties", {}).get("columnCount"),
                }
                for sheet in result.get("sheets", [])
            ],
        }

        return json.dumps(spreadsheet_data, ensure_ascii=False)

    def read_spreadsheet(
        self,
        spreadsheet_id: str,
        range_name: str,
        max_rows: int = 100,
    ) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)
        clean_range = (range_name or "").strip()
        if not clean_range:
            raise ValueError("Range name cannot be empty.")

        max_rows = max(1, min(max_rows, 500))

        result = self.execute_request(
            self.sheets.spreadsheets().values().get(
                spreadsheetId=sid,
                range=clean_range,
                valueRenderOption="FORMATTED_VALUE",
            )
        )

        values = result.get("values", [])
        truncated = len(values) > max_rows
        sliced = values[:max_rows]

        return json.dumps(
            {
                "spreadsheet_id": sid,
                "range": result.get("range", clean_range),
                "row_count": len(sliced),
                "values": sliced,
                "truncated": truncated,
            },
            ensure_ascii=False,
        )

    def search_spreadsheet(
        self,
        spreadsheet_id: str,
        query: str,
        range_name: str = "A1:Z1000",
        max_matches: int = 25,
    ) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)
        clean_query = (query or "").strip().lower()
        if not clean_query:
            raise ValueError("Search query cannot be empty.")

        clean_range = (range_name or "A1:Z1000").strip() or "A1:Z1000"
        max_matches = max(1, min(max_matches, 100))

        result = self.execute_request(
            self.sheets.spreadsheets().values().get(
                spreadsheetId=sid,
                range=clean_range,
                valueRenderOption="FORMATTED_VALUE",
            )
        )

        rows = result.get("values", [])
        header = rows[0] if rows else []
        matches = []
        for idx, row in enumerate(rows, start=1):
            if any(clean_query in str(cell).lower() for cell in row):
                matches.append({"row_number": idx, "values": row})
                if len(matches) >= max_matches:
                    break

        return json.dumps(
            {
                "spreadsheet_id": sid,
                "range": result.get("range", clean_range),
                "query": query,
                "header": header,
                "total_matches": len(matches),
                "matches": matches,
            },
            ensure_ascii=False,
        )

    def write_spreadsheet(
        self,
        spreadsheet_id: str,
        range_name: str,
        values: list[list[Any]],
    ) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)
        clean_range = (range_name or "").strip()
        if not clean_range:
            raise ValueError("Range name cannot be empty.")
        if not values or not isinstance(values, list):
            raise ValueError("Values must be a non-empty 2D list of rows.")

        result = self.execute_request(
            self.sheets.spreadsheets().values().update(
                spreadsheetId=sid,
                range=clean_range,
                valueInputOption="USER_ENTERED",
                body={"values": values},
            )
        )

        return json.dumps(
            {
                "status": "updated",
                "spreadsheet_id": sid,
                "updated_range": result.get("updatedRange"),
                "updated_rows": result.get("updatedRows"),
                "updated_columns": result.get("updatedColumns"),
                "updated_cells": result.get("updatedCells"),
            },
            ensure_ascii=False,
        )

    def append_spreadsheet(
        self,
        spreadsheet_id: str,
        range_name: str,
        rows: list[list[Any]],
    ) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)
        clean_range = (range_name or "").strip()
        if not clean_range:
            raise ValueError("Range name cannot be empty.")
        if not rows or not isinstance(rows, list):
            raise ValueError("Rows must be a non-empty 2D list.")

        result = self.execute_request(
            self.sheets.spreadsheets().values().append(
                spreadsheetId=sid,
                range=clean_range,
                valueInputOption="USER_ENTERED",
                insertDataOption="INSERT_ROWS",
                body={"values": rows},
            )
        )
        updates = result.get("updates", {})

        return json.dumps(
            {
                "status": "appended",
                "spreadsheet_id": sid,
                "updated_range": updates.get("updatedRange"),
                "updated_rows": updates.get("updatedRows"),
                "updated_cells": updates.get("updatedCells"),
            },
            ensure_ascii=False,
        )

    def clear_spreadsheet(
        self,
        spreadsheet_id: str,
        range_name: str,
    ) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)
        clean_range = (range_name or "").strip()
        if not clean_range:
            raise ValueError("Range name cannot be empty.")

        result = self.execute_request(
            self.sheets.spreadsheets().values().clear(
                spreadsheetId=sid,
                range=clean_range,
                body={},
            )
        )

        return json.dumps(
            {
                "status": "cleared",
                "spreadsheet_id": sid,
                "cleared_range": result.get("clearedRange"),
            },
            ensure_ascii=False,
        )

    def create_sheet_tab(
        self,
        spreadsheet_id: str,
        title: str,
    ) -> str:
        sid = self.check_spreadsheet_access(spreadsheet_id)
        clean_title = (title or "").strip()
        if not clean_title:
            raise ValueError("Sheet tab title is required.")

        result = self.execute_request(
            self.sheets.spreadsheets().batchUpdate(
                spreadsheetId=sid,
                body={"requests": [{"addSheet": {"properties": {"title": clean_title}}}]},
            )
        )
        reply = (result.get("replies") or [{}])[0].get("addSheet", {}).get("properties", {})

        return json.dumps(
            {
                "status": "tab_created",
                "spreadsheet_id": sid,
                "sheet_id": reply.get("sheetId"),
                "title": reply.get("title", clean_title),
            },
            ensure_ascii=False,
        )

    # ------------------------------------------------------------------
    # Gmail Tools
    # ------------------------------------------------------------------

    def send_email(
        self,
        recipient: str,
        subject: str,
        body: str,
        cc: str = "",
        bcc: str = "",
        thread_id: str = "",
    ) -> str:
        raw_message = self._build_raw_email(recipient, subject, body, cc=cc, bcc=bcc)
        payload: dict[str, Any] = {"raw": raw_message}
        if (thread_id or "").strip():
            payload["threadId"] = thread_id.strip()

        result = self.execute_request(
            self.gmail.users().messages().send(userId="me", body=payload)
        )

        return json.dumps(
            {
                "status": "sent",
                "message_id": result.get("id"),
                "thread_id": result.get("threadId"),
                "to": recipient,
                "subject": subject.strip(),
                "message": "Email sent successfully.",
            },
            ensure_ascii=False,
        )

    def create_email_draft(
        self,
        recipient: str,
        subject: str,
        body: str,
        cc: str = "",
        bcc: str = "",
        thread_id: str = "",
    ) -> str:
        raw_message = self._build_raw_email(recipient, subject, body, cc=cc, bcc=bcc)
        message_body: dict[str, Any] = {"raw": raw_message}
        if (thread_id or "").strip():
            message_body["threadId"] = thread_id.strip()

        draft = self.execute_request(
            self.gmail.users().drafts().create(
                userId="me",
                body={"message": message_body},
            )
        )

        return json.dumps(
            {
                "status": "draft_created",
                "draft_id": draft["id"],
                "message": "Email saved in Gmail Drafts.",
            },
            ensure_ascii=False,
        )

    def update_email_draft(
        self,
        draft_id: str,
        recipient: str,
        subject: str,
        body: str,
        cc: str = "",
        bcc: str = "",
        thread_id: str = "",
    ) -> str:
        clean_id = (draft_id or "").strip()
        if not clean_id:
            raise ValueError("Draft ID is required.")

        raw_message = self._build_raw_email(recipient, subject, body, cc=cc, bcc=bcc)
        message_body: dict[str, Any] = {"raw": raw_message}
        if (thread_id or "").strip():
            message_body["threadId"] = thread_id.strip()

        draft = self.execute_request(
            self.gmail.users().drafts().update(
                userId="me",
                id=clean_id,
                body={"message": message_body},
            )
        )

        return json.dumps(
            {
                "status": "draft_updated",
                "draft_id": draft.get("id", clean_id),
                "message": "Gmail draft updated successfully.",
            },
            ensure_ascii=False,
        )

    def delete_email_draft(self, draft_id: str) -> str:
        clean_id = (draft_id or "").strip()
        if not clean_id:
            raise ValueError("Draft ID is required.")

        self.execute_request(
            self.gmail.users().drafts().delete(userId="me", id=clean_id)
        )

        return json.dumps(
            {
                "status": "draft_deleted",
                "draft_id": clean_id,
            },
            ensure_ascii=False,
        )

    def list_email_drafts(
        self,
        max_results: int = 10,
        query: str = "",
    ) -> str:
        max_results = max(1, min(max_results, 50))
        clean_query = (query or "").strip() or None

        result = self.execute_request(
            self.gmail.users().drafts().list(
                userId="me",
                maxResults=max_results,
                q=clean_query,
            )
        )

        drafts = []
        for draft in result.get("drafts", []):
            draft_id = draft["id"]
            entry: dict[str, Any] = {
                "draft_id": draft_id,
                "message_id": draft.get("message", {}).get("id"),
                "thread_id": draft.get("message", {}).get("threadId"),
            }
            try:
                detail = self.execute_request(
                    self.gmail.users().drafts().get(
                        userId="me",
                        id=draft_id,
                        format="metadata",
                    )
                )
                msg = detail.get("message", {})
                headers = {
                    h["name"].lower(): h["value"]
                    for h in msg.get("payload", {}).get("headers", [])
                }
                entry["to"] = headers.get("to")
                entry["subject"] = headers.get("subject")
                entry["snippet"] = msg.get("snippet", "")
            except Exception:
                pass
            drafts.append(entry)

        return json.dumps(
            {
                "total_estimate": result.get("resultSizeEstimate", len(drafts)),
                "drafts": drafts,
            },
            ensure_ascii=False,
        )

    def get_email_draft(self, draft_id: str) -> str:
        clean_id = (draft_id or "").strip()
        if not clean_id:
            raise ValueError("Draft ID is required.")

        draft = self.execute_request(
            self.gmail.users().drafts().get(
                userId="me",
                id=clean_id,
                format="full",
            )
        )

        message = draft.get("message", {})
        payload = message.get("payload", {})
        headers = {
            header["name"].lower(): header["value"]
            for header in payload.get("headers", [])
        }

        body = (
            self.extract_email_body(payload, "text/plain")
            or self.extract_email_body(payload, "text/html")
            or ""
        )

        return json.dumps(
            {
                "draft_id": draft.get("id"),
                "message_id": message.get("id"),
                "thread_id": message.get("threadId"),
                "to": headers.get("to"),
                "cc": headers.get("cc"),
                "bcc": headers.get("bcc"),
                "subject": headers.get("subject"),
                "body": body[:10000],
                "snippet": message.get("snippet", ""),
            },
            ensure_ascii=False,
        )

    def send_email_draft(self, draft_id: str) -> str:
        clean_id = (draft_id or "").strip()
        if not clean_id:
            raise ValueError("Draft ID is required.")

        result = self.execute_request(
            self.gmail.users().drafts().send(
                userId="me",
                body={"id": clean_id},
            )
        )

        return json.dumps(
            {
                "status": "sent",
                "message_id": result.get("id"),
                "thread_id": result.get("threadId"),
                "message": "Gmail draft sent successfully.",
            },
            ensure_ascii=False,
        )

    def list_emails(self, max_results: int = 10, query: str = "") -> str:
        """List recent Gmail messages (requires gmail.readonly scope)."""
        max_results = max(1, min(max_results, 50))
        clean_query = (query or "").strip() or None

        result = self.execute_request(
            self.gmail.users().messages().list(
                userId="me",
                maxResults=max_results,
                q=clean_query,
            )
        )

        messages = []
        for item in result.get("messages", []):
            msg_id = item["id"]
            detail = self.execute_request(
                self.gmail.users().messages().get(
                    userId="me",
                    id=msg_id,
                    format="metadata",
                    metadataHeaders=["From", "To", "Subject", "Date"],
                )
            )
            headers = {
                h["name"].lower(): h["value"]
                for h in detail.get("payload", {}).get("headers", [])
            }
            messages.append(
                {
                    "message_id": msg_id,
                    "thread_id": detail.get("threadId"),
                    "from": headers.get("from"),
                    "to": headers.get("to"),
                    "subject": headers.get("subject"),
                    "date": headers.get("date"),
                    "snippet": detail.get("snippet", ""),
                }
            )

        return json.dumps(
            {"total_estimate": result.get("resultSizeEstimate", len(messages)), "messages": messages},
            ensure_ascii=False,
        )

    def get_email(self, message_id: str) -> str:
        """Read a Gmail message by ID (requires gmail.readonly scope)."""
        clean_id = (message_id or "").strip()
        if not clean_id:
            raise ValueError("Message ID is required.")

        detail = self.execute_request(
            self.gmail.users().messages().get(
                userId="me",
                id=clean_id,
                format="full",
            )
        )
        payload = detail.get("payload", {})
        headers = {
            h["name"].lower(): h["value"]
            for h in payload.get("headers", [])
        }
        body = (
            self.extract_email_body(payload, "text/plain")
            or self.extract_email_body(payload, "text/html")
            or ""
        )

        return json.dumps(
            {
                "message_id": detail.get("id"),
                "thread_id": detail.get("threadId"),
                "from": headers.get("from"),
                "to": headers.get("to"),
                "cc": headers.get("cc"),
                "subject": headers.get("subject"),
                "date": headers.get("date"),
                "body": body[:10000],
                "snippet": detail.get("snippet", ""),
            },
            ensure_ascii=False,
        )

    # ------------------------------------------------------------------
    # Google Calendar Tools
    # ------------------------------------------------------------------

    def list_calendar_events(
        self,
        start_time: str,
        end_time: str,
        max_results: int = 25,
        timezone: str = "Asia/Kolkata",
        query: str = "",
    ) -> str:
        start = self.parse_calendar_time(start_time, timezone)
        end = self.parse_calendar_time(end_time, timezone, end_of_day_if_date=True)

        if datetime.fromisoformat(end) <= datetime.fromisoformat(start):
            raise ValueError("End time must be after start time.")

        max_results = max(1, min(max_results, 100))
        params: dict[str, Any] = {
            "calendarId": "primary",
            "timeMin": start,
            "timeMax": end,
            "maxResults": max_results,
            "singleEvents": True,
            "orderBy": "startTime",
        }
        if (query or "").strip():
            params["q"] = query.strip()

        result = self.execute_request(self.calendar.events().list(**params))

        events = [
            {
                "event_id": event.get("id"),
                "title": event.get("summary"),
                "start": event.get("start"),
                "end": event.get("end"),
                "description": event.get("description", ""),
                "location": event.get("location", ""),
                "link": event.get("htmlLink"),
            }
            for event in result.get("items", [])
        ]

        return json.dumps({"total": len(events), "events": events}, ensure_ascii=False)

    def get_calendar_event(self, event_id: str) -> str:
        clean_id = (event_id or "").strip()
        if not clean_id:
            raise ValueError("Event ID is required.")

        event = self.execute_request(
            self.calendar.events().get(calendarId="primary", eventId=clean_id)
        )

        return json.dumps(
            {
                "event_id": event.get("id"),
                "title": event.get("summary"),
                "description": event.get("description", ""),
                "location": event.get("location", ""),
                "start": event.get("start"),
                "end": event.get("end"),
                "link": event.get("htmlLink"),
            },
            ensure_ascii=False,
        )

    def find_free_slots(
        self,
        start_time: str,
        end_time: str,
        duration_minutes: int = 30,
        work_start_hour: int = 9,
        work_end_hour: int = 18,
        timezone: str = "Asia/Kolkata",
    ) -> str:
        tz = self._get_zoneinfo(timezone)
        start_iso = self.parse_calendar_time(start_time, timezone)
        end_iso = self.parse_calendar_time(end_time, timezone, end_of_day_if_date=True)

        range_start = datetime.fromisoformat(start_iso)
        range_end = datetime.fromisoformat(end_iso)
        if range_end <= range_start:
            raise ValueError("End time must be after start time.")

        duration_minutes = max(5, min(duration_minutes, 480))
        if not (0 <= work_start_hour < work_end_hour <= 24):
            raise ValueError("work_start_hour and work_end_hour must satisfy 0 <= start < end <= 24.")

        result = self.execute_request(
            self.calendar.events().list(
                calendarId="primary",
                timeMin=start_iso,
                timeMax=end_iso,
                maxResults=250,
                singleEvents=True,
                orderBy="startTime",
            )
        )

        busy: list[tuple[datetime, datetime]] = []
        for event in result.get("items", []):
            ev_start = event.get("start", {})
            ev_end = event.get("end", {})
            if "dateTime" in ev_start and "dateTime" in ev_end:
                b_start = datetime.fromisoformat(ev_start["dateTime"].replace("Z", "+00:00")).astimezone(tz)
                b_end = datetime.fromisoformat(ev_end["dateTime"].replace("Z", "+00:00")).astimezone(tz)
                busy.append((b_start, b_end))
            elif "date" in ev_start and "date" in ev_end:
                b_start = datetime.combine(datetime.fromisoformat(ev_start["date"]).date(), time.min, tzinfo=tz)
                b_end = datetime.combine(datetime.fromisoformat(ev_end["date"]).date(), time.min, tzinfo=tz)
                busy.append((b_start, b_end))

        busy.sort(key=lambda pair: pair[0])
        merged_busy: list[tuple[datetime, datetime]] = []
        for b_start, b_end in busy:
            if merged_busy and b_start <= merged_busy[-1][1]:
                merged_busy[-1] = (merged_busy[-1][0], max(merged_busy[-1][1], b_end))
            else:
                merged_busy.append((b_start, b_end))

        min_delta = timedelta(minutes=duration_minutes)
        free_slots = []
        current_day = range_start.date()
        last_day = range_end.date()

        while current_day <= last_day:
            win_start = datetime.combine(current_day, time(hour=work_start_hour), tzinfo=tz)
            if work_end_hour == 24:
                win_end = datetime.combine(current_day + timedelta(days=1), time.min, tzinfo=tz)
            else:
                win_end = datetime.combine(current_day, time(hour=work_end_hour), tzinfo=tz)

            cursor = max(win_start, range_start)
            day_limit = min(win_end, range_end)

            if cursor < day_limit:
                for b_start, b_end in merged_busy:
                    if b_end <= cursor:
                        continue
                    if b_start >= day_limit:
                        break
                    if b_start - cursor >= min_delta:
                        free_slots.append(
                            {
                                "start": cursor.isoformat(),
                                "end": b_start.isoformat(),
                                "minutes": int((b_start - cursor).total_seconds() // 60),
                            }
                        )
                    cursor = max(cursor, b_end)

                if day_limit - cursor >= min_delta:
                    free_slots.append(
                        {
                            "start": cursor.isoformat(),
                            "end": day_limit.isoformat(),
                            "minutes": int((day_limit - cursor).total_seconds() // 60),
                        }
                    )

            current_day += timedelta(days=1)

        return json.dumps(
            {
                "duration_requested_minutes": duration_minutes,
                "timezone": timezone,
                "total_slots": len(free_slots),
                "free_slots": free_slots[:50],
            },
            ensure_ascii=False,
        )

    def create_calendar_event(
        self,
        title: str,
        start_time: str,
        end_time: str,
        description: str = "",
        location: str = "",
        timezone: str = "Asia/Kolkata",
    ) -> str:
        clean_title = (title or "").strip()
        if not clean_title:
            raise ValueError("Event title is required.")

        self._get_zoneinfo(timezone)
        start = self.parse_calendar_time(start_time, timezone)
        end = self.parse_calendar_time(end_time, timezone)

        if datetime.fromisoformat(end) <= datetime.fromisoformat(start):
            raise ValueError("Event end must be after event start.")

        event = {
            "summary": clean_title,
            "description": description or "",
            "location": location or "",
            "start": {"dateTime": start, "timeZone": timezone},
            "end": {"dateTime": end, "timeZone": timezone},
        }

        created_event = self.execute_request(
            self.calendar.events().insert(calendarId="primary", body=event)
        )

        return json.dumps(
            {
                "status": "created",
                "event_id": created_event.get("id"),
                "title": created_event.get("summary"),
                "start": created_event.get("start"),
                "end": created_event.get("end"),
                "link": created_event.get("htmlLink"),
            },
            ensure_ascii=False,
        )

    def update_calendar_event(
        self,
        event_id: str,
        title: str | None = None,
        description: str | None = None,
        location: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        timezone: str = "Asia/Kolkata",
    ) -> str:
        clean_id = (event_id or "").strip()
        if not clean_id:
            raise ValueError("Event ID is required.")

        updates: dict[str, Any] = {}

        if title is not None:
            if not title.strip():
                raise ValueError("Title cannot be empty.")
            updates["summary"] = title.strip()

        if description is not None:
            updates["description"] = description

        if location is not None:
            updates["location"] = location

        if start_time is not None or end_time is not None:
            tz = self._get_zoneinfo(timezone)
            if start_time and end_time:
                start = self.parse_calendar_time(start_time, timezone)
                end = self.parse_calendar_time(end_time, timezone)
            else:
                # Fetch existing event to preserve duration or original bound
                existing = self.execute_request(
                    self.calendar.events().get(calendarId="primary", eventId=clean_id)
                )
                ex_start_raw = existing.get("start", {}).get("dateTime")
                ex_end_raw = existing.get("end", {}).get("dateTime")
                if not ex_start_raw or not ex_end_raw:
                    raise ValueError(
                        "Existing event is an all-day event; provide both start_time and end_time."
                    )
                ex_start = datetime.fromisoformat(ex_start_raw.replace("Z", "+00:00")).astimezone(tz)
                ex_end = datetime.fromisoformat(ex_end_raw.replace("Z", "+00:00")).astimezone(tz)

                if start_time:
                    start = self.parse_calendar_time(start_time, timezone)
                    duration = ex_end - ex_start
                    end = (datetime.fromisoformat(start) + duration).isoformat()
                else:
                    start = ex_start.isoformat()
                    end = self.parse_calendar_time(end_time, timezone)

            if datetime.fromisoformat(end) <= datetime.fromisoformat(start):
                raise ValueError("Event end must be after event start.")

            updates["start"] = {"dateTime": start, "timeZone": timezone}
            updates["end"] = {"dateTime": end, "timeZone": timezone}

        if not updates:
            raise ValueError("No changes provided.")

        updated_event = self.execute_request(
            self.calendar.events().patch(
                calendarId="primary",
                eventId=clean_id,
                body=updates,
            )
        )

        return json.dumps(
            {
                "status": "updated",
                "event_id": updated_event.get("id"),
                "title": updated_event.get("summary"),
                "start": updated_event.get("start"),
                "end": updated_event.get("end"),
                "link": updated_event.get("htmlLink"),
            },
            ensure_ascii=False,
        )

    def delete_calendar_event(self, event_id: str) -> str:
        clean_id = (event_id or "").strip()
        if not clean_id:
            raise ValueError("Event ID is required.")

        self.execute_request(
            self.calendar.events().delete(calendarId="primary", eventId=clean_id)
        )

        return json.dumps({"status": "deleted", "event_id": clean_id})

    # ------------------------------------------------------------------
    # Tool Registration
    # ------------------------------------------------------------------

    def get_tools(self) -> list[StructuredTool]:
        tools = [
            StructuredTool.from_function(
                func=self.list_allowed_spreadsheets,
                name="list_allowed_spreadsheets",
                description=(
                    "List all allowed Google Spreadsheets configured for this workspace, "
                    "including their spreadsheet_id, title, and sheet tabs."
                ),
            ),
            StructuredTool.from_function(
                func=self.create_spreadsheet,
                name="create_spreadsheet",
                description=(
                    "Create a new Google Spreadsheet with a title and optional sheet_names list. "
                    "Returns the new spreadsheet_id and URL."
                ),
            ),
            StructuredTool.from_function(
                func=self.get_spreadsheet_info,
                name="get_spreadsheet_info",
                description=(
                    "Get the title, URL, and sheet tab names of a Google spreadsheet. "
                    "Accepts spreadsheet_id or full Google Sheets URL."
                ),
            ),
            StructuredTool.from_function(
                func=self.read_spreadsheet,
                name="read_spreadsheet",
                description=(
                    "Read cell values from a Google spreadsheet. Requires spreadsheet_id (or URL) "
                    "and range_name such as Sheet1!A1:D20. Optional max_rows (up to 500)."
                ),
            ),
            StructuredTool.from_function(
                func=self.search_spreadsheet,
                name="search_spreadsheet",
                description=(
                    "Search rows in a Google spreadsheet matching a text query (case-insensitive). "
                    "Requires spreadsheet_id and query; optional range_name (default A1:Z1000) and max_matches."
                ),
            ),
            StructuredTool.from_function(
                func=self.write_spreadsheet,
                name="write_spreadsheet",
                description=(
                    "Write or overwrite cell values in a Google spreadsheet. Requires spreadsheet_id, "
                    "range_name (e.g. Sheet1!A2:C3), and values (2D list of rows)."
                ),
            ),
            StructuredTool.from_function(
                func=self.append_spreadsheet,
                name="append_spreadsheet",
                description=(
                    "Append new rows to the end of a Google spreadsheet range. Requires spreadsheet_id, "
                    "range_name (e.g. Sheet1!A:D), and rows (2D list of rows)."
                ),
            ),
            StructuredTool.from_function(
                func=self.clear_spreadsheet,
                name="clear_spreadsheet",
                description=(
                    "Clear cell values in a Google spreadsheet range. Requires spreadsheet_id and range_name."
                ),
            ),
            StructuredTool.from_function(
                func=self.create_sheet_tab,
                name="create_sheet_tab",
                description=(
                    "Add a new sheet tab to an existing Google spreadsheet. "
                    "Requires spreadsheet_id and title."
                ),
            ),
            StructuredTool.from_function(
                func=self.send_email,
                name="send_email",
                description=(
                    "Send an email directly in one step via Gmail. Requires recipient, subject, and body. "
                    "Optional cc, bcc, and thread_id."
                ),
            ),
            StructuredTool.from_function(
                func=self.create_email_draft,
                name="create_email_draft",
                description=(
                    "Create an unsent Gmail draft. Requires recipient, subject, and body. "
                    "Optional cc, bcc, and thread_id. Does NOT send the email."
                ),
            ),
            StructuredTool.from_function(
                func=self.update_email_draft,
                name="update_email_draft",
                description=(
                    "Update an existing Gmail draft by draft_id with new recipient, subject, body, "
                    "and optional cc, bcc, thread_id."
                ),
            ),
            StructuredTool.from_function(
                func=self.delete_email_draft,
                name="delete_email_draft",
                description="Delete an existing Gmail draft using draft_id.",
            ),
            StructuredTool.from_function(
                func=self.list_email_drafts,
                name="list_email_drafts",
                description=(
                    "List existing Gmail drafts with recipient, subject, and snippet. "
                    "Optional max_results and Gmail search query."
                ),
            ),
            StructuredTool.from_function(
                func=self.get_email_draft,
                name="get_email_draft",
                description="Retrieve full details (to, cc, bcc, subject, body) of a Gmail draft by draft_id.",
            ),
            StructuredTool.from_function(
                func=self.send_email_draft,
                name="send_email_draft",
                description="Send an existing Gmail draft using its draft_id.",
            ),
            StructuredTool.from_function(
                func=self.list_calendar_events,
                name="list_calendar_events",
                description=(
                    "List calendar events between start_time and end_time (ISO datetime or YYYY-MM-DD). "
                    "Optional max_results, timezone (default Asia/Kolkata), and query text filter."
                ),
            ),
            StructuredTool.from_function(
                func=self.get_calendar_event,
                name="get_calendar_event",
                description="Get details of an existing calendar event using its event_id.",
            ),
            StructuredTool.from_function(
                func=self.find_free_slots,
                name="find_free_slots",
                description=(
                    "Find available free calendar slots between start_time and end_time for a meeting "
                    "of duration_minutes (default 30) within working hours (work_start_hour=9, work_end_hour=18)."
                ),
            ),
            StructuredTool.from_function(
                func=self.create_calendar_event,
                name="create_calendar_event",
                description=(
                    "Create a calendar event. Requires title, start_time, and end_time (ISO format). "
                    "Optional description, location, and timezone."
                ),
            ),
            StructuredTool.from_function(
                func=self.update_calendar_event,
                name="update_calendar_event",
                description=(
                    "Update an existing calendar event by event_id. Optional title, description, location, "
                    "start_time, end_time, and timezone. If only start_time is given, preserves event duration."
                ),
            ),
            StructuredTool.from_function(
                func=self.delete_calendar_event,
                name="delete_calendar_event",
                description="Delete an existing calendar event using event_id.",
            ),
        ]

        if self.has_gmail_read:
            tools.extend(
                [
                    StructuredTool.from_function(
                        func=self.list_emails,
                        name="list_emails",
                        description="List recent Gmail inbox/sent messages. Optional max_results and query.",
                    ),
                    StructuredTool.from_function(
                        func=self.get_email,
                        name="get_email",
                        description="Read full contents of a Gmail message by message_id.",
                    ),
                ]
            )

        return tools


if __name__ == "__main__":
    workspace = WorkspaceTools()
    print("\nConnected to Google Workspace!")
    print("\nAvailable tools:")
    for tool in workspace.get_tools():
        print(f"- {tool.name}")
