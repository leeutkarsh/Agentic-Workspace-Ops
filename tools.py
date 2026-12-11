import os
import json
import base64
from pathlib import Path
from datetime import datetime
from zoneinfo import ZoneInfo
from email.message import EmailMessage
from email.utils import getaddresses
from dotenv import load_dotenv
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from langchain_core.tools import StructuredTool

from threat import Threat


class WorkspaceTools:
    SCOPES = [
        "https://www.googleapis.com/auth/spreadsheets",
        "https://www.googleapis.com/auth/gmail.compose",
        "https://www.googleapis.com/auth/calendar.events.owned"
    ]

    def __init__(self):
        load_dotenv()

        self.threat = Threat()

        self.base_dir = Path(__file__).resolve().parent

        self.credentials_path = self.base_dir / "credentials.json"
        self.token_path = self.base_dir / "token.json"

        self.allowed_spreadsheet_ids = {
            item.strip()
            for item in os.getenv(
                "ALLOWED_SPREADSHEET_IDS", ""
            ).split(",")
            if item.strip()
        }

        self.credentials = self.authenticate()

        self.sheets = build(
            "sheets",
            "v4",
            credentials=self.credentials,
            cache_discovery=False
        )

        self.gmail = build(
            "gmail",
            "v1",
            credentials=self.credentials,
            cache_discovery=False
        )

        self.calendar = build(
            "calendar",
            "v3",
            credentials=self.credentials,
            cache_discovery=False
        )

        print("Google Workspace connected successfully!")

    def authenticate(self):
        if not self.credentials_path.exists():
            raise FileNotFoundError(
                "credentials.json not found in project folder."
            )

        credentials = None

        if self.token_path.exists():
            credentials = Credentials.from_authorized_user_file(
                str(self.token_path)
            )

        if credentials and not credentials.has_scopes(self.SCOPES):
            credentials = None

        if credentials and credentials.expired:
            if credentials.refresh_token:
                credentials.refresh(Request())
            else:
                credentials = None

        if not credentials or not credentials.valid:
            flow = InstalledAppFlow.from_client_secrets_file(
                str(self.credentials_path),
                self.SCOPES
            )

            credentials = flow.run_local_server(
                port=0,
                prompt="consent"
            )

        with open(self.token_path, "w") as token:
            token.write(credentials.to_json())

        return credentials

    def execute_request(self, request):
        try:
            return request.execute()

        except HttpError as error:
            try:
                details = json.loads(
                    error.content.decode("utf-8")
                ).get("error", {}).get("message", "")

            except Exception:
                details = str(error)

            raise RuntimeError(
                f"Google API error ({error.resp.status}): {details}"
            ) from error


    def check_spreadsheet_access(self, spreadsheet_id):
        if spreadsheet_id not in self.allowed_spreadsheet_ids:
            raise ValueError(
                "Spreadsheet not allowed. Add its ID to "
                "ALLOWED_SPREADSHEET_IDS in your .env file."
            )


    def parse_calendar_time(self, value, timezone):
        try:
            tz = ZoneInfo(timezone)

            date = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if date.tzinfo is None:
                date = date.replace(tzinfo=tz)

            else:
                date = date.astimezone(tz)

            return date.isoformat()

        except ValueError as error:
            raise ValueError(
                "Use ISO datetime format, e.g. "
                "2026-12-15T10:30."
            ) from error


    def extract_email_body(self, payload, mime_type):
        if payload.get("filename"):
            return None

        if payload.get("mimeType") == mime_type:
            data = payload.get("body", {}).get("data")

            if data:
                decoded = base64.urlsafe_b64decode(
                    data.encode("utf-8") + b"==="
                )

                return decoded.decode(
                    "utf-8",
                    errors="replace"
                )

        for part in payload.get("parts", []):
            result = self.extract_email_body(
                part, mime_type
            )

            if result:
                return result

        return None

    def get_spreadsheet_info(
        self,
        spreadsheet_id: str
    ) -> str:
        self.check_spreadsheet_access(spreadsheet_id)

        result = self.execute_request(
            self.sheets.spreadsheets().get(
                spreadsheetId=spreadsheet_id,
                fields=(
                    "spreadsheetId,"
                    "properties(title),"
                    "sheets(properties(sheetId,title,"
                    "gridProperties(rowCount,columnCount)))"
                )
            )
        )

        spreadsheet_data = {
            "spreadsheet_id": result.get("spreadsheetId"),
            "title": result.get("properties", {}).get("title"),
            "sheets": [
                {
                    "sheet_id": sheet["properties"]["sheetId"],
                    "name": sheet["properties"]["title"],
                    "rows": sheet["properties"].get(
                        "gridProperties", {}
                    ).get("rowCount"),
                    "columns": sheet["properties"].get(
                        "gridProperties", {}
                    ).get("columnCount")
                }
                for sheet in result.get("sheets", [])
            ]
        }

        return json.dumps(
            spreadsheet_data,
            ensure_ascii=False
        )


    def read_spreadsheet(
        self,
        spreadsheet_id: str,
        range_name: str,
        max_rows: int = 100
    ) -> str:
        self.check_spreadsheet_access(spreadsheet_id)

        if not range_name.strip():
            raise ValueError("Range name cannot be empty.")

        max_rows = max(1, min(max_rows, 200))

        result = self.execute_request(
            self.sheets.spreadsheets().values().get(
                spreadsheetId=spreadsheet_id,
                range=range_name,
                valueRenderOption="FORMATTED_VALUE"
            )
        )

        values = result.get("values", [])

        truncated = len(values) > max_rows

        values = values[:max_rows]

        return json.dumps({
            "spreadsheet_id": spreadsheet_id,
            "range": range_name,
            "values": values,
            "truncated": truncated
        }, ensure_ascii=False)

    def validate_recipients(self, recipient_string):
        if not recipient_string or not recipient_string.strip():
            raise ValueError("Recipient is required.")

        if "\r" in recipient_string or "\n" in recipient_string:
            raise ValueError("Invalid recipient format.")

        recipients = [
            address
            for _, address in getaddresses([recipient_string])
        ]

        if not recipients or any(
            "@" not in address or " " in address
            for address in recipients
        ):
            raise ValueError("Invalid email address.")

        self.threat.check_recipients(recipients)

        return recipients


    def create_email_draft(
        self,
        recipient: str,
        subject: str,
        body: str,
        cc: str = "",
        bcc: str = ""
    ) -> str:
        if not subject.strip():
            raise ValueError("Subject cannot be empty.")

        if not body.strip():
            raise ValueError("Email body cannot be empty.")

        email = EmailMessage()

        email["To"] = ", ".join(
            self.validate_recipients(recipient)
        )

        if cc.strip():
            email["Cc"] = ", ".join(
                self.validate_recipients(cc)
            )

        if bcc.strip():
            email["Bcc"] = ", ".join(
                self.validate_recipients(bcc)
            )

        email["Subject"] = subject.strip()

        email.set_content(body)

        raw_message = base64.urlsafe_b64encode(
            email.as_bytes()
        ).decode("utf-8")

        draft = self.execute_request(
            self.gmail.users().drafts().create(
                userId="me",
                body={
                    "message": {
                        "raw": raw_message
                    }
                }
            )
        )

        return json.dumps({
            "status": "draft_created",
            "draft_id": draft["id"],
            "message": "Email saved in Gmail Drafts."
        })


    def list_email_drafts(
        self,
        max_results: int = 10,
        query: str = ""
    ) -> str:
        max_results = max(1, min(max_results, 50))

        result = self.execute_request(
            self.gmail.users().drafts().list(
                userId="me",
                maxResults=max_results,
                q=query or None
            )
        )

        drafts = [
            {
                "draft_id": draft["id"],
                "message_id": draft.get(
                    "message", {}
                ).get("id"),
                "thread_id": draft.get(
                    "message", {}
                ).get("threadId")
            }
            for draft in result.get("drafts", [])
        ]

        return json.dumps({
            "total_estimate": result.get(
                "resultSizeEstimate", 0
            ),
            "drafts": drafts
        })


    def get_email_draft(
        self,
        draft_id: str
    ) -> str:
        if not draft_id.strip():
            raise ValueError("Draft ID is required.")

        draft = self.execute_request(
            self.gmail.users().drafts().get(
                userId="me",
                id=draft_id,
                format="full"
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

        return json.dumps({
            "draft_id": draft.get("id"),
            "to": headers.get("to"),
            "cc": headers.get("cc"),
            "subject": headers.get("subject"),
            "body": body[:10000],
            "snippet": message.get("snippet", "")
        }, ensure_ascii=False)


    def send_email_draft(
        self,
        draft_id: str
    ) -> str:
        if not draft_id.strip():
            raise ValueError("Draft ID is required.")

        result = self.execute_request(
            self.gmail.users().drafts().send(
                userId="me",
                body={
                    "id": draft_id
                }
            )
        )

        return json.dumps({
            "status": "sent",
            "message_id": result.get("id"),
            "thread_id": result.get("threadId"),
            "message": "Gmail draft sent successfully."
        })

    def list_calendar_events(
        self,
        start_time: str,
        end_time: str,
        max_results: int = 20,
        timezone: str = "Asia/Kolkata"
    ) -> str:
        start = self.parse_calendar_time(
            start_time, timezone
        )

        end = self.parse_calendar_time(
            end_time, timezone
        )

        if datetime.fromisoformat(end) <= datetime.fromisoformat(start):
            raise ValueError(
                "End time must be after start time."
            )

        max_results = max(1, min(max_results, 100))

        result = self.execute_request(
            self.calendar.events().list(
                calendarId="primary",
                timeMin=start,
                timeMax=end,
                maxResults=max_results,
                singleEvents=True,
                orderBy="startTime"
            )
        )

        events = []

        for event in result.get("items", []):
            events.append({
                "event_id": event.get("id"),
                "title": event.get("summary"),
                "start": event.get("start"),
                "end": event.get("end"),
                "description": event.get("description", ""),
                "location": event.get("location", ""),
                "link": event.get("htmlLink")
            })

        return json.dumps({
            "total": len(events),
            "events": events
        }, ensure_ascii=False)


    def get_calendar_event(
        self,
        event_id: str
    ) -> str:
        if not event_id.strip():
            raise ValueError("Event ID is required.")

        event = self.execute_request(
            self.calendar.events().get(
                calendarId="primary",
                eventId=event_id
            )
        )

        return json.dumps({
            "event_id": event.get("id"),
            "title": event.get("summary"),
            "description": event.get("description", ""),
            "location": event.get("location", ""),
            "start": event.get("start"),
            "end": event.get("end"),
            "link": event.get("htmlLink")
        }, ensure_ascii=False)


    def create_calendar_event(
        self,
        title: str,
        start_time: str,
        end_time: str,
        description: str = "",
        location: str = "",
        timezone: str = "Asia/Kolkata"
    ) -> str:
        if not title.strip():
            raise ValueError("Event title is required.")

        start = self.parse_calendar_time(
            start_time, timezone
        )

        end = self.parse_calendar_time(
            end_time, timezone
        )

        if datetime.fromisoformat(end) <= datetime.fromisoformat(start):
            raise ValueError(
                "Event end must be after event start."
            )

        event = {
            "summary": title,
            "description": description,
            "location": location,
            "start": {
                "dateTime": start,
                "timeZone": timezone
            },
            "end": {
                "dateTime": end,
                "timeZone": timezone
            }
        }

        created_event = self.execute_request(
            self.calendar.events().insert(
                calendarId="primary",
                body=event
            )
        )

        return json.dumps({
            "status": "created",
            "event_id": created_event.get("id"),
            "title": created_event.get("summary"),
            "link": created_event.get("htmlLink")
        })


    def update_calendar_event(
        self,
        event_id: str,
        title: str = None,
        description: str = None,
        location: str = None,
        start_time: str = None,
        end_time: str = None,
        timezone: str = "Asia/Kolkata"
    ) -> str:
        if not event_id.strip():
            raise ValueError("Event ID is required.")

        updates = {}

        if title is not None:
            if not title.strip():
                raise ValueError("Title cannot be empty.")

            updates["summary"] = title

        if description is not None:
            updates["description"] = description

        if location is not None:
            updates["location"] = location

        if start_time is not None or end_time is not None:
            if not start_time or not end_time:
                raise ValueError(
                    "Provide both start_time and end_time."
                )

            start = self.parse_calendar_time(
                start_time, timezone
            )

            end = self.parse_calendar_time(
                end_time, timezone
            )

            if datetime.fromisoformat(end) <= datetime.fromisoformat(start):
                raise ValueError(
                    "Event end must be after event start."
                )

            updates["start"] = {
                "dateTime": start,
                "timeZone": timezone
            }

            updates["end"] = {
                "dateTime": end,
                "timeZone": timezone
            }

        if not updates:
            raise ValueError("No changes provided.")

        updated_event = self.execute_request(
            self.calendar.events().patch(
                calendarId="primary",
                eventId=event_id,
                body=updates
            )
        )

        return json.dumps({
            "status": "updated",
            "event_id": updated_event.get("id"),
            "title": updated_event.get("summary"),
            "link": updated_event.get("htmlLink")
        })


    def delete_calendar_event(
        self,
        event_id: str
    ) -> str:
        if not event_id.strip():
            raise ValueError("Event ID is required.")

        self.execute_request(
            self.calendar.events().delete(
                calendarId="primary",
                eventId=event_id
            )
        )

        return json.dumps({
            "status": "deleted",
            "event_id": event_id
        })


    def get_tools(self):
        tools = [

            StructuredTool.from_function(
                func=self.get_spreadsheet_info,
                name="get_spreadsheet_info",
                description=(
                    "Get the title and sheet names of an approved "
                    "Google spreadsheet. Requires spreadsheet_id."
                )
            ),

            StructuredTool.from_function(
                func=self.read_spreadsheet,
                name="read_spreadsheet",
                description=(
                    "Read cell values from an approved Google spreadsheet. "
                    "Requires spreadsheet_id and range_name, such as "
                    "Sheet1!A1:D20. Can optionally specify max_rows."
                )
            ),

            StructuredTool.from_function(
                func=self.create_email_draft,
                name="create_email_draft",
                description=(
                    "Create an unsent Gmail draft. Requires recipient, "
                    "subject and body. Optional cc and bcc. "
                    "Does NOT send the email."
                )
            ),

            StructuredTool.from_function(
                func=self.list_email_drafts,
                name="list_email_drafts",
                description=(
                    "List existing Gmail drafts. Optional max_results "
                    "and Gmail draft search query."
                )
            ),

            StructuredTool.from_function(
                func=self.get_email_draft,
                name="get_email_draft",
                description=(
                    "Retrieve the recipient, subject and body of an "
                    "existing Gmail draft. Requires draft_id."
                )
            ),

            StructuredTool.from_function(
                func=self.send_email_draft,
                name="send_email_draft",
                description=(
                    "Send an existing Gmail draft using its draft_id. "
                    "HIGH IMPACT: Only execute after explicit human "
                    "approval of the exact draft contents and recipient."
                )
            ),

            StructuredTool.from_function(
                func=self.list_calendar_events,
                name="list_calendar_events",
                description=(
                    "List calendar events between start_time and end_time. "
                    "Use ISO datetime format. Optional max_results "
                    "and timezone."
                )
            ),

            StructuredTool.from_function(
                func=self.get_calendar_event,
                name="get_calendar_event",
                description=(
                    "Get details of an existing calendar event "
                    "using its event_id."
                )
            ),

            StructuredTool.from_function(
                func=self.create_calendar_event,
                name="create_calendar_event",
                description=(
                    "Create a calendar event. Requires title, start_time "
                    "and end_time. Optional description, location and "
                    "timezone. Does not add guests."
                )
            ),

            StructuredTool.from_function(
                func=self.update_calendar_event,
                name="update_calendar_event",
                description=(
                    "Update an existing calendar event. Requires event_id. "
                    "Optional title, description, location, start_time "
                    "and end_time. Supply both start and end when "
                    "changing event timing."
                )
            ),

            StructuredTool.from_function(
                func=self.delete_calendar_event,
                name="delete_calendar_event",
                description=(
                    "Delete an existing calendar event using event_id. "
                    "DESTRUCTIVE: Requires explicit human approval."
                )
            )

        ]

        return tools


if __name__ == "__main__":
    workspace = WorkspaceTools()

    print("\nConnected to Google Workspace!")

    print("\nAvailable tools:")

    for tool in workspace.get_tools():
        print(f"- {tool.name}")