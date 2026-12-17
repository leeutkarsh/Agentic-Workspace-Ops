# Workspace Agent

An autonomous AI assistant for **Google Sheets**, **Gmail**, and **Google Calendar** built with **LangGraph**, **Google Gemini**, and **Streamlit**.

It executes multi-step workspace workflows end-to-end by default (**Full auto** mode), supports optional confirmation gates (**Confirm risky** / **Ask writes**), and treats retrieved document content as untrusted data.

---

## What It Does

| Service | Read & Discovery | Write & Automation |
|---|---|---|
| **Google Sheets** | `list_allowed_spreadsheets`, `get_spreadsheet_info`, `read_spreadsheet`, `search_spreadsheet` | `create_spreadsheet`, `write_spreadsheet`, `append_spreadsheet`, `clear_spreadsheet`, `create_sheet_tab` |
| **Gmail** | `list_email_drafts`, `get_email_draft` *(+ `list_emails`, `get_email` when `ENABLE_GMAIL_READ=true`)* | `send_email` (one-step), `create_email_draft`, `update_email_draft`, `delete_email_draft`, `send_email_draft` |
| **Google Calendar** | `list_calendar_events` (with keyword search), `get_calendar_event`, `find_free_slots` | `create_calendar_event`, `update_calendar_event` (auto-preserves duration when shifting start), `delete_calendar_event` |

### Execution Modes (Sidebar)

- **Full auto (default):** Executes all read, write, calendar, and email actions end-to-end without pausing.
- **Confirm risky:** Runs reads and non-destructive edits automatically; asks before sending emails, deleting items, or clearing spreadsheet ranges.
- **Ask writes:** Asks permission before any write or send action.

---

## Safety & Threat Model

Defense-in-depth protections in `threat.py`, `tools.py`, and `agent.py`:

1. **Untrusted Data Wrapping:** Tool results are wrapped in `<untrusted_data>` tags with nested tag stripping, invisible Unicode removal, 20,000-character truncation, and prompt-injection phrase warnings.
2. **Hard Code-Level Limits:**
   - Spreadsheet access is restricted to `ALLOWED_SPREADSHEET_IDS` (supports IDs, full Google Sheets URLs, `*` wildcard, and spreadsheets created in the current session).
   - Email recipients are capped at `5` per field, validated for format/newline injection, and optionally restricted by `ALLOWED_EMAIL_DOMAINS`.
   - `send_email_draft` requires a `draft_id` created, inspected, or listed in the session or explicitly supplied by the user.
3. **Output Sanitization:** Markdown image embeds in assistant replies are replaced with `[image removed]` to prevent image-beacon data leaks.
4. **History Self-Healing:** Interrupted tool-call turns are repaired automatically before model invocation so conversation threads stay valid.

---

## Project Structure

```
Agentic-Workspace-Ops/
├── ui.py                          # Streamlit chat UI, live step timeline, execution modes
├── agent.py                       # LangGraph autonomous loop, approval gates, history sanitizer
├── tools.py                       # Google Sheets, Gmail, and Calendar tools + OAuth handling
├── threat.py                      # Input/output sanitization, allowlists, and call guards
├── llm.py                         # Gemini chat model loader (.env)
├── tests/
│   └── test_workspace_agent.py    # Unit & Streamlit AppTest suite (mocked services)
├── .gitignore                     # Excludes .env, credentials.json, token.json, .venv, .idea
└── README.md
```

---

## Setup

### Requirements

- Python 3.10+
- A Google Cloud project with **Google Sheets API**, **Gmail API**, and **Google Calendar API** enabled
- A Gemini API key from [Google AI Studio](https://aistudio.google.com/)

### 1. Install Dependencies

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install streamlit langgraph langchain-core langchain-google-genai python-dotenv google-api-python-client google-auth-oauthlib google-auth-httplib2
```

### 2. Google OAuth Credentials

Download your OAuth Desktop client JSON from Google Cloud Console, save it as `credentials.json` in the project root (ignored by `.gitignore`), and run the app once to sign in and generate `token.json`.

### 3. Environment Variables (`.env`)

Create a `.env` file in the project root (never commit it):

```env
GOOGLE_API_KEY=your-gemini-api-key
GEMINI_MODEL=your-gemini-model-name
ALLOWED_SPREADSHEET_IDS=spreadsheet_id_1,spreadsheet_id_2
ALLOWED_EMAIL_DOMAINS=yourcompany.com,gmail.com
# Optional: set to true to enable inbox reading tools (requires re-consent)
# ENABLE_GMAIL_READ=false
```

---

## Running & Testing

Start the Streamlit app:

```bash
streamlit run ui.py
```

Run the automated unit + Streamlit `AppTest` suite:

```bash
python -m unittest discover -s tests -v
```
