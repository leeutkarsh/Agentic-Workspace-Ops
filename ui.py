import time
import uuid

import streamlit as st
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.types import Command

from agent import Agent, WRITE_TOOLS, build_agent_config
from threat import Threat


st.set_page_config(page_title="Workspace agent", page_icon=":material/smart_toy:")

EXECUTION_MODES = {
    "Full auto": "auto",
    "Confirm risky": "confirm_risky",
    "Ask writes": "ask_writes",
}

MODE_HELP = {
    "Full auto": "Executes all Sheets, Gmail, and Calendar tasks end-to-end without pausing.",
    "Confirm risky": "Auto-runs reads and non-destructive edits; asks before sending emails or deleting items.",
    "Ask writes": "Asks permission before every write or send action.",
}

SUGGESTIONS = {
    ":blue[:material/calendar_today:] Tomorrow's schedule & free slots": (
        "List my calendar events for tomorrow and find available 1-hour free slots."
    ),
    ":green[:material/table_chart:] Inspect my spreadsheets": (
        "List my allowed spreadsheets and summarize their tabs and structure."
    ),
    ":orange[:material/mail:] Summarize Gmail drafts": (
        "List all my current Gmail drafts with their recipients, subjects, and snippets."
    ),
    ":violet[:material/event_available:] Auto-find a 30-min slot": (
        "Find my next available 30-minute slot tomorrow during working hours."
    ),
}

threat = Threat()


@st.cache_resource
def load_graph():
    return Agent().graph


def get_text(message) -> str:
    if isinstance(message.content, str):
        return message.content
    parts = []
    for part in message.content:
        if isinstance(part, str):
            parts.append(part)
        elif isinstance(part, dict) and part.get("type") == "text":
            parts.append(part.get("text", ""))
    return "".join(parts)


def format_tool_label(name: str, is_write: bool) -> str:
    verb = name.replace("_", " ").capitalize()
    icon = ":material/edit:" if is_write else ":material/search:"
    return f"{icon} {verb}"


def render_tool_steps(tool_calls: list[dict], tool_results: dict[str, ToolMessage]) -> None:
    if not tool_calls:
        return
    count = len(tool_calls)
    label = f"Used {count} tool" if count == 1 else f"Used {count} tools"
    with st.status(label, type="compact", state="complete"):
        for call in tool_calls:
            name = call.get("name", "tool")
            is_write = name in WRITE_TOOLS
            step_label = format_tool_label(name, is_write)
            result_msg = tool_results.get(call.get("id", ""))
            has_error = bool(
                result_msg
                and (
                    str(result_msg.content).startswith("Error:")
                    or str(result_msg.content).startswith("Blocked:")
                    or "Permission denied" in str(result_msg.content)
                )
            )
            step_state = "error" if has_error else "complete"
            with st.status(step_label, type="step", state=step_state):
                args = call.get("args")
                if args:
                    st.caption("Arguments")
                    st.json(args)
                if result_msg is not None:
                    st.caption("Result")
                    st.code(str(result_msg.content), language="json")


def show_history(messages) -> None:
    idx = 0
    total = len(messages)

    while idx < total:
        message = messages[idx]

        if isinstance(message, HumanMessage):
            with st.chat_message("user"):
                st.markdown(message.content)
            idx += 1
            continue

        if isinstance(message, AIMessage):
            tool_calls = list(getattr(message, "tool_calls", None) or [])
            tool_results: dict[str, ToolMessage] = {}
            lookahead = idx + 1
            while lookahead < total and isinstance(messages[lookahead], ToolMessage):
                t_msg = messages[lookahead]
                tool_results[t_msg.tool_call_id] = t_msg
                lookahead += 1

            # Group multi-turn tool chains from a single assistant response cleanly
            text = threat.clean_reply(get_text(message))
            with st.chat_message("assistant", avatar=":material/smart_toy:"):
                if tool_calls:
                    render_tool_steps(tool_calls, tool_results)
                if text:
                    st.markdown(text)

            idx = lookahead
            continue

        if isinstance(message, ToolMessage):
            # Orphaned tool message fallback
            with st.chat_message("assistant", avatar=":material/build:"):
                with st.status(f"Result of {message.name}", type="step", state="complete"):
                    st.code(str(message.content))
            idx += 1
            continue

        idx += 1


def run_agent(graph, config, graph_input) -> None:
    started = time.perf_counter()
    step_count = 0

    try:
        with st.chat_message("assistant", avatar=":material/smart_toy:"):
            thinking = st.status(":shimmer[Automating task]", type="compact")
            planned_calls: dict[str, dict] = {}

            for update in graph.stream(graph_input, config, stream_mode="updates"):
                if not isinstance(update, dict):
                    continue

                if "chat" in update:
                    for msg in update["chat"].get("messages", []):
                        for call in getattr(msg, "tool_calls", None) or []:
                            planned_calls[call.get("id", "")] = call

                if "tools" in update:
                    for msg in update["tools"].get("messages", []):
                        if not isinstance(msg, ToolMessage):
                            continue
                        step_count += 1
                        call = planned_calls.get(msg.tool_call_id, {})
                        is_write = msg.name in WRITE_TOOLS
                        content_str = str(msg.content)
                        is_err = (
                            content_str.startswith("Error:")
                            or content_str.startswith("Blocked:")
                            or "Permission denied" in content_str
                        )
                        step_state = "error" if is_err else "complete"
                        step = thinking.status(
                            format_tool_label(msg.name, is_write),
                            type="step",
                            state=step_state,
                        )
                        args = call.get("args")
                        if args:
                            step.caption("Arguments")
                            step.json(args)
                        step.caption("Result")
                        step.code(content_str, language="json")

            elapsed = time.perf_counter() - started
            if step_count:
                label = f"Completed {step_count} step{'s' if step_count != 1 else ''} in {elapsed:.1f}s"
            else:
                label = f"Thought for {elapsed:.1f}s"
            thinking.update(label=label, state="complete")

    except Exception as error:
        st.error(f"Agent execution failed: {error}", title="Execution error", icon=":material/error:")
        return

    st.rerun()


def show_permission_box(graph, config, pending) -> None:
    with st.container(border=True):
        st.warning(
            "Review the pending changes below before continuing.",
            title="Permission required",
            icon=":material/shield:",
        )
        for call in pending:
            st.markdown(f"**{call['name']}**")
            st.json(call.get("args") or {})

        with st.container(horizontal=True):
            if st.button(
                "Allow",
                icon=":material/check:",
                type="primary",
                width="stretch",
                key="approve_action",
            ):
                run_agent(graph, config, Command(resume=True))
            if st.button(
                "Deny",
                icon=":material/close:",
                width="stretch",
                key="deny_action",
            ):
                run_agent(graph, config, Command(resume=False))


def init_session_state() -> None:
    st.session_state.setdefault("chats", {})
    open_id = st.session_state.setdefault("chat_id", uuid.uuid4().hex)
    st.session_state.chats.setdefault(open_id, {"title": "New chat", "has_messages": False})
    st.session_state.setdefault("execution_mode", "Full auto")


def open_chat(chat_id: str) -> None:
    st.session_state.chat_id = chat_id


def new_chat() -> None:
    chats = st.session_state.chats
    current_id = st.session_state.chat_id
    if chats.get(current_id, {}).get("has_messages"):
        new_id = uuid.uuid4().hex
        st.session_state.chat_id = new_id
        chats[new_id] = {"title": "New chat", "has_messages": False}


def trigger_retry() -> None:
    st.session_state.retry_last = True


init_session_state()
open_id = st.session_state.chat_id
chats = st.session_state.chats

with st.sidebar:
    st.button(
        "New chat",
        icon=":material/edit_square:",
        width="stretch",
        on_click=new_chat,
        key="new_chat_btn",
    )

    selected_mode = st.segmented_control(
        "Execution mode",
        options=list(EXECUTION_MODES.keys()),
        required=True,
        key="execution_mode",
        help="Full auto runs every read, write, calendar, and email task end-to-end.",
    )
    mode_label = selected_mode or "Full auto"
    st.caption(MODE_HELP[mode_label])

    recent_items = [(cid, meta) for cid, meta in reversed(chats.items()) if meta.get("has_messages")]
    if recent_items:
        st.caption("Recent chats")
        with st.container(gap=None):
            for cid, meta in recent_items:
                label = meta.get("title", "Untitled")[:48]
                st.button(
                    f"**{label}**" if cid == open_id else label,
                    type="tertiary",
                    wrap=False,
                    width="stretch",
                    key=f"chat_{cid}",
                    on_click=open_chat,
                    args=(cid,),
                )

st.title("Workspace agent")
st.caption("Automates Google Sheets, Gmail, and Google Calendar tasks end-to-end.")

try:
    graph = load_graph()
except Exception as init_error:
    st.error(
        f"Could not initialize the Workspace agent: {init_error}",
        title="Setup error",
        icon=":material/error:",
    )
    if st.button("Retry connection", icon=":material/refresh:", key="retry_init"):
        st.cache_resource.clear()
        st.rerun()
    st.stop()

approval_mode = EXECUTION_MODES[mode_label]
config = build_agent_config(thread_id=open_id, approval_mode=approval_mode)

snapshot = graph.get_state(config)
messages = snapshot.values.get("messages", [])
interrupts = [item for task in snapshot.tasks for item in task.interrupts]

show_history(messages)

stopped_on_user = (
    not interrupts
    and bool(messages)
    and isinstance(messages[-1], HumanMessage)
)
retrying = stopped_on_user and st.session_state.pop("retry_last", False)

if interrupts:
    show_permission_box(graph, config, interrupts[0].value)
    st.chat_input(
        "Allow or deny the pending action above first",
        disabled=True,
        key="chat_input_disabled",
    )
else:
    prompt = st.chat_input(
        "Tell the agent what to automate...",
        max_chars=Threat.MAX_INPUT_CHARS,
        submit_mode="stop",
        key="chat_input",
    )

    if not messages and not prompt:
        suggestions = st.empty()
        picked = suggestions.pills(
            "Suggested tasks",
            list(SUGGESTIONS.keys()),
            label_visibility="collapsed",
            key=f"suggestions_{open_id}",
        )
        if picked:
            prompt = SUGGESTIONS[picked]
            suggestions.empty()

    if retrying:
        run_agent(graph, config, {"messages": []})
    elif stopped_on_user and not prompt:
        with st.chat_message("assistant", avatar=":material/smart_toy:"):
            st.caption("This response was interrupted.")
            st.button(
                "Try again",
                icon=":material/refresh:",
                type="tertiary",
                on_click=trigger_retry,
                key=f"retry_{open_id}",
            )

    if prompt:
        if not chats[open_id].get("has_messages"):
            chats[open_id]["title"] = prompt.strip().splitlines()[0][:48] or "New chat"
            chats[open_id]["has_messages"] = True
        chats[open_id] = chats.pop(open_id)

        with st.chat_message("user"):
            st.markdown(prompt)
        run_agent(graph, config, {"messages": [HumanMessage(content=prompt)]})
