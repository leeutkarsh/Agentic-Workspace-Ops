import uuid

import streamlit as st
from langgraph.types import Command
from langchain_core.messages import HumanMessage, AIMessage, ToolMessage

from agent import Agent, WRITE_TOOLS
from threat import Threat


st.set_page_config(page_title="Workspace Agent", page_icon="🤖")

threat = Threat()


@st.cache_resource
def load_graph():
    return Agent().graph


def get_text(message):
    if isinstance(message.content, str):
        return message.content
    parts = []
    for part in message.content:
        if isinstance(part, str):
            parts.append(part)
        elif part.get("type") == "text":
            parts.append(part.get("text", ""))
    return "".join(parts)


def show_history(messages):
    for message in messages:
        if isinstance(message, HumanMessage):
            st.chat_message("user").markdown(message.content)

        elif isinstance(message, AIMessage):
            with st.chat_message("assistant"):
                text = threat.clean_reply(get_text(message))
                if text:
                    st.markdown(text)
                for call in message.tool_calls:
                    icon = "✏️" if call["name"] in WRITE_TOOLS else "👀"
                    st.caption(f"{icon} Using tool: `{call['name']}`")

        elif isinstance(message, ToolMessage):
            with st.chat_message("assistant", avatar="🔧"):
                with st.expander(f"Result of {message.name}"):
                    st.code(message.content)


def run_agent(graph, config, graph_input):
    try:
        with st.spinner("Agent is working..."):
            graph.invoke(graph_input, config)
    except Exception as error:
        st.error(f"Something went wrong: {error}")
        return
    st.rerun()


def show_permission_box(graph, config, pending):
    with st.container(border=True):
        st.warning("✋ The agent wants to make changes. Allow it?")
        for call in pending:
            st.markdown(f"**{call['name']}**")
            st.json(call["args"])

        allow, deny = st.columns(2)
        if allow.button("✅ Allow", use_container_width=True):
            run_agent(graph, config, Command(resume=True))
        if deny.button("❌ Don't allow", use_container_width=True):
            run_agent(graph, config, Command(resume=False))


st.title("🤖 Workspace Agent")
st.caption("Reads your Sheets, Gmail drafts and Calendar freely. Asks before changing anything.")

if "thread_id" not in st.session_state:
    st.session_state.thread_id = str(uuid.uuid4())

with st.sidebar:
    st.markdown("**Try asking:**")
    st.markdown("- What's on my calendar tomorrow?")
    st.markdown("- Read Sheet1!A1:D10 from spreadsheet `<id>`")
    st.markdown("- Draft an email to a@b.com about the meeting")
    st.markdown("- Move my 3pm event to 5pm")
    if st.button("🧹 New chat", use_container_width=True):
        st.session_state.thread_id = str(uuid.uuid4())
        st.rerun()

graph = load_graph()
config = {"configurable": {"thread_id": st.session_state.thread_id}}

snapshot = graph.get_state(config)
messages = snapshot.values.get("messages", [])
interrupts = [item for task in snapshot.tasks for item in task.interrupts]

show_history(messages)

if interrupts:
    show_permission_box(graph, config, interrupts[0].value)
    st.chat_input("Allow or deny the action above first", disabled=True)
else:
    prompt = st.chat_input(
        "Tell the agent what to do...", max_chars=Threat.MAX_INPUT_CHARS
    )
    if prompt:
        st.chat_message("user").markdown(prompt)
        run_agent(graph, config, {"messages": [HumanMessage(content=prompt)]})
