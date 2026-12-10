import os
from langchain_google_genai import ChatGoogleGenerativeAI
from dotenv import load_dotenv
from langchain_core.messages import SystemMessage, HumanMessage

class workSpace:
    def __init__(self):
        load_dotenv()
        self.api_key = os.getenv("GOOGLE_API_KEY")
        self.model = os.getenv("GEMINI_MODEL")
        if not self.api_key: raise ValueError("API key not found!")
        if not self.model: raise ValueError("Model not found!")
        self.llm = ChatGoogleGenerativeAI(
            api_key=self.api_key,
            model=self.model,
            temperature=0.2
        )

    def get_response(self, prompt):
        messages = [SystemMessage(content="""
                You are a helpful workspace assistant.

                Help users with workspace-related tasks.
                Be clear, accurate and concise.
                """), HumanMessage(content=prompt)]
        response = self.llm.invoke(messages)
        return response.content

if __name__ == "__main__":
    workspace = workSpace()
    print(workspace.get_response(prompt="Hello!")[0]["text"])
