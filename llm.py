import os
from langchain_google_genai import ChatGoogleGenerativeAI
from dotenv import load_dotenv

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

    def get_model(self):
        return self.llm
