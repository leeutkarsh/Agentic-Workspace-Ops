import os
from pathlib import Path

from dotenv import load_dotenv
from langchain_google_genai import ChatGoogleGenerativeAI


class workSpace:
    """Factory for the configured Google Gemini chat model."""

    def __init__(self, temperature: float = 0.2):
        env_path = Path(__file__).resolve().parent / ".env"
        load_dotenv(dotenv_path=env_path)

        self.api_key = (os.getenv("GOOGLE_API_KEY") or "").strip()
        self.model = (os.getenv("GEMINI_MODEL") or "").strip()

        if not self.api_key:
            raise ValueError("GOOGLE_API_KEY not found in .env file.")
        if not self.model:
            raise ValueError("GEMINI_MODEL not found in .env file.")

        self.llm = ChatGoogleGenerativeAI(
            google_api_key=self.api_key,
            model=self.model,
            temperature=temperature,
            max_retries=3,
            timeout=60,
        )

    def get_model(self):
        return self.llm


Workspace = workSpace
