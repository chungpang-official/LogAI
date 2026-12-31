"""All settings in one place."""
import os

LOG_DIR = "logs"
OUT_DIR = "out"
WINDOW = "5min"          # size of each analysis window
CONTAMINATION = 0.05     # share of windows Isolation Forest marks as unusual
INCIDENT_GAP_MIN = 5     # unusual windows this close together form one incident

# Any OpenAI-compatible API (Qwen, GLM, OpenRouter). Set these as environment variables.
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1")
LLM_MODEL = os.getenv("LLM_MODEL", "qwen-plus")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
