import anthropic
from fastapi import FastAPI

app = FastAPI()
client = anthropic.Anthropic()  # ключ берётся из ANTHROPIC_API_KEY в окружении


@app.get("/health")
def health():
    return {"ok": True}
