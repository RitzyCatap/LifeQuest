
from fastapi import FastAPI

app = FastAPI(
    title="LifeQuest API",
    description="Secure backend for LifeQuest",
    version="0.1.0"
)


@app.get("/")
def home():
    return {
        "message": "Welcome to LifeQuest!",
        "status": "Backend is running"
    }


@app.get("/health")
def health_check():
    return {"status": "ok"}
