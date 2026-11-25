from fastapi import FastAPI
from database import test_database_connection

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

@app.get("/health/database", include_in_schema=False)
def database_health_check():
    return {
        "database": "connected" if test_database_connection() else "unavailable"
    }


from database import get_security_questions

@app.get("/security-questions")
def security_questions():
    return get_security_questions()