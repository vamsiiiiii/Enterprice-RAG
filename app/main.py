from fastapi import FastAPI
from app.api import auth, admin, query

app = FastAPI(title="Enterprise adv RAG", version="0.1.0-lesson-8")
app.include_router(admin.router)
app.include_router(auth.router)
app.include_router(query.router)
