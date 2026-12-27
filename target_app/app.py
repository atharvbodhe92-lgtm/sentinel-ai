from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

app = FastAPI(title="Protected Bank API (Target App)")

USERS = {"admin": "SuperSecret@2026", "atharv": "Pass@123"}
ACCOUNTS = [
    {"id": 1, "name": "Atharv", "balance": 125000},
    {"id": 2, "name": "Rahul", "balance": 540000},
]


class LoginReq(BaseModel):
    username: str
    password: str


@app.get("/")
async def home():
    return {"service": "Protected Bank API", "status": "running"}


@app.post("/login")
async def login(data: LoginReq):
    if USERS.get(data.username) != data.password:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"status": "authenticated", "user": data.username}


@app.get("/search")
async def search_accounts(q: str = Query(default="")):
    matches = [a for a in ACCOUNTS if q.lower() in a["name"].lower()]
    return {"query": q, "results": matches}