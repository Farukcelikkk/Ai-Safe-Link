from fastapi import FastAPI
from analyzer import check_link_safety

app = FastAPI(title="AI Safe Link - Hybrid Engine")

@app.get("/")
def home():
    return {"message": "Sistem Aktif", "engine": "Hybrid (AI + Heuristic)"}

@app.get("/analyze")
def analyze(link: str):
    report = check_link_safety(link)
    return {
        "url": link,
        "report": report
    }