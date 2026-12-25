from collections import Counter

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from threat_engine.analyzer import analyze_components
from threat_engine.report import generate_report
from threat_engine.rules import STRIDE_KNOWLEDGE_BASE


app = FastAPI(
    title="STRIDE Security Lab API",
    description="Rule-based STRIDE threat modeling and risk assessment API.",
    version="1.0.0",
)


class ArchitectureRequest(BaseModel):
    application_name: str = Field(min_length=1, max_length=100)
    cloud_provider: str = Field(min_length=1, max_length=50)
    components: list[str] = Field(min_length=1)


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "STRIDE Security Lab API",
        "version": "1.0.0",
    }


@app.get("/api/v1/components")
def get_components():
    result = []

    for name, threats in STRIDE_KNOWLEDGE_BASE.items():
        result.append({
            "component": name,
            "threat_count": len(threats),
            "stride_categories": [
                threat["stride_category"] for threat in threats
            ],
        })

    return {
        "total_components": len(result),
        "components": result,
    }


@app.post("/api/v1/analyze")
def analyze_architecture(request: ArchitectureRequest):
    if len(request.components) != len(set(request.components)):
        raise HTTPException(
            status_code=422,
            detail="Duplicate components are not allowed.",
        )

    architecture = request.model_dump()

    try:
        findings = analyze_components(request.components)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    risk_counts = Counter(
        finding["risk"]["level"] for finding in findings
    )

    report = generate_report(architecture, findings)

    return {
        "application_name": architecture["application_name"],
        "cloud_provider": architecture["cloud_provider"],
        "components_analyzed": len(request.components),
        "total_threats": len(findings),
        "risk_summary": {
            "Low": risk_counts.get("Low", 0),
            "Medium": risk_counts.get("Medium", 0),
            "High": risk_counts.get("High", 0),
            "Critical": risk_counts.get("Critical", 0),
        },
        "findings": findings,
        "markdown_report": report,
    }
