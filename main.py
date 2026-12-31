
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import uvicorn
from analyzer import analyze_code
from models import AnalysisResponse
import os


app = FastAPI(
    title="SecureGen API",
    description="Static Analysis Framework for Detecting Vulnerabilities in AI-Generated Code",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".java", ".c", ".cpp", ".cs", ".go",
    ".rb", ".php", ".rs", ".swift", ".kt",
    ".sh", ".sql", ".html", ".xml", ".json",
    ".yaml", ".yml", ".tf", ".r"
}

MAX_FILE_SIZE = 500 * 1024


@app.get("/")
async def root():
    return {
        "message": "SecureGen API is running",
        "version": "1.0.0"
    }


@app.get("/health")
async def health():
    return {"status": "healthy"}


def display_scanner_results(result):
    """
    Display actual scanner findings in backend terminal.
    """

    if hasattr(result, "model_dump"):
        result = result.model_dump()
    elif hasattr(result, "dict"):
        result = result.dict()

    vulnerabilities = result.get("vulnerabilities", [])

    rule_based = []
    bandit = []
    semgrep = []

    for finding in vulnerabilities:
        category = finding.get("category", "")

        if "Bandit" in category:
            bandit.append(finding)

        elif "Semgrep" in category:
            semgrep.append(finding)

        else:
            rule_based.append(finding)

    print("\n")
    print("=" * 65)
    print("             SECUREGEN SECURITY SCAN REPORT")
    print("=" * 65)

    print(f"\nFile Name : {result.get('filename', 'Unknown')}")
    print(f"Language  : {result.get('language', 'Unknown')}")

    scanners = [
        ("RULE-BASED SCANNER", rule_based),
        ("BANDIT SCANNER", bandit),
        ("SEMGREP SCANNER", semgrep)
    ]

    for scanner_name, findings in scanners:

        print("\n" + "-" * 65)
        print(f"{scanner_name}")
        print("-" * 65)

        print(f"Total Findings: {len(findings)}")

        if not findings:
            print("No findings detected.")

        for index, finding in enumerate(findings, start=1):
            print(f"\nFinding {index}")
            print(f"ID          : {finding.get('id', 'N/A')}")
            print(f"Title       : {finding.get('title', 'N/A')}")
            print(f"Severity    : {finding.get('severity', 'N/A')}")
            print(f"CWE         : {finding.get('cwe_id', 'N/A')}")
            print(f"Line Number : {finding.get('line_number', 'N/A')}")
            print(f"Description : {finding.get('description', 'N/A')}")
            print(f"Recommendation: {finding.get('recommendation', 'N/A')}")

    metrics = result.get("metrics", {})
    ml = result.get("ml_insights", {})

    print("\n" + "=" * 65)
    print("                    FINAL SUMMARY")
    print("=" * 65)

    print(f"Rule-Based Findings : {len(rule_based)}")
    print(f"Bandit Findings     : {len(bandit)}")
    print(f"Semgrep Findings    : {len(semgrep)}")
    print(f"Total Findings      : {len(vulnerabilities)}")

    print(f"\nCritical : {metrics.get('critical_count', 0)}")
    print(f"High     : {metrics.get('high_count', 0)}")
    print(f"Medium   : {metrics.get('medium_count', 0)}")
    print(f"Low      : {metrics.get('low_count', 0)}")

    print(f"\nRisk Level     : {metrics.get('risk_level', 'N/A')}")
    print(f"Security Score : {metrics.get('security_score', 'N/A')}")

    print("\nML INSIGHTS")
    print(f"Detected   : {ml.get('detected', False)}")
    print(f"Category   : {ml.get('category', 'N/A')}")
    print(f"Similarity : {ml.get('similarity', 'N/A')}")

    print("\n" + "=" * 65)
    print("              SCAN COMPLETED SUCCESSFULLY")
    print("=" * 65 + "\n")


@app.post("/analyze", response_model=AnalysisResponse)
async def analyze(file: UploadFile = File(...)):

    filename = file.filename or "unknown"
    ext = os.path.splitext(filename)[1].lower()

    if ext not in SUPPORTED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    content = await file.read()

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=400,
            detail="File too large. Maximum size is 500KB."
        )

    code = content.decode("utf-8", errors="replace")

    if not code.strip():
        raise HTTPException(
            status_code=400,
            detail="File is empty."
        )

    try:
        result = await analyze_code(code, filename, ext)

        # Print actual scanner results in terminal
        display_scanner_results(result)

        return result

    except HTTPException:
        raise

    except Exception as e:
        print(f"\nSecureGen Analysis Error: {str(e)}")
        raise HTTPException(
            status_code=500,
            detail="An error occurred during code analysis."
        )


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="127.0.0.1",
        port=8001,
        reload=False
    )
# SecureGen GitHub Actions integration test
