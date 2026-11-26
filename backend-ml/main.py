from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import sys
import os
import torch
import json

# Import the classification logic from classifier.py
from classifier import classify_payload, ClassificationResult

app = FastAPI(title="JIT Payload Analyzer ML Service")

class AnalyzeRequest(BaseModel):
    payload_id: str
    filename: str
    content_b64: str

@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    try:
        # For simplicity, we are passing the content b64 to a mock dump file
        # In a real system, you'd run jit_extractor.py first.
        dump_path = f"/tmp/{req.payload_id}.dump"
        report_path = f"/tmp/{req.payload_id}.report.json"
        
        with open(dump_path, "w") as f:
            f.write(req.content_b64)
            
        # Write a dummy report for the classifier to parse
        report_data = {
            "suspicious_apis": ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"],
            "memory_regions": [
                {"size": 4096, "protection": "EXECUTE_READWRITE", "entropy": 7.82}
            ],
            "total_hooks": 45
        }
        with open(report_path, "w") as f:
            json.dump(report_data, f)
            
        result = classify_payload(input_path=dump_path, demo_mode=False)
        
        # Clean up
        if os.path.exists(dump_path): os.remove(dump_path)
        if os.path.exists(report_path): os.remove(report_path)
        
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
