import json
import os
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime


def save_analysis(result: Dict[str, Any], storage_path: str = "./data/analyses") -> str:
    Path(storage_path).mkdir(parents=True, exist_ok=True)
    
    analysis_id = result.get("analysis_id", f"analysis_{datetime.now().timestamp()}")
    file_path = Path(storage_path) / f"{analysis_id}.json"
    
    with open(file_path, "w") as f:
        json.dump(result, f, indent=2)
    
    return analysis_id


def get_analysis(analysis_id: str, storage_path: str = "./data/analyses") -> Optional[Dict[str, Any]]:
    file_path = Path(storage_path) / f"{analysis_id}.json"
    
    if not file_path.exists():
        return None
    
    with open(file_path, "r") as f:
        return json.load(f)


def list_analyses(storage_path: str = "./data/analyses") -> List[Dict[str, Any]]:
    storage_dir = Path(storage_path)
    
    if not storage_dir.exists():
        return []
    
    analyses = []
    for file_path in storage_dir.glob("*.json"):
        with open(file_path, "r") as f:
            data = json.load(f)
            analyses.append({
                "analysis_id": data.get("analysis_id"),
                "timestamp": data.get("timestamp"),
                "vulnerabilities_count": len(data.get("vulnerabilities", []))
            })
    
    return sorted(analyses, key=lambda x: x["timestamp"], reverse=True)
