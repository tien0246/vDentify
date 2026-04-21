from typing import List, Dict, Any
from datetime import datetime
from langchain_core.language_models import BaseLanguageModel
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import JsonOutputParser
from pydantic import BaseModel, Field


class Vulnerability(BaseModel):
    function_name: str
    type: str
    severity: str
    description: str
    confidence: float


class AnalysisResult(BaseModel):
    vulnerabilities: List[Vulnerability]
    timestamp: datetime = Field(default_factory=datetime.now)


async def analyze_patch(
    llm: BaseLanguageModel,
    mcp_client: Any,
    old_binary: str,
    new_binary: str
) -> Dict[str, Any]:
    
    export_old = await mcp_client.call_tool("export_binary", binary_path=old_binary, output_path=f"{old_binary}.BinExport")
    export_new = await mcp_client.call_tool("export_binary", binary_path=new_binary, output_path=f"{new_binary}.BinExport")
    
    diff_result = await mcp_client.call_tool(
        "diff_binaries",
        primary_export_path=f"{old_binary}.BinExport",
        secondary_export_path=f"{new_binary}.BinExport",
        output_path=f"{old_binary}.BinDiff"
    )
    
    summary = await mcp_client.call_tool("get_diff_summary", diff_path=f"{old_binary}.BinDiff")
    
    matched = await mcp_client.call_tool(
        "list_matched_functions",
        primary_export_path=f"{old_binary}.BinExport",
        secondary_export_path=f"{new_binary}.BinExport",
        diff_path=f"{old_binary}.BinDiff",
        count=50
    )
    
    unmatched = await mcp_client.call_tool(
        "list_unmatched_functions",
        primary_export_path=f"{old_binary}.BinExport",
        secondary_export_path=f"{new_binary}.BinExport",
        diff_path=f"{old_binary}.BinDiff",
        count=20
    )
    
    prompt = ChatPromptTemplate.from_messages([
        ("system", """You are a binary security expert analyzing patches for vulnerabilities.
Analyze the binary diff data and identify potential security vulnerabilities.
Return a JSON array of vulnerabilities with: function_name, type, severity, description, confidence."""),
        ("user", """Binary Diff Summary:
{summary}

Matched Functions (changed):
{matched}

Unmatched Functions (new/removed):
{unmatched}

Identify security vulnerabilities in this patch.""")
    ])
    
    parser = JsonOutputParser(pydantic_object=AnalysisResult)
    chain = prompt | llm | parser
    
    result = await chain.ainvoke({
        "summary": summary,
        "matched": matched,
        "unmatched": unmatched
    })
    
    return {
        "analysis_id": f"analysis_{datetime.now().timestamp()}",
        "old_binary": old_binary,
        "new_binary": new_binary,
        "vulnerabilities": result.get("vulnerabilities", []),
        "timestamp": datetime.now().isoformat()
    }
