import httpx
import json

class MCPClient:
    def __init__(self, diff_server_url: str, binql_server_url: str):
        self.diff_server_url = diff_server_url
        self.binql_server_url = binql_server_url
        self.http_client = None
        self.tools = {}
        self._request_id = 0

    async def initialize(self):
        self.http_client = httpx.AsyncClient(timeout=30.0)
        diff_tools = ["export_binary", "diff_binaries", "get_diff_summary", 
                      "list_matched_functions", "list_unmatched_functions"]
        for tool_name in diff_tools:
            self.tools[tool_name] = {
                "server_url": f"{self.diff_server_url}/mcp/messages",
                "description": f"Tool: {tool_name}"
            }
        
        binql_tools = ["create_database", "run_query", "run_query_from_file"]
        for tool_name in binql_tools:
            self.tools[tool_name] = {
                "server_url": f"{self.binql_server_url}/mcp/messages",
                "description": f"Tool: {tool_name}"
            }

    async def call_tool(self, tool_name: str, **kwargs) -> str:
        tool_info = self.tools.get(tool_name)
        if not tool_info:
            raise ValueError(f"Unknown tool: {tool_name}")
        
        self._request_id += 1
        rpc_request = {
            "jsonrpc": "2.0",
            "id": self._request_id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": kwargs
            }
        }
        
        try:
            response = await self.http_client.post(
                tool_info["server_url"],
                json=rpc_request,
                headers={"Content-Type": "application/json"}
            )
            response.raise_for_status()
            
            result = response.json()
            if "error" in result:
                raise Exception(f"Tool execution failed: {result['error']}")
            
            if "result" in result and "content" in result["result"]:
                content = result["result"]["content"]
                if isinstance(content, list) and len(content) > 0:
                    return content[0].get("text", "")
            
            return json.dumps(result.get("result", ""))
            
        except httpx.HTTPStatusError as e:
            raise Exception(f"Tool execution failed: {e.response.status_code} - {e.response.text}")
        except Exception as e:
            raise Exception(f"Tool execution failed: {str(e)}")

    async def close(self):
        if self.http_client:
            await self.http_client.aclose()
