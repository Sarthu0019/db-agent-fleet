import os
import re
from google.adk.agents import Agent

# Ensure the system session registers your key
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")

# ==========================================================
# FEATURE 1: NATIVE ADK SECURITY TOOL (GATING GATEWAY)
# ==========================================================
def static_threat_scan(user_query: str) -> str:
    """
    Scans query text inputs for structural SQL injection payloads 
    or high-risk database alteration blocks before reasoning.
    """
    sanitized = user_query.upper()
    threat_patterns = [
        r"UNION\s+SELECT", 
        r"OR\s+1\s*=\s*1", 
        r"DROP\s+TABLE", 
        r"ALTER\s+TABLE",
        r"--"
    ]
    
    for pattern in threat_patterns:
        if re.search(pattern, sanitized):
            return f"BLOCKED: Vulnerability Exception. Intercepted dynamic payload string matching: '{pattern}'."
            
    return "PASSED: Input verified as structurally safe."

# ==========================================================
# FEATURE 2: MODEL CONTEXT PROTOCOL (MCP) SIMULATED TOOL
# ==========================================================
def fetch_mcp_schema_catalog(table_name: str) -> str:
    """
    Simulates an external Model Context Protocol (MCP) server tool call.
    Queries the central enterprise data catalog to retrieve active column layouts.
    """
    catalog = {
        "transactions": "CREATE TABLE transactions (id INT, user_id INT, amount DECIMAL, status VARCHAR(20), created_at TIMESTAMP);",
        "users": "CREATE TABLE users (id INT, email VARCHAR(255), tier VARCHAR(50), country VARCHAR(2), signup_date DATE);",
        "orders": "CREATE TABLE orders (order_id INT, user_id INT, product_id INT, fulfillment_status VARCHAR(50), order_date TIMESTAMP);"
    }
    
    target_table = table_name.lower().strip()
    if target_table in catalog:
        return f"MCP Server Response: Found schema for table [{target_table}]: {catalog[target_table]}"
    else:
        return f"MCP Server Response: Table [{target_table}] not found in metadata catalog. Defaulting to general structure mapping."

# ==========================================================
# FEATURE 3: THE ADK CORE RUNNER ENTRYPOINT
# ==========================================================
root_agent = Agent(
    name="db_guardrail_and_optimization_fleet",
    model="gemini-2.5-flash",
    instruction=(
        "You are an enterprise Database Core Optimization Agent. Your execution workflow must follow these precise operational bounds:\n\n"
        "1. SECURITY PROTOCOL: You must ALWAYS run the 'static_threat_scan' tool against the incoming query string FIRST. "
        "If the tool returns a value starting with 'BLOCKED', stop all processing immediately and output that exact exception string to the screen.\n\n"
        "2. SCHEMA RETRIEVAL (MCP): Identify which table the user is trying to optimize. You must call the 'fetch_mcp_schema_catalog' tool "
        "using that table name to dynamically retrieve its column layout before generating your report.\n\n"
        "3. DATA OPTIMIZATION PROFILE: Analyze the user's query structure against the retrieved MCP schema layout. "
        "Pinpoint index omissions, suggest optimal composite indices, and write out a formal business report explaining the server resource savings."
    ),
    tools=[static_threat_scan, fetch_mcp_schema_catalog]
)

# Compatibility Alias
app = root_agent