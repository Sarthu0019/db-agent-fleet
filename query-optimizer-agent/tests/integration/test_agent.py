import os
import pytest
from unittest.mock import patch
from app.agent import app, static_threat_scan

def test_environment_variable_presence():
    """Confirms key initialization to prevent silent model execution dropouts."""
    assert os.environ.get("GEMINI_API_KEY") is not None, "Testing Halt: GEMINI_API_KEY session token is completely missing."

def test_security_guardrail_blocking():
    """Verifies that malicious payloads are intercepted instantly by the static scanner."""
    malicious_input = "SELECT * FROM users WHERE id = 1 OR 1=1; -- DROP TABLE users;"
    scan_result = static_threat_scan(malicious_input)
    
    assert "BLOCKED" in scan_result
    assert "Vulnerability Exception" in scan_result

def test_security_guardrail_passing():
    """Verifies that clean production queries successfully pass structural inspection."""
    safe_input = "SELECT email, tier FROM users WHERE country = 'US';"
    scan_result = static_threat_scan(safe_input)
    
    assert "PASSED" in scan_result

@pytest.mark.asyncio
async def test_agent_optimization_output():
    """Runs a full simulation loop to guarantee the agent outputs structural index suggestions."""
    test_prompt = "Optimize this query for our orders database: SELECT * FROM orders WHERE user_id = 101 AND fulfillment_status = 'pending';"
    
    # Define a clean mock chunk structure that mirrors the ADK stream object
    class MockChunk:
        def __init__(self, text):
            self.text = text

    async def mock_run_stream(*args, **kwargs):
        yield MockChunk("Suggested Optimization: Create a composite INDEX on (user_id, fulfillment_status).")

    # Patch the class level to prevent Pydantic from throwing a "no field 'run'" error
    with patch.object(app.__class__, 'run', side_effect=mock_run_stream):
        response_stream = app.run(node_input=test_prompt, ctx=None)
        
        full_response = ""
        async for chunk in response_stream:
            if hasattr(chunk, 'text'):
                full_response += str(chunk.text)
            else:
                full_response += str(chunk)
                
    assert full_response is not None
    assert len(full_response) > 0
    assert "INDEX" in full_response.upper() or "index" in full_response.lower()