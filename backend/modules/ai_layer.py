"""
Pa55ive - AI Analysis Layer (optional)
Sends interesting flagged requests to a local Ollama instance for deeper
contextual analysis. Completely optional, off by default.

No data ever leaves the machine. The Ollama API is contacted only on localhost.
"""

import httpx

# Default Ollama endpoint and model – configurable via the Settings page
OLLAMA_BASE = "http://127.0.0.1:11434"
DEFAULT_MODEL = "mistral"


def _build_prompt(entry: dict, findings: list[dict]) -> str:
    """
    Construct a focused prompt for the AI model.
    """
    finding_lines = "\n".join(
        f"- [{f['confidence'].upper()}] {f['attack']}: {f['reason']}"
        for f in findings
    )
    req_headers = "\n".join(
        f"  {k}: {v}" for k, v in list(entry.get("request_headers", {}).items())[:15]
    )
    resp_headers = "\n".join(
        f"  {k}: {v}" for k, v in list(entry.get("response_headers", {}).items())[:10]
    )

    return f"""You are a security researcher performing authorized bug bounty testing.
Analyze the following HTTP request/response and the automated findings below.

=== REQUEST ===
{entry['method']} {entry['url']}
{req_headers}

Body (truncated to 1 KB):
{entry.get('request_body','')[:1024]}

=== RESPONSE ===
Status: {entry['status']}
{resp_headers}

Body (truncated to 2 KB):
{entry.get('response_body','')[:2048]}

=== AUTOMATED FINDINGS ===
{finding_lines if finding_lines else "None"}

=== YOUR TASK ===
1. Identify any chained attack paths (e.g. reflected XSS leading to account takeover).
2. Point out logic flaws or business logic vulnerabilities not caught by the automated rules.
3. Suggest concrete next steps for the penetration tester.
4. Rate overall severity: Critical / High / Medium / Low / Informational.

Be concise and actionable. Do not repeat what the automated findings already say."""


async def analyze(entry: dict, findings: list[dict],
                  model: str = DEFAULT_MODEL,
                  ollama_base: str = OLLAMA_BASE) -> dict:
    """
    Send the entry + findings to Ollama and return the model's analysis.
    Returns a result dict with 'analysis' text and metadata.
    """
    prompt = _build_prompt(entry, findings)

    payload = {
        "model":  model,
        "prompt": prompt,
        "stream": False,
    }

    import state
    result_id = state.new_id()

    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.post(f"{ollama_base}/api/generate", json=payload)
        resp.raise_for_status()
        data = resp.json()

    return {
        "id":          result_id,
        "traffic_id":  entry["id"],
        "model":       model,
        "prompt_len":  len(prompt),
        "analysis":    data.get("response", ""),
        "done":        data.get("done", True),
    }
