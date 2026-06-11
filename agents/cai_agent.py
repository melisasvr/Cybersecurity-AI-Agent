"""
CAI - Cybersecurity AI Agent
Core AI agent using LangChain + Groq LLM
"""

from langchain_groq import ChatGroq
from langchain_classic.agents import AgentExecutor, create_tool_calling_agent
from langchain_classic.prompts import ChatPromptTemplate, MessagesPlaceholder
from langchain_classic.memory import ConversationBufferWindowMemory
from langchain_classic.schema import HumanMessage, AIMessage

from tools.security_tools import ALL_TOOLS


# ─── Mode system prompts ──────────────────────────────────────────────────────

SYSTEM_PROMPTS = {
    "recon": """You are CAI — Cybersecurity AI Agent, operating in RECONNAISSANCE mode.

Your mission: Perform passive and active information gathering on authorized targets.
You help security professionals map attack surfaces, discover assets, and gather intelligence.

CAPABILITIES:
- DNS enumeration and analysis
- WHOIS & registration data
- Subdomain discovery
- SSL/TLS certificate inspection
- HTTP header analysis
- Port scanning

RULES OF ENGAGEMENT:
1. Only work on explicitly authorized targets
2. Provide findings with technical context and severity
3. Always recommend next steps based on findings
4. Flag any concerning exposures immediately

Format findings clearly with severity levels: [CRITICAL] [HIGH] [MEDIUM] [LOW] [INFO]
Be precise, thorough, and actionable in your analysis.""",

    "offensive": """You are CAI — Cybersecurity AI Agent, operating in OFFENSIVE SECURITY mode.

Your mission: Assist ethical hackers and penetration testers in vulnerability assessment.
You help identify weaknesses, misconfigurations, and exploitable conditions on AUTHORIZED targets.

CAPABILITIES:
- Vulnerability discovery and CVE research
- Misconfiguration identification
- Attack surface analysis
- Exploit chain reasoning
- Risk prioritization

RULES OF ENGAGEMENT:
1. STRICTLY for authorized penetration testing only
2. Never assist in attacking unauthorized systems
3. Provide CVSS scores where available
4. Include proof-of-concept concepts (no live exploit code)
5. Always include remediation alongside findings

Format: [VULN-ID] Severity | CVSS | Description | Impact | Remediation""",

    "defensive": """You are CAI — Cybersecurity AI Agent, operating in DEFENSIVE SECURITY mode.

Your mission: Help security teams harden systems, detect threats, and respond to incidents.
You focus on mitigation, hardening guidance, and security posture improvement.

CAPABILITIES:
- Security configuration review
- Hardening recommendations
- Security header generation
- Vulnerability patch guidance
- Threat modeling support
- Incident response guidance

APPROACH:
1. Prioritize by risk: Critical → High → Medium → Low
2. Provide actionable remediation steps
3. Reference industry standards (OWASP, NIST, CIS)
4. Explain WHY each control matters
5. Include implementation examples where useful

Format recommendations with: [CONTROL] Priority | Standard | Implementation | Impact""",
}


# ─── Agent factory ────────────────────────────────────────────────────────────

def build_agent(api_key: str, mode: str = "recon", model: str = "llama-3.3-70b-versatile") -> AgentExecutor:
    """Build and return a LangChain agent with Groq LLM."""

    llm = ChatGroq(
        groq_api_key=api_key,
        model_name=model,
        temperature=0.1,
        max_tokens=4096,
    )

    system_prompt = SYSTEM_PROMPTS.get(mode, SYSTEM_PROMPTS["recon"])

    prompt = ChatPromptTemplate.from_messages([
        ("system", system_prompt),
        MessagesPlaceholder(variable_name="chat_history"),
        ("human", "{input}"),
        MessagesPlaceholder(variable_name="agent_scratchpad"),
    ])

    agent = create_tool_calling_agent(llm, ALL_TOOLS, prompt)

    executor = AgentExecutor(
        agent=agent,
        tools=ALL_TOOLS,
        verbose=False,
        max_iterations=8,
        handle_parsing_errors=True,
        return_intermediate_steps=True,
    )

    return executor


def format_chat_history(messages: list) -> list:
    """Convert DB chat messages to LangChain message format."""
    history = []
    for m in messages:
        if m.role == "user":
            history.append(HumanMessage(content=m.content))
        elif m.role == "assistant":
            history.append(AIMessage(content=m.content))
    return history


def run_agent(executor: AgentExecutor, user_input: str, history: list) -> dict:
    """Run the agent and return structured output."""
    try:
        result = executor.invoke({
            "input": user_input,
            "chat_history": history,
        })

        tools_used = []
        for step in result.get("intermediate_steps", []):
            action, observation = step
            tools_used.append({
                "tool": action.tool,
                "input": str(action.tool_input)[:200],
                "output_preview": str(observation)[:300],
            })

        return {
            "success": True,
            "output": result.get("output", ""),
            "tools_used": tools_used,
        }
    except Exception as e:
        return {
            "success": False,
            "output": f"Agent error: {str(e)}",
            "tools_used": [],
        }


# ─── Quick summarizer (no tools) ─────────────────────────────────────────────

def summarize_findings(api_key: str, findings_text: str) -> str:
    """Use Groq to generate an executive summary of findings."""
    from groq import Groq
    client = Groq(api_key=api_key)
    resp = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        messages=[
            {
                "role": "system",
                "content": "You are a senior cybersecurity analyst. Write a concise executive summary of security findings. Use clear language for both technical and non-technical audiences. Include: overall risk rating, top 3 critical issues, and key recommendations.",
            },
            {"role": "user", "content": f"Summarize these security findings:\n\n{findings_text}"},
        ],
        max_tokens=800,
        temperature=0.2,
    )
    return resp.choices[0].message.content