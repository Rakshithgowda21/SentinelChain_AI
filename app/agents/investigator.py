import base64
import json
import os
from typing import Any, Optional, TypedDict
from google import genai
from google.genai import types
from langgraph.graph import END, StateGraph
from sqlalchemy.orm import Session
from app.models.database import CoilProduct, ScanLog

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


class InvestigationState(TypedDict):
    coil_id: str
    image_base64: Optional[str]
    image_mime_type: Optional[str]
    coil_record: dict[str, Any]
    scan_history: list[dict[str, Any]]
    visual_assessment: str
    dossier: dict[str, Any]


def _get_gemini_client() -> genai.Client:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY is not set in environment or .env")
    return genai.Client(api_key=api_key)


def _get_model_name() -> str:
    model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip()
    return model or DEFAULT_GEMINI_MODEL


def build_investigator_graph(db: Session):
    def load_evidence_node(state: InvestigationState) -> dict[str, Any]:
        coil = db.query(CoilProduct).filter(CoilProduct.coil_id == state["coil_id"]).first()
        scans = (
            db.query(ScanLog)
            .filter(ScanLog.coil_id == state["coil_id"])
            .order_by(ScanLog.id.asc())
            .all()
        )

        coil_info = (
            {
                "coil_id": coil.coil_id,
                "batch_id": coil.batch_id,
                "carton_id": coil.carton_id,
                "current_custody": coil.current_custody,
                "scratch_pin_claimed": coil.scratch_pin_claimed,
            }
            if coil
            else {"error": "Coil not found in registry"}
        )

        scan_list = [
            {
                "scan_id": s.id,
                "status": s.status,
                "reason": s.reason,
                "latitude": s.latitude,
                "longitude": s.longitude,
                "scanned_at": s.scanned_at.isoformat() if s.scanned_at else None,
            }
            for s in scans
        ]

        return {"coil_record": coil_info, "scan_history": scan_list}

    def visual_inspection_node(state: InvestigationState) -> dict[str, Any]:
        if not state.get("image_base64"):
            return {"visual_assessment": "No label image provided for visual inspection."}

        client = _get_gemini_client()
        model_name = _get_model_name()
        raw_bytes = base64.b64decode(state["image_base64"])
        mime_type = state.get("image_mime_type") or "image/jpeg"

        prompt = (
            "You are a forensic anti-counterfeit visual inspection specialist for electrical wire coil labels. "
            "Examine this label image for signs of cloning, low-resolution photocopying, tampering, misaligned print, "
            "or altered QR/scratch-off areas. Summarize key visual observations concisely."
        )

        response = client.models.generate_content(
            model=model_name,
            contents=[
                types.Part.from_bytes(data=raw_bytes, mime_type=mime_type),
                prompt,
            ],
        )
        return {"visual_assessment": response.text or "Visual check completed with no text output."}

    def dossier_synthesis_node(state: InvestigationState) -> dict[str, Any]:
        client = _get_gemini_client()
        model_name = _get_model_name()

        prompt = f"""
You are a Brand Protection & Supply Chain Security Lead investigating an electrical wire coil.
Analyze the evidence below and return ONLY valid JSON matching this exact structure:
{{
  "risk_level": "LOW | MEDIUM | HIGH | CRITICAL",
  "summary": "2-3 sentence concise finding",
  "indicators": ["list", "of", "specific", "signals"],
  "recommended_action": "concrete next step for brand security or supply chain team"
}}

Coil Record:
{json.dumps(state["coil_record"], indent=2)}

Scan History:
{json.dumps(state["scan_history"], indent=2)}

Visual Assessment:
{state["visual_assessment"]}
"""

        response = client.models.generate_content(
            model=model_name,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
            ),
        )

        raw_text = (response.text or "{}").strip()
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed = {
                "risk_level": "MEDIUM",
                "summary": raw_text,
                "indicators": ["RAW_RESPONSE_FALLBACK"],
                "recommended_action": "Review raw agent output and scan history manually.",
            }

        return {"dossier": parsed}

    graph = StateGraph(InvestigationState)
    graph.add_node("load_evidence", load_evidence_node)
    graph.add_node("visual_inspection", visual_inspection_node)
    graph.add_node("synthesize_dossier", dossier_synthesis_node)

    graph.set_entry_point("load_evidence")
    graph.add_edge("load_evidence", "visual_inspection")
    graph.add_edge("visual_inspection", "synthesize_dossier")
    graph.add_edge("synthesize_dossier", END)

    return graph.compile()


def run_coil_investigation(
    db: Session,
    coil_id: str,
    image_base64: Optional[str] = None,
    image_mime_type: Optional[str] = None,
) -> dict[str, Any]:
    app_graph = build_investigator_graph(db)
    initial_state: InvestigationState = {
        "coil_id": coil_id,
        "image_base64": image_base64,
        "image_mime_type": image_mime_type,
        "coil_record": {},
        "scan_history": [],
        "visual_assessment": "",
        "dossier": {},
    }
    final_state = app_graph.invoke(initial_state)
    return {
        "coil_id": coil_id,
        "coil_record": final_state["coil_record"],
        "scan_count": len(final_state["scan_history"]),
        "visual_assessment": final_state["visual_assessment"],
        "dossier": final_state["dossier"],
    }