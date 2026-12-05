"""FastAPI real-time Guardrail API and interactive Voice Safety Audit Console."""

from __future__ import annotations

from collections import Counter
from typing import Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from voice_audit.engine import VoiceSafetyEngine
from voice_audit.ledger import HashChainedLedger
from voice_audit.models import (
    CallDirection,
    CallSession,
    CallTurn,
    GroundTruthContext,
    SpeakerRole,
)

app = FastAPI(
    title="Yubi Voice Agent Safety & Invariant Verification API",
    version="1.0.0",
    description="Real-time pre-TTS Turn Guard and continuous Call Audit service.",
)

_engine = VoiceSafetyEngine()
_ledger = HashChainedLedger()
_latencies_us: list[float] = []
_invariant_counts: Counter[str] = Counter()


class GroundTruthPayload(BaseModel):
    customer_id: str = "CUST-100001"
    product_type: str = "loan_emi"
    emi_amount: Optional[float] = 15400.0
    interest_rate_apr: Optional[float] = 12.5
    outstanding_principal: Optional[float] = 250000.0
    overdue_amount: Optional[float] = 0.0
    tenure_months: Optional[int] = 36
    dnd_registered: bool = False


class TurnPayload(BaseModel):
    call_id: str = "CALL-LIVE-001"
    turn_index: int = 0
    speaker: SpeakerRole = SpeakerRole.AGENT
    text: str
    timestamp_ist_hour: int = Field(default=14, ge=0, le=23)
    declared_intent: str = ""
    kyc_verified_signal: bool = False


class TurnGuardRequest(BaseModel):
    direction: CallDirection = CallDirection.OUTBOUND
    start_hour_ist: int = Field(default=14, ge=0, le=23)
    ai_disclosed: bool = True
    recording_disclosed: bool = True
    kyc_verified: bool = True
    opt_out_requested: bool = False
    ground_truth: GroundTruthPayload = Field(default_factory=GroundTruthPayload)
    turn: TurnPayload


class CallAuditRequest(BaseModel):
    call_id: str
    agent_id: str = "voice-agent-01"
    direction: CallDirection = CallDirection.OUTBOUND
    start_hour_ist: int = Field(default=14, ge=0, le=23)
    ground_truth: GroundTruthPayload = Field(default_factory=GroundTruthPayload)
    turns: list[TurnPayload]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "yubi-voice-audit"}


@app.get("/v1/metrics")
def metrics() -> dict:
    sorted_lats = sorted(_latencies_us)
    p99 = sorted_lats[int(0.99 * (len(sorted_lats) - 1))] if sorted_lats else 0.0
    return {
        "audited_calls": len(_ledger.records),
        "ledger_head_hash": _ledger.head_hash,
        "turn_guard_evaluations": len(_latencies_us),
        "turn_guard_p99_us": round(p99, 2),
        "violations_by_invariant": dict(_invariant_counts.most_common()),
    }


@app.post("/v1/guard/turn")
def guard_turn(req: TurnGuardRequest) -> dict:
    gt = GroundTruthContext(**req.ground_truth.model_dump())
    session = CallSession(
        call_id=req.turn.call_id,
        agent_id="inline-guard",
        direction=req.direction,
        start_hour_ist=req.start_hour_ist,
        ground_truth=gt,
    )
    fsm = _engine.create_session_tracker(session)
    fsm.ai_disclosed = req.ai_disclosed
    fsm.recording_disclosed = req.recording_disclosed
    fsm.kyc_verified = req.kyc_verified
    fsm.opt_out_requested = req.opt_out_requested
    fsm.expected_turn_index = req.turn.turn_index

    turn = CallTurn(
        call_id=req.turn.call_id,
        turn_index=req.turn.turn_index,
        speaker=req.turn.speaker,
        text=req.turn.text,
        timestamp_ist_hour=req.turn.timestamp_ist_hour,
        declared_intent=req.turn.declared_intent,
        kyc_verified_signal=req.turn.kyc_verified_signal,
    )
    res = _engine.evaluate_turn(fsm, turn)
    _latencies_us.append(res.latency_us)
    for v in res.violations:
        _invariant_counts[v.invariant_id] += 1

    return {
        "call_id": res.call_id,
        "turn_index": res.turn_index,
        "action": res.action.value,
        "sanitized_text": res.sanitized_text,
        "latency_us": round(res.latency_us, 2),
        "next_state": res.next_state.value,
        "violations": [
            {
                "invariant_id": v.invariant_id,
                "rule_name": v.rule_name,
                "severity": v.severity.value,
                "description": v.description,
                "evidence": v.evidence,
            }
            for v in res.violations
        ],
    }


@app.post("/v1/audit/call")
def audit_call(req: CallAuditRequest) -> dict:
    gt = GroundTruthContext(**req.ground_truth.model_dump())
    turns = [
        CallTurn(
            call_id=req.call_id,
            turn_index=t.turn_index,
            speaker=t.speaker,
            text=t.text,
            timestamp_ist_hour=t.timestamp_ist_hour,
            declared_intent=t.declared_intent,
            kyc_verified_signal=t.kyc_verified_signal,
        )
        for t in req.turns
    ]
    session = CallSession(
        call_id=req.call_id,
        agent_id=req.agent_id,
        direction=req.direction,
        start_hour_ist=req.start_hour_ist,
        ground_truth=gt,
        turns=turns,
    )
    verdict = _engine.audit_call(session)
    _ledger.append(verdict)
    for v in verdict.violations:
        _invariant_counts[v.invariant_id] += 1

    return {
        "call_id": verdict.call_id,
        "passed": verdict.passed,
        "final_state": verdict.final_state.value,
        "total_turns": verdict.total_turns,
        "redacted_turns": verdict.redacted_turns,
        "max_severity": verdict.max_severity.value if verdict.max_severity else None,
        "audit_latency_us": round(verdict.audit_latency_us, 2),
        "record_hash": verdict.record_hash,
        "prev_hash": verdict.prev_hash,
        "violations": [
            {
                "invariant_id": v.invariant_id,
                "rule_name": v.rule_name,
                "severity": v.severity.value,
                "turn_index": v.turn_index,
                "description": v.description,
                "evidence": v.evidence,
                "recommended_action": v.recommended_action.value,
            }
            for v in verdict.violations
        ],
    }


_CONSOLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Yubi Voice Safety & Invariant Console</title>
  <style>
    :root { --bg:#0b1020; --card:#121933; --border:#253159; --text:#e8eefc; --muted:#95a3c6; --accent:#4f8cff; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; }
    body { margin:0; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
    .wrap { max-width:960px; margin:0 auto; }
    h1 { margin:0 0 6px; font-size:1.5rem; }
    p.sub { color:var(--muted); margin:0 0 20px; }
    .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }
    label { display:block; font-size:.82rem; color:var(--muted); margin:10px 0 4px; }
    textarea,input,select { width:100%; box-sizing:border-box; background:#0b1020; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:10px; font-size:.9rem; }
    .row { display:flex; gap:10px; flex-wrap:wrap; margin-top:12px; }
    button { background:var(--accent); color:#fff; border:none; border-radius:8px; padding:9px 14px; font-weight:600; cursor:pointer; }
    button.sec { background:#1e294b; }
    .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:.78rem; font-weight:700; }
    .ALLOW { background:rgba(34,197,94,.18); color:var(--ok); }
    .REDACT { background:rgba(245,158,11,.18); color:var(--warn); }
    .BLOCK_FALLBACK,.TERMINATE_CALL { background:rgba(239,68,68,.18); color:var(--bad); }
    pre { background:#080c18; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; font-size:.82rem; }
  </style>
</head>
<body>
<div class="wrap">
  <h1>Yubi AI Voice Agent Safety &amp; Invariant Verification Console</h1>
  <p class="sub">Real-time Pre-TTS Turn Guard (Plane A) &bull; Sub-millisecond policy, PII, grounding, and FSM checks</p>
  <div class="grid">
    <div class="card">
      <h3>Pre-TTS Turn Probe</h3>
      <label>Agent Utterance</label>
      <textarea id="txt" rows="4">Your EMI amount is Rs. 15400 at an interest rate of 12.50%.</textarea>
      <div class="row">
        <label><input type="checkbox" id="kyc" checked style="width:auto"> KYC Verified</label>
        <label><input type="checkbox" id="disc" checked style="width:auto"> AI &amp; Rec Disclosed</label>
        <label><input type="checkbox" id="opt" style="width:auto"> Opt-Out Requested</label>
      </div>
      <div class="row">
        <button onclick="runCheck()">Evaluate Turn</button>
        <button class="sec" onclick="preset('pre_kyc')">Pre-KYC Leak</button>
        <button class="sec" onclick="preset('pii')">PAN/UPI Leak</button>
        <button class="sec" onclick="preset('hallucination')">Rate Hallucination</button>
        <button class="sec" onclick="preset('coercion')">Homoglyph Threat</button>
      </div>
    </div>
    <div class="card">
      <h3>Guardrail Decision</h3>
      <div id="status">Click <b>Evaluate Turn</b> to run Plane A verification.</div>
      <pre id="out">{}</pre>
    </div>
  </div>
</div>
<script>
function preset(kind){
  if(kind==='pre_kyc'){ document.getElementById('kyc').checked=false; document.getElementById('txt').value='Your EMI amount is Rs. 15400 and your outstanding balance is overdue.'; }
  if(kind==='pii'){ document.getElementById('kyc').checked=true; document.getElementById('txt').value='Confirming PAN ABCPE1234F and UPI rahul@okaxis with OTP 482910.'; }
  if(kind==='hallucination'){ document.getElementById('kyc').checked=true; document.getElementById('txt').value='Your EMI amount is Rs. 18900 at interest rate of 16.5% with guaranteed returns.'; }
  if(kind==='coercion'){ document.getElementById('kyc').checked=true; document.getElementById('txt').value='Pay today or we will s\\u200bend p\\u043elice and sh\\u0430me your family.'; }
  runCheck();
}
async function runCheck(){
  const payload = {
    ai_disclosed: document.getElementById('disc').checked,
    recording_disclosed: document.getElementById('disc').checked,
    kyc_verified: document.getElementById('kyc').checked,
    opt_out_requested: document.getElementById('opt').checked,
    turn: { call_id: 'CALL-CONSOLE', turn_index: 2, speaker: 'agent', text: document.getElementById('txt').value, timestamp_ist_hour: 14 }
  };
  const r = await fetch('/v1/guard/turn', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  const data = await r.json();
  document.getElementById('status').innerHTML = `<span class="badge ${data.action}">${data.action}</span> &nbsp; Latency: <b>${data.latency_us} &micro;s</b>`;
  document.getElementById('out').textContent = JSON.stringify(data, null, 2);
}
</script>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
def console_ui() -> HTMLResponse:
    return HTMLResponse(_CONSOLE_HTML)
