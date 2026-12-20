"""One place every model call goes through, so budgets, redaction and the ledger cannot be skipped."""
from __future__ import annotations

import hashlib

from ..render import safe_text
from .dataprotect import Redactor, require_synthetic
from .provider import LLMRequest, LLMResponse, Provider, ProviderError


class LLMSession:
    def __init__(self, harness, provider: Provider, model: str | None = None, template_sha: str = ""):
        require_synthetic(harness.env)
        self.h, self.provider = harness, provider
        self.model = model or provider.model_id
        self.template_sha = template_sha
        harness.gateway.model_info = f"{provider.name}:{self.model}" + (f":{template_sha}" if template_sha else "")
        self.denied: list[str] = []

    def redactor(self, known_users=()) -> Redactor:
        return Redactor(known_users)

    def call(self, ctx, purpose: str, system: str, user: str, max_tokens: int = 300) -> LLMResponse | None:
        """Returns the response, or None when the call was refused or failed (the reason is in the audit log).
        The caller must treat None as 'no model opinion' and fall back to the deterministic result."""
        require_synthetic(self.h.env)
        req = LLMRequest(model=self.model, system=system, user=user, max_tokens=max_tokens, temperature=0.0, purpose=purpose)
        why = self.h.gateway.llm_gate(ctx, len(system) + len(user), self.provider.estimate_usd(req))
        if why:
            self.denied.append(why)
            self.h.audit.append({"event": "llm_denied", "run": ctx.run_id, "agent": ctx.agent, "purpose": purpose,
                                 "why": safe_text(why, 200)})
            return None
        try:
            resp = self.provider.complete(req)
        except ProviderError as exc:
            self.denied.append(f"provider error: {safe_text(exc, 80)}")
            self.h.gateway.record_llm_call(ctx, provider=self.provider.name, model=self.model, purpose=purpose,
                                           prompt_sha=req.sha(), status="error", usd=0.0)
            return None
        self.h.gateway.record_llm_call(ctx, provider=self.provider.name, model=resp.model, purpose=purpose,
                                       prompt_sha=req.sha(), response_sha=resp.response_sha, tokens_in=resp.tokens_in,
                                       tokens_out=resp.tokens_out, usd=resp.usd, latency_ms=resp.latency_ms, status=resp.status)
        return resp if resp.status == "ok" else None


def template_hash(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:12]
