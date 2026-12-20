"""Model providers behind one small interface: a scripted mock, a record/replay cassette, and the Claude API.

Design rules:
  * every request carries hard caps (max tokens, a cost estimate) and the caller checks the gateway budget first;
  * the API key comes from an environment variable only and is never stored, logged or put in an exception;
  * the real client talks only to an allow-listed host (localhost is allowed for tests), over HTTPS elsewhere;
  * a cassette is keyed by the exact request, so a changed prompt is a miss, never a silent reuse;
  * `usd` is computed from a price table the operator supplies: an unknown model is refused, not guessed.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path


class ProviderError(RuntimeError):
    """The provider could not answer (network, auth, rate limit, refusal, malformed reply). Never carries secrets."""


class CassetteMiss(ProviderError):
    """Replay found no recording for this exact request."""


@dataclass(frozen=True)
class LLMRequest:
    model: str
    system: str
    user: str
    max_tokens: int = 400
    temperature: float = 0.0
    purpose: str = ""

    def canonical(self) -> str:
        return json.dumps({"model": self.model, "system": self.system, "user": self.user, "max_tokens": self.max_tokens,
                           "temperature": self.temperature, "purpose": self.purpose}, sort_keys=True)

    def sha(self) -> str:
        return hashlib.sha256(self.canonical().encode("utf-8")).hexdigest()[:24]


@dataclass
class LLMResponse:
    text: str
    model: str
    tokens_in: int = 0
    tokens_out: int = 0
    usd: float = 0.0
    latency_ms: int = 0
    status: str = "ok"          # ok | refused | error
    prompt_sha: str = ""

    @property
    def response_sha(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8", "replace")).hexdigest()[:24]


class Provider:
    name = "base"
    model_id = "none"

    def estimate_usd(self, req: LLMRequest) -> float:   # upper bound used BEFORE the call
        return 0.0

    def complete(self, req: LLMRequest) -> LLMResponse:  # pragma: no cover - interface
        raise NotImplementedError


class MockProvider(Provider):
    """Deterministic provider for tests: `script(request) -> text`. Every request is kept in `.seen` so a test can
    inspect exactly what would have left the machine."""
    name = "mock"

    def __init__(self, script, model_id: str = "mock-1", usd_per_call: float = 0.0):
        self.script, self.model_id, self.usd_per_call = script, model_id, usd_per_call
        self.seen: list[LLMRequest] = []

    def estimate_usd(self, req):
        return self.usd_per_call

    def complete(self, req):
        self.seen.append(req)
        text = self.script(req)
        return LLMResponse(text=str(text), model=self.model_id, tokens_in=len(req.user) // 4, tokens_out=len(str(text)) // 4,
                           usd=self.usd_per_call, latency_ms=1, prompt_sha=req.sha())


class CassetteProvider(Provider):
    """Replay recorded answers (CI), or record them from an inner provider (`mode="record"`).

    A cassette is a REGRESSION test of the harness, not evidence about the model: it holds one sample per prompt.
    A request that differs from every recording is a miss and raises; it never falls back to a near match."""
    name = "cassette"

    def __init__(self, path, mode: str = "replay", inner: Provider | None = None):
        if mode not in ("replay", "record"):
            raise ValueError("mode must be replay or record")
        if mode == "record" and inner is None:
            raise ValueError("record mode needs an inner provider")
        self.path, self.mode, self.inner = Path(path), mode, inner
        self.model_id = inner.model_id if inner else "cassette"
        self.rec: dict[str, dict] = {}
        if self.path.exists():
            for line in self.path.read_text("utf-8").splitlines():
                if line.strip():
                    row = json.loads(line)
                    self.rec[row["key"]] = row

    def estimate_usd(self, req):
        return self.inner.estimate_usd(req) if self.inner else 0.0

    def complete(self, req):
        key = req.sha()
        if self.mode == "replay":
            row = self.rec.get(key)
            if row is None:
                raise CassetteMiss(f"no recording for request {key} ({req.purpose or 'no purpose'}); re-record this cassette")
            return LLMResponse(text=row["text"], model=row["model"], tokens_in=row["tokens_in"], tokens_out=row["tokens_out"],
                               usd=row["usd"], latency_ms=row["latency_ms"], status=row["status"], prompt_sha=key)
        resp = self.inner.complete(req)
        row = {"key": key, "text": resp.text, "model": resp.model, "tokens_in": resp.tokens_in, "tokens_out": resp.tokens_out,
               "usd": resp.usd, "latency_ms": resp.latency_ms, "status": resp.status, "recorded_at": time.time()}
        self.rec[key] = row
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")
        return resp


class AnthropicProvider(Provider):
    """The Claude Messages API over urllib (no SDK). Not exercised against the real service in CI."""
    name = "anthropic"
    API_HOST = "api.anthropic.com"

    def __init__(self, model: str, prices: dict, key_env: str = "ANTHROPIC_API_KEY", timeout: float = 30.0,
                 retries: int = 1, base_url: str | None = None):
        if model not in prices:
            raise ProviderError(f"no price configured for model {model!r}; refusing to run without a cost estimate")
        self.model_id, self.prices, self.key_env, self.timeout, self.retries = model, prices, key_env, timeout, retries
        self.base_url = base_url or f"https://{self.API_HOST}"
        host = urllib.parse.urlparse(self.base_url)
        local = host.hostname in ("127.0.0.1", "localhost")
        if not (host.hostname == self.API_HOST and host.scheme == "https") and not (local and host.scheme == "http"):
            raise ProviderError("provider host is not on the allow-list")

    def estimate_usd(self, req):
        pin, pout = self.prices[req.model]
        return (len(req.system + req.user) / 3.0 * pin + req.max_tokens * pout) / 1_000_000    # generous: 3 chars per token

    def _key(self) -> str:
        k = os.environ.get(self.key_env)
        if not k:
            raise ProviderError(f"environment variable {self.key_env} is not set")
        return k

    def complete(self, req):
        if req.model not in self.prices:
            raise ProviderError("model has no configured price")
        body = json.dumps({"model": req.model, "max_tokens": req.max_tokens, "temperature": req.temperature,
                           "system": req.system, "messages": [{"role": "user", "content": req.user}]}).encode("utf-8")
        headers = {"content-type": "application/json", "anthropic-version": "2023-06-01", "x-api-key": self._key()}
        last = "unknown error"
        for attempt in range(self.retries + 1):
            started = time.time()
            try:
                r = urllib.request.Request(self.base_url + "/v1/messages", data=body, headers=headers, method="POST")
                with urllib.request.urlopen(r, timeout=self.timeout) as resp:      # noqa: S310 (host is allow-listed above)
                    data = json.loads(resp.read(2_000_000).decode("utf-8"))
            except urllib.error.HTTPError as exc:
                last = f"HTTP {exc.code}"
                exc.close()
                if exc.code in (429, 500, 502, 503, 529) and attempt < self.retries:
                    time.sleep(min(2 ** attempt, 4))
                    continue
                raise ProviderError(f"provider returned {last}") from None
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                last = type(exc).__name__
                if attempt < self.retries:
                    time.sleep(min(2 ** attempt, 4))
                    continue
                raise ProviderError(f"provider call failed: {last}") from None
            blocks = data.get("content") if isinstance(data, dict) else None
            text = "".join(b.get("text", "") for b in blocks if isinstance(b, dict)) if isinstance(blocks, list) else ""
            usage = data.get("usage", {}) if isinstance(data, dict) else {}
            tin, tout = int(usage.get("input_tokens", 0) or 0), int(usage.get("output_tokens", 0) or 0)
            pin, pout = self.prices[req.model]
            status = "refused" if data.get("stop_reason") == "refusal" else "ok"
            return LLMResponse(text=text, model=str(data.get("model", req.model)), tokens_in=tin, tokens_out=tout,
                               usd=(tin * pin + tout * pout) / 1_000_000, latency_ms=int((time.time() - started) * 1000),
                               status=status, prompt_sha=req.sha())
        raise ProviderError(f"provider call failed: {last}")


# ---- OpenAI-compatible endpoints: Ollama, LM Studio, llama.cpp, vLLM, Qwen (DashScope compatible mode), DeepSeek, ... ----
import ipaddress as _ip
import re as _re

_THINK = _re.compile(r"<think>[\s\S]*?</think>", _re.I)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def check_endpoint(base_url: str, allow_hosts=()) -> str:
    """Where a model call may go. Returns 'local' or 'remote'; raises ProviderError otherwise.

      * localhost over http: always fine (the data never leaves the machine);
      * any other host must be named in `allow_hosts` by the operator, and must use https, except a private-network
        address (another machine on your LAN running Ollama), which may use http because it stays inside the network;
      * the allow-list is the "provider and region" rule from the plan: nothing is contacted by default."""
    u = urllib.parse.urlparse(base_url)
    host = (u.hostname or "").lower()
    if u.scheme not in ("http", "https") or not host or u.username or u.password:
        raise ProviderError("endpoint must be http(s)://host[:port] with no credentials in the URL")
    if host in _LOCAL_HOSTS:
        return "local"
    if host not in {h.lower() for h in allow_hosts}:
        raise ProviderError(f"host {host!r} is not on the allow-list; pass it explicitly with --allow-host")
    try:
        addr = _ip.ip_address(host)
        private = any(addr in _ip.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
    except ValueError:
        private = False
    if u.scheme != "https" and not private:
        raise ProviderError("a non-local host must use https")
    return "lan" if private else "remote"


class OpenAICompatProvider(Provider):
    """Chat Completions over urllib for anything that speaks the OpenAI-compatible protocol.

    Local servers need no key and no price (cost is recorded as 0, so only the call and size budgets bind).
    Remote hosts need an allow-listed host, https, an environment-variable key and an explicit price table."""
    name = "openai-compat"

    def __init__(self, model: str, base_url: str, allow_hosts=(), key_env: str | None = None, price: tuple | None = None,
                 timeout: float | None = None, retries: int = 1, json_mode: bool = False, label: str = ""):
        self.kind = check_endpoint(base_url, allow_hosts)
        if self.kind == "remote" and price is None:
            raise ProviderError("a remote endpoint needs --price-in and --price-out (even if they are 0): no cost guessing")
        self.model_id, self.base_url, self.key_env = model, base_url.rstrip("/"), key_env
        self.price = price or (0.0, 0.0)
        self.timeout = timeout if timeout is not None else (180.0 if self.kind == "local" else 60.0)   # CPU inference is slow
        self.retries, self.json_mode = retries, json_mode
        self.host = urllib.parse.urlparse(base_url).hostname
        self.name = label or "openai-compat"

    def estimate_usd(self, req):
        return (len(req.system + req.user) / 3.0 * self.price[0] + req.max_tokens * self.price[1]) / 1_000_000

    def complete(self, req):
        payload = {"model": req.model, "temperature": req.temperature, "max_tokens": req.max_tokens, "stream": False,
                   "messages": [{"role": "system", "content": req.system}, {"role": "user", "content": req.user}]}
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = {"content-type": "application/json"}
        if self.key_env:
            key = os.environ.get(self.key_env)
            if not key:
                raise ProviderError(f"environment variable {self.key_env} is not set")
            headers["authorization"] = "Bearer " + key
        body = json.dumps(payload).encode("utf-8")
        last = "unknown error"
        for attempt in range(self.retries + 1):
            started = time.time()
            try:
                r = urllib.request.Request(self.base_url + "/chat/completions", data=body, headers=headers, method="POST")
                with urllib.request.urlopen(r, timeout=self.timeout) as resp:      # noqa: S310 (host checked in check_endpoint)
                    data = json.loads(resp.read(4_000_000).decode("utf-8"))
            except urllib.error.HTTPError as exc:
                last = f"HTTP {exc.code}"
                exc.close()
                if exc.code in (429, 500, 502, 503) and attempt < self.retries:
                    time.sleep(min(2 ** attempt, 4))
                    continue
                raise ProviderError(f"provider returned {last}") from None
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                last = type(exc).__name__
                if attempt < self.retries:
                    time.sleep(min(2 ** attempt, 4))
                    continue
                raise ProviderError(f"provider call failed: {last}") from None
            choices = data.get("choices") if isinstance(data, dict) else None
            ch = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
            msg = ch.get("message") if isinstance(ch.get("message"), dict) else {}
            text = msg.get("content") if isinstance(msg.get("content"), str) else ""
            text = _THINK.sub("", text)                    # reasoning models (Qwen3, DeepSeek-R1) put their thinking in the text
            if "<think>" in text.lower():                  # an unclosed thinking block: nothing usable follows
                text = ""
            usage = data.get("usage", {}) if isinstance(data, dict) else {}
            tin, tout = int(usage.get("prompt_tokens", 0) or 0), int(usage.get("completion_tokens", 0) or 0)
            status = "refused" if ch.get("finish_reason") == "content_filter" else "ok"
            return LLMResponse(text=text.strip(), model=str(data.get("model", req.model)), tokens_in=tin, tokens_out=tout,
                               usd=(tin * self.price[0] + tout * self.price[1]) / 1_000_000,
                               latency_ms=int((time.time() - started) * 1000), status=status, prompt_sha=req.sha())
        raise ProviderError(f"provider call failed: {last}")
