"""Model provider abstraction starting with Gemini REST API.

Security invariants:
- API keys are read strictly from server environment settings and NEVER exposed.
- Untrusted repository/scanner content is wrapped in explicit data delimiters
  to mitigate prompt injection attacks.
- Validates every model output strictly against a Pydantic schema; malformed JSON
  or schema violations raise `ModelProviderError`.
"""

from __future__ import annotations

import json
import random
import secrets
import time
from dataclasses import dataclass
from typing import Protocol, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from backend.app.common.settings import Settings, get_settings

T = TypeVar("T", bound=BaseModel)


class ModelProviderError(RuntimeError):
    """Raised on provider configuration, network, timeout, or schema validation failure."""


@dataclass(frozen=True)
class ModelUsage:
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


def untrusted_data_block(label: str, content: str, *, max_chars: int = 12000) -> str:
    """Wrap untrusted code/scanner/HTTP output with a per-call random boundary nonce."""
    nonce = secrets.token_hex(8)
    tag = f"UNTRUSTED_DATA_{nonce}"
    bounded = content[:max_chars].replace("</UNTRUSTED_DATA", "&lt;/UNTRUSTED_DATA")
    bounded = bounded.replace(tag, "[REDACTED_BOUNDARY]")
    return f'<{tag} label="{label}">\n{bounded}\n</{tag}>'


class ModelProvider(Protocol):
    """Abstract interface for structured JSON generation."""

    provider_name: str
    model_name: str

    def generate_structured(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
    ) -> tuple[T, ModelUsage]: ...


class GeminiModelProvider:
    """Gemini API structured JSON provider with timeout, retries, and usage tracking."""

    provider_name = "gemini"

    def __init__(
        self,
        settings: Settings,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._settings = settings
        self.model_name = settings.gemini_model
        self._base_url = settings.gemini_api_base_url.rstrip("/")
        self._timeout = settings.llm_timeout_seconds
        self._max_retries = settings.llm_max_retries
        self._http_client = http_client

    def _api_key(self) -> str:
        key = self._settings.effective_gemini_api_key
        if not key:
            raise ModelProviderError(
                "Gemini API key is not configured (set GEMINI_API_KEY or LLM_API_KEY)."
            )
        return key

    def generate_structured(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
    ) -> tuple[T, ModelUsage]:
        api_key = self._api_key()
        url = f"{self._base_url}/models/{self.model_name}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "temperature": 0.1,
            },
        }
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        }

        last_error: Exception | None = None
        owns_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=self._timeout)
        try:
            for attempt in range(self._max_retries + 1):
                try:
                    response = client.post(url, headers=headers, json=body)
                    if (
                        response.status_code == 429 or response.status_code >= 500
                    ) and attempt < self._max_retries:
                        backoff = 0.2 * (2**attempt) + random.uniform(0.0, 0.1)
                        time.sleep(backoff)
                        continue
                    if response.status_code >= 400:
                        raise ModelProviderError(
                            f"Gemini API returned HTTP {response.status_code}."
                        )
                    raw = response.json()
                    text = self._extract_text(raw)
                    parsed = self._parse_model(text, response_model)
                    usage = self._extract_usage(raw)
                    return parsed, usage
                except httpx.TimeoutException as exc:
                    last_error = exc
                    if attempt < self._max_retries:
                        time.sleep(0.2 * (attempt + 1))
                        continue
                    raise ModelProviderError("Gemini API request timed out.") from exc
                except httpx.HTTPError as exc:
                    last_error = exc
                    if attempt < self._max_retries:
                        time.sleep(0.2 * (attempt + 1))
                        continue
                    raise ModelProviderError(f"Gemini API transport failure: {exc}") from exc
        finally:
            if owns_client:
                client.close()

        raise ModelProviderError(f"Gemini API failed after retries: {last_error}")

    def _extract_text(self, payload: dict[str, object]) -> str:
        try:
            candidates = payload["candidates"]
            if not isinstance(candidates, list) or not candidates:
                raise ValueError("Missing candidates")
            content = candidates[0]["content"]
            parts = content["parts"]
            text = parts[0]["text"]
            if not isinstance(text, str):
                raise ValueError("Response text is not a string")
            return text
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ModelProviderError("Malformed Gemini response envelope.") from exc

    def _parse_model(self, raw_text: str, response_model: type[T]) -> T:
        cleaned = raw_text.strip()
        if cleaned.startswith("```"):
            lines = [line for line in cleaned.splitlines() if not line.strip().startswith("```")]
            cleaned = "\n".join(lines).strip()
        try:
            data = json.loads(cleaned)
            return response_model.model_validate(data)
        except (json.JSONDecodeError, ValidationError) as exc:
            raise ModelProviderError(f"Model output failed schema validation: {exc}") from exc

    def _extract_usage(self, payload: dict[str, object]) -> ModelUsage:
        usage = payload.get("usageMetadata")
        if not isinstance(usage, dict):
            return ModelUsage(provider=self.provider_name, model=self.model_name)
        return ModelUsage(
            provider=self.provider_name,
            model=self.model_name,
            prompt_tokens=int(usage.get("promptTokenCount") or 0),
            completion_tokens=int(usage.get("candidatesTokenCount") or 0),
            total_tokens=int(usage.get("totalTokenCount") or 0),
        )


def get_model_provider() -> ModelProvider:
    """Factory returning the configured model provider (Gemini default)."""
    return GeminiModelProvider(get_settings())
