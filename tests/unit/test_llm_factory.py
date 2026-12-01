"""Provider selection and the Bedrock transport, with HTTP mocked.

No network and no real model (Hard Rule #2). ``anthropic`` 1.8 sends requests
through its own ``httpx2`` stack, which ``respx`` does not patch, so the mock
is an ``httpx2.MockTransport`` injected into the client: a request can never
leave the process. The canned Messages-API response exercises URL, SigV4 auth,
body construction and structured-output parsing end to end.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock

import anthropic
import httpx2  # the anthropic SDK's own HTTP stack (respx cannot intercept it)
import pytest
from pydantic import BaseModel

from cloudops_orchestrator.config import LLMConfig
from cloudops_orchestrator.llm import factory
from cloudops_orchestrator.llm.structured import call_structured

PROFILE = "in.anthropic.claude-haiku-4-5-20251001-v1:0"
URL = f"https://bedrock-runtime.ap-south-1.amazonaws.com/model/{PROFILE}/invoke"


class Verdict(BaseModel):
    severity: str


def _config(provider: str) -> LLMConfig:
    return LLMConfig(
        provider=provider,  # type: ignore[arg-type]
        triage_model=PROFILE,
        reasoning_model="in.anthropic.claude-sonnet-5",
    )


@pytest.fixture(autouse=True)
def _fake_aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")  # gitleaks:allow
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret-example")  # gitleaks:allow
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)


def test_bedrock_call_is_sigv4_signed_and_parses_structured_output() -> None:
    model = factory.get_triage_model(_config("bedrock"), region_name="ap-south-1")
    response = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": PROFILE,
        "stop_reason": "tool_use",
        "content": [
            {"type": "tool_use", "id": "t1", "name": "Verdict", "input": {"severity": "high"}}
        ],
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, json=response)

    # cached_property stores into __dict__, so this replaces the lazily-built client.
    model.__dict__["_client"] = anthropic.AnthropicBedrock(
        aws_region="ap-south-1",
        max_retries=0,
        http_client=httpx2.Client(transport=httpx2.MockTransport(handler)),
    )
    result = call_structured(
        model,
        schema=Verdict,
        system_prompt="You triage findings.",
        user_prompt="<untrusted_data>x</untrusted_data>",
        node="triage",
        group_id="g1",
        model_name=PROFILE,
    )

    assert result == Verdict(severity="high")
    assert len(seen) == 1
    request = seen[0]
    assert str(request.url) == URL
    assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "x-api-key" not in request.headers
    body: dict[str, Any] = json.loads(request.content)
    assert body["anthropic_version"] == "bedrock-2023-05-31"
    assert "model" not in body  # Bedrock takes the model from the URL
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}


def test_anthropic_provider_still_uses_the_direct_api() -> None:
    model = factory.get_triage_model(_config("anthropic"), api_key="sk-ant-test")  # gitleaks:allow
    assert type(model).__name__ == "ChatAnthropic"
    assert type(model._client).__name__ == "Anthropic"


def test_api_key_is_only_fetched_for_anthropic() -> None:
    ssm: Any = MagicMock()
    ssm.get_parameter.return_value = {"Parameter": {"Value": "k"}}

    assert factory.load_llm_api_key(_config("bedrock"), ssm, parameter_prefix="/p") is None
    ssm.get_parameter.assert_not_called()

    assert factory.load_llm_api_key(_config("anthropic"), ssm, parameter_prefix="/p") == "k"
    assert ssm.get_parameter.call_args.kwargs["Name"] == "/p/anthropic_api_key"
