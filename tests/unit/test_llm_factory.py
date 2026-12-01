"""Provider selection, Bedrock retry classification and cache-point dialect.

No network and no model call (Hard Rule #2): constructing
``ChatBedrockConverse`` with an injected client makes no request.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from cloudops_orchestrator.config import LLMConfig
from cloudops_orchestrator.llm import factory


def _config(provider: str) -> LLMConfig:
    return LLMConfig(
        provider=provider,  # type: ignore[arg-type]
        triage_model="in.anthropic.claude-haiku-4-5-20251001-v1:0",
        reasoning_model="in.anthropic.claude-sonnet-5",
    )


def _client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "Converse")


@pytest.mark.parametrize(
    ("code", "retryable"),
    [
        ("ThrottlingException", True),
        ("ServiceUnavailableException", True),
        ("ModelTimeoutException", True),
        ("AccessDeniedException", False),
        ("ValidationException", False),
    ],
)
def test_bedrock_error_codes_are_classified(code: str, retryable: bool) -> None:
    assert factory._is_retryable(_client_error(code)) is retryable


def test_bedrock_provider_builds_converse_model_without_api_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = MagicMock()
    monkeypatch.setattr(factory, "get_bedrock_runtime_client", lambda **_: client)
    cfg = _config("bedrock")

    triage = factory.get_triage_model(cfg, region_name="ap-south-1")
    reasoning = factory.get_reasoning_model(cfg, region_name="ap-south-1")

    assert type(triage).__name__ == "ChatBedrockConverse"
    assert triage.model_id == "in.anthropic.claude-haiku-4-5-20251001-v1:0"  # type: ignore[union-attr]
    assert reasoning.model_id == "in.anthropic.claude-sonnet-5"  # type: ignore[union-attr]
    assert triage.temperature is None  # type: ignore[union-attr]  # never set: models reject it


def test_anthropic_provider_still_builds_chat_anthropic() -> None:
    model = factory.get_triage_model(_config("anthropic"), api_key="sk-ant-test")  # gitleaks:allow
    assert type(model).__name__ == "ChatAnthropic"


def test_api_key_is_only_fetched_for_anthropic() -> None:
    ssm: Any = MagicMock()
    ssm.get_parameter.return_value = {"Parameter": {"Value": "k"}}

    assert factory.load_llm_api_key(_config("bedrock"), ssm, parameter_prefix="/p") is None
    ssm.get_parameter.assert_not_called()

    assert factory.load_llm_api_key(_config("anthropic"), ssm, parameter_prefix="/p") == "k"
    assert ssm.get_parameter.call_args.kwargs["Name"] == "/p/anthropic_api_key"


def test_system_message_uses_each_providers_cache_dialect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(factory, "get_bedrock_runtime_client", lambda **_: MagicMock())
    bedrock = factory.get_triage_model(_config("bedrock"), region_name="ap-south-1")
    anthropic_model = factory.get_triage_model(_config("anthropic"), api_key="k")  # gitleaks:allow

    assert factory.build_system_message(bedrock, "SYS").content == [
        {"type": "text", "text": "SYS"},
        {"cachePoint": {"type": "default"}},
    ]
    assert factory.build_system_message(anthropic_model, "SYS").content == [
        {"type": "text", "text": "SYS", "cache_control": {"type": "ephemeral"}}
    ]
