"""Chat model factory (Anthropic API or Amazon Bedrock): rate-limited,
tenacity-retried, cache-aware.

``llm.provider`` selects the backend. ``bedrock`` uses
``langchain-aws==1.8.0``'s ``ChatBedrockConverse`` over the shared
``bedrock-runtime`` client from ``aws/clients.py`` -- authentication is the
Lambda's IAM role, so there is no API key to store, rotate or have revoked.
Verified against the installed wheel (not a live call -- Hard Rule #2):
``ChatBedrockConverse`` accepts ``model``, ``client``, ``max_tokens`` and
``rate_limiter``; it silently *drops* Anthropic-style ``cache_control``
blocks, so prompt caching needs an explicit ``cachePoint`` block (see
``build_system_message``); throttling surfaces as botocore ``ClientError``
codes, not ``anthropic`` exceptions.

Verified against the installed ``langchain-anthropic==1.7.4`` /
``anthropic==1.8.0`` wheels (not a live API call — Hard Rule #2):
``ChatAnthropic`` fields are ``model`` (alias of ``model_name``),
``max_tokens``, ``max_retries``, and ``timeout`` (alias of
``default_request_timeout``); retryable errors are
``anthropic.RateLimitError`` (429), ``anthropic.InternalServerError``
(5xx), and ``anthropic.APIStatusError`` with ``status_code == 529``
(overloaded). ``max_retries=0`` on the model itself because retries are
handled here via ``tenacity`` instead, so we can honor a `Retry-After`
header and apply jitor deterministically. **``temperature`` is deliberately
never set** — confirmed via a live call (not guessed) that both
``claude-haiku-4-5``/``claude-sonnet-5`` reject it outright with `400:
temperature is deprecated for this model`; see
README.md (Troubleshooting) for what still needs a live check.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any, TypeVar

import anthropic
from botocore.exceptions import ClientError
from tenacity import (
    RetryCallState,
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_random_exponential,
)

from cloudops_orchestrator.aws.clients import get_bedrock_runtime_client
from cloudops_orchestrator.config import LLMConfig

if TYPE_CHECKING:
    from langchain_anthropic import ChatAnthropic
    from langchain_aws import ChatBedrockConverse

TRIAGE_MAX_TOKENS = 1500
REASONING_MAX_TOKENS = 4000
REQUEST_TIMEOUT_SECONDS = 60
MAX_RETRY_ATTEMPTS = 4

T = TypeVar("T")


_BEDROCK_RETRYABLE_CODES = frozenset(
    {
        "ThrottlingException",
        "ServiceUnavailableException",
        "ModelTimeoutException",
        "InternalServerException",
        "ModelNotReadyException",
    }
)


def _is_retryable(exc: BaseException) -> bool:
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code") in _BEDROCK_RETRYABLE_CODES
    if isinstance(exc, anthropic.RateLimitError | anthropic.InternalServerError):
        return True
    return isinstance(exc, anthropic.APIStatusError) and exc.status_code == 529


def _retry_after_seconds(exc: BaseException) -> float | None:
    if not isinstance(exc, anthropic.APIStatusError):
        return None
    response = getattr(exc, "response", None)
    header = response.headers.get("retry-after") if response is not None else None
    if header is None:
        return None
    try:
        return float(header)
    except ValueError:
        return None


def _wait_strategy(retry_state: RetryCallState) -> float:
    exc = retry_state.outcome.exception() if retry_state.outcome else None
    if exc is not None:
        retry_after = _retry_after_seconds(exc)
        if retry_after is not None:
            return retry_after
    return wait_random_exponential(multiplier=1, max=30)(retry_state)


def invoke_with_retry(runnable: Any, input_: Any) -> Any:
    """Invoke a LangChain runnable, retrying on rate-limit/5xx/overloaded errors."""

    @retry(
        retry=retry_if_exception(_is_retryable),
        stop=stop_after_attempt(MAX_RETRY_ATTEMPTS),
        wait=_wait_strategy,
        reraise=True,
    )
    def _call() -> Any:
        return runnable.invoke(input_)

    return _call()


def get_rate_limiter(config: LLMConfig) -> Any:
    from langchain_core.rate_limiters import InMemoryRateLimiter

    return InMemoryRateLimiter(
        requests_per_second=config.requests_per_minute / 60.0,
        max_bucket_size=max(config.max_concurrency, 1),
    )


def get_concurrency_semaphore(config: LLMConfig) -> asyncio.Semaphore:
    return asyncio.Semaphore(config.max_concurrency)


def load_llm_api_key(llm: LLMConfig, ssm: Any, *, parameter_prefix: str) -> str | None:
    """Fetch the Anthropic API key from SSM -- only when that provider is in use.

    Bedrock authenticates through the Lambda's IAM role, so it needs (and
    reads) no secret.
    """
    if llm.provider != "anthropic":
        return None
    value: str = ssm.get_parameter(
        Name=f"{parameter_prefix}/anthropic_api_key",
        WithDecryption=True,  # gitleaks:allow
    )["Parameter"]["Value"]
    return value


def build_system_message(model: Any, text: str) -> Any:
    """System message with a prompt-cache breakpoint in the model's own dialect."""
    from langchain_core.messages import SystemMessage

    if type(model).__name__ == "ChatBedrockConverse":
        return SystemMessage(
            content=[{"type": "text", "text": text}, {"cachePoint": {"type": "default"}}]
        )
    return SystemMessage(
        content=[{"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}]
    )


def _bedrock_model(
    config: LLMConfig, model_id: str, max_tokens: int, region_name: str | None
) -> ChatBedrockConverse:
    from langchain_aws import ChatBedrockConverse

    # `temperature` is deliberately not set (see module docstring). The client
    # comes from aws/clients.py (adaptive retries); tenacity adds the
    # Retry-After-agnostic backoff on top for throttling.
    return ChatBedrockConverse(
        model=model_id,
        client=get_bedrock_runtime_client(region_name=region_name),
        region_name=region_name,
        max_tokens=max_tokens,
        rate_limiter=get_rate_limiter(config),
    )


def get_triage_model(
    config: LLMConfig, *, api_key: str | None = None, region_name: str | None = None
) -> ChatAnthropic | ChatBedrockConverse:
    if config.provider == "bedrock":
        return _bedrock_model(config, config.triage_model, TRIAGE_MAX_TOKENS, region_name)

    from langchain_anthropic import ChatAnthropic

    # `model`/`max_tokens` are accepted at runtime (verified against the
    # installed 1.7.4 wheel), but mypy checks pydantic constructors by alias
    # only without the pydantic mypy plugin, hence the ignores. `api_key`
    # must be passed explicitly: nothing sets ANTHROPIC_API_KEY as an env var
    # (README.md Troubleshooting) -- see `load_llm_api_key`.
    return ChatAnthropic(  # type: ignore[call-arg]
        model=config.triage_model,
        api_key=api_key,  # type: ignore[arg-type]
        max_tokens=TRIAGE_MAX_TOKENS,
        timeout=REQUEST_TIMEOUT_SECONDS,
        max_retries=0,
        rate_limiter=get_rate_limiter(config),
    )


def get_reasoning_model(
    config: LLMConfig, *, api_key: str | None = None, region_name: str | None = None
) -> ChatAnthropic | ChatBedrockConverse:
    if config.provider == "bedrock":
        return _bedrock_model(config, config.reasoning_model, REASONING_MAX_TOKENS, region_name)

    from langchain_anthropic import ChatAnthropic

    return ChatAnthropic(  # type: ignore[call-arg]
        model=config.reasoning_model,
        api_key=api_key,  # type: ignore[arg-type]
        max_tokens=REASONING_MAX_TOKENS,
        timeout=REQUEST_TIMEOUT_SECONDS,
        max_retries=0,
        rate_limiter=get_rate_limiter(config),
    )


__all__ = [
    "MAX_RETRY_ATTEMPTS",
    "REASONING_MAX_TOKENS",
    "REQUEST_TIMEOUT_SECONDS",
    "TRIAGE_MAX_TOKENS",
    "build_system_message",
    "get_concurrency_semaphore",
    "get_rate_limiter",
    "get_reasoning_model",
    "get_triage_model",
    "invoke_with_retry",
    "load_llm_api_key",
]
