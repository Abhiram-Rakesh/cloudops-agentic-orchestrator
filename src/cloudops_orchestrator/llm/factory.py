"""Anthropic chat model factory: rate-limited, tenacity-retried, cache-aware.

``llm.provider`` is ``anthropic`` (direct API, key from SSM) or ``bedrock``
(Claude on Amazon Bedrock via ``anthropic.AnthropicBedrock``: IAM-role SigV4
auth, no API key). Both use ``ChatAnthropic``'s request/response handling, so
the retry classes below apply to either.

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
from functools import cache
from typing import TYPE_CHECKING, Any, TypeVar

import anthropic
from tenacity import (
    RetryCallState,
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_random_exponential,
)

from cloudops_orchestrator.config import LLMConfig

if TYPE_CHECKING:
    from langchain_anthropic import ChatAnthropic

TRIAGE_MAX_TOKENS = 1500
REASONING_MAX_TOKENS = 4000
REQUEST_TIMEOUT_SECONDS = 60
MAX_RETRY_ATTEMPTS = 4

T = TypeVar("T")


def _is_retryable(exc: BaseException) -> bool:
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

    Bedrock authenticates through the Lambda's IAM role (SigV4 via the default
    botocore credential chain), so it needs, and reads, no secret.
    """
    if llm.provider != "anthropic":
        return None
    value: str = ssm.get_parameter(
        Name=f"{parameter_prefix}/anthropic_api_key",
        WithDecryption=True,  # gitleaks:allow
    )["Parameter"]["Value"]
    return value


@cache
def _bedrock_chat_class() -> type[ChatAnthropic]:
    """``ChatAnthropic`` whose HTTP client is the SDK's ``AnthropicBedrock``.

    Same Messages API, tool use, ``cache_control`` blocks and ``anthropic.*``
    exceptions as the direct API, so retries, structured output and budget
    accounting are shared. ``_client``/``_async_client`` are overridden (both
    are ``cached_property`` in the pinned ``langchain-anthropic==1.7.4``), and
    ``_llm_type`` is changed because that is the documented switch that makes
    the parent expand ``cache_control`` into block-level breakpoints, the only
    form Bedrock accepts.
    """
    from functools import cached_property

    from langchain_anthropic import ChatAnthropic

    class ChatAnthropicBedrock(ChatAnthropic):
        aws_region: str | None = None

        @property
        def _llm_type(self) -> str:
            return "anthropic-bedrock-chat"

        @cached_property
        def _client(self) -> anthropic.AnthropicBedrock:  # type: ignore[override]
            return anthropic.AnthropicBedrock(
                aws_region=self.aws_region, max_retries=0, timeout=REQUEST_TIMEOUT_SECONDS
            )

        @cached_property
        def _async_client(self) -> anthropic.AsyncAnthropicBedrock:  # type: ignore[override]
            return anthropic.AsyncAnthropicBedrock(
                aws_region=self.aws_region, max_retries=0, timeout=REQUEST_TIMEOUT_SECONDS
            )

    return ChatAnthropicBedrock


def _build_model(
    config: LLMConfig,
    model_id: str,
    max_tokens: int,
    *,
    api_key: str | None,
    region_name: str | None,
) -> ChatAnthropic:
    # `model`/`max_tokens` are accepted at runtime (verified against the
    # installed 1.7.4 wheel), but mypy checks pydantic constructors by alias
    # only without the pydantic mypy plugin, hence the ignores. For the direct
    # API `api_key` must be passed explicitly: nothing sets ANTHROPIC_API_KEY
    # as an env var (README.md Troubleshooting) -- see `load_llm_api_key`.
    if config.provider == "bedrock":
        return _bedrock_chat_class()(  # type: ignore[call-arg]
            model=model_id,
            aws_region=region_name,
            max_tokens=max_tokens,
            timeout=REQUEST_TIMEOUT_SECONDS,
            max_retries=0,
            rate_limiter=get_rate_limiter(config),
        )

    from langchain_anthropic import ChatAnthropic

    return ChatAnthropic(  # type: ignore[call-arg]
        model=model_id,
        api_key=api_key,  # type: ignore[arg-type]
        max_tokens=max_tokens,
        timeout=REQUEST_TIMEOUT_SECONDS,
        max_retries=0,
        rate_limiter=get_rate_limiter(config),
    )


def get_triage_model(
    config: LLMConfig, *, api_key: str | None = None, region_name: str | None = None
) -> ChatAnthropic:
    return _build_model(
        config, config.triage_model, TRIAGE_MAX_TOKENS, api_key=api_key, region_name=region_name
    )


def get_reasoning_model(
    config: LLMConfig, *, api_key: str | None = None, region_name: str | None = None
) -> ChatAnthropic:
    return _build_model(
        config,
        config.reasoning_model,
        REASONING_MAX_TOKENS,
        api_key=api_key,
        region_name=region_name,
    )


__all__ = [
    "MAX_RETRY_ATTEMPTS",
    "REASONING_MAX_TOKENS",
    "REQUEST_TIMEOUT_SECONDS",
    "TRIAGE_MAX_TOKENS",
    "get_concurrency_semaphore",
    "get_rate_limiter",
    "get_reasoning_model",
    "get_triage_model",
    "invoke_with_retry",
    "load_llm_api_key",
]
