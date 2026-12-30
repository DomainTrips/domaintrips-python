from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

DEFAULT_BASE_URL = "https://api.domaintrips.com/v1"
_VERSION = "0.1.0"
_TOOL = re.compile(r"^[a-z0-9-]{1,80}$")
_MAX_RESPONSE = 32 << 20


class DomainTripsError(Exception):
    """Raised when the API answers with a status other than 200. Failed calls are not charged."""

    def __init__(
        self,
        message: str,
        *,
        status: int = 0,
        code: Optional[str] = None,
        request_id: Optional[str] = None,
        retry_after: Optional[int] = None,
        body: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code
        self.request_id = request_id
        self.retry_after = retry_after
        self.body = body

    def __str__(self) -> str:
        parts = [self.message]
        if self.code:
            parts.append(f"code={self.code}")
        if self.status:
            parts.append(f"HTTP {self.status}")
        return " ".join(parts)


@dataclass
class Result:
    """A successful tool call."""

    data: Any
    cached: bool = False
    credits: Optional[dict] = None
    request_id: Optional[str] = None
    raw: dict = field(default_factory=dict, repr=False)


class DomainTrips:
    """Client for the DomainTrips API. Safe to share between threads.

    The API key is read from ``api_key`` or the ``DOMAINTRIPS_API_KEY`` environment variable.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 120.0,
        user_agent: Optional[str] = None,
    ) -> None:
        key = (api_key or os.environ.get("DOMAINTRIPS_API_KEY") or "").strip()
        if not key:
            raise DomainTripsError(
                "An API key is required. Create one at https://domaintrips.com/api-keys"
            )
        self._key = key
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        ua = f"domaintrips-python/{_VERSION}"
        self._ua = f"{user_agent.strip()} {ua}" if user_agent and user_agent.strip() else ua

    def call(self, tool: str, input: Optional[Mapping[str, Any]] = None) -> Result:
        """Run any DomainTrips tool by name, for example ``"whois-lookup"``.

        ``input`` is the same JSON body as the REST API. Tools and inputs are listed at
        https://domaintrips.com/docs.
        """
        tool = (tool or "").strip()
        if not _TOOL.match(tool):
            raise ValueError(f"invalid tool name: {tool!r}")
        body = json.dumps(dict(input or {})).encode("utf-8")
        req = urllib.request.Request(
            f"{self._base}/tools/{tool}",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-API-Key": self._key,
                "User-Agent": self._ua,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read(_MAX_RESPONSE)
        except urllib.error.HTTPError as err:
            raise _error(err) from None
        except urllib.error.URLError as err:
            raise DomainTripsError(f"Could not reach the DomainTrips API: {err.reason}") from None

        try:
            payload = json.loads(raw)
        except ValueError:
            raise DomainTripsError("The API returned a response that is not JSON.") from None
        return Result(
            data=payload.get("data"),
            cached=bool(payload.get("cached")),
            credits=payload.get("credits"),
            request_id=payload.get("request_id"),
            raw=payload,
        )

    def whois_lookup(self, domain: str) -> Result:
        """Registration record: registrar, key dates, status codes, nameservers and DNSSEC."""
        return self.call("whois-lookup", {"domain": domain})

    def dns_lookup(self, domain: str, type: Optional[str] = None) -> Result:
        """DNS records for a host. ``type`` is optional, for example ``"MX"``."""
        body = {"domain": domain}
        if type:
            body["type"] = type
        return self.call("dns-lookup", body)

    def ssl_checker(self, host: str) -> Result:
        """TLS audit of a server, graded A+ to F."""
        return self.call("ssl-checker", {"host": host})

    def ip_lookup(self, query: str) -> Result:
        """Location, network owner, ASN and reverse DNS for an IP, domain or ASN."""
        return self.call("ip-lookup", {"query": query})


def _error(err: urllib.error.HTTPError) -> DomainTripsError:
    text = ""
    try:
        text = err.read(_MAX_RESPONSE).decode("utf-8", "replace")
    except Exception:
        pass
    message, code, request_id = f"Request failed (HTTP {err.code}).", None, None
    try:
        head = json.loads(text)
        message = head.get("error") or message
        code = head.get("code")
        request_id = head.get("request_id")
    except ValueError:
        pass
    retry = err.headers.get("Retry-After") if err.headers else None
    return DomainTripsError(
        message,
        status=err.code,
        code=code,
        request_id=request_id,
        retry_after=int(retry) if retry and retry.isdigit() else None,
        body=text or None,
    )
