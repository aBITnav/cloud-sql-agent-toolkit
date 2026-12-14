"""Zero-dependency GCP Metadata Server OIDC ID token provider for Cloud Run & Vertex AI Agent Engine."""

from __future__ import annotations

import time
import urllib.parse
import urllib.request
from typing import Callable

DEFAULT_GCP_METADATA_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
)


def google_oidc_token_provider(
    audience: str,
    *,
    metadata_url: str = DEFAULT_GCP_METADATA_URL,
    cache_ttl_secs: float = 3000.0,
    timeout_secs: float = 5.0,
) -> Callable[[], str]:
    """Return a cached callable fetching Google OIDC ID tokens for ``audience`` from the GCP
    Metadata Server (works automatically on Cloud Run, GKE Workload Identity, Compute Engine, and
    Vertex AI Agent Engine with zero third-party pip packages).
    """
    state: dict[str, object] = {"token": None, "expires_at": 0.0}

    def fetch_token() -> str:
        now = time.monotonic()
        cached = state["token"]
        if isinstance(cached, str) and now < float(state["expires_at"]):  # type: ignore[arg-type]
            return cached

        query = urllib.parse.urlencode({"audience": audience, "format": "full"})
        sep = "&" if "?" in metadata_url else "?"
        url = f"{metadata_url}{sep}{query}"
        req = urllib.request.Request(
            url,
            headers={"Metadata-Flavor": "Google"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            token = resp.read().decode("utf-8").strip()

        state["token"] = token
        state["expires_at"] = now + max(1.0, cache_ttl_secs)
        return token

    return fetch_token
