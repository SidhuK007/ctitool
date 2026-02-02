from __future__ import annotations

import time
from typing import Any, Dict, Optional

import requests


class HttpClient:
    def __init__(self, timeout_s: int, max_attempts: int, backoff_s: float):
        self.timeout_s = timeout_s
        self.max_attempts = max_attempts
        self.backoff_s = backoff_s
        self.session = requests.Session()

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        auth: Any = None,
    ) -> requests.Response:
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.max_attempts + 1):
            try:
                resp = self.session.request(
                    method=method,
                    url=url,
                    headers=headers,
                    params=params,
                    json=json_body,
                    timeout=self.timeout_s,
                    auth=auth,
                )
                if resp.status_code in (429, 500, 502, 503, 504):
                    time.sleep(self.backoff_s * attempt)
                    continue
                return resp
            except requests.RequestException as e:
                last_exc = e
                time.sleep(self.backoff_s * attempt)
        if last_exc:
            raise last_exc
        raise RuntimeError("HTTP request failed")
