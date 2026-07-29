from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator

import requests

# NOTE: Falcon Discover's "combined applications" response schema below reflects
# CrowdStrike's public API documentation at the time of writing. Field names on
# this endpoint have changed across API versions in the past, so before relying
# on this in production, run one manual request against your tenant and confirm
# the resource keys still match _parse_application() below.
APPLICATIONS_PATH = "/discover/combined/applications/v1"
TOKEN_PATH = "/oauth2/token"
PAGE_LIMIT = 200


@dataclass
class InstalledApplication:
    host_id: str
    hostname: str
    name: str
    version: str
    vendor: str


class CrowdStrikeClient:
    def __init__(self, base_url: str, client_id: str, client_secret: str):
        self.base_url = base_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self._token: str | None = None
        self._session = requests.Session()

    def _authenticate(self) -> str:
        resp = self._session.post(
            f"{self.base_url}{TOKEN_PATH}",
            data={"client_id": self.client_id, "client_secret": self.client_secret},
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    def _headers(self) -> dict:
        if self._token is None:
            self._token = self._authenticate()
        return {"Authorization": f"Bearer {self._token}"}

    def list_installed_applications(
        self, fql_filter: str = ""
    ) -> Iterator[InstalledApplication]:
        after = None
        while True:
            params = {"limit": PAGE_LIMIT}
            if fql_filter:
                params["filter"] = fql_filter
            if after:
                params["after"] = after

            resp = self._session.get(
                f"{self.base_url}{APPLICATIONS_PATH}",
                headers=self._headers(),
                params=params,
                timeout=30,
            )
            resp.raise_for_status()
            body = resp.json()

            for resource in body.get("resources", []):
                app = _parse_application(resource)
                if app is not None:
                    yield app

            after = body.get("meta", {}).get("pagination", {}).get("after")
            if not after:
                break


def _parse_application(resource: dict) -> InstalledApplication | None:
    name = resource.get("name")
    if not name:
        return None
    host_ids = resource.get("host_ids") or [resource.get("host_id", "")]
    host_id = host_ids[0] if host_ids else ""
    return InstalledApplication(
        host_id=host_id,
        hostname=resource.get("hostname", ""),
        name=name,
        version=resource.get("version", ""),
        vendor=resource.get("vendor", ""),
    )
