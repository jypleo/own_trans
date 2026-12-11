"""Provider adapter. Password/auth stay in memory; subscription uses a separate client."""

import json
import ssl
import time
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

import httpx

from .errors import ConfigError
from .provider_nodes import ConversionError, build_complete
from .transport import PublicTransport
from .yaml_io import MAX_BYTES, load_yaml

STAGES = {"login", "subscription_info", "node_list", "subscription_download"}


def network_error_code(error):
    # Inspect exception types only; messages can contain credentials or URLs.
    seen = set()
    current = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return "upstream_tls_certificate_error"
        if isinstance(current, ssl.SSLError):
            return "upstream_tls_error"
        current = current.__cause__ or current.__context__
    for kind, code in (
        (httpx.ConnectTimeout, "upstream_connect_timeout"),
        (httpx.ReadTimeout, "upstream_read_timeout"),
        (httpx.WriteTimeout, "upstream_write_timeout"),
        (httpx.PoolTimeout, "upstream_pool_timeout"),
        (httpx.ConnectError, "upstream_connect_failed"),
        (httpx.ReadError, "upstream_read_failed"),
        (httpx.WriteError, "upstream_write_failed"),
        (httpx.ProtocolError, "upstream_protocol_error"),
    ):
        if isinstance(error, kind):
            return code
    return "upstream_network_or_tls_error"


def safe_subscription_url(value, settings):
    if (
        not isinstance(value, str)
        or not value.strip()
        or any(ord(c) < 33 or ord(c) == 127 for c in value)
        or "\\" in value
    ):
        raise ConfigError("invalid_subscription_url")
    try:
        u = urlsplit(urljoin(settings.api_base + "/", value))
        if (
            u.username is not None
            or u.password is not None
            or u.fragment
            or u.scheme not in ("https", "http")
        ):
            raise ValueError
        # Same-host HTTPS upgrade only, with no plaintext request ever sent.
        if u.port not in (None, 443 if u.scheme == "https" else 80):
            raise ValueError
        host = (u.hostname or "").encode("idna").decode("ascii").lower()
        if host not in settings.allowed_hosts:
            raise ConfigError("subscription_host_not_allowlisted")
        if not host or ":" in host:
            raise ValueError
        return urlunsplit(
            (
                "https",
                host,
                quote(u.path, safe="/%:@!$&'()*+,;=-._~"),
                quote(u.query, safe="%/?@:!$&'()*+,;=-._~"),
                "",
            )
        )
    except (ValueError, UnicodeError):
        raise ConfigError("invalid_subscription_url") from None


class Provider:
    def __init__(self, settings, transport=None):
        self.settings = settings
        self.transport = transport

    def client(self):
        return httpx.Client(
            transport=self.transport or PublicTransport(),
            timeout=self.settings.timeout_seconds,
            follow_redirects=False,
            trust_env=False,
        )

    def read(self, client, method, url, *, auth=None, body=None, subscription=False, stage=None):
        headers = {
            "User-Agent": "Clash.Meta" if subscription else self.settings.user_agent,
            "Accept": "application/yaml, text/plain" if subscription else "application/json",
        }
        if auth is not None:
            if (
                subscription
                or not isinstance(auth, str)
                or not auth
                or len(auth) > 16384
                or any(not 32 <= ord(c) < 127 for c in auth)
            ):
                raise ConfigError("invalid_upstream_authorization")
            headers["Authorization"] = auth
        deadline = time.monotonic() + self.settings.timeout_seconds
        try:
            with client.stream(method, url, headers=headers, json=body) as response:
                if not 200 <= response.status_code < 300:
                    # Do not echo response body, URL, headers, or exception text.
                    if response.status_code == 403:
                        raise ConfigError("upstream_http_403_check_provider_access")
                    raise ConfigError(f"upstream_http_{response.status_code}")
                raw = bytearray()
                limit = MAX_BYTES if subscription else 4 * 1024 * 1024
                for chunk in response.iter_bytes(chunk_size=65536):
                    if time.monotonic() > deadline:
                        raise ConfigError("upstream_total_timeout")
                    raw.extend(chunk)
                    if len(raw) > limit:
                        raise ConfigError("upstream_response_too_large")
                return bytes(raw)
        except (httpx.HTTPError, ValueError, UnicodeError) as error:
            code = network_error_code(error)
            suffix = f"_stage_{stage}" if stage in STAGES else ""
            raise ConfigError(code + suffix) from None
        except ConfigError as error:
            suffix = f"_stage_{stage}" if stage in STAGES else ""
            raise ConfigError(str(error) + suffix) from None

    def json(self, client, method, url, **kwargs):
        try:
            data = json.loads(self.read(client, method, url, **kwargs))
        except (ValueError, RecursionError):
            raise ConfigError("upstream_invalid_json") from None
        if not isinstance(data, dict) or data.get("success") is False or data.get("status") is False:
            raise ConfigError("upstream_rejected_request")
        return data.get("data")

    def fetch(self):
        s = self.settings
        with self.client() as api:
            login = self.json(
                api,
                "POST",
                s.api_base + "/api/v1/passport/auth/login",
                body={"email": s.email, "password": s.password},
                stage="login",
            )
            if not isinstance(login, dict) or not isinstance(login.get("auth_data"), str):
                raise ConfigError("login_missing_authorization")
            auth = login["auth_data"]
            sub = self.json(
                api, "GET", s.api_base + "/api/v1/user/getSubscribe", auth=auth, stage="subscription_info"
            )
            nodes = self.json(
                api, "GET", s.api_base + "/api/v1/user/server/fetch", auth=auth, stage="node_list"
            )
        if not isinstance(sub, dict) or not isinstance(nodes, list) or not nodes:
            raise ConfigError("upstream_account_or_nodes_invalid")
        url = safe_subscription_url(sub.get("subscribe_url"), s)
        # Separate cookie jar and no authorization, even for a same-host subscription.
        with self.client() as download:
            raw = self.read(download, "GET", url, subscription=True, stage="subscription_download")
        official = load_yaml(raw)
        try:
            full, _ = build_complete(
                {"format": "provider-account-nodes-v1", "account": {"uuid": sub.get("uuid")}, "nodes": nodes},
                official,
            )
        except ConversionError:
            raise ConfigError("provider_node_conversion_failed_check_protocol_and_account") from None
        return full
