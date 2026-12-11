"""Resolve public destinations, then pin the connection IP while retaining TLS SNI."""

import ipaddress
import socket

import httpx

from .errors import ConfigError


class PublicTransport(httpx.BaseTransport):
    def __init__(self, inner=None, resolver=socket.getaddrinfo):
        self.inner = inner or httpx.HTTPTransport(retries=0)
        self.resolver = resolver

    def handle_request(self, request):
        if request.url.scheme != "https" or request.url.port not in (None, 443):
            raise ConfigError("upstream_requires_https_443")
        host = request.url.host
        try:
            addresses = list(
                dict.fromkeys(row[4][0] for row in self.resolver(host, 443, type=socket.SOCK_STREAM))
            )
            if not addresses or any(not ipaddress.ip_address(ip).is_global for ip in addresses):
                raise ConfigError("upstream_destination_not_public")
        except (OSError, ValueError):
            raise ConfigError("upstream_dns_failed") from None
        # No second hostname resolution at connect time (DNS rebinding protection).
        last_error = None
        for address in addresses:
            extensions = dict(request.extensions)
            extensions["sni_hostname"] = host
            pinned = httpx.Request(
                request.method,
                request.url.copy_with(host=address),
                headers=request.headers,
                stream=request.stream,
                extensions=extensions,
            )
            try:
                return self.inner.handle_request(pinned)
            except (httpx.ConnectError, httpx.ConnectTimeout) as error:
                last_error = error
        if last_error is not None:
            raise last_error
        raise ConfigError("upstream_connect_failed")

    def close(self):
        self.inner.close()
