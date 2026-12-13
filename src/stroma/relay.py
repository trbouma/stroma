"""Small, operation-scoped relay client for Nostr publish and query."""

from __future__ import annotations

import asyncio
import json
import math
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Iterable

import aiohttp
from yarl import URL

from .errors import (RelayError, RelayRejectedError, RelayAuthenticationError,
                     RelayAuthorizationError)
from .events import Event
from .signing import Signer


@dataclass(frozen=True)
class PublishResult:
    relay: str
    event_id: str
    accepted: bool
    message: str = ""


class RelayClient:
    def __init__(self, url: str, *, timeout: float = 10.0,
                 session_factory: Callable[..., aiohttp.ClientSession] = aiohttp.ClientSession,
                 max_msg_size: int = 4 * 1024 * 1024,
                 signer: Signer | None = None, require_auth: bool = False) -> None:
        """Use a fresh owned session per operation; callers may supply network policy.

        The factory receives ``timeout`` and must return an async context manager.
        This permits DNS/redirect restrictions without reimplementing Nostr frames.
        """
        if not url.startswith(("ws://", "wss://")):
            raise ValueError("Relay URL must use ws:// or wss://")
        self.session_factory = session_factory
        self.max_msg_size = max_msg_size
        self.url = url
        self.timeout = float(timeout)
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError("timeout must be finite and positive")
        self.signer = signer
        self.require_auth = require_auth
        if require_auth and signer is None:
            raise ValueError("require_auth needs a signer")

    async def probe(self) -> bool:
        """Open and close a bounded WebSocket connection."""

        timeout = aiohttp.ClientTimeout(total=self.timeout)
        async with self.session_factory(timeout=timeout) as session:
            async with session.ws_connect(self.url, max_msg_size=self.max_msg_size):
                return True

    async def publish(self, event: Event) -> PublishResult:
        # Capture the signed event once: an AUTH retry never re-signs or changes it.
        return await self._operate(event_data=event.data())

    async def query(self, filters: dict[str, Any] | Iterable[dict[str, Any]]) -> list[Event]:
        request_filters = [filters] if isinstance(filters, dict) else list(filters)
        return await self._operate(filters=request_filters)

    async def query_unverified(self, filters: dict[str, Any], *, limit: int) -> list[dict]:
        """Bounded raw candidates for explicit verification. Never trust returned IDs."""
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("candidate limit must be 1..500")
        return await self._operate(filters=[filters], candidate_limit=limit)

    async def _operate(self, *, event_data=None, filters=None, candidate_limit=None):
        """One connection, at most one AUTH proof and one operation retry.

        Explicit require_auth gates the first operation, including broad queries
        that a relay might otherwise answer with only its public view.
        """
        subscription_id = secrets.token_hex(8)
        operation_id = event_data["id"] if event_data is not None else subscription_id
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        events: dict[str, Event] = {}
        candidates = []
        auth_id = None
        challenge = None
        authenticated = False
        waiting_retry = False
        sends = 0
        try:
            # ClientTimeout alone does not bound WebSocket receives or signing.
            async with asyncio.timeout(self.timeout):
                async with self.session_factory(timeout=timeout) as session:
                    async with session.ws_connect(self.url, max_msg_size=self.max_msg_size) as websocket:
                        # aiohttp can follow upgrade redirects. Never disclose a
                        # signer identity to a different URL reached that way.
                        response = getattr(websocket, "_response", None)
                        if self.signer is not None and response is not None:
                            expected = URL(self.url)
                            actual = response.url
                            def http_url(url):
                                return url.with_scheme({'ws': 'http', 'wss': 'https'}.get(url.scheme, url.scheme))
                            if http_url(actual) != http_url(expected):
                                raise RelayAuthenticationError("Authentication does not follow relay redirects")
                        async def send_operation():
                            nonlocal sends, operation_id, subscription_id
                            if sends >= 2:
                                raise RelayAuthenticationError("Relay authentication retry limit reached")
                            if event_data is None:
                                if sends:
                                    await websocket.send_json(["CLOSE", subscription_id])
                                subscription_id = secrets.token_hex(8)
                                operation_id = subscription_id
                                events.clear()
                                candidates.clear()
                                await websocket.send_json(["REQ", subscription_id, *filters])
                            else:
                                await websocket.send_json(["EVENT", event_data])
                            sends += 1

                        if not self.require_auth:
                            await send_operation()
                        while True:
                            message = await websocket.receive()
                            if message.type in {aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.CLOSE,
                                                aiohttp.WSMsgType.ERROR}:
                                if waiting_retry or (auth_id and not authenticated) or (self.require_auth and not authenticated):
                                    raise RelayAuthenticationError("Relay closed before authentication completed")
                                raise RelayError(f"Relay {self.url} closed before operation completed")
                            if message.type is not aiohttp.WSMsgType.TEXT:
                                continue
                            try:
                                data = json.loads(message.data)
                            except (ValueError, TypeError) as exc:
                                raise RelayError("Invalid relay JSON") from exc
                            if not isinstance(data, list) or not data or not isinstance(data[0], str):
                                raise RelayError("Invalid relay message")
                            if data[0] == "AUTH":
                                if len(data) != 2 or not isinstance(data[1], str) or not data[1] or len(data[1].encode()) > 4096:
                                    raise RelayAuthenticationError("Invalid relay authentication challenge")
                                if self.signer is None:
                                    continue  # Optional challenge on a public relay.
                                if challenge is not None:
                                    if data[1] != challenge:
                                        raise RelayAuthenticationError("Relay changed authentication challenge")
                                    continue
                                challenge = data[1]
                                proof = Event(kind=22242, content="", tags=[
                                    ["relay", self.url], ["challenge", challenge]])
                                public_key = await self.signer.get_public_key()
                                proof.pub_key = public_key
                                await self.signer.sign_event(proof)
                                if (not proof.is_valid() or proof.pub_key != public_key
                                        or proof.kind != 22242 or proof.content != ""
                                        or proof.data()["tags"] != [["relay", self.url], ["challenge", challenge]]):
                                    raise RelayAuthenticationError("Signer returned invalid authentication proof")
                                auth_id = proof.id
                                await websocket.send_json(["AUTH", proof.data()])
                                continue
                            if data[0] == "OK" and len(data) >= 2 and auth_id and data[1] == auth_id:
                                if len(data) < 3 or type(data[2]) is not bool:
                                    raise RelayAuthenticationError("Malformed authentication acknowledgement")
                                if not data[2]:
                                    raise RelayAuthenticationError("Relay rejected authentication proof")
                                if not authenticated:
                                    authenticated = True
                                    # Requery to avoid accepting a pre-AUTH partial view.
                                    # Publication retries require an explicit rejection.
                                    if not sends or waiting_retry or event_data is None:
                                        await send_operation()
                                    waiting_retry = False
                                continue
                            if len(data) < 2 or data[1] != operation_id or not sends:
                                continue
                            reason = None
                            if data[0] == "CLOSED" and event_data is None:
                                if len(data) != 3 or not isinstance(data[2], str):
                                    raise RelayError("Malformed subscription closure")
                                reason = data[2]
                            elif data[0] == "OK" and event_data is not None:
                                if len(data) < 3 or type(data[2]) is not bool:
                                    raise RelayError("Malformed publication acknowledgement")
                                detail = str(data[3]) if len(data) > 3 else ""
                                if data[2]:
                                    return PublishResult(self.url, operation_id, True, detail)
                                reason = detail
                            if reason is not None:
                                if reason.startswith("restricted:"):
                                    raise RelayAuthorizationError(f"Relay {self.url} restricted operation")
                                if reason.startswith("auth-required:"):
                                    if self.signer is None or sends >= 2:
                                        raise RelayAuthenticationError(f"Relay {self.url} requires authentication")
                                    waiting_retry = True
                                    if authenticated:
                                        await send_operation()
                                        waiting_retry = False
                                    continue
                                raise RelayRejectedError(f"Relay {self.url} rejected operation: {reason}")
                            if event_data is None and not waiting_retry:
                                if data[0] == "EVENT" and len(data) >= 3:
                                    if candidate_limit is not None:
                                        if isinstance(data[2], dict):
                                            candidates.append(data[2])
                                        if len(candidates) >= candidate_limit:
                                            await websocket.send_json(["CLOSE", subscription_id])
                                            return candidates
                                        continue
                                    event = Event.load(data[2], validate=True)
                                    if event is not None:
                                        events[event.id] = event
                                elif data[0] == "EOSE":
                                    if auth_id and not authenticated:
                                        continue
                                    await websocket.send_json(["CLOSE", subscription_id])
                                    if candidate_limit is not None:
                                        return candidates
                                    return sorted(events.values(), key=lambda event: (event.created_at, event.id))
        except TimeoutError as exc:
            if waiting_retry or (auth_id and not authenticated) or (self.require_auth and not authenticated):
                raise RelayAuthenticationError("Relay authentication timed out") from exc
            raise RelayError("Relay operation timed out") from exc


class RelayPool:
    def __init__(self, relays: Iterable[str], *, timeout: float = 10.0,
                 signer: Signer | None = None, require_auth: bool = False) -> None:
        self.relays = tuple(dict.fromkeys(relays))
        if not self.relays:
            raise ValueError("At least one relay is required")
        self.timeout = timeout
        self.signer = signer
        self.require_auth = require_auth
        if require_auth and signer is None:
            raise ValueError("require_auth needs a signer")

    async def publish(self, event: Event, *, require: int = 1) -> list[PublishResult]:
        if not 1 <= require <= len(self.relays):
            raise ValueError("Invalid relay acknowledgement requirement")
        outcomes = await asyncio.gather(
            *(RelayClient(relay, timeout=self.timeout, signer=self.signer,
                          require_auth=self.require_auth).publish(event) for relay in self.relays),
            return_exceptions=True,
        )
        accepted = [outcome for outcome in outcomes if isinstance(outcome, PublishResult) and outcome.accepted]
        if len(accepted) < require:
            for outcome in outcomes:
                if isinstance(outcome, (RelayAuthenticationError, RelayAuthorizationError)):
                    raise outcome
            failures = "; ".join(str(outcome) for outcome in outcomes if isinstance(outcome, Exception))
            raise RelayError(
                f"Event was acknowledged by {len(accepted)}/{len(self.relays)} relays; {failures}"
            )
        return accepted

    async def query(self, filters: dict[str, Any] | Iterable[dict[str, Any]]) -> list[Event]:
        filters = [filters] if isinstance(filters, dict) else list(filters)
        outcomes = await asyncio.gather(
            *(RelayClient(relay, timeout=self.timeout, signer=self.signer,
                          require_auth=self.require_auth).query(filters) for relay in self.relays),
            return_exceptions=True,
        )
        merged: dict[str, Event] = {}
        # Never present a denied private relay as an empty/successful merged view.
        for outcome in outcomes:
            if isinstance(outcome, (RelayAuthenticationError, RelayAuthorizationError)):
                raise outcome
        for outcome in outcomes:
            if isinstance(outcome, list):
                for event in outcome:
                    merged[event.id] = event
        if not merged and all(isinstance(outcome, Exception) for outcome in outcomes):
            raise RelayError("All relay queries failed: " + "; ".join(str(outcome) for outcome in outcomes))
        return sorted(merged.values(), key=lambda event: (event.created_at, event.id))
