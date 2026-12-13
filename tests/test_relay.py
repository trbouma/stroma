import asyncio
import json

import pytest
from aiohttp import WSMsgType, web

from stroma import ClientPool, Event, Keys, RelayClient, RelayError


@pytest.mark.asyncio
async def test_publish_acknowledgement_and_query_eose() -> None:
    stored: list[dict] = []

    async def relay(request: web.Request) -> web.WebSocketResponse:
        websocket = web.WebSocketResponse()
        await websocket.prepare(request)
        async for message in websocket:
            if message.type is not WSMsgType.TEXT:
                continue
            command = json.loads(message.data)
            if command[0] == "EVENT":
                stored.append(command[1])
                await websocket.send_json(["OK", command[1]["id"], True, "stored"])
            elif command[0] == "REQ":
                subscription_id = command[1]
                for event in stored:
                    await websocket.send_json(["EVENT", subscription_id, event])
                await websocket.send_json(["EOSE", subscription_id])
            elif command[0] == "CLOSE":
                await websocket.close()
        return websocket

    application = web.Application()
    application.router.add_get("/", relay)
    runner = web.AppRunner(application)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    sockets = site._server.sockets  # type: ignore[union-attr]
    url = f"ws://127.0.0.1:{sockets[0].getsockname()[1]}"

    try:
        event = Event(kind=1, content="relay test")
        event.sign(Keys())
        import aiohttp
        sessions = []
        def session_factory(**kwargs):
            session = aiohttp.ClientSession(trust_env=False, **kwargs)
            sessions.append(session)
            return session
        client = RelayClient(url, session_factory=session_factory, max_msg_size=262144)
        result = await client.publish(event)
        queried = await client.query({"ids": [event.id]})
        assert len(sessions) == 2
        assert all(session.closed for session in sessions)

        assert result.accepted
        assert result.message == "stored"
        assert [item.id for item in queried] == [event.id]
        stored.insert(0, {**stored[0], 'sig': '00' * 64})
        assert await client.query_unverified({}, limit=1) == stored[:1]
        assert await client.query_unverified({}, limit=3) == stored
        assert [e.sig for e in await client.query({})] == [event.sig]
        with pytest.raises(ValueError):
            await client.query_unverified({}, limit=0)
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_acorn_compatibility_pool_awaits_publish_before_exit() -> None:
    stored: list[dict] = []

    async def relay(request: web.Request) -> web.WebSocketResponse:
        websocket = web.WebSocketResponse()
        await websocket.prepare(request)
        async for message in websocket:
            command = json.loads(message.data)
            if command[0] == "EVENT":
                stored.append(command[1])
                await websocket.send_json(["OK", command[1]["id"], True, "stored"])
            elif command[0] == "REQ":
                subscription_id = command[1]
                for event in stored:
                    await websocket.send_json(["EVENT", subscription_id, event])
                await websocket.send_json(["EOSE", subscription_id])
            elif command[0] == "CLOSE":
                await websocket.close()
        return websocket

    application = web.Application()
    application.router.add_get("/", relay)
    runner = web.AppRunner(application)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    sockets = site._server.sockets  # type: ignore[union-attr]
    url = f"ws://127.0.0.1:{sockets[0].getsockname()[1]}"

    try:
        event = Event(kind=7375, content="Acorn proof event")
        event.sign(Keys())
        async with ClientPool([url], timeout=1) as pool:
            pool.publish(event)
        async with ClientPool([url], timeout=1) as pool:
            queried = await pool.query({"ids": [event.id]})

        assert [item.id for item in queried] == [event.id]
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_acorn_compatibility_pool_propagates_completed_publish_failure() -> None:
    async def relay(request: web.Request) -> web.WebSocketResponse:
        websocket = web.WebSocketResponse()
        await websocket.prepare(request)
        async for message in websocket:
            command = json.loads(message.data)
            if command[0] == "EVENT":
                await websocket.send_json(
                    ["OK", command[1]["id"], False, "policy rejected"]
                )
        return websocket

    application = web.Application()
    application.router.add_get("/", relay)
    runner = web.AppRunner(application)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    sockets = site._server.sockets  # type: ignore[union-attr]
    url = f"ws://127.0.0.1:{sockets[0].getsockname()[1]}"

    try:
        event = Event(kind=7375, content="rejected Acorn proof event")
        event.sign(Keys())
        with pytest.raises(RelayError, match="acknowledged by 0/1 relays"):
            async with ClientPool([url], timeout=1) as pool:
                pool.publish(event)
                await asyncio.sleep(0)
    finally:
        await runner.cleanup()
