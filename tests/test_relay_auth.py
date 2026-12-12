import asyncio
import json
from types import SimpleNamespace

import pytest
from aiohttp import WSMsgType

from stroma import (BasicKeySigner, Client, ClientPool, Event, Keys, RelayClient,
                    RelayPool, RelayError, RelayAuthenticationError,
                    RelayAuthorizationError)


class Socket:
    def __init__(self, handler, initial=()):
        self.handler = handler
        self.sent = []
        self.queue = asyncio.Queue()
        self.closed = False
        for frame in initial:
            self.reply(frame)

    def reply(self, frame):
        self.queue.put_nowait(SimpleNamespace(type=WSMsgType.TEXT, data=json.dumps(frame)))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        self.closed = True

    async def send_json(self, frame):
        self.sent.append(frame)
        self.handler(self, frame)

    async def receive(self):
        return await self.queue.get()


class Session:
    def __init__(self, socket):
        self.socket = socket
        self.closed = False

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        self.closed = True

    def ws_connect(self, *args, **kwargs):
        return self.socket


def client(handler, *, initial=(), **kwargs):
    socket = Socket(handler, initial)
    session = Session(socket)
    return RelayClient('wss://private.example/', timeout=.1,
                       session_factory=lambda **kw: session, **kwargs), socket, session


@pytest.mark.asyncio
@pytest.mark.parametrize('publish', [False, True])
async def test_required_auth_precedes_operation_and_uses_connection_scope(publish):
    keys = Keys()
    record = Event(kind=37375, content='ciphertext')
    record.sign(keys)
    proofs = []
    for challenge in ['first-connection', 'second-connection']:
        def handler(socket, frame):
            if frame[0] == 'AUTH':
                proof = Event.load(frame[1], validate=True)
                assert proof.kind == 22242 and proof.pub_key == keys.public_key_hex()
                assert frame[1]['tags'] == [['relay', 'wss://private.example/'], ['challenge', challenge]]
                proofs.append(proof.id)
                socket.reply(['OK', proof.id, True, ''])
            elif frame[0] == 'REQ':
                socket.reply(['EVENT', frame[1], record.data()])
                socket.reply(['EOSE', frame[1]])
            elif frame[0] == 'EVENT':
                assert frame[1] == record.data()
                socket.reply(['OK', record.id, True, ''])
        c, socket, session = client(handler, initial=[['AUTH', challenge]],
                                    signer=BasicKeySigner(keys), require_auth=True)
        if publish:
            assert (await c.publish(record)).accepted
        else:
            assert [e.id for e in await c.query({'kinds': [37375]})] == [record.id]
        assert socket.sent[0][0] == 'AUTH'
        assert socket.closed and session.closed
    assert proofs[0] != proofs[1]


@pytest.mark.asyncio
@pytest.mark.parametrize('publish', [False, True])
@pytest.mark.parametrize('challenge_first', [False, True])
async def test_auth_required_retries_only_after_ack(publish, challenge_first):
    record = Event(kind=37375, content='ciphertext')
    record.sign(Keys())
    acknowledged = False
    count = 0
    def handler(socket, frame):
        nonlocal acknowledged, count
        if frame[0] in ('REQ', 'EVENT'):
            count += 1
            ident = frame[1]['id'] if publish else frame[1]
            if count == 1:
                if challenge_first:
                    socket.reply(['AUTH', 'challenge'])
                socket.reply(['OK', ident, False, 'auth-required: login'] if publish else
                             ['CLOSED', ident, 'auth-required: login'])
                if not challenge_first:
                    socket.reply(['AUTH', 'challenge'])
            else:
                assert acknowledged
                socket.reply(['OK', ident, True, ''] if publish else ['EOSE', ident])
        if frame[0] == 'AUTH':
            acknowledged = True
            socket.reply(['OK', frame[1]['id'], True, ''])
    c, socket, _ = client(handler, signer=BasicKeySigner(Keys()))
    await c.publish(record) if publish else await c.query({})
    assert count == 2
    if publish:
        assert [f[1] for f in socket.sent if f[0] == 'EVENT'] == [record.data(), record.data()]


@pytest.mark.asyncio
async def test_pending_auth_does_not_accept_early_eose():
    count = 0
    def handler(socket, frame):
        nonlocal count
        if frame[0] == 'REQ':
            count += 1
            if count == 1:
                socket.reply(['AUTH', 'challenge'])
            socket.reply(['EOSE', frame[1]])
        elif frame[0] == 'AUTH':
            socket.reply(['OK', frame[1]['id'], True, ''])
    c, _, _ = client(handler, signer=BasicKeySigner(Keys()))
    assert await c.query({}) == []
    assert count == 2


@pytest.mark.asyncio
@pytest.mark.parametrize('reason,error', [('auth-required: login', RelayAuthenticationError),
                                        ('restricted: forbidden', RelayAuthorizationError),
                                        ('error: failed', RelayError)])
async def test_closed_is_not_an_empty_result(reason, error):
    def handler(socket, frame):
        if frame[0] == 'REQ':
            socket.reply(['CLOSED', frame[1], reason])
    c, socket, session = client(handler)
    with pytest.raises(error):
        await c.query({})
    assert socket.closed and session.closed


@pytest.mark.asyncio
@pytest.mark.parametrize('reply', [False, 'true', None])
async def test_rejected_malformed_or_missing_auth_ack(reply):
    def handler(socket, frame):
        if frame[0] == 'AUTH' and reply is not None:
            socket.reply(['OK', frame[1]['id'], reply, ''])
    c, socket, session = client(handler, initial=[['AUTH', 'challenge']],
                                signer=BasicKeySigner(Keys()), require_auth=True)
    with pytest.raises(RelayAuthenticationError):
        await c.query({})
    assert all(f[0] == 'AUTH' for f in socket.sent)
    assert socket.closed and session.closed


@pytest.mark.asyncio
@pytest.mark.parametrize('challenge', ['', 12, 'x' * 4097])
async def test_invalid_challenge(challenge):
    c, _, _ = client(lambda *args: None, initial=[['AUTH', challenge]],
                     signer=BasicKeySigner(Keys()), require_auth=True)
    with pytest.raises(RelayAuthenticationError):
        await c.query({})


@pytest.mark.asyncio
async def test_repeated_denial_is_bounded():
    def handler(socket, frame):
        if frame[0] == 'AUTH':
            socket.reply(['OK', frame[1]['id'], True, ''])
        elif frame[0] == 'REQ':
            socket.reply(['CLOSED', frame[1], 'auth-required: again'])
    c, socket, _ = client(handler, initial=[['AUTH', 'challenge']],
                          signer=BasicKeySigner(Keys()), require_auth=True)
    with pytest.raises(RelayAuthenticationError):
        await c.query({})
    assert len([f for f in socket.sent if f[0] == 'REQ']) == 2


@pytest.mark.asyncio
async def test_cancellation_closes_connection():
    c, socket, session = client(lambda *args: None, signer=BasicKeySigner(Keys()), require_auth=True)
    task = asyncio.create_task(c.query({}))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert socket.closed and session.closed


@pytest.mark.asyncio
@pytest.mark.parametrize('error', [RelayAuthenticationError, RelayAuthorizationError])
async def test_pool_preserves_access_failures(monkeypatch, error):
    async def query(self, filters):
        if 'private' in self.url:
            raise error('denied')
        return []
    monkeypatch.setattr(RelayClient, 'query', query)
    with pytest.raises(error):
        await RelayPool(['wss://private.example', 'wss://public.example']).query({})


@pytest.mark.asyncio
async def test_compat_signer_propagation(monkeypatch):
    signer = BasicKeySigner(Keys())
    async def query(self, filters):
        assert self.signer is signer and self.require_auth
        return []
    monkeypatch.setattr(RelayClient, 'query', query)
    await Client('wss://private.example', signer=signer, require_auth=True).query({})
    await ClientPool(['wss://private.example'], signer=signer, require_auth=True).query({})


def test_required_auth_needs_signer():
    for cls, target in [(RelayClient, 'wss://r.example'), (RelayPool, ['wss://r.example']),
                        (Client, 'wss://r.example'), (ClientPool, ['wss://r.example'])]:
        with pytest.raises(ValueError, match='signer'):
            cls(target, require_auth=True)


@pytest.mark.asyncio
async def test_optional_public_challenge_without_signer():
    def handler(socket, frame):
        if frame[0] == 'REQ':
            socket.reply(['EOSE', frame[1]])
    c, socket, _ = client(handler, initial=[['AUTH', 'optional']])
    assert await c.query({}) == []
    assert not any(f[0] == 'AUTH' for f in socket.sent)


@pytest.mark.asyncio
async def test_wrong_auth_ack_id_times_out_without_sending_query():
    def handler(socket, frame):
        socket.reply(['OK', '0' * 64, True, ''])
    c, socket, _ = client(handler, initial=[['AUTH', 'challenge']],
                          signer=BasicKeySigner(Keys()), require_auth=True)
    with pytest.raises(RelayAuthenticationError):
        await c.query({})
    assert [f[0] for f in socket.sent] == ['AUTH']


@pytest.mark.asyncio
@pytest.mark.parametrize('changed', [False, True])
async def test_duplicate_and_changed_challenges(changed):
    def handler(socket, frame):
        if frame[0] == 'AUTH':
            socket.reply(['AUTH', 'different' if changed else 'challenge'])
            socket.reply(['OK', frame[1]['id'], True, ''])
        elif frame[0] == 'REQ':
            socket.reply(['EOSE', frame[1]])
    c, socket, _ = client(handler, initial=[['AUTH', 'challenge']],
                          signer=BasicKeySigner(Keys()), require_auth=True)
    if changed:
        with pytest.raises(RelayAuthenticationError):
            await c.query({})
    else:
        assert await c.query({}) == []
    assert len([f for f in socket.sent if f[0] == 'AUTH']) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize('outcome', ['accepted', 'disconnect', 'restricted', 'timeout'])
async def test_publication_is_not_retried_without_explicit_auth_required(outcome):
    event = Event(kind=1, content='once')
    event.sign(Keys())
    def handler(socket, frame):
        if frame[0] == 'EVENT':
            socket.reply(['AUTH', 'challenge'])
            if outcome == 'accepted':
                socket.reply(['OK', event.id, True, ''])
            elif outcome == 'disconnect':
                socket.queue.put_nowait(SimpleNamespace(type=WSMsgType.CLOSED))
            elif outcome == 'restricted':
                socket.reply(['OK', event.id, False, 'restricted: no'])
        elif frame[0] == 'AUTH':
            socket.reply(['OK', frame[1]['id'], True, ''])
    c, socket, _ = client(handler, signer=BasicKeySigner(Keys()))
    if outcome == 'accepted':
        assert (await c.publish(event)).accepted
    else:
        with pytest.raises(RelayError):
            await c.publish(event)
    assert len([f for f in socket.sent if f[0] == 'EVENT']) == 1


@pytest.mark.asyncio
async def test_redirect_does_not_receive_auth_proof():
    from yarl import URL
    c, socket, _ = client(lambda *args: None, initial=[['AUTH', 'challenge']],
                          signer=BasicKeySigner(Keys()), require_auth=True)
    socket._response = SimpleNamespace(url=URL('wss://other.example/'))
    with pytest.raises(RelayAuthenticationError, match='redirect'):
        await c.query({})
    assert socket.sent == []


@pytest.mark.asyncio
async def test_pool_publication_threshold_and_typed_error(monkeypatch):
    from stroma import PublishResult
    async def publish(self, event):
        if 'private' in self.url:
            raise RelayAuthorizationError('denied')
        return PublishResult(self.url, event.id, True)
    monkeypatch.setattr(RelayClient, 'publish', publish)
    event = Event(kind=1, content='test')
    event.sign(Keys())
    pool = RelayPool(['wss://private.example', 'wss://public.example'])
    assert len(await pool.publish(event, require=1)) == 1
    with pytest.raises(RelayAuthorizationError):
        await pool.publish(event, require=2)


def test_compat_rejects_mixed_wallet_signers():
    with pytest.raises(ValueError, match='separate pools'):
        ClientPool([Client('wss://one.example', signer=BasicKeySigner(Keys())),
                    Client('wss://two.example', signer=BasicKeySigner(Keys()))])


@pytest.mark.asyncio
async def test_local_websocket_authentication_and_independent_wallets():
    from aiohttp import web
    seen = []
    async def relay(request):
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        import secrets
        challenge = secrets.token_hex(16)
        await ws.send_json(['AUTH', challenge])
        authenticated = None
        async for message in ws:
            data = json.loads(message.data)
            if data[0] == 'AUTH':
                proof = Event.load(data[1], validate=True)
                assert data[1]['tags'] == [
                    ['relay', str(request.url).replace('http:', 'ws:')], ['challenge', challenge]]
                assert proof.kind == 22242
                authenticated = proof.pub_key
                seen.append((authenticated, challenge))
                await ws.send_json(['OK', proof.id, True, ''])
            elif data[0] == 'REQ':
                assert authenticated == data[2]['authors'][0]
                await ws.send_json(['EOSE', data[1]])
            elif data[0] == 'CLOSE':
                await ws.close()
        return ws
    app = web.Application()
    app.router.add_get('/', relay)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '127.0.0.1', 0)
    await site.start()
    url = f'ws://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/'
    keys = [Keys(), Keys()]
    try:
        async def read(key):
            async with ClientPool([url], signer=BasicKeySigner(key), require_auth=True) as pool:
                return await pool.query({'authors': [key.public_key_hex()], 'kinds': [37375]})
        assert await asyncio.gather(*(read(key) for key in keys)) == [[], []]
        assert {item[0] for item in seen} == {key.public_key_hex() for key in keys}
        assert len({item[1] for item in seen}) == 2
    finally:
        await runner.cleanup()
