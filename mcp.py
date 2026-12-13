#!/usr/bin/env python3
"""Minimal authenticated MCP server for inspecting one Telegram bot.

Install: python -m pip install telethon
Set TELEGRAM_API_ID, TELEGRAM_API_HASH and MCP_TOKEN in your environment.
Run: python mcp.py
On first use, Telethon may ask for your phone number and login code in your
terminal. Never paste the code or session file into chat. Set MCP_HOST=0.0.0.0
only behind an HTTPS reverse proxy; never expose this server without TLS.

Connect an MCP client to /mcp with Authorization: Bearer <MCP_TOKEN>.
The session file grants account access: protect it like a password.
"""
import asyncio
import hmac
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from telethon import TelegramClient
except ImportError:
    raise SystemExit('Install Telethon first: python -m pip install telethon')

TOKEN = os.environ.get('MCP_TOKEN', '')
API_ID = os.environ.get('TELEGRAM_API_ID', '')
API_HASH = os.environ.get('TELEGRAM_API_HASH', '')
HOST = os.environ.get('MCP_HOST', '127.0.0.1')
PORT = int(os.environ.get('MCP_PORT', '8765'))
SESSION = os.environ.get('TELEGRAM_SESSION', 'inspection_session')
BOT = os.environ.get('TELEGRAM_BOT', 'ControlFraudBOT').lstrip('@')
MAX_BODY = 65536

TOOLS = [
    {'name': 'read_bot_messages', 'description': 'Read recent messages and buttons in the configured bot conversation.', 'inputSchema': {'type': 'object', 'properties': {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 50}}, 'additionalProperties': False}},
    {'name': 'send_bot_message', 'description': 'Send a message to the configured bot. Do not submit reports or make purchases without user approval.', 'inputSchema': {'type': 'object', 'properties': {'text': {'type': 'string', 'minLength': 1, 'maxLength': 1000}}, 'required': ['text'], 'additionalProperties': False}},
    {'name': 'press_bot_button', 'description': 'Press a callback button on a bot message by its zero-based row and column. Does not open URLs.', 'inputSchema': {'type': 'object', 'properties': {'message_id': {'type': 'integer'}, 'row': {'type': 'integer', 'minimum': 0}, 'column': {'type': 'integer', 'minimum': 0}}, 'required': ['message_id', 'row', 'column'], 'additionalProperties': False}},
]

class Service:
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.client = None
        self.bot = None
        self.lock = None

    async def start(self):
        self.lock = asyncio.Lock()
        self.client = TelegramClient(SESSION, int(API_ID), API_HASH)
        # Interactive login stays in the terminal of the person running the server.
        await self.client.start()
        self.bot = await self.client.get_entity(BOT)
        if not getattr(self.bot, 'bot', False):
            raise ValueError('TELEGRAM_BOT must identify a bot account')

    async def call(self, name, args):
        async with self.lock:
            if name == 'read_bot_messages':
                limit = args.get('limit', 20)
                if type(limit) is not int or not 1 <= limit <= 50: raise ValueError('limit must be between 1 and 50')
                messages = []
                async for msg in self.client.iter_messages(self.bot, limit=limit):
                    buttons = []
                    for row in msg.buttons or []:
                        buttons.append([{'text': b.text, 'url': getattr(b, 'url', None), 'callback': bool(getattr(b, 'data', None))} for b in row])
                    messages.append({'id': msg.id, 'date': msg.date.isoformat(), 'outgoing': msg.out, 'text': msg.text or '', 'buttons': buttons, 'has_media': bool(msg.media)})
                return messages
            if name == 'send_bot_message':
                text = args.get('text')
                if not isinstance(text, str) or not 1 <= len(text) <= 1000: raise ValueError('text must be 1–1000 characters')
                msg = await self.client.send_message(self.bot, text)
                return {'message_id': msg.id}
            if name == 'press_bot_button':
                mid, row, col = args.get('message_id'), args.get('row'), args.get('column')
                if any(type(x) is not int for x in (mid,row,col)) or mid < 1 or row < 0 or col < 0: raise ValueError('Invalid button coordinates')
                msg = await self.client.get_messages(self.bot, ids=mid)
                if not msg or msg.out or not msg.buttons or row >= len(msg.buttons) or col >= len(msg.buttons[row]): raise ValueError('Button not found on an incoming bot message')
                button = msg.buttons[row][col]
                if not getattr(button, 'data', None): raise ValueError('Only callback buttons are supported')
                result = await button.click()
                return {'result': str(getattr(result, 'message', '') or 'Button pressed')}
            raise ValueError('Unknown tool')

    def run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout=60)

service = Service()

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, fmt, *args):
        # Do not log headers, tokens, Telegram messages or request bodies.
        pass

    def respond(self, status, data=None):
        body = b'' if data is None else json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if body: self.wfile.write(body)

    def do_GET(self):
        self.respond(405, {'error': 'Use POST /mcp'})

    def do_POST(self):
        if self.path != '/mcp': return self.respond(404, {'error': 'Not found'})
        auth = self.headers.get('Authorization', '')
        if not hmac.compare_digest(auth, 'Bearer ' + TOKEN):
            self.close_connection = True
            return self.respond(401, {'error': 'Unauthorized'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if length < 1 or length > MAX_BODY:
                self.close_connection = True
                return self.respond(413, {'error': 'Invalid request size'})
            req = json.loads(self.rfile.read(length))
            if not isinstance(req, dict) or req.get('jsonrpc') != '2.0': raise ValueError('Invalid JSON-RPC request')
            method, ident = req.get('method'), req.get('id')
            if method == 'notifications/initialized' or (isinstance(method, str) and method.startswith('notifications/')):
                return self.respond(202)
            if method == 'initialize':
                result = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'telegram-bot-inspector', 'version': '1.0.0'}}
            elif method == 'ping': result = {}
            elif method == 'tools/list': result = {'tools': TOOLS}
            elif method == 'tools/call':
                params = req.get('params', {})
                if not isinstance(params, dict) or not isinstance(params.get('arguments', {}), dict): raise ValueError('Invalid tool arguments')
                try:
                    output = service.run(service.call(params.get('name'), params.get('arguments', {})))
                    result = {'content': [{'type': 'text', 'text': json.dumps(output, ensure_ascii=False)}]}
                except Exception:
                    # Avoid leaking tokens, session contents or private connection details.
                    result = {'content': [{'type': 'text', 'text': 'Tool failed. Check the bot, button coordinates, and Telegram connection.'}], 'isError': True}
            else:
                return self.respond(200, {'jsonrpc': '2.0', 'id': ident, 'error': {'code': -32601, 'message': 'Method not found'}})
            self.respond(200, {'jsonrpc': '2.0', 'id': ident, 'result': result})
        except (ValueError, TypeError, json.JSONDecodeError):
            self.respond(400, {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid request'}})

if __name__ == '__main__':
    if len(TOKEN) < 32: raise SystemExit('Set MCP_TOKEN to a random secret of at least 32 characters.')
    if not API_ID.isdecimal() or not API_HASH: raise SystemExit('Set TELEGRAM_API_ID and TELEGRAM_API_HASH.')
    if HOST not in ('127.0.0.1', 'localhost', '::1'):
        print('WARNING: Non-local binding requires an HTTPS reverse proxy and network access controls.', flush=True)
    print('Connecting to Telegram. Complete any login prompts locally.', flush=True)
    service.run(service.start())
    print(f'MCP listening at http://{HOST}:{PORT}/mcp', flush=True)
    try: ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    except KeyboardInterrupt: pass
    finally: service.run(service.client.disconnect())
