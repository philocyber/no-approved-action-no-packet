"""The gate: an HTTP proxy that asks the permit table before forwarding.

How a client presents its permit
  As proxy credentials. With HTTP_PROXY=http://gate:TOKEN@127.0.0.1:PORT most
  HTTP clients (curl, Python requests and urllib, pip) send the header
  `Proxy-Authorization: Basic base64("gate:TOKEN")` by themselves.

What the gate can see
  Plain HTTP: every request, so it can tell GET from POST.
  HTTPS: only `CONNECT host:port`. It allows or refuses the tunnel by
  destination. It cannot see what goes through it.

When an action ends, tunnels opened with its token are closed.
Every request is recorded in `Gate.flows`, allowed or not.
"""
import base64
import http.client
import http.server
import select
import socket
import socketserver
import threading
import time
from urllib.parse import urlsplit

from .core import ACTION_PERMIT, PermitTable

MAX_BODY = 10 * 1024 * 1024   # refuse request bodies larger than 10 MB

HOP_HEADERS = {"connection", "proxy-connection", "keep-alive", "transfer-encoding",
               "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate"}


def token_from(headers):
    """Extract TOKEN from 'Proxy-Authorization: Basic base64(user:TOKEN)'."""
    value = headers.get("Proxy-Authorization", "")
    if not value.lower().startswith("basic "):
        return ""
    try:
        return base64.b64decode(value[6:]).decode().partition(":")[2]
    except (ValueError, UnicodeDecodeError):
        return ""


def proxy_header(token):
    """The header a client must send to present `token`."""
    return {"Proxy-Authorization": "Basic " + base64.b64encode(f"gate:{token}".encode()).decode()}


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"   # one request per connection keeps the proxy simple

    def log_message(self, *args):
        pass

    def _decide(self, host, port, path):
        gate = self.server.gate
        decision = gate.table.decide(token_from(self.headers), host, port, self.command)
        gate.flows.append({"time": time.time(), "operation": self.command, "host": host,
                           "port": port, "path": path, "allowed": decision.allowed,
                           "reason": decision.reason, "action": decision.action})
        return decision

    def _refuse(self, decision):
        body = ("blocked by gate: " + decision.reason + "\n").encode()
        self.send_response(403, "Blocked by gate")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _malformed(self, why):
        self.server.gate.flows.append({
            "time": time.time(), "operation": self.command, "host": "", "port": 0,
            "path": self.path, "allowed": False, "reason": "malformed proxy request: " + why,
            "action": ""})
        self.send_error(400, why)

    def do_CONNECT(self):
        host, sep, port = self.path.rpartition(":")
        if not sep or not port.isdigit() or not host:
            return self._malformed("CONNECT needs host:port")
        port = int(port)
        token = token_from(self.headers)
        decision = self._decide(host, port, "")
        if not decision.allowed:
            return self._refuse(decision)
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as error:
            return self.send_error(502, f"cannot reach {host}:{port}: {error}")
        gate = self.server.gate
        gate.track_tunnel(token, upstream)
        self.send_response(200, "Connection established")
        self.end_headers()
        pair = [self.connection, upstream]
        idle = 0
        try:
            while idle < 30:
                # Re-check once a second: a tunnel must not outlive its permit,
                # whether the action ended or the permit expired.
                if not gate.table.decide(token, host, port, "CONNECT").allowed:
                    break
                ready, _, _ = select.select(pair, [], [], 1)
                idle = 0 if ready else idle + 1
                for sock in ready:
                    data = sock.recv(65536)
                    if not data:
                        return
                    (upstream if sock is self.connection else self.connection).sendall(data)
        except (OSError, ValueError):
            pass                     # closed by the other side, or by end_action()
        finally:
            upstream.close()

    def _forward(self):
        target = urlsplit(self.path)
        if target.scheme != "http" or not target.hostname:
            return self._malformed("the gate needs an absolute http:// URL, or CONNECT")
        length = self.headers.get("Content-Length", "0") or "0"
        if not length.isdigit() or int(length) > MAX_BODY:
            return self._malformed("Content-Length must be a number up to 10 MB")
        host, port = target.hostname, target.port or 80
        path = (target.path or "/") + ("?" + target.query if target.query else "")
        body = self.rfile.read(int(length))
        decision = self._decide(host, port, path)
        if not decision.allowed:
            return self._refuse(decision)
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP_HEADERS and k.lower() != "host"}
        headers["Host"] = target.netloc    # the destination that was decided on, not the client's claim
        try:
            conn = http.client.HTTPConnection(host, port, timeout=15)
            conn.request(self.command, path, body=body or None, headers=headers)
            response = conn.getresponse()
            data = response.read()
            conn.close()
        except OSError as error:
            return self.send_error(502, f"cannot reach {host}:{port}: {error}")
        self.send_response(response.status, response.reason)
        for key, value in response.getheaders():
            if key.lower() not in HOP_HEADERS and key.lower() != "content-length":
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _forward


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Gate:
    """A gate on 127.0.0.1.

        gate = Gate("action-permit").start()
        action = gate.open_action("fetch docs", [("GET", "example.org")])
        ... run the tool with gate.env(action) as its environment ...
        gate.end_action(action)
        for flow in gate.flows: ...
    """

    def __init__(self, mode=ACTION_PERMIT, allowlist=(), ttl=30.0, port=0):
        self.table = PermitTable(mode, allowlist, ttl)
        self.flows = []
        self._tunnels = {}           # token -> [sockets]
        self._tunnel_lock = threading.Lock()
        self._server = _Server(("127.0.0.1", port), _Handler)
        self._server.gate = self
        self.port = self._server.server_address[1]

    def start(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def open_action(self, name, grants, ttl=None):
        """Approve an action. `grants` is a list of (operation, destination)."""
        return self.table.open_action(name, grants, ttl)

    def end_action(self, action):
        """The action finished. In action-permit mode its tunnels are closed too."""
        ended = self.table.end_action(action.token)
        if self.table.mode == ACTION_PERMIT:
            with self._tunnel_lock:
                sockets = self._tunnels.pop(action.token, [])
            for sock in sockets:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                    sock.close()
                except OSError:
                    pass
        return ended

    def track_tunnel(self, token, sock):
        with self._tunnel_lock:
            self._tunnels.setdefault(token, []).append(sock)

    def proxy_url(self, action=None):
        """URL to give a client. With an action, it carries that action's token."""
        credentials = f"gate:{action.token}@" if action else ""
        return f"http://{credentials}127.0.0.1:{self.port}"

    def env(self, action, base=None):
        """Environment for a child process so its HTTP clients use the gate."""
        import os
        env = dict(os.environ if base is None else base)
        url = self.proxy_url(action)
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[name] = url
        for name in ("NO_PROXY", "no_proxy"):
            env[name] = ""           # otherwise many clients skip the proxy for localhost
        return env
