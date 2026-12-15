"""Tests. Standard library only.   Run:  python -m unittest discover -s tests -v"""
import http.client
import socket
import socketserver
import threading
import time
import unittest

from gate import ACTION_PERMIT, ALLOWLIST, NO_CHECKS, TIMED_PERMIT, Gate, PermitTable
from gate import demo
from gate.core import host_matches
from gate.proxy import proxy_header


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class Decisions(unittest.TestCase):
    """The permit table on its own. No network."""

    def table(self, mode, **kwargs):
        self.clock = FakeClock()
        return PermitTable(mode, ttl=10, clock=self.clock, **kwargs)

    def test_host_rule_without_port_matches_any_port_and_nothing_else(self):
        self.assertTrue(host_matches("Example.org", "example.org", 443))
        self.assertTrue(host_matches("example.org:8080", "example.org", 8080))
        self.assertFalse(host_matches("example.org:8080", "example.org", 80))
        self.assertFalse(host_matches("example.org", "evil-example.org", 80))
        self.assertFalse(host_matches("example.org", "sub.example.org", 80))

    def test_no_checks_lets_everything_out(self):
        self.assertTrue(self.table(NO_CHECKS).decide("", "anything", 80, "POST").allowed)

    def test_allowlist_looks_at_the_destination_only(self):
        table = self.table(ALLOWLIST, allowlist=["good.example"])
        self.assertTrue(table.decide("", "good.example", 80, "POST").allowed)
        self.assertFalse(table.decide("", "bad.example", 80, "GET").allowed)

    def test_a_request_without_a_permit_is_blocked(self):
        table = self.table(ACTION_PERMIT)
        table.open_action("a", [("GET", "good.example")])
        decision = table.decide("", "good.example", 80, "GET")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "no permit presented")

    def test_a_permit_covers_one_operation_to_one_destination(self):
        table = self.table(ACTION_PERMIT)
        token = table.open_action("a", [("GET", "good.example")]).token
        self.assertTrue(table.decide(token, "good.example", 80, "GET").allowed)
        self.assertFalse(table.decide(token, "good.example", 80, "POST").allowed)
        self.assertFalse(table.decide(token, "bad.example", 80, "GET").allowed)

    def test_ending_the_action_kills_an_action_permit_but_not_a_timed_one(self):
        for mode, still_allowed in ((ACTION_PERMIT, False), (TIMED_PERMIT, True)):
            table = self.table(mode)
            token = table.open_action("a", [("GET", "good.example")]).token
            table.end_action(token)
            self.assertEqual(table.decide(token, "good.example", 80, "GET").allowed, still_allowed)

    def test_permits_expire(self):
        table = self.table(TIMED_PERMIT)
        token = table.open_action("a", [("GET", "good.example")]).token
        self.clock.now = 11
        self.assertEqual(table.decide(token, "good.example", 80, "GET").reason, "permit expired")

    def test_unknown_mode_is_refused(self):
        with self.assertRaises(ValueError):
            PermitTable("open-sesame")


def send(gate, token, method, url):
    conn = http.client.HTTPConnection("127.0.0.1", gate.port, timeout=5)
    conn.request(method, url, headers=proxy_header(token) if token else {})
    response = conn.getresponse()
    response.read()
    conn.close()
    return response.status


class ThroughTheProxy(unittest.TestCase):
    """The real proxy, a real destination, real sockets."""

    def setUp(self):
        self.outside = demo.start_outside()
        self.site = f"127.0.0.1:{self.outside.server_address[1]}"
        self.addCleanup(self.outside.server_close)
        self.addCleanup(self.outside.shutdown)

    def test_leftover_of_a_finished_action_cannot_ride_on_a_later_identical_action(self):
        """The claim of the project. A ends, B gets the same permission, A's
        survivor retries. B must pass, A must not, counted at the destination."""
        with Gate(ACTION_PERMIT) as gate:
            a = gate.open_action("A", [("GET", self.site)])
            self.assertEqual(send(gate, a.token, "GET", f"http://{self.site}/tool"), 200)
            gate.end_action(a)
            b = gate.open_action("B", [("GET", self.site)])
            self.assertEqual(send(gate, a.token, "GET", f"http://{self.site}/tasking"), 403)
            self.assertEqual(send(gate, b.token, "GET", f"http://{self.site}/tool"), 200)
        self.assertEqual(self.outside.hits, 2)

    def test_two_live_actions_do_not_share_their_permits(self):
        """A may read, B may write, both are running. Each token only does its own."""
        with Gate(ACTION_PERMIT) as gate:
            a = gate.open_action("A", [("GET", self.site)])
            b = gate.open_action("B", [("POST", self.site)])
            self.assertEqual(send(gate, a.token, "POST", f"http://{self.site}/upload"), 403)
            self.assertEqual(send(gate, b.token, "GET", f"http://{self.site}/tool"), 403)
            self.assertEqual(send(gate, a.token, "GET", f"http://{self.site}/tool"), 200)
            self.assertEqual(send(gate, b.token, "POST", f"http://{self.site}/upload"), 200)
        self.assertEqual(self.outside.hits, 2)

    def test_a_request_that_is_not_a_proxy_request_is_refused_and_logged(self):
        with Gate(ACTION_PERMIT) as gate:
            self.assertEqual(send(gate, "", "GET", "/not-absolute"), 400)
            self.assertFalse(gate.flows[0]["allowed"])
            self.assertIn("malformed", gate.flows[0]["reason"])

    def test_the_same_leftover_gets_out_under_a_timed_permit(self):
        with Gate(TIMED_PERMIT, ttl=30) as gate:
            a = gate.open_action("A", [("GET", self.site)])
            gate.end_action(a)
            self.assertEqual(send(gate, a.token, "GET", f"http://{self.site}/tasking"), 200)

    def test_every_request_is_logged_with_its_verdict(self):
        with Gate(ACTION_PERMIT) as gate:
            a = gate.open_action("A", [("GET", self.site)])
            send(gate, a.token, "GET", f"http://{self.site}/tool")
            send(gate, "", "POST", f"http://{self.site}/upload")
            self.assertEqual([f["allowed"] for f in gate.flows], [True, False])
            self.assertEqual(gate.flows[1]["reason"], "no permit presented")

    def test_https_tunnel_is_decided_by_host_and_closed_when_the_action_ends(self):
        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                while data := self.request.recv(1024):
                    self.request.sendall(data)

        echo = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo)
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        self.addCleanup(echo.server_close)
        self.addCleanup(echo.shutdown)
        target = f"127.0.0.1:{echo.server_address[1]}"

        def connect(gate, token):
            sock = socket.create_connection(("127.0.0.1", gate.port), timeout=5)
            auth = proxy_header(token)["Proxy-Authorization"]
            sock.sendall(f"CONNECT {target} HTTP/1.0\r\nProxy-Authorization: {auth}\r\n\r\n".encode())
            return sock, sock.recv(1024)

        with Gate(ACTION_PERMIT) as gate:
            action = gate.open_action("A", [("CONNECT", target)])
            refused, reply = connect(gate, "")
            self.assertIn(b"403", reply)
            refused.close()

            tunnel, reply = connect(gate, action.token)
            self.assertIn(b"200", reply)
            tunnel.sendall(b"ping")
            self.assertEqual(tunnel.recv(1024), b"ping")

            gate.end_action(action)
            time.sleep(0.3)
            tunnel.settimeout(3)
            try:
                tunnel.sendall(b"ping")
                closed = tunnel.recv(1024) == b""
            except OSError:
                closed = True
            self.assertTrue(closed, "the tunnel should be closed when its action ends")
            tunnel.close()


class TheDemo(unittest.TestCase):
    def test_the_demo_matches_the_table_the_design_predicts(self):
        results, _, arrived = demo.run_all()
        self.assertEqual(demo.check(results, arrived), [])


if __name__ == "__main__":
    unittest.main()
