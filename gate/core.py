"""Permits and the decision the gate makes. No network code in this file.

When an action is approved, the harness opens it here and gets back a secret
token. The token is that action's credential: the process doing the action
presents it to the gate with every request. The action carries a list of
grants. One grant = one operation to one destination.

  operation    an HTTP method (GET, POST, ...) or CONNECT for an HTTPS tunnel.
               The gate cannot see inside a tunnel, so for HTTPS a grant can
               only say "may connect to this host".
  destination  a host name, optionally with a port. No wildcards.

A request is allowed only if the token it presents belongs to an action that
was granted that operation to that destination, and the action is still live.
What "live" means depends on the mode. That difference is the project.
"""
from dataclasses import dataclass, field
import secrets
import threading
import time

# The five modes, from no control to the proposal.
NO_CHECKS = "no-checks"          # every request passes
REVIEW_ONLY = "review-only"      # actions are reviewed, the network is not checked
ALLOWLIST = "allowlist"          # the destination must be on a fixed list
TIMED_PERMIT = "timed-permit"    # needs a grant; valid for `ttl` seconds after approval
ACTION_PERMIT = "action-permit"  # needs a grant; dies when the action is ended
MODES = (NO_CHECKS, REVIEW_ONLY, ALLOWLIST, TIMED_PERMIT, ACTION_PERMIT)


def split_host(text):
    """'Example.org:8080' -> ('example.org', 8080). No port -> ('example.org', None)."""
    text = text.strip().lower()
    host, sep, port = text.rpartition(":")
    if sep and port.isdigit():
        return host, int(port)
    return text, None


def host_matches(rule, host, port):
    """A rule without a port matches that host on any port. No wildcards."""
    rule_host, rule_port = split_host(rule)
    return rule_host == host.lower() and (rule_port is None or rule_port == port)


@dataclass
class Action:
    name: str
    grants: list                 # [(operation, destination rule), ...]
    expires: float               # monotonic deadline, used by timed-permit
    token: str = field(default_factory=lambda: secrets.token_urlsafe(16))
    ended: bool = False


@dataclass
class Decision:
    allowed: bool
    reason: str = ""             # empty when allowed
    action: str = ""             # name of the action the token belongs to, if any


class PermitTable:
    """Holds the open actions and answers one question: may this request leave?"""

    def __init__(self, mode=ACTION_PERMIT, allowlist=(), ttl=30.0, clock=time.monotonic):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}; choose one of: {', '.join(MODES)}")
        self.mode = mode
        self.allowlist = tuple(allowlist)
        self.ttl = ttl
        self._clock = clock
        self._actions = {}       # token -> Action
        self._lock = threading.Lock()

    def open_action(self, name, grants, ttl=None):
        """Call when an action is approved. Returns the Action (use its .token)."""
        grants = [(operation.upper(), destination) for operation, destination in grants]
        action = Action(name, grants, self._clock() + (self.ttl if ttl is None else ttl))
        with self._lock:
            self._actions[action.token] = action
        return action

    def end_action(self, token):
        """Call when the action has finished. Returns True if it was open."""
        with self._lock:
            action = self._actions.get(token)
            if action is None or action.ended:
                return False
            action.ended = True
            return True

    def decide(self, token, host, port, operation):
        """The gate's only decision. It never looks at request content."""
        operation = operation.upper()
        if self.mode in (NO_CHECKS, REVIEW_ONLY):
            return Decision(True)
        if self.mode == ALLOWLIST:
            if any(host_matches(rule, host, port) for rule in self.allowlist):
                return Decision(True)
            return Decision(False, "destination is not on the allowlist")
        with self._lock:
            action = self._actions.get(token or "")
        if action is None:
            return Decision(False, "no permit presented")
        covered = any(op == operation and host_matches(rule, host, port)
                      for op, rule in action.grants)
        if not covered:
            return Decision(False, f"permit does not cover {operation} to this destination",
                            action.name)
        if self.mode == ACTION_PERMIT and action.ended:
            return Decision(False, "the approved action has ended", action.name)
        if self._clock() > action.expires:
            return Decision(False, "permit expired", action.name)
        return Decision(True, "", action.name)
