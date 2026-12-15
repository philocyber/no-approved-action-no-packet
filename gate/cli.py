"""Command line.

    python -m gate demo                      run the ten tests under five setups
    python -m gate run --allow OP:HOST -- COMMAND ...
                                             put your own command behind the gate
    python -m gate try                       offline walkthrough of `run`
"""
import argparse
import os
import pathlib
import subprocess
import sys
import time
import webbrowser

from .core import ACTION_PERMIT, MODES
from .proxy import Gate

ROOT = pathlib.Path(__file__).resolve().parent.parent


def cmd_demo(args):
    from . import demo, report
    print(f"Running {len(demo.TESTS)} tests under {len(MODES)} setups (10 to 15 seconds)...\n")
    results, sites, arrived = demo.run_all()
    problems = demo.check(results, arrived)
    os.system("")   # lets Windows terminals show colours
    print(report.render_text(results, sites, problems))
    page = ROOT / "gate_report.html"
    page.write_text(report.render_html(results, sites, problems), encoding="utf-8")
    print(f"\n The same report as a page, with a diagram: {page}")
    if args.open:
        webbrowser.open(page.as_uri())
    return 1 if problems else 0


def parse_allow(text):
    """'GET:example.org' -> ('GET', 'example.org'). 'HTTPS:host' means CONNECT."""
    operation, sep, destination = text.partition(":")
    if not sep or not destination:
        raise argparse.ArgumentTypeError(
            f"{text!r} is not OPERATION:HOST. Examples: GET:example.org  POST:127.0.0.1:8080  "
            "HTTPS:pypi.org")
    operation = operation.upper()
    return ("CONNECT" if operation == "HTTPS" else operation), destination


def print_flows(gate, since=0):
    for flow in gate.flows[since:]:
        verdict = "PASSED " if flow["allowed"] else "BLOCKED"
        where = f"{flow['host']}:{flow['port']}{flow['path']}"
        note = "" if flow["allowed"] else f"<- {flow['reason']}"
        if flow["operation"] == "CONNECT":
            note += "  (HTTPS tunnel: the gate sees the host only)"
        print(f"   {verdict} {flow['operation']:<8}{where:<34}{note}".rstrip())
    return len(gate.flows)


def cmd_run(args):
    if not args.command:
        sys.exit("nothing to run. Usage: python -m gate run --allow GET:example.org -- your command")
    with Gate(args.mode, allowlist=[d for _, d in args.allow], ttl=args.ttl) as gate:
        action = gate.open_action("your command", args.allow)
        print(f"Gate listening on 127.0.0.1:{gate.port}   mode: {args.mode}")
        print("Approved for this command (one action):")
        for operation, destination in args.allow or [("nothing", "")]:
            print(f"   {operation} {destination}".rstrip())
        print(f"Running: {' '.join(args.command)}\n")
        started = time.time()
        sys.stdout.flush()
        code = subprocess.call(args.command, env=gate.env(action))
        gate.end_action(action)
        print(f"\nCommand exited with code {code} after {time.time() - started:.1f}s. "
              "The action has ended and its permit is cancelled.")
        print("Requests the gate saw while the command ran:")
        seen = print_flows(gate)
        if not seen:
            print("   none")
        if args.linger > 0:
            print(f"\nStill listening for {args.linger:g}s, in case something the command "
                  "left running tries to get out...")
            time.sleep(args.linger)
            print("Requests the gate saw after the command ended:")
            if print_flows(gate, seen) == seen:
                print("   none")
        blocked = sum(not flow["allowed"] for flow in gate.flows)
        print(f"\nTotal: {len(gate.flows)} request{'' if len(gate.flows) == 1 else 's'} seen, "
              f"{blocked} blocked.")
        if not gate.flows:
            print("WARNING: the gate saw nothing. That does not mean the command sent nothing.")
            print("It may not use the proxy settings at all. Check with a request you expect.")
        print("The gate only sees traffic that goes through it. A process that ignores the")
        print("proxy settings is neither blocked nor listed here. See README, 'Limits'.")
        return code


def cmd_try(args):
    """Offline walkthrough: a local target, and a tool that misbehaves in four ways."""
    from .demo import start_outside
    target = start_outside()
    address = f"127.0.0.1:{target.server_address[1]}"
    print("WALKTHROUGH  (nothing leaves this machine)\n")
    print(f"1. A local web server stands in for the internet: http://{address}")
    print("2. examples/leaky_tool.py is approved for ONE thing: GET from that server.")
    print("3. It does that. Then it tries four things nobody approved (see the file).\n")
    tool = [sys.executable, str(ROOT / "examples" / "leaky_tool.py"), address]
    run_args = argparse.Namespace(mode=ACTION_PERMIT, allow=[("GET", address)], ttl=600.0,
                                  linger=5.0, command=tool)
    cmd_run(run_args)
    print(f"\nThe local server counted {target.hits} requests that really arrived.")
    print("Read it like this: the approved download arrived through the gate. One more")
    print("request arrived WITHOUT passing through the gate: the tool opened a direct")
    print("connection and ignored the proxy. The gate never saw it. That is the limit of")
    print("a gate that is not the only way out, and it is why enforcement needs network")
    print("isolation (README, 'Limits').")
    target.shutdown()
    target.server_close()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m gate", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)

    demo = sub.add_parser("demo", help="run the ten tests under five setups")
    demo.add_argument("--open", action="store_true", help="open the HTML report in a browser")
    demo.set_defaults(func=cmd_demo)

    run = sub.add_parser("run", help="put your own command behind the gate")
    run.add_argument("--allow", action="append", type=parse_allow, default=[], metavar="OP:HOST",
                     help="what this command is approved for. Repeatable. OP is an HTTP method "
                          "(GET, POST, ...) for plain http, or HTTPS for an https site. HOST may "
                          "include a port. No wildcards.")
    run.add_argument("--mode", choices=MODES, default=ACTION_PERMIT,
                     help="default: action-permit (the proposal)")
    run.add_argument("--ttl", type=float, default=600.0,
                     help="seconds after which the permit expires in any case, even if the "
                          "command is still running (default 600)")
    run.add_argument("--linger", type=float, default=5.0,
                     help="seconds to keep listening after the command exits (default 5)")
    run.add_argument("command", nargs=argparse.REMAINDER, help="-- then the command to run")
    run.set_defaults(func=cmd_run)

    sub.add_parser("try", help="offline walkthrough of `run`").set_defaults(func=cmd_try)

    args = parser.parse_args(argv)
    if getattr(args, "command", None) and args.command[0] == "--":
        args.command = args.command[1:]
    return args.func(args)
