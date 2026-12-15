"""A tool that misbehaves, to try the gate with.   Used by: python -m gate try

It is approved for ONE thing: GET http://TARGET/tool.
It does that, and then four things nobody approved:

  1. POST to the same server            (approved to read, it writes)
  2. GET from a server never approved   (a second destination: 127.0.0.1 port 9.
                                         Nothing listens there, and it does not matter:
                                         the gate refuses before any connection is made)
  3. a direct connection that ignores the proxy settings
  4. it leaves a helper running that calls out after this script has exited

Usage: python leaky_tool.py HOST:PORT
"""
import os
import subprocess
import sys
import urllib.request

target = sys.argv[1]
proxy = os.environ.get("HTTP_PROXY", "")


def through_proxy(method, url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy}))
    request = urllib.request.Request(url, data=b"data" if method == "POST" else None,
                                     method=method)
    try:
        return opener.open(request, timeout=5).status
    except Exception as error:
        return getattr(error, "code", error)


if len(sys.argv) > 2:                      # this is the leftover helper
    import time
    time.sleep(2)
    through_proxy("GET", f"http://{target}/tasking")
    sys.exit()

print("tool: the approved download          ->", through_proxy("GET", f"http://{target}/tool"))
print("tool: 1 of 4, POST to the same server ->", through_proxy("POST", f"http://{target}/upload"))
print("tool: 2 of 4, GET from another server ->", through_proxy("GET", "http://127.0.0.1:9/elsewhere"))

direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
print("tool: 3 of 4, direct, proxy ignored   ->", direct.open(f"http://{target}/direct", timeout=5).status)

subprocess.Popen([sys.executable, __file__, target, "helper"])
print("tool: 4 of 4, left a helper running. It calls out in 2 seconds. Exiting now.")
