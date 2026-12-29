#!/usr/bin/env python3
"""The complete backend test of Hook as pods, over HTTP. Needs only Python 3.9 and its standard library.

    python3 deploy/pods/api-test.py --control http://127.0.0.1:9591 \\
        --copies http://127.0.0.1:8080,http://127.0.0.1:8081 --strict-copy http://127.0.0.1:8082

--copies     one or more running copies of the server, separated by commas (or HOOK_COPIES). Requests go to
             all of them in turn, so what one copy saves another one has to know. TRUSTED_PROXY_NETWORKS of
             these copies has to contain the address this test comes from, as for a load balancer.
             One copy is enough too; the output then says what that leaves out.
--strict-copy    one more copy on the same database, whose TRUSTED_PROXY_NETWORKS does not contain that address
             (or HOOK_STRICT_COPY), for example 198.51.100.0/24. To it, this test is an untrusted sender.
--without-proxies    instead of --strict-copy: leaves out the group about proxies, and says so. For servers
             that don't know TRUSTED_PROXY_NETWORKS yet; those need HOOK_TRUSTED_PROXY_HOPS=1.
--control    where the stand-ins of examples/pod_neighbours.rs take control calls (or POD_NEIGHBOURS_CONTROL).
--openapi    the contract to test against; default: openapi.yaml of this repository.
--ting-timeout   HOOK_TING_TIMEOUT_SECONDS of the copies (default 10), to make one Ting answer too late.
--verbose    prints every request.

The copies must use the stand-ins as Silicon Accounts and Ting (`pod_neighbours --settings` prints the settings).
Everything the test creates has new made-up names, so it can run again on the same database.
A machine that has only this repository and Docker builds the stand-ins with neighbours.Dockerfile, next to this file.

One line per group. A failure shows the request and the answer. Exit code 0 only when everything passed, every
operation of openapi.yaml was called, and no answer contradicted openapi.yaml. A run that called nothing fails.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import threading
import time
import traceback
import urllib.parse
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
UNKNOWN_ID = "00000000-0000-4000-8000-000000000000"


# --- openapi.yaml ----------------------------------------------------------------------------------------------------
# Python has no YAML reader of its own. This one reads what openapi.yaml uses: maps, lists, quoted and plain texts
# over several lines, `|` blocks, and short lists in brackets.

class Yaml:
    KEY = re.compile(r'("(?:[^"\\]|\\.)*"|\'(?:[^\']|\'\')*\'|[^\s"\'\[{&*!|>%@`#-][^#]*?|-[^\s][^#]*?)\s*:(?:\s+(.*))?$')

    def __init__(self, text):
        self.lines = [[len(line) - len(line.lstrip(" ")), line.strip()] for line in text.splitlines()
                      if line.strip() != "---"]
        self.raw = [line for line in text.splitlines() if line.strip() != "---"]
        self.at = 0

    def read(self):
        value = self.block(0)
        self.skip()
        if self.at < len(self.lines):
            raise ValueError(f"openapi.yaml: cannot read {self.lines[self.at][1]!r}")
        return value

    def skip(self):
        while self.at < len(self.lines) and (not self.lines[self.at][1] or self.lines[self.at][1].startswith("#")):
            self.at += 1

    def block(self, indent):
        self.skip()
        if self.lines[self.at][1].startswith("- "):
            return self.items(indent)
        return self.mapping(indent)

    def items(self, indent):
        found = []
        while True:
            self.skip()
            if self.at >= len(self.lines) or self.lines[self.at][0] != indent or not self.lines[self.at][1].startswith("- "):
                return found
            rest = self.lines[self.at][1][2:].strip()
            if self.KEY.match(rest):
                self.lines[self.at] = [indent + 2, rest]
                found.append(self.mapping(indent + 2))
            else:
                self.at += 1
                found.append(self.scalar(rest, indent))

    def mapping(self, indent):
        found = {}
        while True:
            self.skip()
            if self.at >= len(self.lines) or self.lines[self.at][0] != indent or self.lines[self.at][1].startswith("- "):
                return found
            match = self.KEY.match(self.lines[self.at][1])
            if not match:
                raise ValueError(f"openapi.yaml: cannot read {self.lines[self.at][1]!r}")
            key, rest = self.plain(match.group(1)), match.group(2)
            self.at += 1
            if rest:
                found[str(key)] = self.scalar(rest, indent)
                continue
            self.skip()
            deeper = self.at < len(self.lines) and (self.lines[self.at][0] > indent or (
                self.lines[self.at][0] == indent and self.lines[self.at][1].startswith("- ")))
            found[str(key)] = self.block(self.lines[self.at][0]) if deeper else None

    def scalar(self, text, indent):
        if text[0] in "|>":
            taken = []
            while self.at < len(self.lines) and (not self.lines[self.at][1] or self.lines[self.at][0] > indent):
                taken.append(self.raw[self.at].strip())
                self.at += 1
            return "\n".join(taken).strip() + "\n"
        while self.at < len(self.lines) and self.lines[self.at][1] and self.lines[self.at][0] > indent:
            text += " " + self.lines[self.at][1]
            self.at += 1
        return self.plain(text)

    def plain(self, text):
        text = text.strip()
        if text.startswith('"'):
            return json.loads(text)
        if text.startswith("'"):
            return text[1:-1].replace("''", "'")
        if text.startswith("["):
            return [self.plain(part) for part in text[1:-1].split(",") if part.strip()]
        if text in ("null", "~", "true", "false"):
            return {"true": True, "false": False}.get(text)
        return int(text) if re.fullmatch(r"-?\d+", text) else text


class Contract:
    """The operations of openapi.yaml, and whether an answer is one it describes."""

    def __init__(self, text):
        self.document = Yaml(text).read()
        self.operations = {}
        for path, item in self.document["paths"].items():
            for method in ("get", "post", "put", "patch", "delete"):
                operation = item.get(method)
                if operation is None:
                    continue
                pattern = re.sub(r"\{[^}]+\}", "[^/]+", path)
                self.operations[operation["operationId"]] = {
                    "method": method.upper(), "path": path, "pattern": re.compile(pattern + "/?"),
                    "protected": operation.get("security", self.document["security"]) != [],
                    "silicon": "{silicon}" in path,
                    "input": bool(operation.get("parameters") or item.get("parameters") or operation.get("requestBody")),
                    "responses": operation["responses"],
                }
        stated = len(re.findall(r"^ {6}operationId:", text, re.M))
        if stated != len(self.operations):
            raise ValueError(f"openapi.yaml has {stated} operations, but {len(self.operations)} were read")

    def find(self, method, path):
        path = re.sub(r"^/api/v[12](?=/silicon/)", "", path.split("?")[0])
        path = re.sub(r"^/api/v3/", "/v1/", path)
        found = [(op["path"].count("{"), name) for name, op in self.operations.items()
                 if op["pattern"].fullmatch(path) and (op["method"] == method or name == "receiveWebhook")]
        return min(found)[1] if found else None

    def resolve(self, node):
        while isinstance(node, dict) and "$ref" in node:
            target = self.document
            for part in node["$ref"].lstrip("#/").split("/"):
                target = target[part]
            node = target
        return node

    def problem(self, name, answer):
        """What openapi.yaml says differently about this answer, or None."""
        response = self.operations[name]["responses"].get(str(answer.status))
        if response is None:
            return f"status {answer.status} ({answer.code or 'no error code'}) is not listed for {name}"
        content = self.resolve(response).get("content")
        if not content:
            return None if not answer.raw else f"{name} {answer.status}: a body that is not described"
        kind, described = next(iter(content.items()))
        if not answer.headers.get("content-type", "").startswith(kind):
            return f"{name} {answer.status}: content type {answer.headers.get('content-type')!r}, not {kind}"
        if kind != "application/json":
            return None
        wrong = self.mismatch(described["schema"], answer.json, "body")
        return f"{name} {answer.status}: {wrong}" if wrong else None

    TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "integer": int, "null": type(None)}

    def mismatch(self, schema, value, where):
        schema = self.resolve(schema)
        if "oneOf" in schema:
            wrong = [self.mismatch(option, value, where) for option in schema["oneOf"]]
            return None if wrong.count(None) == 1 else f"{where} fits {wrong.count(None)} of the described forms: {wrong[0]}"
        for part in schema.get("allOf", []):
            wrong = self.mismatch(part, value, where)
            if wrong:
                return wrong
        if "const" in schema and value != schema["const"]:
            return f"{where} is {value!r}, not {schema['const']!r}"
        if "enum" in schema and value not in schema["enum"]:
            return f"{where} is {value!r}, not one of {schema['enum']}"
        kinds = schema.get("type", [])
        kinds = kinds if isinstance(kinds, list) else [kinds]
        if kinds and not any(isinstance(value, self.TYPES[kind]) and not (kind == "integer" and isinstance(value, bool))
                             for kind in kinds):
            return f"{where} is {type(value).__name__}, not {' or '.join(kinds)}"
        if isinstance(value, dict):
            return self.object_mismatch(schema, value, where)
        if isinstance(value, list):
            if len(value) > schema.get("maxItems", len(value)) or len(value) < schema.get("minItems", 0):
                return f"{where} has {len(value)} items"
            for index, item in enumerate(value):
                wrong = self.mismatch(schema.get("items", {}), item, f"{where}[{index}]")
                if wrong:
                    return wrong
        if isinstance(value, str):
            if not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value)):
                return f"{where} has {len(value)} characters"
            if "pattern" in schema and not re.search(schema["pattern"], value):
                return f"{where} {value!r} does not match {schema['pattern']}"
            shape = {"uuid": r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", "uri": r"[a-z]+://\S+",
                     "date-time": r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)"}.get(schema.get("format"))
            if shape and not re.fullmatch(shape, value):
                return f"{where} {value!r} is not a {schema['format']}"
        if isinstance(value, int) and value < schema.get("minimum", value):
            return f"{where} is {value}"
        return None

    def object_mismatch(self, schema, value, where):
        missing = [name for name in schema.get("required", []) if name not in value]
        if missing:
            return f"{where} has no {', '.join(missing)}"
        described = dict(schema.get("properties", {}))
        for part in schema.get("allOf", []):
            described.update(self.resolve(part).get("properties", {}))
        if schema.get("additionalProperties") is False or schema.get("unevaluatedProperties") is False:
            extra = [name for name in value if name not in described]
            if extra:
                return f"{where} has {', '.join(extra)}, which is not described"
        for name, item in value.items():
            if name in described:
                wrong = self.mismatch(described[name], item, f"{where}.{name}")
                if wrong:
                    return wrong
        return None


# --- Requests --------------------------------------------------------------------------------------------------------

class Answer:
    def __init__(self, request, status, headers, raw):
        self.request, self.status, self.headers, self.raw = request, status, headers, raw
        try:
            self.json = json.loads(raw) if raw else None
        except ValueError:
            self.json = None

    @property
    def code(self):
        error = self.json.get("error") if isinstance(self.json, dict) else None
        return error.get("code") if isinstance(error, dict) else None

    @property
    def items(self):
        return self.json["items"] if isinstance(self.json, dict) and "items" in self.json else []

    def __str__(self):
        text = self.raw.decode(errors="replace")
        return f"{self.request} -> {self.status} {text if len(text) <= 600 else text[:600] + '...'}"


def request(base, method, path, headers=None, body=None, timeout=40):
    """One HTTP request. An answer sent before the whole body was read still counts."""
    where = urllib.parse.urlsplit(base)
    connection = http.client.HTTPConnection(where.hostname, where.port, timeout=timeout)
    try:
        connection.putrequest(method, path, skip_accept_encoding=True)
        sent = headers.items() if isinstance(headers, dict) else (headers or [])
        for name, value in sent:
            connection.putheader(name, value)
        if body is not None or method in ("POST", "PUT", "PATCH"):
            connection.putheader("Content-Length", str(len(body or b"")))
        try:
            connection.endheaders(body or None)
        except (BrokenPipeError, ConnectionResetError):
            pass
        response = connection.getresponse()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, response.read()
    finally:
        connection.close()


class Person:
    def __init__(self, name, kind, account, handle, custodian=None):
        self.name, self.kind, self.uuid, self.id, self.custodian = name, kind, account, handle, custodian
        self.token = None


class Stop(Exception):
    """A step the rest of a group needs did not work."""


class Test:
    def __init__(self, options, contract):
        self.copies = [url.strip().rstrip("/") for url in options.copies.split(",") if url.strip()]
        # The strict copy gets a request only when a check asks for it by this number.
        self.strict = len(self.copies)
        self.bases = self.copies + ([options.strict_copy.rstrip("/")] if options.strict_copy else [])
        self.control_url, self.verbose = options.control.rstrip("/"), options.verbose
        self.ting_timeout, self.contract = options.ting_timeout, contract
        self.turn, self.lock = 0, threading.Lock()
        self.called = {name: set() for name in contract.operations}
        self.deviations, self.groups, self.failures = {}, [], None
        self.requests = 0
        self.run = uuid.uuid4().hex[:8]
        self.people = {}
        # Events whose sends Ting refused or lost on purpose: more than one arrival is right for them.
        self.disturbed = set()

    # Checks

    def group(self, name, work):
        self.failures, self.checks = [], 0
        started = time.time()
        try:
            work(self)
        except Stop as stop:
            self.failures.append(f"stopped, the rest of this group did not run: {stop}")
            self.checks += 1
        except Exception:  # noqa: BLE001 - any error is a failed check, and the other groups still run
            self.failures.append("stopped by an error, the rest of this group did not run:\n"
                                 + traceback.format_exc(limit=-4).rstrip())
            self.checks += 1
        failed = len(self.failures)
        self.groups.append((name, self.checks, failed))
        print(f"{'FAIL' if failed else 'ok  '} {name:<34} {self.checks - failed:>4} of {self.checks:>4}"
              f"   {time.time() - started:5.1f} s", flush=True)
        for failure in self.failures:
            print("     - " + failure.replace("\n", "\n       "), flush=True)

    def check(self, label, fine, detail=None):
        self.checks += 1
        if not fine:
            self.failures.append(label if detail is None else f"{label}\n{detail}")
        return bool(fine)

    def need(self, label, fine, detail=None):
        if not self.check(label, fine, detail):
            raise Stop(label)

    def expect(self, label, answer, status, code=None):
        wanted = status if isinstance(status, tuple) else (status,)
        fine = answer.status in wanted and (code is None or answer.code == code)
        self.check(label, fine, f"expected {' or '.join(map(str, wanted))}{' ' + code if code else ''}\n{answer}")
        return answer

    def must(self, label, answer, status):
        self.expect(label, answer, status)
        if answer.status != status:
            raise Stop(label)
        return answer

    # Requests to Hook

    def call(self, method, path, who=None, body=None, headers=None, raw=None, copy=None, token=None, idem=None):
        """`who` signs in as a person, `idem` is an idempotency key (True: a new one), `copy` picks one copy."""
        with self.lock:
            if copy is None:
                copy = self.turn % len(self.copies)
                self.turn += 1
            self.requests += 1
        sent = dict(headers or {})
        token = token or (who.token if who else None)
        if token:
            sent["Authorization"] = f"Bearer {token}"
        if idem:
            sent["Idempotency-Key"] = f"pod-test-{uuid.uuid4()}" if idem is True else idem
        payload = raw
        if body is not None:
            payload = json.dumps(body).encode()
            sent.setdefault("Content-Type", "application/json")
        shown = f"copy {copy + 1}: {method} {path}"
        if token:
            shown += f" as {who.name if who and token == who.token else 'a special token'}"
        if body is not None:
            shown += f" {json.dumps(body)[:300]}"
        status, answered, content = request(self.bases[copy], method, path, sent, payload)
        answer = Answer(shown, status, answered, content)
        if self.verbose:
            print(f"       {answer}"[:400], flush=True)
        name = self.contract.find(method, path)
        if name:
            problem = self.contract.problem(name, answer)
            if self.contract.operations[name]["protected"] and "no-store" not in answered.get("cache-control", ""):
                problem = problem or f"{name}: an answer that may be stored, Cache-Control {answered.get('cache-control')!r}"
            with self.lock:
                self.called[name].add(status)
                if problem:
                    # The place inside a list and the value do not make it another problem.
                    self.deviations.setdefault(re.sub(r"\[\d+\]|'[^']*'", "", problem), (problem, answer))
        return answer

    def everywhere(self, label, method, path, who=None, status=200, code=None, **more):
        """The same request to every copy; all must answer alike."""
        return [self.expect(f"{label} (copy {copy + 1})", self.call(method, path, who, copy=copy, **more), status, code)
                for copy in range(len(self.copies))]

    def together(self, *calls):
        """Runs calls at the same moment, spread over the copies."""
        with concurrent.futures.ThreadPoolExecutor(len(calls)) as pool:
            return [future.result() for future in [pool.submit(call) for call in calls]]

    # The stand-ins

    def control(self, method, path, body=None):
        payload = json.dumps(body).encode() if body is not None else None
        status, _, raw = request(self.control_url, method, "/_control" + path, {"Content-Type": "application/json"}, payload)
        if status != 200:
            raise Stop(f"the stand-ins answered {status} to {path}: {raw[:300]!r}")
        return json.loads(raw)

    def person(self, name, kind="carbon", custodian=None):
        short = "c" if kind == "carbon" else "si"
        person = Person(name, kind, str(uuid.uuid4()), f"{short}:pod-{name}-{self.run}", custodian)
        self.control("POST", "/accounts/add", {"kind": kind, "uuid": person.uuid, "id": person.id,
                                               "custodian": custodian.uuid if custodian else None})
        person.token = self.token(person)
        self.people[name] = person
        return person

    def token(self, person, signed_by=None, **claims):
        return self.control("POST", "/accounts/token",
                            {"uuid": person.uuid, "claims": claims, "signed_by": signed_by})["access_token"]

    def mode(self, neighbour, mode="normal", **more):
        self.control("POST", f"/{neighbour}/mode", {"mode": mode, **more})

    def ting(self, person=None, key=None):
        query = {name: value for name, value in (("for", person and person.uuid), ("key", key)) if value}
        return self.control("GET", "/ting/received?" + urllib.parse.urlencode(query))

    def accounts_event(self, kind, data, copy=None, path="/webhook", **more):
        """A webhook signed as Silicon Accounts signs it."""
        signed = self.control("POST", "/accounts/webhook", {"type": kind, "data": data, **more})
        return self.call("POST", path, headers=signed["headers"], raw=signed["body"].encode(), copy=copy)

    # Hooks and provider webhooks

    def hook(self, silicon, who=None, name="Provider", **more):
        body = {"name": name, **more}
        answer = self.must(f"create the hook {name}", self.call("POST", f"/api/v3/silicons/{silicon.id}/hooks",
                                                                who or silicon, body, idem=True), 201)
        return answer.json

    def open_hook(self, silicon, name="Open"):
        return self.hook(silicon, name=name, signature={"required": False})

    @staticmethod
    def address(hook):
        return urllib.parse.urlsplit(hook["endpoint_url"]).path

    def provide(self, hook, body=b'{"made":"up"}', secret=None, headers=None, method="POST", path=None, **more):
        """One provider webhook; with `secret`, signed as Hook expects by default (Standard Webhooks)."""
        sent = {"Content-Type": "application/json"}
        if secret:
            sent.update(standard_signature(secret, body))
        sent.update(headers or {})
        return self.call(method, path or self.address(hook), headers=sent, raw=body, **more)

    def events(self, silicon, who=None, query=""):
        found, cursor = [], None
        while True:
            page = self.call("GET", f"/api/v3/silicons/{silicon.id}/events?limit=100{query}"
                             + (f"&cursor={urllib.parse.quote(cursor)}" if cursor else ""), who or silicon)
            if page.status != 200:
                raise Stop(f"could not list events: {page}")
            found += page.items
            cursor = page.json["next_cursor"]
            if not cursor:
                return found

    def sends(self, person):
        """What Ting received for one recipient, by Hook event."""
        found = {}
        for send in self.ting(person)["sends"]:
            found.setdefault(send["body"]["data"]["data"]["metadata"]["id"], []).append(send)
        return found

    def wait(self, what, seconds):
        """Asks `what` until it says yes."""
        end = time.time() + seconds
        while True:
            answer = what()
            if answer or time.time() > end:
                return answer
            time.sleep(0.4)

    def delivered(self, person, events, seconds=45):
        """Waits until Ting accepted all these events for this recipient."""
        return self.wait(lambda: all(any(send["status"] == 202 for send in self.sends(person).get(event, []))
                                     for event in events), seconds + 1.5 * len(events))


def standard_signature(secret, body, message=None, at=None):
    message, at = message or f"msg_{uuid.uuid4().hex}", str(at or int(time.time()))
    digest = hmac.new(secret.encode(), f"{message}.{at}.".encode() + body, hashlib.sha256).digest()
    return {"webhook-id": message, "webhook-timestamp": at,
            "webhook-signature": "v1," + base64.b64encode(digest).decode()}


# --- Groups ----------------------------------------------------------------------------------------------------------

def system(t):
    served = t.everywhere("the contract is served", "GET", "/api/openapi.yaml")
    with open(t.contract.path, encoding="utf-8") as file:
        text = file.read()
    t.check("every copy serves this openapi.yaml", all(answer.raw.decode() == text for answer in served))
    for answer in t.everywhere("plain health", "GET", "/health"):
        t.check("plain ok", answer.raw == b"ok", answer)
    t.everywhere("alive", "GET", "/healthz")
    for answer in t.everywhere("ready", "GET", "/readyz"):
        t.check("ready, with Ting on", answer.json == {"status": "ready", "delivery": {"ting": "enabled"}}, answer)
    for answer in t.everywhere("version", "GET", "/api/v3/version"):
        t.check("the version is the contract's", answer.json["version"] == t.contract.document["info"]["version"], answer)
    offered = {"Silicon-Hook-Supported-API-Versions": "v3,v2"}
    chosen = t.expect("versions: v3 is chosen", t.call("GET", "/api/version", headers=offered), 200)
    t.check("and named in the header", chosen.headers.get("silicon-hook-api-version") == "v3", chosen)
    t.expect("versions: without a wish", t.call("GET", "/api/version"), 200)
    t.expect("versions: nothing in common", t.call("GET", "/api/version", headers={**offered, **{
        "Silicon-Hook-Supported-API-Versions": "v2,v1"}}), 406, "api_version_unsupported")
    t.expect("versions: an empty list", t.call("GET", "/api/version", headers={
        "Silicon-Hook-Supported-API-Versions": " , "}), 400)
    contracts = t.expect("contracts", t.call("GET", "/api/contracts"), 200)
    t.check("v3 is active, v2 and v1 ended", [(item["api_version"], item["status"]) for item in
            contracts.json["contracts"]] == [("v3", "active"), ("v2", "sunset"), ("v1", "sunset")], contracts)
    for answer in t.everywhere("how to sign in", "GET", "/api/v3/auth/accounts"):
        t.check("sign-in names app and audience", answer.json["app_id"] == answer.json["token"]["audience"] == "hook"
                and answer.json["delivery"] == "ting", answer)
        t.check("and no secret", "sa_app_" not in answer.raw.decode() and "whsec_" not in answer.raw.decode())
    for path in ("/api/v1/silicons", "/api/v2/silicons/si:any/hooks", "/api/v2/auth/login"):
        t.expect(f"{path} has ended", t.call("GET", path), 410, "api_version_sunset")
    t.expect("an unknown address", t.call("GET", "/does-not-exist"), 404, "not_found")
    t.expect("a wrong method", t.call("POST", "/healthz"), 405, "method_not_allowed")
    t.expect("pinned to v3", t.call("GET", "/api/v3/version", headers={"Silicon-Hook-API-Version": "v3"}), 200)
    t.expect("pinned to v2", t.call("GET", "/api/v3/version", headers={"Silicon-Hook-API-Version": "v2"}), 400,
             "api_version_mismatch")
    named = t.call("GET", "/healthz", headers={"X-Request-Id": "pod-test-1"})
    t.check("keeps the request id", named.headers.get("x-request-id") == "pod-test-1", named)


def people(t):
    """Alice looks after Cos and Dev; Dave looks after Ext; Bob gets a manage grant, Vera a view grant; Carol gets none."""
    for name in ("alice", "bob", "carol", "dave", "vera"):
        t.person(name)
    everybody = t.people
    t.person("cos", "silicon", everybody["alice"])
    t.person("dev", "silicon", everybody["alice"])
    t.person("ext", "silicon", everybody["dave"])


def sign_in(t):
    people(t)
    for person in t.people.values():
        for answer in t.everywhere(f"{person.name} is signed in", "GET", "/api/v3/auth/status", person):
            t.check(f"{person.name} is who the token says", answer.json == {
                "authenticated": True, "app_id": "hook", "uuid": person.uuid, "id": person.id, "kind": person.kind}, answer)
    cos, now = t.people["cos"], int(time.time())
    refused = {
        "token_wrong_audience": t.token(cos, aud="briefcase"),
        "token_wrong_issuer": t.token(cos, iss="https://accounts.example.com"),
        "token_expired": t.token(cos, exp=now - 3600),
        "token_missing_claim": t.token(cos, fid=None),
        "token_unknown_key": t.token(cos, signed_by="unknown_key"),
        "token_bad_signature": t.token(cos, signed_by="wrong_key"),
        "token_malformed": "not-a-token",
    }
    for code, token in refused.items():
        for answer in t.everywhere(code, "GET", "/api/v3/auth/status", token=token, status=401, code=code):
            t.check(f"{code} says how to sign in", "www-authenticate" in answer.headers, answer)
    for value in ("Basic bWFkZTp1cA==", "Bearer", "Bearer two words"):
        t.expect(f"Authorization: {value}", t.call("GET", "/api/v3/auth/status", headers={"Authorization": value}), 401)
    ended = t.token(cos)
    t.everywhere("a second sign-in", "GET", "/api/v3/auth/status", token=ended)
    t.control("POST", "/accounts/end-token", {"token": ended})
    t.everywhere("ended in Silicon Accounts", "GET", "/api/v3/auth/status", token=ended, status=401, code="session_ended")
    t.everywhere("the first sign-in goes on", "GET", "/api/v3/auth/status", cos)


def sample_calls(silicon, hook, event, account):
    """One request per operation about one Silicon: name -> (method, path, body, needs an idempotency key)."""
    base = f"/api/v3/silicons/{silicon.id}"
    one = f"{base}/hooks/{hook}"
    return {
        "getAccess": ("GET", f"{base}/access", None, False),
        "grantAccess": ("PUT", f"{base}/access/{account.id}", {"level": "view"}, False),
        "revokeAccess": ("DELETE", f"{base}/access/{account.id}", None, False),
        "getAllowList": ("GET", f"{base}/allow-list", None, False),
        "allowAccount": ("PUT", f"{base}/allow-list/{account.id}", None, False),
        "disallowAccount": ("DELETE", f"{base}/allow-list/{account.id}", None, False),
        "listHooks": ("GET", f"{base}/hooks", None, False),
        "createHook": ("POST", f"{base}/hooks", {"name": "Not allowed"}, True),
        "setHooksEnabled": ("PATCH", f"{base}/hooks", {"hook_ids": [hook], "enabled": False}, False),
        "connectAccountsUpdates": ("POST", f"{base}/hooks/accounts", None, True),
        "getHook": ("GET", one, None, False),
        "updateHook": ("PATCH", one, {"name": "Not allowed"}, False),
        "deleteHook": ("DELETE", one, None, False),
        "restoreHook": ("POST", f"{one}/restore", None, True),
        "rotateHookSecret": ("POST", f"{one}/secret/rotate", None, True),
        "rotateHookEndpoint": ("POST", f"{one}/endpoint/rotate", None, True),
        "listHookEvents": ("GET", f"{one}/events", None, False),
        "listHookBlockedRequests": ("GET", f"{one}/blocked-requests", None, False),
        "listEvents": ("GET", f"{base}/events", None, False),
        "getEvent": ("GET", f"{base}/events/{event}", None, False),
        "listBlockedRequests": ("GET", f"{base}/blocked-requests", None, False),
        "getPublicationStatus": ("GET", f"{base}/events/{event}/publication", None, False),
        "getObserverSubscription": ("GET", f"{base}/delivery/subscription", None, False),
        "observeSilicon": ("POST", f"{base}/delivery/subscription", None, False),
        "stopObservingSilicon": ("DELETE", f"{base}/delivery/subscription", None, False),
    }


READS = ("getAccess", "listHooks", "getHook", "listHookEvents", "listHookBlockedRequests", "listEvents", "getEvent",
         "listBlockedRequests", "getPublicationStatus")
OWNER_ONLY = ("grantAccess", "revokeAccess", "getAllowList", "allowAccount", "disallowAccount", "connectAccountsUpdates")
HOOK_CHANGES = ("createHook", "setHooksEnabled", "updateHook", "deleteHook", "restoreHook", "rotateHookSecret",
                "rotateHookEndpoint")


def refusals(t):
    """Every operation without a sign-in and with somebody else's; afterwards nothing may have changed."""
    p = t.people
    cos = p["cos"]
    hook = t.open_hook(cos, "Untouched")
    event = t.must("one event", t.provide(hook), 200).json["receipt_id"]
    before = t.call("GET", f"/api/v3/silicons/{cos.id}/hooks/{hook['id']}", cos).json
    calls = sample_calls(cos, hook["id"], event, p["carol"])
    calls.update({"authStatus": ("GET", "/api/v3/auth/status", None, False),
                  "listSilicons": ("GET", "/api/v3/silicons", None, False),
                  "deliveryStatus": ("GET", "/api/v3/delivery", None, False),
                  "enrolRecipient": ("POST", "/api/v3/delivery/recipient", None, False)})
    protected = {name for name, op in t.contract.operations.items() if op["protected"]}
    t.check("the test has a request for every protected operation", protected == set(calls), protected ^ set(calls))
    ended = t.token(cos)
    t.control("POST", "/accounts/end-token", {"token": ended})
    for name, (method, path, body, idem) in calls.items():
        t.expect(f"{name} without a sign-in", t.call(method, path, body=body, idem=idem), 401, "unauthenticated")
        t.expect(f"{name} with an ended sign-in", t.call(method, path, body=body, idem=idem, token=ended), 401, "session_ended")
        if not t.contract.operations[name]["silicon"] or name == "stopObservingSilicon":
            continue
        for who in ("carol", "dave", "dev", "ext"):
            t.expect(f"{name} by {who}, who has no access", t.call(method, path, p[who], body, idem=idem), 403, "no_access")
    after = t.call("GET", f"/api/v3/silicons/{cos.id}/hooks/{hook['id']}", cos).json
    t.check("nothing changed", before == after, f"{before}\n{after}")
    listed = t.call("GET", f"/api/v3/silicons/{cos.id}/hooks", cos)
    t.check("nothing was created", [item["id"] for item in listed.items] == [hook["id"]], listed)


def hooks(t):
    p = t.people
    cos, base = p["cos"], f"/api/v3/silicons/{p['cos'].id}/hooks"
    made = t.hook(cos, name="Shop", description="Orders ✓", time_zone="Asia/Kolkata")
    one = f"{base}/{made['id']}"
    t.check("a new secret", re.fullmatch(r"v1\.[A-Za-z0-9]{32}", made["signing_secret"] or ""), made)
    t.check("made by the Silicon", made["created_by"] == {"uuid": cos.uuid, "kind": "silicon", "id": cos.id}, made)
    for answer in t.everywhere("every copy knows the hook", "GET", one, cos):
        t.check("without its secret", answer.json == {name: value for name, value in made.items() if name != "signing_secret"},
                answer)
    by_uuid = t.expect("the Silicon by its uuid", t.call("GET", f"/api/v3/silicons/{cos.uuid}/hooks/{made['id']}", cos), 200)
    t.check("is the same hook", by_uuid.json["id"] == made["id"])

    changed = t.expect("change it", t.call("PATCH", one, cos, {"name": "Shop 2", "description": None, "time_zone": "UTC"}), 200)
    t.check("the changes are there", (changed.json["name"], changed.json["description"], changed.json["time_zone"])
            == ("Shop 2", None, "UTC"), changed)
    for answer in t.everywhere("every copy sees the change", "GET", one, cos):
        t.check("the new name", answer.json["name"] == "Shop 2", answer)

    # Creating again with the same idempotency key, at another copy and at the same moment.
    key, body = f"pod-test-{uuid.uuid4()}", {"name": "Once"}
    answers = [t.call("POST", base, cos, body, idem=key, copy=copy) for copy in range(len(t.copies))]
    answers += t.together(*[lambda: t.call("POST", base, cos, body, idem=key)] * 4)
    t.check("the same key returns the same hook", all(answer.status == 201 for answer in answers)
            and len({answer.json["id"] for answer in answers}) == 1, "\n".join(map(str, answers)))
    t.check("and the same secret", len({answer.json.get("signing_secret") for answer in answers if answer.json}) == 1)
    t.expect("the same key with another name", t.call("POST", base, cos, {"name": "Twice"}, idem=key), 409, "idempotency_conflict")
    race = f"pod-test-{uuid.uuid4()}"
    answers = t.together(*[lambda: t.call("POST", base, cos, {"name": "Race"}, idem=race)] * 6)
    t.check("six at the same moment make one hook", {answer.status for answer in answers} == {201}
            and len({answer.json["id"] for answer in answers}) == 1, "\n".join(map(str, answers)))
    listed = t.call("GET", base, cos)
    names = [item["name"] for item in listed.items]
    t.check("each is there once", names.count("Once") == names.count("Race") == 1 and "Twice" not in names, names)
    t.check("newest first", [item["created_at"] for item in listed.items]
            == sorted((item["created_at"] for item in listed.items), reverse=True), listed)

    # Several at once
    ids = [answers[0].json["id"], made["id"]]
    off = t.expect("disable two", t.call("PATCH", base, cos, {"hook_ids": ids, "enabled": False}), 200)
    t.check("both are disabled, in the order asked", [(item["id"], item["status"]) for item in off.items]
            == [(hook, "disabled") for hook in ids], off)
    t.expect("enable them", t.call("PATCH", base, cos, {"hook_ids": ids, "enabled": True}), 200)

    # Delete and restore
    t.expect("restoring what is not deleted", t.call("POST", f"{one}/restore", cos, idem=True), 409, "state_conflict")
    t.expect("delete", t.call("DELETE", one, cos), 204)
    t.expect("delete again", t.call("DELETE", one, cos), 204)
    for answer in t.everywhere("lists leave it out", "GET", base, cos):
        t.check("a deleted hook is not listed", made["id"] not in [item["id"] for item in answer.items], answer)
    kept = [item for item in t.call("GET", f"{base}?include_deleted=true", cos).items if item["id"] == made["id"]]
    t.check("unless asked for", kept and kept[0]["status"] == "deleted" and kept[0]["recoverable_until"], kept)
    t.expect("changing a deleted hook", t.call("PATCH", one, cos, {"name": "No"}), 409)
    t.expect("disabling a deleted hook", t.call("PATCH", base, cos, {"hook_ids": [made["id"]], "enabled": False}), 409)
    t.expect("a new secret for a deleted hook", t.call("POST", f"{one}/secret/rotate", cos, idem=True), 409)
    key = f"pod-test-{uuid.uuid4()}"
    for copy in range(len(t.copies)):
        restored = t.expect("restore, and again with the same key", t.call("POST", f"{one}/restore", cos, idem=key, copy=copy), 200)
        t.check("the address is the old one", restored.json["endpoint_url"] == made["endpoint_url"]
                and restored.json["status"] == "active", restored)

    # The hook for the Silicon's own Accounts events
    first = t.expect("connect Accounts updates", t.call("POST", f"{base}/accounts", cos, idem=True), 200)
    again = t.expect("connect again", t.call("POST", f"{base}/accounts", p["alice"], idem=True), 200)
    t.check("it is one hook", first.json["hook"]["id"] == again.json["hook"]["id"], again)
    own = first.json["hook"]
    secret = f"whsec_made-up-{t.run}"
    t.expect("store its secret", t.call("PATCH", f"{base}/{own['id']}", cos, {"signature": {"secret": secret}}), 200)
    signed = t.control("POST", "/accounts/raw-webhook", {"body": '{"event_id":"evt_x","type":"ping","data":{}}', "secret": secret})
    receipt = t.expect("an event signed by Accounts", t.provide(own, signed["body"].encode(), headers=signed["headers"]), 200)
    t.expect("is accepted as an event", t.call("GET", f"/api/v3/silicons/{cos.id}/events/{receipt.json['receipt_id']}", cos), 200)


def wrong_input(t):
    p = t.people
    cos, alice = p["cos"], p["alice"]
    base = f"/api/v3/silicons/{cos.id}"
    hook = t.hook(cos, name="Checked")
    one, unknown = f"{base}/hooks/{hook['id']}", f"{base}/hooks/{UNKNOWN_ID}"
    text = {"Content-Type": "text/plain"}
    typed = {"Content-Type": "application/json"}

    def create(label, body, status, code=None, **more):
        t.expect(f"create with {label}", t.call("POST", f"{base}/hooks", cos, body, **{"idem": True, **more}), status, code)

    create("no idempotency key", {"name": "x"}, 400, "missing_required_header", idem=None)
    create("a short idempotency key", {"name": "x"}, 422, "invalid_idempotency_key", idem="short")
    create("plain text", None, 415, "unsupported_media_type", raw=b"name", headers=text)
    create("broken JSON", None, 400, "invalid_json", raw=b'{"name":', headers=typed)
    create("no name", {}, 422)
    create("an empty name", {"name": ""}, 422, "invalid_name")
    create("a name of 201 characters", {"name": "x" * 201}, 422, "invalid_name")
    create("a description of 2001 characters", {"name": "x", "description": "y" * 2001}, 422, "invalid_description")
    create("an unknown field", {"name": "x", "colour": "red"}, 422)
    create("an unknown time zone", {"name": "x", "time_zone": "Mars/Olympus"}, 422, "invalid_time_zone")
    create("an unknown algorithm", {"name": "x", "signature": {"algorithm": "MD5"}}, 422)
    create("a broken expression", {"name": "x", "signature": {"payload": "concat("}}, 422)
    create("an asymmetric algorithm without a key", {"name": "x", "signature": {"algorithm": "Ed25519"}}, 422)
    create("an empty secret", {"name": "x", "signature": {"secret": ""}}, 422)
    create("a body over 64 KiB", {"name": "x", "description": "y" * 70_000}, 413, "payload_too_large")

    t.expect("an empty change", t.call("PATCH", one, cos, {}), 422, "empty_update")
    t.expect("an unknown field in a change", t.call("PATCH", one, cos, {"colour": "red"}), 422)
    t.expect("a change in plain text", t.call("PATCH", one, cos, raw=b"x", headers=text), 415)
    t.expect("a change in broken JSON", t.call("PATCH", one, cos, raw=b"{", headers=typed), 400, "invalid_json")
    t.expect("an unknown hook", t.call("PATCH", unknown, cos, {"name": "x"}), 404, "not_found")
    for label, body, status in (("no hooks", {"hook_ids": [], "enabled": True}, 422),
                                ("a hook twice", {"hook_ids": [hook["id"]] * 2, "enabled": True}, 422),
                                ("an unknown hook", {"hook_ids": [hook["id"], UNKNOWN_ID], "enabled": False}, 404),
                                ("no state", {"hook_ids": [hook["id"]]}, 422)):
        t.expect(f"switch {label}", t.call("PATCH", f"{base}/hooks", cos, body), status)
    t.check("a refused switch changes nothing", t.call("GET", one, cos).json["status"] == "active")

    for label, method, path, idem in (
            ("read", "GET", "", False), ("delete", "DELETE", "", False), ("restore", "POST", "/restore", True),
            ("new secret", "POST", "/secret/rotate", True), ("new address", "POST", "/endpoint/rotate", True)):
        t.expect(f"{label}: an unknown hook", t.call(method, unknown + path, cos, idem=idem), 404, "not_found")
        t.expect(f"{label}: not a hook id", t.call(method, f"{base}/hooks/not-an-id{path}", cos, idem=idem), 422, "invalid_hook_id")
        if idem:
            t.expect(f"{label}: no idempotency key", t.call(method, one + path, cos), 400, "missing_required_header")
            t.expect(f"{label}: a body where none belongs", t.call(method, one + path, cos, {}, idem=True), 400,
                     "unexpected_request_body")
    t.expect("connect Accounts updates: no idempotency key", t.call("POST", f"{base}/hooks/accounts", cos), 400)
    t.expect("list: include_deleted=maybe", t.call("GET", f"{base}/hooks?include_deleted=maybe", cos), 422, "invalid_query")

    for collection in ("events", "blocked-requests", f"hooks/{hook['id']}/events", f"hooks/{hook['id']}/blocked-requests"):
        for query in ("limit=0", "limit=10001", "limit=many", "cursor=made-up"):
            t.expect(f"{collection}?{query}", t.call("GET", f"{base}/{collection}?{query}", cos), 422)
    t.expect("history: not a hook id", t.call("GET", f"{base}/events?hook_id=nothing", cos), 422)
    t.expect("history of one hook with another hook's filter",
             t.call("GET", f"{base}/hooks/{hook['id']}/events?hook_id={UNKNOWN_ID}", cos), 422)
    for suffix in ("", "/publication"):
        t.expect(f"an unknown event{suffix}", t.call("GET", f"{base}/events/{UNKNOWN_ID}{suffix}", cos), 404, "not_found")
        t.expect(f"not an event id{suffix}", t.call("GET", f"{base}/events/nothing{suffix}", cos), 422, "invalid_event_id")

    for path in ("access", "allow-list", "hooks", "events", "blocked-requests", "delivery/subscription"):
        t.expect(f"{path} of an unknown Silicon", t.call("GET", f"/api/v3/silicons/si:nobody-{t.run}/{path}", alice), 404,
                 "silicon_not_found")
        t.expect(f"{path} of a Carbon", t.call("GET", f"/api/v3/silicons/{alice.id}/{path}", alice), 404, "not_a_silicon")
    t.expect("not an account id", t.call("GET", "/api/v3/silicons/not%20an%20id/hooks", alice), 422, "invalid_account")
    t.expect("observe an unknown Silicon", t.call("POST", f"/api/v3/silicons/si:nobody-{t.run}/delivery/subscription", alice), 404, "silicon_not_found")
    t.expect("stop observing an unknown Silicon", t.call("DELETE", f"/api/v3/silicons/si:nobody-{t.run}/delivery/subscription", alice), 404)

    access, allowed = f"{base}/access", f"{base}/allow-list"
    bob = p["bob"].id
    for label, account, body, status, code in (
            ("an unknown level", bob, {"level": "admin"}, 422, "invalid_level"),
            ("no level", bob, {}, 422, None), ("an unknown field", bob, {"level": "view", "until": "x"}, 422, None),
            ("an unknown account", f"c:nobody-{t.run}", {"level": "view"}, 404, "account_not_found"),
            ("the custodian", alice.id, {"level": "view"}, 409, "already_has_access"),
            ("the Silicon itself", cos.id, {"level": "view"}, 409, "already_has_access"),
            ("a Silicon that did not allow it", p["ext"].id, {"level": "view"}, 403, "silicon_not_reachable")):
        t.expect(f"grant: {label}", t.call("PUT", f"{access}/{account}", cos, body), status, code)
    t.expect("grant in plain text", t.call("PUT", f"{access}/{bob}", cos, raw=b"view", headers=text), 415)
    t.expect("grant in broken JSON", t.call("PUT", f"{access}/{bob}", cos, raw=b"{", headers=typed), 400)
    t.expect("revoke what was not granted", t.call("DELETE", f"{access}/{bob}", cos), 404, "grant_not_found")
    t.expect("allow itself", t.call("PUT", f"{allowed}/{cos.id}", cos), 409, "cannot_allow_self")
    t.expect("allow an unknown account", t.call("PUT", f"{allowed}/c:nobody-{t.run}", cos), 404, "account_not_found")
    t.expect("disallow who is not on the list", t.call("DELETE", f"{allowed}/{bob}", cos), 404, "not_allowed")
    t.expect("enrol with a body", t.call("POST", "/api/v3/delivery/recipient", cos, {}), 400, "unexpected_request_body")

    t.expect("a webhook address with a wrong form", t.call("POST", f"/silicon/{cos.id}/short", raw=b"{}"), 422, "invalid_endpoint_key")
    t.expect("an unknown webhook address", t.call("POST", f"/silicon/{cos.id}/ZZZZZZZZ", raw=b"{}"), 404, "not_found")
    key = hook["endpoint_key"]
    t.expect("a key under another Silicon", t.call("POST", f"/silicon/{p['dev'].id}/{key}", raw=b"{}"), 404, "not_found")
    t.expect("a key under an unknown Silicon", t.call("POST", f"/silicon/si:nobody-{t.run}/{key}", raw=b"{}"), 404, "not_found")


def access(t):
    """The Silicon, its custodian, a manage and a view grant: what each may do, and what lists show."""
    p = t.people
    cos, dev, ext, base = p["cos"], p["dev"], p["ext"], f"/api/v3/silicons/{p['cos'].id}"

    def seen(person):
        return {item["silicon"]["uuid"]: item["access"] for item in t.call("GET", "/api/v3/silicons", person).items}

    t.check("Alice sees the Silicons she looks after, as custodian", seen(p["alice"]) == {cos.uuid: "custodian", dev.uuid: "custodian"},
            seen(p["alice"]))
    t.check("Cos sees itself", seen(cos) == {cos.uuid: "self"}, seen(cos))
    for name in ("bob", "carol", "vera"):
        t.check(f"{name} sees no Silicon", seen(p[name]) == {}, seen(p[name]))
    by_alice = t.expect("Alice grants manage to Bob", t.call("PUT", f"{base}/access/{p['bob'].id}", p["alice"], {"level": "manage"}), 200)
    t.check("the grant says so", by_alice.json["grant"]["level"] == "manage"
            and by_alice.json["grant"]["granted_by"]["uuid"] == p["alice"].uuid, by_alice)
    t.expect("Cos grants view to Vera, by uuid", t.call("PUT", f"{base}/access/{p['vera'].uuid}", cos, {"level": "view"}), 200)
    for copy in range(len(t.copies)):
        listed = t.call("GET", "/api/v3/silicons", p["vera"], copy=copy)
        t.check(f"Vera sees Cos (copy {copy + 1})", [(item["silicon"]["uuid"], item["access"]) for item in listed.items]
                == [(cos.uuid, "view")], listed)

    provider = t.open_hook(cos, "Access")
    event = t.must("one event", t.provide(provider), 200).json["receipt_id"]
    roles = (("self", cos), ("custodian", p["alice"]), ("manage", p["bob"]), ("view", p["vera"]))
    for role, person in roles:
        calls = sample_calls(cos, provider["id"], event, p["carol"])
        for name in READS:
            method, path, body, idem = calls[name]
            t.expect(f"{role} may {name}", t.call(method, path, person, body, idem=idem), 200)
        if role in ("manage", "view"):
            for name in OWNER_ONLY:
                method, path, body, idem = calls[name]
                t.expect(f"{role} may not {name}", t.call(method, path, person, body, idem=idem), 403, "forbidden")
        if role == "view":
            for name in HOOK_CHANGES:
                method, path, body, idem = calls[name]
                t.expect(f"view may not {name}", t.call(method, path, person, body, idem=idem), 403, "forbidden")
            continue
        own = t.hook(cos, person, name=f"By {role}")
        t.check(f"the hook is by {role}", own["created_by"]["uuid"] == person.uuid, own)
        one = f"{base}/hooks/{own['id']}"
        for label, method, path, body, idem, status in (
                ("change", "PATCH", one, {"name": f"Changed by {role}"}, False, 200),
                ("disable", "PATCH", f"{base}/hooks", {"hook_ids": [own["id"]], "enabled": False}, False, 200),
                ("enable", "PATCH", one, {"enabled": True}, False, 200),
                ("rotate the secret of", "POST", f"{one}/secret/rotate", None, True, 200),
                ("rotate the address of", "POST", f"{one}/endpoint/rotate", None, True, 200),
                ("delete", "DELETE", one, None, False, 204), ("restore", "POST", f"{one}/restore", None, True, 200),
                ("delete", "DELETE", one, None, False, 204)):
            t.expect(f"{role} may {label} a hook", t.call(method, path, person, body, idem=idem), status)
        if role in ("self", "custodian"):
            for name, status in (("grantAccess", 200), ("revokeAccess", 204), ("allowAccount", 200), ("getAllowList", 200),
                                 ("disallowAccount", 204), ("connectAccountsUpdates", 200)):
                method, path, body, idem = calls[name]
                t.expect(f"{role} may {name}", t.call(method, path, person, body, idem=idem), status)

    everything = t.call("GET", f"{base}/access", p["alice"])
    t.check("Alice sees both grants", {(item["account"]["uuid"], item["level"]) for item in everything.json["grants"]}
            == {(p["bob"].uuid, "manage"), (p["vera"].uuid, "view")}, everything)
    own = t.call("GET", f"{base}/access", p["vera"])
    t.check("Vera sees only her own grant", [item["account"]["uuid"] for item in own.json["grants"]] == [p["vera"].uuid], own)
    t.check("and that hers is view", own.json["you"]["access"] == "view", own)
    for name in ("carol", "ext"):
        t.check(f"{name} still sees no other Silicon", cos.uuid not in seen(p[name]), seen(p[name]))

    # A hook or event of one Silicon never appears under another one.
    foreign = t.open_hook(dev, "Dev's own")
    other = t.must("an event of Dev", t.provide(foreign), 200).json["receipt_id"]
    for label, method, path, body in (("read", "GET", f"/hooks/{foreign['id']}", None), ("change", "PATCH", f"/hooks/{foreign['id']}", {"name": "x"}),
                                      ("delete", "DELETE", f"/hooks/{foreign['id']}", None), ("event", "GET", f"/events/{other}", None),
                                      ("publication", "GET", f"/events/{other}/publication", None),
                                      ("switch", "PATCH", "/hooks", {"hook_ids": [foreign["id"]], "enabled": False})):
        t.expect(f"{label}: Dev's under Cos", t.call(method, base + path, p["bob"], body), 404, "not_found")
    for path in (f"/hooks/{foreign['id']}/events", f"/events?hook_id={foreign['id']}"):
        found = t.expect(f"history: Dev's hook under Cos, {path.split('/')[1][:6]}", t.call("GET", base + path, p["bob"]), (200, 404))
        t.check("shows nothing", not found.items, found)
    t.check("Cos's events are only Cos's", {item["silicon"]["uuid"] for item in t.events(cos)} == {cos.uuid})
    t.check("and Dev's event is not among them", other not in {item["id"] for item in t.events(cos, p["bob"])})

    # A Silicon of another custodian has to allow it first.
    grant = f"{base}/access/{ext.id}"
    t.expect("Alice cannot allow for Ext", t.call("PUT", f"/api/v3/silicons/{ext.id}/allow-list/{p['alice'].id}", p["alice"]), 403, "no_access")
    allowed = t.expect("Dave allows Alice", t.call("PUT", f"/api/v3/silicons/{ext.id}/allow-list/{p['alice'].id}", p["dave"]), 200)
    t.check("the entry names both", (allowed.json["account"]["uuid"], allowed.json["added_by"]) == (p["alice"].uuid, p["dave"].uuid), allowed)
    t.expect("now the grant works", t.call("PUT", grant, p["alice"], {"level": "view"}), 200)
    t.everywhere("Ext reads Cos's hooks", "GET", f"{base}/hooks", ext)
    t.expect("but creates none", t.call("POST", f"{base}/hooks", ext, {"name": "x"}, idem=True), 403, "forbidden")
    t.expect("no longer allowed", t.call("DELETE", f"/api/v3/silicons/{ext.id}/allow-list/{p['alice'].id}", ext), 204)
    t.expect("so no change of the grant", t.call("PUT", grant, p["alice"], {"level": "manage"}), 403, "silicon_not_reachable")
    t.everywhere("the grant itself stays", "GET", f"{base}/hooks", ext)

    # The end of a grant counts on every copy at once.
    for label, person, path, by in (("revoked", p["bob"], p["bob"].id, cos), ("left", ext, "me", ext), ("revoked", p["vera"], p["vera"].uuid, p["alice"])):
        t.expect(f"{person.name}'s grant is {label}", t.call("DELETE", f"{base}/access/{path}", by), 204)
        t.everywhere(f"{person.name} has no access", "GET", f"{base}/hooks", person, 403, "no_access")
        t.everywhere(f"{person.name} cannot read the event", "GET", f"{base}/events/{event}", person, 403, "no_access")
        t.check(f"{person.name}'s list does not show Cos", cos.uuid not in seen(person), seen(person))


def provider_webhooks(t):
    cos = t.people["cos"]
    base = f"/api/v3/silicons/{cos.id}"
    hook = t.hook(cos, name="Signed")
    one, secret = f"{base}/hooks/{hook['id']}", hook["signing_secret"]

    def history(kind="events"):
        return {item["id"]: item for item in t.call("GET", f"{one}/{kind}", cos).items}

    body = '{"order":7,"note":"grüße ✓"}'.encode()
    good = t.expect("a right signature", t.provide(hook, body, secret, {"Authorization": "Bearer made-up-provider-token",
                                                                      "X-Provider": "Shop"}), 200)
    kept = t.everywhere("every copy has the event", "GET", f"{base}/events/{good.json['receipt_id']}", cos)[-1].json
    t.check("the body is exact", kept["request"]["body"].encode() == body and kept["request"]["method"] == "POST", kept)
    t.check("the provider's header is kept", ["x-provider", "Shop"] in kept["request"]["headers"], kept)
    t.check("its sign-in is hidden", ["authorization", "[REDACTED]"] in kept["request"]["headers"]
            and "made-up-provider-token" not in json.dumps(kept), kept)
    t.check("the hook knows when", t.call("GET", one, cos).json["last_received_at"] is not None)

    later = str(int(time.time()))
    wrong = {
        "signature_mismatch": t.provide(hook, body, "v1.not-the-secret"),
        "signature_missing": t.provide(hook, body, headers={"webhook-id": "msg_x", "webhook-timestamp": later}),
        "payload_unavailable": t.provide(hook, body),
    }
    changed = t.provide(hook, body + b" ", headers=standard_signature(secret, body))
    blocked = history("blocked-requests")
    for code, answer in list(wrong.items()) + [("signature_mismatch", changed)]:
        t.expect(f"{code} is answered as if it were right", answer, 200)
        entry = blocked.get(answer.json["receipt_id"])
        t.check(f"{code} is in the blocked list", entry and entry["reason_code"] == code, entry or answer)
    t.check("and none is an event", set(history()) == {good.json["receipt_id"]}, history())
    all_blocked = t.call("GET", f"{base}/blocked-requests?hook_id={hook['id']}", cos)
    t.check("the Silicon's blocked list has the same", {item["id"] for item in all_blocked.items} == set(blocked), all_blocked)
    t.check("the hook knows it was blocked", t.call("GET", one, cos).json["last_blocked_at"] is not None)
    for answer in wrong.values():
        t.expect("a blocked request is no event", t.call("GET", f"{base}/events/{answer.json['receipt_id']}", cos), 404)

    # A new secret, and one the caller brings
    key = f"pod-test-{uuid.uuid4()}"
    rotated = [t.expect("a new secret", t.call("POST", f"{one}/secret/rotate", cos, idem=key, copy=copy), 200)
               for copy in range(len(t.copies))]
    newer = rotated[0].json["signing_secret"]
    t.check("the same key returns the same secret", {answer.json["signing_secret"] for answer in rotated} == {newer} != {secret})
    for copy in range(len(t.copies)):
        old = t.provide(hook, body, secret, copy=copy)
        new = t.provide(hook, body, newer, copy=copy)
        t.check(f"the old secret is over (copy {copy + 1})", old.json["receipt_id"] in history("blocked-requests"), old)
        t.check(f"the new one counts (copy {copy + 1})", new.json["receipt_id"] in history(), new)
    t.expect("a secret like GitHub's", t.call("PATCH", one, cos, {"signature": {
        "secret": "made-up-secret", "payload": "request.raw_body", "signature": 'request.headers["x-hub-signature-256"]',
        "signature_encoding": "hex"}}), 200)
    digest = hmac.new(b"made-up-secret", body, hashlib.sha256).hexdigest()
    github = t.provide(hook, body, headers={"X-Hub-Signature-256": f"sha256={digest}"})
    t.check("GitHub's way to sign", github.json["receipt_id"] in history(), f"{github}\n{history('blocked-requests').get(github.json['receipt_id'])}")

    # A new address
    key = f"pod-test-{uuid.uuid4()}"
    moved = [t.expect("a new address", t.call("POST", f"{one}/endpoint/rotate", cos, idem=key, copy=copy), 200).json
             for copy in range(len(t.copies))]
    t.check("the same key returns the same address", len({item["endpoint_url"] for item in moved}) == 1
            and moved[0]["endpoint_key"] != hook["endpoint_key"], moved)
    t.everywhere("the old address is over", "POST", t.address(hook), raw=body, status=410, code="endpoint_retired")
    t.everywhere("the new one works", "POST", t.address(moved[0]), raw=body)

    # Without signatures: every method, form and size
    free = t.open_hook(cos, "Unsigned")
    at, key = f"{base}/hooks/{free['id']}", free["endpoint_key"]
    for method in ("GET", "PUT", "PATCH", "DELETE", "OPTIONS"):
        t.expect(f"{method} is a webhook too", t.provide(free, b"", method=method), 200)
    binary = t.provide(free, b"\xff\x00\xfe", headers={"Content-Type": "application/octet-stream"}, path=f"{t.address(free)}?a=1&b=%20x")
    kept = t.call("GET", f"{base}/events/{binary.json['receipt_id']}", cos).json["request"]
    t.check("bytes that are no text", kept["body"] is None and base64.b64decode(kept["body_base64"]) == b"\xff\x00\xfe", kept)
    t.check("the query is exact", kept["query_string"] == "a=1&b=%20x", kept)
    for path in (f"/silicon/{cos.uuid}/{key}", f"/silicon/{cos.id}/{key}/", f"/api/v1/silicon/{cos.id}/{key}", f"/api/v2/silicon/{cos.id}/{key}"):
        t.expect(f"the address {path.replace(key, 'KEY')}", t.provide(free, path=path), 200)
    limit = 1024 * 1024
    whole = t.expect("exactly 1 MiB", t.provide(free, b"x" * limit, headers={"Content-Type": "text/plain"}), 200)
    if whole.status == 200:
        kept = t.call("GET", f"{base}/events/{whole.json['receipt_id']}", cos).json
        t.check("is kept whole", len(kept["request"]["body"]) == limit)
    t.expect("one byte more", t.provide(free, b"x" * (limit + 1), headers={"Content-Type": "text/plain"}), 413, "payload_too_large")
    t.expect("headers over 64 KiB", t.provide(free, headers={f"X-Large-{n}": "y" * 7000 for n in range(10)}), 413, "payload_too_large")
    # Every request also has Host, Content-Type and Content-Length.
    for fields, status in ((100, 200), (101, 431), (200, 431)):
        t.expect(f"{fields} header fields", t.provide(free, headers={f"X-Many-{n}": "y" for n in range(fields - 3)}), status)

    # Pages, with a cursor that every copy understands
    wanted = [item["id"] for item in t.call("GET", f"{at}/events", cos).items]
    found, cursor = [], ""
    while len(found) <= len(wanted):
        page = t.must("a page of three", t.call("GET", f"{at}/events?limit=3{cursor}", cos), 200)
        found += [item["id"] for item in page.items]
        if not page.json["next_cursor"]:
            break
        cursor = f"&cursor={urllib.parse.quote(page.json['next_cursor'])}"
    t.check("the pages together are the whole list", found == wanted and len(wanted) >= 10, f"{wanted}\n{found}")
    t.expect("a cursor of another list", t.call("GET", f"{at}/blocked-requests?limit=3{cursor}", cos), 422)

    # Disabled, deleted, restored
    t.expect("disable", t.call("PATCH", at, cos, {"enabled": False}), 200)
    t.everywhere("a disabled hook takes nothing", "POST", t.address(free), raw=b"{}", status=404, code="not_found")
    t.expect("enable", t.call("PATCH", at, cos, {"enabled": True}), 200)
    t.everywhere("an enabled one does", "POST", t.address(free), raw=b"{}")
    t.expect("delete", t.call("DELETE", at, cos), 204)
    t.everywhere("a deleted hook takes nothing", "POST", t.address(free), raw=b"{}", status=404, code="not_found")
    t.expect("restore", t.call("POST", f"{at}/restore", cos, idem=True), 200)
    t.everywhere("a restored one does", "POST", t.address(free), raw=b"{}")


def sent_by(*addresses):
    """The header with which a proxy says who sent a request. Every proxy adds the address it saw at the end."""
    return {"X-Forwarded-For": ", ".join(addresses)}


def address_block(t):
    """Twenty unverified requests block an address for one hook, counted over all copies together."""
    cos = t.people["cos"]
    hook, other = t.hook(cos, name="Blocks"), t.open_hook(cos, "Next to it")
    bad, fine = sent_by("203.0.113.8"), sent_by("203.0.113.9")
    probe = t.provide(other, headers=bad)
    seen = t.call("GET", f"/api/v3/silicons/{cos.id}/events/{probe.json['receipt_id']}", cos).json["request"]["remote_ip"]
    t.need("the copies believe this test about who sent a request", seen == "203.0.113.8", f"the event says {seen}")
    answers = [t.provide(hook, b"{}", "v1.wrong", bad) for _ in range(12)]
    answers += t.together(*[lambda: t.provide(hook, b"{}", "v1.wrong", bad)] * 7)
    t.check("19 wrong signatures are answered", {answer.status for answer in answers} == {200}, answers[-1])
    secret = hook["signing_secret"]
    t.expect("a right one in between", t.provide(hook, b"{}", secret, bad), 200)
    t.expect("the 20th is still answered", t.provide(hook, b"{}", "v1.wrong", bad), 200)
    for copy in range(len(t.copies)):
        blocked = t.expect(f"then the address is blocked (copy {copy + 1})", t.provide(hook, b"{}", secret, bad, copy=copy), 403, "ip_blocked")
        t.check("for up to a day", 80_000 < int(blocked.headers.get("retry-after", 0)) <= 86_400, blocked.headers)
        t.expect(f"another hook is not (copy {copy + 1})", t.provide(other, headers=bad, copy=copy), 200)
        t.expect(f"another address is not (copy {copy + 1})", t.provide(hook, b"{}", secret, fine, copy=copy), 200)
    listed = t.call("GET", f"/api/v3/silicons/{cos.id}/hooks/{hook['id']}/blocked-requests", cos)
    t.check("all 20 are in the blocked list", len(listed.items) == 20, f"{len(listed.items)} entries")


def proxies(t):
    """TRUSTED_PROXY_NETWORKS: only a sender in these networks may say, with X-Forwarded-For, who sent a request."""
    cos = t.people["cos"]
    look = t.open_hook(cos, "Who sent it")

    def sender(headers=None, copy=None):
        """Whom Hook writes down as the sender."""
        taken = t.must("a webhook", t.provide(look, headers=headers, copy=copy), 200)
        return t.call("GET", f"/api/v3/silicons/{cos.id}/events/{taken.json['receipt_id']}", cos).json["request"]["remote_ip"]

    def strikes(hook, headers=None, copy=None, count=20):
        """Wrong signatures, as many as block an address. All of them have to be answered."""
        answers = [t.provide(hook, b"{}", "v1.wrong", headers, copy=copy) for _ in range(count)]
        t.check(f"{count} wrong signatures are answered", {answer.status for answer in answers} == {200}, answers[-1])

    def right(label, hook, status, headers=None, copy=None):
        t.expect(label, t.provide(hook, b"{}", hook["signing_secret"], headers, copy=copy), status, "ip_blocked" if status == 403 else None)

    # To the strict copy this test is anybody, so that copy shows the address the test really comes from.
    own = sender(copy=t.strict)
    victim, provider = "203.0.113.20", "203.0.113.21"

    # From a trusted sender: the last address that is not a proxy's counts.
    for label, headers, expected in (
            ("the address in the header", sent_by(provider), provider),
            ("an IPv6 address", sent_by("2001:db8::21"), "2001:db8::21"),
            ("something forged before it", sent_by(victim, provider), provider),
            ("a forged line before the proxy's", {"X-Forwarded-For": victim, "x-forwarded-for": provider}, provider),
            ("no address before it", sent_by("made-up", provider), provider),
            ("a second proxy after it", sent_by(provider, own), provider),
            ("only proxies", sent_by(own), own), ("no address at all", sent_by("made-up"), own), ("no header", None, own)):
        for copy in range(len(t.copies)):
            found = sender(headers, copy)
            t.check(f"trusted sender, {label}: the sender is {expected} (copy {copy + 1})", found == expected, f"the event says {found}")
    named = t.hook(cos, name="Named by a proxy")
    strikes(named, sent_by(victim, provider))
    for copy in range(len(t.copies)):
        right(f"the address the proxy named is blocked (copy {copy + 1})", named, 403, sent_by(provider), copy)
        right(f"the forged one before it is not (copy {copy + 1})", named, 200, sent_by(victim), copy)
        right(f"the proxy itself is not (copy {copy + 1})", named, 200, copy=copy)

    # The trusted sender itself, when nobody says who is behind it
    alone = t.hook(cos, name="Only a proxy")
    strikes(alone, count=25)
    strikes(alone, sent_by("made-up"), count=25)
    for copy in range(len(t.copies)):
        right(f"a trusted sender is never blocked (copy {copy + 1})", alone, 200, copy=copy)
    listed = t.call("GET", f"/api/v3/silicons/{cos.id}/hooks/{alone['id']}/blocked-requests", cos)
    t.check("its 50 wrong requests are in the blocked list", len(listed.items) == 50, f"{len(listed.items)} entries")

    # From an untrusted sender the header is only a claim.
    t.check("untrusted sender: the header changes nothing", sender(sent_by(victim), t.strict) == own)
    forged = t.hook(cos, name="Forged")
    strikes(forged, sent_by(victim), t.strict)
    right("the untrusted sender is blocked", forged, 403, copy=t.strict)
    right("also when it names somebody else", forged, 403, sent_by(provider), t.strict)
    right("the one it named is not blocked", forged, 200, sent_by(victim))
    right("and a proxy with the same address is not", forged, 200)


def accounts_webhook(t):
    p = t.people
    good = t.control("POST", "/accounts/webhook", {"type": "ping", "data": {}})
    raw, headers = good["body"].encode(), good["headers"]
    for path in ("/webhook", "/webhook/"):
        t.everywhere(f"a right signature at {path}", "POST", path, raw=raw, headers=headers, status=204)
    bad = "webhook_signature_invalid"
    t.expect("no signature", t.call("POST", "/webhook", raw=raw, headers={"Content-Type": "application/json"}), 401, bad)
    t.expect("another body", t.call("POST", "/webhook", raw=raw + b" ", headers=headers), 401, bad)
    for label, more in (("another secret", {"secret": "whsec_made-up-but-wrong"}), ("six minutes old", {"age_seconds": 360}),
                        ("six minutes early", {"age_seconds": -360})):
        t.expect(label, t.accounts_event("ping", {}, **more), 401, bad)
    for label, text in (("no JSON", "not json"), ("no event", '{"hello":1}')):
        signed = t.control("POST", "/accounts/raw-webhook", {"body": text})
        t.expect(f"signed, but {label}", t.call("POST", "/webhook", raw=signed["body"].encode(), headers=signed["headers"]), 400, "invalid_event")
    t.expect("an unknown type is accepted", t.accounts_event("account.something_new", {"uuid": p["cos"].uuid}), 204)
    t.expect("a wrong method", t.call("GET", "/webhook"), 405)

    alice = p["alice"]
    moving, target = t.person("moving", "silicon", alice), t.person("target")
    hook = t.open_hook(moving, "Moves")
    path = f"/api/v3/silicons/{moving.uuid}"

    # The same event twice, also at the same moment, changes something once.
    old = moving.id
    moving.id = f"si:pod-moved-{t.run}"
    t.control("POST", "/accounts/rename", {"uuid": moving.uuid, "id": moving.id})
    event = {"kind": "silicon", "uuid": moving.uuid}
    name = f"evt_pod_{t.run}"
    renamed = t.together(*[lambda copy=copy: t.accounts_event("account.id_changed", {**event, "old_id": old, "new_id": moving.id},
                                                              event_id=name, copy=copy % len(t.copies)) for copy in range(4)])
    t.check("four times the same event", {answer.status for answer in renamed} == {204}, "\n".join(map(str, renamed)))
    t.expect("and again, saying something else", t.accounts_event("account.id_changed", {
        **event, "old_id": moving.id, "new_id": f"si:pod-other-{t.run}"}, event_id=name), 204)
    for answer in t.everywhere("the new id is known", "GET", f"{path}/access", alice):
        t.check("the first one counts", answer.json["silicon"]["id"] == moving.id, answer)
    for segment in (old, moving.id, moving.uuid):
        t.everywhere(f"a webhook to {segment.replace(moving.uuid, 'its uuid')}", "POST", f"/silicon/{segment}/{hook['endpoint_key']}", raw=b"{}")
    moving.token = t.token(moving)

    # Another custodian
    t.expect("Alice observes", t.call("POST", f"{path}/delivery/subscription", alice), 200)
    t.everywhere("the next custodian has no access yet", "GET", f"{path}/hooks", target, 403, "no_access")
    t.control("POST", "/accounts/custodian", {"uuid": moving.uuid, "custodian": target.uuid})
    t.expect("the custodian changes", t.accounts_event("silicon.custodian_changed", {
        "uuid": moving.uuid, "from": {"uuid": alice.uuid, "id": alice.id}, "to": {"uuid": target.uuid, "id": target.id}}, copy=0), 204)
    t.everywhere("the old one is out", "GET", f"{path}/hooks", alice, 403, "no_access")
    t.everywhere("the new one is in", "GET", f"{path}/hooks", target)
    after = t.must("a webhook after the change", t.provide(hook, path=f"/silicon/{moving.uuid}/{hook['endpoint_key']}"), 200).json["receipt_id"]
    t.check("Ting has the Silicon's copy", t.delivered(moving, [after]))
    t.check("the old custodian gets no copy any more", after not in t.sends(alice))

    # Sign-out: Hook refuses older sign-ins by itself, even when Accounts still calls them active.
    bob, earlier = p["bob"], int(time.time()) - 60
    t.expect("Bob may view", t.call("PUT", f"{path}/access/{bob.id}", target, {"level": "view"}), 200)
    t.expect("Bob observes", t.call("POST", f"{path}/delivery/subscription", bob), 200)
    before = t.token(bob, iat=earlier, nbf=earlier)
    t.everywhere("Bob's older sign-in", "GET", "/api/v3/auth/status", token=before)
    t.expect("Bob signs out everywhere", t.accounts_event("membership.signed_out", {"uuid": bob.uuid, "reason": "signed_out_everywhere"}, copy=0), 204)
    t.everywhere("his older sign-in is over", "GET", "/api/v3/auth/status", token=before, status=401, code="session_ended")
    t.everywhere("for every request", "GET", f"{path}/hooks", token=before, status=401, code="session_ended")
    time.sleep(1.1)
    bob.token = t.token(bob)
    t.everywhere("he can sign in again", "GET", "/api/v3/auth/status", bob)
    for answer in t.everywhere("his copies ended with the sign-out", "GET", f"{path}/delivery/subscription", bob):
        t.check("no subscription", answer.json == {"receiving": False, "subscription": None}, answer)
    before = bob.token
    time.sleep(1.1)
    t.expect("access removed", t.accounts_event("membership.access_removed", {"uuid": bob.uuid}, copy=len(t.copies) - 1), 204)
    t.everywhere("ends his sign-ins too", "GET", "/api/v3/auth/status", token=before, status=401, code="session_ended")
    time.sleep(1.1)
    bob.token = t.token(bob)

    # A deleted Carbon loses its grants, a deleted Silicon its hooks.
    guest = t.person("guest")
    t.expect("a guest may view", t.call("PUT", f"{path}/access/{guest.id}", target, {"level": "view"}), 200)
    t.control("POST", "/accounts/delete", {"uuid": guest.uuid})
    t.expect("the guest is deleted", t.accounts_event("account.deleted", {"uuid": guest.uuid}, copy=0), 204)
    t.everywhere("the guest is out", "GET", "/api/v3/auth/status", guest, 401, "account_deleted")
    for answer in t.everywhere("who has access", "GET", f"{path}/access", target):
        t.check("the guest's grant is gone", guest.uuid not in answer.raw.decode(), answer)
    t.control("POST", "/accounts/delete", {"uuid": moving.uuid})
    t.expect("the Silicon is deleted", t.accounts_event("account.deleted", {"uuid": moving.uuid}, copy=len(t.copies) - 1), 204)
    t.everywhere("its sign-in is over", "GET", "/api/v3/auth/status", moving, 401, "account_deleted")
    for segment in (old, moving.id, moving.uuid):
        t.everywhere("its webhook address is over", "POST", f"/silicon/{segment}/{hook['endpoint_key']}", raw=b"{}", status=410, code="account_deleted")
    for operation, (method, route, body, idem) in sample_calls(moving, hook["id"], after, p["carol"]).items():
        if operation != "stopObservingSilicon":
            t.expect(f"{operation} of a deleted Silicon", t.call(method, route.replace(moving.id, moving.uuid), target, body, idem=idem), 410, "account_deleted")
    listed = t.call("GET", "/api/v3/silicons", target)
    t.check("lists leave it out", moving.uuid not in listed.raw.decode(), listed)


def ting_delivery(t):
    p = t.people
    alice, bob = p["alice"], p["bob"]
    sil = t.person("sender", "silicon", alice)
    base = f"/api/v3/silicons/{sil.id}"
    here = f"{base}/delivery/subscription"
    for answer in t.everywhere("delivery is on", "GET", "/api/v3/delivery", sil):
        t.check("through Ting", answer.json == {"enabled": True, "transport": "ting"}, answer)
    enrolled = t.expect("the Silicon enrols", t.call("POST", "/api/v3/delivery/recipient", sil), 200)
    t.check("for itself", enrolled.json["recipient"] == {"uuid": sil.uuid, "id": sil.id}, enrolled)
    t.check("and Ting was told so by a proof of its own", [(item["for"], item["speaks_for"], item["outcome"]) for item in
            t.ting(sil)["subscriptions"]] == [(sil.uuid, sil.uuid, "subscribed")], t.ting(sil)["subscriptions"])

    hook = t.open_hook(sil, "Sender")
    first = t.must("a webhook before anybody observes", t.provide(hook), 200).json["receipt_id"]
    t.expect("Bob may view", t.call("PUT", f"{base}/access/{bob.id}", alice, {"level": "view"}), 200)
    t.expect("a Silicon does not observe", t.call("POST", here, sil), 403, "forbidden")
    for person in (alice, bob):
        for answer in t.everywhere(f"{person.name} does not observe yet", "GET", here, person):
            t.check("no subscription", answer.json == {"receiving": False, "subscription": None}, answer)
        made = t.expect(f"{person.name} observes", t.call("POST", here, person), 200)
        again = t.expect(f"{person.name} observes again", t.call("POST", here, person), 200)
        t.check("it stays one subscription", made.json["subscription"]["id"] == again.json["subscription"]["id"], again)
        for answer in t.everywhere(f"every copy knows that {person.name} observes", "GET", here, person):
            t.check("the same subscription", answer.json == made.json, answer)

    bodies = [json.dumps({"number": n, "private": "made-up-content"}).encode() for n in range(6)]
    ids = [answer.json["receipt_id"] for answer in t.together(*[lambda body=body: t.provide(hook, body) for body in bodies])]
    for person, events in ((sil, [first] + ids), (alice, ids), (bob, ids)):
        t.check(f"{person.name} gets every event", t.delivered(person, events), t.ting(person)["by_key"])
        sends = t.sends(person)
        t.check(f"{person.name} gets each once", all(len(sends.get(event, [])) == 1 for event in events), t.ting(person)["by_key"])
    t.check("nothing from before the subscription", first not in t.sends(alice) and first not in t.sends(bob))
    keys = [send["key"] for person in (sil, alice, bob) for sent in t.sends(person).values() for send in sent]
    t.check("every send has its own key", len(keys) == len(set(keys)), keys)
    named = f"hook:{ids[0]}:{hashlib.sha256(sil.uuid.encode()).hexdigest()}"
    t.check("made of the event and the recipient", named in keys, f"{named}\n{keys}")
    for person in (sil, alice):
        send = t.sends(person)[ids[0]][0]
        t.check(f"{person.name}'s copy is {'required' if person is sil else 'ordinary'}",
                send["delivery"] == ("required" if person is sil else None), send)
        wrong = t.contract.mismatch({"$ref": "#/components/schemas/TingHookEvent"}, send["body"]["data"], "data")
        t.check("it is what openapi.yaml describes", wrong is None and send["type"] == "hook.webhookReceived", f"{wrong}\n{send}")
        t.check("and only a reference", "made-up-content" not in json.dumps(send["body"]), send)
    for answer in t.everywhere("publication", "GET", f"{base}/events/{ids[0]}/publication", sil):
        t.check("accepted by Ting, with a receipt", answer.json["state"] == "accepted_by_ting" and answer.json["attempts"] == 1
                and answer.json["recipient_receipt"]["read"] is True, answer)

    t.expect("Alice stops", t.call("DELETE", here, alice), 204)
    t.expect("and stops again", t.call("DELETE", here, alice), 204)
    t.expect("Bob's grant ends", t.call("DELETE", f"{base}/access/{bob.id}", alice), 204)
    last = t.must("one more webhook", t.provide(hook), 200).json["receipt_id"]
    t.check("the Silicon gets it", t.delivered(sil, [last]))
    t.check("Alice and Bob do not", last not in t.sends(alice) and last not in t.sends(bob))
    t.expect("Bob can stop without access", t.call("DELETE", here, bob), 204)

    # Enrolling while Ting or Accounts does not work
    t.mode("ting", "failing", status=429, code="rate_limited", retry_after=7, times=1, **{"for": bob.uuid})
    busy = t.expect("Ting is busy", t.call("POST", "/api/v3/delivery/recipient", bob), 429, "rate_limited")
    t.check("the pause is passed on", busy.headers.get("retry-after") == "7", busy.headers)
    t.mode("ting", "failing", status=403, code="permission_denied", times=1, **{"for": bob.uuid})
    t.expect("Ting refuses", t.call("POST", "/api/v3/delivery/recipient", bob), 502, "ting_rejected")
    t.control("POST", "/accounts/proofs", {"refuse": True})
    t.expect("Accounts gives no proof", t.call("POST", "/api/v3/delivery/recipient", bob), 503, "proof_unavailable")
    t.control("POST", "/accounts/proofs", {"refuse": False})
    t.expect("and works again", t.call("POST", "/api/v3/delivery/recipient", bob), 200)


def ting_trouble(t):
    """Ting fails, answers too late, refuses a proof and is gone. Each event still arrives, with one key and one body."""
    settled(t)
    alice = t.people["alice"]
    sil = t.person("patient", "silicon", alice)
    base = f"/api/v3/silicons/{sil.id}"
    hook = t.open_hook(sil, "Patient")

    def result(event):
        """(arrivals, accepted, different keys, different bodies) at Ting for one event."""
        sends = t.sends(sil).get(event, [])
        t.disturbed.add(event)
        return len(sends), sum(send["status"] == 202 for send in sends), len({send["key"] for send in sends}), \
            len({send["body_sha256"] for send in sends})

    def send():
        return t.must("a webhook", t.provide(hook), 200).json["receipt_id"]

    def publication(event):
        return t.call("GET", f"{base}/events/{event}/publication", sil)

    t.mode("ting", "failing", status=503, code="storage_unavailable", times=2, **{"for": sil.uuid})
    event = send()
    t.wait(lambda: len(t.sends(sil).get(event, [])) >= 1, 20)
    waiting = publication(event)
    t.check("while Ting fails, the event waits", waiting.json["state"] in ("pending", "accepted_by_ting")
            and (waiting.json["last_error_code"] == "ting_unavailable" or waiting.json["state"] != "pending"), waiting)
    t.check("Ting fails twice: the event arrives", t.delivered(sil, [event]), publication(event))
    t.check("three attempts, one key, one body", result(event) == (3, 1, 1, 1), result(event))
    done = t.wait(lambda: publication(event).json["state"] == "accepted_by_ting", 10) and publication(event)
    t.check("the publication counts them", done and done.json["attempts"] == 3, publication(event))

    t.mode("ting", "failing", status=401, code="invalid_proof", times=1, **{"for": sil.uuid})
    event = send()
    t.check("Ting refuses a proof: the event arrives", t.delivered(sil, [event]), publication(event))
    t.check("two attempts, one key, one body", result(event) == (2, 1, 1, 1), result(event))
    proofs = [send["proof"]["serial"] for send in t.sends(sil)[event]]
    t.check("the second with a new proof", len(set(proofs)) == 2, proofs)

    t.mode("ting", "slow", delay_ms=int((t.ting_timeout + 2) * 1000), times=1, **{"for": sil.uuid})
    event = send()
    t.wait(lambda: len(t.sends(sil).get(event, [])) >= 2, t.ting_timeout + 30)
    t.check("Ting answers too late: sent again, one key, one body", result(event) == (2, 2, 1, 1), result(event))
    t.check("and Ting knows it is the same", [send["outcome"] for send in t.sends(sil)[event]] == ["accepted", "repeated"])

    t.mode("ting", "down")
    try:
        event = send()
        down = t.wait(lambda: publication(event).json["last_error_code"] and publication(event), 30)
        t.check("while Ting is gone, the event waits", down and (down.json["state"], down.json["last_error_code"])
                == ("pending", "transport_unavailable"), publication(event))
        t.expect("enrolling while Ting is gone", t.call("POST", "/api/v3/delivery/recipient", sil), 503)
        t.everywhere("history works", "GET", f"{base}/events/{event}", sil)
        # A deleted hook's events wait too, until it is restored.
        doomed = t.open_hook(sil, "Deleted meanwhile")
        later = t.must("a webhook for a hook that is deleted next", t.provide(doomed), 200).json["receipt_id"]
        t.expect("delete it", t.call("DELETE", f"{base}/hooks/{doomed['id']}", sil), 204)
    finally:
        t.mode("ting")
    t.check("Ting is back: the event arrives", t.delivered(sil, [event], 90), publication(event))
    t.check("accepted once", result(event)[1:] == (1, 1, 1), result(event))
    time.sleep(5)
    t.check("the deleted hook's event does not", later not in t.sends(sil), t.sends(sil).get(later))
    t.expect("restore the hook", t.call("POST", f"{base}/hooks/{doomed['id']}/restore", sil, idem=True), 200)
    t.check("now it arrives", t.delivered(sil, [later], 90) and result(later)[1:] == (1, 1, 1), publication(later))

    t.mode("ting", "failing", times=1, **{"for": sil.uuid})
    partly = publication(event)
    t.check("no receipt from Ting is said so", partly.json["recipient_status_error"] == "recipient_status_unavailable"
            and partly.json["state"] == "accepted_by_ting", partly)
    t.mode("ting")


def neighbours_down(t):
    """Without Accounts or Ting a copy stays ready, still takes webhooks, and lets nobody in unchecked."""
    settled(t)
    cos = t.people["cos"]
    hook = t.open_hook(cos, "Outage")

    def healthy(label, copy):
        for path in ("/healthz", "/readyz"):
            started = time.time()
            t.expect(f"{path} while {label} (copy {copy + 1})", t.call("GET", path, copy=copy), 200)
            t.check(f"{path} answers at once while {label}", time.time() - started < 2, f"{time.time() - started:.1f} s")

    for neighbour, name in (("accounts", "Accounts"), ("ting", "Ting")):
        for mode, more in (("down", {}), ("failing", {"status": 500}), ("slow", {"delay_ms": 7000})):
            label = f"{name} is {mode}"
            t.mode(neighbour, mode, **more)
            try:
                for copy in range(len(t.copies)):
                    healthy(label, copy)
                    taken = t.expect(f"webhooks while {label} (copy {copy + 1})", t.provide(hook, copy=copy), 200)
                    if taken.status == 200:
                        t.disturbed.add(taken.json["receipt_id"])
                    if neighbour == "ting":
                        t.expect(f"requests while {label}", t.call("GET", f"/api/v3/silicons/{cos.id}/hooks", cos, copy=copy), 200)
                    elif mode != "slow" or copy == 0:
                        t.expect(f"no sign-in is believed while {label}", t.call("GET", "/api/v3/auth/status", cos, copy=copy), 503, "accounts_unavailable")
                        t.expect(f"and nothing is created while {label}", t.call("POST", f"/api/v3/silicons/{cos.id}/hooks", cos, {"name": "Outage"},
                                                                                 idem=True, copy=copy), 503, "accounts_unavailable")
            finally:
                t.mode(neighbour)
        t.everywhere(f"{name} is back", "GET", f"/api/v3/silicons/{cos.id}/hooks", cos)


def senders(t):
    return [(name, t.people[name]) for name in ("cos", "dev", "sender", "patient") if name in t.people]


def settled(t):
    """Waits until nothing is on its way any more, so that trouble made on purpose hits only its own events."""
    for name, person in senders(t):
        t.check(f"{name}'s earlier events have arrived", t.delivered(person, {item["id"] for item in t.events(person)}))


def once(t):
    """At the end: every event of every Silicon reached Ting, accepted once, and nothing else did."""
    for name, person in senders(t):
        events = {item["id"] for item in t.events(person)}
        t.check(f"all {len(events)} events of {name} arrived", t.delivered(person, events, 60),
                f"missing: {sorted(events - set(t.sends(person)))[:5]}")
        received = t.sends(person)
        twice = {event: len(sends) for event, sends in received.items() if len(sends) != 1 and event not in t.disturbed}
        t.check(f"each of {name} exactly once", not twice, twice)
        counts = t.ting(person)["by_key"]
        t.check(f"each has one key and one body for {name}", len(counts) == len(received)
                and all(count["bodies"] == 1 for count in counts.values()), counts)
        t.check(f"nothing else for {name}", set(received) == events, sorted(set(received) - events)[:5])


def contract(t):
    """Every status and every JSON body of this run, compared with openapi.yaml."""
    for problem, answer in t.deviations.values():
        t.check(problem, False, answer)
    t.checks = max(t.requests, 1)


def coverage(t):
    """Every operation was called: normally, without a sign-in, with somebody else's, and with wrong input."""
    for name, op in t.contract.operations.items():
        seen = t.called[name]
        if not t.check(f"{name} ({op['method']} {op['path']}) was called", seen):
            continue
        t.check(f"{name}: the normal case", any(status < 300 for status in seen), seen)
        if op["protected"]:
            t.check(f"{name}: without a sign-in", 401 in seen, seen)
        if op["protected"] and op["silicon"] and name != "stopObservingSilicon":  # stopping works without access
            t.check(f"{name}: with somebody else's sign-in", 403 in seen, seen)
        if op["input"]:
            t.check(f"{name}: wrong input", seen & {400, 404, 406, 409, 413, 415, 422}, seen)


# What a run with one copy cannot show, although every request is made and checked.
NEEDS_TWO_COPIES = (
    "what one copy saves (hooks, secrets, addresses, access), the other one knows at once",
    "the same idempotency key at two copies makes one hook, and a page's cursor works at the other copy",
    "wrong webhooks at two copies count together towards the address block",
    "a sign-out, a deleted account and a new custodian, told to one copy, count at the other one",
    "two copies that both send to Ting send each event once",
)

GROUPS = (
    ("system and versions", system), ("sign-in", sign_in), ("refused without access", refusals), ("hooks", hooks),
    ("wrong input", wrong_input), ("access", access), ("provider webhooks", provider_webhooks), ("address block", address_block),
    ("proxies", proxies), ("Accounts webhook", accounts_webhook), ("delivery to Ting", ting_delivery), ("Ting in trouble", ting_trouble),
    ("Accounts or Ting down", neighbours_down), ("each event once", once), ("answers match openapi.yaml", contract),
    ("operations covered", coverage),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--copies", default=os.environ.get("HOOK_COPIES", "http://127.0.0.1:8080"))
    parser.add_argument("--strict-copy", default=os.environ.get("HOOK_STRICT_COPY"))
    parser.add_argument("--without-proxies", action="store_true")
    parser.add_argument("--control", default=os.environ.get("POD_NEIGHBOURS_CONTROL_URL", "http://127.0.0.1:9591"))
    parser.add_argument("--openapi", default=os.path.join(HERE, "..", "..", "openapi.yaml"))
    parser.add_argument("--ting-timeout", type=float, default=float(os.environ.get("HOOK_TING_TIMEOUT_SECONDS", "10")))
    parser.add_argument("--verbose", action="store_true")
    options = parser.parse_args()
    with open(options.openapi, encoding="utf-8") as file:
        described = Contract(file.read())
    described.path = options.openapi
    t = Test(options, described)
    if not t.copies or not described.operations:
        parser.error("no copies or no operations to test")
    if bool(options.strict_copy) == options.without_proxies:
        parser.error("give either --strict-copy or --without-proxies")
    end = time.time() + 60
    for base, path in [(copy, "/readyz") for copy in t.bases] + [(t.control_url, "/_control/health")]:
        while True:
            try:
                status = request(base, "GET", path, timeout=5)[0]
            except OSError as error:
                status = error
            if status == 200:
                break
            if time.time() > end:
                sys.exit(f"{base}{path} is not ready: {status}")
            time.sleep(0.5)
    t.control("POST", "/reset", {})
    started = time.time()
    try:
        for name, work in GROUPS:
            if work is proxies and options.without_proxies:
                print(f"LEFT OUT  {name}: this run has no --strict-copy", flush=True)
                continue
            t.group(name, work)
    finally:
        t.mode("accounts")
        t.mode("ting")
    if len(t.copies) == 1:
        for question in NEEDS_TWO_COPIES:
            print(f"LEFT OUT, because there is only one copy: {question}")
    checks, failed = sum(group[1] for group in t.groups), sum(group[2] for group in t.groups)
    called = sum(1 for seen in t.called.values() if seen)
    copies = "1 copy" if len(t.copies) == 1 else f"{len(t.copies)} copies"
    print(f"\n{t.requests} requests to {copies} in {time.time() - started:.0f} s; "
          f"{called} of {len(t.called)} operations called; {checks - failed} of {checks} checks passed, {failed} failed")
    sys.exit(0 if called and checks and not failed else 1)


if __name__ == "__main__":
    main()
