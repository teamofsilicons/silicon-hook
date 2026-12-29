"""Starts PostgreSQL, stand-ins for Accounts and Ting, and several copies of Hook's
image, and checks what must hold for pods. Run it through two-copies.sh or test.sh.

All containers share one network of their own, because Hook accepts plain http
only for loopback addresses. The three database logins are plain logins, as in
production: no superuser, no BYPASSRLS, the migrator included.
"""
import base64
import concurrent.futures
import difflib
import hashlib
import hmac
import http.client
import ipaddress
import itertools
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IMAGE, NEIGHBOURS = sys.argv[1], sys.argv[2]
WITH_API_TEST = "--with-api-test" in sys.argv[3:]
POSTGRES = os.environ.get("HOOK_TEST_POSTGRES", "postgres:18-alpine")
RUN = "tos-hook-" + secrets.token_hex(3)
PASSWORDS = {name: secrets.token_hex(12) for name in ("postgres", "migrator", "api", "worker", "bypass")}
LOGINS = {"postgres": "postgres", "migrator": "hook_migrator", "api": "silicon_hook_api",
          "worker": "silicon_hook_worker", "bypass": "hook_bypass"}
# Ports inside the shared network. Docker gives each a free port on this computer.
COPY_1, COPY_2, WORKER_1, WORKER_2, STRICT, CONTROL = 8081, 8082, 8083, 8084, 8085, 9591
STOP_LIMIT = 25
# The certificate file and the address form of the real pods.
CERTIFICATES = "/certificates"
TLS = f"?sslmode=verify-full&sslrootcert={CERTIFICATES}/rds.pem"
# Every check has to run: a test that tested nothing is a failure.
CHECKS = 18 + WITH_API_TEST
SILICON, CUSTODIAN, STRANGER = "SPodCos1", "CPodAlice1", "CPodBob1"

results = []  # (title, passed, only needed when two copies run next to each other)
ports = {}
repeats = set()  # keys of sends that were cut off on purpose, and so came twice
proxies = []


class Failed(Exception):
    pass


def check(truth, message):
    if not truth:
        raise Failed(message)


def docker(*args, ok=True, text=None):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, input=text)
    if ok and done.returncode:
        raise Failed(f"docker {' '.join(args[:3])} failed: {done.stderr.strip() or done.stdout.strip()}")
    return done


def clean_up(*_):
    names = docker("ps", "-aq", "--filter", f"label=tos-hook-run={RUN}", ok=False).stdout.split()
    if names:
        docker("rm", "-f", "-v", *names, ok=False)
    docker("volume", "rm", "-f", f"{RUN}-certificates", ok=False)


# ---- what deploy/pod.yaml gives each program ------------------------------------------------

def pod_settings():
    """Reads the names out of deploy/pod.yaml (our own simple format)."""
    sections, current = {}, None
    for line in (ROOT / "deploy/pod.yaml").read_text().splitlines():
        line = re.sub(r"\s+#.*$", "", line) if not line.startswith("#") else ""
        if re.match(r"^[a-z_]+:", line):
            current, rest = line.split(":", 1)
            sections[current] = [rest.strip()]
        elif line.strip():
            sections[current].append(line)

    def names(section):
        text = "\n".join(sections[section])
        inline = re.search(r"\[(.*)\]", sections[section][0])
        if inline:
            return [name.strip() for name in inline.group(1).split(",") if name.strip()]
        return re.findall(r"^  (?:- )?([A-Z][A-Z0-9_]*)", text, re.M)

    worker = dict(re.findall(r"^      ([A-Z][A-Z0-9_]*): ([A-Z][A-Z0-9_]*)$", "\n".join(sections["workers"]), re.M))
    return {"env": names("env"), "secrets": names("secrets"), "migrate_secrets": names("migrate_secrets"),
            "optional": names("optional"), "worker_secrets": worker,
            "update": sections.get("update", [""])[0]}


def database_url(login, database="hook"):
    return f"postgres://{LOGINS[login]}:{PASSWORDS[login]}@127.0.0.1:5432/{database}{TLS}"


def key(byte):
    return base64.urlsafe_b64encode(bytes([byte]) * 32).rstrip(b"=").decode()


def values(neighbour_settings, production=False):
    """A value for every name in pod.yaml that is not optional."""
    known = {
        **neighbour_settings,
        "SILICON_HOOK_BACKEND_URL": "https://backend.hook.example.test",
        "HOOK_API_DATABASE_ROLE": LOGINS["api"],
        "HOOK_WORKER_DATABASE_ROLE": LOGINS["worker"],
        "HOOK_ENCRYPTION_CURRENT_VERSION": "1",
        "HOOK_ENCRYPTION_KEYS": f"1:{key(7)}",
        "HOOK_CURSOR_SIGNING_KEY": key(8),
        "HOOK_DATABASE_URL": database_url("api"),
        "HOOK_WORKER_DATABASE_URL": database_url("worker"),
        "HOOK_MIGRATOR_DATABASE_URL": database_url("migrator"),
    }
    if production:
        # Production accepts only https. Readiness asks neither of them.
        known["SILICON_ACCOUNTS_BACKEND_URL"] = "https://accounts.example.test"
        known["SILICON_TING_BACKEND_URL"] = "https://ting.example.test"
    return known


def environment(program, known, pod):
    """Exactly what the infrastructure would set: no optional name is set, so the
    program also proves that it starts without them."""
    def value(name):
        check(name in known, f"deploy/pod.yaml asks for {name}, and this test has no value for it")
        return known[name]

    required = [name for name in pod["env"] if name not in pod["optional"]]
    if program == "worker":
        return {name: value(stored) for name, stored in pod["worker_secrets"].items()}
    if program == "migrate":
        return {name: value(name) for name in required + pod["migrate_secrets"]}
    settings = {name: value(name) for name in required + [n for n in pod["secrets"] if n not in pod["optional"]]}
    # The infrastructure sets this one for every app. Here the network's own
    # address stands where the load balancer is.
    return {**settings, "TRUSTED_PROXY_NETWORKS": proxies[0]}


# ---- containers -----------------------------------------------------------------------------

def start(name, command, settings, image=None, memory="256m"):
    arguments = ["run", "-d", "--name", f"{RUN}-{name}", "--label", f"tos-hook-run={RUN}",
                 "--network", f"container:{RUN}-postgres", "--read-only", "--tmpfs", "/tmp:size=16m",
                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", memory,
                 # A pod has no swap. Without this, Docker would add as much again.
                 "--memory-swap", memory,
                 "--volume", f"{RUN}-certificates:{CERTIFICATES}:ro"]
    for setting, value in settings.items():
        arguments += ["--env", f"{setting}={value}"]
    docker(*arguments, image or IMAGE, *command)


def logs(name):
    done = docker("logs", f"{RUN}-{name}", ok=False)
    return done.stdout + done.stderr


def remove(name):
    docker("rm", "-f", "-v", f"{RUN}-{name}", ok=False)


def wait_exit(name, limit):
    """Waits for a container to end by itself; returns its exit code and the seconds it took."""
    begun = time.monotonic()
    while time.monotonic() - begun < limit:
        state = docker("inspect", "-f", "{{.State.Running}} {{.State.ExitCode}}", f"{RUN}-{name}").stdout.split()
        if state[0] == "false":
            return int(state[1]), time.monotonic() - begun
        time.sleep(0.1)
    raise Failed(f"{name} was still running after {limit} s")


def sql(statement, login="postgres", ok=True, database="hook"):
    return docker("exec", "-i", "-e", f"PGPASSWORD={PASSWORDS[login]}", f"{RUN}-postgres", "psql", "-X", "-q", "-At",
                  "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-U", LOGINS[login], "-d", database, ok=ok, text=statement)


def answer(statement, login="postgres", database="hook"):
    return sql(statement, login, database=database).stdout.strip()


# ---- http -----------------------------------------------------------------------------------

class Client:
    """One kept connection, as a load balancer has it."""

    def __init__(self, port, timeout=20):
        self.port, self.timeout, self.connection = port, timeout, None

    def call(self, method, path, body=None, token=None, headers=None):
        send = {"X-Forwarded-For": "203.0.113.10", **(headers or {})}
        send = {name: value for name, value in send.items() if value is not None}
        if token:
            send["Authorization"] = f"Bearer {token}"
        if body is not None and not isinstance(body, bytes):
            body, send["Content-Type"] = json.dumps(body).encode(), "application/json"
        if method != "GET":
            send.setdefault("Idempotency-Key", f"key-{uuid.uuid4()}")
        if self.connection is None:
            self.connection = http.client.HTTPConnection("127.0.0.1", ports[self.port], timeout=self.timeout)
        try:
            self.connection.request(method, path, body, send)
            response = self.connection.getresponse()
            content = response.read()
        except Exception:
            self.close()
            raise
        if response.will_close:
            self.close()
        try:
            return response.status, json.loads(content) if content else None
        except ValueError:
            return response.status, content.decode(errors="replace")

    def close(self):
        if self.connection:
            self.connection.close()
        self.connection = None


def call(port, method, path, *args, **named):
    client = Client(port)
    try:
        return client.call(method, path, *args, **named)
    finally:
        client.close()


def control(method, path, body=None):
    status, content = call(CONTROL, method, "/_control" + path, body)
    check(status == 200, f"the stand-ins answered {path} with {status}: {content}")
    return content


def wait_status(port, path, wanted, limit=30, name=None):
    last, until = None, time.monotonic() + limit
    while time.monotonic() < until:
        try:
            last = Client(port, timeout=5)
            status = last.call("GET", path)[0]
            last.close()
            if status == wanted:
                return
            last = status
        except OSError as error:
            last = error
        time.sleep(0.1)
    raise Failed(f"{name or port}{path} answered {last}, not {wanted}, for {limit} s"
                 + (f"\n{logs(name)[-3000:]}" if name else ""))


def wait_for(what, limit, message):
    until = time.monotonic() + limit
    while time.monotonic() < until:
        found = what()
        if found:
            return found
        time.sleep(0.2)
    raise Failed(message() if callable(message) else message)


# ---- the checks -----------------------------------------------------------------------------

def point(title, only_two=False):
    def wrap(function):
        def run(*args):
            begun = time.monotonic()
            try:
                detail = function(*args)
            except Exception as error:  # every point is reported, whatever went wrong in it
                results.append((title, False, only_two))
                print(f"FAILED  {title}\n        {type(error).__name__}: {error}", flush=True)
                return False
            results.append((title, True, only_two))
            print(f"passed  {title} ({time.monotonic() - begun:.0f} s)" + (f"\n        {detail}" if detail else ""), flush=True)
            return True
        return run
    return wrap


def certificates():
    """A certificate for the database and the file with its issuer, as Amazon gives them."""
    with tempfile.TemporaryDirectory() as folder:
        def openssl(*args):
            subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=folder)

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Made-up issuer",
                "-keyout", "issuer.key", "-out", "rds.pem")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "server.key", "-out", "server.csr")
        Path(folder, "names").write_text("subjectAltName=IP:127.0.0.1\n")
        openssl("x509", "-req", "-in", "server.csr", "-CA", "rds.pem", "-CAkey", "issuer.key", "-CAcreateserial",
                "-days", "2", "-extfile", "names", "-out", "server.crt")
        return {name: Path(folder, name).read_text() for name in ("rds.pem", "server.key", "server.crt")}


def start_postgres():
    inside = (COPY_1, COPY_2, WORKER_1, WORKER_2, STRICT, CONTROL)
    published = itertools.chain.from_iterable(("-p", f"127.0.0.1::{port}") for port in inside)
    docker("volume", "create", "--label", f"tos-hook-run={RUN}", f"{RUN}-certificates")
    docker("run", "-d", "--name", f"{RUN}-postgres", "--label", f"tos-hook-run={RUN}", *published,
           "--volume", f"{RUN}-certificates:{CERTIFICATES}",
           "-e", f"POSTGRES_PASSWORD={PASSWORDS['postgres']}", POSTGRES, "-c", "max_connections=60")
    for port in inside:
        shown = docker("port", f"{RUN}-postgres", f"{port}/tcp").stdout.splitlines()[0]
        ports[port] = int(shown.rsplit(":", 1)[1])
    gateway = docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.Gateway}}/{{.IPPrefixLen}} {{end}}",
                     f"{RUN}-postgres").stdout.split()[0]
    proxies.append(str(ipaddress.ip_interface(gateway).network))
    wait_for(lambda: sql("SELECT 1", ok=False, database="postgres").returncode == 0, 60, "PostgreSQL did not start")
    for name, content in certificates().items():
        place = f"{CERTIFICATES}/{name}" if name == "rds.pem" else f'"$PGDATA/{name}"'
        owner = "chmod 644" if name == "rds.pem" else "chmod 600"
        docker("exec", "-i", "-u", "root", f"{RUN}-postgres", "sh", "-c",
               f"cat > {place} && chown postgres {place} && {owner} {place}", text=content)
    plain = "LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION"
    sql("\n".join([
        *(f"CREATE ROLE {LOGINS[name]} {plain} PASSWORD '{PASSWORDS[name]}';" for name in ("migrator", "api", "worker")),
        f"CREATE ROLE {LOGINS['bypass']} LOGIN BYPASSRLS PASSWORD '{PASSWORDS['bypass']}';",
        f"CREATE DATABASE hook OWNER {LOGINS['migrator']};",
        "ALTER SYSTEM SET ssl = on;", "SELECT pg_reload_conf();",
    ]), database="postgres")


def structure(database="hook"):
    """Every table, function, rule and right, as text."""
    dump = docker("exec", f"{RUN}-postgres", "pg_dump", "-U", "postgres", "--schema-only", database).stdout
    return "\n".join(line for line in dump.splitlines() if not line.startswith(("\\restrict", "\\unrestrict")))


def state_of_database():
    """The schema with all rights, the migration history and the row counts."""
    dump = structure()
    history = answer("SELECT string_agg(version || encode(checksum, 'hex') || installed_on, ',' ORDER BY version) FROM _sqlx_migrations")
    counts = answer("SELECT (SELECT count(*) FROM hook.hooks), (SELECT count(*) FROM hook.events), "
                    "(SELECT count(*) FROM hook_private.ting_outbox), (SELECT count(*) FROM hook_private.accounts)")
    return hashlib.sha256((dump + history).encode()).hexdigest(), counts


@point("migrate: a plain owner is enough, and two at once are harmless")
def migrate_first(settings):
    for name in ("migrate-a", "migrate-b"):
        start(name, ["migrate"], settings)
    for name in ("migrate-a", "migrate-b"):
        code, _ = wait_exit(name, 90)
        check(code == 0, f"{name} ended with {code}:\n{logs(name)[-3000:]}")
        remove(name)
    versions = answer("SELECT count(*) || ' migrations, all successful: ' || bool_and(success) FROM _sqlx_migrations")
    check(versions.endswith("true"), versions)
    return versions


def migrate_again(settings):
    before = state_of_database()
    start("migrate-again", ["migrate"], settings)
    code, _ = wait_exit("migrate-again", 60)
    output = logs("migrate-again")
    remove("migrate-again")
    check(code == 0, f"migrate ended with {code}:\n{output[-3000:]}")
    check(state_of_database() == before, "running migrate again changed the database")


DENIED = {
    "api": [
        "DELETE FROM hook.events", "DELETE FROM hook.hooks", "DELETE FROM hook.blocked_requests",
        "UPDATE hook.events SET summary = 'x'",
        "UPDATE hook_private.ting_outbox SET request_body = '\\x00'",
        "UPDATE hook_private.ting_outbox SET idempotency_key = 'x'",
        "UPDATE hook_private.ting_outbox SET recipient_id = 'x'",
        "DELETE FROM hook_private.ting_outbox", "SELECT * FROM hook_private.audit_log",
        "INSERT INTO hook_private.accounts_lookup_budget DEFAULT VALUES", "DELETE FROM hook_private.accounts_lookup_budget",
        "TRUNCATE hook.hooks", "UPDATE _sqlx_migrations SET success = false",
    ],
    "worker": [
        "SELECT * FROM hook_private.ting_outbox", "SELECT * FROM hook_private.silicon_grants",
        "INSERT INTO hook.hooks DEFAULT VALUES", "UPDATE hook.hooks SET name = 'x'",
        "SELECT * FROM hook_private.accounts", "UPDATE hook_private.accounts_lookup_budget SET used = 0",
        "TRUNCATE hook.events",
    ],
    "both": [
        "CREATE TABLE public.mine (id int)", "CREATE TABLE hook.mine (id int)", "CREATE TABLE hook_private.mine (id int)",
        "CREATE SCHEMA mine", "ALTER TABLE hook.hooks ADD COLUMN mine int", "ALTER TABLE hook.hooks DISABLE ROW LEVEL SECURITY",
        "DROP TABLE hook.events",
    ],
}


@point("database rights: each login is refused what it must not do")
def rights():
    refused = 0
    for login in ("api", "worker"):
        for statement in DENIED[login] + DENIED["both"]:
            done = sql(f"BEGIN; {statement}; ROLLBACK;", login, ok=False)
            check(done.returncode != 0 and re.search("permission denied|must be owner", done.stderr),
                  f"{login} may do this: {statement} ({done.stderr.strip()})")
            refused += 1
    powers = answer("SELECT string_agg(rolname, ',') FROM pg_roles WHERE (rolsuper OR rolbypassrls) AND rolname IN "
                    f"('{LOGINS['migrator']}', '{LOGINS['api']}', '{LOGINS['worker']}')")
    check(not powers, f"these logins are too powerful: {powers}")
    return f"{refused} statements refused with \"permission denied\" or \"must be owner\"; example: " \
           + sql("DELETE FROM hook.events", "api", ok=False).stderr.strip()


FORCED = ["hook.blocked_requests", "hook.events", "hook.hooks", "hook_private.audit_log", "hook_private.delivery_cursors",
          "hook_private.delivery_sequences", "hook_private.ip_blocks", "hook_private.management_idempotency",
          "hook_private.retired_endpoint_keys", "hook_private.telemetry_events", "hook_private.ting_authorizations",
          "hook_private.ting_obo_credentials", "hook_private.ting_outbox", "hook_private.ting_publisher_credentials",
          "hook_private.ting_recipient_bindings"]


def forced_rules(database="hook"):
    return answer("SELECT string_agg(oid::regclass::text, ',' ORDER BY oid::regclass::text COLLATE \"C\") FROM pg_class "
                  "WHERE relrowsecurity AND relforcerowsecurity", database=database).split(",")


@point("the version call names the commit that the image was built from")
def built_from():
    settings = json.loads(docker("image", "inspect", "-f", "{{json .Config.Env}}", IMAGE).stdout)
    given = dict(line.split("=", 1) for line in settings).get("HOOK_BUILD_COMMIT")
    check(given is not None, "the image does not set HOOK_BUILD_COMMIT, so nobody can see which commit runs")
    commit = given.strip() or "unknown"
    for port in (COPY_1, COPY_2):
        status, chosen = call(port, "GET", "/api/version")
        check(status == 200 and chosen["commit"] == commit, f"built from {commit}, but the answer is {status}: {chosen}")
    return "built without --build-arg GIT_COMMIT_SHA, and it says so: unknown" if commit == "unknown" else commit


@point("row rules: on and forced, and another environment's row stays hidden")
def row_rules(token):
    forced = forced_rules()
    check(forced == FORCED, f"rules are forced on {forced}")
    other = str(uuid.uuid4())
    sql("SET session_replication_role = replica; INSERT INTO hook.hooks SELECT (jsonb_populate_record(original, "
        f"jsonb_build_object('id', gen_random_uuid(), 'environment_id', '{other}', 'endpoint_key', 'ZZZZ9999', "
        "'name', 'of another environment'))).* FROM hook.hooks AS original LIMIT 1;")
    count = f"SELECT count(*) FROM hook.hooks WHERE environment_id = '{other}'"
    seen = {login: answer(count, login) for login in ("postgres", "api", "worker", "migrator")}
    status, listed = call(COPY_1, "GET", f"/api/v3/silicons/{SILICON}/hooks", token=token)
    sql(f"SET session_replication_role = replica; DELETE FROM hook.hooks WHERE environment_id = '{other}'")
    check(seen == {"postgres": "1", "api": "0", "worker": "0", "migrator": "0"}, f"rows seen: {seen}")
    check(status == 200 and "of another environment" not in json.dumps(listed), "the API shows the foreign row")
    return f"rules forced on {len(forced)} tables; the row is seen by {seen}. Even the owner does not see it, " \
           "so a copy of the database needs a login that sees all rows"


@point("production: a wrong or too powerful login never becomes ready, and the log says why")
def strict_logins(pod, neighbour_settings):
    known = values(neighbour_settings, production=True)
    said = []

    def attempt(program, login, wanted, words):
        settings = environment(program, {**known, "HOOK_DATABASE_URL": database_url(login),
                                         "HOOK_WORKER_DATABASE_URL": database_url(login)}, pod)
        # The image itself sets production; only the port differs here.
        start("strict", [program], {**settings, "HOOK_BIND_ADDR": f"0.0.0.0:{STRICT}"})
        try:
            wait_status(STRICT, "/healthz", 200, name="strict")
            wait_status(STRICT, "/readyz", wanted, name="strict", limit=10)
            if wanted == 503:
                line = next((line for line in logs("strict").splitlines() if words in line), None)
                check(line, f"no line in the log says \"{words}\":\n{logs('strict')[-2000:]}")
                reason = json.loads(line)["reason"]
                time.sleep(1)
                wait_status(STRICT, "/readyz", 503, name="strict", limit=2)
                said.append(f"{program} as {login}: {reason[:150]}")
        finally:
            remove("strict")

    attempt("serve", "api", 200, "")
    attempt("worker", "worker", 200, "")
    attempt("serve", "postgres", 503, "is a superuser")
    attempt("serve", "bypass", 503, "BYPASSRLS")
    attempt("serve", "migrator", 503, "owns Hook's tables")
    attempt("serve", "worker", 503, "lacks required table privileges")
    attempt("worker", "api", 503, "lacks required table privileges")
    attempt("worker", "postgres", 503, "is a superuser")
    # A forgotten load balancer would count every wrong webhook against it.
    settings = environment("serve", known, pod)
    del settings["TRUSTED_PROXY_NETWORKS"]
    start("strict", ["serve"], settings)
    try:
        code, _ = wait_exit("strict", 10)
        output = logs("strict").strip()
        check(code != 0 and "TRUSTED_PROXY_NETWORKS" in output and "HOOK_TRUSTED_PROXY_HOPS" in output,
              f"without a setting for the load balancer it ended with {code}: {output[-1000:]}")
        said.append("serve without a setting for the load balancer does not start: " + json.loads(output.splitlines()[-1])["error"][:200])
    finally:
        remove("strict")
    return "\n        ".join(said)


def open_hook(port, token, name):
    status, hook = call(port, "POST", f"/api/v3/silicons/{SILICON}/hooks",
                        {"name": name, "signature": {"required": False}}, token)
    check(status == 201, f"creating a hook answered {status}: {hook}")
    return hook


@point("1. what copy 1 saves, copy 2 reads at once, with the same sign-in", only_two=True)
def shared_state(token):
    for number in range(20):
        first, second = (COPY_1, COPY_2) if number % 2 else (COPY_2, COPY_1)
        hook = open_hook(first, token, f"Hook {number}")
        status, listed = call(second, "GET", f"/api/v3/silicons/{SILICON}/hooks/{hook['id']}", token=token)
        check(status == 200 and listed["name"] == f"Hook {number}", f"the other copy answered {status}: {listed}")
        status, _ = call(second, "DELETE", f"/api/v3/silicons/{SILICON}/hooks/{hook['id']}", token=token)
        check(status in (200, 204), f"deleting on the other copy answered {status}")
        status, listed = call(first, "GET", f"/api/v3/silicons/{SILICON}/hooks", token=token)
        check(hook["id"] not in json.dumps(listed), "the first copy still lists a hook the other one deleted")
    for port in (COPY_1, COPY_2):
        status, who = call(port, "GET", "/api/v3/auth/status", token=token)
        check(status == 200 and who["uuid"] == SILICON, f"the sign-in answered {status}: {who}")
    leaving = control("POST", "/accounts/token", {"uuid": CUSTODIAN})["access_token"]
    path = f"/api/v3/silicons/{SILICON}/hooks"
    check([call(port, "GET", path, token=leaving)[0] for port in (COPY_1, COPY_2)] == [200, 200], "the custodian is refused")
    control("POST", "/accounts/end-token", {"token": leaving})
    check([call(port, "GET", path, token=leaving)[0] for port in (COPY_1, COPY_2)] == [401, 401],
          "a copy still accepts a sign-in that has ended")
    return "20 hooks created on one copy, read and deleted on the other; a sign-out counts on both at once"


@point("webhook senders: both copies count wrong signatures together, and never the load balancer's own")
def senders(token):
    status, hook = call(COPY_1, "POST", f"/api/v3/silicons/{SILICON}/hooks", {"name": "Signed"}, token)
    check(status == 201, f"creating a hook answered {status}: {hook}")
    ingress = f"/silicon/{SILICON}/{hook['endpoint_key']}"

    def unsigned(number, forwarded):
        return call(COPY_1 if number % 2 else COPY_2, "POST", ingress, {}, headers={"X-Forwarded-For": forwarded})[0]

    nameless = [unsigned(number, None) for number in range(25)] + [unsigned(number, "unknown") for number in range(25)]
    check(set(nameless) == {200}, f"unsigned webhooks without a sender answered {nameless}")
    counted = [unsigned(number, f"198.51.100.{number}, 203.0.113.77") for number in range(22)]
    check(counted == [200] * 20 + [403] * 2, f"unsigned webhooks of one sender answered {counted}")
    check(unsigned(0, "203.0.113.78") == 200, "another sender is blocked too")
    seen = answer("SELECT string_agg(host(remote_ip), ',' ORDER BY remote_ip) FROM hook_private.ip_blocks")
    check(seen == "203.0.113.77,203.0.113.78", f"counted addresses: {seen}")
    status, _ = call(COPY_1, "DELETE", f"/api/v3/silicons/{SILICON}/hooks/{hook['id']}", token=token)
    check(status in (200, 204), f"deleting the hook answered {status}")
    return f"TRUSTED_PROXY_NETWORKS={proxies[0]}: 50 wrong webhooks without a sender counted for nobody; the 21st of one " \
           "sender was refused by both copies"


def received():
    return control("GET", "/ting/received")


def each_once(expected, limit=60):
    """Waits until Ting has `expected` sends, then makes sure none comes twice."""
    def enough():
        return len(received()["by_key"]) >= expected
    wait_for(enough, limit, lambda: f"Ting has {len(received()['by_key'])} of {expected} events; queue: "
             + answer("SELECT coalesce(last_error_code, 'none') || ' ' || count(*) FROM hook_private.ting_outbox "
                      "WHERE accepted_at IS NULL GROUP BY last_error_code"))
    time.sleep(3)
    by_key = received()["by_key"]
    twice = {name: counts for name, counts in by_key.items() if counts["received"] != 1 and name not in repeats}
    check(not twice, f"sent more than once: {twice}")
    check(len(by_key) == expected, f"Ting has {len(by_key)} events, {expected} were accepted")
    waiting = answer("SELECT count(*) FROM hook_private.ting_outbox WHERE accepted_at IS NULL")
    check(waiting == "0", f"{waiting} sends still wait")


@point("3. every event reaches Ting exactly once in stream order")
def once(ingress, accepted):
    before = set(received()["by_key"])
    count = 80
    for number in range(count):
        status, body = call(COPY_1 if number % 2 else COPY_2, "POST", ingress, {"n": number})
        check(status == 200, f"a webhook answered {status}: {body}")
    accepted[0] += count
    each_once(accepted[0])
    sequence = [item["body"]["data"]["data"]["metadata"]["delivery_sequence"]
                for item in received()["sends"] if item["key"] not in before and item["for"] == SILICON]
    check(len(sequence) == count and sequence == list(range(sequence[0], sequence[0] + count)),
          f"unexpected delivery order: {sequence}")
    return f"{count} webhooks accepted, half by each copy; {accepted[0]} events at Ting, none twice"


@point("3. the surviving copy delivers an acknowledged webhook", only_two=True)
def survivor(copies, ingress, accepted):
    control("POST", "/ting/mode", {"mode": "down"})
    try:
        status, body = call(COPY_1, "POST", ingress, {"survivor": True})
        check(status == 200, f"a webhook answered {status}: {body}")
        accepted[0] += 1
        docker("kill", "-s", "KILL", f"{RUN}-copy-1")
        remove("copy-1")
        check(answer("SELECT count(*) FROM hook_private.ting_outbox WHERE accepted_at IS NULL") == "1",
              "the committed send must still be waiting")
    finally:
        control("POST", "/ting/mode", {"mode": "normal"})
    each_once(accepted[0], limit=150)
    copies(first_only=True)
    return "copy 1 answered ok and died with Ting away; copy 2 delivered before copy 1 restarted"


@point("3. both copies killed in the middle of a send: nothing is lost, and Ting takes nothing twice")
def killed(copies, ingress, accepted):
    before = set(received()["by_key"])
    control("POST", "/ting/mode", {"mode": "slow", "delay_ms": 5000})
    count = 12
    for number in range(count):
        status, body = call(COPY_1 if number % 2 else COPY_2, "POST", ingress, {"killed": number})
        check(status == 200, f"a webhook answered {status}: {body}")
    accepted[0] += count
    wait_for(lambda: len(set(received()["by_key"]) - before) >= 2, 10, "no copy was sending")
    # Ting has taken these, and no copy knows it yet.
    unknown = set(received()["by_key"]) - before
    for name in ("copy-1", "copy-2"):
        docker("kill", "-s", "KILL", f"{RUN}-{name}")
        remove(name)
    control("POST", "/ting/mode", {"mode": "normal"})
    waiting = "SELECT count(*) FROM hook_private.ting_outbox WHERE accepted_at IS NULL"
    left = int(answer(waiting))
    copies()
    # Another copy takes over a send only when its reservation is over.
    wait_for(lambda: answer(waiting) == "0", 240, lambda: f"{answer(waiting)} sends still wait")
    sent = {name: received()["by_key"][name] for name in unknown}
    check(all(counts["bodies"] == 1 for counts in sent.values()), f"a repeated send has another content: {sent}")
    repeats.update(unknown)
    each_once(accepted[0])
    ids = {}
    for send in received()["sends"]:
        ids.setdefault(send["key"], set()).add(send["ting_id"])
    check(all(len(ids[name]) == 1 for name in unknown), f"Ting made two messages of one event: {ids}")
    return f"{count} webhooks, {left} not confirmed at the kill. After the restart all {accepted[0]} are at Ting; the " \
           f"{len(unknown)} that were cut off came again with the same key and content, so Ting has each one once"


@point("3. two workers clean up together, and one that is killed holds nobody up")
def workers(settings, ingress, accepted):
    for name, port in (("worker-1", WORKER_1), ("worker-2", WORKER_2)):
        start(name, ["worker"], {**settings, "HOOK_ENVIRONMENT": "development", "HOOK_BIND_ADDR": f"0.0.0.0:{port}",
                                      "HOOK_MAINTENANCE_INTERVAL_SECONDS": "5"},
              memory="128m")
    for name, port in (("worker-1", WORKER_1), ("worker-2", WORKER_2)):
        wait_status(port, "/healthz", 200, name=name)
        wait_status(port, "/readyz", 200, name=name)

    def expire_some(count):
        for number in range(count):
            check(call(COPY_2, "POST", ingress, {"old": number})[0] == 200, "a webhook was refused")
        accepted[0] += count
        each_once(accepted[0])
        # The send of an event ends with it, so both get older together.
        sql(f"""BEGIN; SET LOCAL session_replication_role = replica;
            CREATE TEMPORARY TABLE old ON COMMIT DROP AS SELECT id FROM hook.events ORDER BY received_at DESC LIMIT {count};
            UPDATE hook.events SET received_at = received_at - INTERVAL '15 days',
                expires_at = expires_at - INTERVAL '15 days' WHERE id IN (SELECT id FROM old);
            UPDATE hook_private.ting_outbox SET created_at = created_at - INTERVAL '15 days',
                expires_at = expires_at - INTERVAL '15 days' WHERE event_id IN (SELECT id FROM old);
            COMMIT;""")

    before = int(answer("SELECT count(*) FROM hook.events"))
    expire_some(5)
    wait_for(lambda: int(answer("SELECT count(*) FROM hook.events")) == before, 30, "expired events were not removed")
    docker("kill", "-s", "KILL", f"{RUN}-worker-1")
    expire_some(5)
    wait_for(lambda: int(answer("SELECT count(*) FROM hook.events")) == before, 30,
             "after one worker was killed the other one did not go on")
    docker("kill", "-s", "TERM", f"{RUN}-worker-2")
    code, seconds = wait_exit("worker-2", STOP_LIMIT)
    check(code == 0, f"the worker ended with {code}:\n{logs('worker-2')[-2000:]}")
    for name in ("worker-1", "worker-2"):
        output = logs(name)
        check(" ERROR " not in output, f"{name} logged an error:\n{output[-2000:]}")
        remove(name)
    return f"10 expired events removed; on SIGTERM the worker ended by itself after {seconds:.1f} s with code 0"


@point("4. SIGTERM in the middle of requests: none fails, copy 2 carries on", only_two=True)
def stop_while_busy(token, ingress, accepted):
    usable = {COPY_1: True, COPY_2: True}
    done, failed, webhooks, done_by = threading.Event(), [], [], {COPY_1: 0, COPY_2: 0}
    lock = threading.Lock()

    def balancer():
        # Stops using a copy only when its /readyz says so, as a load balancer does.
        while not done.is_set():
            for port in (COPY_1, COPY_2):
                try:
                    usable[port] = call(port, "GET", "/readyz")[0] == 200
                except (OSError, http.client.HTTPException):
                    usable[port] = False
            time.sleep(0.25)

    def visitor(number):
        clients = {port: Client(port) for port in usable}
        for turn in itertools.count():
            if done.is_set():
                return
            choices = [port for port in usable if usable[port]]
            if not choices:
                failed.append("no copy was ready")
                return
            port = choices[(number + turn) % len(choices)]
            webhook = turn % 3 != 0
            try:
                if webhook:
                    status, body = clients[port].call("POST", ingress, {"visitor": number, "turn": turn})
                else:
                    status, body = clients[port].call("GET", f"/api/v3/silicons/{SILICON}/hooks", token=token)
            except Exception as error:
                failed.append(f"copy {port}: {type(error).__name__} {error}")
                continue
            with lock:
                done_by[port] += 1
                if status == 200 and webhook:
                    webhooks.append(1)
            if status != 200:
                failed.append(f"copy {port}: {status} {body}")
            time.sleep(0.02)

    threads = [threading.Thread(target=balancer), *(threading.Thread(target=visitor, args=(n,)) for n in range(8))]
    for thread in threads:
        thread.start()
    time.sleep(3)
    begun = time.monotonic()
    docker("kill", "-s", "TERM", f"{RUN}-copy-1")
    try:
        wait_status(COPY_1, "/readyz", 503, limit=2)
        noticed = time.monotonic() - begun
        code, _ = wait_exit("copy-1", STOP_LIMIT + 5)
        took = time.monotonic() - begun
        time.sleep(3)
    finally:
        done.set()
        for thread in threads:
            thread.join()
    total = sum(done_by.values())
    accepted[0] += len(webhooks)
    check(not failed, f"{len(failed)} of {total + len(failed)} requests failed, for example {failed[:3]}")
    check(code == 0, f"copy 1 ended with {code}:\n{logs('copy-1')[-3000:]}")
    check(took <= STOP_LIMIT, f"copy 1 needed {took:.1f} s")
    each_once(accepted[0], limit=120)
    return f"{total} requests, 0 failed ({done_by[COPY_1]} on copy 1). /readyz said 503 after {noticed:.1f} s; copy 1 ended " \
           f"by itself after {took:.1f} s with code 0. All {len(webhooks)} webhooks of that time reached Ting once"


@point("4. a slow request that runs when the copy stops listening is finished")
def finish_slow(token):
    control("POST", "/accounts/mode", {"mode": "slow", "delay_ms": 3500})
    try:
        docker("kill", "-s", "TERM", f"{RUN}-copy-2")
        begun = time.monotonic()
        time.sleep(3.5)
        status, body = call(COPY_2, "GET", f"/api/v3/silicons/{SILICON}/hooks", token=token)
        answered = time.monotonic() - begun
        check(status == 200, f"it answered {status}: {body}")
        check(answered > 5.5, f"it was too quick to prove anything: {answered:.1f} s")
        code, _ = wait_exit("copy-2", STOP_LIMIT)
        took = time.monotonic() - begun
        check(code == 0, f"copy 2 ended with {code}:\n{logs('copy-2')[-3000:]}")
    finally:
        control("POST", "/accounts/mode", {"mode": "normal"})
    return f"answered {answered:.1f} s after SIGTERM, while the copy stopped listening after 5 s; ended after {took:.1f} s with code 0"


@point("5. both copies removed and started again: everything is still there")
def restart(copies, migrate_settings, token, hook, before):
    for name in ("copy-1", "copy-2"):
        remove(name)
    migrate_again(migrate_settings)
    after = answer("SELECT count(*) || ' events, ' || (SELECT count(*) FROM hook.hooks) || ' hooks' FROM hook.events")
    check(after == before, f"before: {before}; after: {after}")
    copies()
    for port in (COPY_1, COPY_2):
        status, found = call(port, "GET", f"/api/v3/silicons/{SILICON}/hooks/{hook['id']}", token=token)
        check(status == 200 and found["endpoint_key"] == hook["endpoint_key"], f"the hook answered {status}: {found}")
        status, events = call(port, "GET", f"/api/v3/silicons/{SILICON}/events?limit=5", token=token)
        check(status == 200 and "id" in json.dumps(events), f"the history answered {status}: {events}")
    return f"{after}; migrate ran again and changed neither schema, rights, history nor counts"


@point("memory: a rush of the largest webhooks stays inside 256 MiB")
def rush(ingress, accepted):
    body = b"x" * (1024 * 1024)

    def send(_):
        return call(COPY_1, "POST", ingress, body, headers={"Content-Type": "application/octet-stream"})[0]

    with concurrent.futures.ThreadPoolExecutor(120) as pool:
        statuses = list(pool.map(send, range(240)))
    good = statuses.count(200)
    accepted[0] += good
    state = docker("inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}}", f"{RUN}-copy-1").stdout.strip()
    check(state == "true false", f"copy 1 is gone (running, killed for memory): {state}")
    check(set(statuses) == {200}, f"answers: { {status: statuses.count(status) for status in set(statuses)} }")
    each_once(accepted[0], limit=120)
    return f"240 webhooks of 1 MiB, 120 at a time: all accepted. Memory afterwards: {usage('copy-1')}"


@point("slow uploads: small webhooks and API calls keep moving")
def slow_uploads(token, ingress, accepted):
    port, open_uploads = ports[COPY_1], []

    def upload(length):
        connection = socket.create_connection(("127.0.0.1", port), timeout=30)
        connection.sendall(f"POST {ingress} HTTP/1.1\r\nHost: hook\r\nX-Forwarded-For: 203.0.113.50\r\n"
                           f"Content-Length: {length}\r\n\r\nx".encode())
        open_uploads.append(connection)

    try:
        for _ in range(100):
            upload(1024 * 1024)
        for _ in range(100):
            upload(2000)
        time.sleep(1)
        slowest = 0
        for number in range(40):
            begun = time.monotonic()
            if number % 2:
                status, body = call(COPY_1, "POST", ingress, {"small": number})
            else:
                status, body = call(COPY_1, "GET", f"/api/v3/silicons/{SILICON}/hooks", token=token)
            slowest = max(slowest, time.monotonic() - begun)
            check(status == 200, f"a small request answered {status}: {body}")
        accepted[0] += 20
        check(slowest < 1, f"a small request took {slowest:.1f} s")
    finally:
        for connection in open_uploads:
            connection.close()
    status, body = call(COPY_1, "POST", ingress, b"x" * (1024 * 1024), headers={"Content-Type": "application/octet-stream"})
    check(status == 200, f"a large webhook afterwards answered {status}: {body}")
    accepted[0] += 1
    each_once(accepted[0])
    return f"100 uploads of 1 MiB and 100 small ones left open; 40 small requests meanwhile, the slowest {slowest * 1000:.0f} ms"


MOST_MEMORY = 200  # MiB, of the 256 of a pod


def watch_memory(name):
    """Writes down the most memory a copy had at any moment, as Linux counts it for the limit.
    Watched from outside, because the image has no shell and a killed copy takes its numbers with it."""
    whole = docker("inspect", "-f", "{{.Id}}", f"{RUN}-{name}").stdout.strip()
    docker("run", "-d", "--name", f"{RUN}-memory", "--label", f"tos-hook-run={RUN}", "--volume", "/sys/fs/cgroup:/cgroup:ro",
           "--entrypoint", "sh", POSTGRES, "-c",
           f"peak=$(find /cgroup -path '*{whole}*/memory.peak' | head -1); while cat $peak; do sleep 0.1; done")


def most_memory():
    seen = [int(line) for line in docker("logs", f"{RUN}-memory").stdout.split()]
    check(seen, "nothing counted the memory")
    return max(seen) / 2**20


def read_slowly(count, path, token):
    """Asks `count` times at once and reads 1 KiB of each answer a second. It runs next to the copy,
    because Docker's own forwarding would take in most of an answer at once."""
    ask = f"printf 'GET {path} HTTP/1.1\\r\\nHost: hook\\r\\nAuthorization: Bearer {token}\\r\\n\\r\\n'; sleep 600"
    docker("run", "-d", "--name", f"{RUN}-slow", "--label", f"tos-hook-run={RUN}", "--network", f"container:{RUN}-postgres",
           "--entrypoint", "sh", POSTGRES, "-c",
           f"for n in $(seq {count}); do ({{ {ask}; }} | nc 127.0.0.1 {STRICT} "
           "| while dd bs=1024 count=1; do sleep 1; done >/dev/null 2>&1) & done; wait")


@point("large pages: many readers at once, some very slow, stay inside 256 MiB")
def large_pages(serve_settings, token, accepted):
    """Runs against a copy of its own, so that its memory shows only this."""
    other = control("POST", "/accounts/token", {"uuid": CUSTODIAN})["access_token"]
    said, wrong = [], []
    # JSON writes the second one six times as long.
    for kind, body in (("plain text", b"x" * 2**20), ("control characters", b"\x01" * 2**20)):
        hook = open_hook(COPY_1, token, f"Large {kind}")
        sent = []
        for _ in range(16):
            status, receipt = call(COPY_1, "POST", f"/silicon/{SILICON}/{hook['endpoint_key']}", body)
            check(status == 200, f"a webhook answered {status}: {receipt}")
            sent.append(receipt["receipt_id"])
        accepted[0] += len(sent)
        address = f"/api/v3/silicons/{SILICON}/hooks/{hook['id']}/events?limit=100"
        start("pages", ["serve"], {**serve_settings, "HOOK_BIND_ADDR": f"0.0.0.0:{STRICT}"})
        failed, times, small = [], [], []
        try:
            wait_status(STRICT, "/readyz", 200, name="pages")
            watch_memory("pages")
            read_slowly(30, address, token)
            time.sleep(3)

            def page(address):
                begun = time.monotonic()
                status, found = call(STRICT, "GET", address, token=other)
                times.append(time.monotonic() - begun)
                check(status == 200 and found["items"], f"a page answered {status}: {str(found)[:200]}")
                return found

            def attempt(ask, *args):
                try:
                    return ask(*args)
                except Exception as error:
                    failed.append(f"{type(error).__name__}: {error}")

            with concurrent.futures.ThreadPoolExecutor(20) as pool:
                pages = [pool.submit(attempt, page, address) for _ in range(40)]
                while not all(asked.done() for asked in pages):
                    begun = time.monotonic()
                    asked = attempt(call, STRICT, "GET", f"/api/v3/silicons/{SILICON}/hooks", None, token)
                    small.append(time.monotonic() - begun)
                    if asked and asked[0] != 200:
                        failed.append(f"a small request answered {asked}")
                    time.sleep(0.1)
            # A short page is not the end: following the cursor gives every event once.
            found, at = [], address
            while at and not failed:
                read = attempt(page, at) or {"items": [], "next_cursor": None}
                found += [event["id"] for event in read["items"]]
                at = read["next_cursor"] and f"{address}&cursor={read['next_cursor']}"
            state = docker("inspect", "-f", "{{.State.Running}} {{.State.OOMKilled}}", f"{RUN}-pages").stdout.strip()
            most = most_memory()
        finally:
            for name in ("slow", "memory", "pages"):
                remove(name)
        said.append(f"{kind}: at most {most:.0f} MiB; {len(pages)} full pages read next to 30 slow readers, the slowest in "
                    f"{max(times, default=0):.1f} s; the slowest of {len(small)} small requests {max(small):.2f} s")
        if state != "true false":
            wrong.append(f"{kind}: the copy is gone (running, killed for memory: {state})")
        if most > MOST_MEMORY:
            wrong.append(f"{kind}: more than {MOST_MEMORY} MiB")
        if failed:
            wrong.append(f"{kind}: {len(failed)} requests failed, for example {failed[:2]}")
        elif sorted(found) != sorted(sent):
            wrong.append(f"{kind}: {len(found)} events in all pages, {len(sent)} were sent")
        if max(small) > 1:
            wrong.append(f"{kind}: a small request took {max(small):.1f} s")
    check(not wrong, "; ".join(wrong) + "\n        " + "\n        ".join(said))
    return "\n        ".join(said)


def usage(name):
    return docker("stats", "--no-stream", "--format", "{{.MemUsage}}, {{.CPUPerc}} of one processor", f"{RUN}-{name}").stdout.strip()


@point("idle: what copies cost while nothing happens")
def idle(worker_settings):
    start("worker-1", ["worker"], {**worker_settings, "HOOK_ENVIRONMENT": "development", "HOOK_BIND_ADDR": f"0.0.0.0:{WORKER_1}"},
          memory="128m")
    wait_status(WORKER_1, "/readyz", 200, name="worker-1")
    time.sleep(10)
    commits = "SELECT xact_commit FROM pg_stat_database WHERE datname = 'hook'"
    first, begun = int(answer(commits)), time.monotonic()
    time.sleep(60)
    last, seconds = int(answer(commits)), time.monotonic() - begun
    shown = [f"{name}: {usage(name)}" for name in ("copy-1", "copy-2", "worker-1")]
    remove("worker-1")
    size = int(docker("image", "inspect", "-f", "{{.Size}}", IMAGE).stdout) / 1e6
    return "\n        ".join([f"image: {size:.0f} MB", *shown,
                              f"database: {(last - first) * 60 / seconds:.0f} transactions a minute for two copies and one worker"])


@point("every API call against both copies (api-test.py)")
def api_test(serve_settings):
    # A third copy that does not know the proxy, so to it the test is an untrusted sender.
    start("strict", ["serve"], {**serve_settings, "TRUSTED_PROXY_NETWORKS": "198.51.100.0/24",
                                "HOOK_BIND_ADDR": f"0.0.0.0:{STRICT}"})
    wait_status(STRICT, "/readyz", 200, name="strict")
    done = subprocess.run([sys.executable, "-I", str(ROOT / "deploy/pods/api-test.py"),
                           "--copies", f"http://127.0.0.1:{ports[COPY_1]},http://127.0.0.1:{ports[COPY_2]}",
                           "--strict-copy", f"http://127.0.0.1:{ports[STRICT]}",
                           "--control", f"http://127.0.0.1:{ports[CONTROL]}"], capture_output=True, text=True)
    print(done.stdout, end="", flush=True)
    check(done.returncode == 0, f"api-test.py ended with {done.returncode}: {done.stderr.strip()[-2000:]}")
    last = (done.stdout.strip().splitlines() or [""])[-1]
    called = re.search(r"(\d+) requests to (?:1 copy|2 copies).*; (\d+) of (\d+) operations called", last)
    check(called and int(called[1]) > 0 and called[2] == called[3], f"it does not say what it tested: {last!r}")
    return last


# One line for every table: its name, the number of rows, and a checksum over all of them.
CONTENT = """
SELECT format('SELECT %L, count(*), coalesce(md5(string_agg(md5(line::text), '''' ORDER BY md5(line::text) COLLATE "C")), ''none'')
               FROM %I.%I AS line', schema.nspname || '.' || relname, schema.nspname, relname)
FROM pg_class JOIN pg_namespace AS schema ON schema.oid = relnamespace
WHERE relkind IN ('r', 'p') AND schema.nspname NOT IN ('pg_catalog', 'information_schema')
ORDER BY 1 \\gexec
"""
OPEN_FUNCTIONS = """
SELECT count(*) FROM pg_proc WHERE has_function_privilege('public', oid, 'EXECUTE')
    AND pronamespace IN ('hook'::regnamespace, 'hook_private'::regnamespace, 'hook_control'::regnamespace)
"""
FORGET_VERSION_22 = "DROP TABLE hook_private.accounts_lookup_budget; DELETE FROM _sqlx_migrations WHERE version = 22;"


def settled(database):
    """The structure and rights after one more dump and load. PostgreSQL leaves out brackets
    that change nothing when it reads its own text, so a restored rule looks different."""
    sql("CREATE DATABASE again", database="postgres")
    sql(structure(database), database="again")
    text = structure("again")
    sql("DROP DATABASE again", database="postgres")
    return text


def content(database):
    return dict(line.split("|", 1) for line in answer(CONTENT, database=database).splitlines())


def signed(secret, body):
    """The headers of a webhook signed the way Hook expects by default."""
    message, at = f"msg_{uuid.uuid4().hex}", str(int(time.time()))
    digest = hmac.new(secret.encode(), f"{message}.{at}.".encode() + body, hashlib.sha256).digest()
    return {"webhook-id": message, "webhook-timestamp": at, "Content-Type": "application/json",
            "webhook-signature": "v1," + base64.b64encode(digest).decode()}


@point("a moved database: restored by a plain login without owners and rights, and Hook goes on")
def moved_database(serve_settings, migrate_settings):
    # The last check: it stops every copy, so that nothing changes while the database is copied.
    for account in ({"kind": "carbon", "uuid": CUSTODIAN, "id": "c:pod-alice"},
                    {"kind": "silicon", "uuid": SILICON, "id": "si:pod-cos", "custodian": CUSTODIAN}):
        control("POST", "/accounts/add", account)
    token = control("POST", "/accounts/token", {"uuid": SILICON})["access_token"]
    status, hook = call(COPY_1, "POST", f"/api/v3/silicons/{SILICON}/hooks", {"name": "Moves"}, token)
    check(status == 201 and hook["signing_secret"], f"creating a hook answered {status}: {hook}")
    secret, one = hook["signing_secret"], f"/api/v3/silicons/{SILICON}/hooks/{hook['id']}"
    ingress = f"/silicon/{SILICON}/{hook['endpoint_key']}"
    waits = "SELECT count(*) FROM hook_private.ting_outbox WHERE accepted_at IS NULL " \
            f"AND event_id IN (SELECT id FROM hook.events WHERE hook_id = '{hook['id']}')"

    def webhook(number, secret):
        body = json.dumps({"number": number}).encode()
        status, receipt = call(COPY_1, "POST", ingress, body, headers=signed(secret, body))
        check(status == 200, f"a webhook answered {status}: {receipt}")
        return receipt["receipt_id"]

    def history(kind="events"):
        status, page = call(COPY_1, "GET", f"{one}/{kind}", token=token)
        check(status == 200, f"{kind} answered {status}: {page}")
        return page["items"]

    def at_ting(event):
        return [send["outcome"] for send in received()["sends"] if send["body"]["data"]["data"]["metadata"]["id"] == event]

    for number in range(3):
        webhook(number, secret)
    webhook(3, "not-the-secret")
    wait_for(lambda: answer(waits) == "0", 60, lambda: f"{answer(waits)} sends still wait")
    control("POST", "/ting/mode", {"mode": "down"})
    try:
        waiting = webhook(4, secret)
        wait_for(lambda: answer(f"{waits} AND last_error_code IS NOT NULL") == "1", 30,
                 "no copy tried the send while Ting was away")
        before = [call(COPY_1, "GET", one, token=token), history(), history("blocked-requests")]
        check(len(before[1]) == 4 and len(before[2]) == 1, f"events and blocked requests: {before[1:]}")
        for name in ("copy-1", "copy-2"):
            docker("kill", "-s", "TERM", f"{RUN}-{name}")
        for name in ("copy-1", "copy-2"):
            wait_exit(name, STOP_LIMIT + 5)
        for name in ("copy-1", "copy-2", "strict"):
            remove(name)

        # Today's live version ends with migration 21.
        sql(f"CREATE DATABASE live TEMPLATE hook; CREATE DATABASE moved OWNER {LOGINS['migrator']};", database="postgres")
        sql(FORGET_VERSION_22, database="live")
        docker("exec", f"{RUN}-postgres", "pg_dump", "-U", "postgres", "-Fc", "-f", "/tmp/live.dump", "live")
        restored = docker("exec", "-e", f"PGPASSWORD={PASSWORDS['migrator']}", f"{RUN}-postgres", "pg_restore",
                          "-h", "127.0.0.1", "-U", LOGINS["migrator"], "-d", "moved", "--no-owner", "--no-privileges",
                          "--exit-on-error", "/tmp/live.dump", ok=False)
        check(restored.returncode == 0, f"a plain login cannot restore the dump: {restored.stderr.strip()[-3000:]}")
        old, new = content("live"), content("moved")
        check(old == new, "tables that differ after the restore (rows|checksum): " + str(
            {table: (old.get(table), new.get(table)) for table in old.keys() | new.keys() if old.get(table) != new.get(table)}))
        filled = {table for table, line in old.items() if not line.startswith("0|")}
        needed = {"hook.hooks", "hook.events", "hook.blocked_requests", "hook_private.ting_outbox"}
        check(needed <= filled, f"nothing to move in {needed - filled}")

        opened = int(answer(OPEN_FUNCTIONS, database="moved"))
        check(opened > 0, "the restore kept the rights of the functions, so this check proves nothing about them")
        start("migrate-moved", ["migrate"], {**migrate_settings, "HOOK_MIGRATOR_DATABASE_URL": database_url("migrator", "moved")})
        code, _ = wait_exit("migrate-moved", 60)
        check(code == 0, f"migrate ended with {code} on the moved database:\n{logs('migrate-moved')[-3000:]}")
        check(answer("SELECT success FROM _sqlx_migrations WHERE version = 22", database="moved") == "t", "version 22 is missing")
        check(forced_rules("moved") == FORCED, f"rules are forced on {forced_rules('moved')}")
        # "hook" was never moved, so it shows how everything has to be.
        lines = [settled(database).splitlines() for database in ("hook", "moved")]
        check(lines[0] and lines[0] == lines[1], "structure or rights are not as in a database that never moved:\n"
              + "\n".join(list(difflib.unified_diff(*lines, "never moved", "moved", lineterm="", n=1))[:60]))
        check(answer(OPEN_FUNCTIONS, database="moved") == "0", "everybody may run functions of Hook")

        start("copy-moved", ["serve"], {**serve_settings, "HOOK_DATABASE_URL": database_url("api", "moved"),
                                        "HOOK_BIND_ADDR": f"0.0.0.0:{COPY_1}"})
        wait_status(COPY_1, "/readyz", 200, name="copy-moved")
        after = [call(COPY_1, "GET", one, token=token), history(), history("blocked-requests")]
        check(after == before, f"the API shows something else after the move:\n{before}\n{after}")
        # Hook answers a wrong signature with 200 too; only an accepted webhook becomes an event.
        accepted = webhook(5, secret)
        check(accepted in [event["id"] for event in history()], "the old secret no longer fits")
        check(at_ting(waiting) == [], f"the waiting send was at Ting too early: {at_ting(waiting)}")
    finally:
        control("POST", "/ting/mode", {"mode": "normal"})
    wait_for(lambda: at_ting(waiting) and at_ting(accepted), 180, lambda: f"sends still wait: {logs('copy-moved')[-2000:]}")
    time.sleep(5)
    check((at_ting(waiting), at_ting(accepted)) == (["accepted"], ["accepted"]),
          f"at Ting: the waiting send {at_ting(waiting)}, the new one {at_ting(accepted)}")
    check(answer(waits, database="moved") == "0", "the copy did not write down that Ting has them")
    for name in ("migrate-moved", "copy-moved"):
        remove(name)
    sql("DROP DATABASE live; DROP DATABASE moved;", database="postgres")
    rows = sum(int(line.split("|")[0]) for line in old.values())
    return f"{len(old)} tables with {rows} rows are the same after the restore, {len(filled)} of them not empty. The restore let " \
           f"everybody run {opened} functions; after migrate nobody, and structure and rights are as in a database that never " \
           "moved. The hook, its history and its secret work, and the waiting send reached Ting once"


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    print(f"Hook {IMAGE}, database {POSTGRES}, containers {RUN}-...", flush=True)
    start_postgres()
    shown = docker("run", "--rm", "--label", f"tos-hook-run={RUN}", NEIGHBOURS, "--settings").stdout
    neighbour_settings = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    start("neighbours", [], {"POD_NEIGHBOURS_CONTROL": f"0.0.0.0:{CONTROL}"}, image=NEIGHBOURS)
    wait_status(CONTROL, "/_control/health", 200, name="neighbours")

    pod = pod_settings()
    known = values(neighbour_settings)
    settings = {program: environment(program, known, pod) for program in ("serve", "worker", "migrate")}
    print("names from deploy/pod.yaml: " + "; ".join(f"{program}: {', '.join(names)}" for program, names in settings.items()), flush=True)
    # The stand-ins speak plain http, which Hook accepts only outside production.
    test_only = {"HOOK_ENVIRONMENT": "development", "HOOK_TING_POLL_MILLISECONDS": "100"}

    def copies(first_only=False):
        instances = [("copy-1", COPY_1)] if first_only else [("copy-1", COPY_1), ("copy-2", COPY_2)]
        for name, port in instances:
            start(name, ["serve"], {**settings["serve"], **test_only, "HOOK_BIND_ADDR": f"0.0.0.0:{port}"})
        for name, port in instances:
            wait_status(port, "/readyz", 200, name=name)

    if not migrate_first({**settings["migrate"], "HOOK_ENVIRONMENT": "development"}):
        return
    copies()
    for account in ({"kind": "carbon", "uuid": CUSTODIAN, "id": "c:pod-alice"},
                    {"kind": "carbon", "uuid": STRANGER, "id": "c:pod-bob"},
                    {"kind": "silicon", "uuid": SILICON, "id": "si:pod-cos", "custodian": CUSTODIAN}):
        control("POST", "/accounts/add", account)
    token = control("POST", "/accounts/token", {"uuid": SILICON})["access_token"]
    hook = open_hook(COPY_1, token, "Kept")
    ingress, accepted = f"/silicon/{SILICON}/{hook['endpoint_key']}", [0]

    built_from()
    rights()
    row_rules(token)
    strict_logins(pod, neighbour_settings)
    shared_state(token)
    senders(token)
    once(ingress, accepted)
    survivor(copies, ingress, accepted)
    killed(copies, ingress, accepted)
    workers(settings["worker"], ingress, accepted)
    if not stop_while_busy(token, ingress, accepted):
        # Nobody knows whether a cut-off webhook was accepted, so count again.
        wait_for(lambda: answer("SELECT count(*) FROM hook_private.ting_outbox WHERE accepted_at IS NULL") == "0", 240,
                 "sends still wait")
        accepted[0] = len(received()["by_key"])
    finish_slow(token)
    before = answer("SELECT count(*) || ' events, ' || (SELECT count(*) FROM hook.hooks) || ' hooks' FROM hook.events")
    if restart(copies, {**settings["migrate"], "HOOK_ENVIRONMENT": "development"}, token, hook, before):
        idle(settings["worker"])
        rush(ingress, accepted)
        slow_uploads(token, ingress, accepted)
        large_pages({**settings["serve"], **test_only}, token, accepted)
        if WITH_API_TEST:
            api_test({**settings["serve"], **test_only})
        moved_database({**settings["serve"], **test_only}, {**settings["migrate"], "HOOK_ENVIRONMENT": "development"})


if __name__ == "__main__":
    try:
        main()
    except (Failed, subprocess.CalledProcessError) as error:
        results.append((str(error), False, False))
        print(f"FAILED  {error}", flush=True)
    finally:
        clean_up()
    good = sum(passed for _, passed, _ in results)
    print(f"{good} of {CHECKS} checks passed" + (f", {CHECKS - len(results)} did not run" if len(results) < CHECKS else ""), flush=True)
    # deploy/pod.yaml says "update: stop_first" while Hook is not ready for two copies.
    one_copy = pod_settings()["update"] == "stop_first"
    left_out = [title for title, passed, only_two in results if one_copy and only_two and not passed]
    for title in left_out:
        print(f"LEFT OUT, because Hook runs as one copy (update: stop_first): {title}", flush=True)
    sys.exit(0 if len(results) == CHECKS and good + len(left_out) == CHECKS else 1)
