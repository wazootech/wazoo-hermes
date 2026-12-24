"""Wazoo memory provider for Hermes Agent.

Stores the agent's cross-session knowledge in a Wazoo world: typed memories
(decision, preference, person, project, finding, correction) in an RDF graph,
hybrid search for recall, and SPARQL for structural questions.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, NamedTuple
from urllib import request as _urlrequest
from urllib.error import HTTPError, URLError

from agent.memory_provider import MemoryProvider, RecallStatus, spawn_context_thread
from agent.secret_scope import get_secret
from tools.registry import tool_error

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

logger = logging.getLogger(__name__)

DEFAULT_DATA_URL = "https://data.wazoo.dev"
DEFAULT_CONTROL_URL = "https://api.wazoo.dev"
VOCAB = "https://wazoo.dev/vocab#"
MAX_RETRY_AFTER_SECONDS = 5.0  # cap on how long a busy server can make a call wait
RENEW_BEFORE_SECONDS = 24 * 3600.0  # renew a world token this long before it expires
RENEW_RETRY_SECONDS = 300.0  # wait after a failed renewal, so a bad key isn't tried on every call
RENEW_AGAIN_SECONDS = 3600.0  # wait after a renewal, so a server that rejects every token gets few of them
RENEW_TIMEOUT_SECONDS = 10.0
STATE_LOCK_SECONDS = 20.0  # longer than one renewal by another process

MEMORY_KINDS = ("decision", "preference", "person", "project", "finding", "correction")


class _Terms(NamedTuple):
    """The IRIs that one vocabulary uses for a memory."""

    kinds: dict[str, str]  # memory kind -> class
    text: str
    recorded: str
    text_var: str  # where _memories_query binds the text: ?new wins over ?old


def _shared_terms(schema_org: str) -> _Terms:
    kinds = {kind: f"https://schema.wazoo.dev/{kind.capitalize()}Memory" for kind in MEMORY_KINDS}
    return _Terms(kinds, f"{schema_org}text", f"{schema_org}dateCreated", "?new")


# The plugin writes OLD_TERMS and reads both. The shared vocabulary is
# https://schema.wazoo.dev/, and schema.org asks readers to accept http and https.
OLD_TERMS = _Terms({kind: f"{VOCAB}{kind}" for kind in MEMORY_KINDS},
                   f"{VOCAB}statement", f"{VOCAB}recordedAt", "?old")
READ_TERMS = (OLD_TERMS, _shared_terms("https://schema.org/"), _shared_terms("http://schema.org/"))
TEXT_PREDICATES = frozenset(terms.text for terms in READ_TERMS)

SECRET_PATTERNS = (
    re.compile(r"\bwzp_[A-Za-z0-9_]+\b"),
    re.compile(r"\bwzw_[A-Za-z0-9_]+\b"),
    re.compile(r"\bsk-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bbearer\s+[A-Za-z0-9._-]+\b", re.IGNORECASE),
    re.compile(r"\b(api[_-]?key|password|passwd|secret)\s*[:=]\s*\S+", re.IGNORECASE),
)


TRIVIAL_PROMPT_RE = re.compile(
    r"^(yes|no|ok|okay|sure|thanks|thank you|y|n|yep|nope|yeah|nah|hi|hey|hello|yo|sup|"
    r"continue|go ahead|do it|proceed|got it|cool|nice|great|done|next|lgtm|k)"
    r"[\s!?.:;,\"'~\u2018\u2019\u201c\u201d\u2014\u2013\u2026()\[\]{}<>*&^%$#@!+=`\u00a0]*$",
    re.IGNORECASE,
)

# Module-level config schema: the setup wizard and dashboard load CONFIG_SCHEMA
# directly; get_config_schema() returns it. Secrets go to core's scoped store;
# non-secret fields persist through save_config to $HERMES_HOME/wazoo/config.json.
CONFIG_SCHEMA = [
    {"key": "world_token", "description": "Wazoo world token (wzw_)", "secret": True, "required": False,
     "env_var": "WORLDS_TOKEN", "url": "https://wazoo.dev"},
    {"key": "platform_token", "description": "Wazoo platform token (wzp_); provisions a world automatically",
     "secret": True, "required": False, "env_var": "WAZOO_API_KEY", "url": "https://wazoo.dev"},
    {"key": "world_id", "description": "World id (w_...); optional with a world token, ignored when provisioning",
     "default": ""},
    {"key": "data_url", "description": "Worlds data-plane endpoint", "default": DEFAULT_DATA_URL},
]


def _looks_like_secret(text: str) -> bool:
    return any(p.search(text) for p in SECRET_PATTERNS)


def _turtle_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "").replace("\t", " ")


def _memory_iri(kind: str, statement: str) -> str:
    """Stable subject IRI: re-importing the same memory upserts instead of
    duplicating (worlds-api blank-node imports are not idempotent, #177)."""
    digest = hashlib.sha256(f"{kind}|{statement}".encode("utf-8")).hexdigest()[:16]
    return f"<{VOCAB}memory/{kind}-{digest}>"


def _memory_turtle(kind: str, statement: str, supersedes: str | None = None) -> str:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    lines = [
        f"@prefix wz: <{VOCAB}> .",
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .",
        f"{_memory_iri(kind, statement)} a wz:{kind} ;",
        f'  wz:statement "{_turtle_escape(statement)}" ;',
    ]
    if supersedes:
        lines.append(f'  wz:supersedesStatement "{_turtle_escape(supersedes)}" ;')
    lines.append(f'  wz:recordedAt "{now}"^^xsd:dateTime .')
    return "\n".join(lines) + "\n"


def _memories_query(kind: str, limit: int) -> str:
    """List memories stored in old or new terms, newest first, each one once.

    A memory can hold both: a converted one that an older plugin saved again.
    Its new text and its latest date win. Each branch must keep the type next to
    the text, or Worlds builds a row for every schema:text in the world. A
    property path (old|new) is worse: Worlds walks the whole graph for it.
    """
    branches = []
    for terms in READ_TERMS:
        facts = f"<{terms.text}> {terms.text_var} ; <{terms.recorded}> ?date ."
        if kind in MEMORY_KINDS:  # a named class is a lookup; ?type reads the type of everything
            branches.append(f'{{ ?m a <{terms.kinds[kind]}> ; {facts} BIND("{kind}" AS ?kind) }}')
        else:
            types = " ".join(f'(<{iri}> "{name}")' for name, iri in terms.kinds.items())
            branches.append(f"{{ VALUES (?type ?kind) {{ {types} }} ?m a ?type ; {facts} }}")
    return ("SELECT ?kind (COALESCE(MAX(?new), MAX(?old)) AS ?statement) (MAX(?date) AS ?when) WHERE {\n"
            + "\nUNION ".join(branches)
            + f"\n}} GROUP BY ?m ?kind ORDER BY DESC(?when) LIMIT {limit}")


def _search_results(data: Any) -> list[dict]:
    """Search results, with a memory's text once when it is stored in old and new terms."""
    seen: set[tuple] = set()
    results = []
    for result in (data or {}).get("results") or []:
        if result.get("predicate") in TEXT_PREDICATES:
            key = (result.get("subject"), result.get("content"))
            if key in seen:
                continue
            seen.add(key)
        results.append(result)
    return results


def _http_json(url: str, *, method: str = "GET", token: str = "", body: Any = None, timeout: float = 15.0) -> Any:
    headers = {"Accept": "application/json"}
    if token:  # tokenless only against a custom endpoint the user configured
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = _urlrequest.Request(url, data=data, headers=headers, method=method)
    try:
        return _urlopen_json(req, timeout)
    except HTTPError as exc:
        payload = exc.read()
        if not _is_server_busy(exc.code, payload):
            raise HTTPError(exc.url, exc.code, exc.msg, exc.headers, io.BytesIO(payload)) from exc
        # worlds-api answers SERVER_BUSY before the request runs, so one resend is safe.
        time.sleep(_retry_after_seconds(exc.headers.get("Retry-After") if exc.headers else None))
    return _urlopen_json(req, timeout)


def _urlopen_json(req: _urlrequest.Request, timeout: float) -> Any:
    with _urlrequest.urlopen(req, timeout=timeout) as res:
        payload = res.read()
    return json.loads(payload) if payload else None


def _is_server_busy(code: int, payload: bytes) -> bool:
    """Whether a response is worlds-api's 503 SERVER_BUSY: every slot was taken and nothing ran."""
    if code != 503:
        return False
    try:
        error = json.loads(payload).get("error")
    except (ValueError, AttributeError):
        return False
    return isinstance(error, dict) and error.get("code") == "SERVER_BUSY"


def _retry_after_seconds(value: str | None) -> float:
    """Seconds in a Retry-After header, capped at MAX_RETRY_AFTER_SECONDS; 1 when missing or unreadable."""
    try:
        seconds = float(value) if value else 1.0
    except ValueError:
        return 1.0
    if seconds != seconds:  # NaN
        return 1.0
    return min(max(seconds, 0.0), MAX_RETRY_AFTER_SECONDS)


def _p(description: str, type_: str = "string", **extra) -> dict:
    return {"type": type_, **extra, "description": description}


def _schema(name: str, description: str, properties: dict | None = None, required: tuple = ()) -> dict:
    return {"name": name, "description": description,
            "parameters": {"type": "object", "properties": properties or {}, "required": list(required)}}


_SCHEMAS = (
    _schema("wazoo_search", "Search the agent's Wazoo world memory. Hybrid keyword + vector (vector active when embeddings are configured). Keyword search matches literal values, not predicate names.",
            {"query": _p("What to search for."),
             "top_k": _p("Max results (default: 5, max: 25).", "integer", minimum=1, maximum=25)},
            ("query",)),
    _schema("wazoo_sparql", "Run a SPARQL 1.1 SELECT query against the world's graph. Use for structural questions: lists, relations, counts. "
            "Memories are stored in old or new terms, so match both with UNION, never with a property path (a|b), which is slow. "
            "Old: ?m a wz:decision ; wz:statement ?text ; wz:recordedAt ?when. "
            "New: ?m a wazoo:DecisionMemory ; schema:text ?text ; schema:dateCreated ?when. The other kinds follow the same pattern. "
            "A correction has the outdated text in wz:supersedesStatement (old), or points to the outdated memory with dcterms:replaces (new). "
            "Prefixes: wz: <https://wazoo.dev/vocab#>, wazoo: <https://schema.wazoo.dev/>, schema: <https://schema.org/>, dcterms: <http://purl.org/dc/terms/>.",
            {"query": _p("A SPARQL SELECT query.")}, ("query",)),
    _schema("wazoo_remember", "Save one memory to the world, filed by kind: decision, preference, person, project, finding, or correction. Save only stated facts, never inferred preferences; never secrets. For a correction, set supersedes to the outdated statement.",
            {"kind": _p("What kind of memory this is.", enum=list(MEMORY_KINDS)),
             "statement": _p("The fact to keep, one sentence."),
             "supersedes": _p("For corrections: the outdated statement this replaces.")},
            ("kind", "statement")),
    _schema("wazoo_memories", "List recent memories by kind, newest first. Omit kind to list everything.",
            {"kind": _p("Filter to one kind.", enum=list(MEMORY_KINDS)),
             "limit": _p("Max entries (default: 20, max: 100).", "integer")}),
)


class _WorldToken(NamedTuple):
    """A minted world token. Never log it: its repr holds the secret."""

    secret: str
    uid: str
    expires_at: str  # ISO 8601, or "" when the API doesn't say


class _TokenRejected(Exception):
    """The world token doesn't work and was not renewed. The message says how to replace it."""


def _mint(control_url: str, platform_token: str, world_id: str, agent_label: str) -> _WorldToken:
    """Mint a token for a world that exists."""
    safe = re.sub(r"[^a-zA-Z0-9_-]", "-", agent_label)[:40] or "agent"
    minted = _http_json(f"{control_url}/v1/worlds/{world_id}/auth/tokens", method="POST", token=platform_token,
                        body={"name": f"hermes-{safe}"}, timeout=RENEW_TIMEOUT_SECONDS)
    token = (minted or {}).get("token", {})
    if not token.get("token"):
        raise RuntimeError("Wazoo token minting returned no secret")
    return _WorldToken(token["token"], token.get("uid") or "", token.get("expiresAt") or "")


def _provision(control_url: str, platform_token: str, agent_label: str) -> tuple[str, _WorldToken]:
    """Create a world and mint a world token for it."""
    created = _http_json(f"{control_url}/v1/worlds", method="POST", token=platform_token,
                         body={"displayName": f"Hermes {agent_label}", "region": "auto"})
    world_id = (created or {}).get("world", {}).get("id")
    if not world_id:
        raise RuntimeError("Wazoo provisioning returned no world id")
    return world_id, _mint(control_url, platform_token, world_id, agent_label)


def _failure(exc: Exception) -> str:
    """Why a platform API call failed. Leaves out other messages: http.client puts a bad header, so the key, in its own."""
    if isinstance(exc, HTTPError):
        return f"the Wazoo platform API answered {exc.code}"
    if isinstance(exc, (URLError, TimeoutError, ConnectionError)):
        return "the Wazoo platform API can't be reached"
    return f"the Wazoo platform API call failed ({type(exc).__name__})"


def _expires_within(expires_at: str, seconds: float) -> bool:
    """Whether a token expires in this many seconds. An unknown expiry is not near: a 401 will tell."""
    try:
        when = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.timestamp() - time.time() <= seconds


@contextlib.contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    """Hold a lock file across processes. The system releases it if the process dies.

    Goes on without the lock when it can't be had: the cost is one extra token."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        yield
        return
    locked = False
    deadline = time.monotonic() + STATE_LOCK_SECONDS
    try:
        while not locked and time.monotonic() < deadline:
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                locked = True
            except (BlockingIOError, PermissionError):  # another process holds it
                time.sleep(0.05)
            except OSError:  # this file system has no locks
                break
        yield
    finally:
        if locked and not fcntl:
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def _write_private(path: Path, text: str) -> None:
    """Replace a file in one step, so no reader sees half of it. Keeps its mode and owner; a new file is 0600."""
    path = Path(os.path.realpath(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")  # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        if path.exists():
            old = path.stat()
            if hasattr(os, "chown") and (old.st_uid, old.st_gid) != (os.stat(temp).st_uid, os.stat(temp).st_gid):
                with contextlib.suppress(OSError):  # only root may give a file away
                    os.chown(temp, old.st_uid, old.st_gid)
            os.chmod(temp, stat.S_IMODE(old.st_mode))
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise


class WazooMemoryProvider(MemoryProvider):
    """Wazoo world-model memory: typed memories in an RDF graph, hybrid search, SPARQL."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data_url = DEFAULT_DATA_URL
        self._control_url = DEFAULT_CONTROL_URL
        self._world_id = ""
        self._world_token = ""
        self._platform_token = ""
        self._home = ""
        self._token_expires_at = ""
        self._own_token = False  # the plugin minted the token; one from WORLDS_TOKEN is the user's to replace
        self._renew_lock = threading.Lock()
        self._renew_after = 0.0  # time.monotonic() before which no token is minted
        self._renew_problem = ""  # why not
        self._logged: set[str] = set()  # token problems logged since the last good token
        self._session_id = ""
        self._agent_label = "agent"
        self._ready = False
        self._prefetch_result = ""
        self._prefetch_count = 0
        self._prefetch_thread: threading.Thread | None = None
        self._pending_query = ""

    @property
    def name(self) -> str:
        return "wazoo"

    # -- availability and setup ----------------------------------------------

    @staticmethod
    def _custom_endpoint(cfg: dict[str, str]) -> bool:
        """A non-default data_url plus a world_id: the server decides whether
        a token is needed. The plugin never guesses from the hostname."""
        url = (cfg.get("data_url") or "").rstrip("/")
        return bool(url and url != DEFAULT_DATA_URL and cfg.get("world_id"))

    def is_available(self) -> bool:
        if get_secret("WORLDS_TOKEN") or get_secret("WAZOO_API_KEY"):
            return True
        cfg = self._load_config_block()
        cfg.setdefault("world_id", get_secret("WORLD_ID", "") or "")
        return self._custom_endpoint(cfg)

    def unavailable_reason(self) -> str:
        return ("Set WORLDS_TOKEN (a wzw_ world token) or WAZOO_API_KEY (a wzp_ platform token; "
                "a world is provisioned automatically) in Hermes secrets, or set data_url and world_id for "
                "your own worlds endpoint, then run 'hermes memory setup wazoo'.")

    def get_config_schema(self) -> list[dict[str, Any]]:
        return CONFIG_SCHEMA

    _CONFIG_PATH = "wazoo/config.json"
    _CONFIG_KEYS = ("world_id", "data_url")  # non-secret schema fields only

    def save_config(self, values: dict[str, Any], hermes_home: str) -> None:
        """Persist non-secret setup values (world_id, data_url) to the
        provider's own file, $HERMES_HOME/wazoo/config.json. The CLI setup
        wizard and the dashboard both keep non-secret fields only through this
        hook, so a no-op would drop a self-hosted data_url and send its token
        to the hosted cloud. Secrets are never written here."""
        if not hermes_home:
            return
        path = Path(hermes_home) / self._CONFIG_PATH
        merged = self._read_json(path)
        for key in self._CONFIG_KEYS:
            if key in values and values[key] is not None:
                merged[key] = str(values[key]).strip()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")

    @staticmethod
    def _read_json(path: Path) -> dict[str, str]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return {k: str(v).strip() for k, v in data.items()} if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    # -- lifecycle ------------------------------------------------------------

    def initialize(self, session_id: str, **kwargs) -> None:
        self._session_id = session_id
        self._agent_label = str(kwargs.get("agent_identity") or "agent")
        # Non-secret config from the provider file / memory.wazoo; secrets from the scoped store.
        home = str(kwargs.get("hermes_home", "") or "")
        base = self._load_config_block(home)
        self._data_url = (base.get("data_url") or DEFAULT_DATA_URL).rstrip("/")
        persisted = self._load_provisioned(home) if home else {}
        self._world_id = get_secret("WORLD_ID", "") or base.get("world_id", "") or persisted.get("world_id", "")
        user_token = get_secret("WORLDS_TOKEN", "")
        self._world_token = user_token or persisted.get("world_token", "")
        # WORLD_ID can point elsewhere than world.json: renew only the token of the world we use.
        self._own_token = bool(not user_token and self._world_token and self._world_id == persisted.get("world_id"))
        self._token_expires_at = persisted.get("expires_at", "") if self._own_token else ""
        self._platform_token = get_secret("WAZOO_API_KEY", "") or ""
        self._home = home
        # A token, or a configured custom endpoint + world (the server decides on auth).
        self._ready = bool(self._world_token) or self._custom_endpoint(
            {"data_url": self._data_url, "world_id": self._world_id})
        # Provision lazily on first use when only a platform token is present; never block startup.
        if not self._ready and self._platform_token:
            self._agent_label = self._agent_label or "agent"

    def _load_config_block(self, hermes_home: str = "") -> dict[str, str]:
        """memory.wazoo from config.yaml, overlaid by what setup saved to
        $HERMES_HOME/wazoo/config.json (the provider's native config)."""
        block: dict[str, str] = {}
        try:
            from hermes_cli.config import load_config_readonly
            raw = load_config_readonly().get("memory", {}).get("wazoo", {})
            if isinstance(raw, dict):
                block = {k: str(v).strip() for k, v in raw.items()}
        except Exception:
            pass
        if not hermes_home:
            try:
                from hermes_constants import get_hermes_home
                hermes_home = str(get_hermes_home())
            except Exception:
                return block
        saved = self._read_json(Path(hermes_home) / self._CONFIG_PATH)
        block.update({k: v for k, v in saved.items() if k in self._CONFIG_KEYS and v})
        return block

    def _ensure_ready(self) -> bool:
        """Resolve credentials; provision once when only a platform token is set."""
        if self._ready:
            return True
        if not self._platform_token:
            return False
        with self._lock:
            if self._ready:
                return True
            try:
                world_id, minted = _provision(self._control_url, self._platform_token, self._agent_label)
            except Exception as exc:
                logger.debug("Wazoo provisioning failed: %s", _failure(exc))
                return False
            self._world_id = world_id
            self._use_token(minted.secret, minted.expires_at)
            self._own_token = self._ready = True
            # Persist the minted ids so restarts reuse the same world.
            _quiet("persist ids", lambda: self._save_provisioned(self._home, world_id, *minted))
            return True

    # -- requests and token renewal ---------------------------------------------

    def _world_request(self, action: str, body: dict, timeout: float = 15.0) -> Any:
        """POST to the world. A 401 is sent once more with a new token: worlds-api
        checks the token before it does anything, so a write can't run twice."""
        if self._own_token and _expires_within(self._token_expires_at, RENEW_BEFORE_SECONDS):
            self._renew_early()
        url = f"{self._data_url}/worlds/{self._world_id}/{action}"
        token = self._world_token
        try:
            return _http_json(url, method="POST", token=token, body=body, timeout=timeout)
        except HTTPError as exc:
            if exc.code != 401 or not token:
                raise
        problem = self._renew(token, 0.0)
        if not problem:
            try:
                return _http_json(url, method="POST", token=self._world_token, body=body, timeout=timeout)
            except HTTPError as exc:
                if exc.code != 401:
                    raise
            problem = "the new token was rejected too"
        message = ("Wazoo rejected the world token: it expired (tokens last up to 30 days) or was revoked. "
                   f"{self._replace_token_help(problem)}")
        self._log_once(logging.ERROR, "rejected", message)
        raise _TokenRejected(message)

    def _renew_early(self) -> None:
        if time.monotonic() < self._renew_after:
            return
        problem = self._renew(self._world_token, RENEW_BEFORE_SECONDS)
        if problem:
            self._log_once(logging.WARNING, "expiring", f"The Wazoo world token expires at {self._token_expires_at}. "
                                                        f"{self._replace_token_help(problem)}")

    def _renew(self, used: str, margin: float) -> str:
        """Replace the token `used` with one for the same world. Returns "" or why that failed.

        Another thread or process may have done it already, so look there before minting.
        The old token is left to expire: another process can still be using it."""
        with self._renew_lock:
            if self._world_token != used:
                return ""
            if not self._own_token:
                return "the plugin doesn't replace a token that you set"
            lock = _file_lock(self._state_file(self._home).with_suffix(".lock")) if self._home else contextlib.nullcontext()
            with lock:
                saved = self._load_provisioned(self._home) if self._home else {}
                if (saved.get("world_id") == self._world_id and saved.get("world_token", used) != used
                        and not _expires_within(saved.get("expires_at", ""), margin)):
                    self._use_token(saved["world_token"], saved.get("expires_at", ""))
                    return ""
                if not self._platform_token:
                    return "WAZOO_API_KEY is not set"
                if time.monotonic() < self._renew_after:
                    return self._renew_problem
                try:
                    minted = _mint(self._control_url, self._platform_token, self._world_id, self._agent_label)
                except Exception as exc:
                    self._renew_problem = _failure(exc)
                    self._renew_after = time.monotonic() + RENEW_RETRY_SECONDS
                    return self._renew_problem
                self._use_token(minted.secret, minted.expires_at)
                self._renew_problem = "the last new token was rejected too"
                self._renew_after = time.monotonic() + RENEW_AGAIN_SECONDS
                if saved.get("world_id", self._world_id) == self._world_id:  # else the file is about another world now
                    try:
                        self._save_provisioned(self._home, self._world_id, *minted)
                    except OSError as exc:
                        logger.warning("Wazoo renewed the world token but could not save it to world.json (%s)",
                                       type(exc).__name__)
                return ""

    def _use_token(self, secret: str, expires_at: str) -> None:
        self._world_token, self._token_expires_at = secret, expires_at
        self._logged.clear()

    def _replace_token_help(self, problem: str) -> str:
        where = "in the Wazoo console" if self._data_url == DEFAULT_DATA_URL else "where your worlds endpoint gets its keys"
        by_hand = f"create a token for world {self._world_id} {where}, set it as WORLDS_TOKEN and restart Hermes."
        if not self._own_token:
            return f"To replace it, {by_hand}"
        if not self._platform_token:
            return ("The plugin can't renew it because WAZOO_API_KEY is not set. Set WAZOO_API_KEY and restart Hermes "
                    f"to renew it for the same world, or {by_hand}")
        return f"Renewing it failed: {problem}. Check WAZOO_API_KEY, or {by_hand}"

    def _log_once(self, level: int, key: str, message: str) -> None:
        with self._renew_lock:
            if key in self._logged:
                return
            self._logged.add(key)
        logger.log(level, "%s", message)

    _STATE_PATH = "wazoo/world.json"

    def _state_file(self, hermes_home: str) -> Path:
        return Path(hermes_home) / self._STATE_PATH

    def _save_provisioned(self, hermes_home: str, world_id: str, world_token: str,
                          token_uid: str = "", expires_at: str = "") -> None:
        """Persist the provisioned ids in the plugin's own file (0600), NOT the
        profile .env: credentials belong in scoped secrets or here, and hand-
        editing shared dotfiles from a plugin is out of bounds. Keeps fields it
        doesn't know."""
        if not hermes_home:
            return
        state = self._read_state(hermes_home)
        state.update(world_id=world_id, world_token=world_token, token_uid=token_uid, expires_at=expires_at)
        _write_private(self._state_file(hermes_home), json.dumps(state, indent=2) + "\n")

    def _load_provisioned(self, hermes_home: str) -> dict[str, str]:
        state = self._read_state(hermes_home)
        return {k: str(state[k]) for k in ("world_id", "world_token", "expires_at") if state.get(k)}

    def _read_state(self, hermes_home: str) -> dict[str, Any]:
        try:
            data = json.loads(self._state_file(hermes_home).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    # -- system prompt and recall ----------------------------------------------

    def system_prompt_block(self) -> str:
        world = self._world_id or "auto-provisioned"
        return (f"# Wazoo Memory\nActive. World: {world}.\n"
                "wazoo_search recalls facts; wazoo_sparql answers structural questions (lists, relations, counts); "
                "wazoo_remember saves a typed memory (decision, preference, person, project, finding, correction) — "
                "never secrets or inferred preferences; corrections carry supersedes.")

    def queue_prefetch(self, query: str, *, session_id: str = "") -> None:
        if not self._ensure_ready() or not query.strip():
            return
        if self._prefetch_thread and self._prefetch_thread.is_alive():
            # A recall is already in flight. Park this query behind it instead
            # of dropping it: on rapid turns the newest question is the one the
            # next prefetch should answer. The running worker requeues it.
            self._pending_query = query[:512]
            return
        self._start_prefetch(query, session_id)

    def _start_prefetch(self, query: str, session_id: str) -> None:
        def fetch() -> tuple[str, int]:
            data = self._world_request("search", {"query": query[:512], "limit": 5})
            results = _search_results(data)
            lines = []
            for r in results[:5]:
                text = r.get("content") or ""
                if text:
                    lines.append(f"- {text}")
            return ("\n".join(lines), len(lines)) if lines else ("", 0)

        def store() -> None:
            try:
                text, count = fetch()
            except Exception as exc:
                logger.debug("Wazoo prefetch failed: %s", exc)
                return
            with self._lock:
                self._prefetch_result, self._prefetch_count = text, count
            # A query arrived while this recall was running; start it now.
            # _start_prefetch, not queue_prefetch: the alive check would see
            # this very thread and re-park the query forever.
            pending = getattr(self, "_pending_query", "")
            if pending:
                self._pending_query = ""
                self._start_prefetch(pending, session_id)

        self._prefetch_thread = spawn_context_thread(store, name="wazoo-prefetch")
        self._prefetch_thread.start()

    def prefetch(self, query: str, *, session_id: str = "") -> str:
        """Consume the queued recall. On a cache miss with time in hand, search inline."""
        with self._lock:
            text, count = self._prefetch_result, self._prefetch_count
            self._prefetch_result = ""
        if not text and (not self._ensure_ready() or not query.strip() or TRIVIAL_PROMPT_RE.match(query.strip())):
            with self._lock:
                self._prefetch_count = 0
            return ""
        if not text:
            try:
                data = self._world_request("search", {"query": query[:512], "limit": 5}, timeout=6.0)
                results = _search_results(data)
                lines = [f"- {r.get('content')}" for r in results[:5] if r.get("content")]
                text, count = ("\n".join(lines), len(lines)) if lines else ("", 0)
            except Exception as exc:
                logger.debug("Wazoo inline prefetch failed: %s", exc)
                count = 0  # a failed search injected nothing; never report a stale count
            with self._lock:
                self._prefetch_count = count
        return f"[Wazoo memory]\n{text}" if text else ""


    def recall_status(self) -> RecallStatus | None:
        with self._lock:
            count = self._prefetch_count
        if count <= 0:
            return None
        return RecallStatus(provider_label="wazoo", count=count)

    def sync_turn(self, user_content: str, assistant_content: str, *, session_id: str = "",
                  messages: list[dict[str, Any]] | None = None) -> None:
        """Deliberately a no-op: the world holds curated typed facts, not transcripts.
        Facts reach it through wazoo_remember and on_memory_write mirroring."""

    # -- tools -----------------------------------------------------------------

    def get_tool_schemas(self) -> list[dict[str, Any]]:
        return list(_SCHEMAS)

    def handle_tool_call(self, tool_name: str, args: dict, **kwargs) -> str:
        if not self._ensure_ready():
            return json.dumps(tool_error("Wazoo is not configured: set WORLDS_TOKEN or WAZOO_API_KEY"))
        if not self._world_id:
            return json.dumps(tool_error("Wazoo world id is not set: set WORLD_ID (or memory.wazoo.world_id in config.yaml), or provision with WAZOO_API_KEY"))
        try:
            return json.dumps(self._dispatch(tool_name, args))
        except HTTPError as exc:
            try:
                detail = json.loads(exc.read().decode("utf-8", "replace")).get("error", {}).get("message", "")
            except Exception:
                detail = ""
            return json.dumps(tool_error(f"Wazoo API error {exc.code}: {detail or exc.reason}"))
        except (URLError, TimeoutError, ConnectionError) as exc:
            return json.dumps(tool_error(f"Wazoo API unreachable: {exc}"))
        except Exception as exc:
            return json.dumps(tool_error(str(exc)))

    def _dispatch(self, tool_name: str, args: dict) -> Any:
        if tool_name == "wazoo_search":
            query = str(args.get("query", "")).strip()
            if not query:
                return {"error": "query is required"}
            top_k = max(1, min(int(args.get("top_k", 5) or 5), 25))
            data = self._world_request("search", {"query": query, "limit": top_k})
            results = [{"content": r.get("content"), "subject": r.get("subject"), "score": r.get("score")}
                       for r in _search_results(data)]
            return {"results": results}

        if tool_name == "wazoo_sparql":
            query = str(args.get("query", "")).strip()
            if not query:
                return {"error": "query is required"}
            data = self._world_request("sparql", {"query": query})
            bindings = (data or {}).get("results", {}).get("bindings") or []
            vars_ = (data or {}).get("head", {}).get("vars") or []
            rows = [{v: b[v]["value"] for v in vars_ if v in b} for b in bindings]
            return {"rows": rows}

        if tool_name == "wazoo_remember":
            kind = str(args.get("kind", "")).strip()
            statement = str(args.get("statement", "")).strip()
            supersedes = str(args.get("supersedes", "")).strip() or None
            if kind not in MEMORY_KINDS:
                return {"error": f"Unknown memory kind '{kind}'. Use one of: {', '.join(MEMORY_KINDS)}"}
            if not statement:
                return {"error": "statement is required"}
            if _looks_like_secret(statement) or (supersedes and _looks_like_secret(supersedes)):
                return {"error": "Refused: this looks like a secret (token, key, or credential). Secrets are never stored in the world."}
            return self._import(_memory_turtle(kind, statement, supersedes))

        if tool_name == "wazoo_memories":
            kind = str(args.get("kind", "")).strip()
            limit = max(1, min(int(args.get("limit", 20) or 20), 100))
            data = self._world_request("sparql", {"query": _memories_query(kind, limit)})
            bindings = (data or {}).get("results", {}).get("bindings") or []
            rows = [{"kind": b.get("kind", {}).get("value"),
                     "statement": b.get("statement", {}).get("value"),
                     "recorded_at": b.get("when", {}).get("value")} for b in bindings]
            return {"memories": rows}

        return {"error": f"Unknown tool: {tool_name}"}

    # -- mirroring, shutdown -----------------------------------------------------

    def on_memory_write(self, action: str, target: str, content: str, metadata: dict | None = None) -> None:
        """Mirror built-in memory writes into the world as typed memories."""
        if not content or not self._ready:
            return
        if action == "add":
            kind = "preference" if target == "user" else "finding"
            _quiet("memory mirror", lambda: self._import(_memory_turtle(kind, content.strip())))
        elif action in ("replace", "remove"):
            previous = (metadata or {}).get("previous_content")
            if not previous:
                return  # exact identity unavailable; skip destructive mirroring
            kind = "correction"
            _quiet("memory mirror", lambda: self._import(_memory_turtle(kind, content.strip(), previous.strip())))

    def _import(self, turtle: str) -> dict:
        data = self._world_request("import", {"data": turtle, "contentType": "text/turtle"})
        imported = (data or {}).get("imported") or (data or {})
        # Search indexing is not required for SPARQL; skip reindex to keep writes fast.
        return {"quads": imported.get("quads", 0), "chunks": imported.get("chunks", 0)}

    def shutdown(self) -> None:
        thread, self._prefetch_thread = self._prefetch_thread, None
        if thread and thread.is_alive():
            thread.join(timeout=3.0)


def _quiet(label: str, fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except Exception as exc:
        logger.debug("Wazoo %s failed: %s", label, exc)
        return None


def register(ctx) -> None:
    """Register Wazoo as a memory provider plugin."""
    ctx.register_memory_provider(WazooMemoryProvider())
