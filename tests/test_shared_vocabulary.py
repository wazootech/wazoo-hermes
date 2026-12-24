"""The provider reads memories in the old wazoo.dev/vocab# terms and in the
shared vocabulary (https://schema.wazoo.dev/), and still writes only the old ones.

The provider's own requests run against an in-memory rdflib graph.
"""

import json
import re
import time
import unittest
from pathlib import Path
from unittest import mock

import rdflib

from test_provider import _Res, make_provider, wz

rdflib.NORMALIZE_LITERALS = False  # keep dates as they were written

OLD = "https://wazoo.dev/vocab#"
WAZOO = "https://schema.wazoo.dev/"
HTTPS, HTTP = "https://schema.org/", "http://schema.org/"
README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
PREFIXES = f"""
@prefix wz: <{OLD}> .
@prefix wazoo: <{WAZOO}> .
@prefix dcterms: <http://purl.org/dc/terms/> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
"""


def old(name, kind, text, date):
    return f'<urn:m:{name}> a wz:{kind} ; wz:statement "{text}" ; wz:recordedAt "{date}"^^xsd:dateTime .\n'


def new(name, kind, text, date, schema=HTTPS):
    return (f'<urn:m:{name}> a wazoo:{kind.capitalize()}Memory ; <{schema}text> "{text}" ; '
            f'<{schema}dateCreated> "{date}"^^xsd:dateTime .\n')


class World:
    """A world in memory behind the provider's HTTP calls."""

    def __init__(self, turtle=""):
        self.graph = rdflib.Graph()
        self.graph.parse(data=PREFIXES + turtle, format="turtle")
        self.imports = []

    def __call__(self, req, timeout=None):
        body = json.loads(req.data)
        route = req.get_full_url().rsplit("/", 1)[-1]
        if route == "import":
            self.imports.append(body)
            self.graph.parse(data=body["data"], format="turtle")
            return _Res({"imported": {"quads": 1, "chunks": 0}})
        if route == "sparql":
            out = json.loads(self.graph.query(body["query"]).serialize(format="json"))
            # rdflib answers a GROUP BY without matches with one empty row. Worlds answers with none.
            out["results"]["bindings"] = [row for row in out["results"]["bindings"] if row]
            return _Res(out)
        found = [{"subject": str(s), "predicate": str(p), "content": str(o), "score": 1}
                 for s, p, o in sorted(self.graph)
                 if isinstance(o, rdflib.Literal) and body["query"] in o]  # like Worlds: one result per fact
        return _Res({"results": found[:body["limit"]]})

    def call(self, tool, **args):
        with mock.patch.object(wz._urlrequest, "urlopen", self):
            return json.loads(make_provider().handle_tool_call(tool, args))

    def memories(self, **args):
        out = self.call("wazoo_memories", **args)
        return [(m["kind"], m["statement"], m["recorded_at"]) for m in out["memories"]]


D1, D2, D3 = (f"2026-11-0{day}T00:00:00Z" for day in (1, 2, 3))


class TestMemories(unittest.TestCase):
    def test_every_kind_in_every_form(self):
        forms = {"old": old, "https": new, "http": lambda *a: new(*a, schema=HTTP)}
        for form, write in forms.items():
            world = World("".join(write(k, k, f"about {k}", D1) for k in wz.MEMORY_KINDS))
            for kind in wz.MEMORY_KINDS:
                with self.subTest(form=form, kind=kind):
                    self.assertEqual(world.memories(kind=kind), [(kind, f"about {kind}", D1)])
            self.assertEqual(len(world.memories()), len(wz.MEMORY_KINDS))

    def test_mixed_world_is_one_list_newest_first(self):
        world = World(old("a", "decision", "first", D1) + new("b", "decision", "second", D2)
                      + old("c", "person", "third", D3))
        self.assertEqual(world.memories(), [("person", "third", D3), ("decision", "second", D2),
                                            ("decision", "first", D1)])
        self.assertEqual(world.memories(kind="decision"), [("decision", "second", D2), ("decision", "first", D1)])

    def test_memory_in_every_form_counts_once_towards_the_limit(self):
        both = old("a", "decision", "same", D2) + new("a", "decision", "same", D2) + new("a", "decision", "same", D2, HTTP)
        world = World(both + old("b", "decision", "other", D1))
        self.assertEqual(world.memories(limit=2), [("decision", "same", D2), ("decision", "other", D1)])

    def test_new_text_and_latest_date_win(self):
        # "z" sorts after "a", so a plain MAX over both texts would pick the old one.
        world = World(old("a", "finding", "z old", D3) + new("a", "finding", "a new", D1))
        self.assertEqual(world.memories(), [("finding", "a new", D3)])
        world = World(old("a", "finding", "z old", D1) + new("a", "finding", "a new", D3))
        self.assertEqual(world.memories(), [("finding", "a new", D3)])

    def test_converted_memory_saved_again_by_this_version(self):
        # This version still writes old terms, on the same IRI as before.
        iri = wz._memory_iri("decision", "ship on Tuesdays").strip("<>").replace(OLD, "")
        turtle = new("x", "decision", "ship on Tuesdays", D1).replace("urn:m:x", OLD + iri)
        world = World(turtle)
        world.call("wazoo_remember", kind="decision", statement="ship on Tuesdays")
        memories = world.memories()
        self.assertEqual([m[:2] for m in memories], [("decision", "ship on Tuesdays")])
        self.assertGreater(memories[0][2], D1)

    def test_other_things_with_text_and_a_date_are_not_memories(self):
        world = World(f'<urn:x> a <{HTTPS}Message> ; <{HTTPS}text> "hi" ; <{HTTPS}dateCreated> "{D1}"^^xsd:dateTime .')
        self.assertEqual(world.memories(), [])


class TestSearch(unittest.TestCase):
    BOTH = old("a", "decision", "ship it", D1) + new("a", "decision", "ship it", D1) + new("a", "decision", "ship it", D1, HTTP)

    def test_text_in_every_form_is_found_once(self):
        for turtle in (old("a", "decision", "ship it", D1), new("a", "decision", "ship it", D1), self.BOTH):
            out = World(turtle).call("wazoo_search", query="ship")
            self.assertEqual(out["results"], [{"content": "ship it", "subject": "urn:m:a", "score": 1}])

    def test_recall_before_a_turn_shows_it_once(self):
        with mock.patch.object(wz._urlrequest, "urlopen", World(self.BOTH)):
            inline, queued = make_provider(), make_provider()
            self.assertEqual(inline.prefetch("ship"), "[Wazoo memory]\n- ship it")
            queued.queue_prefetch("ship")
            queued._prefetch_thread.join(timeout=5)
            self.assertEqual(queued._prefetch_result, "- ship it")

    def test_other_results_are_kept(self):
        world = World(old("a", "decision", "ship it", D1) + new("b", "finding", "ship it", D1)
                      + '<urn:m:a> <urn:title> "ship it" ; <urn:label> "ship it" .')
        self.assertEqual(len(world.call("wazoo_search", query="ship")["results"]), 4)


class TestReadmeQueries(unittest.TestCase):
    """The README's queries work as printed, in old, new and mixed worlds."""

    LIST, CORRECTIONS = re.findall(r"```sparql\n(.*?)```", README, re.S)

    def rows(self, query, turtle):
        return World(turtle).call("wazoo_sparql", query=query)["rows"]

    def test_list(self):
        rows = self.rows(self.LIST, old("a", "decision", "first", D1) + new("b", "decision", "second", D2)
                         + new("a", "decision", "first", D1))
        self.assertEqual(rows, [{"statement": "second", "when": D2}, {"statement": "first", "when": D1}])

    def test_corrections_as_text_and_as_a_link(self):
        text = old("c", "correction", "now B", D2) + '<urn:m:c> wz:supersedesStatement "was A" .\n'
        link = new("c", "correction", "now B", D2) + "<urn:m:c> dcterms:replaces <urn:m:a> .\n"
        older_old, older_new = old("a", "finding", "was A", D1), new("a", "finding", "was A", D1)
        for turtle in (text, link + older_old, link + older_new, text + link + older_old + older_new):
            with self.subTest(turtle=turtle):
                self.assertEqual(self.rows(self.CORRECTIONS, turtle), [{"statement": "now B", "replaced": "was A"}])


class TestWrites(unittest.TestCase):
    def test_turtle_is_unchanged(self):
        now = time.struct_time((2026, 11, 1, 0, 0, 0, 6, 305, 0))
        world = World()
        with mock.patch.object(wz.time, "gmtime", return_value=now):
            for kind in wz.MEMORY_KINDS:
                world.call("wazoo_remember", kind=kind, statement="new fact", supersedes="old fact")
        ids = {"decision": "cb241da1fdf1bfda", "preference": "a069aa14d4421a35", "person": "cbb3f2e901c0a629",
               "project": "82479c9ed320b4cc", "finding": "3fc4d58c85cf2ae8", "correction": "a5bf177d3e7b999c"}
        self.assertEqual(len(world.imports), len(ids))
        for (kind, digest), body in zip(ids.items(), world.imports):
            self.assertEqual(body, {"contentType": "text/turtle", "data": (
                "@prefix wz: <https://wazoo.dev/vocab#> .\n"
                "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n"
                f"<https://wazoo.dev/vocab#memory/{kind}-{digest}> a wz:{kind} ;\n"
                '  wz:statement "new fact" ;\n'
                '  wz:supersedesStatement "old fact" ;\n'
                '  wz:recordedAt "2026-11-01T00:00:00Z"^^xsd:dateTime .\n')})


if __name__ == "__main__":
    unittest.main()
