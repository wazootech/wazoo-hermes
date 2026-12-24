# Wazoo memory provider for Hermes Agent

A [memory provider plugin](https://hermes-agent.nousresearch.com/docs/developer-guide/memory-provider-plugin)
for Hermes Agent. Stores the agent's cross-session knowledge in a
[Wazoo](https://wazoo.dev) world: typed memories in an RDF graph, text search
for recall, SPARQL for structural questions.

## What Hermes gets

| Surface | What it does |
| --- | --- |
| Prefetch recall | Before each turn, the provider searches the world and injects the top results as a context block (background recall, cached; trivial prompts skip the round trip). |
| `wazoo_search` | Keyword search over the world's memory. Adds vector search when the world has [embeddings set up](https://docs.wazoo.dev/guides/byok-embeddings). |
| `wazoo_sparql` | SPARQL 1.1 SELECT against the graph, for lists, relations and counts. |
| `wazoo_remember` | Save one typed memory: decision, preference, person, project, finding, correction. Corrections carry the statement they supersede. Statements that look like tokens or keys are refused by the tool. |
| `wazoo_memories` | Recent memories by kind, newest first. |
| Memory mirroring | Built-in MEMORY.md / USER.md writes are mirrored into the world as typed memories; `replace` and `remove` writes become corrections with `wz:supersedesStatement`. |

The provider deliberately does not mirror transcripts (`sync_turn` is a
no-op): the world holds curated typed facts, not raw conversation.

## Install

From the [Hermes plugin catalog](https://hermes-agent.nousresearch.com/marketplace/wazoo):

```
hermes plugins install wazoo
```

The catalog lists a version that Hermes maintainers have reviewed, so it can be
behind this repository. To get the latest version, install from here instead:

```
hermes plugins install wazootech/wazoo-hermes
```

Hermes warns that this source is unreviewed. `hermes plugins update wazoo` then
pulls the latest commit on `main`.

To switch from the catalog version, run `hermes plugins remove wazoo` first, and
`hermes memory setup wazoo` after installing. Your world and its memories stay
as they are.

## Setup

Three paths, all through `hermes memory setup wazoo` (or Hermes secrets):

- **One world per agent (default):** set `WORLDS_TOKEN` (a `wzw_` world
  token) and `WORLD_ID`. Get both from the Wazoo console.
- **Zero-config:** set `WAZOO_API_KEY` (a `wzp_` token). On first use
  the provider provisions a world named after the profile, mints a scoped
  world token, and persists both to `$HERMES_HOME/wazoo/world.json` (mode
  0600). Explicit `WORLDS_TOKEN` / `WORLD_ID` secrets always win over the
  state file.
  Keep the key set: the plugin needs it to
  [renew the world token](#when-a-world-token-expires).
- **Self-hosted:** set `data_url` to your own worlds endpoint (for example
  `http://localhost:8787`) and `world_id`. No Wazoo account involved. The
  provider sends `WORLDS_TOKEN` when one is set and no `Authorization`
  header otherwise, so the server decides whether a key is required.
  Today's worlds-api always requires one: mint a namespace key from your own
  `WORLDS_API_ADMIN_KEY` once and set it as `WORLDS_TOKEN`.

  ```
  curl -s -X POST http://localhost:8787/api-keys \
    -H "Authorization: Bearer $WORLDS_API_ADMIN_KEY" \
    -H "Content-Type: application/json" \
    -d '{"name":"hermes","namespace":"local"}'
  ```

Optional config keys: `data_url` (default `https://data.wazoo.dev`),
`world_id`. `hermes memory setup wazoo` saves them to
`$HERMES_HOME/wazoo/config.json`, which overrides a hand-written
`memory.wazoo` section in `config.yaml`. Tokens are never written there.

### When a world token expires

World tokens from Wazoo last up to 30 days. What happens next depends on where
the token came from:

- **The plugin created it** (`world.json`) and `WAZOO_API_KEY` is set: the plugin
  gets a new token for the same world, in the last day before the old one expires
  or when Wazoo rejects it. Your memories stay as they are.
- **The plugin created it** and `WAZOO_API_KEY` is no longer set: set it again
  and restart Hermes. A world token can't renew itself.
- **You set `WORLDS_TOKEN`**: the plugin never replaces it, even when
  `WAZOO_API_KEY` is set. Create a new token for the same world in the Wazoo
  console, set it as `WORLDS_TOKEN` and restart Hermes.

When the plugin can't renew a token, the tools return an error that says what to
do, and the Hermes log has it once.

## Why an RDF graph for agent memory

Every memory is a node with a class and a timestamp, so "what did we decide
about X" is one query, retractions are recorded instead of overwritten, and
structural questions ("list every decision from November") are answerable
exactly, not by vibes. Text search still works for the fuzzy cases.

Memories can be stored in two sets of terms. The plugin writes `wz:` terms, and
reads those and the [shared Wazoo vocabulary](https://schema.wazoo.dev/), which
later versions will write. So match both in your own queries. Use `UNION`: a
property path such as `wz:statement|schema:text` is slow on a large world.

```sparql
PREFIX wz: <https://wazoo.dev/vocab#>
PREFIX wazoo: <https://schema.wazoo.dev/>
PREFIX schema: <https://schema.org/>
SELECT DISTINCT ?statement ?when WHERE {
  { ?m a wz:decision ; wz:statement ?statement ; wz:recordedAt ?when }
  UNION
  { ?m a wazoo:DecisionMemory ; schema:text ?statement ; schema:dateCreated ?when }
} ORDER BY DESC(?when) LIMIT 20
```

A correction holds the outdated text in `wz:supersedesStatement`, or points to
the outdated memory with `dcterms:replaces`:

```sparql
PREFIX wz: <https://wazoo.dev/vocab#>
PREFIX wazoo: <https://schema.wazoo.dev/>
PREFIX schema: <https://schema.org/>
PREFIX dcterms: <http://purl.org/dc/terms/>
SELECT DISTINCT ?statement ?replaced WHERE {
  { ?m a wz:correction ; wz:statement ?statement ; wz:supersedesStatement ?replaced }
  UNION
  { ?m a wazoo:CorrectionMemory ; schema:text ?statement ; dcterms:replaces ?older .
    { ?older wz:statement ?replaced } UNION { ?older schema:text ?replaced } }
}
```

## Development

```
python3 -m pip install --require-hashes -r tests/requirements.txt   # in a virtual environment
python3 -m unittest discover tests     # unit + OpenAPI contract tests
python3 tests/sync_openapi.py          # refresh the OpenAPI subset fixture
```

The test suite stubs the Hermes host modules, so it runs without a Hermes
install. HTTP is scripted per test, or answered by an in-memory graph, so the
tests make no network calls.

The provider talks to worlds-api and wazoo-api over plain HTTP, with no
generated client. `tests/test_contract.py` checks every request body and every
response field the provider reads against `tests/fixtures/openapi_subset.json`,
a trimmed copy of both services' published OpenAPI specs. CI also runs
`sync_openapi.py --check` (on pushes, pull requests and weekly), which fetches
the live specs and fails when the copy falls behind.

Apache-2.0
