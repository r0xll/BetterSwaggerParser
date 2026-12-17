# BetterSwaggerParser

A Burp Suite extension (Montoya API) that turns Swagger 2.0 / OpenAPI 3.0 / 3.1
definitions, Postman / Insomnia / Bruno collections, HAR captures, GraphQL
introspection, OData `$metadata`, SOAP WSDL files and WCF REST help pages into
ready-to-send HTTP requests, so you can drive an API's whole surface through Repeater, Intruder,
Organizer, the site map and the Scanner.

## Features

- **Load a definition** from a file, pasted text, a URL fetched through Burp's
  own networking, or the right-click context menu on any captured Proxy/Repeater
  response that looks like a spec.
- **Swagger 2.0 and OpenAPI 3.0 / 3.1** (JSON or YAML): path- and
  operation-level parameters, request bodies, security schemes, and OpenAPI 3.1
  `type` arrays.
- **Postman collections** (v2.0 / v2.1) **with environment files**: folders,
  headers, query, raw / urlencoded / multipart / GraphQL bodies and auth
  (inherited from folders and the collection). `{{variables}}` resolve from the
  environment first, then the collection; Postman `:path` variables become path
  parameters. Scripts are never executed.
- **WSDL 1.1 (SOAP)**: one request per operation per SOAP 1.1 / 1.2 port, with
  the right `SOAPAction` or `action` content type and a sample envelope generated
  from the WSDL's XML Schemas (document and RPC style, SOAP headers, complex and
  extended types, enumerations, attributes).
- **WCF REST help feeds** (the Atom `/help` page of WCF REST Starter Kit
  services): one request per operation from its `UriTemplate` and method, with
  path and query variables as parameters. `Name=<value>` filters listed in an
  operation's description become optional query parameters, sent once you give
  them a value. *Fetch examples* loads the service's own example request bodies
  through Burp.
- **WCF 4 help pages** (the HTML `/help` page of .NET 4 WebHttp services) and
  **ASP.NET AJAX proxies** (`Service.svc/jsdebug`, `/js`, `.asmx/js`): one
  request per operation; AJAX GET arguments are JSON-encoded query parameters,
  POST arguments a JSON body.
- **OData `$metadata`** (v2 / v3 / v4 EDMX): list (with `$filter`, `$select`,
  `$expand`, `$orderby`, `$top`, `$skip`, `$count` / `$inlinecount` offered as
  optional parameters), get / create / update (`PATCH`, or `MERGE` on v2) /
  delete by key (single, string, GUID and composite keys, inherited keys),
  navigation properties, singletons, function and action imports. Bodies and
  schemas come from the entity type (max lengths, required and computed
  properties, complex and collection types).
- **GraphQL introspection results**: one `POST` per query and mutation with the
  operation text, typed example variables (input objects, enums, lists) and a
  bounded selection set.
- **HAR captures, Insomnia v4 exports and Bruno collections**: one request per
  distinct method and path; HAR IDs (`/users/42`, UUIDs, hashes) are grouped into
  `{id}` path parameters with the captured value as the example. Static files,
  page loads and CORS preflights are skipped; `Authorization`, `Cookie` and
  `Proxy-Authorization` headers are dropped (use an auth profile). Insomnia and
  Bruno environment variables are resolved.
- **Endpoint table** with a live filter, a selectable base URL (from the spec's
  `servers` / `host`+`basePath`, or a collection's hosts), and a custom-headers
  field applied to every request.
- **Auth profiles**: Bearer / JWT, Basic, API key (header, query or cookie), and
  OAuth 2.0 (client credentials, password, or authorization code + PKCE with a
  paste-the-redirect sign-in). Refresh tokens are used, stale tokens are renewed
  before a run, and a 401 mid-run refreshes the token once and retries. Switch
  profiles to replay the same requests as different users.
- **Parameter values** for real IDs: `petId=1337` for every parameter with that
  name, or `/users/{id} id=42` for one path only. Values also fill matching
  request-body fields: JSON keys and XML elements or attributes, so
  `accountId=1337` fills `<ns1:accountId>` in a SOAP envelope. **Fill from Proxy** harvests
  real IDs from Proxy history; **Add path parameters** lists what needs a value;
  values can be **imported and exported**.
- **Send & collect**: send the selection through Burp with your thread count and
  delay, and triage every response (status, length, time) in the **Results**
  table, with Burp's request / response viewers and right-click actions.
- **Auth matrix** (BOLA / BFLA): send every selected endpoint once per auth
  profile and with no credentials, compare each response with a baseline user's,
  and flag *same as baseline* and *no auth needed* cells. Export the matrix as CSV
  for the report.
- **Negative tests**: one request per documented constraint broken (below
  `minimum`, above `maxLength`, outside the `enum`, malformed `format`, wrong
  type, `null`, missing required field); 5xx and 2xx answers are flagged.
- **Mass assignment** (API3, BOPLA): re-send write operations with `readOnly`
  and response-only properties (`role`, `balance`, `ownerId`...) added, and flag
  values the response echoes back.
- **Response checks**: every collected response is compared with its documented
  schema (undocumented, secret-looking or write-only properties, wrong types),
  and a passive scan check (Pro) does the same for Proxy traffic.
- **Coverage** (API9, improper inventory): compare the document with Proxy
  history for the target and list undocumented (*shadow*) endpoints, calls to
  other API versions, documented operations never exercised, and deprecated ones
  that still answer. *Probe other versions* re-sends endpoints under `v1` / `v3`
  when the document is `v2`.
- **Intruder-ready**: *Send to Intruder* marks every path, query, header and
  cookie parameter value and every body field (JSON values, XML leaf text, form
  values) as a payload position; auth values and custom headers are left alone.
- **Saved with the project**: the loaded document, base URL, custom headers,
  parameter values, Postman environment and auth profiles are stored in the Burp
  project file and restored when you reopen it.
- **Request preview** and one-click **Send to Repeater / Intruder / Organizer**,
  **Add to Site map** (issued through Burp networking), and **Active scan**
  (Burp Suite Professional).
- **Export as OpenAPI**: the loaded spec or collection, or just the selected
  endpoints, as a normalized OpenAPI 3.0 JSON document for Burp's **Import API
  definition** scan. Parameters keep their real `type` / `format` / `enum` with
  typed examples (your values included); request bodies get a schema inferred
  from their example.
- **Passive detection** of exposed API definitions: responses that are Swagger /
  OpenAPI documents, WSDLs, WCF help feeds or pages, ASP.NET AJAX proxies, OData
  `$metadata` or GraphQL introspection results are flagged as an informational
  scan issue (no extra traffic).

## Security model

The extension treats every spec as untrusted content (PortSwigger BApp rule 1):

- **External `$ref`s are not fetched by default.** Only internal `#/...` JSON
  pointers are resolved, with cycle detection and a depth cap. External /
  relative / URL references are reported as warnings and left unresolved — so a
  hostile spec cannot drive an SSRF or local-file read. *Fetch same-host external
  $refs* (off by default) fetches only documents on the **same scheme, host and
  port** as the document you fetched, through Burp, at most 50 documents and
  25 MB in total; references to any other host, `file:` URLs and user-info URLs
  are never followed, and a document's own `x-bundled` section is discarded
  rather than trusted.
- **Hardened loading.** Input is size-capped; Jackson `StreamReadConstraints`
  bound nesting depth, token and document length; SnakeYAML `LoaderOptions` bound
  code points and nesting and forbid recursive keys. Only the tree model is used —
  never POJO/polymorphic deserialization — so no gadget types are instantiated.
  (Jackson's YAML tree reader does not expand aliases, so "billion-laughs"
  amplification cannot explode the document.)
- **Example generation is budgeted** (depth, node count, array fan-out), so a
  pathological schema cannot blow up memory.
- **Request building sanitises** CR/LF out of header names and values and
  URL-encodes path/query data, preventing request smuggling via spec content.
- **The request line cannot be split**: untrusted path templates are
  percent-encoded (spaces, CR/LF, non-ASCII, unsafe characters) and only plain
  token methods are accepted.
- **Postman collections are untrusted too**: pre-request and test scripts are
  never executed (only counted in a warning); variable expansion is bounded in
  depth and size; nesting and request counts are capped; warnings name variables
  but never print their values.
- **XML is parsed with every XML attack closed**: WSDL files, WCF help feeds and XML bodies are
  refused if they contain a DOCTYPE (no XXE, no entity-expansion bombs); external
  entities, DTDs, schemas and XInclude are disabled; `wsdl:import` and schema
  imports/includes are never fetched, only reported. Generated envelopes drop
  element names that are not valid XML names and escape every value.
- **Request collections are untrusted too**: HAR, Insomnia and Bruno files never
  supply credentials (they are dropped with a warning), Insomnia template tags and
  Bruno scripts are never run, file-upload parts are never read from disk, and
  imports are capped (2,000 requests, 1 MiB per body). HTML help pages and AJAX
  proxies are read with bounded scanners, never executed or rendered.
- **WCF help feeds never choose where requests go**: their links are not
  followed while parsing. *Fetch examples* requests only the example's path
  under the base URL you picked, and keeps a response only if it parses as XML
  (same hardened parser) or JSON.
- **OAuth 2.0 token responses** come from the server under test, so they are
  parsed with the same hardened loader; access and refresh tokens are
  length-capped, must be a single line, and are never logged. Sign-in uses a
  random PKCE verifier and `state` per attempt, and a pasted redirect whose
  `state` does not match is refused.
- **Saved state stays in the project file**: auth profiles (tokens and passwords
  included) are stored in the Burp project, never in Burp's global preferences,
  so they live and die with the engagement's project. A saved document is parsed
  again on load with the same hardened parsers. The only global preference is the
  TLS verification switch below.
- **TLS certificates are verified** on the extension's own fetches (spec URLs,
  external `$ref`s, OAuth 2.0 token requests). For a lab or internal server with
  a self-signed certificate, untick *Verify TLS certificates* under
  **Settings > Extensions > BetterSwaggerParser**. Requests you send to Repeater,
  Intruder, the Site map or the scanner follow Burp's own settings.
- **Passive detection is bounded**: only JSON, YAML, XML, script and plain-text
  responses (plus HTML at a WCF `/help` page) up to 25 MiB are looked at, and only
  their first 64 KiB is decoded and searched. The context menu uses the same check
  and reads the full body on the background worker.
- **Negative tests stay proof-level**: values break the document's own
  constraints (bounds, lengths, enums, formats, types) and carry no injection
  payloads; `pattern` regexes from the document are never kept or evaluated.
  Runs are capped (40 requests per endpoint, 5,000 per run) and confirmed above 500.
- **The passive response check sends nothing**: it reads the response Burp
  already has, parses at most 2 MiB with tight limits, and escapes every property
  name before putting it in the issue's HTML.
- Credentials synthesized from a spec are **placeholders only**; real ones come
  from an auth profile, custom headers or parameter values (trusted GUI input).

All HTTP goes through `api.http()` (BApp rule 5). Slow work runs on a background
thread pool with per-task exception logging to the extension error stream
(rule 3), which is shut down on unload (rule 4). GUI dialogs are parented to the
Burp frame (rule 8). Dependencies are bundled into a single jar (rule 2); the
Montoya API is `compileOnly` and provided by Burp (rule 9).

## Build

Requires JDK 21.

```bash
./gradlew build
```

The self-contained extension jar is written to
`build/libs/BetterSwaggerParser-<version>.jar`. GitHub Actions builds and tests
it on every push and uploads the jar as a workflow artifact
(`.github/workflows/build.yml`).

## Releases

Tagged versions are published automatically to
[GitHub Releases](https://github.com/r0xll/BetterSwaggerParser/releases) with the
built jar attached (`.github/workflows/release.yml`). To cut a release:

```bash
git tag v1.0.0
git push origin v1.0.0
```

The release workflow builds `BetterSwaggerParser-1.0.0.jar` (the jar version
tracks the tag via `-PreleaseVersion`), creates the release, generates notes, and
attaches the jar. You can also trigger it manually from the **Actions** tab
(*release* → *Run workflow*) by entering a version.

### Verifying a download

Each release (and the rolling `latest` build) ships a `.sha256` file and a
GitHub build-provenance attestation that ties the jar to the workflow run that
built it:

```bash
sha256sum -c BetterSwaggerParser-1.12.0.jar.sha256
gh attestation verify BetterSwaggerParser-1.12.0.jar --repo r0xll/BetterSwaggerParser
```

### Rolling `latest` build

Every push to `main` also republishes a single prerelease tagged
[`latest`](https://github.com/r0xll/BetterSwaggerParser/releases/tag/latest) with
the freshly built jar (`.github/workflows/latest.yml`), so there is always an
up-to-date development build to download. It is marked *pre-release* and its tag
moves with each push; use a `v*` tagged release for a stable, pinned version.

## Install in Burp

1. Download the jar from the [latest release](https://github.com/r0xll/BetterSwaggerParser/releases/latest)
   (or build it, or grab it from a CI run's artifacts).
2. Burp → **Extensions** → **Add** → Extension type **Java** → select the jar.
3. Open the **BetterSwaggerParser** tab, load a spec, pick a base URL, and send
   endpoints wherever you need them.

### Burp editions

Works on both **Community** and **Professional**. Parsing, the suite tab,
context-menu import, request preview, OpenAPI export, and sending to
Repeater / Intruder / Organizer / Site map, auth profiles, Postman import,
*Fill from Proxy*, *Send & collect* and the auth matrix all work on Community (Intruder runs are throttled there, as
usual). The two Scanner-backed features — the **Active
scan** button and the passive *exposed spec* issue — require **Professional**;
on Community the button is disabled (its tooltip says why), the passive checks
are not registered, and everything else runs normally. To scan from a
Professional install, use *Add to Site map* or *Export ▸ OpenAPI* there.

## Usage

### 1. Load a definition

Open the **BetterSwaggerParser** tab and pick a source:

- **File**: *Choose spec / collection / WSDL...* takes Swagger 2.0, OpenAPI 3.x
  (JSON or YAML), a Postman collection export, an Insomnia v4 export, a Bruno
  collection (JSON export), a HAR file, a GraphQL introspection result, an OData
  `$metadata` document, a WSDL 1.1 file, or a saved WCF REST help feed / help
  page / AJAX proxy script. The format is detected from the content.
- **Paste**: paste the document and click *Parse pasted spec*.
- **URL**: enter the spec's URL (e.g. `https://host/service.asmx?wsdl` or
  `https://host/Service/help` for a WCF REST service) and click
  *Fetch via Burp* (it goes through Burp, so upstream proxies and session rules
  apply). Tick *Fetch same-host external $refs* for a document split across
  files (`$ref: schemas/pet.yaml#/Pet`): those files are fetched through Burp from
  the same origin and bundled, and the bundled document is what is saved with the
  project, so it reloads offline.
- **Context menu**: right-click a Proxy / Repeater message whose response is a
  spec, then *Send to BetterSwaggerParser*.

For a **Postman collection**, also load its environment with *Postman
environment...* (before or after the collection). Environment values override
the collection's variables; *Clear environment* drops them. Loading or clearing
an environment re-parses the collection.

For a **WCF REST help feed**, the base URL defaults to the address you fetched it
from without `/help`. The feed itself usually names the server's internal address
(e.g. `http://localhost:18371/Service`), which is offered as a second choice.
Operations with a request body start with an empty placeholder: pick the base URL
and click *Fetch examples* to load the service's example bodies through Burp. A
single `<entry>` copied out of a feed can be pasted too.

For **OData**, fetch `https://host/service.svc/$metadata`; the base URL is the
service root. For **GraphQL**, the request path is taken from the URL the
introspection result was fetched from (else `/graphql`): run the standard
introspection query in Repeater, then send the response to the tab with the
context menu. For an **ASP.NET AJAX** service, fetch `Service.svc/jsdebug`.

Check the **Warnings** tab after loading: it lists external `$ref`s that were
not fetched, undefined Postman variables, ignored scripts, and base URLs on a
different host than the spec.

### 2. Point it at the target

- **Base URL**: pick one of the spec's servers / the collection's hosts, or type
  your own (e.g. `https://staging.example.com/v1`). Requests are built against it.
- **Custom headers**: one `Name: value` per line, added to every request and
  overriding everything else.
- **Auth**: add one or more auth profiles under **Settings > Extensions >
  BetterSwaggerParser** (the *Profiles...* button points there; edits apply as
  you type), then pick the active one in the **Auth** box (*None* keeps the
  document's own auth). For
  OAuth 2.0, fill in the token URL and client details and click *Get token*
  (also available next to the Auth box when the token expires). Switching
  profiles is the quickest way to replay requests as another user when testing
  authorization (IDOR / BOLA).
- **OAuth 2.0 authorization code + PKCE** (SPAs, mobile apps, anything behind an
  interactive login): set the authorization URL, token URL, client ID and the
  client's registered redirect URI, then click *Get token*. Open the URL shown in
  Burp's browser, sign in as that profile's user, and paste the address the
  browser lands on (the page may not load; only the URL matters). The `state` is
  checked and the code is exchanged with its PKCE verifier (S256) through Burp.
- **Token lifecycle**: a refresh token returned by the server is kept and used
  first; client-credentials and password profiles fall back to their own grant
  when it is rejected. Send & collect, the auth matrix and the tests renew any
  token that is missing or within 30 s of expiry before they start, and a 401
  during a run refreshes that profile's token once for all threads and retries
  the request (the Note column says *401, token refreshed, retried*). A token
  that is refused again is left as a 401, and a profile is refreshed at most
  once every 30 s, so a real 401 never turns into a refresh storm. An
  authorization-code profile without a refresh token needs *Get token* again.

### 3. Give IDs real values

Generated placeholders (`0`, an all-zero UUID, `string`) usually point at objects
that don't exist, so requests stop at a 404. Use **Parameter values**:

```
petId=1337                 # every parameter named petId
/users/{id} id=42          # only this path template; wins over a plain line
/orders/{id} id=9001
```

- *Add path parameters* appends a line for each path parameter that has no
  value yet (scoped per path when a name such as `id` is shared).
- *Fill from Proxy* reads Proxy history for the base URL's host and appends the
  most recent real IDs (and declared query values) for matching endpoints. Browse
  the application first so history has something to offer.
- *Import...* / *Export...* save the values to a text file and load them back;
  imported lines win over earlier ones.
- **Documented filters** (WCF help feeds): parameters read from an operation's
  description, such as `Status=<100>`, are left out of requests until you give
  them a value here (`Status=100`, or `/Queue/{QueueName}/Count Status=100`).
  *Fill from Proxy* also picks up values seen in history. They are always listed
  in the OpenAPI export.
- Values also fill **request-body fields** with the same name: JSON keys (a number
  stays a number) and XML elements or attributes, matched by local name. For a
  SOAP operation, look at the envelope in the preview and add e.g.
  `accountId=1337`.

The **Request preview** is Burp's own read-only HTTP editor (Pretty / Raw / Hex,
syntax highlighting) and updates shortly after you stop editing values, headers or
the auth profile.

### 4. Send and scan

Select one or more endpoints (use the filter box to narrow the list) and:

- **Send to Repeater / Intruder / Organizer**: one tab or item per endpoint (SOAP
  and WCF operations are named after the operation). Intruder tabs arrive with
  every parameter and body-field value already marked as a payload position, so
  you can pick a payload list and start.
- **Add to Site map**: issues the requests through Burp and adds the responses.
- **Active scan** (Professional only; disabled on Community): queues the requests
  in a Burp active audit.

### 5. Triage responses and test authorization

**Send & collect** sends the selected endpoints with the active auth profile and
lists the responses under **Results → Responses**. Set **Threads** and **Delay
(ms)** in the Results toolbar first (the delay spaces request starts across all
threads; runs over 500 requests ask before starting). **Stop** ends a run.
Right-click rows to send them to Repeater, Intruder, Organizer or the Site map.

**Auth matrix...** compares users. Create a profile per role first (e.g. `admin`,
`alice`, `bob`), pick the profiles, the **baseline** (the user who should have
access, usually the most privileged) and whether to add a **No auth** column.
Every selected endpoint is sent once per column; **Results → Auth matrix** shows
one row per endpoint:

| Cell | Meaning |
|---|---|
| `same as baseline` (red) | a 2xx about the size of the baseline's response: likely broken authorization (OWASP API1 / API5) |
| `no auth needed` (red) | a 2xx with no credentials at all |
| `2xx, differs` (amber) | success with a different size: check whether it is the user's own data or someone else's |
| `enforced` (green) | 401 / 403 |
| `inconclusive` | any other status, e.g. a 404 because the ID does not exist for anyone |

Give IDs real values first (step 3), ideally objects owned by the baseline user,
so a 2xx for another user really is access to someone else's object. Authorization
or Cookie lines in Custom headers are ignored during a matrix run (they would
override every profile). Tick **findings only** to hide the rest, select a cell to
see its exchange, and **Export matrix CSV...** for the report. The verdicts are
heuristics: confirm each finding in Repeater.

### Tests: negative inputs, mass assignment, response checks

Select endpoints, then pick from **Tests ▾**. Both runs go to **Results** with the
active auth profile, thread count and delay; the *Profile / test* column says what
each request tests and **Note** gives the verdict.

- **Negative tests** builds one request per documented constraint on each
  parameter and JSON body property (nested objects included): below `minimum` /
  at `exclusiveMinimum`, above `maximum`, int32 / int64 overflow, a decimal for an
  integer, shorter than `minLength`, longer than `maxLength` (or 10,000 chars
  when unbounded), a value outside the `enum`, a malformed `email` / `uuid` /
  `date-time` / `uri`, the wrong JSON type, `null`, and each required property
  left out. Notes: **5xx: unhandled input** (look for stack traces, then try
  real payloads in Repeater) and **2xx: invalid input accepted** (server-side
  validation missing).
- **Mass assignment** sends each selected POST / PUT / PATCH with a JSON body
  plus properties the client should not control: `readOnly` properties of the
  request schema, and properties that only appear in the resource's response
  schema (from the same operation or the matching `GET`). Values are chosen to be
  recognisable (`role: admin` or the most privileged `enum` value,
  `balance: 999999`, `ownerId: 1`). The variant **+ common privilege fields** also
  adds `role`, `isAdmin`, `permissions`, `ownerId`, `tenantId`, `plan`... Notes:
  **reflected: role=admin** when the response echoes an injected value, or
  **2xx: accepted** — then `GET` the resource to confirm the change stuck.
- **Response checks** run on every collected response (Send & collect, version
  probes, tests): the JSON body is compared with the operation's documented
  response schema (exact status, then `2XX`, then `default`). The note lists
  undocumented properties, write-only properties returned (e.g. `password`),
  wrong types, values outside an `enum` and missing required properties;
  secret-looking names (`passwordHash`, `apiKey`, `ssn`, `refresh_token`...) are
  named. With Burp Pro, the passive check **API response contains undocumented
  data** reports the same for Proxy traffic to the base URL's host (Low when a
  secret-looking or write-only property is returned, otherwise Information;
  OWASP API3:2023, CWE-213).

### Coverage: what the document leaves out

Browse the application through Burp first, then open **Coverage** and click
**Analyze Proxy history**. Requests in Proxy history for the base URL's host and
port are matched against the document (static files are ignored):

| Kind | Meaning |
| --- | --- |
| *not in spec* | Called by the client but undocumented. ID-like segments (numbers, UUIDs, hex, long tokens) are grouped, so `/users/42/sessions/9f86…` becomes `/users/{id}/sessions/{id2}`. |
| *other API version* | The same path under another version (`/v1/...` while the document is `/v2/...`): old versions often miss newer authorization checks. |
| not exercised | Documented operations the client never called: test these by hand. |
| exercised | Matched; the note says *deprecated, still answers 2xx* when the document deprecates it. |

Right-click undocumented rows and choose **Add to endpoint list**: they become
normal endpoints (grouped IDs are path parameters, prefilled with an observed
value) for Send & collect, the auth matrix, Intruder and scanning. Added endpoints
are not saved with the project. **Probe other versions** sends the selected rows
(or every endpoint) with the version in the base URL or path changed to its
neighbours (`v2` → `v1`, `v3`) and collects the responses under **Results**; a 2xx
on an undocumented version is worth a closer look. **Export CSV...** writes the
table for the report (OWASP API9:2023 Improper Inventory Management). History is
read in the background and no history item is kept.

### Saved with the project

Everything you set up in the tab is saved in the Burp project file as you go: the
loaded document (and its source URL), the Postman environment, base URL, custom
headers, parameter values and auth profiles. Reopen the project and the tab comes
back as you left it. Results, the auth matrix and fetched WCF example bodies are
not saved (send again, or click *Fetch examples* again). On Burp Community,
projects are temporary, so state lasts until Burp closes.

### 6. Export for an API-only scan and other tools

*Export ▾* works on the selected endpoints, or all of them when nothing is
selected.

**OpenAPI 3.0 (for Burp's API scan)** writes the selected endpoints (or all of them) as an
OpenAPI 3.0 JSON file with `servers` set to your base URL and your parameter
values as typed examples. In Burp, start a new scan with **Import API
definition** and choose that file. OpenAPI allows one operation per method and
path, so endpoints that share both (all operations of a SOAP port, repeated
Postman requests) are exported once and the status line says how many were left
out; scan SOAP operations from the tab with *Active scan* instead. Configure authentication in the scan's own
settings: auth profiles apply to requests sent from the tab, not to the export.

The other exports carry exactly what the tab would send (base URL, parameter
values, custom headers and the active auth profile):

| Export | Use it with |
|---|---|
| **curl script (bash / zsh)** / **(fish)** | Replay outside Burp; one commented `curl -sS -i -k -g --path-as-is` per request. Quoting follows the shell you pick (fish treats `\` and `\'` inside single quotes as escapes). Add `-x http://127.0.0.1:8080` to send through Burp. |
| **URL list** | `nuclei -l api-urls.txt`, `httpx -l api-urls.txt` |
| **Path wordlist** | `ffuf -u https://host/base/FUZZ -w api-paths.txt` (paths relative to the base URL's path, values filled in) |
| **Parameter-name wordlist** | `ffuf -u 'https://host/endpoint?FUZZ=1' -w api-params.txt -fs <size>`, `arjun -w api-params.txt` (query, form and top-level JSON body names) |
| **Copy selected as curl** | Clipboard, same quoting choices |

curl scripts and copied commands include the active auth profile's credentials
and your custom headers: the status line says so; handle the file as a secret.

## Tests

CI also runs CodeQL (`security-extended`) on every push and pull request to
`main`, validates the Gradle wrapper, and Dependabot proposes weekly Gradle and
Actions updates.

```bash
./gradlew test
```

The Burp-independent core (`io.github.r0xll.betterswagger.core`) is covered by
JUnit 5 tests: Swagger 2.0, OpenAPI 3.0 / 3.1, Postman, Insomnia, Bruno, HAR, GraphQL,
OData v2 / v4, WSDL, WCF help-feed / help-page / AJAX-proxy fixtures, same-origin
`$ref` bundling, curl quoting for bash and fish, URL / path / parameter wordlists, XXE and
entity-expansion refusal, SOAP envelope generation, body-field values, cyclic and
external `$ref`s, YAML alias bombs, deeply nested documents, bounded variable
expansion, request-line and header injection, auth profiles and OAuth 2.0 token
handling, parameter-value scoping, Proxy-history matching, the OpenAPI export,
the auth-matrix verdicts, CSV escaping, spec-vs-traffic coverage and version probes, schema snapshots,
negative tests, mass-assignment probes, response-schema checks, PKCE and
redirect parsing, refresh-token handling and the shared 401 refresh, Intruder payload positions and saved-state
encoding. The bulk sender, the results / matrix
models and the Proxy-history scan are also exercised headless against fakes.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

This extension bundles Jackson and SnakeYAML (both Apache-2.0) in its distributed
jar; their notices are reproduced in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)
and carried inside the jar's `META-INF`. The Montoya API is referenced at compile
time only and provided by Burp at runtime, so it is not redistributed here.
