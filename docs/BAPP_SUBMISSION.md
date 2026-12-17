# BApp Store submission notes

Evidence for each of PortSwigger's BApp acceptance criteria, plus the store
text and a record of the last live smoke test. Paths are relative to the
repository root.

## Store listing

**Name:** BetterSwaggerParser

**Summary (one line):** Turns OpenAPI / Swagger, Postman, Insomnia, Bruno, HAR,
GraphQL introspection, OData `$metadata`, WSDL and WCF help documents into
ready-to-send requests, with auth profiles, an authorization matrix,
negative / mass-assignment tests, spec-vs-traffic coverage and exports.

**Description:**

> BetterSwaggerParser loads an API description from a file, pasted text, a URL
> fetched through Burp, or a response in Proxy / Repeater, and builds one
> request per operation. Send them to Repeater, Intruder (with every value
> marked as a payload position), Organizer, the site map or the scanner.
>
> - Formats: Swagger 2.0, OpenAPI 3.0 / 3.1 (optional same-host external
>   `$ref` bundling), Postman v2 with environments, Insomnia v4, Bruno, HAR,
>   GraphQL introspection, OData v2–v4 `$metadata`, WSDL 1.1, WCF REST help
>   feeds and pages, ASP.NET AJAX proxies.
> - Auth profiles (Bearer, Basic, API key, OAuth 2.0 client credentials /
>   password / authorization code + PKCE, with refresh and 401 retry).
> - Results table and an authorization matrix across profiles (BOLA / BFLA).
> - Negative tests from schema constraints, mass-assignment probes and a
>   passive check for responses that leak undocumented or write-only fields.
> - Coverage: endpoints seen in Proxy history that the document omits, and
>   other API versions.
> - Exports: OpenAPI 3.0 for Burp's API scan, curl (bash or fish), URL lists
>   and ffuf path / parameter wordlists.
>
> Works in Community and Professional (scanner features need Professional).

## Acceptance criteria

| # | Criterion | How it is met | Where |
|---|---|---|---|
| 1 | Operates securely | Every document and response is untrusted: size and nesting caps, tree-model parsing only, DOCTYPE refused (no XXE), external `$ref`s off by default and same-origin only when enabled, request-line / header injection prevented, credential headers dropped from imported captures, scripts never executed, HTML disabled on Swing labels showing document text, issue HTML escaped. The extension's own fetches (spec URL, `$ref`s, OAuth tokens) verify upstream TLS certificates (`RequestOptions.withUpstreamTLSVerification()`), with an opt-out in its settings panel for self-signed lab servers. | `core/SpecLoader`, `core/SafeXml`, `core/RefResolver`, `core/RefBundler`, `core/RequestBuilder`, `core/RequestSet`, README "Security model" |
| 2 | Includes all dependencies | Single fat jar; Jackson and SnakeYAML bundled; Montoya is `compileOnly`. | `build.gradle.kts` |
| 3 | Uses threads for responsiveness | Parsing, fetching, bulk sends, exports and file I/O run on `BackgroundWorker` pools; Swing updates via `invokeLater`; exceptions in background tasks go to the extension error stream; shared state guarded (`Pacer` fair lock, run tokens in `ResultsPanel`). On the EDT: request preview and endpoint filter are debounced (250 ms / 200 ms); the context menu and passive check prefilter by MIME type and size and search only the first 64 KiB, and the full body is read on the worker. | `burp/BackgroundWorker`, `burp/BulkSender`, `burp/ResultsPanel`, `burp/SpecDetector`, `burp/SpecContextMenu` |
| 4 | Unloads cleanly | `registerUnloadingHandler` saves UI state and shuts down every pool. Verified live: no `BetterSwaggerParser-*` threads remain after unload. | `burp/UnloadHandler`, `burp/BetterSwaggerParser` |
| 5 | Uses Burp networking | All HTTP goes through `api.http().sendRequest` (spec fetch, `$ref` bundling, OAuth token requests, sends, probes); the extension's own fetches pass `RequestOptions` via `NetworkSettings`. Passive checks read only the response they are given. | `burp/SwaggerTab`, `burp/TokenService`, `burp/SpecScanCheck`, `burp/ResponseSchemaCheck` |
| 6 | Supports offline working | Nothing is fetched unless the user asks; a bundled document is saved with the project and reloads with no network. | `burp/ProjectState`, `core/DocumentRouter` |
| 7 | Copes with large projects | No long-term references to Montoya request/response objects; Proxy history is read with a filter that keeps nothing; results are copied to temp files; imports and runs are capped. | `burp/CoveragePanel`, `burp/ResultsPanel` |
| 8 | Parents GUI elements | Dialogs and file choosers use `SwingUtils.suiteFrame()`. Settings (network options, auth profiles) live in Burp's own Settings dialog via `registerSettingsPanel`; the request preview is Burp's `createHttpRequestEditor(READ_ONLY)`. | `burp/SwaggerTab`, `burp/ExportActions`, `burp/ExtensionSettingsPanel`, dialogs |
| 9 | Uses the Montoya API artifact | `net.portswigger.burp.extensions:montoya-api` from Maven Central, built with Gradle. | `build.gradle.kts` |

## Build from source (for the BApp team)

```bash
./gradlew build
# -> build/libs/BetterSwaggerParser-<version>.jar
```

Java 21, Gradle wrapper included (validated in CI). Releases ship a
`.sha256` checksum and a GitHub build-provenance attestation.

## Live smoke test (last run: Burp Suite Community 2026.3.3, Linux, Java 21)

1. Extension loaded from a user-options file; the tab appeared with no
   output on the error stream; Burp rated system impact *Low*.
2. A split OpenAPI document (three external `$ref` files) fetched with
   *Fetch same-host external $refs*: Burp requested the root and each file once;
   endpoints, base URL and a request body built from a bundled schema were
   correct; the warning reported three bundled documents.
3. *Export ▾* menu opened; *Send to Repeater* created a named tab with the
   right target and body.
4. Unload from the Extensions tab: tab removed, no extension threads left,
   error pane empty, system impact *None*.

Not covered live: Professional-only scanner integration, OAuth sign-in against a
real identity provider.
