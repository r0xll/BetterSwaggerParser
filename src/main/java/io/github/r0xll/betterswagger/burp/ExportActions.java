package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import io.github.r0xll.betterswagger.core.ApiSpec;
import io.github.r0xll.betterswagger.core.AuthValues;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.OpenApiExporter;
import io.github.r0xll.betterswagger.core.RequestBuilder;
import io.github.r0xll.betterswagger.core.RequestExports;

import javax.swing.JFileChooser;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The tab's Export menu: OpenAPI for Burp's API scan, curl scripts, URL lists
 * and wordlists, and copy-as-curl. Everything the tab owns is reached through
 * {@link Host}; requests are built and files written on the background worker
 * (BApp rule 3), dialogs are parented to the Burp frame (rule 8).
 */
final class ExportActions {

    /** What the export needs from the tab. Called on the EDT. */
    interface Host {
        ApiSpec spec();

        List<Endpoint> selectedEndpoints();

        /** Endpoints with the user's parameter values applied. */
        List<Endpoint> withValues(List<Endpoint> endpoints);

        String baseUrl();

        Map<String, String> customHeaders();

        AuthValues activeAuth();

        boolean hasActiveProfile();

        /** Shows an error and returns false when the selection or base URL is missing. */
        boolean validateSelection(List<Endpoint> selected, String baseUrl);

        void status(String text);

        void error(String text);
    }

    private final MontoyaApi api;
    private final BackgroundWorker worker;
    private final Host host;
    private final OpenApiExporter exporter = new OpenApiExporter();

    ExportActions(MontoyaApi api, BackgroundWorker worker, Host host) {
        this.api = api;
        this.worker = worker;
        this.host = host;
    }

    /** The "Export ▾" button with its menu. */
    javax.swing.JButton button() {
        javax.swing.JButton export = new javax.swing.JButton("Export \u25BE");
        javax.swing.JPopupMenu exportMenu = new javax.swing.JPopupMenu();
        exportMenu.add(menuItem("OpenAPI 3.0 (for Burp's API scan)...", this::exportAsOpenApi));
        exportMenu.addSeparator();
        exportMenu.add(menuItem("curl script (bash / zsh)...", () -> exportText(TextExport.CURL_POSIX)));
        exportMenu.add(menuItem("curl script (fish)...", () -> exportText(TextExport.CURL_FISH)));
        exportMenu.add(menuItem("URL list (nuclei, httpx)...", () -> exportText(TextExport.URLS)));
        exportMenu.add(menuItem("Path wordlist (ffuf, feroxbuster)...", () -> exportText(TextExport.PATHS)));
        exportMenu.add(menuItem("Parameter-name wordlist (ffuf, Arjun)...", () -> exportText(TextExport.PARAMS)));
        exportMenu.addSeparator();
        exportMenu.add(menuItem("Copy selected as curl (bash / zsh)", () -> copyCurl(RequestExports.Shell.POSIX)));
        exportMenu.add(menuItem("Copy selected as curl (fish)", () -> copyCurl(RequestExports.Shell.FISH)));
        export.setToolTipText("Exports the selection, or every endpoint when nothing is selected. Requests carry the "
                + "base URL, values, custom headers and active auth profile.");
        export.addActionListener(e -> exportMenu.show(export, 0, export.getHeight()));
        return export;
    }

    private static javax.swing.JMenuItem menuItem(String label, Runnable action) {
        javax.swing.JMenuItem item = new javax.swing.JMenuItem(label);
        item.addActionListener(e -> action.run());
        return item;
    }

    /**
     * Export the loaded spec (or the current selection) as an OpenAPI 3.0 JSON
     * document, for feeding into Burp's "Import API definition" API scan. Building
     * and file I/O run on the background worker (BApp rule 3).
     */
    void exportAsOpenApi() {
        if (host.spec() == null || host.spec().endpoints().isEmpty()) {
            host.error("Load a spec first.");
            return;
        }
        // Export the selection if the user has one, otherwise the whole spec.
        List<Endpoint> selected = host.selectedEndpoints();
        List<Endpoint> toExport = selected.isEmpty() ? host.spec().endpoints() : selected;
        String baseUrl = host.baseUrl();

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export as OpenAPI");
        String suggested = (host.spec().title().isBlank() ? "api" : host.spec().title())
                .replaceAll("[^A-Za-z0-9._-]", "_");
        chooser.setSelectedFile(new java.io.File(suggested + "-openapi.json"));
        int result = chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame());
        if (result != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();

        // Snapshot the model before leaving the EDT so the worker touches no Swing state.
        ApiSpec spec = host.spec();
        List<Endpoint> endpoints = host.withValues(toExport);
        int count = endpoints.size();
        worker.submit("export OpenAPI", () -> {
            try {
                OpenApiExporter.Export export = exporter.export(spec, baseUrl, endpoints);
                Files.writeString(path, export.json());
                int skipped = export.skippedDuplicates();
                host.status("Exported " + (count - skipped) + " endpoint(s) to " + path.getFileName()
                        + (skipped == 0 ? "." : "; " + skipped + " left out because OpenAPI allows one operation "
                        + "per method and path (e.g. SOAP operations sharing one address)."));
            } catch (IOException ex) {
                host.error("Could not write OpenAPI file: " + ex.getMessage());
            }
        });
    }

    private enum TextExport {
        CURL_POSIX("curl script", ".sh"), CURL_FISH("curl script", ".fish"), URLS("URL list", "-urls.txt"),
        PATHS("path wordlist", "-paths.txt"), PARAMS("parameter-name wordlist", "-params.txt");

        final String title;
        final String suffix;

        TextExport(String title, String suffix) {
            this.title = title;
            this.suffix = suffix;
        }
    }

    /**
     * Write a text export of the selection (or every endpoint). The model is
     * snapshotted on the EDT; requests are built and the file written on the worker.
     */
    private void exportText(TextExport kind) {
        if (host.spec() == null || host.spec().endpoints().isEmpty()) {
            host.error("Load a spec first.");
            return;
        }
        List<Endpoint> selected = host.selectedEndpoints();
        List<Endpoint> endpoints = host.withValues(selected.isEmpty() ? host.spec().endpoints() : selected);
        String baseUrl = host.baseUrl();
        if (kind != TextExport.PARAMS && baseUrl.isEmpty()) {
            host.error("Select or enter a base URL first.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export " + kind.title);
        String suggested = (host.spec().title().isBlank() ? "api" : host.spec().title())
                .replaceAll("[^A-Za-z0-9._-]", "_");
        chooser.setSelectedFile(new java.io.File(suggested + kind.suffix));
        if (chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();
        Map<String, String> headers = host.customHeaders();
        AuthValues auth = host.activeAuth();
        boolean withAuth = host.hasActiveProfile() || !headers.isEmpty();
        worker.submit("export " + kind.title, () -> {
            try {
                List<RequestExports.Labeled> built = kind == TextExport.PARAMS ? List.of()
                        : buildLabeled(endpoints, baseUrl, headers, auth);
                List<RequestBuilder.BuiltRequest> requests =
                        built.stream().map(RequestExports.Labeled::request).toList();
                String text = switch (kind) {
                    case CURL_POSIX -> RequestExports.curlScript(built, RequestExports.Shell.POSIX);
                    case CURL_FISH -> RequestExports.curlScript(built, RequestExports.Shell.FISH);
                    case URLS -> RequestExports.urlList(requests);
                    case PATHS -> RequestExports.pathWordlist(requests, baseUrl);
                    case PARAMS -> RequestExports.parameterWordlist(endpoints);
                };
                Files.writeString(path, text);
                long lines = text.lines().filter(l -> !l.isBlank() && !l.startsWith("#")).count();
                boolean curl = kind == TextExport.CURL_POSIX || kind == TextExport.CURL_FISH;
                host.status("Exported " + (curl ? built.size() + " request(s)" : lines + " line(s)") + " to "
                        + path.getFileName() + (curl && withAuth
                        ? " (it contains the active auth profile / custom headers: treat it as a secret)." : "."));
            } catch (IOException ex) {
                host.error("Could not write " + kind.title + ": " + ex.getMessage());
            }
        });
    }

    /** Copy the selected endpoints as curl commands to the clipboard. */
    private void copyCurl(RequestExports.Shell shell) {
        List<Endpoint> selected = host.selectedEndpoints();
        String baseUrl = host.baseUrl();
        if (!host.validateSelection(selected, baseUrl)) {
            return;
        }
        List<RequestExports.Labeled> built = buildLabeled(host.withValues(selected), baseUrl, host.customHeaders(),
                host.activeAuth());
        String text = built.size() == 1 ? RequestExports.curl(built.get(0).request(), shell) + "\n"
                : String.join("\n", built.stream().map(l -> "# " + l.label().replaceAll("[\\r\\n]", " ") + "\n"
                + RequestExports.curl(l.request(), shell) + "\n").toList());
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new java.awt.datatransfer.StringSelection(text), null);
        host.status("Copied " + built.size() + " curl command(s) to the clipboard.");
    }

    private List<RequestExports.Labeled> buildLabeled(List<Endpoint> endpoints, String baseUrl,
                                                      Map<String, String> headers, AuthValues auth) {
        RequestBuilder builder = new RequestBuilder();
        List<RequestExports.Labeled> out = new ArrayList<>();
        for (Endpoint ep : endpoints) {
            try {
                String label = ep.method() + " " + ep.path() + (ep.summary().isBlank() ? "" : "  " + ep.summary());
                out.add(new RequestExports.Labeled(label, builder.build(ep, baseUrl, headers, auth)));
            } catch (RuntimeException ex) {
                api.logging().logToError("Failed to build request for " + ep.method() + " " + ep.path(), ex);
            }
        }
        return out;
    }
}
