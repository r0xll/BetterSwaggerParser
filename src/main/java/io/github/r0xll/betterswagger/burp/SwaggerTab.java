package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.r0xll.betterswagger.core.ApiSpec;
import io.github.r0xll.betterswagger.core.AuthProfile;
import io.github.r0xll.betterswagger.core.AuthValues;
import io.github.r0xll.betterswagger.core.OAuth2Client;
import io.github.r0xll.betterswagger.core.Endpoint;
import io.github.r0xll.betterswagger.core.OpenApiExporter;
import io.github.r0xll.betterswagger.core.Param;
import io.github.r0xll.betterswagger.core.ParamValues;
import io.github.r0xll.betterswagger.core.ProxyValueHarvester;
import io.github.r0xll.betterswagger.core.PostmanParser;
import com.fasterxml.jackson.databind.JsonNode;
import io.github.r0xll.betterswagger.core.ParseResult;
import io.github.r0xll.betterswagger.core.SpecException;
import io.github.r0xll.betterswagger.core.WcfHelpParser;
import io.github.r0xll.betterswagger.core.DocumentRouter;
import io.github.r0xll.betterswagger.core.RequestExports;

import javax.swing.DefaultComboBoxModel;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The extension's suite tab. Lets the user load a spec (from a file, pasted text,
 * a URL fetched through Burp, or a captured response), review the discovered
 * endpoints, preview the request that would be sent, and dispatch endpoints to
 * Repeater / Intruder / Organizer / Site map / Scanner.
 *
 * <p>Threading (BApp rule 3): parsing, URL fetching and bulk sending run on the
 * {@link BackgroundWorker}; this class only touches Swing components on the EDT,
 * marshalling back with {@link SwingUtilities#invokeLater}. All dialogs are
 * parented to the Burp frame (BApp rule 8) via {@code api.userInterface()}.
 */
final class SwaggerTab {

    private final MontoyaApi api;
    private final BackgroundWorker worker;
    private final RequestDispatcher dispatcher;

    private final JPanel root = new JPanel(new BorderLayout());
    private final EndpointTableModel tableModel = new EndpointTableModel();
    private final JTable table = new JTable(tableModel);
    private final TableRowSorter<EndpointTableModel> sorter = new TableRowSorter<>(tableModel);
    private final JTextField filterField = new JTextField(20);
    private final JComboBox<String> baseUrlBox = new JComboBox<>();
    private final JTextArea headersArea = new JTextArea(4, 40);
    private final JTextArea paramValuesArea = new JTextArea(4, 30);
    private final JTextArea pasteArea = new JTextArea(8, 40);
    private final JTextField urlField = new JTextField(30);
    private final javax.swing.JCheckBox bundleRefs = new javax.swing.JCheckBox("Fetch same-host external $refs");
    private final JTextArea previewArea = new JTextArea();
    private final JTextArea warningsArea = new JTextArea(4, 40);
    private final JLabel status = new JLabel("No spec loaded.");

    private final OpenApiExporter exporter = new OpenApiExporter();
    private ApiSpec currentSpec;

    // Postman state, written on the worker and read on both threads.
    private final JLabel environmentLabel = new JLabel("No Postman environment");
    private volatile Map<String, String> postmanEnvironment = Map.of();
    private volatile JsonNode lastCollection;

    // Auth profiles: edited and read on the EDT only. Index 0 of the box is "None".
    private final List<AuthProfile> authProfiles = new ArrayList<>();
    private final JComboBox<String> authBox = new JComboBox<>(new String[]{"None"});
    private final JButton fetchExamplesButton = new JButton("Fetch examples");

    // Bulk sends and the auth matrix.
    private final ResultsPanel results;
    private final BulkSender sender;
    private final JTabbedPane lowerTabs = new JTabbedPane();
    private final CoveragePanel coverage;
    private final LoadedSpec loadedSpec = new LoadedSpec();
    private final TokenService tokens;
    /** True while a run re-enters after its tokens were refreshed (EDT only). */
    private boolean skipTokenCheck;

    // State kept in the Burp project file.
    private final ProjectState state;
    private final javax.swing.Timer saveTimer = new javax.swing.Timer(800, e -> saveUiNow());
    private String pendingBaseUrl;

    SwaggerTab(MontoyaApi api, BackgroundWorker worker, RequestDispatcher dispatcher) {
        this.api = api;
        this.worker = worker;
        this.dispatcher = dispatcher;
        this.results = new ResultsPanel(api, worker, dispatcher);
        this.sender = new BulkSender(api, worker);
        this.coverage = new CoveragePanel(api, worker, new CoverageHost());
        this.tokens = new TokenService(api, this::applyTokenUpdate);
        this.state = new ProjectState(api);
        saveTimer.setRepeats(false);
        buildUi();
    }

    JComponent component() {
        return root;
    }

    /** The loaded document and base URL, for the passive response check. */
    LoadedSpec loadedSpec() {
        return loadedSpec;
    }

    /** Publish the current document and base URL to the passive check (EDT). */
    private void publishSpec() {
        loadedSpec.publish(currentSpec, currentBaseUrl());
    }

    // ---- UI construction -------------------------------------------------

    private void buildUi() {
        // Text from a loaded document (titles, summaries, paths, operation names) is
        // untrusted. Swing renders text starting with <html> as HTML, which could
        // fetch remote images from outside Burp, so HTML rendering is turned off
        // wherever such text is shown (BApp rule 1).
        table.setDefaultRenderer(Object.class, new PlainTextCellRenderer());
        DefaultListCellRenderer plainList = new DefaultListCellRenderer();
        plainList.putClientProperty("html.disable", Boolean.TRUE);
        baseUrlBox.setRenderer(plainList);
        status.putClientProperty("html.disable", Boolean.TRUE);
        environmentLabel.putClientProperty("html.disable", Boolean.TRUE);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setRowSorter(sorter);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                updatePreview();
            }
        });
        previewArea.setEditable(false);
        warningsArea.setEditable(false);
        headersArea.setToolTipText("One header per line, e.g.  Authorization: Bearer <token>");
        paramValuesArea.setToolTipText("One per line: petId=1337 applies to every parameter with that name; "
                + "/users/{id} id=42 applies only to that path and wins over a plain line. Used in "
                + "previews, sends and the OpenAPI export.");
        // Keep the preview in step with what would actually be sent.
        paramValuesArea.getDocument().addDocumentListener(new SimpleDocListener(this::updatePreview));
        headersArea.getDocument().addDocumentListener(new SimpleDocListener(this::updatePreview));
        // Save edits to the project file, debounced.
        headersArea.getDocument().addDocumentListener(new SimpleDocListener(saveTimer::restart));
        paramValuesArea.getDocument().addDocumentListener(new SimpleDocListener(saveTimer::restart));
        baseUrlBox.addActionListener(e -> {
            saveTimer.restart();
            publishSpec();
        });

        JSplitPane centre = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table),
                previewPanel());
        centre.setResizeWeight(0.5);

        root.add(sourcePanel(), BorderLayout.NORTH);
        root.add(centre, BorderLayout.CENTER);
        root.add(actionPanel(), BorderLayout.SOUTH);
    }

    private JComponent sourcePanel() {
        JTabbedPane sources = new JTabbedPane();

        // File.
        JPanel filePanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton chooseFile = new JButton("Choose spec / collection / WSDL...");
        chooseFile.setToolTipText("Swagger 2.0, OpenAPI 3.x (JSON/YAML), a Postman collection (v2.x), a WSDL 1.1 "
                + "file or a WCF REST help feed (Atom)");
        chooseFile.addActionListener(e -> chooseFile());
        filePanel.add(chooseFile);
        JButton chooseEnvironment = new JButton("Postman environment...");
        chooseEnvironment.setToolTipText("Variables for {{name}} references in a Postman collection. "
                + "They override the collection's own variables.");
        chooseEnvironment.addActionListener(e -> chooseFile());
        filePanel.add(chooseEnvironment);
        filePanel.add(button("Clear environment", this::clearEnvironment));
        filePanel.add(environmentLabel);
        sources.addTab("File", filePanel);

        // Paste.
        JPanel pastePanel = new JPanel(new BorderLayout());
        pastePanel.add(new JScrollPane(pasteArea), BorderLayout.CENTER);
        JButton parsePaste = new JButton("Parse pasted spec");
        parsePaste.addActionListener(e -> importFromText(pasteArea.getText(), null));
        pastePanel.add(parsePaste, BorderLayout.SOUTH);
        sources.addTab("Paste", pastePanel);

        // URL.
        JPanel urlPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        urlPanel.add(new JLabel("Spec URL:"));
        urlPanel.add(urlField);
        JButton fetch = new JButton("Fetch via Burp");
        fetch.addActionListener(e -> fetchUrl(urlField.getText().trim()));
        bundleRefs.setToolTipText("Off by default. When on, $refs to other files on the document's own scheme, "
                + "host and port are fetched through Burp and bundled; other hosts are never contacted.");
        urlPanel.add(fetch);
        urlPanel.add(bundleRefs);
        sources.addTab("URL", urlPanel);

        JPanel config = new JPanel(new GridLayout(2, 1));
        JPanel baseUrlRow = new JPanel(new FlowLayout(FlowLayout.LEFT));
        baseUrlRow.add(new JLabel("Base URL:"));
        baseUrlBox.setEditable(true);
        baseUrlRow.add(baseUrlBox);
        baseUrlRow.add(new JLabel("Auth:"));
        authBox.setToolTipText("Auth profile applied to every request; it replaces the document's own auth.");
        authBox.addActionListener(e -> {
            updatePreview();
            saveProfiles();
        });
        baseUrlRow.add(authBox);
        baseUrlRow.add(button("Profiles...", this::openAuthProfiles));
        baseUrlRow.add(button("Get token", this::refreshActiveToken));
        fetchExamplesButton.setToolTipText("WCF REST: fetch the service's example request bodies from its help "
                + "pages, through Burp, from the base URL above.");
        fetchExamplesButton.addActionListener(e -> fetchRequestExamples());
        fetchExamplesButton.setVisible(false);
        baseUrlRow.add(fetchExamplesButton);
        baseUrlRow.add(new JLabel("Filter:"));
        baseUrlRow.add(filterField);
        filterField.getDocument().addDocumentListener(new SimpleDocListener(this::applyFilter));
        config.add(baseUrlRow);
        JPanel headerPanel = new JPanel(new BorderLayout());
        headerPanel.add(new JLabel("Custom headers (applied to every request):"), BorderLayout.NORTH);
        headerPanel.add(new JScrollPane(headersArea), BorderLayout.CENTER);

        JPanel paramPanel = new JPanel(new BorderLayout());
        paramPanel.add(new JLabel("Parameter values (name=value, or /path/{id} name=value):"),
                BorderLayout.NORTH);
        paramPanel.add(new JScrollPane(paramValuesArea), BorderLayout.CENTER);
        JPanel paramButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        paramButtons.add(button("Add path parameters", this::addPathParameterNames));
        paramButtons.add(button("Fill from Proxy", this::fillFromProxyHistory));
        paramButtons.add(button("Import...", this::importParamValues));
        paramButtons.add(button("Export...", this::exportParamValues));
        paramPanel.add(paramButtons, BorderLayout.SOUTH);

        JPanel valuesRow = new JPanel(new GridLayout(1, 2, 8, 0));
        valuesRow.add(headerPanel);
        valuesRow.add(paramPanel);
        config.add(valuesRow);

        JPanel north = new JPanel(new BorderLayout());
        north.add(sources, BorderLayout.CENTER);
        north.add(config, BorderLayout.SOUTH);
        return north;
    }

    private JComponent previewPanel() {
        lowerTabs.addTab("Request preview", new JScrollPane(previewArea));
        lowerTabs.addTab("Warnings", new JScrollPane(warningsArea));
        lowerTabs.addTab("Results", results.component());
        lowerTabs.addTab("Coverage", coverage.component());
        return lowerTabs;
    }

    private JComponent actionPanel() {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        panel.add(button("Send to Repeater", this::sendSelectedToRepeater));
        panel.add(button("Send to Intruder", this::sendSelectedToIntruder));
        panel.add(button("Send to Organizer", this::sendSelectedToOrganizer));
        panel.add(button("Add to Site map", this::sendSelectedToSiteMap));
        panel.add(button("Active scan (Pro)", this::sendSelectedToScanner));
        JButton collect = button("Send & collect", this::sendAndCollect);
        collect.setToolTipText("Send the selected endpoints with the active auth profile and list the responses "
                + "under Results (threads and delay are set there).");
        panel.add(collect);
        JButton matrixButton = button("Auth matrix...", this::runAuthMatrix);
        matrixButton.setToolTipText("Send the selected endpoints once per auth profile and with no credentials, "
                + "and compare the responses (BOLA / BFLA).");
        panel.add(matrixButton);
        JButton tests = new JButton("Tests \u25BE");
        tests.setToolTipText("Schema-driven negative tests and mass-assignment probes for the selected endpoints.");
        javax.swing.JPopupMenu testsMenu = new javax.swing.JPopupMenu();
        javax.swing.JMenuItem negative = new javax.swing.JMenuItem("Negative tests (break each documented constraint)");
        negative.addActionListener(e -> runNegativeTests());
        testsMenu.add(negative);
        javax.swing.JMenuItem mass = new javax.swing.JMenuItem("Mass assignment (readOnly / response-only fields)");
        mass.addActionListener(e -> runMassAssignment(false));
        testsMenu.add(mass);
        javax.swing.JMenuItem massCommon = new javax.swing.JMenuItem(
                "Mass assignment + common privilege fields (role, isAdmin, ...)");
        massCommon.addActionListener(e -> runMassAssignment(true));
        testsMenu.add(massCommon);
        tests.addActionListener(e -> testsMenu.show(tests, 0, tests.getHeight()));
        panel.add(tests);
        JButton export = new JButton("Export \u25BE");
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
        panel.add(export);
        panel.add(status);
        return panel;
    }

    private static javax.swing.JMenuItem menuItem(String label, Runnable action) {
        javax.swing.JMenuItem item = new javax.swing.JMenuItem(label);
        item.addActionListener(e -> action.run());
        return item;
    }

    private JButton button(String label, Runnable action) {
        JButton b = new JButton(label);
        b.addActionListener(e -> action.run());
        return b;
    }

    // ---- Source loading --------------------------------------------------

    private void chooseFile() {
        JFileChooser chooser = new JFileChooser();
        int result = chooser.showOpenDialog(api.userInterface().swingUtils().suiteFrame());
        if (result != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();
        worker.submit("load file", () -> {
            try {
                byte[] data = Files.readAllBytes(path);
                parseBytes(data, null, false);
            } catch (IOException ex) {
                showError("Could not read file: " + ex.getMessage());
            }
        });
    }

    private void fetchUrl(String url) {
        if (url.isEmpty()) {
            return;
        }
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            showError("URL must start with http:// or https://");
            return;
        }
        setStatus("Fetching spec via Burp...");
        boolean followRefs = bundleRefs.isSelected();
        worker.submit("fetch spec url", () -> {
            // BApp rule 5: fetch through Burp networking, not java.net.URL.
            HttpRequest request = HttpRequest.httpRequestFromUrl(url);
            HttpRequestResponse rr = api.http().sendRequest(request);
            if (!rr.hasResponse()) {
                showError("No response fetching spec URL.");
                return;
            }
            parseBytes(rr.response().body().getBytes(), url, followRefs);
        });
    }

    /** Import spec text from the context menu or paste tab (runs parse off-EDT). */
    void importFromText(String text, String sourceUrl) {
        if (text == null || text.isBlank()) {
            showError("No spec text to parse.");
            return;
        }
        boolean followRefs = bundleRefs.isSelected();
        worker.submit("parse text", () -> parseBytes(text.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                sourceUrl, followRefs));
    }

    /**
     * Parse whatever was loaded (OpenAPI/Swagger, Postman, HAR, Insomnia, Bruno,
     * GraphQL introspection, WSDL, OData $metadata, WCF help feed/page or AJAX
     * proxy; see {@link DocumentRouter}). Runs on the background worker.
     */
    private void parseBytes(byte[] data, String sourceUrl, boolean followRefs) {
        try {
            DocumentRouter.Routed routed = DocumentRouter.route(data, sourceUrl, postmanEnvironment,
                    followRefs ? this::fetchRefDocument : null);
            if (routed.kind() == DocumentRouter.Kind.POSTMAN_ENVIRONMENT) {
                applyEnvironment(PostmanParser.readEnvironment(routed.root()),
                        PostmanParser.environmentName(routed.root()));
                return;
            }
            lastCollection = routed.kind() == DocumentRouter.Kind.POSTMAN_COLLECTION ? routed.root() : null;
            ParseResult result = routed.result();
            state.saveDocument(routed.document(), sourceUrl); // bundled when $refs were fetched: reloads offline
            SwingUtilities.invokeLater(() -> applyParseResult(result));
        } catch (SpecException ex) {
            showError("Failed to parse spec: " + ex.getMessage());
        }
    }

    /** Fetch one external $ref document through Burp (worker thread; same origin checked by RefBundler). */
    private byte[] fetchRefDocument(String url) {
        setStatus("Fetching external $ref " + url + " ...");
        HttpRequestResponse rr = api.http().sendRequest(HttpRequest.httpRequestFromUrl(url));
        if (!rr.hasResponse() || rr.response().statusCode() / 100 != 2) {
            return null;
        }
        return rr.response().body().getBytes();
    }

    /** Use an environment's variables and re-parse the loaded collection with them (worker thread). */
    private void applyEnvironment(Map<String, String> variables, String name) {
        postmanEnvironment = Map.copyOf(variables);
        state.saveEnvironment(postmanEnvironment, name);
        String label = variables.isEmpty() ? "No Postman environment"
                : "Environment: " + name + " (" + variables.size() + " variables)";
        SwingUtilities.invokeLater(() -> environmentLabel.setText(label));
        JsonNode collection = lastCollection;
        if (collection != null) {
            ParseResult result = new PostmanParser().parse(collection, postmanEnvironment);
            SwingUtilities.invokeLater(() -> applyParseResult(result));
        } else {
            setStatus(variables.isEmpty() ? "Postman environment cleared."
                    : "Loaded Postman environment " + name + "; it applies to the next collection you load.");
        }
    }

    private void clearEnvironment() {
        worker.submit("clear environment", () -> applyEnvironment(Map.of(), ""));
    }

    private void applyParseResult(ParseResult result) {
        ApiSpec spec = result.spec();
        currentSpec = spec;
        tableModel.setEndpoints(spec.endpoints());
        baseUrlBox.setModel(new DefaultComboBoxModel<>(spec.baseUrls().toArray(new String[0])));
        if (pendingBaseUrl != null) {
            baseUrlBox.setSelectedItem(pendingBaseUrl); // restored from the project
            pendingBaseUrl = null;
        } else if (!spec.baseUrls().isEmpty()) {
            baseUrlBox.setSelectedIndex(0);
        }
        warningsArea.setText(result.warnings().isEmpty()
                ? "No warnings."
                : String.join("\n", result.warnings()));
        setStatus(spec.title() + " — " + spec.endpoints().size() + " endpoint(s), "
                + spec.version());
        previewArea.setText("");
        fetchExamplesButton.setVisible(spec.endpoints().stream().anyMatch(e -> e.requestExampleRef() != null));
        publishSpec();
    }

    private static final int MAX_EXAMPLE_FETCHES = 500;

    /**
     * WCF REST: replace the empty body placeholders with the service's own example
     * bodies. Each example is fetched through Burp (rule 5) on the worker (rule 3)
     * from the user's base URL plus the example's path under the service, so the feed
     * cannot point the fetch at another host. Responses are validated as XML or JSON.
     */
    private void fetchRequestExamples() {
        ApiSpec spec = currentSpec;
        if (spec == null) {
            return;
        }
        String baseUrl = currentBaseUrl();
        if (baseUrl.isEmpty()) {
            showError("Select or enter a base URL first.");
            return;
        }
        setStatus("Fetching example bodies via Burp...");
        worker.submit("fetch wcf examples", () -> {
            List<Endpoint> updated = new ArrayList<>(spec.endpoints());
            int fetched = 0;
            int failed = 0;
            int attempts = 0;
            for (int i = 0; i < updated.size() && attempts < MAX_EXAMPLE_FETCHES; i++) {
                Endpoint ep = updated.get(i);
                if (ep.requestExampleRef() == null) {
                    continue;
                }
                if (Thread.currentThread().isInterrupted()) {
                    return; // extension unloading
                }
                attempts++;
                try {
                    HttpRequestResponse rr = api.http().sendRequest(
                            HttpRequest.httpRequestFromUrl(WcfHelpParser.exampleUrl(baseUrl, ep)));
                    if (!rr.hasResponse() || rr.response().statusCode() / 100 != 2) {
                        failed++;
                        continue;
                    }
                    updated.set(i, WcfHelpParser.withRequestExample(ep, rr.response().body().getBytes()));
                    fetched++;
                } catch (RuntimeException ex) {
                    failed++;
                }
            }
            int ok = fetched;
            int bad = failed;
            SwingUtilities.invokeLater(() -> {
                if (currentSpec != spec) {
                    return; // another document was loaded meanwhile
                }
                currentSpec = new ApiSpec(spec.version(), spec.title(), spec.baseUrls(), updated);
                publishSpec();
                int[] rows = table.getSelectedRows();
                tableModel.setEndpoints(updated);
                for (int row : rows) {
                    if (row < table.getRowCount()) {
                        table.addRowSelectionInterval(row, row);
                    }
                }
                updatePreview();
                status.setText("Fetched " + ok + " example bod" + (ok == 1 ? "y" : "ies")
                        + (bad > 0 ? "; " + bad + " could not be fetched or were not XML / JSON." : "."));
            });
        });
    }

    // ---- Selection / preview --------------------------------------------

    private void updatePreview() {
        List<Endpoint> selected = selectedEndpoints();
        if (selected.size() != 1) {
            previewArea.setText(selected.isEmpty()
                    ? "" : "(" + selected.size() + " endpoints selected)");
            return;
        }
        String baseUrl = currentBaseUrl();
        if (baseUrl.isEmpty()) {
            previewArea.setText("Select or enter a base URL to preview the request.");
            return;
        }
        try {
            Endpoint endpoint = paramValues().applyTo(selected.get(0));
            HttpRequest request = dispatcher.toHttpRequest(endpoint, baseUrl, parseHeaders(), activeAuth());
            previewArea.setText(request.toString());
            previewArea.setCaretPosition(0);
        } catch (RuntimeException ex) {
            previewArea.setText("Could not build request: " + ex.getMessage());
        }
    }

    private List<Endpoint> selectedEndpoints() {
        List<Endpoint> out = new ArrayList<>();
        for (int viewRow : table.getSelectedRows()) {
            int modelRow = table.convertRowIndexToModel(viewRow);
            out.add(tableModel.endpointAt(modelRow));
        }
        return out;
    }

    private String currentBaseUrl() {
        Object v = baseUrlBox.getEditor().getItem();
        return v == null ? "" : v.toString().trim();
    }

    /** Parse the custom-headers text area. GUI input is trusted (BApp rule 1). */
    private Map<String, String> parseHeaders() {
        Map<String, String> headers = new LinkedHashMap<>();
        for (String line : headersArea.getText().split("\n")) {
            String trimmed = line.trim();
            int colon = trimmed.indexOf(':');
            if (colon > 0) {
                headers.put(trimmed.substring(0, colon).trim(), trimmed.substring(colon + 1).trim());
            }
        }
        return headers;
    }

    /** The parameter-values text area, parsed. GUI input is trusted (BApp rule 1). */
    private ParamValues paramValues() {
        return ParamValues.parse(paramValuesArea.getText());
    }

    /** Apply the user's parameter values (e.g. real IDs) to each endpoint. */
    private List<Endpoint> withParamValues(List<Endpoint> endpoints) {
        return paramValues().applyTo(endpoints);
    }

    /** Append lines to the parameter-values area, under an optional comment (EDT only). */
    private void appendParamLines(List<String> lines, String comment) {
        if (lines.isEmpty()) {
            return;
        }
        StringBuilder text = new StringBuilder(paramValuesArea.getText());
        if (text.length() > 0 && text.charAt(text.length() - 1) != '\n') {
            text.append('\n');
        }
        if (comment != null) {
            text.append("# ").append(comment).append('\n');
        }
        lines.forEach(line -> text.append(line).append('\n'));
        paramValuesArea.setText(text.toString());
    }

    /**
     * Append a line for every path parameter in the loaded spec that has no value
     * yet, pre-filled with the current placeholder. A name used on several paths
     * (such as {@code id}) gets one path-scoped line per path.
     */
    private void addPathParameterNames() {
        if (currentSpec == null) {
            showError("Load a spec first.");
            return;
        }
        List<String> lines = paramValues().missingPathParameterLines(currentSpec.endpoints());
        if (lines.isEmpty()) {
            setStatus("No new path parameters to add.");
            return;
        }
        appendParamLines(lines, null);
        setStatus("Added " + lines.size() + " path parameter line(s); replace the placeholders with real values.");
    }

    /**
     * Fill parameter values from Proxy history: requests to the selected base URL's
     * host and port are matched against the endpoints' path templates, and real IDs
     * (and declared query values) are appended as path-scoped lines. Values already
     * set are kept. Runs on the worker; history is read through a filter that only
     * extracts strings and keeps no message (BApp rules 3 and 7).
     */
    private void fillFromProxyHistory() {
        if (currentSpec == null) {
            showError("Load a spec first.");
            return;
        }
        URI base;
        try {
            base = URI.create(currentBaseUrl());
        } catch (IllegalArgumentException e) {
            base = null;
        }
        if (base == null || base.getHost() == null) {
            showError("Select or enter a base URL first.");
            return;
        }
        String host = base.getHost();
        boolean secure = "https".equalsIgnoreCase(base.getScheme());
        int port = base.getPort() != -1 ? base.getPort() : (secure ? 443 : 80);
        String basePath = base.getPath() == null ? "" : base.getPath();
        List<Endpoint> endpoints = currentSpec.endpoints();
        ParamValues existing = paramValues();
        setStatus("Reading Proxy history for " + host + "...");
        worker.submit("fill from proxy history", () -> {
            ProxyValueHarvester harvester = new ProxyValueHarvester(endpoints, basePath);
            java.util.concurrent.atomic.AtomicInteger scanned = new java.util.concurrent.atomic.AtomicInteger();
            api.proxy().history(item -> {
                scanned.incrementAndGet();
                try {
                    var service = item.httpService();
                    if (service.port() == port && host.equalsIgnoreCase(service.host())) {
                        harvester.observe(item.finalRequest().path());
                    }
                } catch (RuntimeException ignored) {
                    // A malformed history item must not stop the whole scan.
                }
                return false; // keep nothing: only strings leave this callback
            });
            List<String> lines = new ArrayList<>();
            harvester.values().forEach((path, values) -> values.forEach((name, value) -> {
                if (!existing.covers(path, name)) {
                    lines.add(ParamValues.line(path, name, value));
                }
            }));
            int matched = harvester.matched();
            int total = scanned.get();
            SwingUtilities.invokeLater(() -> {
                appendParamLines(lines, "From Proxy history (" + host + ")");
                setStatus(lines.isEmpty()
                        ? "No new values: " + matched + " of " + total + " Proxy request(s) matched an endpoint."
                        : "Added " + lines.size() + " value(s) from " + matched + " matching Proxy request(s).");
            });
        });
    }

    private static final long MAX_IMPORT_BYTES = 1024 * 1024;

    private void importParamValues() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Import parameter values");
        if (chooser.showOpenDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();
        worker.submit("import parameter values", () -> {
            try {
                if (Files.size(path) > MAX_IMPORT_BYTES) {
                    showError("Parameter values file is larger than 1 MiB.");
                    return;
                }
                List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
                SwingUtilities.invokeLater(() -> {
                    appendParamLines(lines, "Imported from " + path.getFileName());
                    setStatus("Imported " + lines.size() + " line(s); imported values override earlier ones.");
                });
            } catch (IOException ex) {
                showError("Could not read parameter values: " + ex.getMessage());
            }
        });
    }

    private void exportParamValues() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export parameter values");
        chooser.setSelectedFile(new java.io.File("parameter-values.txt"));
        if (chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();
        String text = paramValuesArea.getText();
        worker.submit("export parameter values", () -> {
            try {
                Files.writeString(path, text, StandardCharsets.UTF_8);
                setStatus("Exported parameter values to " + path.getFileName() + ".");
            } catch (IOException ex) {
                showError("Could not write parameter values: " + ex.getMessage());
            }
        });
    }

    // ---- Auth profiles ---------------------------------------------------

    private AuthProfile activeProfile() {
        int index = authBox.getSelectedIndex();
        return index <= 0 || index > authProfiles.size() ? null : authProfiles.get(index - 1);
    }

    /** Values of the active profile; warns when an OAuth 2.0 token is missing or expired. */
    private AuthValues activeAuth() {
        AuthProfile profile = activeProfile();
        if (profile == null) {
            return AuthValues.NONE;
        }
        if (profile.needsToken(System.currentTimeMillis())) {
            setStatus("Auth profile \"" + profile.name() + "\" has no valid OAuth 2.0 token: click Get token.");
        }
        return profile.values();
    }

    private void openAuthProfiles() {
        new AuthProfilesDialog(api.userInterface().swingUtils().suiteFrame(), authProfiles,
                this::fetchToken, this::setAuthProfiles).setVisible(true);
    }

    private void setAuthProfiles(List<AuthProfile> profiles) {
        String active = activeProfile() == null ? null : activeProfile().name();
        authProfiles.clear();
        authProfiles.addAll(profiles);
        authBox.removeAllItems();
        authBox.addItem("None");
        int select = 0;
        for (int i = 0; i < profiles.size(); i++) {
            authBox.addItem(profiles.get(i).name());
            if (profiles.get(i).name().equals(active)) {
                select = i + 1;
            }
        }
        authBox.setSelectedIndex(select);
        updatePreview();
        saveProfiles();
    }

    // ---- Project state -------------------------------------------------------

    private void saveProfiles() {
        AuthProfile active = activeProfile();
        state.saveProfiles(List.copyOf(authProfiles), active == null ? null : active.name());
    }

    /** Save base URL, headers and parameter values now (EDT). */
    void saveUiNow() {
        saveTimer.stop();
        Object base = baseUrlBox.getEditor().getItem();
        state.saveUi(base == null ? "" : base.toString().trim(), headersArea.getText(), paramValuesArea.getText());
    }

    /**
     * Restore what was saved in this project: text fields and auth profiles first,
     * then the document, which is parsed again with the hardened parsers.
     */
    void restore() {
        worker.submit("restore project state", () -> {
            ProjectState.Snapshot saved = state.load();
            if (saved == null) {
                return;
            }
            if (!saved.environment().isEmpty()) {
                postmanEnvironment = Map.copyOf(saved.environment());
            }
            SwingUtilities.invokeLater(() -> {
                if (saved.headers() != null) {
                    headersArea.setText(saved.headers());
                }
                if (saved.paramValues() != null) {
                    paramValuesArea.setText(saved.paramValues());
                }
                if (!saved.environment().isEmpty()) {
                    environmentLabel.setText("Environment: " + (saved.environmentName() == null ? ""
                            : saved.environmentName()) + " (" + saved.environment().size() + " variables)");
                }
                if (!saved.profiles().isEmpty()) {
                    String active = saved.activeProfile();
                    authProfiles.clear();
                    authProfiles.addAll(saved.profiles());
                    authBox.removeAllItems();
                    authBox.addItem("None");
                    saved.profiles().forEach(p -> authBox.addItem(p.name()));
                    for (int i = 0; i < saved.profiles().size(); i++) {
                        if (saved.profiles().get(i).name().equals(active)) {
                            authBox.setSelectedIndex(i + 1);
                        }
                    }
                }
                if (saved.document() != null) {
                    pendingBaseUrl = saved.baseUrl();
                    worker.submit("restore document", () -> parseBytes(saved.document(), saved.source(), false));
                    setStatus("Restored the saved state from this project.");
                } else if (saved.baseUrl() != null) {
                    baseUrlBox.setSelectedItem(saved.baseUrl());
                }
                saveTimer.stop(); // the restored text is already saved
            });
        });
    }

    private void refreshActiveToken() {
        AuthProfile profile = activeProfile();
        if (profile == null || !profile.type().isOAuth2()) {
            showError("Select an OAuth 2.0 auth profile first.");
            return;
        }
        fetchToken(profile, updated -> updatePreview()); // the list itself is updated by applyTokenUpdate
    }

    /**
     * Get a token for {@code profile} and hand the updated profile back on the EDT.
     * Client-credentials and password profiles (and any profile holding a refresh
     * token) are served in the background through Burp's networking (BApp rules 3
     * and 5); an authorization-code profile otherwise goes through the browser: the
     * user opens the authorization URL (e.g. in Burp's browser), signs in and pastes
     * the URL they were redirected to. Token responses are untrusted and parsed by
     * {@link OAuth2Client}; tokens are never logged.
     */
    private void fetchToken(AuthProfile profile, java.util.function.Consumer<AuthProfile> onSuccess) {
        if (!profile.tokenUrl().startsWith("http://") && !profile.tokenUrl().startsWith("https://")) {
            showError("The token URL must start with http:// or https://");
            return;
        }
        if (profile.type() == AuthProfile.Type.OAUTH2_AUTH_CODE && profile.refreshToken().isEmpty()) {
            authorizeInBrowser(profile, onSuccess);
            return;
        }
        setStatus("Requesting an OAuth 2.0 token for \"" + profile.name() + "\"...");
        worker.submit("fetch oauth token", () -> {
            try {
                AuthProfile updated = tokens.refresh(profile);
                SwingUtilities.invokeLater(() -> tokenObtained(updated, onSuccess));
            } catch (SpecException ex) {
                if (profile.type() == AuthProfile.Type.OAUTH2_AUTH_CODE) {
                    SwingUtilities.invokeLater(() -> authorizeInBrowser(profile, onSuccess));
                } else {
                    showError("Token request failed: " + ex.getMessage());
                }
            }
        });
    }

    private void tokenObtained(AuthProfile updated, java.util.function.Consumer<AuthProfile> onSuccess) {
        onSuccess.accept(updated);
        status.setText("Got an OAuth 2.0 token for \"" + updated.name() + "\". "
                + AuthProfilesDialog.describeToken(updated));
    }

    /** Authorization code + PKCE with a manual redirect paste (EDT; the exchange runs on the worker). */
    private void authorizeInBrowser(AuthProfile profile, java.util.function.Consumer<AuthProfile> onSuccess) {
        OAuth2Client.Pkce pkce = OAuth2Client.newPkce(RANDOM);
        String url;
        try {
            url = OAuth2Client.authorizationUrl(profile, pkce);
        } catch (SpecException ex) {
            showError(ex.getMessage());
            return;
        }
        String pasted = AuthorizeDialog.ask(dialogParent(), profile.name(), url);
        if (pasted == null) {
            setStatus("Sign-in cancelled.");
            return;
        }
        String code;
        try {
            code = OAuth2Client.parseRedirect(pasted, pkce.state());
        } catch (SpecException ex) {
            showError(ex.getMessage());
            return;
        }
        setStatus("Exchanging the authorization code for \"" + profile.name() + "\"...");
        worker.submit("exchange authorization code", () -> {
            try {
                AuthProfile updated = tokens.exchangeCode(profile, code, pkce.verifier());
                SwingUtilities.invokeLater(() -> tokenObtained(updated, onSuccess));
            } catch (SpecException ex) {
                showError("Code exchange failed: " + ex.getMessage());
            }
        });
    }

    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    /** The focused Burp window (e.g. the auth profiles dialog), else Burp's main frame (BApp rule 8). */
    private java.awt.Window dialogParent() {
        java.awt.Window active = java.awt.KeyboardFocusManager.getCurrentKeyboardFocusManager().getActiveWindow();
        return active != null ? active : api.userInterface().swingUtils().suiteFrame();
    }

    private void applyFilter() {
        String text = filterField.getText();
        if (text == null || text.isEmpty()) {
            sorter.setRowFilter(null);
        } else {
            sorter.setRowFilter(RowFilter.regexFilter("(?i)" + Pattern.quote(text)));
        }
    }

    // ---- Dispatch actions (each runs the network part off-EDT) -----------

    private void sendSelectedToRepeater() {
        dispatchEach("Repeater", (req, ep) -> dispatcher.sendToRepeater(req, repeaterName(ep)));
    }

    /** Intruder tabs with every parameter and body-field value marked as a payload position. */
    private void sendSelectedToIntruder() {
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        Map<String, String> headers = parseHeaders();
        AuthValues auth = activeAuth();
        int sent = 0;
        int positions = 0;
        for (Endpoint ep : withParamValues(selected)) {
            try {
                positions += dispatcher.sendToIntruderWithPositions(ep, baseUrl, headers, auth, repeaterName(ep));
                sent++;
            } catch (RuntimeException ex) {
                api.logging().logToError("Failed to send " + ep.method() + " " + ep.path() + " to Intruder", ex);
            }
        }
        setStatus("Sent " + sent + " request(s) to Intruder with " + positions + " payload position(s).");
    }

    private void sendSelectedToOrganizer() {
        dispatchEach("Organizer", (req, ep) -> dispatcher.sendToOrganizer(req));
    }

    private void sendSelectedToSiteMap() {
        List<HttpRequest> requests = buildSelectedRequests();
        if (requests == null) {
            return;
        }
        setStatus("Issuing " + requests.size() + " request(s) to populate the site map...");
        worker.submit("populate site map", () -> {
            dispatcher.populateSiteMap(requests);
            setStatus("Site map updated with " + requests.size() + " request(s).");
        });
    }

    private void sendSelectedToScanner() {
        List<HttpRequest> requests = buildSelectedRequests();
        if (requests == null) {
            return;
        }
        worker.submit("start active audit", () -> {
            try {
                dispatcher.startActiveAudit(requests);
                setStatus("Queued " + requests.size() + " request(s) for active audit.");
            } catch (RuntimeException ex) {
                showError("Active scanning requires Burp Suite Professional: " + ex.getMessage());
            }
        });
    }

    /** Above this many requests a bulk run asks for confirmation first. */
    private static final int CONFIRM_ABOVE = 500;

    /** Send the selection with the active profile and collect the responses (EDT; sends on a pool). */
    private void sendAndCollect() {
        if (results.running()) {
            showError("A run is already in progress: stop it under Results first.");
            return;
        }
        if (!tokensReady(activeProfileList(), this::sendAndCollect)) {
            return;
        }
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        startResponses(TestRuns.collect(withParamValues(selected), target(baseUrl, activeProfileLabel())));
    }

    /** Negative tests: one request per broken constraint (EDT; sends on a pool). */
    private void runNegativeTests() {
        if (results.running()) {
            showError("A run is already in progress: stop it under Results first.");
            return;
        }
        if (!tokensReady(activeProfileList(), this::runNegativeTests)) {
            return;
        }
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        List<BulkSender.Job> jobs = TestRuns.negative(withParamValues(selected), target(baseUrl, activeProfileLabel()),
                io.github.r0xll.betterswagger.core.NegativeTests.DEFAULT_PER_ENDPOINT);
        if (jobs.isEmpty()) {
            showError("No documented constraints to break on the selected endpoints.");
            return;
        }
        if (jobs.size() >= TestRuns.MAX_NEGATIVE_JOBS) {
            setStatus("Negative tests capped at " + TestRuns.MAX_NEGATIVE_JOBS + " requests: select fewer endpoints "
                    + "to cover the rest.");
        }
        startResponses(jobs);
    }

    /** Mass assignment: the body plus fields the client should not set (EDT; sends on a pool). */
    private void runMassAssignment(boolean includeCommon) {
        if (results.running()) {
            showError("A run is already in progress: stop it under Results first.");
            return;
        }
        if (!tokensReady(activeProfileList(), () -> runMassAssignment(includeCommon))) {
            return;
        }
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        List<BulkSender.Job> jobs = TestRuns.massAssignment(withParamValues(selected), currentSpec.endpoints(),
                target(baseUrl, activeProfileLabel()), includeCommon);
        if (jobs.isEmpty()) {
            showError("None of the selected endpoints writes a JSON object (POST / PUT / PATCH with a JSON body)"
                    + (includeCommon ? "." : ", or no readOnly / response-only fields were found: try the "
                    + "variant with common privilege fields."));
            return;
        }
        startResponses(jobs);
    }

    private String activeProfileLabel() {
        return activeProfile() == null ? "None" : activeProfile().name();
    }

    private TestRuns.Target target(String baseUrl, String profile) {
        return new TestRuns.Target(dispatcher, baseUrl, parseHeaders(), activeAuth(), profile,
                msg -> api.logging().logToError(msg));
    }

    /** Start a run whose results go to the Responses table; a 401 refreshes the active OAuth token (EDT). */
    private void startResponses(List<BulkSender.Job> jobs) {
        if (jobs.isEmpty() || !confirmRun(jobs.size())) {
            return;
        }
        AuthProfile profile = activeProfile();
        lowerTabs.setSelectedComponent(results.component());
        BulkSender.Run run = sender.start(jobs, results.threads(), results.delayMillis(),
                results::acceptResponse, results::finished, reauth(job -> profile));
        results.beginResponses(run);
    }

    private List<AuthProfile> activeProfileList() {
        AuthProfile p = activeProfile();
        return p == null ? List.of() : List.of(p);
    }

    /**
     * True when the given profiles have usable OAuth 2.0 tokens. Otherwise refreshes
     * the stale ones in the background (refresh token, or the client-credentials /
     * password grant) and runs {@code again} on the EDT once they are fresh, or
     * reports why it could not (EDT).
     */
    private boolean tokensReady(List<AuthProfile> profiles, Runnable again) {
        if (skipTokenCheck) {
            return true;
        }
        long now = System.currentTimeMillis();
        List<AuthProfile> stale = profiles.stream().filter(p -> p != null && p.needsToken(now)).toList();
        if (stale.isEmpty()) {
            return true;
        }
        List<String> manual = stale.stream().filter(p -> !p.canRefreshSilently()).map(AuthProfile::name).toList();
        if (!manual.isEmpty()) {
            showError("Sign in first (Get token) for: " + String.join(", ", manual) + ".");
            return false;
        }
        setStatus("Refreshing OAuth 2.0 token(s) for: "
                + String.join(", ", stale.stream().map(AuthProfile::name).toList()) + "...");
        worker.submit("refresh oauth tokens", () -> {
            List<String> failed = new ArrayList<>();
            for (AuthProfile p : stale) {
                try {
                    tokens.refresh(p);
                } catch (SpecException e) {
                    failed.add(p.name() + ": " + e.getMessage());
                }
            }
            SwingUtilities.invokeLater(() -> { // queued after the token updates themselves
                if (!failed.isEmpty()) {
                    showError("Could not get a token for " + String.join("; ", failed));
                    return;
                }
                skipTokenCheck = true;
                try {
                    again.run();
                } finally {
                    skipTokenCheck = false;
                }
            });
        });
        return false;
    }

    /** Retry a 401 once with a refreshed token of the job's OAuth 2.0 profile (pool threads). */
    private BulkSender.Reauth reauth(java.util.function.Function<BulkSender.Job, AuthProfile> profileOf) {
        return (job, sent) -> {
            AuthProfile p = profileOf.apply(job);
            if (p == null || !p.type().isOAuth2()) {
                return null;
            }
            String header = sent.headerValue("Authorization");
            String stale = header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)
                    ? header.substring(7).trim() : "";
            AuthProfile fresh = tokens.refreshAfter401(p, stale);
            return fresh == null || fresh.accessToken().isEmpty() ? null
                    : sent.withHeader("Authorization", "Bearer " + fresh.accessToken());
        };
    }

    /** A token obtained in the background: store it in the matching profile (any thread). */
    private void applyTokenUpdate(AuthProfile updated) {
        SwingUtilities.invokeLater(() -> {
            for (int i = 0; i < authProfiles.size(); i++) {
                if (authProfiles.get(i).name().equals(updated.name())) {
                    authProfiles.set(i, authProfiles.get(i).withTokens(updated.accessToken(),
                            updated.expiresAtMillis(), updated.refreshToken()));
                }
            }
            updatePreview();
            saveProfiles();
        });
    }

    /**
     * Auth matrix: every selected endpoint is sent once per chosen auth profile and,
     * optionally, with no credentials at all; responses are compared with the
     * baseline profile's (EDT; sends on a pool).
     */
    private void runAuthMatrix() {
        if (results.running()) {
            showError("A run is already in progress: stop it under Results first.");
            return;
        }
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        if (authProfiles.isEmpty()) {
            showError("Add at least one auth profile first (Profiles...), e.g. an admin and a normal user.");
            return;
        }
        MatrixDialog.Choice picked = MatrixDialog.ask(api.userInterface().swingUtils().suiteFrame(), authProfiles);
        if (picked != null) {
            startMatrix(picked, selected, baseUrl);
        }
    }

    /** The matrix run itself; re-entered once stale OAuth tokens are refreshed (EDT). */
    private void startMatrix(MatrixDialog.Choice picked, List<Endpoint> selected, String baseUrl) {
        MatrixDialog.Choice choice = withCurrentTokens(picked);
        if (!tokensReady(choice.profiles(), () -> startMatrix(picked, selected, baseUrl))) {
            return;
        }
        List<String> columns = new ArrayList<>();
        List<AuthValues> columnAuth = new ArrayList<>();
        for (AuthProfile p : choice.profiles()) {
            columns.add(p.name());
            columnAuth.add(p.values());
        }
        int anonymous = -1;
        if (choice.includeNoAuth()) {
            anonymous = columns.size();
            columns.add("No auth");
            columnAuth.add(AuthValues.ANONYMOUS);
        }
        int baseline = choice.profiles().indexOf(choice.baseline());
        Map<String, String> headers = parseHeaders();
        if (choice.stripCredentialHeaders()) {
            headers = io.github.r0xll.betterswagger.core.AuthMatrix.withoutCredentialHeaders(headers, columnAuth);
        }
        List<Endpoint> endpoints = withParamValues(selected);
        List<BulkSender.Job> jobs = new ArrayList<>();
        for (int row = 0; row < endpoints.size(); row++) {
            Endpoint ep = endpoints.get(row);
            for (int col = 0; col < columns.size(); col++) {
                try {
                    jobs.add(new BulkSender.Job(ep, columns.get(col), row, col,
                            dispatcher.toHttpRequest(ep, baseUrl, headers, columnAuth.get(col))));
                } catch (RuntimeException ex) {
                    api.logging().logToError("Failed to build request for " + ep.method() + " " + ep.path(), ex);
                }
            }
        }
        if (jobs.isEmpty() || !confirmRun(jobs.size())) {
            return;
        }
        lowerTabs.setSelectedComponent(results.component());
        List<AuthProfile> byColumn = choice.profiles();
        BulkSender.Run run = sender.start(jobs, results.threads(), results.delayMillis(),
                results::acceptMatrix, results::finished,
                reauth(job -> job.column() >= 0 && job.column() < byColumn.size() ? byColumn.get(job.column()) : null));
        results.beginMatrix(run, endpoints, columns, baseline, anonymous);
    }

    /** The choice with each profile replaced by its current version (tokens may have been refreshed). */
    private MatrixDialog.Choice withCurrentTokens(MatrixDialog.Choice c) {
        java.util.function.UnaryOperator<AuthProfile> current = p -> authProfiles.stream()
                .filter(q -> q.name().equals(p.name())).findFirst().orElse(p);
        return new MatrixDialog.Choice(c.profiles().stream().map(current).toList(), current.apply(c.baseline()),
                c.includeNoAuth(), c.stripCredentialHeaders());
    }

    /** Callbacks from the Coverage tab (EDT). */
    private final class CoverageHost implements CoveragePanel.Host {
        @Override
        public ApiSpec spec() {
            return currentSpec;
        }

        @Override
        public String baseUrl() {
            return currentBaseUrl();
        }

        @Override
        public void addEndpoints(List<Endpoint> observed) {
            ApiSpec spec = currentSpec;
            if (spec == null) {
                return;
            }
            java.util.Set<String> known = new java.util.HashSet<>();
            for (Endpoint ep : spec.endpoints()) {
                known.add(ep.method() + " " + ep.path());
            }
            List<Endpoint> merged = new ArrayList<>(spec.endpoints());
            int added = 0;
            for (Endpoint ep : observed) {
                if (known.add(ep.method() + " " + ep.path())) {
                    merged.add(ep);
                    added++;
                }
            }
            currentSpec = new ApiSpec(spec.version(), spec.title(), spec.baseUrls(), merged);
            publishSpec();
            tableModel.setEndpoints(merged);
            selectEndpoints(observed);
            status.setText("Added " + added + " observed endpoint(s) to the list (not saved with the project).");
        }

        @Override
        public void selectEndpoints(List<Endpoint> wanted) {
            java.util.Set<String> keys = new java.util.HashSet<>();
            for (Endpoint ep : wanted) {
                keys.add(ep.method() + " " + ep.path());
            }
            table.clearSelection();
            int first = -1;
            for (int view = 0; view < table.getRowCount(); view++) {
                Endpoint ep = tableModel.endpointAt(table.convertRowIndexToModel(view));
                if (keys.contains(ep.method() + " " + ep.path())) {
                    table.addRowSelectionInterval(view, view);
                    first = first < 0 ? view : first;
                }
            }
            if (first >= 0) {
                table.scrollRectToVisible(table.getCellRect(first, 0, true));
            }
        }

        @Override
        public void sendProbes(List<io.github.r0xll.betterswagger.core.Coverage.Probe> probes) {
            if (results.running()) {
                showError("A run is already in progress: stop it under Results first.");
                return;
            }
            if (!tokensReady(activeProfileList(), () -> sendProbes(probes))) {
                return;
            }
            Map<String, String> headers = parseHeaders();
            AuthValues auth = activeAuth();
            String profile = activeProfile() == null ? "None" : activeProfile().name();
            ParamValues values = paramValues();
            List<BulkSender.Job> jobs = new ArrayList<>();
            for (var probe : probes) {
                Endpoint ep = values.applyTo(probe.endpoint());
                try {
                    jobs.add(new BulkSender.Job(ep, profile + " @ " + probe.version(), -1, -1,
                            dispatcher.toHttpRequest(ep, probe.baseUrl(), headers, auth), TestRuns.schemaCheck(ep)));
                } catch (RuntimeException ex) {
                    api.logging().logToError("Failed to build probe for " + ep.method() + " " + ep.path(), ex);
                }
            }
            startResponses(jobs);
        }

        @Override
        public void error(String message) {
            showError(message);
        }
    }

    private boolean confirmRun(int requests) {
        if (requests <= CONFIRM_ABOVE) {
            return true;
        }
        return JOptionPane.showConfirmDialog(api.userInterface().swingUtils().suiteFrame(),
                "This sends " + requests + " requests to the target. Continue?", "BetterSwaggerParser",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.OK_OPTION;
    }

    /** Repeater/Intruder/Organizer "send to" are non-network; build on EDT, dispatch directly. */
    private void dispatchEach(String destination, java.util.function.BiConsumer<HttpRequest, Endpoint> sink) {
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        Map<String, String> headers = parseHeaders();
        AuthValues auth = activeAuth();
        int sent = 0;
        for (Endpoint ep : withParamValues(selected)) {
            try {
                sink.accept(dispatcher.toHttpRequest(ep, baseUrl, headers, auth), ep);
                sent++;
            } catch (RuntimeException ex) {
                api.logging().logToError("Failed to send " + ep.method() + " " + ep.path()
                        + " to " + destination, ex);
            }
        }
        setStatus("Sent " + sent + " request(s) to " + destination + ".");
    }

    private List<HttpRequest> buildSelectedRequests() {
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return null;
        }
        Map<String, String> headers = parseHeaders();
        AuthValues auth = activeAuth();
        List<HttpRequest> requests = new ArrayList<>();
        for (Endpoint ep : withParamValues(selected)) {
            try {
                requests.add(dispatcher.toHttpRequest(ep, baseUrl, headers, auth));
            } catch (RuntimeException ex) {
                api.logging().logToError("Failed to build request for "
                        + ep.method() + " " + ep.path(), ex);
            }
        }
        return requests;
    }

    /**
     * Export the loaded spec (or the current selection) as an OpenAPI 3.0 JSON
     * document, for feeding into Burp's "Import API definition" API scan. Building
     * and file I/O run on the background worker (BApp rule 3).
     */
    private void exportAsOpenApi() {
        if (currentSpec == null || currentSpec.endpoints().isEmpty()) {
            showError("Load a spec first.");
            return;
        }
        // Export the selection if the user has one, otherwise the whole spec.
        List<Endpoint> selected = selectedEndpoints();
        List<Endpoint> toExport = selected.isEmpty() ? currentSpec.endpoints() : selected;
        String baseUrl = currentBaseUrl();

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export as OpenAPI");
        String suggested = (currentSpec.title().isBlank() ? "api" : currentSpec.title())
                .replaceAll("[^A-Za-z0-9._-]", "_");
        chooser.setSelectedFile(new java.io.File(suggested + "-openapi.json"));
        int result = chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame());
        if (result != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();

        // Snapshot the model before leaving the EDT so the worker touches no Swing state.
        ApiSpec spec = currentSpec;
        List<Endpoint> endpoints = withParamValues(toExport);
        int count = endpoints.size();
        worker.submit("export OpenAPI", () -> {
            try {
                OpenApiExporter.Export export = exporter.export(spec, baseUrl, endpoints);
                Files.writeString(path, export.json());
                int skipped = export.skippedDuplicates();
                setStatus("Exported " + (count - skipped) + " endpoint(s) to " + path.getFileName()
                        + (skipped == 0 ? "." : "; " + skipped + " left out because OpenAPI allows one operation "
                        + "per method and path (e.g. SOAP operations sharing one address)."));
            } catch (IOException ex) {
                showError("Could not write OpenAPI file: " + ex.getMessage());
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
        if (currentSpec == null || currentSpec.endpoints().isEmpty()) {
            showError("Load a spec first.");
            return;
        }
        List<Endpoint> selected = selectedEndpoints();
        List<Endpoint> endpoints = withParamValues(selected.isEmpty() ? currentSpec.endpoints() : selected);
        String baseUrl = currentBaseUrl();
        if (kind != TextExport.PARAMS && baseUrl.isEmpty()) {
            showError("Select or enter a base URL first.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export " + kind.title);
        String suggested = (currentSpec.title().isBlank() ? "api" : currentSpec.title())
                .replaceAll("[^A-Za-z0-9._-]", "_");
        chooser.setSelectedFile(new java.io.File(suggested + kind.suffix));
        if (chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        var path = chooser.getSelectedFile().toPath();
        Map<String, String> headers = parseHeaders();
        AuthValues auth = activeAuth();
        boolean withAuth = activeProfile() != null || !headers.isEmpty();
        worker.submit("export " + kind.title, () -> {
            try {
                List<RequestExports.Labeled> built = kind == TextExport.PARAMS ? List.of()
                        : buildLabeled(endpoints, baseUrl, headers, auth);
                List<io.github.r0xll.betterswagger.core.RequestBuilder.BuiltRequest> requests =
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
                setStatus("Exported " + (curl ? built.size() + " request(s)" : lines + " line(s)") + " to "
                        + path.getFileName() + (curl && withAuth
                        ? " (it contains the active auth profile / custom headers: treat it as a secret)." : "."));
            } catch (IOException ex) {
                showError("Could not write " + kind.title + ": " + ex.getMessage());
            }
        });
    }

    /** Copy the selected endpoints as curl commands to the clipboard. */
    private void copyCurl(RequestExports.Shell shell) {
        List<Endpoint> selected = selectedEndpoints();
        String baseUrl = currentBaseUrl();
        if (!validateSelection(selected, baseUrl)) {
            return;
        }
        List<RequestExports.Labeled> built = buildLabeled(withParamValues(selected), baseUrl, parseHeaders(),
                activeAuth());
        String text = built.size() == 1 ? RequestExports.curl(built.get(0).request(), shell) + "\n"
                : String.join("\n", built.stream().map(l -> "# " + l.label().replaceAll("[\\r\\n]", " ") + "\n"
                + RequestExports.curl(l.request(), shell) + "\n").toList());
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new java.awt.datatransfer.StringSelection(text), null);
        setStatus("Copied " + built.size() + " curl command(s) to the clipboard.");
    }

    private List<RequestExports.Labeled> buildLabeled(List<Endpoint> endpoints, String baseUrl,
                                                      Map<String, String> headers, AuthValues auth) {
        io.github.r0xll.betterswagger.core.RequestBuilder builder = new io.github.r0xll.betterswagger.core.RequestBuilder();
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

    /** Repeater tab name: SOAP operations share one path, so they are named by operation. */
    private String repeaterName(Endpoint ep) {
        boolean named = currentSpec != null && (currentSpec.version() == ApiSpec.Version.WSDL_1_1
                || currentSpec.version() == ApiSpec.Version.WCF_REST_HELP
                || currentSpec.version() == ApiSpec.Version.GRAPHQL
                || currentSpec.version() == ApiSpec.Version.WCF_AJAX) && !ep.summary().isBlank();
        return named ? ep.summary() : ep.method() + " " + ep.path();
    }

    private boolean validateSelection(List<Endpoint> selected, String baseUrl) {
        if (selected.isEmpty()) {
            showError("Select one or more endpoints first.");
            return false;
        }
        if (baseUrl.isEmpty()) {
            showError("Select or enter a base URL first.");
            return false;
        }
        return true;
    }

    // ---- Helpers ---------------------------------------------------------

    private void setStatus(String text) {
        SwingUtilities.invokeLater(() -> status.setText(text));
    }

    private void showError(String message) {
        SwingUtilities.invokeLater(() -> {
            status.setText(message);
            JOptionPane.showMessageDialog(api.userInterface().swingUtils().suiteFrame(),
                    message, "BetterSwaggerParser", JOptionPane.WARNING_MESSAGE);
        });
    }

    /** Table of discovered endpoints. */
    private static final class EndpointTableModel extends AbstractTableModel {
        private final String[] columns = {"Method", "Path", "Summary", "Auth"};
        private List<Endpoint> endpoints = new ArrayList<>();

        void setEndpoints(List<Endpoint> endpoints) {
            this.endpoints = new ArrayList<>(endpoints);
            fireTableDataChanged();
        }

        Endpoint endpointAt(int row) {
            return endpoints.get(row);
        }

        @Override public int getRowCount() { return endpoints.size(); }
        @Override public int getColumnCount() { return columns.length; }
        @Override public String getColumnName(int c) { return columns[c]; }

        @Override
        public Object getValueAt(int row, int col) {
            Endpoint e = endpoints.get(row);
            return switch (col) {
                case 0 -> e.method();
                case 1 -> e.path();
                case 2 -> e.summary();
                case 3 -> e.security().isEmpty() ? "" : e.security().get(0).schemeName();
                default -> "";
            };
        }
    }

    /** Table cell renderer that never interprets cell text as HTML. */
    private static final class PlainTextCellRenderer extends javax.swing.table.DefaultTableCellRenderer {
        PlainTextCellRenderer() {
            putClientProperty("html.disable", Boolean.TRUE);
        }
    }

    /** Minimal DocumentListener that fires one callback for any change. */
    private static final class SimpleDocListener implements javax.swing.event.DocumentListener {
        private final Runnable onChange;
        SimpleDocListener(Runnable onChange) { this.onChange = onChange; }
        @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { onChange.run(); }
        @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { onChange.run(); }
        @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { onChange.run(); }
    }
}
