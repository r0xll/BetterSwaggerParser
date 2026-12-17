package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import io.github.r0xll.betterswagger.core.ApiSpec;
import io.github.r0xll.betterswagger.core.Coverage;
import io.github.r0xll.betterswagger.core.Csv;
import io.github.r0xll.betterswagger.core.Endpoint;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The "Coverage" tab: compares the loaded document with Proxy history for the
 * base URL's host (shadow endpoints, other API versions, operations never
 * exercised, deprecated ones still answering) and probes other API versions.
 * History is read on the worker through a filter that extracts strings and keeps
 * no message (BApp rules 3 and 7).
 */
final class CoveragePanel {

    /** What the panel needs from the main tab (all called on the EDT). */
    interface Host {
        ApiSpec spec();

        String baseUrl();

        void addEndpoints(List<Endpoint> endpoints);

        void selectEndpoints(List<Endpoint> endpoints);

        void sendProbes(List<Coverage.Probe> probes);

        void error(String message);
    }

    static final int PROBES_PER_ENDPOINT = 3;
    static final int MAX_PROBES = 3000;

    private final MontoyaApi api;
    private final BackgroundWorker worker;
    private final Host host;

    private final JPanel root = new JPanel(new BorderLayout());
    private final RowsModel model = new RowsModel();
    private final JTable table = new JTable(model);
    private final TableRowSorter<RowsModel> sorter = new TableRowSorter<>(model);
    private final JCheckBox hideExercised = new JCheckBox("Hide exercised", true);
    private final JLabel summary = new JLabel("Analyze Proxy history to compare it with the loaded document.");

    CoveragePanel(MontoyaApi api, BackgroundWorker worker, Host host) {
        this.api = api;
        this.worker = worker;
        this.host = host;
        build();
    }

    JComponent component() {
        return root;
    }

    private void build() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        JButton analyze = new JButton("Analyze Proxy history");
        analyze.setToolTipText("Match Proxy history for the base URL's host against the loaded document.");
        analyze.addActionListener(e -> analyze());
        toolbar.add(analyze);
        JButton probe = new JButton("Probe other versions");
        probe.setToolTipText("Send the selected endpoints (or all) under nearby API versions, e.g. v1 and v3 "
                + "when the document is v2, and collect the responses under Results.");
        probe.addActionListener(e -> probeVersions());
        toolbar.add(probe);
        hideExercised.addActionListener(e -> applyFilter());
        toolbar.add(hideExercised);
        JButton export = new JButton("Export CSV...");
        export.addActionListener(e -> exportCsv());
        toolbar.add(export);
        summary.putClientProperty("html.disable", Boolean.TRUE);
        toolbar.add(summary);

        DefaultTableCellRenderer plain = new DefaultTableCellRenderer();
        plain.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, plain);
        table.setDefaultRenderer(Integer.class, plain);
        table.setRowSorter(sorter);
        applyFilter();
        attachMenu();

        root.add(toolbar, BorderLayout.NORTH);
        root.add(new JScrollPane(table), BorderLayout.CENTER);
    }

    // ---- Analysis --------------------------------------------------------------

    void analyze() {
        ApiSpec spec = host.spec();
        if (spec == null) {
            host.error("Load a spec first.");
            return;
        }
        URI base;
        try {
            base = URI.create(host.baseUrl());
        } catch (IllegalArgumentException e) {
            base = null;
        }
        if (base == null || base.getHost() == null) {
            host.error("Select or enter a base URL first.");
            return;
        }
        String targetHost = base.getHost();
        boolean secure = "https".equalsIgnoreCase(base.getScheme());
        int port = base.getPort() != -1 ? base.getPort() : (secure ? 443 : 80);
        String basePath = base.getPath() == null ? "" : base.getPath();
        List<Endpoint> endpoints = spec.endpoints();
        summary.setText("Reading Proxy history for " + targetHost + "...");
        worker.submit("coverage analysis", () -> {
            Coverage coverage = new Coverage(endpoints, basePath);
            AtomicInteger scanned = new AtomicInteger();
            api.proxy().history(item -> {
                scanned.incrementAndGet();
                try {
                    var service = item.httpService();
                    if (service.port() == port && targetHost.equalsIgnoreCase(service.host())) {
                        var request = item.finalRequest();
                        int status = item.hasResponse() ? item.response().statusCode() : -1;
                        coverage.observe(request.method(), request.path(), status);
                    }
                } catch (RuntimeException ignored) {
                    // A malformed history item must not stop the whole scan.
                }
                return false; // keep nothing: only strings leave this callback
            });
            Coverage.Report report = coverage.report();
            int total = scanned.get();
            SwingUtilities.invokeLater(() -> {
                model.setRows(report.rows());
                summary.setText(report.observed() + " request(s) to " + targetHost + " (of " + total
                        + " in history): " + report.count(Coverage.Kind.SHADOW) + " undocumented, "
                        + report.count(Coverage.Kind.OTHER_VERSION) + " other-version, "
                        + report.count(Coverage.Kind.NOT_EXERCISED) + " of " + endpoints.size()
                        + " documented not exercised.");
            });
        });
    }

    private void probeVersions() {
        ApiSpec spec = host.spec();
        if (spec == null) {
            host.error("Load a spec first.");
            return;
        }
        List<Endpoint> chosen = selectedEndpoints(false);
        List<Coverage.Probe> probes = Coverage.versionProbes(chosen.isEmpty() ? spec.endpoints() : chosen,
                host.baseUrl(), PROBES_PER_ENDPOINT, MAX_PROBES);
        if (probes.isEmpty()) {
            host.error("No version found to vary: neither the base URL nor the endpoint paths contain a "
                    + "segment such as /v2/.");
            return;
        }
        host.sendProbes(probes);
    }

    private void applyFilter() {
        if (!hideExercised.isSelected()) {
            sorter.setRowFilter(null);
            return;
        }
        sorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends RowsModel, ? extends Integer> entry) {
                return entry.getModel().row(entry.getIdentifier()).kind() != Coverage.Kind.EXERCISED;
            }
        });
    }

    // ---- Actions -----------------------------------------------------------------

    private List<Coverage.Row> selectedRows() {
        List<Coverage.Row> out = new ArrayList<>();
        for (int viewRow : table.getSelectedRows()) {
            out.add(model.row(table.convertRowIndexToModel(viewRow)));
        }
        return out;
    }

    /** Endpoints of the selected rows; with {@code observedOnly}, only undocumented ones. */
    private List<Endpoint> selectedEndpoints(boolean observedOnly) {
        return selectedRows().stream()
                .filter(r -> !observedOnly || r.kind() == Coverage.Kind.SHADOW || r.kind() == Coverage.Kind.OTHER_VERSION)
                .map(Coverage.Row::endpoint).filter(java.util.Objects::nonNull).toList(); // rows outside the base have none
    }

    private void attachMenu() {
        JPopupMenu menu = new JPopupMenu();
        JMenuItem add = new JMenuItem("Add to endpoint list");
        add.setToolTipText("Add undocumented endpoints (ID-like segments become path parameters) so they can be "
                + "sent, scanned and put in the auth matrix.");
        add.addActionListener(e -> {
            List<Endpoint> observed = selectedEndpoints(true);
            if (!observed.isEmpty()) {
                host.addEndpoints(observed);
            }
        });
        menu.add(add);
        JMenuItem select = new JMenuItem("Select in endpoint list");
        select.addActionListener(e -> host.selectEndpoints(selectedEndpoints(false)));
        menu.add(select);
        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }

            private void popup(MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = table.rowAtPoint(e.getPoint());
                if (row >= 0 && !table.isRowSelected(row)) {
                    table.setRowSelectionInterval(row, row);
                }
                menu.show(table, e.getX(), e.getY());
            }
        });
    }

    private void exportCsv() {
        if (model.getRowCount() == 0) {
            host.error("Analyze Proxy history first.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export coverage");
        chooser.setSelectedFile(new java.io.File("api-coverage.csv"));
        if (chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path path = chooser.getSelectedFile().toPath();
        StringBuilder csv = new StringBuilder(Csv.row(List.of("Kind", "Method", "Path", "Hits", "Statuses", "Note",
                "Example")));
        for (Coverage.Row r : model.rows) {
            csv.append(Csv.row(List.of(r.kind().label(), r.method(), r.path(), r.hits(), r.statuses(), r.note(),
                    r.example())));
        }
        String text = csv.toString();
        worker.submit("export coverage", () -> {
            try {
                Files.writeString(path, text, StandardCharsets.UTF_8);
                SwingUtilities.invokeLater(() -> summary.setText("Exported coverage to " + path.getFileName() + "."));
            } catch (IOException e) {
                SwingUtilities.invokeLater(() -> summary.setText("Could not write CSV: " + e.getMessage()));
            }
        });
    }

    // ---- Model -------------------------------------------------------------------

    /** Rows shown (EDT); exposed for tests. */
    int rowCount() {
        return model.getRowCount();
    }

    Coverage.Row rowAt(int modelRow) {
        return model.row(modelRow);
    }

    String summaryText() {
        return summary.getText();
    }

    private static final class RowsModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"Kind", "Method", "Path", "Hits", "Statuses", "Note", "Example"};
        private List<Coverage.Row> rows = List.of();

        void setRows(List<Coverage.Row> newRows) {
            rows = List.copyOf(newRows);
            fireTableDataChanged();
        }

        Coverage.Row row(int i) {
            return rows.get(i);
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override
        public Class<?> getColumnClass(int c) {
            return c == 3 ? Integer.class : String.class;
        }

        @Override
        public Object getValueAt(int row, int col) {
            Coverage.Row r = rows.get(row);
            return switch (col) {
                case 0 -> r.kind().label();
                case 1 -> r.method();
                case 2 -> r.path();
                case 3 -> r.hits();
                case 4 -> r.statuses();
                case 5 -> r.note();
                case 6 -> r.example();
                default -> "";
            };
        }
    }
}
