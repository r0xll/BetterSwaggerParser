package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Theme;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;
import io.github.r0xll.betterswagger.core.AuthMatrix;
import io.github.r0xll.betterswagger.core.Csv;
import io.github.r0xll.betterswagger.core.Endpoint;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * The "Results" area of the tab: a toolbar (threads, delay, stop, clear, export),
 * a flat table of every response from bulk sends, and the auth matrix (one row per
 * endpoint, one column per auth profile). Selecting a row or cell shows the
 * exchange in Burp's own read-only editors. All model changes happen on the EDT;
 * exchanges are stored as temp-file copies made by {@link BulkSender} (rule 7).
 */
final class ResultsPanel {

    static final int MAX_ROWS = 50_000;

    private final MontoyaApi api;
    private final BackgroundWorker worker;
    private final RequestDispatcher dispatcher;
    private final boolean dark;

    private final JPanel root = new JPanel(new BorderLayout());
    private final JTabbedPane tabs = new JTabbedPane();
    private final JSpinner threads = new JSpinner(new SpinnerNumberModel(2, 1, 20, 1));
    private final JSpinner delay = new JSpinner(new SpinnerNumberModel(0, 0, 60_000, 50));
    private final JButton stop = new JButton("Stop");
    private final JLabel progress = new JLabel(" ");
    private final JCheckBox findingsOnly = new JCheckBox("Matrix: findings only");

    private final ResponsesModel responses = new ResponsesModel();
    private final JTable responsesTable = new JTable(responses);
    private final MatrixModel matrix = new MatrixModel();
    private final JTable matrixTable = new JTable(matrix);
    private final TableRowSorter<MatrixModel> matrixSorter = new TableRowSorter<>(matrix);

    private final HttpRequestEditor responsesRequest;
    private final HttpResponseEditor responsesResponse;
    private final HttpRequestEditor matrixRequest;
    private final HttpResponseEditor matrixResponse;

    private BulkSender.Run run;

    ResultsPanel(MontoyaApi api, BackgroundWorker worker, RequestDispatcher dispatcher) {
        this.api = api;
        this.worker = worker;
        this.dispatcher = dispatcher;
        this.dark = isDark(api);
        this.responsesRequest = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        this.responsesResponse = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        this.matrixRequest = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        this.matrixResponse = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        build();
    }

    JComponent component() {
        return root;
    }

    int threads() {
        return (Integer) threads.getValue();
    }

    long delayMillis() {
        return ((Integer) delay.getValue()).longValue();
    }

    boolean running() {
        return run != null;
    }

    // ---- Read-only views of the models (EDT; used by tests) ------------------

    int responseCount() {
        return responses.getRowCount();
    }

    AuthMatrix.Verdict matrixResult(int row) {
        return matrix.row(row).worst();
    }

    String matrixCell(int row, int column) {
        return (String) matrix.getValueAt(row, MatrixModel.FIXED + column);
    }

    long matrixFindings() {
        return matrix.findingCount();
    }

    String matrixCsv() {
        return matrix.toCsv();
    }

    // ---- Construction ------------------------------------------------------

    private void build() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        toolbar.add(new JLabel("Threads:"));
        threads.setToolTipText("Requests in flight at once.");
        toolbar.add(threads);
        toolbar.add(new JLabel("Delay (ms):"));
        delay.setToolTipText("Minimum time between request starts, across all threads.");
        toolbar.add(delay);
        stop.setEnabled(false);
        stop.addActionListener(e -> {
            if (run != null) {
                run.cancel();
            }
        });
        toolbar.add(stop);
        toolbar.add(button("Clear", this::clear));
        toolbar.add(button("Export matrix CSV...", this::exportMatrixCsv));
        findingsOnly.setToolTipText("Show only endpoints where another profile or no auth got a 2xx.");
        findingsOnly.addActionListener(e -> applyMatrixFilter());
        toolbar.add(findingsOnly);
        progress.putClientProperty("html.disable", Boolean.TRUE);
        toolbar.add(progress);

        PlainRenderer plain = new PlainRenderer();
        responsesTable.setDefaultRenderer(Object.class, plain);
        responsesTable.setDefaultRenderer(Integer.class, plain);
        responsesTable.setDefaultRenderer(Long.class, plain);
        responsesTable.setAutoCreateRowSorter(true);
        responsesTable.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        responsesTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showResponse();
            }
        });
        attachMenu(responsesTable, this::selectedResponses);

        matrixTable.setDefaultRenderer(Object.class, new VerdictRenderer());
        matrixTable.setRowSorter(matrixSorter);
        matrixSorter.setSortsOnUpdates(true); // re-sort and re-filter as cells arrive
        matrixTable.setCellSelectionEnabled(true);
        matrixTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showMatrixCell();
            }
        });
        matrixTable.getColumnModel().getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showMatrixCell();
            }
        });
        attachMenu(matrixTable, this::selectedMatrixCells);

        tabs.addTab("Responses", viewer(responsesTable, responsesRequest, responsesResponse));
        tabs.addTab("Auth matrix", viewer(matrixTable, matrixRequest, matrixResponse));
        root.add(toolbar, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
    }

    private static JComponent viewer(JTable table, HttpRequestEditor request, HttpResponseEditor response) {
        JSplitPane messages = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                request.uiComponent(), response.uiComponent());
        messages.setResizeWeight(0.5);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), messages);
        split.setResizeWeight(0.5);
        return split;
    }

    private static JButton button(String label, Runnable action) {
        JButton b = new JButton(label);
        b.addActionListener(e -> action.run());
        return b;
    }

    // ---- Runs (EDT) ------------------------------------------------------------

    /** A plain bulk send: results go to the Responses table. */
    void beginResponses(BulkSender.Run newRun) {
        begin(newRun);
        tabs.setSelectedIndex(0);
    }

    /** An auth-matrix run over {@code endpoints} x {@code columns}. */
    void beginMatrix(BulkSender.Run newRun, List<Endpoint> endpoints, List<String> columns, int baseline,
                     int anonymous) {
        begin(newRun);
        matrix.reset(endpoints, columns, baseline, anonymous);
        matrixSorter.setModel(matrix);
        matrixSorter.setSortsOnUpdates(true);
        applyMatrixFilter();
        tabs.setSelectedIndex(1);
    }

    private void begin(BulkSender.Run newRun) {
        run = newRun;
        stop.setEnabled(true);
        progress.setText("Sending 0 / " + newRun.total() + "...");
    }

    /** Called from pool threads for a Send &amp; collect run. */
    void acceptResponse(BulkSender.Run source, BulkSender.Result result) {
        accept(source, result, false);
    }

    /** Called from pool threads for an auth-matrix run. */
    void acceptMatrix(BulkSender.Run source, BulkSender.Result result) {
        accept(source, result, true);
    }

    /** Called from pool threads; results of a run that was cleared (or replaced) are dropped. */
    void accept(BulkSender.Run source, BulkSender.Result result, boolean matrixRun) {
        SwingUtilities.invokeLater(() -> {
            if (source != run) {
                return; // in flight when Clear was pressed
            }
            responses.add(result);
            if (matrixRun) {
                matrix.put(result);
            }
            BulkSender.Run current = run;
            if (current != null) {
                progress.setText("Sending " + current.done() + " / " + current.total() + "...");
            }
        });
    }

    /** Called from a pool thread once the run has ended. */
    void finished(BulkSender.Run ended) {
        SwingUtilities.invokeLater(() -> {
            if (run != ended) {
                return; // cleared meanwhile
            }
            run = null;
            stop.setEnabled(false);
            String summary = ended.done() + " / " + ended.total() + " sent"
                    + (ended.cancelled() ? " (stopped)." : ".");
            if (matrix.rowCount() > 0 && ended.total() > 0) {
                summary += " Matrix: " + matrix.findingCount() + " endpoint(s) with likely access-control issues.";
            }
            progress.setText(summary);
        });
    }

    void clear() {
        if (run != null) {
            run.cancel();
            run = null; // drop anything still in flight
            stop.setEnabled(false);
        }
        responses.clear();
        matrix.reset(List.of(), List.of(), -1, -1);
        matrixSorter.setModel(matrix);
        matrixSorter.setSortsOnUpdates(true);
        progress.setText(" ");
    }

    private void applyMatrixFilter() {
        if (!findingsOnly.isSelected()) {
            matrixSorter.setRowFilter(null);
            return;
        }
        matrixSorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends MatrixModel, ? extends Integer> entry) {
                AuthMatrix.Verdict worst = entry.getModel().row(entry.getIdentifier()).worst();
                return worst.finding() || worst == AuthMatrix.Verdict.DIFFERS;
            }
        });
    }

    // ---- Viewers and actions ---------------------------------------------------

    private void showResponse() {
        List<BulkSender.Result> selected = selectedResponses();
        show(selected.size() == 1 ? selected.get(0) : null, responsesRequest, responsesResponse);
    }

    private void showMatrixCell() {
        int row = matrixTable.getSelectedRow();
        int col = matrixTable.getSelectedColumn();
        BulkSender.Result cell = null;
        if (row >= 0 && col >= MatrixModel.FIXED) {
            cell = matrix.row(matrixTable.convertRowIndexToModel(row))
                    .cells[matrixTable.convertColumnIndexToModel(col) - MatrixModel.FIXED];
        }
        show(cell, matrixRequest, matrixResponse);
    }

    private static void show(BulkSender.Result result, HttpRequestEditor request, HttpResponseEditor response) {
        if (result == null) {
            return;
        }
        HttpRequestResponse exchange = result.exchange();
        request.setRequest(exchange != null ? exchange.request() : result.job().request());
        if (exchange != null && exchange.hasResponse()) {
            response.setResponse(exchange.response());
        }
    }

    private List<BulkSender.Result> selectedResponses() {
        List<BulkSender.Result> out = new ArrayList<>();
        for (int viewRow : responsesTable.getSelectedRows()) {
            out.add(responses.row(responsesTable.convertRowIndexToModel(viewRow)));
        }
        return out;
    }

    /** The selected cell; or, with only fixed columns selected, every cell of the selected rows. */
    private List<BulkSender.Result> selectedMatrixCells() {
        List<BulkSender.Result> out = new ArrayList<>();
        int[] cols = matrixTable.getSelectedColumns();
        for (int viewRow : matrixTable.getSelectedRows()) {
            MatrixRow row = matrix.row(matrixTable.convertRowIndexToModel(viewRow));
            boolean anyProfileColumn = false;
            for (int viewCol : cols) {
                int col = matrixTable.convertColumnIndexToModel(viewCol);
                if (col >= MatrixModel.FIXED) {
                    anyProfileColumn = true;
                    if (row.cells[col - MatrixModel.FIXED] != null) {
                        out.add(row.cells[col - MatrixModel.FIXED]);
                    }
                }
            }
            if (!anyProfileColumn) {
                Arrays.stream(row.cells).filter(c -> c != null).forEach(out::add);
            }
        }
        return out;
    }

    private void attachMenu(JTable table, java.util.function.Supplier<List<BulkSender.Result>> selection) {
        JPopupMenu menu = new JPopupMenu();
        menu.add(item("Send to Repeater", () -> selection.get().forEach(r ->
                dispatcher.sendToRepeater(request(r), name(r)))));
        menu.add(item("Send to Intruder", () -> selection.get().forEach(r -> dispatcher.sendToIntruder(request(r)))));
        menu.add(item("Send to Organizer", () -> selection.get().forEach(r -> {
            if (r.exchange() != null) {
                api.organizer().sendToOrganizer(r.exchange());
            } else {
                dispatcher.sendToOrganizer(request(r));
            }
        })));
        menu.add(item("Add to Site map", () -> selection.get().forEach(r -> {
            if (r.exchange() != null && r.exchange().hasResponse()) {
                api.siteMap().add(r.exchange());
            }
        })));
        menu.add(item("Copy URL", () -> {
            List<String> urls = selection.get().stream().map(r -> request(r).url()).toList();
            if (!urls.isEmpty()) {
                Toolkit.getDefaultToolkit().getSystemClipboard()
                        .setContents(new StringSelection(String.join("\n", urls)), null);
            }
        }));
        table.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }

            private void popup(MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = table.rowAtPoint(e.getPoint());
                int col = table.columnAtPoint(e.getPoint());
                if (row >= 0 && !table.isRowSelected(row)) {
                    table.changeSelection(row, Math.max(col, 0), false, false);
                }
                menu.show(table, e.getX(), e.getY());
            }
        });
    }

    private static JMenuItem item(String label, Runnable action) {
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(e -> action.run());
        return item;
    }

    private static HttpRequest request(BulkSender.Result r) {
        return r.exchange() != null ? r.exchange().request() : r.job().request();
    }

    private static String name(BulkSender.Result r) {
        Endpoint ep = r.job().endpoint();
        String label = ep.summary().isBlank() ? ep.method() + " " + ep.path() : ep.summary();
        return label + " [" + r.job().profile() + "]";
    }

    private void exportMatrixCsv() {
        if (matrix.rowCount() == 0) {
            progress.setText("Run an auth matrix first.");
            return;
        }
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export auth matrix");
        chooser.setSelectedFile(new java.io.File("auth-matrix.csv"));
        if (chooser.showSaveDialog(api.userInterface().swingUtils().suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path path = chooser.getSelectedFile().toPath();
        String csv = matrix.toCsv();
        worker.submit("export auth matrix", () -> {
            try {
                Files.writeString(path, csv, StandardCharsets.UTF_8);
                SwingUtilities.invokeLater(() -> progress.setText("Exported the matrix to " + path.getFileName() + "."));
            } catch (IOException e) {
                SwingUtilities.invokeLater(() -> progress.setText("Could not write CSV: " + e.getMessage()));
            }
        });
    }

    // ---- Models ----------------------------------------------------------------

    private static final class ResponsesModel extends AbstractTableModel {
        private static final String[] COLUMNS =
                {"#", "Method", "Path", "Summary", "Profile / test", "Status", "Length", "Time (ms)", "Error", "Note"};
        private final List<BulkSender.Result> rows = new ArrayList<>();
        private int seq;
        private final List<Integer> numbers = new ArrayList<>();

        void add(BulkSender.Result r) {
            if (rows.size() >= MAX_ROWS) {
                rows.remove(0);
                numbers.remove(0);
                fireTableRowsDeleted(0, 0);
            }
            rows.add(r);
            numbers.add(++seq);
            fireTableRowsInserted(rows.size() - 1, rows.size() - 1);
        }

        void clear() {
            rows.clear();
            numbers.clear();
            seq = 0;
            fireTableDataChanged();
        }

        BulkSender.Result row(int i) {
            return rows.get(i);
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override
        public Class<?> getColumnClass(int c) {
            return switch (c) {
                case 0, 5, 6 -> Integer.class;
                case 7 -> Long.class;
                default -> String.class;
            };
        }

        @Override
        public Object getValueAt(int row, int col) {
            BulkSender.Result r = rows.get(row);
            Endpoint ep = r.job().endpoint();
            return switch (col) {
                case 0 -> numbers.get(row);
                case 1 -> ep.method();
                case 2 -> ep.path();
                case 3 -> ep.summary();
                case 4 -> r.job().profile();
                case 5 -> r.status();
                case 6 -> r.length();
                case 7 -> r.millis();
                case 8 -> r.error() == null ? "" : r.error();
                case 9 -> r.note() == null ? "" : r.note();
                default -> "";
            };
        }
    }

    /** One endpoint of the auth matrix. */
    private static final class MatrixRow {
        final Endpoint endpoint;
        final BulkSender.Result[] cells;
        final AuthMatrix.Verdict[] verdicts;
        private AuthMatrix.Verdict worst = AuthMatrix.Verdict.BASELINE;

        MatrixRow(Endpoint endpoint, int columns) {
            this.endpoint = endpoint;
            this.cells = new BulkSender.Result[columns];
            this.verdicts = new AuthMatrix.Verdict[columns];
        }

        AuthMatrix.Verdict worst() {
            return worst;
        }

        void judge(int baseline, int anonymous) {
            AuthMatrix.Observation base = baseline >= 0 && cells[baseline] != null ? observation(cells[baseline]) : null;
            List<AuthMatrix.Verdict> all = new ArrayList<>();
            for (int c = 0; c < cells.length; c++) {
                if (cells[c] == null) {
                    verdicts[c] = null;
                } else if (c == baseline) {
                    verdicts[c] = AuthMatrix.Verdict.BASELINE;
                } else if (baseline >= 0 && base == null) {
                    verdicts[c] = null; // wait for the baseline before judging
                } else {
                    verdicts[c] = AuthMatrix.judge(base, observation(cells[c]), c == anonymous);
                    all.add(verdicts[c]);
                }
            }
            worst = AuthMatrix.worst(all);
        }

        private static AuthMatrix.Observation observation(BulkSender.Result r) {
            return r.status() < 0 ? AuthMatrix.Observation.NO_RESPONSE
                    : new AuthMatrix.Observation(r.status(), r.length());
        }
    }

    private static final class MatrixModel extends AbstractTableModel {
        static final int FIXED = 4;
        private final List<MatrixRow> rows = new ArrayList<>();
        private List<String> columns = List.of();
        private int baseline = -1;
        private int anonymous = -1;

        void reset(List<Endpoint> endpoints, List<String> newColumns, int newBaseline, int newAnonymous) {
            rows.clear();
            for (Endpoint ep : endpoints.subList(0, Math.min(endpoints.size(), MAX_ROWS))) {
                rows.add(new MatrixRow(ep, newColumns.size()));
            }
            columns = List.copyOf(newColumns);
            baseline = newBaseline;
            anonymous = newAnonymous;
            fireTableStructureChanged();
        }

        void put(BulkSender.Result r) {
            int row = r.job().row();
            int col = r.job().column();
            if (row < 0 || row >= rows.size() || col < 0 || col >= columns.size()) {
                return;
            }
            MatrixRow mr = rows.get(row);
            mr.cells[col] = r;
            mr.judge(baseline, anonymous);
            fireTableRowsUpdated(row, row);
        }

        MatrixRow row(int i) {
            return rows.get(i);
        }

        int rowCount() {
            return rows.size();
        }

        long findingCount() {
            return rows.stream().filter(r -> r.worst().finding()).count();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return FIXED + columns.size(); }

        @Override
        public Class<?> getColumnClass(int c) {
            return c == 3 ? AuthMatrix.Verdict.class : String.class; // sort Result by severity
        }

        @Override
        public String getColumnName(int c) {
            return switch (c) {
                case 0 -> "Method";
                case 1 -> "Path";
                case 2 -> "Summary";
                case 3 -> "Result";
                default -> columns.get(c - FIXED) + (c - FIXED == baseline ? " (baseline)" : "");
            };
        }

        @Override
        public Object getValueAt(int row, int col) {
            MatrixRow r = rows.get(row);
            return switch (col) {
                case 0 -> r.endpoint.method();
                case 1 -> r.endpoint.path();
                case 2 -> r.endpoint.summary();
                case 3 -> r.worst();
                default -> cellText(r.cells[col - FIXED], r.verdicts[col - FIXED]);
            };
        }

        AuthMatrix.Verdict verdictAt(int row, int col) {
            MatrixRow r = rows.get(row);
            return col == 3 ? r.worst() : col >= FIXED ? r.verdicts[col - FIXED] : null;
        }

        static String cellText(BulkSender.Result r, AuthMatrix.Verdict v) {
            if (r == null) {
                return "";
            }
            String s = r.status() < 0 ? "error" : r.status() + " · " + r.length() + " B";
            return v == null ? s : s + " · " + v.label();
        }

        String toCsv() {
            StringBuilder sb = new StringBuilder();
            List<Object> header = new ArrayList<>(List.of("Method", "Path", "Summary", "Result"));
            for (String c : columns) {
                header.add(c + " status");
                header.add(c + " length");
                header.add(c + " verdict");
            }
            sb.append(Csv.row(header));
            List<MatrixRow> sorted = new ArrayList<>(rows);
            sorted.sort(Comparator.comparing(MatrixRow::worst).reversed());
            for (MatrixRow r : sorted) {
                List<Object> line = new ArrayList<>(List.of(r.endpoint.method(), r.endpoint.path(),
                        r.endpoint.summary(), r.worst().label()));
                for (int c = 0; c < columns.size(); c++) {
                    BulkSender.Result cell = r.cells[c];
                    line.add(cell == null ? "" : cell.status());
                    line.add(cell == null ? "" : cell.length());
                    line.add(r.verdicts[c] == null ? "" : r.verdicts[c].label());
                }
                sb.append(Csv.row(line));
            }
            return sb.toString();
        }
    }

    // ---- Rendering ---------------------------------------------------------------

    private static boolean isDark(MontoyaApi api) {
        try {
            return api.userInterface().currentTheme() == Theme.DARK;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Never interprets cell text as HTML (paths and names come from untrusted documents). */
    private static class PlainRenderer extends DefaultTableCellRenderer {
        PlainRenderer() {
            putClientProperty("html.disable", Boolean.TRUE);
        }
    }

    private final class VerdictRenderer extends PlainRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focus, int row, int col) {
            Object shown = value instanceof AuthMatrix.Verdict v ? v.label() : value;
            Component c = super.getTableCellRendererComponent(table, shown, selected, focus, row, col);
            if (!selected) {
                AuthMatrix.Verdict v = matrix.verdictAt(table.convertRowIndexToModel(row),
                        table.convertColumnIndexToModel(col));
                c.setBackground(colour(v, table.getBackground()));
            }
            setBorder(BorderFactory.createEmptyBorder(0, 4, 0, 4));
            return c;
        }

        private Color colour(AuthMatrix.Verdict v, Color normal) {
            if (v == null) {
                return normal;
            }
            return switch (v) {
                case NO_AUTH_NEEDED, SAME_AS_BASELINE -> dark ? new Color(110, 40, 40) : new Color(255, 205, 205);
                case DIFFERS -> dark ? new Color(110, 80, 30) : new Color(255, 232, 190);
                case ENFORCED -> dark ? new Color(40, 90, 50) : new Color(214, 240, 214);
                default -> normal;
            };
        }
    }
}
