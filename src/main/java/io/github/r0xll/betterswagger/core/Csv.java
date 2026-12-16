package io.github.r0xll.betterswagger.core;

import java.util.List;

/**
 * Writes CSV rows for reports. Cells can hold text from an untrusted document or
 * response (paths, operation names), so values that a spreadsheet would run as a
 * formula ({@code = + - @}, tab, CR) are prefixed with {@code '} (CSV / formula
 * injection), and every cell is quoted.
 */
public final class Csv {

    private Csv() { }

    public static String row(List<?> cells) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cells.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(cell(cells.get(i)));
        }
        return sb.append("\r\n").toString();
    }

    static String cell(Object value) {
        String s = value == null ? "" : value.toString();
        if (!s.isEmpty() && !(value instanceof Number) && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) {
            s = "'" + s;
        }
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }
}
