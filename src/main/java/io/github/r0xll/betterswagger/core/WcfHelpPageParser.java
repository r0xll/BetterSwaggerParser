package io.github.r0xll.betterswagger.core;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * WCF (.NET Framework 4+) REST help page: the HTML "Operations at ..." table that
 * {@code WebHttpBehavior.HelpEnabled} serves at {@code /help}. Each row gives the
 * UriTemplate, the HTTP method (linking to {@code help/operations/Name}) and a
 * "Service at ..." description. The page is untrusted HTML, so it is scanned
 * with a small bounded tag reader instead of an HTML or XML parser.
 */
public final class WcfHelpPageParser {

    static final int MAX_BYTES = 5 * 1024 * 1024;
    static final int MAX_ROWS = 5000;
    private static final Pattern OPERATION_LINK = Pattern.compile(
            "(?i)href\\s*=\\s*[\"']([^\"'<>]{0,512}help/operations/([A-Za-z0-9_.]{1,128}))[\"']");
    private static final Pattern TITLE_ATTR = Pattern.compile("(?i)title\\s*=\\s*[\"']([^\"'<>]{1,2048})[\"']");
    private static final Pattern SERVICE_AT = Pattern.compile("(?i)Service at\\s+(\\S{1,2048})");
    private static final Pattern OPERATIONS_AT = Pattern.compile("(?i)Operations at\\s+(https?://[^\\s<\"']{1,2048})");
    private static final Pattern METHOD = Pattern.compile("[A-Za-z]{1,20}");
    private static final Pattern TAG = Pattern.compile("<[^<>]{0,4096}>");

    private WcfHelpPageParser() { }

    /** True for a WCF 4 help page: an operations table linking to help/operations/... */
    public static boolean looksLike(String text) {
        return text != null && text.length() <= MAX_BYTES && OPERATION_LINK.matcher(text).find()
                && text.toLowerCase(Locale.ROOT).contains("<table");
    }

    public static ParseResult parse(String html, String sourceUrl) {
        if (html.length() > MAX_BYTES) {
            throw new SpecException("Help page is too large.");
        }
        List<String> warnings = new ArrayList<>();
        Matcher at = OPERATIONS_AT.matcher(html);
        String serviceBase = at.find() ? decodeEntities(at.group(1)) : null;
        if (serviceBase == null && sourceUrl != null) {
            serviceBase = sourceUrl.replaceAll("(?i)/help/?(\\?.*)?$", "");
        }
        List<Endpoint> endpoints = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        int skipped = 0;
        int rowStart = 0;
        String lower = html.toLowerCase(Locale.ROOT);
        while (endpoints.size() < MAX_ROWS) {
            int tr = lower.indexOf("<tr", rowStart);
            if (tr < 0) {
                break;
            }
            int end = lower.indexOf("</tr", tr);
            if (end < 0) {
                end = html.length();
            }
            String row = html.substring(tr, end);
            rowStart = end + 1;
            List<String> cells = cells(row);
            if (cells.size() < 2) {
                continue;
            }
            Matcher link = OPERATION_LINK.matcher(row);
            if (!link.find()) {
                continue; // header row
            }
            String name = link.group(2);
            String method = text(cells.get(1)).trim().toUpperCase(Locale.ROOT);
            if (!METHOD.matcher(method).matches()) {
                skipped++;
                continue;
            }
            String template = template(cells, serviceBase);
            Endpoint ep = template == null ? null : WcfHelpParser.templateEndpoint(name, method, template);
            if (ep == null) {
                skipped++;
                continue;
            }
            if (seen.add(method + " " + ep.path())) {
                endpoints.add(ep);
            }
        }
        if (endpoints.isEmpty()) {
            throw new SpecException("No operations found in the WCF help page.");
        }
        if (skipped > 0) {
            warnings.add(skipped + " operation(s) with an unreadable UriTemplate or method were skipped.");
        }
        if (endpoints.stream().anyMatch(Endpoint::hasBody)) {
            warnings.add("Request bodies are left empty: each operation's page (help/operations/Name) shows "
                    + "example XML and JSON bodies to paste in.");
        }
        List<String> baseUrls = new ArrayList<>();
        if (serviceBase != null && serviceBase.matches("(?i)https?://.+")) {
            baseUrls.add(stripTrailingSlash(serviceBase));
            String host = authority(serviceBase);
            String sourceHost = sourceUrl == null ? null : authority(sourceUrl);
            if (sourceHost != null && host != null && !sourceHost.equalsIgnoreCase(host)) {
                String rebased = sourceUrl.replaceAll("(?i)/help/?(\\?.*)?$", "");
                baseUrls.add(0, stripTrailingSlash(rebased));
                warnings.add("The help page names " + host + " but was fetched from " + sourceHost
                        + "; the fetched address is offered first.");
            }
        }
        return new ParseResult(new ApiSpec(ApiSpec.Version.WCF_REST_HELP, "WCF service help page", baseUrls,
                endpoints), warnings);
    }

    /** The UriTemplate relative to the service, from the method cell's title, the description, or the first cell. */
    private static String template(List<String> cells, String serviceBase) {
        String full = null;
        Matcher title = TITLE_ATTR.matcher(cells.get(1).substring(0, Math.min(cells.get(1).length(), 4096)));
        if (title.find()) {
            full = decodeEntities(title.group(1));
        } else if (cells.size() > 2) {
            Matcher service = SERVICE_AT.matcher(text(cells.get(2)));
            if (service.find()) {
                full = service.group(1);
            }
        }
        if (full != null && serviceBase != null && full.regionMatches(true, 0, serviceBase, 0, serviceBase.length())) {
            String rest = full.substring(serviceBase.length());
            return rest.isEmpty() ? "/" : rest;
        }
        if (full != null && full.matches("(?i)https?://.*")) {
            try {
                URI uri = URI.create(full.replace("{", "%7B").replace("}", "%7D"));
                String path = uri.getRawPath() == null ? "/" : uri.getRawPath();
                String q = uri.getRawQuery();
                String rel = (path + (q == null ? "" : "?" + q)).replace("%7B", "{").replace("%7D", "}");
                return rel;
            } catch (IllegalArgumentException ignored) {
                // fall back to the first cell
            }
        }
        String first = text(cells.get(0)).trim();
        return first.isEmpty() ? null : first;
    }

    /** Raw HTML of each {@code <td>} in a row. */
    private static List<String> cells(String row) {
        List<String> out = new ArrayList<>();
        String lower = row.toLowerCase(Locale.ROOT);
        int from = 0;
        while (out.size() < 16) {
            int td = lower.indexOf("<td", from);
            if (td < 0) {
                break;
            }
            int next = lower.indexOf("<td", td + 3);
            int close = lower.indexOf("</td", td);
            int end = close < 0 ? (next < 0 ? row.length() : next) : (next >= 0 && next < close ? next : close);
            out.add(row.substring(td, end));
            from = td + 3;
        }
        return out;
    }

    /** Text content of an HTML fragment: tags removed, entities decoded. */
    static String text(String fragment) {
        String noTags = TAG.matcher(fragment).replaceAll(" ");
        return decodeEntities(noTags).replaceAll("\\s+", " ").trim();
    }

    static String decodeEntities(String s) {
        return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'")
                .replace("&#x27;", "'").replace("&nbsp;", " ").replace("&amp;", "&");
    }

    private static String authority(String url) {
        Matcher m = Pattern.compile("(?i)^https?://([^/?#\\s]+)").matcher(url);
        return m.find() ? m.group(1) : null;
    }

    private static String stripTrailingSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
