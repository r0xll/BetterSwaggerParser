package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses the Atom help feed of a WCF REST service (the WCF REST Starter Kit's
 * {@code /help} page) into the shared {@link ApiSpec} model. Each feed entry
 * describes one operation in an XHTML table: {@code UriTemplate}, {@code Method},
 * request / response formats, links to example bodies and schemas, and a free-text
 * description.
 *
 * <ul>
 *   <li>UriTemplate path variables ({@code {QueueName}}, {@code {*rest}},
 *       {@code {id=5}}) become path parameters; query variables
 *       ({@code ?status={s}}) become query parameters; literal query pairs are kept.</li>
 *   <li>Lines such as {@code Status=<100>} in the description become
 *       {@link Param#documented documented} query parameters: offered for values and
 *       exported, but sent only once the user gives them a value.</li>
 *   <li>Operations with a request body get an empty placeholder in the declared
 *       format; the example link is kept ({@link Endpoint#requestExampleRef()}) so
 *       the Burp layer can fetch the service's own example through Burp.</li>
 * </ul>
 *
 * <p>The feed is untrusted (BApp rule 1): it is parsed with {@link SafeXml}, nothing
 * it links to is fetched here, example links are only kept when they point inside
 * the service, and every value is length-capped.
 */
public final class WcfHelpParser {

    static final String ATOM_NS = "http://www.w3.org/2005/Atom";
    static final int MAX_OPERATIONS = 5000;
    static final int MAX_DOCUMENTED_PARAMS = 100;
    static final int MAX_EXAMPLE_BYTES = 256 * 1024;
    private static final int MAX_TEXT = 2048;
    private static final int MAX_HINT = 256;
    /** Placeholder for template variables: accepted by WCF for strings, numbers and booleans. */
    static final String DEFAULT_VALUE = "1";

    private static final Pattern METHOD = Pattern.compile("[A-Za-z]{1,20}");
    private static final Pattern ORIGIN = Pattern.compile("(?i)^(https?://[^/?#\\s]+)(.*)$");
    private static final Pattern VARIABLE = Pattern.compile("\\{([^{}]*)}");
    private static final Pattern NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_]{0,127}");
    private static final Pattern DOC_PARAM =
            Pattern.compile("^([A-Za-z_][A-Za-z0-9_.\\-]{0,63})\\s*=(.*)$", Pattern.DOTALL);
    /** Example links must be plain paths under the service's help pages (no %-escapes, no dot segments). */
    private static final Pattern SAFE_REF = Pattern.compile("(?i)/help/[A-Za-z0-9_\\-.~/]{1,512}");
    private static final Set<String> BODY_METHODS = Set.of("POST", "PUT", "PATCH", "MERGE");

    /** One operation, before base URLs are settled. */
    private record Operation(String name, String method, String origin, String servicePath, String path,
                             List<Param> params, String body, String contentType, String exampleRef) { }

    public ParseResult parse(byte[] data, String sourceUrl) {
        return parse(SafeXml.parse(data), sourceUrl);
    }

    /**
     * True for an Atom {@code feed} or {@code entry} root. A namespace-less one is
     * accepted too, so a single entry copied out of a feed can be pasted.
     */
    static boolean isAtom(Element root) {
        String ns = root.getNamespaceURI();
        String local = root.getLocalName();
        return (ns == null || ATOM_NS.equals(ns)) && ("feed".equals(local) || "entry".equals(local));
    }

    /** Parse an already (safely) parsed document; see {@link XmlSpecs}. */
    ParseResult parse(Document doc, String sourceUrl) {
        Element root = doc.getDocumentElement();
        if (!isAtom(root)) {
            throw new SpecException("This XML document is not an Atom feed.");
        }
        String rootName = root.getLocalName();
        List<Element> entries = "entry".equals(rootName) ? List.of(root) : atomChildren(root, "entry");

        List<String> warnings = new ArrayList<>();
        Set<String> warned = new LinkedHashSet<>();
        Consumer<String> warn = w -> {
            if (warned.add(w)) {
                warnings.add(w);
            }
        };

        List<Operation> ops = new ArrayList<>();
        for (Element entry : entries) {
            if (ops.size() >= MAX_OPERATIONS) {
                warn.accept("Only the first " + MAX_OPERATIONS + " operations were imported.");
                break;
            }
            Operation op = operation(entry, warn);
            if (op != null) {
                ops.add(op);
            }
        }
        if (ops.isEmpty()) {
            throw new SpecException("This Atom feed is not a WCF REST help page (no entry lists a UriTemplate "
                    + "and Method): it holds data, not an API description.");
        }

        // Settle the base: normally every UriTemplate sits under one service address
        // (http://host/Service), which then becomes the base URL and paths stay short.
        Operation first = ops.get(0);
        boolean shared = ops.stream().allMatch(o -> sameService(o, first));
        List<Endpoint> endpoints = new ArrayList<>(ops.size());
        for (Operation o : ops) {
            String prefix = shared ? "" : o.servicePath();
            endpoints.add(new Endpoint(o.method(), prefix + o.path(), o.name(), o.params(), List.of(),
                    o.body(), o.contentType(), o.exampleRef() == null ? null : prefix + o.exampleRef()));
        }

        Set<String> baseUrls = new LinkedHashSet<>();
        String fromSource = sourceBase(sourceUrl, shared, first.servicePath());
        if (fromSource != null) {
            baseUrls.add(fromSource);
        }
        Set<String> feedHosts = new LinkedHashSet<>();
        for (Operation o : ops) {
            if (o.origin() != null) {
                baseUrls.add(shared ? o.origin() + o.servicePath() : o.origin());
                feedHosts.add(authority(o.origin()));
            }
        }
        if (fromSource != null) {
            String sourceHost = authority(fromSource);
            feedHosts.stream().filter(h -> !h.equalsIgnoreCase(sourceHost)).findFirst().ifPresent(h ->
                    warn.accept("The feed's own URLs use " + SafeXml.oneLine(h) + " (the service's view of itself); "
                            + "the base URL defaults to the host you loaded the feed from."));
        } else {
            feedHosts.stream().filter(WcfHelpParser::isLoopback).findFirst().ifPresent(h ->
                    warn.accept("The feed's URLs point at " + SafeXml.oneLine(h) + ", the server's own address: "
                            + "enter the address you reach the service on as the base URL."));
        }
        if (baseUrls.isEmpty()) {
            warn.accept("The feed has no absolute URLs: enter the service's address (the help URL without "
                    + "/help) as the base URL.");
        }

        long documented = endpoints.stream().flatMap(e -> e.parameters().stream())
                .filter(p -> !p.sentByDefault()).count();
        if (documented > 0) {
            warn.accept(documented + " optional parameter(s) were read from operation descriptions (e.g. "
                    + "filters). They are sent only once they have a value: add them under Parameter values "
                    + "or use Fill from Proxy.");
        }
        long withBody = endpoints.stream().filter(Endpoint::hasBody).count();
        long withExample = endpoints.stream().filter(e -> e.requestExampleRef() != null).count();
        if (withBody > 0) {
            warn.accept(withBody + " operation(s) take a request body and start with an empty placeholder."
                    + (withExample > 0 ? " Fetch examples loads the service's own example bodies for "
                    + withExample + " of them through Burp." : ""));
        }

        return new ParseResult(new ApiSpec(ApiSpec.Version.WCF_REST_HELP, title(root, entries),
                new ArrayList<>(baseUrls), endpoints), warnings);
    }

    // ---- One entry -----------------------------------------------------------

    private Operation operation(Element entry, Consumer<String> warn) {
        Element table = helpTable(entry, warn);
        if (table == null) {
            return null;
        }
        Map<String, Element> fields = fields(table);
        String template = text(fields.get("uritemplate"));
        String rawMethod = text(fields.get("method"));
        if (template.isEmpty() || rawMethod.isEmpty()) {
            return null;
        }
        String name = operationName(entry);
        String method = rawMethod.toUpperCase(Locale.ROOT);
        if ("*".equals(method)) {
            warn.accept("Operations that accept any method (*) are sent as POST.");
            method = "POST";
        }
        if (!METHOD.matcher(method).matches()) {
            warn.accept("Skipped operation(s) with an invalid method, e.g. " + SafeXml.oneLine(name) + ".");
            return null;
        }

        // Where the service lives: its help links share its address (.../Service/help/...).
        // For an absolute template only links on the template's own origin count.
        Matcher abs = ORIGIN.matcher(template);
        boolean absolute = abs.matches();
        String serviceOrigin = null;
        String servicePath = "";
        for (String href : hrefs(table)) {
            int help = href.toLowerCase(Locale.ROOT).indexOf("/help/");
            Matcher m = ORIGIN.matcher(href);
            if (help > 0 && m.matches() && (!absolute || m.group(1).equalsIgnoreCase(abs.group(1)))) {
                serviceOrigin = m.group(1);
                servicePath = stripTrailingSlash(href.substring(m.group(1).length(), help));
                break;
            }
        }

        String origin;
        String relative;
        if (absolute) {
            origin = abs.group(1);
            String rest = abs.group(2);
            if (serviceOrigin != null && serviceOrigin.equalsIgnoreCase(origin) && under(rest, servicePath)) {
                relative = rest.substring(servicePath.length());
            } else {
                servicePath = "";
                relative = rest;
            }
        } else {
            origin = serviceOrigin;
            relative = template;
        }
        if (!relative.startsWith("/")) {
            relative = "/" + relative;
        }
        int hash = relative.indexOf('#');
        if (hash >= 0) {
            relative = relative.substring(0, hash);
        }
        int q = relative.indexOf('?');
        String pathPart = q >= 0 ? relative.substring(0, q) : relative;
        String queryPart = q >= 0 ? relative.substring(q + 1) : "";

        List<Param> params = new ArrayList<>();
        Set<String> names = new LinkedHashSet<>();
        String path = pathTemplate(pathPart, params, names);
        if (path == null) {
            warn.accept("Skipped operation(s) with an unsupported UriTemplate variable, e.g. "
                    + SafeXml.oneLine(name) + ".");
            return null;
        }
        if (!queryTemplate(queryPart, params, names)) {
            warn.accept("Skipped operation(s) with an unsupported UriTemplate variable, e.g. "
                    + SafeXml.oneLine(name) + ".");
            return null;
        }
        documentedParams(fields.get("description"), params, names);

        String format = text(fields.get("request format")).toLowerCase(Locale.ROOT);
        String body = null;
        String contentType = null;
        String exampleRef = null;
        if (!format.isEmpty() || BODY_METHODS.contains(method)) {
            boolean json = format.contains("json");
            contentType = json ? "application/json" : "application/xml";
            body = json ? "{}" : "";
            exampleRef = exampleRef(fields.get("request example"), origin, servicePath);
            if (exampleRef == null && fields.containsKey("request example")) {
                warn.accept("Ignored request example links that point outside the service.");
            }
        }
        return new Operation(name, method, origin, servicePath, path, List.copyOf(params), body, contentType,
                exampleRef);
    }

    /** The entry's XHTML table, from {@code type="xhtml"} content or escaped HTML that is well-formed. */
    private static Element helpTable(Element entry, Consumer<String> warn) {
        Element content = atomChild(entry, "content");
        if (content == null) {
            content = atomChild(entry, "summary");
        }
        if (content == null) {
            return null;
        }
        Element container = content;
        if (firstElement(content) == null) {
            String html = content.getTextContent();
            if (html == null || !html.contains("<")) {
                return null;
            }
            try {
                container = SafeXml.parse("<div>" + html + "</div>").getDocumentElement();
            } catch (SpecException e) {
                warn.accept("Skipped entries whose HTML content is not well-formed XML.");
                return null;
            }
        }
        return descendant(container, "table");
    }

    /** Label (lower case, without a trailing colon) to value cell, from the table's own rows only. */
    private static Map<String, Element> fields(Element table) {
        Map<String, Element> fields = new LinkedHashMap<>();
        List<Element> rows = new ArrayList<>();
        for (Element child : elements(table)) {
            String n = child.getLocalName();
            if ("tr".equals(n)) {
                rows.add(child);
            } else if ("tbody".equals(n) || "thead".equals(n)) {
                elements(child).stream().filter(r -> "tr".equals(r.getLocalName())).forEach(rows::add);
            }
        }
        for (Element row : rows) {
            List<Element> cells = elements(row).stream()
                    .filter(c -> "td".equals(c.getLocalName()) || "th".equals(c.getLocalName())).toList();
            if (cells.size() >= 2) {
                String label = text(cells.get(0)).toLowerCase(Locale.ROOT);
                if (label.endsWith(":")) {
                    label = label.substring(0, label.length() - 1).trim();
                }
                fields.putIfAbsent(label, cells.get(1));
            }
        }
        return fields;
    }

    private static String operationName(Element entry) {
        String title = text(atomChild(entry, "title"));
        int colon = title.lastIndexOf(':');
        String name = colon >= 0 ? title.substring(colon + 1).trim() : title;
        if (name.isEmpty()) {
            String id = text(atomChild(entry, "id"));
            name = id.substring(id.lastIndexOf('/') + 1);
        }
        return name.length() > 200 ? name.substring(0, 200) : name;
    }

    // ---- UriTemplate ---------------------------------------------------------

    /** Path with variables normalized to {@code {name}}; null on an unusable variable. */
    /**
     * An endpoint from a WCF UriTemplate relative to the service ({@code Data/{id}?x={X}}),
     * or null when the template is malformed. Used by the .NET 4 help page parser.
     */
    static Endpoint templateEndpoint(String name, String method, String template) {
        String t = template.startsWith("/") ? template : "/" + template;
        int q = t.indexOf('?');
        List<Param> params = new java.util.ArrayList<>();
        Set<String> names = new java.util.HashSet<>();
        String path = pathTemplate(q < 0 ? t : t.substring(0, q), params, names);
        if (path == null || (q >= 0 && !queryTemplate(t.substring(q + 1), params, names))) {
            return null;
        }
        boolean body = BODY_METHODS.contains(method);
        return new Endpoint(method, path, name, params, List.of(), body ? "" : null, body ? "application/xml" : null);
    }

    private static String pathTemplate(String pathPart, List<Param> params, Set<String> names) {
        String path = pathPart;
        String wildcard = null;
        if (path.endsWith("/*") || "*".equals(path)) {
            // An anonymous trailing wildcard matches the rest of the path: keep it as an
            // editable path parameter rather than dropping it.
            path = path.substring(0, path.length() - 1);
            wildcard = "wildcard";
        }
        StringBuilder out = new StringBuilder();
        Matcher m = VARIABLE.matcher(path);
        int last = 0;
        while (m.find()) {
            String[] variable = variable(m.group(1));
            if (variable == null) {
                return null;
            }
            out.append(path, last, m.start()).append('{').append(variable[0]).append('}');
            last = m.end();
            if (names.add(variable[0].toLowerCase(Locale.ROOT))) {
                params.add(new Param(variable[0], Param.Location.PATH, true,
                        variable[1] == null ? DEFAULT_VALUE : variable[1]));
            }
        }
        out.append(path.substring(last));
        if (wildcard != null) {
            String name = wildcard;
            for (int i = 2; names.contains(name.toLowerCase(Locale.ROOT)); i++) {
                name = wildcard + i;
            }
            names.add(name.toLowerCase(Locale.ROOT));
            out.append('{').append(name).append('}');
            params.add(new Param(name, Param.Location.PATH, true, DEFAULT_VALUE));
        }
        return out.length() == 0 ? "/" : out.toString();
    }

    private static boolean queryTemplate(String query, List<Param> params, Set<String> names) {
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = decode(pair.substring(0, eq));
            String value = pair.substring(eq + 1);
            if (!names.add(key.toLowerCase(Locale.ROOT))) {
                continue;
            }
            Matcher m = VARIABLE.matcher(value);
            if (m.matches()) {
                String[] variable = variable(m.group(1));
                if (variable == null) {
                    return false;
                }
                // WCF treats a missing query variable as its default, so it is optional.
                params.add(new Param(key, Param.Location.QUERY, false,
                        variable[1] == null ? DEFAULT_VALUE : variable[1]));
            } else {
                params.add(new Param(key, Param.Location.QUERY, true, decode(value)));
            }
        }
        return true;
    }

    /** {@code name}, {@code *name} or {@code name=default} as {name, default-or-null}. */
    private static String[] variable(String inner) {
        String v = inner.trim();
        if (v.startsWith("*")) {
            v = v.substring(1).trim();
        }
        String defaultValue = null;
        int eq = v.indexOf('=');
        if (eq >= 0) {
            defaultValue = v.substring(eq + 1).trim();
            v = v.substring(0, eq).trim();
        }
        return NAME.matcher(v).matches() ? new String[]{v, defaultValue} : null;
    }

    /** {@code Name=<hint>} items of the description's lists, as documented query parameters. */
    private static void documentedParams(Element description, List<Param> params, Set<String> names) {
        if (description == null) {
            return;
        }
        NodeList all = description.getElementsByTagNameNS("*", "*");
        int added = 0;
        for (int i = 0; i < all.getLength() && added < MAX_DOCUMENTED_PARAMS; i++) {
            Element item = (Element) all.item(i);
            String local = item.getLocalName();
            if (!"li".equals(local) && !"dd".equals(local)) {
                continue;
            }
            Matcher m = DOC_PARAM.matcher(text(item));
            if (m.matches() && names.add(m.group(1).toLowerCase(Locale.ROOT))) {
                params.add(Param.documented(m.group(1), Param.Location.QUERY, hint(m.group(2))));
                added++;
            }
        }
    }

    /** First value of {@code <a|b>} or the first word, e.g. {@code <0|1>} gives {@code 0}. */
    static String hint(String rest) {
        String r = rest.trim();
        String value;
        if (r.startsWith("<")) {
            int end = r.indexOf('>');
            value = end > 1 ? r.substring(1, end).split("[|/;,]", 2)[0].trim() : "";
        } else {
            value = r.isEmpty() ? "" : r.split("[\\s;]", 2)[0];
        }
        return value.length() > MAX_HINT ? value.substring(0, MAX_HINT) : value;
    }

    // ---- Example bodies ------------------------------------------------------

    /** The example link as a path under the service, or null if it points elsewhere. */
    private static String exampleRef(Element cell, String origin, String servicePath) {
        if (cell == null) {
            return null;
        }
        List<String> hrefs = hrefs(cell);
        String href = hrefs.isEmpty() ? text(cell) : hrefs.get(0);
        String ref;
        Matcher m = ORIGIN.matcher(href);
        if (m.matches()) {
            if (origin == null || !origin.equalsIgnoreCase(m.group(1)) || !under(m.group(2), servicePath)) {
                return null;
            }
            ref = m.group(2).substring(servicePath.length());
        } else if (href.startsWith("/")) {
            if (!under(href, servicePath)) {
                return null;
            }
            ref = href.substring(servicePath.length());
        } else {
            ref = "/" + href;
        }
        return SAFE_REF.matcher(ref).matches() && !ref.contains("..") ? ref : null;
    }

    /** URL of an endpoint's example body under the chosen base URL (trusted user input). */
    public static String exampleUrl(String baseUrl, Endpoint endpoint) {
        String ref = endpoint.requestExampleRef();
        if (ref == null) {
            throw new SpecException("This operation has no example link.");
        }
        return stripTrailingSlash(baseUrl.trim()) + RequestBuilder.escapePathChars(ref);
    }

    /**
     * The endpoint with a fetched example as its body. The example comes from the
     * server under test, so it must parse as XML ({@link SafeXml}) or as a JSON
     * object or array ({@link SpecLoader}), and its size is capped.
     */
    public static Endpoint withRequestExample(Endpoint endpoint, byte[] data) {
        if (data == null || data.length == 0) {
            throw new SpecException("The example is empty.");
        }
        if (data.length > MAX_EXAMPLE_BYTES) {
            throw new SpecException("The example is too large.");
        }
        String text = new String(data, StandardCharsets.UTF_8).replace("﻿", "").strip();
        if (SafeXml.looksLikeXml(data)) {
            SafeXml.parse(data);
            return endpoint.withRequestBody(text, "application/xml");
        }
        if (text.startsWith("{") || text.startsWith("[")) {
            JsonNode node = new SpecLoader().load(text);
            if (node != null && node.isContainerNode()) {
                return endpoint.withRequestBody(text, "application/json");
            }
        }
        throw new SpecException("The example is neither XML nor JSON.");
    }

    // ---- Helpers -------------------------------------------------------------

    private static boolean sameService(Operation a, Operation b) {
        String oa = a.origin() == null ? "" : a.origin().toLowerCase(Locale.ROOT);
        String ob = b.origin() == null ? "" : b.origin().toLowerCase(Locale.ROOT);
        return oa.equals(ob) && a.servicePath().equals(b.servicePath());
    }

    /** True when {@code path} is {@code base} or lies below it. */
    private static boolean under(String path, String base) {
        if (base.isEmpty()) {
            return true;
        }
        if (!path.startsWith(base)) {
            return false;
        }
        return path.length() == base.length() || "/?#".indexOf(path.charAt(base.length())) >= 0;
    }

    /**
     * Base URL from the address the feed was loaded from: its URL up to {@code /help}
     * when every path is relative to one service address, else just its origin.
     */
    private static String sourceBase(String sourceUrl, boolean shared, String servicePath) {
        if (sourceUrl == null) {
            return null;
        }
        Matcher m = ORIGIN.matcher(sourceUrl.trim());
        if (!m.matches()) {
            return null;
        }
        String path = m.group(2).split("[?#]", 2)[0];
        if (!shared) {
            return m.group(1);
        }
        int help = path.toLowerCase(Locale.ROOT).indexOf("/help");
        if (help >= 0) {
            return m.group(1) + stripTrailingSlash(path.substring(0, help));
        }
        return m.group(1) + servicePath;
    }

    private static String authority(String url) {
        Matcher m = ORIGIN.matcher(url);
        if (!m.matches()) {
            return url;
        }
        return m.group(1).substring(m.group(1).indexOf("//") + 2);
    }

    private static boolean isLoopback(String authority) {
        String host = authority.toLowerCase(Locale.ROOT);
        int at = host.lastIndexOf('@');
        host = host.substring(at + 1);
        if (host.startsWith("[")) {
            return host.startsWith("[::1]");
        }
        int colon = host.indexOf(':');
        host = colon >= 0 ? host.substring(0, colon) : host;
        return host.equals("localhost") || host.startsWith("127.");
    }

    private static String title(Element root, List<Element> entries) {
        if ("feed".equals(root.getLocalName())) {
            String title = text(atomChild(root, "title"));
            if (!title.isEmpty()) {
                return title;
            }
        }
        for (Element entry : entries) {
            String title = text(atomChild(entry, "title"));
            int colon = title.indexOf(':');
            if (colon > 0) {
                return title.substring(0, colon).trim();
            }
        }
        return "WCF REST service";
    }

    private static String stripTrailingSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    /** Whitespace-normalized, length-capped text of an element ("" for null). */
    private static String text(Element e) {
        if (e == null) {
            return "";
        }
        String t = e.getTextContent();
        t = t == null ? "" : t.replaceAll("\\s+", " ").trim();
        return t.length() > MAX_TEXT ? t.substring(0, MAX_TEXT) : t;
    }

    private static List<String> hrefs(Element scope) {
        List<String> out = new ArrayList<>();
        NodeList links = scope.getElementsByTagNameNS("*", "a");
        for (int i = 0; i < links.getLength(); i++) {
            String href = ((Element) links.item(i)).getAttribute("href").trim();
            if (!href.isEmpty() && href.length() <= MAX_TEXT) {
                out.add(href);
            }
        }
        return out;
    }

    private static List<Element> elements(Element parent) {
        List<Element> out = new ArrayList<>();
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e) {
                out.add(e);
            }
        }
        return out;
    }

    private static Element firstElement(Element parent) {
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e) {
                return e;
            }
        }
        return null;
    }

    private static List<Element> atomChildren(Element parent, String local) {
        return elements(parent).stream()
                .filter(e -> (e.getNamespaceURI() == null || ATOM_NS.equals(e.getNamespaceURI()))
                        && local.equals(e.getLocalName())).toList();
    }

    private static Element atomChild(Element parent, String local) {
        List<Element> found = atomChildren(parent, local);
        return found.isEmpty() ? null : found.get(0);
    }

    private static Element descendant(Element scope, String local) {
        if (local.equals(scope.getLocalName())) {
            return scope;
        }
        NodeList found = scope.getElementsByTagNameNS("*", local);
        return found.getLength() == 0 ? null : (Element) found.item(0);
    }
}
