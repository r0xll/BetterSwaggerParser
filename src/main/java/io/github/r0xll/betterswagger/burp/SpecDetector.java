package io.github.r0xll.betterswagger.burp;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Cheap, bounded heuristics for deciding whether an HTTP response is a Swagger /
 * OpenAPI document, a WSDL 1.1 definition, a WCF REST help feed or help page, an
 * ASP.NET AJAX service proxy, an OData {@code $metadata} document or a GraphQL
 * introspection result. Used by both the passive scan check and the context menu
 * so the two agree on what counts as a spec.
 *
 * <p>Both run for many responses (the scan check for every response the scanner
 * sees, the context menu on the Swing thread), so the work is bounded: responses
 * are first filtered by MIME type, URL and size ({@link #worthChecking}), and only
 * the first {@link #SNIFF_BYTES} of a body are ever decoded and searched
 * ({@link #head}, {@link #looksLikeSpec}). Nothing here issues a request.
 */
final class SpecDetector {

    /** Bytes of a body that are decoded and searched. Specs identify themselves near the top. */
    static final int SNIFF_BYTES = 64 * 1024;
    /** Larger bodies are not offered: the importer refuses documents over this size anyway. */
    static final int MAX_BODY_BYTES = 25 * 1024 * 1024;
    /** The version marker must appear this early. */
    private static final int HEAD_CHARS = 4096;

    /** Burp MIME types (stated or inferred) a definition can be served as. */
    private static final Set<String> TEXTUAL = Set.of("JSON", "YAML", "XML", "SCRIPT", "PLAIN_TEXT");
    /** Stated types that say nothing reliable: the inferred type decides. */
    private static final Set<String> UNKNOWN = Set.of("NONE", "UNRECOGNIZED", "AMBIGUOUS", "APPLICATION_UNKNOWN");

    private static final Pattern STRICT_VERSION = Pattern.compile(
            "\"(?:openapi\"\\s*:\\s*\"3|swagger\"\\s*:\\s*\"2)|(?m)^(?:openapi:\\s*['\"]?3|swagger:\\s*['\"]?2)");

    private SpecDetector() { }

    /**
     * True when a response could be an API definition and is worth sniffing:
     * textual MIME type (JSON, YAML, XML, script, plain text; HTML only at a WCF
     * {@code .../help} URL), not empty and not over {@link #MAX_BODY_BYTES}.
     * Images, style sheets, fonts, media and ordinary HTML pages are skipped
     * without touching the body.
     *
     * @param statedMime   {@code MimeType.name()} of the Content-Type header
     * @param inferredMime {@code MimeType.name()} Burp inferred from the body (only read when needed)
     */
    static boolean worthChecking(String statedMime, java.util.function.Supplier<String> inferredMime,
                                 String path, int bodyLength) {
        if (bodyLength <= 0 || bodyLength > MAX_BODY_BYTES) {
            return false;
        }
        String stated = statedMime == null ? "NONE" : statedMime;
        if (TEXTUAL.contains(stated)) {
            return true;
        }
        if ("HTML".equals(stated)) {
            return isHelpPath(path); // .NET 4 WebHttp help page lives at <service>/help
        }
        if (!UNKNOWN.contains(stated)) {
            return false; // images, CSS, fonts, media, RTF, SSE, Flash, AMF
        }
        String inferred = inferredMime == null ? null : inferredMime.get();
        return inferred != null && (TEXTUAL.contains(inferred) || ("HTML".equals(inferred) && isHelpPath(path)));
    }

    private static boolean isHelpPath(String path) {
        if (path == null) {
            return false;
        }
        String p = path.toLowerCase(Locale.ROOT);
        int q = p.indexOf('?');
        if (q >= 0) {
            p = p.substring(0, q);
        }
        return p.endsWith("/help") || p.endsWith("/help/");
    }

    /**
     * The first {@link #SNIFF_BYTES} of the response body as text when the response
     * is worth checking and looks like a definition, else null. Reads at most
     * {@link #SNIFF_BYTES} of the body; never the whole of it.
     */
    static String sniff(burp.api.montoya.http.message.HttpRequestResponse rr) {
        if (rr == null || !rr.hasResponse()) {
            return null;
        }
        var response = rr.response();
        var body = response.body();
        int length = body == null ? 0 : body.length();
        String path = rr.request() == null ? null : rr.request().pathWithoutQuery();
        if (!worthChecking(response.statedMimeType().name(), () -> response.inferredMimeType().name(), path,
                length)) {
            return null;
        }
        String head = head(body.subArray(0, Math.min(length, SNIFF_BYTES)).getBytes());
        return looksLikeSpec(head) ? head : null;
    }

    /** The first {@link #SNIFF_BYTES} of a body (already cut by the caller) as text. */
    static String head(byte[] prefix) {
        int n = Math.min(prefix.length, SNIFF_BYTES);
        return new String(prefix, 0, n, StandardCharsets.UTF_8);
    }

    /**
     * True if the text very likely is one of the API descriptions the tab imports
     * (request collections such as HAR or Postman are files, not responses, and are
     * not detected). Only the first {@link #SNIFF_BYTES} characters are searched.
     */
    static boolean looksLikeSpec(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        String sniff = text.length() > SNIFF_BYTES ? text.substring(0, SNIFF_BYTES) : text;
        String head = sniff.length() > HEAD_CHARS ? sniff.substring(0, HEAD_CHARS) : sniff;
        boolean strictVersion = STRICT_VERSION.matcher(head).find()
                && (head.contains("\"info\"") || head.contains("info:"));
        boolean hasVersion =
                head.contains("\"swagger\"") || head.contains("swagger:")
                || head.contains("\"openapi\"") || head.contains("openapi:");
        boolean hasPaths = sniff.contains("\"paths\"") || sniff.contains("paths:");
        boolean wsdl = head.contains("http://schemas.xmlsoap.org/wsdl/") && head.contains("definitions");
        // WCF REST help feed: an Atom feed whose entries are tables of UriTemplate / Method.
        boolean wcfHelp = head.contains("http://www.w3.org/2005/Atom")
                && sniff.contains(">UriTemplate<") && sniff.contains(">Method<");
        // .NET 4 WebHttp help page: "Operations at <url>" and links to help/operations/Name.
        boolean wcfHelpPage = head.contains("Operations at ") && sniff.contains("help/operations/");
        // ASP.NET AJAX proxy (Service.svc/js, /jsdebug, .asmx/js).
        boolean ajaxProxy = sniff.contains("this._get_path()") && sniff.contains("Sys.Net.WebServiceProxy");
        boolean odata = head.contains("Edmx") && (head.contains("http://docs.oasis-open.org/odata/ns/edm")
                || head.contains("http://schemas.microsoft.com/ado/"));
        boolean graphql = head.contains("\"__schema\"") && sniff.contains("\"queryType\"");
        return strictVersion || (hasVersion && hasPaths) || wsdl || wcfHelp || wcfHelpPage || ajaxProxy
                || odata || graphql;
    }
}
