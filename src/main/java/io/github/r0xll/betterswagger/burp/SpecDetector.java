package io.github.r0xll.betterswagger.burp;

/**
 * Cheap, allocation-light heuristics for deciding whether a blob of text is a
 * Swagger / OpenAPI document, a WSDL 1.1 definition or a WCF REST help feed. Used
 * by both the passive scan check and the context menu so the two agree on what
 * counts as a spec. Operates purely on a string already in memory &mdash; it never
 * issues a request.
 */
final class SpecDetector {

    private SpecDetector() { }

    /**
     * True if the text very likely is a Swagger 2.0 / OpenAPI 3.x document, a WSDL
     * 1.1 definition or a WCF REST help feed.
     */
    static boolean looksLikeSpec(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        // Only scan a bounded prefix; specs declare their version near the top.
        String head = text.length() > 4096 ? text.substring(0, 4096) : text;
        boolean hasVersion =
                head.contains("\"swagger\"") || head.contains("swagger:")
                || head.contains("\"openapi\"") || head.contains("openapi:");
        boolean hasPaths =
                head.contains("\"paths\"") || head.contains("paths:")
                || text.contains("\"paths\"") || text.contains("\npaths:");
        boolean wsdl = head.contains("http://schemas.xmlsoap.org/wsdl/") && head.contains("definitions");
        // WCF REST help feed: an Atom feed whose entries are tables of UriTemplate / Method.
        boolean wcfHelp = head.contains("http://www.w3.org/2005/Atom")
                && text.contains(">UriTemplate<") && text.contains(">Method<");
        return (hasVersion && hasPaths) || wsdl || wcfHelp;
    }
}
