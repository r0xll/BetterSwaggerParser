package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Picks the parser for a loaded document from its content. The order matters:
 * text formats that are not XML-safe (a WCF 4 help page carries an XHTML
 * DOCTYPE, which {@link SafeXml} refuses) and scripts are checked first, then
 * XML, then JSON/YAML shapes from the most specific marker to plain OpenAPI.
 */
public final class DocumentRouter {

    /** What a document turned out to be. */
    public enum Kind { SPEC, POSTMAN_COLLECTION, POSTMAN_ENVIRONMENT }

    /**
     * @param result the parsed requests; null for a Postman environment
     * @param root     the parsed JSON for Postman collections and environments
     *                 (kept to re-parse with another environment), else null
     * @param document the bytes to save with the project: the input, or the
     *                 bundled document when external $refs were fetched
     */
    public record Routed(Kind kind, ParseResult result, JsonNode root, byte[] document) { }

    private static final ObjectMapper JSON = new ObjectMapper();

    private DocumentRouter() { }

    public static Routed route(byte[] data, String sourceUrl, Map<String, String> postmanEnvironment) {
        return route(data, sourceUrl, postmanEnvironment, null);
    }

    /**
     * @param refFetcher when not null, external {@code $ref}s of an OpenAPI/Swagger
     *                   document on the source's own origin are fetched with it and
     *                   bundled (see {@link RefBundler})
     */
    public static Routed route(byte[] data, String sourceUrl, Map<String, String> postmanEnvironment,
                               RefBundler.Fetcher refFetcher) {
        if (data == null || data.length == 0) {
            throw new SpecException("The document is empty.");
        }
        if (data.length > SpecLoader.MAX_INPUT_BYTES) {
            throw new SpecException("Document too large (" + data.length
                    + " bytes, limit " + SpecLoader.MAX_INPUT_BYTES + ").");
        }
        char first = firstChar(data);
        if (first != '{' && first != '[') {
            String text = new String(data, StandardCharsets.UTF_8);
            if (WcfAjaxParser.looksLike(text)) {
                return spec(WcfAjaxParser.parse(text, sourceUrl), data);
            }
            if (first == '<' && WcfHelpPageParser.looksLike(text)) {
                return spec(WcfHelpPageParser.parse(text, sourceUrl), data);
            }
            if (first == '<') {
                return spec(XmlSpecs.parse(data, sourceUrl), data);
            }
        }
        JsonNode root = new SpecLoader().load(data);
        if (PostmanParser.isEnvironment(root)) {
            return new Routed(Kind.POSTMAN_ENVIRONMENT, null, root, data);
        }
        if (PostmanParser.isCollection(root)) {
            return new Routed(Kind.POSTMAN_COLLECTION, new PostmanParser().parse(root, postmanEnvironment), root,
                    data);
        }
        if (RequestCollections.isHar(root)) {
            return spec(RequestCollections.parseHar(root), data);
        }
        if (RequestCollections.isInsomnia(root)) {
            return spec(RequestCollections.parseInsomnia(root), data);
        }
        if (GraphQlParser.isIntrospection(root)) {
            return spec(GraphQlParser.parse(root, sourceUrl), data);
        }
        if (RequestCollections.isBruno(root)) {
            return spec(RequestCollections.parseBruno(root), data);
        }
        RefBundler.Result bundled = RefBundler.bundle(root, sourceUrl, refFetcher);
        ParseResult parsed = new SpecParser().parse(bundled.root(), sourceUrl);
        if (bundled.warnings().isEmpty()) {
            return spec(parsed, data);
        }
        List<String> warnings = new ArrayList<>(bundled.warnings());
        warnings.addAll(parsed.warnings());
        byte[] document = data;
        if (bundled.fetched() > 0) {
            try {
                document = JSON.writeValueAsBytes(bundled.root()); // saved bundled: reloads offline
            } catch (JsonProcessingException e) {
                throw new SpecException("Could not serialize the bundled document.");
            }
        }
        return spec(new ParseResult(parsed.spec(), warnings), document);
    }

    private static Routed spec(ParseResult result, byte[] document) {
        return new Routed(Kind.SPEC, result, null, document);
    }

    /** First non-whitespace character, skipping a UTF-8 BOM; NUL when there is none. */
    static char firstChar(byte[] data) {
        int i = data.length >= 3 && (data[0] & 0xFF) == 0xEF && (data[1] & 0xFF) == 0xBB
                && (data[2] & 0xFF) == 0xBF ? 3 : 0;
        for (; i < data.length; i++) {
            char c = (char) (data[i] & 0xFF);
            if (!Character.isWhitespace(c)) {
                return c;
            }
        }
        return '\0';
    }
}
