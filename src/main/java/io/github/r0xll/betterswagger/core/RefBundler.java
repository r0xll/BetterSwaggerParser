package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Opt-in bundling of external {@code $ref}s ({@code schemas.yaml#/Pet},
 * {@code ../common/errors.json}) for a document fetched from a URL. Only
 * documents on the same origin (scheme, host and port) as the source are
 * fetched, so a hostile document cannot make Burp contact other hosts; every
 * fetch goes through the caller's {@link Fetcher} (Burp networking).
 *
 * <p>Fetched documents are placed under {@code /x-bundled/<n>} in the root and
 * every reference to them is rewritten to an internal pointer, so
 * {@link RefResolver} needs no network and the bundled document can be saved
 * with the project and parsed again offline.
 */
public final class RefBundler {

    /** Fetches a document body; throws (or returns null) when it is not available. */
    @FunctionalInterface
    public interface Fetcher {
        byte[] fetch(String url) throws Exception;
    }

    public record Result(JsonNode root, List<String> warnings, int fetched) { }

    static final String KEY = "x-bundled";
    static final int MAX_DOCUMENTS = 50;
    static final long MAX_TOTAL_BYTES = SpecLoader.MAX_INPUT_BYTES;
    private static final int MAX_DEPTH = SpecLoader.MAX_NESTING_DEPTH + 8;

    private RefBundler() { }

    public static Result bundle(JsonNode root, String sourceUrl, Fetcher fetcher) {
        List<String> warnings = new ArrayList<>();
        if (!(root instanceof ObjectNode obj) || sourceUrl == null || fetcher == null || !hasExternalRef(root)) {
            return new Result(root, warnings, 0);
        }
        URI base = documentUri(sourceUrl);
        if (base == null || !isHttp(base)) {
            return new Result(root, warnings, 0);
        }
        obj.remove(KEY); // never trust pointers into a section the document supplied itself
        Map<String, String> prefixes = new HashMap<>();
        prefixes.put(base.toString(), "");
        Set<String> failed = new LinkedHashSet<>();
        Set<String> otherOrigins = new LinkedHashSet<>();
        ObjectNode bundled = JsonNodeFactory.instance.objectNode();
        long[] total = {0};
        boolean[] capped = {false};
        Deque<Object[]> queue = new ArrayDeque<>();
        queue.add(new Object[]{base, obj});
        while (!queue.isEmpty()) {
            Object[] next = queue.poll();
            URI docUri = (URI) next[0];
            String prefix = prefixes.get(docUri.toString());
            for (ObjectNode holder : refHolders((JsonNode) next[1])) {
                String ref = holder.get("$ref").asText();
                if (ref.startsWith("#")) {
                    if (!prefix.isEmpty()) {
                        holder.put("$ref", "#" + prefix + ref.substring(1));
                    }
                    continue;
                }
                URI target;
                try {
                    target = docUri.resolve(new URI(ref));
                } catch (URISyntaxException | IllegalArgumentException e) {
                    failed.add(ref);
                    continue;
                }
                URI targetDoc = documentUri(target.toString());
                String fragment = target.getFragment() == null ? "" : target.getFragment();
                if (targetDoc == null || !sameOrigin(base, targetDoc)) {
                    otherOrigins.add(target.getScheme() == null ? ref : target.getScheme() + "://"
                            + (target.getRawAuthority() == null ? "" : target.getRawAuthority()));
                    continue;
                }
                if (!fragment.isEmpty() && !fragment.startsWith("/")) {
                    failed.add(ref); // plain-name anchors ($anchor) are not supported
                    continue;
                }
                String key = targetDoc.toString();
                String targetPrefix = prefixes.get(key);
                if (targetPrefix == null && !failed.contains(key)) {
                    if (prefixes.size() > MAX_DOCUMENTS) {
                        capped[0] = true;
                        continue;
                    }
                    JsonNode doc = fetch(fetcher, key, total, warnings);
                    if (doc == null) {
                        failed.add(key);
                        continue;
                    }
                    targetPrefix = "/" + KEY + "/" + bundled.size();
                    bundled.set(String.valueOf(bundled.size()), doc);
                    prefixes.put(key, targetPrefix);
                    queue.add(new Object[]{targetDoc, doc});
                }
                if (targetPrefix != null) {
                    holder.put("$ref", "#" + targetPrefix + fragment);
                }
            }
        }
        if (!bundled.isEmpty()) {
            obj.set(KEY, bundled);
            warnings.add("Bundled " + bundled.size() + " external document(s) referenced by $ref from "
                    + base.getScheme() + "://" + base.getRawAuthority() + ".");
        }
        if (!otherOrigins.isEmpty()) {
            warnings.add("External $refs to other origins were not fetched: "
                    + String.join(", ", otherOrigins.stream().limit(5).map(RefBundler::clip).toList())
                    + (otherOrigins.size() > 5 ? ", ..." : "") + ".");
        }
        if (!failed.isEmpty()) {
            warnings.add(failed.size() + " external $ref target(s) could not be fetched or used, e.g. "
                    + clip(failed.iterator().next()) + ".");
        }
        if (capped[0]) {
            warnings.add("Only the first " + MAX_DOCUMENTS + " external documents were fetched.");
        }
        return new Result(obj, warnings, bundled.size());
    }

    private static JsonNode fetch(Fetcher fetcher, String url, long[] total, List<String> warnings) {
        try {
            byte[] body = fetcher.fetch(url);
            if (body == null) {
                return null;
            }
            if (total[0] + body.length > MAX_TOTAL_BYTES) {
                warnings.add("External $ref documents exceed " + MAX_TOTAL_BYTES + " bytes in total; "
                        + "the rest were not fetched.");
                return null;
            }
            total[0] += body.length;
            return new SpecLoader().load(body);
        } catch (Exception e) {
            return null;
        }
    }

    /** Objects that carry a textual {@code $ref}, collected iteratively with a depth bound. */
    private static List<ObjectNode> refHolders(JsonNode doc) {
        List<ObjectNode> out = new ArrayList<>();
        Deque<Object[]> stack = new ArrayDeque<>();
        stack.push(new Object[]{doc, 0});
        while (!stack.isEmpty()) {
            Object[] top = stack.pop();
            JsonNode n = (JsonNode) top[0];
            int depth = (Integer) top[1];
            if (depth > MAX_DEPTH) {
                continue;
            }
            if (n instanceof ObjectNode o && o.path("$ref").isTextual()) {
                out.add(o);
            }
            if (n.isContainerNode()) {
                for (JsonNode child : n) {
                    stack.push(new Object[]{child, depth + 1});
                }
            }
        }
        return out;
    }

    static boolean hasExternalRef(JsonNode root) {
        for (ObjectNode o : refHolders(root)) {
            if (!o.get("$ref").asText().startsWith("#")) {
                return true;
            }
        }
        return false;
    }

    /** The URL without its fragment, or null when it does not parse. */
    private static URI documentUri(String url) {
        try {
            URI u = new URI(url);
            return new URI(u.getScheme(), u.getRawSchemeSpecificPart() == null ? null : u.getSchemeSpecificPart(),
                    null).normalize();
        } catch (URISyntaxException | IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isHttp(URI u) {
        return u.getScheme() != null && u.getHost() != null
                && (u.getScheme().equalsIgnoreCase("http") || u.getScheme().equalsIgnoreCase("https"));
    }

    static boolean sameOrigin(URI a, URI b) {
        return isHttp(a) && isHttp(b) && a.getScheme().equalsIgnoreCase(b.getScheme())
                && a.getHost().equalsIgnoreCase(b.getHost()) && port(a) == port(b) && b.getRawUserInfo() == null;
    }

    private static int port(URI u) {
        return u.getPort() >= 0 ? u.getPort() : u.getScheme().toLowerCase(Locale.ROOT).equals("https") ? 443 : 80;
    }

    private static String clip(String s) {
        String clean = s.replaceAll("[\\p{Cntrl}]", "");
        return clean.length() > 120 ? clean.substring(0, 120) + "..." : clean;
    }
}
