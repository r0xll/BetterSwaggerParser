package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * ASP.NET AJAX script proxies: what a WCF {@code enableWebScript} service serves
 * at {@code Service.svc/js} or {@code /jsdebug} (and an ASMX script service at
 * {@code Service.asmx/js}). Each method calls
 * {@code this._invoke(this._get_path(), 'Name', useGet, {a:a, b:b}, ...)}; that is
 * all that is read. The script is untrusted text and is never evaluated: bounded
 * regular expressions pick out the service path, operation names, GET/POST and
 * parameter names.
 */
public final class WcfAjaxParser {

    static final int MAX_BYTES = 5 * 1024 * 1024;
    static final int MAX_OPERATIONS = 5000;
    private static final Pattern INVOKE = Pattern.compile(
            "_invoke\\(\\s*this\\._get_path\\(\\)\\s*,\\s*['\"]([A-Za-z0-9_]{1,128})['\"]\\s*,\\s*(true|false)\\s*,"
                    + "\\s*\\{([^{}]{0,4096})}");
    private static final Pattern SET_PATH = Pattern.compile(
            "set_path\\(\\s*['\"]([^'\"\\s]{1,1024})['\"]\\s*\\)");
    private static final Pattern NAMESPACE = Pattern.compile(
            "Type\\.registerNamespace\\(\\s*['\"]([A-Za-z0-9_.]{1,256})['\"]");
    private static final Pattern CLASS_NAME = Pattern.compile(
            "registerClass\\(\\s*['\"]([A-Za-z0-9_.]{1,256})['\"]");
    private static final Pattern KEY = Pattern.compile("([A-Za-z_$][A-Za-z0-9_$]{0,127})\\s*:");

    private WcfAjaxParser() { }

    /** True for an ASP.NET AJAX service proxy script. */
    public static boolean looksLike(String text) {
        return text != null && text.length() <= MAX_BYTES && text.contains("_invoke(")
                && text.contains("_get_path()") && INVOKE.matcher(text).find();
    }

    public static ParseResult parse(String script, String sourceUrl) {
        if (script.length() > MAX_BYTES) {
            throw new SpecException("Script is too large.");
        }
        List<String> warnings = new ArrayList<>();
        Matcher path = SET_PATH.matcher(script);
        String servicePath = path.find() ? path.group(1) : null;
        String origin = null;
        if (sourceUrl != null) {
            Matcher o = Pattern.compile("(?i)^(https?://[^/?#\\s]+)(/[^?#]*)?").matcher(sourceUrl);
            if (o.find()) {
                origin = o.group(1);
                if (servicePath == null && o.group(2) != null) {
                    servicePath = o.group(2).replaceAll("(?i)/js(debug)?/?$", ""); // Service.svc/jsdebug
                }
            }
        }
        if (servicePath == null) {
            servicePath = "";
            warnings.add("The script does not name the service path: enter the service URL (e.g. "
                    + "https://host/Service.svc) as the base URL.");
        } else if (servicePath.matches("(?i)https?://.*")) {
            Matcher o = Pattern.compile("(?i)^(https?://[^/?#\\s]+)(/[^?#]*)?").matcher(servicePath);
            if (o.find()) {
                origin = o.group(1);
                servicePath = o.group(2) == null ? "" : o.group(2);
            }
        }
        servicePath = servicePath.endsWith("/") ? servicePath.substring(0, servicePath.length() - 1) : servicePath;

        List<Endpoint> endpoints = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        Matcher m = INVOKE.matcher(script);
        while (m.find() && endpoints.size() < MAX_OPERATIONS) {
            String name = m.group(1);
            boolean get = Boolean.parseBoolean(m.group(2));
            List<String> args = new ArrayList<>();
            Matcher k = KEY.matcher(m.group(3));
            while (k.find() && args.size() < 100) {
                args.add(k.group(1));
            }
            if (!seen.add(name)) {
                continue;
            }
            String opPath = "/" + name;
            if (get) {
                // GET: each argument is a JSON-encoded query parameter.
                List<Param> params = new ArrayList<>();
                for (String a : args) {
                    params.add(new Param(a, Param.Location.QUERY, false, "\"string\""));
                }
                endpoints.add(new Endpoint("GET", opPath, name, params, List.of(), null, null));
            } else {
                ObjectNode body = JsonNodeFactory.instance.objectNode();
                args.forEach(a -> body.put(a, "string"));
                endpoints.add(new Endpoint("POST", opPath, name, List.of(), List.of(), body.toString(),
                        "application/json; charset=utf-8"));
            }
        }
        if (endpoints.isEmpty()) {
            throw new SpecException("No service methods found in the script proxy.");
        }
        warnings.add("Argument types are not in the proxy: values are placeholder strings; set real ones as "
                + "parameter / body values.");
        Matcher ns = CLASS_NAME.matcher(script);
        Matcher nsFallback = NAMESPACE.matcher(script);
        String title = ns.find() ? ns.group(1) : nsFallback.find() ? nsFallback.group(1) : "ASP.NET AJAX service";
        List<String> baseUrls = origin == null ? List.of() : List.of(origin + servicePath);
        return new ParseResult(new ApiSpec(ApiSpec.Version.WCF_AJAX, title, baseUrls, endpoints), warnings);
    }
}
