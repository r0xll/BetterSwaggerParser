package io.github.r0xll.betterswagger.core;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Parses a WSDL 1.1 document into the same {@link ApiSpec} model the OpenAPI and
 * Postman parsers produce: one endpoint per SOAP operation per port, sent as a
 * POST to the port's {@code soap:address} with the right SOAPAction (SOAP 1.1)
 * or content-type action (SOAP 1.2) and a sample envelope generated from the
 * WSDL's inline XML Schemas. Document and RPC styles are supported; SOAP header
 * parts declared in the binding are included in the envelope header.
 *
 * <p>The WSDL is untrusted (BApp rule 1): it is parsed with {@link SafeXml}
 * (DOCTYPEs refused, so no XXE or entity expansion), and {@code wsdl:import} and
 * schema imports/includes are never fetched, only reported.
 */
public final class WsdlParser {

    static final String WSDL_NS = "http://schemas.xmlsoap.org/wsdl/";
    static final String WSDL2_NS = "http://www.w3.org/ns/wsdl";
    static final String SOAP11_NS = "http://schemas.xmlsoap.org/wsdl/soap/";
    static final String SOAP12_NS = "http://schemas.xmlsoap.org/wsdl/soap12/";
    static final String SOAP11_ENV = "http://schemas.xmlsoap.org/soap/envelope/";
    static final String SOAP12_ENV = "http://www.w3.org/2003/05/soap-envelope";

    /** True when the content starts like an XML document; such input is routed here. */
    public static boolean looksLikeXml(byte[] data) {
        return SafeXml.looksLikeXml(data);
    }

    public ParseResult parse(byte[] data, String sourceUrl) {
        return parse(SafeXml.parse(data), sourceUrl);
    }

    /** Parse an already (safely) parsed document; see {@link XmlSpecs}. */
    ParseResult parse(Document doc, String sourceUrl) {
        Element root = doc.getDocumentElement();
        if (WSDL2_NS.equals(root.getNamespaceURI())) {
            throw new SpecException("WSDL 2.0 is not supported; use the service's WSDL 1.1 definition.");
        }
        if (!WSDL_NS.equals(root.getNamespaceURI()) || !"definitions".equals(root.getLocalName())) {
            throw new SpecException("This XML document is not a WSDL 1.1 definition.");
        }

        List<String> warnings = new ArrayList<>();
        Set<String> warned = new LinkedHashSet<>();
        java.util.function.Consumer<String> warn = w -> {
            if (warned.add(w)) {
                warnings.add(w);
            }
        };

        XsdSamples schemas = new XsdSamples(warn);
        Map<String, Element> messages = new HashMap<>();
        Map<String, Element> portTypes = new HashMap<>();
        Map<String, Element> bindings = new HashMap<>();
        List<Element> services = new ArrayList<>();
        for (Element child : XsdSamples.children(root)) {
            if (!WSDL_NS.equals(child.getNamespaceURI())) {
                continue;
            }
            switch (child.getLocalName()) {
                case "import" -> warn.accept("WSDL imports are not fetched: "
                        + SafeXml.oneLine(child.getAttribute("location")));
                case "types" -> {
                    for (Element schema : XsdSamples.children(child)) {
                        if (XsdSamples.XSD_NS.equals(schema.getNamespaceURI())
                                && "schema".equals(schema.getLocalName())) {
                            schemas.addSchema(schema);
                        }
                    }
                }
                case "message" -> messages.put(child.getAttribute("name"), child);
                case "portType" -> portTypes.put(child.getAttribute("name"), child);
                case "binding" -> bindings.put(child.getAttribute("name"), child);
                case "service" -> services.add(child);
                default -> { }
            }
        }

        List<Endpoint> endpoints = new ArrayList<>();
        Map<String, Integer> origins = new LinkedHashMap<>();
        for (Element service : services) {
            for (Element port : wsdlChildren(service, "port")) {
                Element binding = bindings.get(XsdSamples.localPart(port.getAttribute("binding")));
                Element soap11 = first(port, SOAP11_NS, "address");
                Element soap12 = first(port, SOAP12_NS, "address");
                Element address = soap11 != null ? soap11 : soap12;
                if (binding == null || address == null) {
                    warn.accept("Skipped port(s) without a SOAP binding and address (e.g. HTTP bindings).");
                    continue;
                }
                boolean v12 = soap11 == null;
                String soapNs = v12 ? SOAP12_NS : SOAP11_NS;
                Location location = location(address.getAttribute("location"), sourceUrl);
                if (location == null) {
                    warn.accept("Skipped port(s) whose soap:address is not an http(s) URL.");
                    continue;
                }
                if (location.origin != null) {
                    origins.merge(location.origin, 1, Integer::sum);
                }
                Element portType = portTypes.get(XsdSamples.localPart(binding.getAttribute("type")));
                Element soapBinding = first(binding, soapNs, "binding");
                String defaultStyle = soapBinding == null || soapBinding.getAttribute("style").isEmpty()
                        ? "document" : soapBinding.getAttribute("style");

                for (Element op : wsdlChildren(binding, "operation")) {
                    String opName = op.getAttribute("name");
                    Element soapOp = first(op, soapNs, "operation");
                    String action = soapOp == null ? "" : soapOp.getAttribute("soapAction");
                    String style = soapOp == null || soapOp.getAttribute("style").isEmpty()
                            ? defaultStyle : soapOp.getAttribute("style");
                    Element bindingInput = firstWsdl(op, "input");
                    Element soapBody = bindingInput == null ? null : first(bindingInput, soapNs, "body");
                    Element abstractOp = portType == null ? null : findOperation(portType, opName);
                    Element inputRef = abstractOp == null ? null : firstWsdl(abstractOp, "input");
                    Element message = inputRef == null ? null
                            : messages.get(XsdSamples.localPart(inputRef.getAttribute("message")));
                    if (message == null) {
                        warn.accept("Some operations have no input message; they get an empty body.");
                    }
                    if (soapBody != null && "encoded".equals(soapBody.getAttribute("use"))) {
                        warn.accept("SOAP-encoded (rpc/encoded) operations are generated without xsi:type "
                                + "annotations; add them in Repeater if the service needs them.");
                    }

                    String envelope = envelope(schemas, v12, "rpc".equals(style), opName, soapBody, message,
                            bindingInput, soapNs, messages);
                    List<Param> params = new ArrayList<>(location.query);
                    String cleanAction = action.replaceAll("[\"\\r\\n]", "");
                    String contentType;
                    if (v12) {
                        contentType = "application/soap+xml; charset=utf-8"
                                + (cleanAction.isEmpty() ? "" : "; action=\"" + cleanAction + "\"");
                    } else {
                        contentType = "text/xml; charset=utf-8";
                        params.add(new Param("SOAPAction", Param.Location.HEADER, false, "\"" + cleanAction + "\""));
                    }
                    String summary = opName + " [" + port.getAttribute("name") + ", SOAP " + (v12 ? "1.2" : "1.1") + "]";
                    endpoints.add(new Endpoint("POST", location.path, summary, params, List.of(),
                            envelope, contentType));
                }
            }
        }
        if (endpoints.isEmpty()) {
            warn.accept("No SOAP operations were found.");
        }

        List<String> baseUrls = new ArrayList<>(origins.keySet());
        baseUrls.sort((a, b) -> Integer.compare(origins.get(b), origins.get(a)));
        String title = root.getAttribute("name").isEmpty() ? serviceName(services) : root.getAttribute("name");
        return new ParseResult(new ApiSpec(ApiSpec.Version.WSDL_1_1, title, baseUrls, endpoints), warnings);
    }

    private static String envelope(XsdSamples schemas, boolean v12, boolean rpc, String opName,
                                   Element soapBody, Element message, Element bindingInput, String soapNs,
                                   Map<String, Element> messages) {
        XsdSamples.Writer header = schemas.new Writer();
        if (bindingInput != null) {
            for (Element h : children(bindingInput, soapNs, "header")) {
                Element headerMessage = messages.get(XsdSamples.localPart(h.getAttribute("message")));
                Element part = headerMessage == null ? null : part(headerMessage, h.getAttribute("part"));
                if (part != null) {
                    writePart(header, part, 0);
                }
            }
        }

        XsdSamples.Writer body = schemas.new Writer();
        body.prefixes.putAll(header.prefixes); // share prefixes across header and body
        List<Element> parts = message == null ? new ArrayList<>() : new ArrayList<>(wsdlChildren(message, "part"));
        if (soapBody != null && soapBody.hasAttribute("parts")) {
            // soap:body parts="..." lists the only parts that go in the body (others may be headers).
            Set<String> bodyParts = Set.of(soapBody.getAttribute("parts").trim().split("\\s+"));
            parts.removeIf(p -> !bodyParts.contains(p.getAttribute("name")));
        }
        if (rpc) {
            String ns = soapBody == null ? "" : soapBody.getAttribute("namespace");
            if (XsdSamples.validName(opName)) {
                String wrapper = ns.isEmpty() ? opName : body.prefixFor(ns) + ":" + opName;
                body.out.append('<').append(wrapper).append('>');
                for (Element part : parts) {
                    if (part.hasAttribute("element")) {
                        body.globalElement(part.getAttribute("element"), part, 1);
                    } else {
                        body.typedElement(part.getAttribute("name"), null, part.getAttribute("type"), part, 1);
                    }
                }
                body.out.append("</").append(wrapper).append('>');
            }
        } else {
            for (Element part : parts) {
                writePart(body, part, 0);
            }
        }

        String env = v12 ? SOAP12_ENV : SOAP11_ENV;
        StringBuilder sb = new StringBuilder();
        sb.append("<soapenv:Envelope xmlns:soapenv=\"").append(env).append('"');
        Map<String, String> all = new LinkedHashMap<>(header.prefixes);
        all.putAll(body.prefixes);
        all.forEach((ns, prefix) -> sb.append(" xmlns:").append(prefix).append("=\"")
                .append(XsdSamples.escape(ns)).append('"'));
        sb.append('>');
        sb.append(header.out.length() == 0 ? "<soapenv:Header/>"
                : "<soapenv:Header>" + header.out + "</soapenv:Header>");
        sb.append("<soapenv:Body>").append(body.out).append("</soapenv:Body></soapenv:Envelope>");
        return sb.toString();
    }

    private static void writePart(XsdSamples.Writer writer, Element part, int depth) {
        if (part.hasAttribute("element")) {
            writer.globalElement(part.getAttribute("element"), part, depth);
        } else if (part.hasAttribute("type")) {
            writer.typedElement(part.getAttribute("name"), null, part.getAttribute("type"), part, depth);
        }
    }

    // ---- address ---------------------------------------------------------------

    private static final class Location {
        String origin;
        String path;
        final List<Param> query = new ArrayList<>();
    }

    private static Location location(String raw, String sourceUrl) {
        String url = raw == null ? "" : raw.trim();
        if (!url.contains("://") && sourceUrl != null && !sourceUrl.isBlank()) {
            try {
                url = URI.create(sourceUrl.trim()).resolve(url).toString();
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        int schemeEnd = url.indexOf("://");
        if (schemeEnd < 0) {
            return null;
        }
        String scheme = url.substring(0, schemeEnd).toLowerCase(java.util.Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return null;
        }
        int hash = url.indexOf('#');
        if (hash >= 0) {
            url = url.substring(0, hash);
        }
        int slash = url.indexOf('/', schemeEnd + 3);
        String host = slash < 0 ? url.substring(schemeEnd + 3) : url.substring(schemeEnd + 3, slash);
        if (host.isEmpty()) {
            return null;
        }
        Location loc = new Location();
        loc.origin = scheme + "://" + host;
        String pathAndQuery = slash < 0 ? "/" : url.substring(slash);
        int q = pathAndQuery.indexOf('?');
        loc.path = q >= 0 ? pathAndQuery.substring(0, q) : pathAndQuery;
        if (q >= 0) {
            for (String pair : pathAndQuery.substring(q + 1).split("&")) {
                int eq = pair.indexOf('=');
                String key = decode(eq < 0 ? pair : pair.substring(0, eq));
                if (!key.isEmpty()) {
                    loc.query.add(new Param(key, Param.Location.QUERY, false, decode(eq < 0 ? "" : pair.substring(eq + 1))));
                }
            }
        }
        return loc;
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    // ---- DOM helpers -----------------------------------------------------------

    private static List<Element> wsdlChildren(Element parent, String localName) {
        return children(parent, WSDL_NS, localName);
    }

    private static Element firstWsdl(Element parent, String localName) {
        return first(parent, WSDL_NS, localName);
    }

    private static List<Element> children(Element parent, String ns, String localName) {
        List<Element> out = new ArrayList<>();
        for (Element c : XsdSamples.children(parent)) {
            if (ns.equals(c.getNamespaceURI()) && localName.equals(c.getLocalName())) {
                out.add(c);
            }
        }
        return out;
    }

    private static Element first(Element parent, String ns, String localName) {
        List<Element> found = children(parent, ns, localName);
        return found.isEmpty() ? null : found.get(0);
    }

    private static Element findOperation(Element portType, String name) {
        for (Element op : wsdlChildren(portType, "operation")) {
            if (name.equals(op.getAttribute("name"))) {
                return op;
            }
        }
        return null;
    }

    private static Element part(Element message, String name) {
        for (Element p : wsdlChildren(message, "part")) {
            if (name.equals(p.getAttribute("name"))) {
                return p;
            }
        }
        return null;
    }

    private static String serviceName(List<Element> services) {
        return services.isEmpty() ? "SOAP service" : services.get(0).getAttribute("name");
    }
}
