package io.github.r0xll.betterswagger.core;

import org.w3c.dom.Element;
import org.w3c.dom.Node;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Generates sample XML instances from the inline XML Schemas of a WSDL, for the
 * SOAP envelopes the parser builds.
 *
 * <p>Handles global and local elements ({@code ref}, {@code type}, inline types),
 * {@code elementFormDefault} / {@code form}, sequence / all / choice (first
 * branch), groups, complex-content extension and restriction, simple content,
 * attributes (qualified per {@code form} / {@code attributeFormDefault}, and
 * always for references to global attributes) and attribute groups, and
 * simple-type restrictions (first
 * enumeration), lists and unions. Every element is emitted once, optional ones
 * included, so all fields are visible.
 *
 * <p>The schema is untrusted (BApp rule 1): schemas are never fetched (imports and
 * includes are reported by the caller), recursive types are cut off, depth and
 * element count are capped, names that are not valid XML names are dropped so
 * they cannot inject markup, and all values are escaped.
 */
final class XsdSamples {

    static final String XSD_NS = "http://www.w3.org/2001/XMLSchema";
    /** The namespace bound to the reserved "xml" prefix; it must never get another prefix. */
    private static final String XML_NS = "http://www.w3.org/XML/1998/namespace";
    private static final Pattern NCNAME = Pattern.compile("[A-Za-z_][A-Za-z0-9._-]{0,199}");
    private static final int MAX_DEPTH = 12;
    private static final int MAX_ELEMENTS = 2_000;

    private record QN(String ns, String local) { }

    /** A schema component with the context needed to write it. */
    private record Def(Element el, String tns, boolean qualified) { }

    private final Map<QN, Def> elements = new HashMap<>();
    private final Map<QN, Def> complexTypes = new HashMap<>();
    private final Map<QN, Def> simpleTypes = new HashMap<>();
    private final Map<QN, Def> groups = new HashMap<>();
    private final Map<QN, Def> attributeGroups = new HashMap<>();
    private final Map<QN, Def> globalAttributes = new HashMap<>();
    private final Consumer<String> warn;

    XsdSamples(Consumer<String> warn) {
        this.warn = warn;
    }

    void addSchema(Element schema) {
        String tns = schema.getAttribute("targetNamespace");
        boolean qualified = "qualified".equals(schema.getAttribute("elementFormDefault"));
        for (Element child : children(schema)) {
            if (!XSD_NS.equals(child.getNamespaceURI())) {
                continue;
            }
            String name = child.getAttribute("name");
            Def def = new Def(child, tns, qualified);
            switch (child.getLocalName()) {
                case "element" -> elements.put(new QN(tns, name), def);
                case "complexType" -> complexTypes.put(new QN(tns, name), def);
                case "simpleType" -> simpleTypes.put(new QN(tns, name), def);
                case "group" -> groups.put(new QN(tns, name), def);
                case "attributeGroup" -> attributeGroups.put(new QN(tns, name), def);
                case "attribute" -> globalAttributes.put(new QN(tns, name), def);
                case "import", "include", "redefine" -> {
                    String location = child.getAttribute("schemaLocation");
                    if (!location.isEmpty()) {
                        warn.accept("Schema " + child.getLocalName() + "s are not fetched: "
                                + SafeXml.oneLine(location));
                    }
                }
                default -> { }
            }
        }
    }

    /** Writes sample XML; collects the namespaces used so the envelope can declare them. */
    final class Writer {
        StringBuilder out = new StringBuilder();
        final Map<String, String> prefixes = new LinkedHashMap<>();
        private final Set<Element> active = new HashSet<>();
        private int budget = MAX_ELEMENTS;

        String prefixFor(String ns) {
            return prefixes.computeIfAbsent(ns, n -> "ns" + (prefixes.size() + 1));
        }

        /** A global element, by QName text (e.g. "tns:GetUser") resolved against {@code context}. */
        void globalElement(String qnameText, Element context, int depth) {
            QN qn = resolve(qnameText, context);
            Def def = qn == null ? null : elements.get(qn);
            if (def == null) {
                warnMissing("element", qnameText);
                String local = localPart(qnameText);
                if (validName(local)) {
                    leaf(local, qn == null || qn.ns().isEmpty() ? null : qn.ns(), "", "string");
                }
                return;
            }
            elementDecl(def.el(), def.tns(), def.qualified(), true, depth);
        }

        /** An element of the given name whose content is the named type (RPC parts, typed parts). */
        void typedElement(String name, String ns, String typeQName, Element context, int depth) {
            if (!validName(name)) {
                return;
            }
            writeTyped(name, ns, typeQName, context, depth);
        }

        private void elementDecl(Element decl, String tns, boolean qualified, boolean global, int depth) {
            if (decl.hasAttribute("ref")) {
                globalElement(decl.getAttribute("ref"), decl, depth);
                return;
            }
            String name = decl.getAttribute("name");
            if (!validName(name) || !take()) {
                return;
            }
            String form = decl.getAttribute("form");
            boolean isQualified = global || "qualified".equals(form) || (form.isEmpty() && qualified);
            String ns = isQualified && !tns.isEmpty() ? tns : null;
            if (depth > MAX_DEPTH) {
                empty(name, ns, "");
                return;
            }
            if (decl.hasAttribute("type")) {
                writeTyped(name, ns, decl.getAttribute("type"), decl, depth);
                return;
            }
            Element inlineComplex = child(decl, "complexType");
            if (inlineComplex != null) {
                complex(name, ns, new Def(inlineComplex, tns, qualified), depth);
                return;
            }
            Element inlineSimple = child(decl, "simpleType");
            if (inlineSimple != null) {
                leaf(name, ns, "", simpleValue(new Def(inlineSimple, tns, qualified), depth));
                return;
            }
            empty(name, ns, ""); // anyType
        }

        private void writeTyped(String name, String ns, String typeQName, Element context, int depth) {
            QN type = resolve(typeQName, context);
            if (type != null && XSD_NS.equals(type.ns())) {
                if ("anyType".equals(type.local())) {
                    empty(name, ns, "");
                } else {
                    leaf(name, ns, "", builtin(type.local()));
                }
                return;
            }
            Def complexDef = type == null ? null : complexTypes.get(type);
            if (complexDef != null) {
                complex(name, ns, complexDef, depth);
                return;
            }
            Def simpleDef = type == null ? null : simpleTypes.get(type);
            if (simpleDef != null) {
                leaf(name, ns, "", simpleValue(simpleDef, depth));
                return;
            }
            warnMissing("type", typeQName);
            leaf(name, ns, "", "string");
        }

        private void complex(String name, String ns, Def type, int depth) {
            if (!active.add(type.el())) {
                empty(name, ns, ""); // recursive type: stop here
                return;
            }
            try {
                StringBuilder attrs = new StringBuilder();
                StringBuilder outer = out;
                out = new StringBuilder(); // children are written here first, then wrapped
                String text;
                String inner;
                try {
                    text = content(type, attrs, depth);
                } finally {
                    inner = out.toString();
                    out = outer;
                }
                String qname = qualified(name, ns);
                out.append('<').append(qname).append(attrs);
                if (inner.isEmpty() && (text == null || text.isEmpty())) {
                    out.append("/>");
                } else {
                    out.append('>').append(text == null ? "" : escape(text)).append(inner)
                       .append("</").append(qname).append('>');
                }
            } finally {
                active.remove(type.el());
            }
        }

        /** Writes child elements of a complex type to {@code out}; returns simple-content text, if any. */
        private String content(Def type, StringBuilder attrs, int depth) {
            String text = null;
            for (Element c : children(type.el())) {
                if (!XSD_NS.equals(c.getNamespaceURI())) {
                    continue;
                }
                switch (c.getLocalName()) {
                    case "sequence", "all", "choice", "group" -> particle(c, type, depth);
                    case "attribute", "attributeGroup" -> attributes(c, type, attrs, depth);
                    case "complexContent" -> {
                        Element derivation = firstOf(c, "extension", "restriction");
                        if (derivation != null) {
                            if ("extension".equals(derivation.getLocalName())) {
                                Def base = complexBase(derivation);
                                if (base != null && active.add(base.el())) {
                                    try {
                                        content(base, attrs, depth);
                                    } finally {
                                        active.remove(base.el());
                                    }
                                }
                            }
                            content(new Def(derivation, type.tns(), type.qualified()), attrs, depth);
                        }
                    }
                    case "simpleContent" -> {
                        Element derivation = firstOf(c, "extension", "restriction");
                        if (derivation != null) {
                            text = simpleFromBase(derivation, depth);
                            for (Element a : children(derivation)) {
                                if (XSD_NS.equals(a.getNamespaceURI())
                                        && ("attribute".equals(a.getLocalName())
                                            || "attributeGroup".equals(a.getLocalName()))) {
                                    attributes(a, type, attrs, depth);
                                }
                            }
                        }
                    }
                    default -> { }
                }
            }
            return text;
        }

        private void particle(Element p, Def ctx, int depth) {
            switch (p.getLocalName()) {
                case "element" -> elementDecl(p, ctx.tns(), ctx.qualified(), false, depth + 1);
                case "sequence", "all" -> {
                    for (Element c : children(p)) {
                        if (XSD_NS.equals(c.getNamespaceURI())) {
                            particle(c, ctx, depth);
                        }
                    }
                }
                case "choice" -> {
                    for (Element c : children(p)) {
                        if (XSD_NS.equals(c.getNamespaceURI()) && !"annotation".equals(c.getLocalName())) {
                            particle(c, ctx, depth); // first branch only
                            return;
                        }
                    }
                }
                case "group" -> {
                    if (p.hasAttribute("ref")) {
                        QN qn = resolve(p.getAttribute("ref"), p);
                        Def g = qn == null ? null : groups.get(qn);
                        if (g != null && active.add(g.el())) {
                            try {
                                for (Element c : children(g.el())) {
                                    if (XSD_NS.equals(c.getNamespaceURI())) {
                                        particle(c, g, depth);
                                    }
                                }
                            } finally {
                                active.remove(g.el());
                            }
                        }
                    } else {
                        for (Element c : children(p)) {
                            if (XSD_NS.equals(c.getNamespaceURI())) {
                                particle(c, ctx, depth);
                            }
                        }
                    }
                }
                default -> { } // any, annotation
            }
        }

        private void attributes(Element a, Def ctx, StringBuilder attrs, int depth) {
            if ("attributeGroup".equals(a.getLocalName())) {
                QN qn = a.hasAttribute("ref") ? resolve(a.getAttribute("ref"), a) : null;
                Def g = qn == null ? null : attributeGroups.get(qn);
                if (g != null && active.add(g.el())) {
                    try {
                        for (Element c : children(g.el())) {
                            if (XSD_NS.equals(c.getNamespaceURI())) {
                                attributes(c, g, attrs, depth);
                            }
                        }
                    } finally {
                        active.remove(g.el());
                    }
                }
                return;
            }
            if (!"attribute".equals(a.getLocalName()) || "prohibited".equals(a.getAttribute("use"))) {
                return;
            }
            String name;
            String ns;
            Element decl = a; // where the type, fixed and default values come from
            if (a.hasAttribute("ref")) {
                // A reference to a global attribute: always qualified by that attribute's namespace.
                QN ref = resolve(a.getAttribute("ref"), a);
                if (ref == null) {
                    return;
                }
                name = ref.local();
                ns = ref.ns().isEmpty() ? null : ref.ns();
                Def global = globalAttributes.get(ref);
                if (global != null) {
                    decl = global.el();
                }
            } else {
                // A local attribute: qualified per its form, else the schema's attributeFormDefault.
                name = a.getAttribute("name");
                Element schema = owningSchema(a);
                String tns = schema == null ? "" : schema.getAttribute("targetNamespace");
                String form = a.getAttribute("form");
                boolean qualifiedAttr = "qualified".equals(form) || (form.isEmpty() && schema != null
                        && "qualified".equals(schema.getAttribute("attributeFormDefault")));
                ns = qualifiedAttr && !tns.isEmpty() ? tns : null;
            }
            if (!validName(name)) {
                return;
            }
            String value;
            if (a.hasAttribute("fixed") || decl.hasAttribute("fixed")) {
                value = a.hasAttribute("fixed") ? a.getAttribute("fixed") : decl.getAttribute("fixed");
            } else if (a.hasAttribute("default") || decl.hasAttribute("default")) {
                value = a.hasAttribute("default") ? a.getAttribute("default") : decl.getAttribute("default");
            } else if (decl.hasAttribute("type")) {
                value = simpleOfType(decl.getAttribute("type"), decl, depth);
            } else {
                Element inline = child(decl, "simpleType");
                value = inline != null ? simpleValue(new Def(inline, ctx.tns(), ctx.qualified()), depth) : "string";
            }
            String qname = ns == null ? name : XML_NS.equals(ns) ? "xml:" + name : prefixFor(ns) + ":" + name;
            attrs.append(' ').append(qname).append("=\"").append(escape(value)).append('"');
        }

        private Def complexBase(Element derivation) {
            QN base = resolve(derivation.getAttribute("base"), derivation);
            return base == null ? null : complexTypes.get(base);
        }

        private String simpleFromBase(Element derivation, int depth) {
            Element enumeration = child(derivation, "enumeration");
            if (enumeration != null) {
                return enumeration.getAttribute("value");
            }
            return simpleOfType(derivation.getAttribute("base"), derivation, depth);
        }

        private String simpleOfType(String typeQName, Element context, int depth) {
            QN type = resolve(typeQName, context);
            if (type == null) {
                return "string";
            }
            if (XSD_NS.equals(type.ns())) {
                return builtin(type.local());
            }
            Def def = simpleTypes.get(type);
            return def == null ? "string" : simpleValue(def, depth);
        }

        private String simpleValue(Def simpleType, int depth) {
            if (depth > MAX_DEPTH || !active.add(simpleType.el())) {
                return "string";
            }
            try {
                Element restriction = child(simpleType.el(), "restriction");
                if (restriction != null) {
                    Element enumeration = child(restriction, "enumeration");
                    if (enumeration != null) {
                        return enumeration.getAttribute("value");
                    }
                    if (restriction.hasAttribute("base")) {
                        return simpleOfType(restriction.getAttribute("base"), restriction, depth + 1);
                    }
                    Element inner = child(restriction, "simpleType");
                    return inner == null ? "string" : simpleValue(new Def(inner, simpleType.tns(), simpleType.qualified()), depth + 1);
                }
                Element list = child(simpleType.el(), "list");
                if (list != null) {
                    return list.hasAttribute("itemType") ? simpleOfType(list.getAttribute("itemType"), list, depth + 1) : "string";
                }
                Element union = child(simpleType.el(), "union");
                if (union != null && !union.getAttribute("memberTypes").isBlank()) {
                    return simpleOfType(union.getAttribute("memberTypes").trim().split("\\s+")[0], union, depth + 1);
                }
                return "string";
            } finally {
                active.remove(simpleType.el());
            }
        }

        private void leaf(String name, String ns, String attrs, String value) {
            String qname = qualified(name, ns);
            out.append('<').append(qname).append(attrs).append('>').append(escape(value))
               .append("</").append(qname).append('>');
        }

        private void empty(String name, String ns, String attrs) {
            out.append('<').append(qualified(name, ns)).append(attrs).append("/>");
        }

        private String qualified(String name, String ns) {
            if (ns == null || ns.isEmpty()) {
                return name;
            }
            return XML_NS.equals(ns) ? "xml:" + name : prefixFor(ns) + ":" + name;
        }

        private boolean take() {
            if (budget-- > 0) {
                return true;
            }
            warnOnce("The sample envelope was truncated at " + MAX_ELEMENTS + " elements.");
            return false;
        }
    }

    // ---- helpers -------------------------------------------------------------

    private final Set<String> warned = new HashSet<>();

    private void warnOnce(String message) {
        if (warned.add(message)) {
            warn.accept(message);
        }
    }

    private void warnMissing(String kind, String qname) {
        warnOnce("Schema " + kind + " not found (left as a string): " + SafeXml.oneLine(qname));
    }

    private static QN resolve(String qnameText, Element context) {
        if (qnameText == null || qnameText.isBlank()) {
            return null;
        }
        String text = qnameText.trim();
        int colon = text.indexOf(':');
        String prefix = colon > 0 ? text.substring(0, colon) : null;
        String local = colon > 0 ? text.substring(colon + 1) : text;
        // The "xml" prefix is bound by the XML spec itself; DOM lookups do not return it.
        String ns = "xml".equals(prefix) ? XML_NS : context.lookupNamespaceURI(prefix);
        return new QN(ns == null ? "" : ns, local);
    }

    static String localPart(String qname) {
        int colon = qname.indexOf(':');
        return colon >= 0 ? qname.substring(colon + 1) : qname;
    }

    static boolean validName(String name) {
        return name != null && NCNAME.matcher(name).matches();
    }

    static String escape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&apos;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String builtin(String local) {
        return switch (local) {
            case "int", "integer", "long", "short", "byte", "nonNegativeInteger", "unsignedInt",
                 "unsignedLong", "unsignedShort", "unsignedByte", "nonPositiveInteger" -> "0";
            case "positiveInteger" -> "1";
            case "negativeInteger" -> "-1";
            case "decimal", "float", "double" -> "0.0";
            case "boolean" -> "true";
            case "dateTime" -> "2020-01-01T00:00:00Z";
            case "date" -> "2020-01-01";
            case "time" -> "00:00:00";
            case "duration" -> "P1D";
            case "base64Binary" -> "ZXhhbXBsZQ==";
            case "hexBinary" -> "00";
            case "anyURI" -> "https://example.com";
            default -> "string";
        };
    }

    static List<Element> children(Element parent) {
        List<Element> out = new ArrayList<>();
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n instanceof Element e) {
                out.add(e);
            }
        }
        return out;
    }

    private static Element child(Element parent, String localName) {
        for (Element c : children(parent)) {
            if (XSD_NS.equals(c.getNamespaceURI()) && localName.equals(c.getLocalName())) {
                return c;
            }
        }
        return null;
    }

    /** The xs:schema element a declaration belongs to, or null. */
    private static Element owningSchema(Element e) {
        for (Node n = e.getParentNode(); n != null; n = n.getParentNode()) {
            if (n instanceof Element el && XSD_NS.equals(el.getNamespaceURI()) && "schema".equals(el.getLocalName())) {
                return el;
            }
        }
        return null;
    }

    private static Element firstOf(Element parent, String a, String b) {
        for (Element c : children(parent)) {
            if (XSD_NS.equals(c.getNamespaceURI()) && (a.equals(c.getLocalName()) || b.equals(c.getLocalName()))) {
                return c;
            }
        }
        return null;
    }
}
