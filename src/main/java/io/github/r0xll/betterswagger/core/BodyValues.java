package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.w3c.dom.Attr;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;

import java.math.BigDecimal;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;

/**
 * Applies parameter values to request-body fields by name: JSON object keys, and
 * XML elements and attributes matched by local name (so {@code accountId=1337}
 * fills {@code <ns1:accountId>} in a SOAP envelope). Only leaf values are
 * replaced. JSON keeps the original value's type where the new value fits it.
 * A body that does not parse, or that no value matches, is returned unchanged,
 * formatting included. XML is parsed with {@link SafeXml}.
 */
final class BodyValues {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final JsonNodeFactory NF = JsonNodeFactory.instance;
    private static final String XMLNS_NS = "http://www.w3.org/2000/xmlns/";
    private static final String XSI_NS = "http://www.w3.org/2001/XMLSchema-instance";

    private BodyValues() { }

    static String apply(String body, String contentType, Map<String, String> values) {
        if (body == null || body.isEmpty() || values.isEmpty() || contentType == null) {
            return body;
        }
        String ct = contentType.toLowerCase(Locale.ROOT);
        try {
            if (ct.contains("json")) {
                return json(body, values);
            }
            if (ct.contains("xml")) {
                return xml(body, values);
            }
        } catch (SpecException | JsonProcessingException e) {
            return body; // not parseable as declared: leave it as is
        }
        return body;
    }

    private static String json(String body, Map<String, String> values) throws JsonProcessingException {
        JsonNode root = new SpecLoader().load(body);
        if (root == null || !(root.isObject() || root.isArray())) {
            return body;
        }
        return replaceJson(root, values) ? MAPPER.writeValueAsString(root) : body;
    }

    private static boolean replaceJson(JsonNode node, Map<String, String> values) {
        boolean changed = false;
        if (node instanceof ObjectNode obj) {
            Iterator<Map.Entry<String, JsonNode>> fields = obj.fields();
            while (fields.hasNext()) {
                Map.Entry<String, JsonNode> e = fields.next();
                JsonNode child = e.getValue();
                if (values.containsKey(e.getKey()) && (child.isValueNode() || child.isNull())) {
                    e.setValue(typed(child, values.get(e.getKey())));
                    changed = true;
                } else if (child.isContainerNode()) {
                    changed |= replaceJson(child, values);
                }
            }
        } else if (node instanceof ArrayNode array) {
            for (JsonNode child : array) {
                changed |= replaceJson(child, values);
            }
        }
        return changed;
    }

    /** The new value as the original's JSON type when it fits, otherwise as a string. */
    private static JsonNode typed(JsonNode original, String value) {
        if (original.isNumber()) {
            try {
                BigDecimal number = new BigDecimal(value);
                return original.isIntegralNumber() && number.scale() <= 0
                        ? NF.numberNode(number.toBigIntegerExact()) : NF.numberNode(number);
            } catch (NumberFormatException | ArithmeticException e) {
                return NF.textNode(value);
            }
        }
        if (original.isBoolean() && ("true".equals(value) || "false".equals(value))) {
            return NF.booleanNode(Boolean.parseBoolean(value));
        }
        return NF.textNode(value);
    }

    private static String xml(String body, Map<String, String> values) {
        Document doc = SafeXml.parse(body);
        boolean changed = replaceXml(doc.getDocumentElement(), values);
        return changed ? SafeXml.serialize(doc) : body;
    }

    private static boolean replaceXml(Element element, Map<String, String> values) {
        boolean changed = false;
        NamedNodeMap attrs = element.getAttributes();
        for (int i = 0; i < attrs.getLength(); i++) {
            Attr attr = (Attr) attrs.item(i);
            String ns = attr.getNamespaceURI();
            if (XMLNS_NS.equals(ns) || XSI_NS.equals(ns)) {
                continue;
            }
            String name = attr.getLocalName() != null ? attr.getLocalName() : attr.getName();
            if (values.containsKey(name)) {
                attr.setValue(values.get(name));
                changed = true;
            }
        }
        java.util.List<Element> children = XsdSamples.children(element);
        if (children.isEmpty()) {
            String name = element.getLocalName() != null ? element.getLocalName() : element.getTagName();
            if (values.containsKey(name)) {
                element.setTextContent(values.get(name));
                return true;
            }
            return changed;
        }
        for (Element child : children) {
            changed |= replaceXml(child, values);
        }
        return changed;
    }
}
