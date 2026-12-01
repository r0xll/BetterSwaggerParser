package io.github.r0xll.betterswagger.core;

import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.xml.sax.ErrorHandler;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringWriter;

/**
 * Parses and serializes untrusted XML (WSDL files, XML request bodies) with every
 * XML-specific attack surface closed (BApp rule 1): DOCTYPE declarations are
 * refused outright, which rules out XXE and entity-expansion ("billion laughs")
 * attacks; external entities, external DTDs, external schemas and XInclude are
 * disabled; input size is capped; and parser errors are thrown, never printed.
 */
final class SafeXml {

    private static final ErrorHandler THROWING = new ErrorHandler() {
        @Override public void warning(SAXParseException e) { }
        @Override public void error(SAXParseException e) throws SAXException { throw e; }
        @Override public void fatalError(SAXParseException e) throws SAXException { throw e; }
    };

    private SafeXml() { }

    static Document parse(byte[] data) {
        if (data == null || data.length == 0) {
            throw new SpecException("XML document is empty.");
        }
        if (data.length > SpecLoader.MAX_INPUT_BYTES) {
            throw new SpecException("XML document is too large (" + data.length + " bytes, limit "
                    + SpecLoader.MAX_INPUT_BYTES + ").");
        }
        try {
            DocumentBuilder builder = factory().newDocumentBuilder();
            builder.setErrorHandler(THROWING);
            builder.setEntityResolver((publicId, systemId) -> {
                throw new SAXException("External entities are not allowed.");
            });
            return builder.parse(new InputSource(new ByteArrayInputStream(data)));
        } catch (SAXException | IOException e) {
            String message = e.getMessage() == null ? "" : e.getMessage();
            if (message.contains("DOCTYPE")) {
                throw new SpecException("XML documents with a DOCTYPE are refused (XXE protection).");
            }
            throw new SpecException("Could not parse XML: " + oneLine(message));
        } catch (ParserConfigurationException e) {
            throw new SpecException("XML parser could not be configured securely: " + e.getMessage(), e);
        }
    }

    static Document parse(String xml) {
        return parse(xml == null ? new byte[0] : xml.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /** Serialize a node without an XML declaration. */
    static String serialize(Node node) {
        try {
            TransformerFactory tf = TransformerFactory.newInstance();
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
            Transformer t = tf.newTransformer();
            t.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
            StringWriter out = new StringWriter();
            t.transform(new DOMSource(node), new StreamResult(out));
            return out.toString();
        } catch (TransformerException e) {
            throw new SpecException("Could not serialize XML: " + e.getMessage(), e);
        }
    }

    private static DocumentBuilderFactory factory() throws ParserConfigurationException {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setFeature("http://xml.org/sax/features/external-general-entities", false);
        f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        f.setXIncludeAware(false);
        f.setExpandEntityReferences(false);
        return f;
    }

    /** True when the first non-whitespace character (after an optional BOM) is '<'. */
    static boolean looksLikeXml(byte[] data) {
        if (data == null) {
            return false;
        }
        int i = 0;
        if (data.length >= 3 && (data[0] & 0xFF) == 0xEF && (data[1] & 0xFF) == 0xBB && (data[2] & 0xFF) == 0xBF) {
            i = 3;
        }
        for (; i < data.length; i++) {
            char c = (char) (data[i] & 0xFF);
            if (!Character.isWhitespace(c)) {
                return c == '<';
            }
        }
        return false;
    }

    static String oneLine(String s) {
        String flat = s.replaceAll("[\\r\\n\\t]", " ");
        return flat.length() > 200 ? flat.substring(0, 200) + "..." : flat;
    }
}
