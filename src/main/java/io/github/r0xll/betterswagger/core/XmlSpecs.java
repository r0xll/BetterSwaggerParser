package io.github.r0xll.betterswagger.core;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Entry point for XML API descriptions: parses the document once with
 * {@link SafeXml} (DOCTYPEs refused, nothing external resolved) and hands it to
 * the parser its root element calls for: a WSDL 1.1 definition, a WCF REST
 * help feed (Atom, or a single entry copied out of one), or an OData
 * {@code $metadata} (EDMX) document.
 */
public final class XmlSpecs {

    private XmlSpecs() { }

    /** True when the content starts like an XML document; such input is routed here. */
    public static boolean looksLikeXml(byte[] data) {
        return SafeXml.looksLikeXml(data);
    }

    public static ParseResult parse(byte[] data, String sourceUrl) {
        Document doc = SafeXml.parse(data);
        Element root = doc.getDocumentElement();
        if (WcfHelpParser.isAtom(root)) {
            return new WcfHelpParser().parse(doc, sourceUrl);
        }
        if (ODataParser.isEdmx(root)) {
            return ODataParser.parse(doc, sourceUrl);
        }
        return new WsdlParser().parse(doc, sourceUrl);
    }
}
