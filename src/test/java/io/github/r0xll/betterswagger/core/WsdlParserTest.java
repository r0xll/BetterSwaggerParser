package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class WsdlParserTest {

    private final WsdlParser parser = new WsdlParser();
    private final SpecLoader loader = new SpecLoader();

    private ParseResult document() {
        return parser.parse(TestSupport.fixture("soap-document.wsdl"), "https://api.example.com/services/Account.asmx?wsdl");
    }

    private static Endpoint named(ApiSpec spec, String summary) {
        return spec.endpoints().stream().filter(e -> e.summary().equals(summary)).findFirst().orElseThrow();
    }

    private static Param header(Endpoint e, String name) {
        return e.parameters().stream().filter(p -> p.in() == Param.Location.HEADER && p.name().equals(name))
                .findFirst().orElse(null);
    }

    private static ParseResult parse(String xml) {
        return new WsdlParser().parse(xml.getBytes(StandardCharsets.UTF_8), null);
    }

    @Test
    void oneEndpointPerOperationPerSoapPort() {
        ParseResult result = document();
        ApiSpec spec = result.spec();
        assertEquals(ApiSpec.Version.WSDL_1_1, spec.version());
        assertEquals("AccountService", spec.title());
        assertEquals(4, spec.endpoints().size(), "2 operations x 2 SOAP ports; the HTTP port is skipped");
        assertEquals(List.of("https://api.example.com"), spec.baseUrls());
        for (Endpoint e : spec.endpoints()) {
            assertEquals("POST", e.method());
            assertEquals("/services/Account.asmx", e.path());
        }
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("HTTP bindings")));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("not fetched") && w.contains("ext.xsd")));
    }

    @Test
    void soap11UsesSoapActionHeaderAndSoap12UsesContentType() {
        ApiSpec spec = document().spec();
        Endpoint v11 = named(spec, "GetAccount [AccountSoap, SOAP 1.1]");
        assertEquals("text/xml; charset=utf-8", v11.requestContentType());
        assertEquals("\"http://example.com/accounts/GetAccount\"", header(v11, "SOAPAction").exampleValue());
        assertTrue(v11.requestBody().startsWith(
                "<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\""));

        Endpoint v12 = named(spec, "GetAccount [AccountSoap12, SOAP 1.2]");
        assertEquals("application/soap+xml; charset=utf-8; action=\"urn:GetAccount\"", v12.requestContentType());
        assertNull(header(v12, "SOAPAction"));
        assertTrue(v12.requestBody().contains("http://www.w3.org/2003/05/soap-envelope"));

        assertEquals("\"\"", header(named(spec, "Ping [AccountSoap, SOAP 1.1]"), "SOAPAction").exampleValue());
    }

    @Test
    void generatesTheDocumentLiteralEnvelope() {
        Endpoint e = named(document().spec(), "GetAccount [AccountSoap, SOAP 1.1]");
        String body = e.requestBody();
        assertEquals("<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\""
                + " xmlns:ns1=\"http://example.com/accounts\">"
                + "<soapenv:Header><ns1:AuthHeader><ns1:token>string</ns1:token></ns1:AuthHeader></soapenv:Header>"
                + "<soapenv:Body><ns1:GetAccount>"
                + "<ns1:requestId>string</ns1:requestId>"
                + "<ns1:accountId>0</ns1:accountId>"
                + "<ns1:status>ACTIVE&amp;&lt;x&gt;</ns1:status>"
                + "<ns1:address kind=\"string\"><ns1:street>string</ns1:street><ns1:zip>0</ns1:zip></ns1:address>"
                + "<ns1:tree><ns1:value>string</ns1:value><ns1:next/></ns1:tree>"
                + "<ns1:Audit>true</ns1:Audit>"
                + "</ns1:GetAccount></soapenv:Body></soapenv:Envelope>", body);
        assertNotNull(SafeXml.parse(body), "the envelope is well-formed XML");

        assertTrue(named(document().spec(), "Ping [AccountSoap, SOAP 1.1]").requestBody()
                .contains("<soapenv:Body><ns1:Ping/></soapenv:Body>"));
    }

    @Test
    void rpcLiteralWithTypedPartsAndRelativeAddress() {
        ParseResult result = parser.parse(TestSupport.fixture("soap-rpc.wsdl"), "https://calc.example.com/calc?wsdl");
        ApiSpec spec = result.spec();
        assertEquals(List.of("https://calc.example.com"), spec.baseUrls());
        Endpoint add = spec.endpoints().get(0);
        assertEquals("/calc", add.path());
        assertEquals("\"urn:calc#Add\"", header(add, "SOAPAction").exampleValue());
        assertTrue(add.requestBody().contains(
                "<soapenv:Body><ns1:Add><a>0</a><b>0</b></ns1:Add></soapenv:Body>"), add.requestBody());
        assertTrue(add.requestBody().contains("xmlns:ns1=\"urn:calc\""));
    }

    @Test
    void builtRequestCarriesSoapHeaders() {
        Endpoint e = named(document().spec(), "GetAccount [AccountSoap, SOAP 1.1]");
        RequestBuilder.BuiltRequest req = new RequestBuilder().build(e, "https://api.example.com", Map.of());
        assertTrue(req.raw.startsWith("POST /services/Account.asmx HTTP/1.1\r\n"));
        assertTrue(req.raw.contains("SOAPAction: \"http://example.com/accounts/GetAccount\"\r\n"));
        assertTrue(req.raw.contains("Content-Type: text/xml; charset=utf-8\r\n"));
    }

    @Test
    void xxeAndEntityExpansionAreRefused() {
        String xxe = "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
                + "<wsdl:definitions xmlns:wsdl=\"http://schemas.xmlsoap.org/wsdl/\" name=\"&x;\"/>";
        SpecException e = assertThrows(SpecException.class, () -> parse(xxe));
        assertTrue(e.getMessage().contains("DOCTYPE"), e.getMessage());

        String laughs = "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY a \"aaaaaaaaaa\">"
                + "<!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">]>"
                + "<wsdl:definitions xmlns:wsdl=\"http://schemas.xmlsoap.org/wsdl/\" name=\"&c;\"/>";
        assertThrows(SpecException.class, () -> parse(laughs));
    }

    @Test
    void rejectsWsdl2AndOtherXml() {
        SpecException v2 = assertThrows(SpecException.class,
                () -> parse("<description xmlns=\"http://www.w3.org/ns/wsdl\"/>"));
        assertTrue(v2.getMessage().contains("WSDL 2.0"));
        assertThrows(SpecException.class, () -> parse("<html><body>hi</body></html>"));
        assertThrows(SpecException.class, () -> parse("<not-closed>"));
    }

    @Test
    @Timeout(value = 10, unit = TimeUnit.SECONDS)
    void mutuallyRecursiveTypesTerminate() {
        String wsdl = "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\""
                + " xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\""
                + " xmlns:tns=\"urn:r\" targetNamespace=\"urn:r\"><types><xs:schema targetNamespace=\"urn:r\">"
                + "<xs:complexType name=\"A\"><xs:sequence><xs:element name=\"b\" type=\"tns:B\"/></xs:sequence></xs:complexType>"
                + "<xs:complexType name=\"B\"><xs:sequence><xs:element name=\"a\" type=\"tns:A\"/></xs:sequence></xs:complexType>"
                + "<xs:element name=\"Root\" type=\"tns:A\"/></xs:schema></types>"
                + "<message name=\"In\"><part name=\"p\" element=\"tns:Root\"/></message>"
                + "<portType name=\"P\"><operation name=\"Op\"><input message=\"tns:In\"/></operation></portType>"
                + "<binding name=\"Bn\" type=\"tns:P\"><soap:binding style=\"document\"/>"
                + "<operation name=\"Op\"><soap:operation soapAction=\"x\"/><input><soap:body use=\"literal\"/></input></operation></binding>"
                + "<service name=\"S\"><port name=\"Pt\" binding=\"tns:Bn\"><soap:address location=\"http://h.example.com/s\"/></port></service>"
                + "</definitions>";
        Endpoint e = parse(wsdl).spec().endpoints().get(0);
        assertTrue(e.requestBody().contains("<ns1:Root><b><a/></b></ns1:Root>"), e.requestBody());
    }

    @Test
    void soapPortsCollapseInTheOpenApiExportAndTheRestIsCounted() {
        ApiSpec spec = parser.parse(TestSupport.fixture("soap-document.wsdl"), null).spec();
        OpenApiExporter.Export export = new OpenApiExporter().export(spec, "https://api.example.com", spec.endpoints());
        assertEquals(3, export.skippedDuplicates(), "4 operations share one POST path; 1 exported");
        assertEquals(List.of("post"), iterator(loader.load(export.json()).at("/paths/~1services~1Account.asmx")));
    }

    private static List<String> iterator(JsonNode node) {
        List<String> out = new java.util.ArrayList<>();
        node.fieldNames().forEachRemaining(out::add);
        return out;
    }

    private static String wsdl(String schemaBody, String message, String bindingInput) {
        return "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\""
                + " xmlns:soap=\"http://schemas.xmlsoap.org/wsdl/soap/\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\""
                + " xmlns:tns=\"urn:t\" targetNamespace=\"urn:t\"><types>" + schemaBody + "</types>"
                + message
                + "<portType name=\"P\"><operation name=\"Op\"><input message=\"tns:In\"/></operation></portType>"
                + "<binding name=\"Bn\" type=\"tns:P\"><soap:binding style=\"document\"/>"
                + "<operation name=\"Op\"><soap:operation soapAction=\"x\"/><input>" + bindingInput + "</input></operation></binding>"
                + "<service name=\"S\"><port name=\"Pt\" binding=\"tns:Bn\"><soap:address location=\"http://h.example.com/s\"/></port></service>"
                + "</definitions>";
    }

    @Test
    void attributesAreQualifiedWhenTheSchemaSaysSo() {
        String schema = "<xs:schema targetNamespace=\"urn:t\" elementFormDefault=\"qualified\" attributeFormDefault=\"qualified\">"
                + "<xs:import namespace=\"http://www.w3.org/XML/1998/namespace\"/>"
                + "<xs:attribute name=\"version\" type=\"xs:int\"/>"
                + "<xs:element name=\"Req\"><xs:complexType><xs:sequence><xs:element name=\"v\" type=\"xs:string\"/></xs:sequence>"
                + "<xs:attribute name=\"id\" type=\"xs:string\"/>"
                + "<xs:attribute name=\"plain\" type=\"xs:string\" form=\"unqualified\"/>"
                + "<xs:attribute ref=\"tns:version\"/>"
                + "<xs:attribute ref=\"xml:lang\"/>"
                + "</xs:complexType></xs:element></xs:schema>";
        String doc = wsdl(schema, "<message name=\"In\"><part name=\"p\" element=\"tns:Req\"/></message>",
                "<soap:body use=\"literal\"/>");
        String body = parse(doc).spec().endpoints().get(0).requestBody();
        assertTrue(body.contains("<ns1:Req ns1:id=\"string\" plain=\"string\" ns1:version=\"0\" xml:lang=\"string\">"), body);
        assertNotNull(SafeXml.parse(body), "xml:lang must not be bound to a generated prefix");
    }

    @Test
    void soapBodyPartsLimitWhatGoesInTheBody() {
        String schema = "<xs:schema targetNamespace=\"urn:t\" elementFormDefault=\"qualified\">"
                + "<xs:element name=\"Auth\" type=\"xs:string\"/><xs:element name=\"Req\" type=\"xs:string\"/></xs:schema>";
        String message = "<message name=\"In\"><part name=\"auth\" element=\"tns:Auth\"/><part name=\"body\" element=\"tns:Req\"/></message>";
        String input = "<soap:body use=\"literal\" parts=\"body\"/><soap:header message=\"tns:In\" part=\"auth\" use=\"literal\"/>";
        String env = parse(wsdl(schema, message, input)).spec().endpoints().get(0).requestBody();
        assertTrue(env.contains("<soapenv:Header><ns1:Auth>string</ns1:Auth></soapenv:Header>"), env);
        assertTrue(env.contains("<soapenv:Body><ns1:Req>string</ns1:Req></soapenv:Body>"), "only the listed part: " + env);

        String none = parse(wsdl(schema, message, "<soap:body use=\"literal\" parts=\"\"/>")).spec()
                .endpoints().get(0).requestBody();
        assertTrue(none.contains("<soapenv:Body></soapenv:Body>"), "parts=\"\" means an empty body: " + none);
    }
}
