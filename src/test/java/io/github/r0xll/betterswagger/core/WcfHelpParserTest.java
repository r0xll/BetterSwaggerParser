package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class WcfHelpParserTest {

    private static final String SOURCE = "https://orders.example.com/OrderService/help";

    private static ParseResult feed(String sourceUrl) {
        return XmlSpecs.parse(TestSupport.fixture("wcf-help-feed.xml"), sourceUrl);
    }

    private static Endpoint named(ApiSpec spec, String name) {
        return spec.endpoints().stream().filter(e -> e.summary().equals(name)).findFirst().orElseThrow();
    }

    private static Param param(Endpoint e, String name) {
        return e.parameters().stream().filter(p -> p.name().equals(name)).findFirst().orElse(null);
    }

    private static String requestLine(Endpoint e, String baseUrl) {
        String raw = new RequestBuilder().build(e, baseUrl, Map.of()).raw;
        return raw.substring(0, raw.indexOf("\r\n"));
    }

    private static ParseResult parse(String xml) {
        return XmlSpecs.parse(xml.getBytes(StandardCharsets.UTF_8), null);
    }

    @Test
    void oneEndpointPerOperationEntry() {
        ApiSpec spec = feed(null).spec();
        assertEquals(ApiSpec.Version.WCF_REST_HELP, spec.version());
        assertEquals("Service help page for OrderService", spec.title());
        assertEquals(List.of("GetOrderCount", "CreateOrder", "SearchOrders", "GetFile", "UpdateOrder", "DeleteOrder"),
                spec.endpoints().stream().map(Endpoint::summary).toList(), "entries without a help table are skipped");
        assertEquals(List.of("http://localhost:8080/OrderService"), spec.baseUrls());
    }

    @Test
    void loopbackHostIsFlaggedWithoutSource() {
        assertTrue(feed(null).warnings().stream().anyMatch(w -> w.contains("localhost:8080")
                && w.contains("server's own address")), feed(null).warnings().toString());
    }

    @Test
    void sourceAddressBecomesTheFirstBaseUrl() {
        ParseResult result = feed(SOURCE);
        assertEquals(List.of("https://orders.example.com/OrderService", "http://localhost:8080/OrderService"),
                result.spec().baseUrls());
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("service's view of itself")));
    }

    @Test
    void pathVariablesBecomePathParameters() {
        Endpoint count = named(feed(null).spec(), "GetOrderCount");
        assertEquals("GET", count.method());
        assertEquals("/Orders/{Region}/Count", count.path());
        Param region = param(count, "Region");
        assertEquals(Param.Location.PATH, region.in());
        assertTrue(region.required());
        assertFalse(count.hasBody());
        assertEquals("GET /OrderService/Orders/1/Count HTTP/1.1",
                requestLine(count, "https://orders.example.com/OrderService"));
    }

    @Test
    void descriptionFiltersAreDocumentedButNotSent() {
        Endpoint count = named(feed(null).spec(), "GetOrderCount");
        Map<String, String> hints = new java.util.LinkedHashMap<>();
        count.parameters().stream().filter(p -> !p.sentByDefault()).forEach(p -> hints.put(p.name(), p.exampleValue()));
        assertEquals(Map.of("ParentOnly", "0", "Statistics", "1", "Customer", "", "Direction", "Inbound",
                "Expire", "2013-12-31T14:01:00", "OrderNumber", "xxx", "Status", "100"), hints);
        assertNull(param(count, "Filters"), "list items without name=value are prose");
        assertNull(param(count, "Orders"), "the nested permission table is not read as fields");
        count.parameters().stream().filter(p -> !p.sentByDefault())
                .forEach(p -> assertEquals(Param.Location.QUERY, p.in()));

        // Sent only once the user gives a value.
        Endpoint filtered = count.withParamValues(Map.of("Status", "200", "Region", "EU"));
        assertEquals("GET /OrderService/Orders/EU/Count?Status=200 HTTP/1.1",
                requestLine(filtered, "https://orders.example.com/OrderService"));
        Endpoint emptyValue = count.withParamValues(Map.of("Customer", ""));
        assertTrue(requestLine(emptyValue, "https://h/OrderService").contains("?Customer= "),
                "an explicit empty value is sent");
    }

    @Test
    void sampleOutputLinesAreNotParameters() {
        Endpoint count = named(feed(null).spec(), "GetOrderCount");
        assertEquals(1 + 7, count.parameters().size(), count.parameters().stream().map(Param::name).toList().toString());
    }

    @Test
    void queryTemplateVariablesAndLiterals() {
        Endpoint search = named(feed(null).spec(), "SearchOrders");
        assertEquals("/Orders", search.path());
        assertFalse(param(search, "customer").required());
        assertTrue(param(search, "format").required());
        assertEquals("2", param(search, "page").exampleValue(), "template default value");
        assertEquals("GET /OrderService/Orders?customer=1&format=json&page=2 HTTP/1.1",
                requestLine(search, "https://orders.example.com/OrderService"));
    }

    @Test
    void wildcardVariable() {
        Endpoint file = named(feed(null).spec(), "GetFile");
        assertEquals("/Files/{path}", file.path());
        assertEquals(Param.Location.PATH, param(file, "path").in());
    }

    @Test
    void anonymousTrailingWildcardStaysEditable() {
        String feed = "<feed xmlns=\"http://www.w3.org/2005/Atom\">" + entry("Files", "/files/*", "GET")
                + entry("Root", "*", "GET") + entry("Clash", "/c/{wildcard}/*", "GET") + "</feed>";
        List<Endpoint> eps = parse(feed).spec().endpoints();
        assertEquals("/files/{wildcard}", eps.get(0).path());
        assertEquals(Param.Location.PATH, param(eps.get(0), "wildcard").in());
        Endpoint deep = eps.get(0).withParamValues(Map.of("wildcard", "report.pdf"));
        assertEquals("GET /Svc/files/report.pdf HTTP/1.1", requestLine(deep, "https://h.example/Svc"));
        assertEquals("/{wildcard}", eps.get(1).path());
        assertEquals("/c/{wildcard}/{wildcard2}", eps.get(2).path());
    }

    @Test
    void jsonBodyWithExampleLink() {
        Endpoint create = named(feed(null).spec(), "CreateOrder");
        assertEquals("POST", create.method());
        assertEquals("{}", create.requestBody());
        assertEquals("application/json", create.requestContentType());
        assertEquals("/help/CreateOrder/request/example", create.requestExampleRef());
        assertEquals("https://orders.example.com/OrderService/help/CreateOrder/request/example",
                WcfHelpParser.exampleUrl("https://orders.example.com/OrderService/", create));
    }

    @Test
    void exampleLinksOutsideTheServiceAreDropped() {
        ParseResult result = feed(null);
        Endpoint update = named(result.spec(), "UpdateOrder");
        assertEquals("PUT", update.method());
        assertEquals("application/xml", update.requestContentType());
        assertEquals("", update.requestBody());
        assertNull(update.requestExampleRef(), "the link points at another host");
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("outside the service")));
    }

    @Test
    void exampleLinksMustBePlainHelpPaths() {
        for (String href : List.of("http://localhost:8080/OrderService/admin/reset",
                "http://localhost:8080/OrderService/help/../admin", "http://localhost:8080/OrderService/help/%2e%2e/admin")) {
            String feed = "<entry><title>S: Op</title><content type=\"xhtml\"><div xmlns=\"http://www.w3.org/1999/xhtml\"><table>"
                    + "<tr><td>UriTemplate</td><td>http://localhost:8080/OrderService/op</td></tr>"
                    + "<tr><td>Method</td><td>POST</td></tr><tr><td>Request Format</td><td>Json</td></tr>"
                    + "<tr><td>Request Example</td><td><a href=\"" + href + "\">x</a></td></tr></table></div></content></entry>";
            assertNull(parse(feed).spec().endpoints().get(0).requestExampleRef(), href);
        }
    }

    @Test
    void escapedHtmlContentIsRead() {
        Endpoint delete = named(feed(null).spec(), "DeleteOrder");
        assertEquals("DELETE", delete.method());
        assertEquals("/Orders/{id}", delete.path());
    }

    @Test
    void singleEntryPastedWithoutNamespace() {
        String entry = "<entry><id>http://tmpuri.org/GetQueueCount</id>"
                + "<title type=\"text\">Svc: GetQueueCount</title>"
                + "<content type=\"xhtml\"><div xmlns=\"http://www.w3.org/1999/xhtml\"><table border=\"5\">"
                + "<tr><td>UriTemplate</td><td>http://localhost:18371/Svc/Queue/{QueueName}/Count</td></tr>"
                + "<tr><td>Method</td><td>GET</td></tr>"
                + "<tr><td>Response Example</td><td><a href=\"http://localhost:18371/Svc/help/GetQueueCount/response/example\">x</a></td></tr>"
                + "<tr><td>Description</td><td><dl><dd>MessageType=&lt;fax/sms&gt;</dd></dl></td></tr>"
                + "</table></div></content></entry>";
        ApiSpec spec = parse(entry).spec();
        assertEquals("Svc", spec.title());
        assertEquals(List.of("http://localhost:18371/Svc"), spec.baseUrls());
        Endpoint e = spec.endpoints().get(0);
        assertEquals("/Queue/{QueueName}/Count", e.path());
        assertEquals("fax", param(e, "MessageType").exampleValue());
    }

    @Test
    void relativeTemplatesUseTheSourceAddress() {
        String entry = "<entry xmlns=\"http://www.w3.org/2005/Atom\"><title>Svc: Ping</title>"
                + "<content type=\"xhtml\"><div xmlns=\"http://www.w3.org/1999/xhtml\"><table>"
                + "<tr><td>UriTemplate</td><td>ping/{n}</td></tr><tr><td>Method</td><td>get</td></tr>"
                + "</table></div></content></entry>";
        ApiSpec spec = XmlSpecs.parse(entry.getBytes(StandardCharsets.UTF_8), "https://h.example/Svc/help").spec();
        assertEquals(List.of("https://h.example/Svc"), spec.baseUrls());
        assertEquals("GET", spec.endpoints().get(0).method());
        assertEquals("/ping/{n}", spec.endpoints().get(0).path());
    }

    @Test
    void dataFeedIsRejected() {
        String feed = "<feed xmlns=\"http://www.w3.org/2005/Atom\"><title>Products</title>"
                + "<entry><id>http://h/Svc.svc/Products(1)</id><title>Chai</title>"
                + "<content type=\"application/xml\"><properties/></content></entry></feed>";
        SpecException e = assertThrows(SpecException.class, () -> parse(feed));
        assertTrue(e.getMessage().contains("holds data"), e.getMessage());
    }

    @Test
    void invalidMethodsAndVariablesAreSkipped() {
        String feed = "<feed xmlns=\"http://www.w3.org/2005/Atom\">"
                + entry("A", "/a", "GET\r\nX-Injected: 1")
                + entry("B", "/b/{bad name}", "GET")
                + entry("C", "/c", "*")
                + "</feed>";
        ParseResult result = parse(feed);
        assertEquals(List.of("C"), result.spec().endpoints().stream().map(Endpoint::summary).toList());
        assertEquals("POST", result.spec().endpoints().get(0).method());
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("invalid method")));
        assertTrue(result.warnings().stream().anyMatch(w -> w.contains("unsupported UriTemplate variable")));
    }

    private static String entry(String name, String template, String method) {
        return "<entry><title>S: " + name + "</title><content type=\"xhtml\"><div xmlns=\"http://www.w3.org/1999/xhtml\">"
                + "<table><tr><td>UriTemplate</td><td>" + template + "</td></tr><tr><td>Method</td><td>"
                + method.replace("\r\n", "&#13;&#10;") + "</td></tr></table></div></content></entry>";
    }

    @Test
    void doctypeIsRefused() {
        String xxe = "<?xml version=\"1.0\"?><!DOCTYPE feed [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
                + "<feed xmlns=\"http://www.w3.org/2005/Atom\"><title>&x;</title></feed>";
        SpecException e = assertThrows(SpecException.class, () -> parse(xxe));
        assertTrue(e.getMessage().contains("DOCTYPE"), e.getMessage());
    }

    @Test
    void wsdlIsStillRoutedToTheWsdlParser() {
        ParseResult result = XmlSpecs.parse(TestSupport.fixture("soap-document.wsdl"), null);
        assertEquals(ApiSpec.Version.WSDL_1_1, result.spec().version());
    }

    @Test
    void fetchedExamplesAreValidated() {
        Endpoint create = named(feed(null).spec(), "CreateOrder");
        Endpoint json = WcfHelpParser.withRequestExample(create,
                "﻿{\"CustomerId\":42,\"Lines\":[]}".getBytes(StandardCharsets.UTF_8));
        assertEquals("{\"CustomerId\":42,\"Lines\":[]}", json.requestBody());
        assertEquals("application/json", json.requestContentType());
        assertEquals("/help/CreateOrder/request/example", json.requestExampleRef());
        assertEquals("{\"CustomerId\":1337,\"Lines\":[]}",
                json.withBodyValues(Map.of("CustomerId", "1337")).requestBody());

        Endpoint xml = WcfHelpParser.withRequestExample(create,
                "<Order xmlns=\"http://schemas.datacontract.org/2004/07/Orders\"><Id>1</Id></Order>".getBytes(StandardCharsets.UTF_8));
        assertEquals("application/xml", xml.requestContentType());

        for (String bad : List.of("Endpoint not found.", "\"just a string\"",
                "<!DOCTYPE html><html><body>404</body></html>", "<html><body><br></body></html>")) {
            assertThrows(SpecException.class,
                    () -> WcfHelpParser.withRequestExample(create, bad.getBytes(StandardCharsets.UTF_8)), bad);
        }
        assertThrows(SpecException.class, () -> WcfHelpParser.withRequestExample(create,
                new byte[WcfHelpParser.MAX_EXAMPLE_BYTES + 1]));
    }

    @Test
    void hints() {
        assertEquals("0", WcfHelpParser.hint("<0|1> : flag"));
        assertEquals("SMTP", WcfHelpParser.hint("<SMTP;EXCH2007>"));
        assertEquals("xxx", WcfHelpParser.hint("xxx ; all jobs"));
        assertEquals("", WcfHelpParser.hint(""));
        assertEquals("", WcfHelpParser.hint("<>"));
    }

    @Test
    void documentedParametersAreExportedAndHarvested() throws Exception {
        ApiSpec spec = feed(null).spec();
        Endpoint count = named(spec, "GetOrderCount");
        String json = new OpenApiExporter().toJson(spec, "https://orders.example.com/OrderService", List.of(count));
        JsonNode params = new SpecLoader().load(json).at("/paths/~1Orders~1{Region}~1Count/get/parameters");
        assertTrue(params.toString().contains("\"name\":\"Status\""), params.toString());

        ProxyValueHarvester harvester = new ProxyValueHarvester(spec.endpoints(), "/OrderService");
        harvester.observe("/OrderService/Orders/EU/Count?Status=200&Direction=Outbound");
        Map<String, String> values = harvester.values().get("/Orders/{Region}/Count");
        assertEquals("EU", values.get("Region"));
        assertEquals("200", values.get("Status"));
    }
}
