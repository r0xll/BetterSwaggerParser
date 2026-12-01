package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class BodyValuesTest {

    private final SpecLoader loader = new SpecLoader();

    @Test
    void jsonValuesKeepTheirTypeAndReachNestedFields() {
        String body = "{\"id\":0,\"name\":\"x\",\"nested\":{\"id\":1,\"flag\":false},\"list\":[{\"id\":2}]}";
        JsonNode out = loader.load(BodyValues.apply(body, "application/json",
                Map.of("id", "1337", "flag", "true")));
        assertEquals(1337, out.get("id").asInt());
        assertTrue(out.get("id").isNumber());
        assertEquals(1337, out.at("/nested/id").asInt());
        assertEquals(1337, out.at("/list/0/id").asInt());
        assertTrue(out.at("/nested/flag").isBoolean() && out.at("/nested/flag").asBoolean());
        assertEquals("x", out.get("name").asText());
    }

    @Test
    void jsonValueThatDoesNotFitBecomesAStringAndObjectsAreNotReplaced() {
        JsonNode out = loader.load(BodyValues.apply("{\"id\":0,\"nested\":{\"a\":1}}", "application/json",
                Map.of("id", "abc-123", "nested", "x")));
        assertEquals("abc-123", out.get("id").asText());
        assertTrue(out.get("nested").isObject(), "only leaf values are replaced");
    }

    @Test
    void untouchedBodiesKeepTheirExactText() {
        String pretty = "{\n  \"name\" : \"x\"\n}";
        assertSame(pretty, BodyValues.apply(pretty, "application/json", Map.of("id", "1")));
        assertSame("not json", BodyValues.apply("not json", "application/json", Map.of("id", "1")));
        String form = "id=0";
        assertSame(form, BodyValues.apply(form, "application/x-www-form-urlencoded", Map.of("id", "1")));
    }

    @Test
    void xmlElementsAndAttributesAreFilledByLocalName() {
        String soap = "<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\""
                + " xmlns:ns1=\"http://example.com/a\"><soapenv:Body><ns1:GetAccount>"
                + "<ns1:accountId>0</ns1:accountId><ns1:address kind=\"string\"><ns1:street>s</ns1:street>"
                + "</ns1:address></ns1:GetAccount></soapenv:Body></soapenv:Envelope>";
        String out = BodyValues.apply(soap, "text/xml; charset=utf-8",
                Map.of("accountId", "1337", "kind", "home", "address", "ignored"));
        assertTrue(out.contains("<ns1:accountId>1337</ns1:accountId>"), out);
        assertTrue(out.contains("kind=\"home\""), out);
        assertTrue(out.contains("<ns1:street>s</ns1:street>"), "non-leaf address is not replaced: " + out);
    }

    @Test
    void xmlWithDoctypeIsLeftAlone() {
        String evil = "<?xml version=\"1.0\"?><!DOCTYPE d [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a><id>&x;</id></a>";
        assertSame(evil, BodyValues.apply(evil, "application/xml", Map.of("id", "1")));
    }

    @Test
    void parameterValuesFillSoapBodiesEndToEnd() {
        ApiSpec spec = new WsdlParser().parse(TestSupport.fixture("soap-document.wsdl"), null).spec();
        Endpoint get = spec.endpoints().stream()
                .filter(e -> e.summary().startsWith("GetAccount [AccountSoap,")).findFirst().orElseThrow();
        Endpoint filled = ParamValues.parse("accountId=1337\ntoken=t0k3n").applyTo(get);
        assertTrue(filled.requestBody().contains("<ns1:accountId>1337</ns1:accountId>"), filled.requestBody());
        assertTrue(filled.requestBody().contains("<ns1:token>t0k3n</ns1:token>"), "header elements too");
    }

}
