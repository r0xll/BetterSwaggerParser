package io.github.r0xll.betterswagger.burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SpecDetectorTest {

    @Test
    void detectsEveryImportableResponseFormat() {
        assertTrue(SpecDetector.looksLikeSpec("{\"openapi\":\"3.0.0\",\"paths\":{}}"));
        assertTrue(SpecDetector.looksLikeSpec("swagger: '2.0'\npaths: {}"));
        assertTrue(SpecDetector.looksLikeSpec(
                "<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\"></definitions>"));
        assertTrue(SpecDetector.looksLikeSpec("<html><p class=\"heading1\">Operations at http://h/S.svc</p>"
                + "<a href=\"help/operations/GetX\">GET</a></html>"));
        assertTrue(SpecDetector.looksLikeSpec("X.prototype={_get_path:function(){},"
                + "A:function(){return this._invoke(this._get_path(),'A',false,{});}}"
                + "X.registerClass('X',Sys.Net.WebServiceProxy);"));
        assertTrue(SpecDetector.looksLikeSpec("<edmx:Edmx Version=\"4.0\" "
                + "xmlns:edmx=\"http://docs.oasis-open.org/odata/ns/edmx\"><Schema "
                + "xmlns=\"http://docs.oasis-open.org/odata/ns/edm\"/></edmx:Edmx>"));
        assertTrue(SpecDetector.looksLikeSpec("{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}"));
    }

    @Test
    void ordinaryResponsesAreNotSpecs() {
        assertFalse(SpecDetector.looksLikeSpec("{\"data\":{\"user\":{\"id\":1}}}"));
        assertFalse(SpecDetector.looksLikeSpec("<html><body>Operations at the plant</body></html>"));
        assertFalse(SpecDetector.looksLikeSpec("{\"log\":{\"entries\":[]}}"));
        assertFalse(SpecDetector.looksLikeSpec(""));
    }

    @Test
    void onlyTextualResponsesOfAcceptableSizeAreChecked() {
        assertTrue(SpecDetector.worthChecking("JSON", () -> "NONE", "/v2/api-docs", 100));
        assertTrue(SpecDetector.worthChecking("YAML", () -> "NONE", "/openapi.yaml", 100));
        assertTrue(SpecDetector.worthChecking("XML", () -> "NONE", "/S.svc?wsdl", 100));
        assertTrue(SpecDetector.worthChecking("SCRIPT", () -> "NONE", "/S.svc/js", 100));
        assertFalse(SpecDetector.worthChecking("IMAGE_PNG", () -> "JSON", "/logo.png", 100));
        assertFalse(SpecDetector.worthChecking("CSS", () -> "NONE", "/site.css", 100));
        assertFalse(SpecDetector.worthChecking("JSON", () -> "NONE", "/empty", 0));
        assertFalse(SpecDetector.worthChecking("JSON", () -> "NONE", "/huge", SpecDetector.MAX_BODY_BYTES + 1));
    }

    @Test
    void htmlIsOnlyCheckedOnWcfHelpPages() {
        assertTrue(SpecDetector.worthChecking("HTML", () -> "HTML", "/Service.svc/help", 100));
        assertTrue(SpecDetector.worthChecking("HTML", () -> "HTML", "/Service.svc/help/", 100));
        assertFalse(SpecDetector.worthChecking("HTML", () -> "HTML", "/index.html", 100));
    }

    @Test
    void unknownStatedTypeFallsBackToTheInferredOne() {
        assertTrue(SpecDetector.worthChecking("NONE", () -> "JSON", "/swagger", 100));
        assertTrue(SpecDetector.worthChecking("APPLICATION_UNKNOWN", () -> "YAML", "/spec", 100));
        assertFalse(SpecDetector.worthChecking("NONE", () -> "IMAGE_JPEG", "/swagger", 100));
        assertFalse(SpecDetector.worthChecking("UNRECOGNIZED", () -> "UNRECOGNIZED", "/swagger", 100));
    }

    @Test
    void versionAndInfoNearTheStartIdentifyALargeSpec() {
        // A real spec whose "paths" key comes after a large components section.
        String big = "{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"t\"},\"components\":{\"x\":\""
                + "a".repeat(SpecDetector.SNIFF_BYTES) + "\"},\"paths\":{}}";
        assertTrue(SpecDetector.looksLikeSpec(big));
    }

    @Test
    void markersPastTheSniffWindowAreIgnored() {
        String late = "{\"data\":\"" + "a".repeat(SpecDetector.SNIFF_BYTES)
                + "\",\"x\":\"<definitions xmlns=\\\"http://schemas.xmlsoap.org/wsdl/\\\">\"}";
        assertFalse(SpecDetector.looksLikeSpec(late));
        String lateGraphql = "{\"pad\":\"" + "a".repeat(SpecDetector.SNIFF_BYTES) + "\",\"__schema\":{\"queryType\":{}}}";
        assertFalse(SpecDetector.looksLikeSpec(lateGraphql));
    }

    @Test
    void headDecodesOnlyTheGivenPrefix() {
        assertEquals("{\"openapi\"", SpecDetector.head("{\"openapi\"".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }
}
