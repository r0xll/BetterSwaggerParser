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
}
