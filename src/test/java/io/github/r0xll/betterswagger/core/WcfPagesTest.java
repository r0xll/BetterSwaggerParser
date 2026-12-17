package io.github.r0xll.betterswagger.core;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.find;
import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.param;
import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.route;
import static org.junit.jupiter.api.Assertions.*;

class WcfPagesTest {

    /** Shape of the .NET 4 WebHttp help page (XHTML with a DOCTYPE, which SafeXml would refuse). */
    static final String HELP_PAGE = """
            <?xml version="1.0" encoding="utf-8"?>
            <!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
            <html xmlns="http://www.w3.org/1999/xhtml"><head><title>Operations at http://internal.example.local/Orders.svc</title></head>
            <body><div id="content"><p class="heading1">Operations at http://internal.example.local/Orders.svc</p>
            <p>This page describes the service operations at this endpoint.</p>
            <table><tr><th>Uri</th><th>Method</th><th>Description</th></tr>
            <tr><td>orders/{id}</td><td><a rel="operation" title="http://internal.example.local/Orders.svc/orders/{ID}" href="help/operations/GetOrder">GET</a></td><td>Service at http://internal.example.local/Orders.svc/orders/{ID}</td></tr>
            <tr><td>orders?status={STATUS}&amp;page={PAGE}</td><td><a rel="operation" title="http://internal.example.local/Orders.svc/orders?status={STATUS}&amp;page={PAGE}" href="help/operations/ListOrders">GET</a></td><td>Service at http://internal.example.local/Orders.svc/orders?status={STATUS}&amp;page={PAGE}</td></tr>
            <tr><td>orders</td><td><a rel="operation" title="http://internal.example.local/Orders.svc/orders" href="help/operations/CreateOrder">POST</a></td><td>Service at http://internal.example.local/Orders.svc/orders</td></tr>
            <tr><td>orders/{id}</td><td><a rel="operation" href="help/operations/DeleteOrder">DELETE</a></td><td>Removes an order</td></tr>
            </table></div></body></html>
            """;

    @Test
    void helpPageOperationsWithRebasedHost() {
        ParseResult r = route(HELP_PAGE, "https://orders.example.com/Orders.svc/help").result();
        ApiSpec spec = r.spec();
        assertEquals(ApiSpec.Version.WCF_REST_HELP, spec.version());
        assertEquals("https://orders.example.com/Orders.svc", spec.baseUrls().get(0), "fetched address first");
        assertEquals("http://internal.example.local/Orders.svc", spec.baseUrls().get(1));
        Endpoint get = find(spec, "GET", "/orders/{ID}");
        assertEquals("GetOrder", get.summary());
        Endpoint list = find(spec, "GET", "/orders");
        assertNotNull(param(list, "status"));
        assertNotNull(param(list, "page"));
        Endpoint create = find(spec, "POST", "/orders");
        assertTrue(create.hasBody());
        find(spec, "DELETE", "/orders/{id}");
        String warnings = String.join("\n", r.warnings());
        assertTrue(warnings.contains("internal.example.local"), warnings);
        assertTrue(warnings.contains("help/operations"), warnings);
    }

    static final String JSDEBUG = """
            Type.registerNamespace('Contoso.Services');
            Contoso.Services.OrderService=function() {
            Contoso.Services.OrderService.initializeBase(this);
            this._timeout = 0;
            }
            Contoso.Services.OrderService.prototype={
            _get_path:function() {
             var p = this.get_path();
             if (p) return p;
             else return Contoso.Services.OrderService._staticInstance.get_path();},
            GetOrder:function(id,succeededCallback, failedCallback, userContext) {
            return this._invoke(this._get_path(), 'GetOrder',true,{id:id},succeededCallback,failedCallback,userContext); },
            SaveOrder:function(order,notify,succeededCallback, failedCallback, userContext) {
            return this._invoke(this._get_path(), 'SaveOrder',false,{order:order,notify:notify},succeededCallback,failedCallback,userContext); },
            Ping:function(succeededCallback, failedCallback, userContext) {
            return this._invoke(this._get_path(), 'Ping',false,{},succeededCallback,failedCallback,userContext); }}
            Contoso.Services.OrderService.registerClass('Contoso.Services.OrderService',Sys.Net.WebServiceProxy);
            Contoso.Services.OrderService._staticInstance = new Contoso.Services.OrderService();
            Contoso.Services.OrderService.set_path = function(value) { Contoso.Services.OrderService._staticInstance.set_path(value); }
            Contoso.Services.OrderService.set_path("/Services/OrderService.svc");
            """;

    @Test
    void jsdebugProxyMethods() {
        ParseResult r = route(JSDEBUG, "https://app.example.com/Services/OrderService.svc/jsdebug").result();
        ApiSpec spec = r.spec();
        assertEquals(ApiSpec.Version.WCF_AJAX, spec.version());
        assertEquals("Contoso.Services.OrderService", spec.title());
        assertEquals("https://app.example.com/Services/OrderService.svc", spec.baseUrls().get(0));
        Endpoint get = find(spec, "GET", "/GetOrder");
        assertEquals("\"string\"", param(get, "id").exampleValue());
        Endpoint save = find(spec, "POST", "/SaveOrder");
        assertEquals("{\"order\":\"string\",\"notify\":\"string\"}", save.requestBody());
        assertEquals("{}", find(spec, "POST", "/Ping").requestBody());
        String raw = new RequestBuilder().build(get, spec.baseUrls().get(0), Map.of()).raw;
        assertTrue(raw.startsWith("GET /Services/OrderService.svc/GetOrder?id=%22string%22"), raw);
    }

    @Test
    void jsdebugWithoutSourceUsesSetPathOnly() {
        ApiSpec spec = route(JSDEBUG, null).result().spec();
        assertTrue(spec.baseUrls().isEmpty(), "a relative set_path has no origin");
    }

    @Test
    void plainTextIsNotMistakenForAProxy() {
        assertFalse(WcfAjaxParser.looksLike("var x = 1; // _invoke( somewhere"));
        assertFalse(WcfHelpPageParser.looksLike("<html><body>help/operations/X</body></html>"));
    }
}
