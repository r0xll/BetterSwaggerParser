package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.find;
import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.param;
import static io.github.r0xll.betterswagger.core.RequestCollectionsTest.route;
import static org.junit.jupiter.api.Assertions.*;

class ODataParserTest {

    static final String V4 = """
            <?xml version="1.0" encoding="utf-8"?>
            <edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx">
              <edmx:DataServices>
                <Schema Namespace="Shop" Alias="S" xmlns="http://docs.oasis-open.org/odata/ns/edm">
                  <EntityType Name="Base" Abstract="true">
                    <Key><PropertyRef Name="Id"/></Key>
                    <Property Name="Id" Type="Edm.Int32" Nullable="false">
                      <Annotation Term="Org.OData.Core.V1.Computed" Bool="true"/>
                    </Property>
                  </EntityType>
                  <EntityType Name="Product" BaseType="S.Base">
                    <Property Name="Name" Type="Edm.String" Nullable="false" MaxLength="40"/>
                    <Property Name="Price" Type="Edm.Decimal"/>
                    <Property Name="Address" Type="Shop.Address"/>
                    <Property Name="Tags" Type="Collection(Edm.String)"/>
                    <NavigationProperty Name="Supplier" Type="Shop.Supplier"/>
                  </EntityType>
                  <EntityType Name="Supplier">
                    <Key><PropertyRef Name="Code"/></Key>
                    <Property Name="Code" Type="Edm.String" Nullable="false"/>
                  </EntityType>
                  <EntityType Name="Line">
                    <Key><PropertyRef Name="OrderId"/><PropertyRef Name="Sku"/></Key>
                    <Property Name="OrderId" Type="Edm.Guid" Nullable="false"/>
                    <Property Name="Sku" Type="Edm.String" Nullable="false"/>
                  </EntityType>
                  <ComplexType Name="Address"><Property Name="City" Type="Edm.String"/></ComplexType>
                  <Function Name="TopProducts"><Parameter Name="count" Type="Edm.Int32"/>
                    <Parameter Name="category" Type="Edm.String"/><ReturnType Type="Collection(Shop.Product)"/></Function>
                  <Action Name="Restock"><Parameter Name="sku" Type="Edm.String"/>
                    <Parameter Name="amount" Type="Edm.Int32"/></Action>
                  <EntityContainer Name="Default">
                    <EntitySet Name="Products" EntityType="Shop.Product"/>
                    <EntitySet Name="Suppliers" EntityType="S.Supplier"/>
                    <EntitySet Name="Lines" EntityType="Shop.Line"/>
                    <Singleton Name="Me" Type="Shop.Supplier"/>
                    <FunctionImport Name="TopProducts" Function="Shop.TopProducts"/>
                    <ActionImport Name="Restock" Action="Shop.Restock"/>
                  </EntityContainer>
                </Schema>
              </edmx:DataServices>
            </edmx:Edmx>
            """;

    @Test
    void v4EntitySetsSingletonsFunctionsActions() throws Exception {
        ParseResult r = route(V4, "https://svc.example.com/odata/$metadata").result();
        ApiSpec spec = r.spec();
        assertEquals(ApiSpec.Version.ODATA, spec.version());
        assertEquals("https://svc.example.com/odata", spec.baseUrls().get(0));

        Endpoint list = find(spec, "GET", "/Products");
        Param filter = param(list, "$filter");
        assertNotNull(filter);
        assertNotNull(param(list, "$count"));
        Endpoint get = find(spec, "GET", "/Products({Id})");
        assertEquals(Param.Location.PATH, param(get, "Id").in());
        find(spec, "PATCH", "/Products({Id})");
        find(spec, "DELETE", "/Products({Id})");
        find(spec, "GET", "/Products({Id})/Supplier");
        find(spec, "GET", "/Suppliers('{Code}')");
        Endpoint line = spec.endpoints().stream().filter(e -> e.method().equals("GET")
                && e.path().startsWith("/Lines(")).findFirst().orElseThrow();
        assertTrue(line.path().contains("OrderId=") && line.path().contains("Sku='{Sku}'"), line.path());

        Endpoint create = find(spec, "POST", "/Products");
        JsonNode body = new ObjectMapper().readTree(create.requestBody());
        assertTrue(body.has("Name") && body.has("Price") && body.has("Id"), body.toString());
        assertEquals("City", body.path("Address").fieldNames().next());
        assertTrue(body.path("Tags").isArray());
        JsonNode schema = new ObjectMapper().readTree(create.requestSchema().toString());
        assertEquals(40, schema.path("properties").path("Name").path("maxLength").asInt());
        assertTrue(schema.path("properties").path("Id").path("readOnly").asBoolean(), schema.toString());
        assertTrue(schema.path("required").toString().contains("Name"), schema.toString());

        find(spec, "GET", "/Me");
        Endpoint top = find(spec, "GET", "/TopProducts(count={count},category='{category}')");
        assertEquals(2, top.parameters().size());
        Endpoint restock = find(spec, "POST", "/Restock");
        assertTrue(restock.requestBody().contains("\"sku\"") && restock.requestBody().contains("\"amount\""));
    }

    @Test
    void v4RequestsBuildWithKeys() {
        ApiSpec spec = route(V4, "https://svc.example.com/odata/$metadata").result().spec();
        Endpoint get = find(spec, "GET", "/Suppliers('{Code}')");
        String raw = new RequestBuilder().build(get, spec.baseUrls().get(0), Map.of()).raw;
        assertTrue(raw.startsWith("GET /odata/Suppliers('"), raw);
        Endpoint list = find(spec, "GET", "/Products");
        String listRaw = new RequestBuilder().build(list, spec.baseUrls().get(0), Map.of()).raw;
        assertFalse(listRaw.contains("$filter"), "documented query options are not sent by default: " + listRaw);
    }

    static final String V2 = """
            <edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx"
                xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
              <edmx:DataServices m:DataServiceVersion="2.0">
                <Schema Namespace="Legacy" xmlns="http://schemas.microsoft.com/ado/2008/09/edm">
                  <EntityType Name="Customer">
                    <Key><PropertyRef Name="CustomerID"/></Key>
                    <Property Name="CustomerID" Type="Edm.Guid" Nullable="false"/>
                    <Property Name="Seq" Type="Edm.Int64" Nullable="false"
                      xmlns:annotation="http://schemas.microsoft.com/ado/2009/02/edm/annotation"
                      annotation:StoreGeneratedPattern="Identity"/>
                  </EntityType>
                  <EntityContainer Name="Ctx" m:IsDefaultEntityContainer="true">
                    <EntitySet Name="Customers" EntityType="Legacy.Customer"/>
                    <FunctionImport Name="Purge" m:HttpMethod="POST">
                      <Parameter Name="olderThan" Type="Edm.String"/></FunctionImport>
                    <FunctionImport Name="Count"/>
                  </EntityContainer>
                </Schema>
              </edmx:DataServices>
            </edmx:Edmx>
            """;

    @Test
    void v2KeysMergeAndFunctionImports() {
        ParseResult r = route(V2, null).result();
        ApiSpec spec = r.spec();
        assertTrue(spec.title().contains("v2"), spec.title());
        assertTrue(spec.baseUrls().isEmpty());
        assertTrue(String.join("\n", r.warnings()).contains("service root"));
        find(spec, "GET", "/Customers(guid'{CustomerID}')");
        Endpoint merge = find(spec, "MERGE", "/Customers(guid'{CustomerID}')");
        assertTrue(merge.requestSchema().toString().contains("readOnly"), merge.requestSchema().toString());
        assertNotNull(param(find(spec, "GET", "/Customers"), "$inlinecount"));
        Endpoint purge = find(spec, "POST", "/Purge");
        assertEquals(Param.Location.QUERY, param(purge, "olderThan").in());
        assertTrue(param(purge, "olderThan").exampleValue().startsWith("'"));
        find(spec, "GET", "/Count");
    }

    @Test
    void metadataWithoutSetsIsRejected() {
        String empty = """
                <edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx"><edmx:DataServices>
                <Schema Namespace="X" xmlns="http://docs.oasis-open.org/odata/ns/edm"/></edmx:DataServices></edmx:Edmx>""";
        assertThrows(SpecException.class, () -> route(empty, null));
    }

    @Test
    void doctypeIsStillRefused() {
        String evil = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>"
                + V4.substring(V4.indexOf("<edmx:Edmx"));
        assertThrows(SpecException.class, () -> route(evil, null));
    }
}
