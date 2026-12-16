package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One operation (method + path) extracted from a spec, plus everything needed to
 * synthesize a sample request. All collections are unmodifiable; the object holds
 * no live Burp references so it is safe to retain for the life of the project.
 */
public final class Endpoint {

    private final String method;
    private final String path;
    private final String summary;
    private final List<Param> parameters;
    private final List<SecurityRequirement> security;
    private final String requestBody;
    private final String requestContentType;
    private final String requestExampleRef;
    private final boolean deprecated;
    private final ObjectNode requestSchema;
    private final Map<String, ObjectNode> responseSchemas;

    public Endpoint(String method,
                    String path,
                    String summary,
                    List<Param> parameters,
                    List<SecurityRequirement> security,
                    String requestBody,
                    String requestContentType) {
        this(method, path, summary, parameters, security, requestBody, requestContentType, null);
    }

    /**
     * @param requestExampleRef path, relative to the base URL, of a server-provided
     *                          example request body (a WCF help page's example
     *                          link), or null
     */
    public Endpoint(String method,
                    String path,
                    String summary,
                    List<Param> parameters,
                    List<SecurityRequirement> security,
                    String requestBody,
                    String requestContentType,
                    String requestExampleRef) {
        this(method, path, summary, parameters, security, requestBody, requestContentType, requestExampleRef, false,
                null, Map.of());
    }

    private Endpoint(String method, String path, String summary, List<Param> parameters,
                     List<SecurityRequirement> security, String requestBody, String requestContentType,
                     String requestExampleRef, boolean deprecated, ObjectNode requestSchema,
                     Map<String, ObjectNode> responseSchemas) {
        this.method = method;
        this.path = path;
        this.summary = summary == null ? "" : summary;
        this.parameters = parameters == null ? List.of() : Collections.unmodifiableList(parameters);
        this.security = security == null ? List.of() : Collections.unmodifiableList(security);
        this.requestBody = requestBody;
        this.requestContentType = requestContentType;
        this.requestExampleRef = requestExampleRef;
        this.deprecated = deprecated;
        this.requestSchema = requestSchema;
        this.responseSchemas = responseSchemas;
    }

    /**
     * The JSON request body's schema as a {@link SchemaSnapshot} (constraints kept),
     * or null when the document gives none. A copy.
     */
    public ObjectNode requestSchema() { return requestSchema == null ? null : requestSchema.deepCopy(); }

    ObjectNode requestSchemaNode() { return requestSchema; }

    /** Documented JSON response schemas by status key ({@code 200}, {@code 2XX}, {@code default}); copies. */
    public Map<String, ObjectNode> responseSchemas() {
        Map<String, ObjectNode> out = new LinkedHashMap<>();
        responseSchemas.forEach((k, v) -> out.put(k, v.deepCopy()));
        return out;
    }

    Map<String, ObjectNode> responseSchemaNodes() { return responseSchemas; }

    /** This endpoint with request / response schema snapshots attached (copied in). */
    public Endpoint withSchemas(ObjectNode request, Map<String, ObjectNode> responses) {
        Map<String, ObjectNode> copy = new LinkedHashMap<>();
        if (responses != null) {
            responses.forEach((k, v) -> {
                if (k != null && v != null) {
                    copy.put(k, v.deepCopy());
                }
            });
        }
        return new Endpoint(method, path, summary, parameters, security, requestBody, requestContentType,
                requestExampleRef, deprecated, request == null ? null : request.deepCopy(),
                Collections.unmodifiableMap(copy));
    }

    /** This endpoint with different parameters (everything else kept). */
    public Endpoint withParameters(List<Param> params) {
        return new Endpoint(method, path, summary, params, security, requestBody, requestContentType,
                requestExampleRef, deprecated, requestSchema, responseSchemas);
    }

    /** True when the document marks the operation deprecated (often still served, and less tested). */
    public boolean deprecated() { return deprecated; }

    public Endpoint withDeprecated(boolean value) {
        return value == deprecated ? this : new Endpoint(method, path, summary, parameters, security, requestBody,
                requestContentType, requestExampleRef, value, requestSchema, responseSchemas);
    }

    public String method() { return method; }
    public String path() { return path; }
    public String summary() { return summary; }
    public List<Param> parameters() { return parameters; }
    public List<SecurityRequirement> security() { return security; }

    /** Raw request body, or null if the operation has no body. */
    public String requestBody() { return requestBody; }

    /** Content-Type for the body, or null if the operation has no body. */
    public String requestContentType() { return requestContentType; }

    public boolean hasBody() { return requestBody != null; }

    /**
     * Path, relative to the base URL, where the service publishes an example body
     * for this operation (see {@link WcfHelpParser}); null when there is none.
     */
    public String requestExampleRef() { return requestExampleRef; }

    /** This endpoint with a different request body (e.g. a fetched example). */
    public Endpoint withRequestBody(String body, String contentType) {
        return new Endpoint(method, path, summary, parameters, security, body, contentType, requestExampleRef,
                deprecated, requestSchema, responseSchemas);
    }

    /**
     * This endpoint with user-supplied values applied to request-body fields of the
     * given names (JSON keys, XML elements and attributes). Returns {@code this}
     * when there is no body or nothing matches.
     */
    public Endpoint withBodyValues(Map<String, String> values) {
        if (!hasBody() || values == null || values.isEmpty()) {
            return this;
        }
        String updated = BodyValues.apply(requestBody, requestContentType, values);
        return updated.equals(requestBody) ? this
                : new Endpoint(method, path, summary, parameters, security, updated, requestContentType,
                        requestExampleRef, deprecated, requestSchema, responseSchemas);
    }

    /**
     * This endpoint with user-supplied values for parameters of the given names
     * (path, query, header and cookie; form fields live in the body). Lets a real
     * ID such as {@code petId=1337} replace the generated placeholder. Returns
     * {@code this} when nothing matches.
     */
    public Endpoint withParamValues(Map<String, String> values) {
        if (values == null || values.isEmpty()) {
            return this;
        }
        boolean changed = false;
        List<Param> updated = new ArrayList<>(parameters.size());
        for (Param p : parameters) {
            String value = values.get(p.name());
            if (value != null && p.in() != Param.Location.FORM) {
                updated.add(p.withExampleValue(value));
                changed = true;
            } else {
                updated.add(p);
            }
        }
        return changed
                ? new Endpoint(method, path, summary, updated, security, requestBody, requestContentType,
                        requestExampleRef, deprecated, requestSchema, responseSchemas)
                : this;
    }
}
