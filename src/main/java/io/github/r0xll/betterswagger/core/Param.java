package io.github.r0xll.betterswagger.core;

import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * A single operation parameter (query, header, path, cookie, or form field).
 * Immutable value object produced by {@link SpecParser}; carries no reference to
 * any live Burp object. The schema is a sanitized, self-contained copy (see
 * {@link SchemaSanitizer}) and is defensively copied in and out.
 */
public final class Param {

    public enum Location { QUERY, HEADER, PATH, COOKIE, FORM }

    private final String name;
    private final Location in;
    private final boolean required;
    private final String exampleValue;
    private final ObjectNode schema;
    private final boolean userValue;
    private final boolean sentByDefault;
    private final ObjectNode constraints;

    public Param(String name, Location in, boolean required, String exampleValue) {
        this(name, in, required, exampleValue, null);
    }

    public Param(String name, Location in, boolean required, String exampleValue, ObjectNode schema) {
        this(name, in, required, exampleValue, schema, false, true, null);
    }

    /**
     * An optional parameter known only from free-text documentation (e.g. a filter
     * listed in a WCF help page's description). It is offered for values, Proxy
     * harvesting and the OpenAPI export, but left out of built requests until the
     * user gives it a value, because sending every documented filter would change
     * what the request does.
     */
    public static Param documented(String name, Location in, String hint) {
        return new Param(name, in, false, hint, null, false, false, null);
    }

    private Param(String name, Location in, boolean required, String exampleValue,
                  ObjectNode schema, boolean userValue, boolean sentByDefault, ObjectNode constraints) {
        this.name = name;
        this.in = in;
        this.required = required;
        this.exampleValue = exampleValue == null ? "" : exampleValue;
        this.schema = schema == null ? SchemaSanitizer.stringSchema() : schema.deepCopy();
        this.userValue = userValue;
        this.sentByDefault = sentByDefault;
        this.constraints = constraints;
    }

    /**
     * The parameter's full schema as a {@link SchemaSnapshot} (bounds, lengths,
     * enum, format kept), or null when unknown. A copy. Used to build negative tests;
     * never exported.
     */
    public ObjectNode constraints() { return constraints == null ? null : constraints.deepCopy(); }

    ObjectNode constraintsNode() { return constraints; }

    /** The same parameter with a constraint snapshot attached. */
    public Param withConstraints(ObjectNode snapshot) {
        return new Param(name, in, required, exampleValue, schema, userValue, sentByDefault,
                snapshot == null ? null : snapshot.deepCopy());
    }

    public String name() { return name; }
    public Location in() { return in; }
    public boolean required() { return required; }
    public String exampleValue() { return exampleValue; }

    /** The parameter's sanitized schema (a copy; never null, at least {@code {type: string}}). */
    public ObjectNode schema() { return schema.deepCopy(); }

    /**
     * True when the value was set by the user ({@link #withExampleValue}) rather than
     * generated from the spec. An empty user value is deliberate (e.g. {@code name=}),
     * whereas an empty generated one just means no example could be produced.
     */
    public boolean hasUserValue() { return userValue; }

    /**
     * False for a {@link #documented} parameter: it goes into a request only once
     * the user has given it a value.
     */
    public boolean sentByDefault() { return sentByDefault; }

    /** True when a built request should carry this parameter. */
    public boolean included() { return sentByDefault || userValue; }

    /** The same parameter with a value supplied by the user, e.g. a real ID. */
    public Param withExampleValue(String value) {
        return new Param(name, in, required, value, schema, true, sentByDefault, constraints);
    }
}
