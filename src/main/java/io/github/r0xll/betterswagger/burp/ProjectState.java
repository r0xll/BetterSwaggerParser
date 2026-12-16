package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.persistence.PersistedObject;
import io.github.r0xll.betterswagger.core.AuthProfile;
import io.github.r0xll.betterswagger.core.StateCodec;

import java.util.List;
import java.util.Map;

/**
 * Keeps the tab's state in the Burp project file ({@code extensionData()}), so it
 * survives a Burp restart: the loaded document (re-parsed on load, through the same
 * hardened parsers), the Postman environment, base URL, custom headers, parameter
 * values and auth profiles. Credentials are stored in the project only, never in
 * Burp's global preferences, so they stay with the engagement's project file.
 * Failures are logged, never thrown: losing state must not break the extension.
 */
final class ProjectState {

    record Snapshot(byte[] document, String source, Map<String, String> environment, String environmentName,
                    String baseUrl, String headers, String paramValues, List<AuthProfile> profiles,
                    String activeProfile) { }

    private static final String DOCUMENT = "document";
    private static final String SOURCE = "document.source";
    private static final String ENVIRONMENT = "postman.environment";
    private static final String ENVIRONMENT_NAME = "postman.environment.name";
    private static final String BASE_URL = "ui.baseUrl";
    private static final String HEADERS = "ui.headers";
    private static final String PARAM_VALUES = "ui.paramValues";
    private static final String PROFILES = "auth.profiles";
    private static final String ACTIVE = "auth.active";

    private final MontoyaApi api;

    ProjectState(MontoyaApi api) {
        this.api = api;
    }

    void saveDocument(byte[] document, String source) {
        write(d -> {
            d.setByteArray(DOCUMENT, ByteArray.byteArray(document));
            setOrDelete(d, SOURCE, source);
        });
    }

    void saveEnvironment(Map<String, String> environment, String name) {
        write(d -> {
            setOrDelete(d, ENVIRONMENT, environment.isEmpty() ? null : StateCodec.mapToJson(environment));
            setOrDelete(d, ENVIRONMENT_NAME, environment.isEmpty() ? null : name);
        });
    }

    void saveUi(String baseUrl, String headers, String paramValues) {
        write(d -> {
            setOrDelete(d, BASE_URL, baseUrl);
            setOrDelete(d, HEADERS, headers);
            setOrDelete(d, PARAM_VALUES, paramValues);
        });
    }

    void saveProfiles(List<AuthProfile> profiles, String active) {
        write(d -> {
            d.setString(PROFILES, StateCodec.profilesToJson(profiles));
            setOrDelete(d, ACTIVE, active);
        });
    }

    /** The saved state, or null when there is none or it cannot be read. */
    Snapshot load() {
        try {
            PersistedObject d = api.persistence().extensionData();
            ByteArray document = d.getByteArray(DOCUMENT);
            return new Snapshot(document == null ? null : document.getBytes(), d.getString(SOURCE),
                    StateCodec.mapFromJson(d.getString(ENVIRONMENT)), d.getString(ENVIRONMENT_NAME),
                    d.getString(BASE_URL), d.getString(HEADERS), d.getString(PARAM_VALUES),
                    StateCodec.profilesFromJson(d.getString(PROFILES)), d.getString(ACTIVE));
        } catch (RuntimeException e) {
            api.logging().logToError("Could not read the saved BetterSwaggerParser state", e);
            return null;
        }
    }

    private void write(java.util.function.Consumer<PersistedObject> change) {
        try {
            change.accept(api.persistence().extensionData());
        } catch (RuntimeException e) {
            api.logging().logToError("Could not save BetterSwaggerParser state to the project", e);
        }
    }

    private static void setOrDelete(PersistedObject d, String key, String value) {
        if (value == null || value.isEmpty()) {
            d.deleteString(key);
        } else {
            d.setString(key, value);
        }
    }
}
