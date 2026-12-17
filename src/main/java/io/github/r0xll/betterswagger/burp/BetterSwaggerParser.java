package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.scanner.scancheck.ScanCheckType;

/**
 * Entry point of the BetterSwaggerParser Burp extension (Montoya API, BApp rule 9).
 *
 * <p>Parses Swagger 2.0 / OpenAPI 3.0 / 3.1 definitions into ready-to-send
 * requests. Everything that touches an untrusted document is routed through the
 * hardened core parser; all network activity uses Burp's networking; slow work
 * runs on a background thread pool that is cleanly shut down on unload.
 */
public final class BetterSwaggerParser implements BurpExtension {

    static final String NAME = "BetterSwaggerParser";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName(NAME);

        BackgroundWorker worker = new BackgroundWorker(api);
        RequestDispatcher dispatcher = new RequestDispatcher(api);
        SwaggerTab tab = new SwaggerTab(api, worker, dispatcher);

        // Suite tab (built on the Burp frame via api.userInterface(), BApp rule 8).
        api.userInterface().registerSuiteTab(NAME, tab.component());

        // Context-menu import of a captured spec.
        api.userInterface().registerContextMenuItemsProvider(new SpecContextMenu(tab));

        // Network options and auth profiles live in Burp's Settings dialog.
        api.userInterface().registerSettingsPanel(tab.settingsPanel());

        // Register the unload handler before anything that might fail, so
        // background threads are always cleaned up on unload (BApp rule 4).
        api.extension().registerUnloadingHandler(new UnloadHandler(worker, () -> onEdt(tab::saveUiNow)));

        // Passive detection of exposed API definitions, and of responses carrying data
        // the loaded definition does not document (both issue no new requests).
        // Burp Scanner is not present in Community Edition, so this registration
        // may be unavailable there; guard it so the rest of the extension (parsing,
        // Repeater/Intruder/Organizer/Site map, OpenAPI export) still loads and
        // works on any edition.
        boolean scanner = SwaggerTab.scannerAvailable(api);
        try {
            if (scanner) {
                api.scanner().registerPassiveScanCheck(new SpecScanCheck(), ScanCheckType.PER_REQUEST);
                api.scanner().registerPassiveScanCheck(new ResponseSchemaCheck(tab.loadedSpec()),
                        ScanCheckType.PER_REQUEST);
            }
        } catch (RuntimeException e) {
            scanner = false;
        }
        if (!scanner) {
            api.logging().logToOutput(NAME + ": passive checks and active scanning are unavailable "
                    + "(Burp Scanner requires Burp Suite Professional). All other features "
                    + "remain available.");
        }

        // Bring back what was saved in this project (document, values, profiles).
        tab.restore();

        api.logging().logToOutput(NAME + " loaded. Auth profiles and network options are under "
                + "Settings > Extensions > " + NAME + ".");
    }

    /** Run on the Swing thread and wait (Swing state is only read there). */
    private static void onEdt(Runnable action) {
        if (javax.swing.SwingUtilities.isEventDispatchThread()) {
            action.run();
            return;
        }
        try {
            javax.swing.SwingUtilities.invokeAndWait(action);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw new IllegalStateException(e.getCause());
        }
    }
}
