package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.extension.ExtensionUnloadingHandler;

/**
 * Releases the extension's resources on unload (BApp rule 4). The most important
 * resource is the background thread pool, which must be terminated so no worker
 * threads linger after the extension is removed.
 */
final class UnloadHandler implements ExtensionUnloadingHandler {

    private final BackgroundWorker worker;
    private final Runnable beforeShutdown;

    UnloadHandler(BackgroundWorker worker, Runnable beforeShutdown) {
        this.worker = worker;
        this.beforeShutdown = beforeShutdown;
    }

    @Override
    public void extensionUnloaded() {
        try {
            beforeShutdown.run(); // e.g. save pending edits to the project
        } catch (RuntimeException e) {
            // Unloading must always finish and stop the threads.
        }
        worker.shutdown();
    }
}
