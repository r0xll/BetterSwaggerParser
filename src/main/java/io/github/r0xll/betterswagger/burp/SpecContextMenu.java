package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.List;

/**
 * Adds a "Send to BetterSwaggerParser" item to the context menu for any
 * HTTP message whose body looks like an API definition, letting the user import
 * a spec they captured in the proxy or elsewhere.
 *
 * <p>{@link #provideMenuItems} runs on the Swing thread before the menu appears,
 * so it only does the bounded check of {@link SpecDetector#sniff}: MIME type and
 * size first, then at most 64 KB of the body. The full body is read, and parsed by
 * the hardened loader, on the background worker after the item is clicked (BApp
 * rules 1 and 3).
 */
final class SpecContextMenu implements ContextMenuItemsProvider {

    private final SwaggerTab tab;

    SpecContextMenu(SwaggerTab tab) {
        this.tab = tab;
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        HttpRequestResponse candidate = findSpec(event);
        if (candidate == null) {
            return List.of();
        }
        String url = candidate.request().url();
        JMenuItem item = new JMenuItem("Send to BetterSwaggerParser");
        item.addActionListener(e -> tab.importFromBytes(() -> candidate.response().body().getBytes(), url));
        return List.of(item);
    }

    /** The message open in an editor if it carries a spec, else the first selected one that does. */
    private static HttpRequestResponse findSpec(ContextMenuEvent event) {
        var editor = event.messageEditorRequestResponse();
        if (editor.isPresent()) {
            HttpRequestResponse rr = editor.get().requestResponse();
            if (SpecDetector.sniff(rr) != null) {
                return rr;
            }
        }
        for (HttpRequestResponse rr : event.selectedRequestResponses()) {
            if (SpecDetector.sniff(rr) != null) {
                return rr;
            }
        }
        return null;
    }
}
