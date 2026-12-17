package io.github.r0xll.betterswagger.burp;

import burp.api.montoya.ui.settings.SettingsPanel;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.util.Set;

/**
 * The extension's page in Burp's Settings dialog (Settings &gt; Extensions):
 * network options and auth profiles. Registered with
 * {@code UserInterface.registerSettingsPanel}, so Burp owns the window and its
 * placement.
 */
final class ExtensionSettingsPanel implements SettingsPanel {

    private final JPanel root = new JPanel(new BorderLayout(0, 12));

    ExtensionSettingsPanel(NetworkSettings network, AuthProfilesPanel profiles) {
        JCheckBox verify = new JCheckBox("Verify TLS certificates when fetching spec URLs, external $refs "
                + "and OAuth 2.0 tokens", network.verifyTls());
        verify.addActionListener(e -> network.setVerifyTls(verify.isSelected()));
        JLabel note = new JLabel("Turn off for lab or internal servers with self-signed certificates. "
                + "Requests you send to Repeater, Intruder or the scanner follow Burp's own settings.");
        note.putClientProperty("html.disable", Boolean.TRUE);

        JPanel networkSection = new JPanel();
        networkSection.setLayout(new BoxLayout(networkSection, BoxLayout.Y_AXIS));
        networkSection.setBorder(BorderFactory.createTitledBorder("Network"));
        verify.setAlignmentX(Component.LEFT_ALIGNMENT);
        note.setAlignmentX(Component.LEFT_ALIGNMENT);
        networkSection.add(verify);
        networkSection.add(note);

        JPanel profilesSection = new JPanel(new BorderLayout());
        profilesSection.setBorder(BorderFactory.createTitledBorder("Auth profiles"));
        profilesSection.add(profiles.component(), BorderLayout.CENTER);

        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        root.add(networkSection, BorderLayout.NORTH);
        root.add(profilesSection, BorderLayout.CENTER);
    }

    @Override
    public JComponent uiComponent() {
        return root;
    }

    @Override
    public Set<String> keywords() {
        return Set.of("BetterSwaggerParser", "Swagger", "OpenAPI", "auth", "profile", "OAuth", "token", "bearer",
                "API key", "TLS", "certificate");
    }
}
