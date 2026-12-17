package io.github.r0xll.betterswagger.burp;

import io.github.r0xll.betterswagger.core.AuthProfile;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Editor for auth profiles, shown in Burp's Settings dialog (Settings &gt;
 * Extensions &gt; BetterSwaggerParser) through {@link ExtensionSettingsPanel}.
 * Like Burp's own settings it has no Save button: edits are applied to the tab
 * shortly after the user stops typing, and immediately when a profile is added,
 * removed or another one is selected. Fetching an OAuth 2.0 token is delegated to
 * the tab, which sends it through Burp on the background worker. EDT only.
 */
final class AuthProfilesPanel {

    private final JPanel root = new JPanel(new BorderLayout(8, 8));
    private final Consumer<List<AuthProfile>> onChange;
    /** Applies typed edits once the user pauses. */
    private final javax.swing.Timer editTimer = new javax.swing.Timer(400, e -> apply());
    /** True while the form is filled from a profile: those changes are not edits. */
    private boolean loading;

    private final List<AuthProfile> working;
    private final DefaultListModel<String> names = new DefaultListModel<>();
    private final JList<String> list = new JList<>(names);
    private final BiConsumer<AuthProfile, Consumer<AuthProfile>> tokenFetcher;
    private int editing = -1;

    private final JTextField nameField = new JTextField(24);
    private final JComboBox<AuthProfile.Type> typeBox = new JComboBox<>(AuthProfile.Type.values());
    private final CardLayout cards = new CardLayout();
    private final JPanel cardPanel = new JPanel(cards);

    private final JTextField tokenField = new JTextField(32);
    private final JTextField basicUser = new JTextField(24);
    private final JPasswordField basicPass = new JPasswordField(24);
    private final JTextField keyName = new JTextField(24);
    private final JComboBox<AuthProfile.KeyLocation> keyLocation = new JComboBox<>(AuthProfile.KeyLocation.values());
    private final JTextField keyValue = new JTextField(32);
    private final JTextField tokenUrl = new JTextField(32);
    private final JTextField clientId = new JTextField(24);
    private final JPasswordField clientSecret = new JPasswordField(24);
    private final JTextField scope = new JTextField(24);
    private final JCheckBox clientAuthInHeader = new JCheckBox("Send client credentials as a Basic auth header");
    private final JTextField oauthUser = new JTextField(24);
    private final JPasswordField oauthPass = new JPasswordField(24);
    private final JLabel tokenStatus = new JLabel(" ");
    private final JTextField authorizeUrl = new JTextField(32);
    private final JTextField redirectUri = new JTextField(32);

    AuthProfilesPanel(BiConsumer<AuthProfile, Consumer<AuthProfile>> tokenFetcher,
                      Consumer<List<AuthProfile>> onChange) {
        this.working = new ArrayList<>();
        this.tokenFetcher = tokenFetcher;
        this.onChange = onChange;
        editTimer.setRepeats(false);

        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && !loading) {
                apply();
                load(list.getSelectedIndex());
            }
        });
        typeBox.addActionListener(e -> {
            showCard();
            edited();
        });
        for (javax.swing.text.JTextComponent field : new javax.swing.text.JTextComponent[]{nameField, tokenField,
                basicUser, basicPass, keyName, keyValue, tokenUrl, clientId, clientSecret, scope, oauthUser, oauthPass,
                authorizeUrl, redirectUri}) {
            field.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
                @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { edited(); }
                @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { edited(); }
                @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { edited(); }
            });
        }
        keyLocation.addActionListener(e -> edited());
        clientAuthInHeader.addActionListener(e -> edited());
        tokenStatus.putClientProperty("html.disable", Boolean.TRUE);
        list.putClientProperty("html.disable", Boolean.TRUE);
        javax.swing.DefaultListCellRenderer plain = new javax.swing.DefaultListCellRenderer();
        plain.putClientProperty("html.disable", Boolean.TRUE);
        list.setCellRenderer(plain);

        JPanel left = new JPanel(new BorderLayout(0, 4));
        JScrollPane listScroll = new JScrollPane(list);
        listScroll.setPreferredSize(new Dimension(180, 260));
        left.add(listScroll, BorderLayout.CENTER);
        JPanel listButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        listButtons.add(button("Add", this::add));
        listButtons.add(button("Remove", this::remove));
        left.add(listButtons, BorderLayout.SOUTH);

        cardPanel.add(new JPanel(), "NONE");
        cardPanel.add(form(new String[]{"Token"}, tokenField), "BEARER");
        cardPanel.add(form(new String[]{"Username", "Password"}, basicUser, basicPass), "BASIC");
        cardPanel.add(form(new String[]{"Name", "Send in", "Value"}, keyName, keyLocation, keyValue), "API_KEY");
        authorizeUrl.setToolTipText("Authorization endpoint, e.g. https://idp.example.com/oauth2/authorize "
                + "(authorization code grant only).");
        redirectUri.setToolTipText("The redirect URI registered for the client; after signing in, copy the URL "
                + "the browser lands on (it may not load) and paste it when asked.");
        JPanel oauth = form(new String[]{"Token URL", "Client ID", "Client secret", "Scope", "",
                "Username (password grant)", "Password (password grant)",
                "Authorization URL (code grant)", "Redirect URI (code grant)", ""},
                tokenUrl, clientId, clientSecret, scope, clientAuthInHeader, oauthUser, oauthPass,
                authorizeUrl, redirectUri, button("Get token", this::getToken));
        JPanel oauthWithStatus = new JPanel(new BorderLayout());
        oauthWithStatus.add(oauth, BorderLayout.NORTH);
        oauthWithStatus.add(tokenStatus, BorderLayout.CENTER);
        cardPanel.add(oauthWithStatus, "OAUTH2");

        JPanel editor = new JPanel(new BorderLayout(0, 8));
        editor.add(form(new String[]{"Name", "Type"}, nameField, typeBox), BorderLayout.NORTH);
        editor.add(cardPanel, BorderLayout.CENTER);
        editor.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));

        JLabel hint = new JLabel("The profile selected in the tab's Auth box is applied to every request. "
                + "Changes apply as you type.");
        root.add(hint, BorderLayout.NORTH);
        root.add(left, BorderLayout.WEST);
        root.add(editor, BorderLayout.CENTER);
        setEditorEnabled(false);
    }

    JPanel component() {
        return root;
    }

    /** A field changed: apply once the user pauses. */
    private void edited() {
        if (!loading && editing >= 0) {
            editTimer.restart();
        }
    }

    /** Apply a pending edit now (unload). */
    void flush() {
        if (editTimer.isRunning()) {
            apply();
        }
    }

    /** Write the form back and hand the list to the tab. */
    private void apply() {
        editTimer.stop();
        if (commit()) {
            onChange.accept(List.copyOf(working));
        }
    }

    /**
     * Show the tab's profiles. When only tokens changed (a refresh in the
     * background) the form is left alone, so nothing the user is typing is lost.
     */
    void showProfiles(List<AuthProfile> profiles) {
        if (sameNames(profiles)) {
            for (int i = 0; i < profiles.size(); i++) {
                AuthProfile p = profiles.get(i);
                working.set(i, working.get(i).withTokens(p.accessToken(), p.expiresAtMillis(), p.refreshToken()));
            }
            if (editing >= 0 && editing < working.size()) {
                tokenStatus.setText(describeToken(working.get(editing)));
            }
            return;
        }
        editTimer.stop();
        loading = true;
        try {
            editing = -1;
            working.clear();
            working.addAll(profiles);
            names.clear();
            working.forEach(p -> names.addElement(p.name()));
        } finally {
            loading = false;
        }
        if (working.isEmpty()) {
            setEditorEnabled(false);
        } else {
            list.setSelectedIndex(0);
        }
    }

    private boolean sameNames(List<AuthProfile> profiles) {
        if (profiles.size() != working.size()) {
            return false;
        }
        for (int i = 0; i < profiles.size(); i++) {
            if (!profiles.get(i).name().equals(working.get(i).name())) {
                return false;
            }
        }
        return true;
    }

    private void add() {
        apply();
        AuthProfile p = AuthProfile.of(uniqueName("profile " + (working.size() + 1), -1), AuthProfile.Type.BEARER);
        working.add(p);
        names.addElement(p.name());
        onChange.accept(List.copyOf(working));
        list.setSelectedIndex(working.size() - 1);
    }

    private void remove() {
        int i = list.getSelectedIndex();
        if (i < 0) {
            return;
        }
        editTimer.stop();
        editing = -1;
        working.remove(i);
        names.remove(i);
        onChange.accept(List.copyOf(working));
        if (!working.isEmpty()) {
            list.setSelectedIndex(Math.min(i, working.size() - 1));
        } else {
            setEditorEnabled(false);
        }
    }

    /** Write the form back into the profile being edited; true when it changed. */
    private boolean commit() {
        if (editing < 0 || editing >= working.size()) {
            return false;
        }
        AuthProfile old = working.get(editing);
        AuthProfile.Type type = (AuthProfile.Type) typeBox.getSelectedItem();
        boolean oauthPassword = type == AuthProfile.Type.OAUTH2_PASSWORD;
        AuthProfile updated = new AuthProfile(uniqueName(nameField.getText(), editing), type,
                tokenField.getText().trim(),
                oauthPassword ? oauthUser.getText() : basicUser.getText(),
                oauthPassword ? new String(oauthPass.getPassword()) : new String(basicPass.getPassword()),
                keyName.getText().trim(), (AuthProfile.KeyLocation) keyLocation.getSelectedItem(), keyValue.getText(),
                tokenUrl.getText().trim(), clientId.getText().trim(), new String(clientSecret.getPassword()),
                scope.getText().trim(), clientAuthInHeader.isSelected(),
                old.accessToken(), old.expiresAtMillis(), old.refreshToken(),
                authorizeUrl.getText().trim(), redirectUri.getText().trim());
        if (updated.equals(old)) {
            return false;
        }
        working.set(editing, updated);
        if (!names.get(editing).equals(updated.name())) {
            loading = true;
            try {
                names.set(editing, updated.name());
            } finally {
                loading = false;
            }
        }
        return true;
    }

    private void load(int i) {
        loading = true;
        try {
            fill(i);
        } finally {
            loading = false;
        }
    }

    private void fill(int i) {
        editing = i;
        if (i < 0 || i >= working.size()) {
            setEditorEnabled(false);
            return;
        }
        setEditorEnabled(true);
        AuthProfile p = working.get(i);
        nameField.setText(p.name());
        typeBox.setSelectedItem(p.type());
        tokenField.setText(p.token());
        boolean oauthPassword = p.type() == AuthProfile.Type.OAUTH2_PASSWORD;
        basicUser.setText(oauthPassword ? "" : p.username());
        basicPass.setText(oauthPassword ? "" : p.password());
        oauthUser.setText(oauthPassword ? p.username() : "");
        oauthPass.setText(oauthPassword ? p.password() : "");
        keyName.setText(p.keyName());
        keyLocation.setSelectedItem(p.keyLocation());
        keyValue.setText(p.keyValue());
        tokenUrl.setText(p.tokenUrl());
        clientId.setText(p.clientId());
        clientSecret.setText(p.clientSecret());
        scope.setText(p.scope());
        clientAuthInHeader.setSelected(p.clientAuthInHeader());
        authorizeUrl.setText(p.authorizeUrl());
        redirectUri.setText(p.redirectUri());
        tokenStatus.setText(describeToken(p));
        showCard();
    }

    private void getToken() {
        apply();
        int index = editing;
        if (index < 0) {
            return;
        }
        AuthProfile p = working.get(index);
        if (!p.type().isOAuth2()) {
            return;
        }
        tokenStatus.setText("Requesting a token...");
        tokenFetcher.accept(p, updated -> {
            if (index < working.size() && working.get(index).name().equals(updated.name())) {
                working.set(index, working.get(index).withTokens(updated.accessToken(), updated.expiresAtMillis(),
                        updated.refreshToken()));
                if (editing == index) {
                    tokenStatus.setText(describeToken(working.get(index)));
                }
                onChange.accept(List.copyOf(working));
            }
        });
    }

    static String describeToken(AuthProfile p) {
        if (!p.type().isOAuth2()) {
            return " ";
        }
        if (p.accessToken().isEmpty()) {
            return "No token yet: click Get token.";
        }
        String shown = p.accessToken().length() > 16 ? p.accessToken().substring(0, 16) + "..." : p.accessToken();
        String refresh = p.refreshToken().isEmpty() ? "" : ", refresh token held";
        if (p.expiresAtMillis() <= 0) {
            return "Token " + shown + " (no expiry given" + refresh + ")";
        }
        long seconds = (p.expiresAtMillis() - System.currentTimeMillis()) / 1000;
        return seconds > 0 ? "Token " + shown + " (expires in " + seconds + " s" + refresh + ")"
                : "Token " + shown + " (expired" + refresh + ")";
    }

    private void showCard() {
        AuthProfile.Type type = (AuthProfile.Type) typeBox.getSelectedItem();
        String card = type == null ? "NONE" : type.isOAuth2() ? "OAUTH2" : type.name();
        boolean password = type == AuthProfile.Type.OAUTH2_PASSWORD;
        boolean code = type == AuthProfile.Type.OAUTH2_AUTH_CODE;
        oauthUser.setEnabled(password);
        oauthPass.setEnabled(password);
        authorizeUrl.setEnabled(code);
        redirectUri.setEnabled(code);
        cards.show(cardPanel, card);
    }

    private void setEditorEnabled(boolean enabled) {
        nameField.setEnabled(enabled);
        typeBox.setEnabled(enabled);
        cardPanel.setVisible(enabled);
    }

    private String uniqueName(String requested, int ownIndex) {
        String base = requested == null || requested.isBlank() ? "profile" : requested.trim();
        Set<String> taken = new HashSet<>();
        for (int i = 0; i < working.size(); i++) {
            if (i != ownIndex) {
                taken.add(working.get(i).name());
            }
        }
        String name = base;
        for (int n = 2; taken.contains(name); n++) {
            name = base + " (" + n + ")";
        }
        return name;
    }

    private static JPanel form(String[] labels, java.awt.Component... fields) {
        JPanel panel = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(2, 2, 2, 2);
        c.anchor = GridBagConstraints.WEST;
        for (int i = 0; i < fields.length; i++) {
            c.gridx = 0;
            c.gridy = i;
            c.fill = GridBagConstraints.NONE;
            c.weightx = 0;
            panel.add(new JLabel(labels[i]), c);
            c.gridx = 1;
            c.fill = GridBagConstraints.HORIZONTAL;
            c.weightx = 1;
            panel.add(fields[i], c);
        }
        return panel;
    }

    private static JButton button(String label, Runnable action) {
        JButton b = new JButton(label);
        b.addActionListener(e -> action.run());
        return b;
    }
}
