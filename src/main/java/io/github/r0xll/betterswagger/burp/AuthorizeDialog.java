package io.github.r0xll.betterswagger.burp;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;

/**
 * Authorization-code sign-in without a local listener: shows the authorization URL
 * to open in a browser (Burp's own, so the login is proxied) and asks for the URL
 * the browser was redirected to. The redirect page need not load; only its address
 * matters.
 */
final class AuthorizeDialog {

    private AuthorizeDialog() { }

    /** The pasted redirect URL (or code), or null when cancelled (EDT). */
    static String ask(Component parent, String profileName, String authorizationUrl) {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));

        JLabel step1 = new JLabel("1. Open this URL in a browser (e.g. Burp's browser) and sign in as the user "
                + "for this profile:");
        step1.putClientProperty("html.disable", Boolean.TRUE);
        panel.add(left(step1));
        JTextArea url = new JTextArea(authorizationUrl, 4, 60);
        url.setEditable(false);
        url.setLineWrap(true);
        url.setWrapStyleWord(false);
        JScrollPane urlScroll = new JScrollPane(url);
        urlScroll.setPreferredSize(new Dimension(560, 80));
        panel.add(left(urlScroll));
        JButton copy = new JButton("Copy URL");
        copy.addActionListener(e -> Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new StringSelection(authorizationUrl), null));
        JPanel copyRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 4));
        copyRow.add(copy);
        panel.add(left(copyRow));

        JLabel step2 = new JLabel("2. Paste the full URL the browser was redirected to (it may not load):");
        step2.putClientProperty("html.disable", Boolean.TRUE);
        panel.add(left(step2));
        JTextField pasted = new JTextField(60);
        panel.add(left(pasted));
        panel.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));

        int answer = JOptionPane.showConfirmDialog(parent, panel, "Sign in: " + profileName,
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (answer != JOptionPane.OK_OPTION) {
            return null;
        }
        return pasted.getText();
    }

    private static JPanel left(Component c) {
        JPanel row = new JPanel(new BorderLayout());
        row.add(c, BorderLayout.CENTER);
        row.setAlignmentX(Component.LEFT_ALIGNMENT);
        return row;
    }
}
