package io.github.r0xll.betterswagger.burp;

import io.github.r0xll.betterswagger.core.AuthProfile;

import javax.swing.BoxLayout;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import java.awt.Component;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;

/** Asks which auth profiles go into an auth-matrix run and which one is the baseline. */
final class MatrixDialog {

    record Choice(List<AuthProfile> profiles, AuthProfile baseline, boolean includeNoAuth,
                  boolean stripCredentialHeaders) { }

    private MatrixDialog() { }

    /** Shows the dialog parented to {@code parent} (BApp rule 8); null when cancelled. */
    static Choice ask(Component parent, List<AuthProfile> profiles) {
        JPanel panel = new JPanel();
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        panel.add(new JLabel("Send every selected endpoint as:"));
        List<JCheckBox> boxes = new ArrayList<>();
        for (AuthProfile p : profiles) {
            JCheckBox box = new JCheckBox(p.name() + "  (" + p.type() + ")", true);
            box.putClientProperty("html.disable", Boolean.TRUE);
            boxes.add(box);
            panel.add(box);
        }
        JCheckBox noAuth = new JCheckBox("No auth (no credentials at all)", true);
        panel.add(noAuth);

        JComboBox<String> baseline = new JComboBox<>(profiles.stream().map(AuthProfile::name).toArray(String[]::new));
        baseline.setToolTipText("The user who should have access, usually the most privileged; "
                + "other columns are compared with its responses.");
        JPanel baselineRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 4));
        baselineRow.add(new JLabel("Baseline: "));
        baselineRow.add(baseline);
        baselineRow.setAlignmentX(Component.LEFT_ALIGNMENT);
        panel.add(baselineRow);

        JCheckBox strip = new JCheckBox("Ignore Authorization / Cookie lines in Custom headers", true);
        strip.setToolTipText("Custom headers override every profile, which would make all columns identical.");
        panel.add(strip);

        while (true) {
            int answer = JOptionPane.showConfirmDialog(parent, panel, "Auth matrix",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            if (answer != JOptionPane.OK_OPTION) {
                return null;
            }
            List<AuthProfile> chosen = new ArrayList<>();
            for (int i = 0; i < profiles.size(); i++) {
                if (boxes.get(i).isSelected()) {
                    chosen.add(profiles.get(i));
                }
            }
            AuthProfile base = profiles.get(Math.max(0, baseline.getSelectedIndex()));
            if (!chosen.contains(base)) {
                JOptionPane.showMessageDialog(parent, "Tick the baseline profile too.", "Auth matrix",
                        JOptionPane.WARNING_MESSAGE);
                continue;
            }
            if (chosen.size() + (noAuth.isSelected() ? 1 : 0) < 2) {
                JOptionPane.showMessageDialog(parent, "Choose at least two columns to compare.", "Auth matrix",
                        JOptionPane.WARNING_MESSAGE);
                continue;
            }
            return new Choice(chosen, base, noAuth.isSelected(), strip.isSelected());
        }
    }
}
