package com.nuvio.usbprobe;

import android.content.Context;
import java.util.Arrays;

/** Ephemeral input, passed directly to native code. Never serialized into a diagnostic or Bundle. */
final class InstallRequest {
    final String email;
    final char[] password;
    final String cacheDirectory;
    final PairingStore signingStore;
    /** Nuvio Z Debug instead of Nuvio Z. Read by native code (installer.rs). */
    final boolean debugBuild;
    /** "Add it again": no account, only Nuvio Z's connection file (native mode 9). */
    final boolean handoffOnly;
    /** Repair: only over the copy already there, signed by the same account. Read by native code. */
    final boolean repair;
    InstallRequest(Context context, String email, char[] password) { this(context, email, password, true, false); }
    InstallRequest(Context context, String email, char[] password, boolean debugBuild, boolean repair) {
        this(context, email, password, debugBuild, repair, false);
    }
    static InstallRequest forHandoff(Context context, boolean debugBuild) {
        return new InstallRequest(context, "", new char[0], debugBuild, false, true);
    }
    private InstallRequest(Context context, String email, char[] password, boolean debugBuild, boolean repair, boolean handoffOnly) {
        this.repair = repair;
        this.debugBuild = debugBuild;
        this.handoffOnly = handoffOnly;
        this.email = email.trim().toLowerCase(java.util.Locale.ROOT);
        this.password = password;
        this.cacheDirectory = new java.io.File(context.getCacheDir(), "install-proof").getAbsolutePath();
        this.signingStore = new PairingStore(context, "usb-signing-v1");
    }
    void erase() { Arrays.fill(password, '\0'); }
}
