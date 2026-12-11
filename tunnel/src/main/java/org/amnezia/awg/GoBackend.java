package org.amnezia.awg;

import androidx.annotation.Nullable;

/**
 * JNI bridge to the Rust tunnel library ({@code libawg_tunnel.so}).
 *
 * <p>Kept under its historical class name because Kotlin/Java call sites and the
 * exported {@code Java_org_amnezia_awg_GoBackend_*} symbols use it.
 */
public class GoBackend {
    @Nullable
    public static native String awgGetConfig(int handle);

    public static native int awgGetSocketV4(int handle);

    public static native int awgGetSocketV6(int handle);

    public static native void awgTurnOff(int handle);

    public static native int awgTurnOn(String ifName, int tunFd, String settings);

    public static native String awgVersion();
}
