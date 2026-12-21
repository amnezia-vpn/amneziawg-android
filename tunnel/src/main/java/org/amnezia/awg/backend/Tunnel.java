/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import org.amnezia.awg.util.NonNullForAll;

import java.util.regex.Pattern;

/**
 * Represents an AmneziaWG tunnel.
 */

@NonNullForAll
public interface Tunnel {
    int NAME_MAX_LENGTH = 15;
    int NAME_SUFFIX_MAX_LENGTH = 5;
    int NAME_BASE_MAX_LENGTH = NAME_MAX_LENGTH - NAME_SUFFIX_MAX_LENGTH;
    String NAME_FALLBACK = "tunnel";
    String NAME_SPECIAL_CHARACTERS = "_=+.-";
    String NAME_VALID_CHARACTERS = "a-zA-Z0-9" + NAME_SPECIAL_CHARACTERS;
    Pattern NAME_PATTERN = Pattern.compile("[" + NAME_VALID_CHARACTERS + "]{1," + NAME_MAX_LENGTH + "}");
    Pattern INVALID_NAME_CHARS_PATTERN = Pattern.compile("[^" + NAME_VALID_CHARACTERS + "]+");

    static boolean isNameInvalid(final CharSequence name) {
        return !NAME_PATTERN.matcher(name).matches();
    }

    static boolean isNameCharacterValid(final char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                || NAME_SPECIAL_CHARACTERS.indexOf(c) >= 0;
    }

    /**
     * Convert a filename into a valid tunnel name by replacing runs of invalid characters with a
     * dash and truncating to {@link #NAME_BASE_MAX_LENGTH} so a suffix can be appended on collision.
     * Trailing dashes are trimmed. Returns an empty string when no usable name remains; callers
     * should use {@link #NAME_FALLBACK} and {@link #withSuffix} in that case.
     */
    static String sanitizeName(final CharSequence name) {
        String sanitized = INVALID_NAME_CHARS_PATTERN.matcher(name).replaceAll("-");
        if (sanitized.length() > NAME_BASE_MAX_LENGTH)
            sanitized = sanitized.substring(0, NAME_BASE_MAX_LENGTH);
        while (sanitized.endsWith("-"))
            sanitized = sanitized.substring(0, sanitized.length() - 1);
        if (sanitized.isEmpty() || sanitized.equals(".") || sanitized.equals("..")
                || sanitized.chars().allMatch(c -> c == '-'))
            return "";
        return sanitized;
    }

    /**
     * Append a numeric suffix to a name while keeping the result within {@link #NAME_MAX_LENGTH}.
     * The base is truncated to {@link #NAME_BASE_MAX_LENGTH}, so the first imported name and its
     * collided variants keep the same prefix regardless of how many digits the counter has.
     * Trailing dashes are trimmed from the base, and {@link #NAME_FALLBACK} is used when the base
     * has no usable content.
     */
    static String withSuffix(final CharSequence name, final String suffix) {
        final int maxBaseLength = Math.max(0,
                Math.min(NAME_BASE_MAX_LENGTH, NAME_MAX_LENGTH - suffix.length() - 1));
        String base = name.toString();
        if (base.length() > maxBaseLength)
            base = base.substring(0, maxBaseLength);
        while (base.endsWith("-"))
            base = base.substring(0, base.length() - 1);
        if (base.isEmpty() || base.equals(".") || base.equals("..")
                || base.chars().allMatch(c -> c == '-'))
            base = NAME_FALLBACK;
        return base + "-" + suffix;
    }

    /**
     * Get the name of the tunnel, which should always pass the !isNameInvalid test.
     *
     * @return The name of the tunnel.
     */
    String getName();

    /**
     * React to a change in state of the tunnel. Should only be directly called by Backend.
     *
     * @param newState The new state of the tunnel.
     */
    void onStateChange(State newState);

    /**
     * Enum class to represent all possible states of a {@link Tunnel}.
     */
    enum State {
        DOWN,
        TOGGLE,
        UP;

        /**
         * Get the state of a {@link Tunnel}
         *
         * @param running boolean indicating if the tunnel is running.
         * @return State of the tunnel based on whether or not it is running.
         */
        public static State of(final boolean running) {
            return running ? UP : DOWN;
        }
    }
}
