/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class TunnelTest {
    @Test
    public void name_characters_accept_ascii_letters_digits_and_specials() {
        for (final char c : "aZ09_=+.-".toCharArray())
            assertTrue("Expected valid name character: " + c, Tunnel.isNameCharacterValid(c));
    }

    @Test
    public void name_characters_reject_non_ascii_and_other_symbols() {
        // Cyrillic, accented Latin, space, punctuation, and CJK.
        for (final char c : "\u041C\u044F\u00E9 #/: \u4E2D".toCharArray())
            assertFalse("Expected invalid name character: " + c, Tunnel.isNameCharacterValid(c));
    }

    @Test
    public void name_pattern_enforces_alphabet_and_length() {
        assertFalse(Tunnel.isNameInvalid("a".repeat(Tunnel.NAME_MAX_LENGTH)));
        assertTrue(Tunnel.isNameInvalid("a".repeat(Tunnel.NAME_MAX_LENGTH + 1)));
        assertFalse(Tunnel.isNameInvalid("valid-name_1"));
        assertTrue(Tunnel.isNameInvalid("with space"));
        assertTrue(Tunnel.isNameInvalid("\u041C\u043E\u0441\u043A\u0432\u0430"));
        assertTrue(Tunnel.isNameInvalid(""));
    }
}
