/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.backend;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class TunnelNameSanitizerTest {
    @Test
    public void short_valid_names_are_unchanged() {
        assertEquals("valid-name", Tunnel.sanitizeName("valid-name"));
        assertEquals("a", Tunnel.sanitizeName("a"));
    }

    @Test
    public void names_are_truncated_to_base_length() {
        assertEquals("abcdefghij", Tunnel.sanitizeName("abcdefghijk"));
        assertEquals("long-name", Tunnel.sanitizeName("long-name-for-import-test"));
    }

    @Test
    public void trailing_dashes_are_trimmed() {
        assertEquals("a", Tunnel.sanitizeName("a-"));
        assertEquals("abcdefghij", Tunnel.sanitizeName("abcdefghij-"));
        assertEquals("long-name", Tunnel.sanitizeName("long-name-"));
    }

    @Test
    public void invalid_runs_collapse_to_a_single_dash() {
        assertEquals("my-office", Tunnel.sanitizeName("my  office\ttunnel!"));
        assertEquals("a-b", Tunnel.sanitizeName("a\uD83D\uDE42b"));
        assertEquals("name-with", Tunnel.sanitizeName("name with spaces"));
    }

    @Test
    public void non_ascii_names_have_no_usable_characters() {
        assertEquals("", Tunnel.sanitizeName("\u041C\u043E\u0441\u043A\u0432\u0430 \u0434\u043E\u043C"));
        assertEquals("", Tunnel.sanitizeName("\uD83D\uDE42\uD83D\uDE42"));
        assertEquals("-home", Tunnel.sanitizeName("\u041C\u043E\u0441\u043A\u0432\u0430 home"));
    }

    @Test
    public void empty_and_unusable_names_have_no_usable_characters() {
        assertEquals("", Tunnel.sanitizeName(""));
        assertEquals("", Tunnel.sanitizeName("."));
        assertEquals("", Tunnel.sanitizeName(".."));
        assertEquals("", Tunnel.sanitizeName("---"));
    }

    @Test
    public void numeric_suffix_keeps_names_valid_and_within_limit() {
        assertEquals("ok-2", Tunnel.withSuffix("ok", "2"));
        assertEquals("long-name-2", Tunnel.withSuffix("long-name-for-import-test", "2"));
        assertEquals("long-name-10", Tunnel.withSuffix("long-name-for-import-test", "10"));
        assertEquals("tunnel-1", Tunnel.withSuffix("", "1"));
        assertEquals("tunnel-1", Tunnel.withSuffix("----------", "1"));
        assertEquals("abcdefghij-2", Tunnel.withSuffix("abcdefghij-", "2"));
        assertEquals("same-prefi-2", Tunnel.withSuffix("same-prefix-col", "2"));
        assertEquals("same-prefi-10", Tunnel.withSuffix("same-prefix-col", "10"));
        for (final String suffix : new String[]{"2", "10", "999", "1000"}) {
            final String name = Tunnel.withSuffix("abcdefghijklmno", suffix);
            assertFalse(Tunnel.isNameInvalid(name));
            assertTrue(name.length() <= Tunnel.NAME_MAX_LENGTH);
        }
    }
}
