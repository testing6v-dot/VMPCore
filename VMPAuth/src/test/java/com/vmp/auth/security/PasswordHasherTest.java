package com.vmp.auth.security;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class PasswordHasherTest {
    @Test
    void hashesAndVerifiesPasswordsWithoutStoringPlaintext() {
        char[] password = "VMP-strong-passphrase-2026".toCharArray();
        try {
            String encoded = PasswordHasher.hash(password, 19456, 2, 1);

            assertTrue(encoded.startsWith("argon2id$v=19$m=19456,t=2,p=1$"));
            assertFalse(encoded.contains(new String(password)));
            assertTrue(PasswordHasher.verify(password, encoded));
            assertFalse(PasswordHasher.verify("wrong-passphrase-2026".toCharArray(), encoded));
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    @Test
    void refusesUnsafeArgon2Parameters() {
        char[] password = "VMP-strong-passphrase-2026".toCharArray();
        try {
            assertThrows(IllegalArgumentException.class,
                    () -> PasswordHasher.hash(password, 1024, 1, 1));
        } finally {
            Arrays.fill(password, '\0');
        }
    }
}
