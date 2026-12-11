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
    void verifiesAuthMeSha256LegacyHashFormat() {
        String legacyHash = "$SHA$11aa0706173d7272$dbba96681c2ae4e0bfdf226d70fbbc5e4ee3d8071faa613bc533fe8a64817d10";
        assertTrue(PasswordHasher.verifyAuthMeSha256("password".toCharArray(), legacyHash));
        assertFalse(PasswordHasher.verifyAuthMeSha256("wrong-password".toCharArray(), legacyHash));
        assertFalse(PasswordHasher.verifyAuthMeSha256("password".toCharArray(), "$SHA$invalid$hash"));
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
