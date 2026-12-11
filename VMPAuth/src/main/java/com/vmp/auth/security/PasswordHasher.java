package com.vmp.auth.security;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Argon2id password hashing. Passwords are never encrypted or stored in plaintext.
 */
public final class PasswordHasher {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;
    private static final Pattern HEADER = Pattern.compile("m=(\\d+),t=(\\d+),p=(\\d+)");

    private PasswordHasher() {
    }

    public static String hash(char[] password, int memoryKiB, int iterations, int parallelism) {
        if (memoryKiB < 19456 || memoryKiB > 65536 || iterations < 2 || iterations > 5
                || parallelism != 1) {
            throw new IllegalArgumentException("VMPAuth Argon2id parameters are outside the permitted safety limits.");
        }
        byte[] salt = new byte[SALT_BYTES];
        RANDOM.nextBytes(salt);
        byte[] hash = null;
        try {
            hash = derive(password, salt, memoryKiB, iterations, parallelism);
            return "argon2id$v=19$m=" + memoryKiB + ",t=" + iterations + ",p=" + parallelism
                    + "$" + Base64.getEncoder().withoutPadding().encodeToString(salt)
                    + "$" + Base64.getEncoder().withoutPadding().encodeToString(hash);
        } finally {
            java.util.Arrays.fill(salt, (byte) 0);
            if (hash != null) {
                java.util.Arrays.fill(hash, (byte) 0);
            }
        }
    }

    public static boolean verify(char[] password, String encoded) {
        if (encoded == null || encoded.length() > 512) {
            return false;
        }

        byte[] salt = null;
        byte[] expected = null;
        byte[] actual = null;
        try {
            String[] parts = encoded.split("\\$");
            if (parts.length != 5 || !"argon2id".equals(parts[0]) || !"v=19".equals(parts[1])) {
                return false;
            }

            Matcher matcher = HEADER.matcher(parts[2]);
            if (!matcher.matches()) {
                return false;
            }

            int memoryKiB = Integer.parseInt(matcher.group(1));
            int iterations = Integer.parseInt(matcher.group(2));
            int parallelism = Integer.parseInt(matcher.group(3));
            salt = Base64.getDecoder().decode(parts[3]);
            expected = Base64.getDecoder().decode(parts[4]);

            if (salt.length < 16 || salt.length > 64 || expected.length != HASH_BYTES
                    || memoryKiB < 8192 || memoryKiB > 65536
                    || iterations < 1 || iterations > 5
                    || parallelism != 1) {
                return false;
            }

            actual = derive(password, salt, memoryKiB, iterations, parallelism);
            return MessageDigest.isEqual(expected, actual);
        } catch (IllegalArgumentException ex) {
            return false;
        } finally {
            if (actual != null) {
                java.util.Arrays.fill(actual, (byte) 0);
            }
            if (expected != null) {
                java.util.Arrays.fill(expected, (byte) 0);
            }
            if (salt != null) {
                java.util.Arrays.fill(salt, (byte) 0);
            }
        }
    }

    private static byte[] derive(char[] password, byte[] salt, int memoryKiB, int iterations, int parallelism) {
        Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(memoryKiB)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build();

        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        byte[] result = new byte[HASH_BYTES];
        try {
            generator.init(parameters);
            generator.generateBytes(password, result);
            return result;
        } catch (RuntimeException exception) {
            java.util.Arrays.fill(result, (byte) 0);
            throw exception;
        } finally {
            parameters.clear();
        }
    }
}
