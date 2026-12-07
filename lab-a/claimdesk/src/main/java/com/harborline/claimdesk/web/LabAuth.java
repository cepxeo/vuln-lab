package com.harborline.claimdesk.web;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The optional sign-in modes of the lab (auth/README.md), read from LAB_AUTH:
 * "local" (the default: the form alone), "totp" (a one-time code after the
 * password for the enrolled accounts), "sso" (single sign-on through the
 * lab's identity provider). Several can be given, comma separated. None of
 * them is a planted flaw, and the form and its flaws stay as they are.
 */
public final class LabAuth {
    private static final List<String> MODES = Arrays.asList(
            String.valueOf(System.getenv("LAB_AUTH") == null ? "local" : System.getenv("LAB_AUTH"))
                    .toLowerCase(Locale.ROOT).replace(" ", "").split(","));

    // The accounts with an authenticator, and its secret (base32, RFC 6238:
    // SHA-1, 6 digits, 30 seconds). Lab values, listed in auth/README.md.
    private static final Map<String, String> TOTP_SECRETS = new HashMap<>();
    static {
        TOTP_SECRETS.put("cust1", "FFNQKXTALQOJBVDUXVK7HEGLRKLSX5QB");
        TOTP_SECRETS.put("cust2", "PYPGDKEHFS3IIET3TCEKXRSJV2HWPBZV");
    }

    private static final int MAX_CODE_TRIES = 5;
    private static final long TICKET_LIFE_MS = 5 * 60 * 1000L;

    /** A password that was accepted and waits for its one-time code. */
    static final class Pending {
        Sessions.User user;
        long until;
        int tries;
    }

    private static final Map<String, Pending> PENDING = new ConcurrentHashMap<>();

    private LabAuth() {
    }

    public static boolean totp() {
        return MODES.contains("totp");
    }

    public static boolean sso() {
        return MODES.contains("sso") && !idpUrl().isEmpty();
    }

    /** The identity provider as the browser and this server reach it, no trailing slash. */
    public static String idpUrl() {
        String url = System.getenv("LAB_IDP_URL");
        if (url == null) return "";
        url = url.trim();
        while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
        return url;
    }

    public static String idpRealm() {
        return idpUrl() + "/realms/acmelab/protocol/openid-connect";
    }

    public static String idpClientSecret() {
        String secret = System.getenv("LAB_IDP_CLIENT_SECRET");
        return secret == null || secret.isEmpty() ? "V4Yy8hv4lPMZJnEgaNOA95" : secret;
    }

    public static boolean needsCode(String username) {
        return totp() && TOTP_SECRETS.containsKey(username);
    }

    public static String hold(Sessions.User user) {
        Pending pending = new Pending();
        pending.user = user;
        pending.until = System.currentTimeMillis() + TICKET_LIFE_MS;
        String ticket = Sessions.newId();
        PENDING.put(ticket, pending);
        return ticket;
    }

    /** The user of a ticket whose code is right; null otherwise. A ticket ends
     *  with its use, its fifth wrong code or after five minutes. */
    public static Sessions.User redeem(String ticket, String code) {
        Pending pending = ticket == null ? null : PENDING.get(ticket);
        if (pending == null) return null;
        if (System.currentTimeMillis() > pending.until || pending.tries >= MAX_CODE_TRIES) {
            PENDING.remove(ticket);
            return null;
        }
        pending.tries++;
        if (!codeMatches(TOTP_SECRETS.get(pending.user.username), code)) return null;
        PENDING.remove(ticket);
        return pending.user;
    }

    public static boolean waiting(String ticket) {
        return ticket != null && PENDING.containsKey(ticket);
    }

    static boolean codeMatches(String secret, String code) {
        if (secret == null || code == null) return false;
        String given = code.replaceAll("\\s", "");
        if (!given.matches("\\d{6}")) return false;
        long step = System.currentTimeMillis() / 1000L / 30L;
        for (long offset = -1; offset <= 1; offset++) {
            if (codeAt(secret, step + offset).equals(given)) return true;
        }
        return false;
    }

    static String codeAt(String secret, long step) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(base32(secret), "HmacSHA1"));
            byte[] digest = mac.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int offset = digest[digest.length - 1] & 0x0F;
            int number = ((digest[offset] & 0x7F) << 24) | ((digest[offset + 1] & 0xFF) << 16)
                    | ((digest[offset + 2] & 0xFF) << 8) | (digest[offset + 3] & 0xFF);
            return String.format("%06d", number % 1_000_000);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static byte[] base32(String text) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        String clean = text.toUpperCase(Locale.ROOT).replaceAll("[^A-Z2-7]", "");
        byte[] out = new byte[clean.length() * 5 / 8];
        int buffer = 0;
        int bits = 0;
        int index = 0;
        for (char c : clean.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                out[index++] = (byte) ((buffer >> bits) & 0xFF);
            }
        }
        return out;
    }
}
