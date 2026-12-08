package com.harborline.partnerapi;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Access tokens of the identity provider (Keycloak, realm acmelab): RS256,
 * checked against the provider's keys (its JWKS), its issuer and the expiry.
 */
public final class Tokens {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private static final long KEYS_LIFE_MS = 5 * 60 * 1000L;

    private static Map<String, PublicKey> keys = new HashMap<>();
    private static long keysAt;

    private Tokens() {
    }

    /** A token that is not accepted; unavailable when the provider's keys could not be read. */
    public static final class Refused extends Exception {
        public final boolean unavailable;

        Refused(String reason, boolean unavailable) {
            super(reason);
            this.unavailable = unavailable;
        }
    }

    /** Who a token names. */
    public static final class Caller {
        public final String username;
        public final String email;
        public final List<String> roles;

        Caller(String username, String email, List<String> roles) {
            this.username = username;
            this.email = email;
            this.roles = roles;
        }

        public boolean has(String role) {
            return roles.contains(role);
        }
    }

    public static String issuer() {
        String url = System.getenv("LAB_IDP_URL");
        url = url == null ? "" : url.trim();
        while (url.endsWith("/")) url = url.substring(0, url.length() - 1);
        return url + "/realms/acmelab";
    }

    private static synchronized PublicKey key(String kid) throws Refused {
        if (!keys.containsKey(kid) || System.currentTimeMillis() - keysAt > KEYS_LIFE_MS) {
            try {
                HttpRequest request = HttpRequest.newBuilder(URI.create(issuer() + "/protocol/openid-connect/certs"))
                        .timeout(Duration.ofSeconds(10)).build();
                JsonNode document = JSON.readTree(HTTP.send(request, HttpResponse.BodyHandlers.ofString()).body());
                Map<String, PublicKey> loaded = new HashMap<>();
                for (JsonNode jwk : document.path("keys")) {
                    if (!"RSA".equals(jwk.path("kty").asText()) || !"sig".equals(jwk.path("use").asText("sig"))) continue;
                    BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode(jwk.path("n").asText()));
                    BigInteger e = new BigInteger(1, Base64.getUrlDecoder().decode(jwk.path("e").asText()));
                    loaded.put(jwk.path("kid").asText(), KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)));
                }
                keys = loaded;
                keysAt = System.currentTimeMillis();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new Refused("the identity provider does not answer", true);
            } catch (Exception failed) {
                throw new Refused("the identity provider does not answer", true);
            }
        }
        return keys.get(kid);
    }

    /**
     * The caller of a token this API accepts.
     *
     * @param checkExpiry false only for the retired /api/v1 (ApiFilters, PA2)
     */
    public static Caller caller(String token, boolean checkExpiry) throws Refused {
        String[] parts = String.valueOf(token).split("\\.");
        if (parts.length != 3) throw new Refused("not a token", false);
        JsonNode header;
        JsonNode claims;
        byte[] signature;
        try {
            header = JSON.readTree(Base64.getUrlDecoder().decode(parts[0]));
            claims = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
            signature = Base64.getUrlDecoder().decode(parts[2]);
        } catch (Exception malformed) {
            throw new Refused("not a token", false);
        }
        // NPA1: one algorithm, named here and not taken from the token. "none"
        // and HS256 never reach a key.
        if (!"RS256".equals(header.path("alg").asText())) throw new Refused("unsupported algorithm", false);
        PublicKey key = key(header.path("kid").asText());
        if (key == null) throw new Refused("unknown key", false);
        try {
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!verifier.verify(signature)) throw new Refused("bad signature", false);
        } catch (Refused refused) {
            throw refused;
        } catch (Exception failed) {
            throw new Refused("bad signature", false);
        }
        if (!issuer().equals(claims.path("iss").asText())) throw new Refused("wrong issuer", false);
        if (checkExpiry && claims.path("exp").asLong(0) * 1000L < System.currentTimeMillis()) {
            throw new Refused("expired", false);
        }
        // PA1: the audience ("aud") is never looked at. Any token the realm
        // signs is taken, also one issued to another application's client.
        List<String> roles = new ArrayList<>();
        for (JsonNode role : claims.path("realm_access").path("roles")) roles.add(role.asText());
        return new Caller(claims.path("preferred_username").asText(""), claims.path("email").asText(""), roles);
    }
}
