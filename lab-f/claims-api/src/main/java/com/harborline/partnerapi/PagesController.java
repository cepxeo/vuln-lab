package com.harborline.partnerapi;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/** What needs no token: the health check, the API's description and the console page. */
@RestController
public class PagesController {

    @GetMapping("/healthz")
    public Map<String, Object> healthz() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("service", "claimdesk-partner-api");
        view.put("ok", true);
        return view;
    }

    @GetMapping("/")
    public Map<String, Object> index() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("service", "ClaimDesk Partner API");
        view.put("version", "2.1.0");
        view.put("spec", "/openapi.json");
        view.put("console", "/console");
        view.put("sign_in", Tokens.issuer());
        return view;
    }

    @GetMapping(value = "/openapi.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Resource> spec() {
        return ResponseEntity.ok(new ClassPathResource("pages/openapi.json"));
    }

    @GetMapping(value = "/console", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<Resource> console() {
        return ResponseEntity.ok(new ClassPathResource("pages/console.html"));
    }

    @GetMapping("/console/config.json")
    public Map<String, Object> consoleConfig() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("issuer", Tokens.issuer());
        view.put("client_id", "claims-web");
        view.put("storage_key", "claims.token");
        view.put("title", "ClaimDesk Partner API");
        view.put("me", "/api/v2/me");
        return view;
    }
}
