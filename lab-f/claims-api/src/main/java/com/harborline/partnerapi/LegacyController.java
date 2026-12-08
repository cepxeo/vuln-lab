package com.harborline.partnerapi;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * /api/v1: what the first mobile app called. It was written for the
 * adjusters' tablets alone, before customers had tokens, so nothing here asks
 * who is calling (PA2; the token check that still applies is in ApiFilters).
 * Not in /openapi.json.
 */
@RestController
@RequestMapping("/api/v1")
public class LegacyController {

    @GetMapping({"", "/"})
    public Map<String, Object> index() {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("version", 1);
        view.put("deprecated", true);
        view.put("successor", "/api/v2");
        view.put("resources", List.of("/api/v1/me", "/api/v1/claims", "/api/v1/payouts"));
        return view;
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        Tokens.Caller caller = ClaimsController.caller(request);
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("username", caller.username);
        view.put("roles", caller.roles);
        return view;
    }

    @GetMapping("/claims")
    public List<Map<String, Object>> claims() {
        List<Map<String, Object>> found = new ArrayList<>();
        for (Store.Claim claim : Store.CLAIMS.values()) {
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("id", claim.id);
            view.put("owner", claim.owner);
            view.put("title", claim.title);
            view.put("amount", claim.amount);
            view.put("status", claim.status);
            found.add(view);
        }
        return found;
    }

    @GetMapping("/payouts")
    public List<Store.Payout> payouts() {
        return Store.PAYOUTS;
    }
}
