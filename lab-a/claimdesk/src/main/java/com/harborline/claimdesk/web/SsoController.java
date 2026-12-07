package com.harborline.claimdesk.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Single sign-on through the lab's identity provider (LAB_AUTH=sso, LabAuth):
 * the authorization code flow of OpenID Connect, ending in the same SID
 * session as the form. Not a planted flaw: the state is checked, the code is
 * exchanged server to server, and the account is looked up with a bound
 * parameter. An account the provider knows and ClaimDesk does not is refused.
 */
@Controller
public class SsoController {
    private static final String CLIENT_ID = "claimdesk";
    private static final long STATE_LIFE_MS = 10 * 60 * 1000L;
    private static final Map<String, String[]> STATES = new ConcurrentHashMap<>();
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    @Autowired
    private JdbcTemplate jdbc;

    @GetMapping("/sso/login")
    public String start(HttpServletRequest request) {
        if (!LabAuth.sso()) return "redirect:/login";
        String callback = request.getScheme() + "://" + request.getHeader("Host") + "/sso/callback";
        String state = Sessions.newId();
        STATES.put(state, new String[]{callback, String.valueOf(System.currentTimeMillis() + STATE_LIFE_MS)});
        return "redirect:" + LabAuth.idpRealm() + "/auth?response_type=code&scope=openid"
                + "&client_id=" + CLIENT_ID + "&state=" + state + "&redirect_uri=" + encoded(callback);
    }

    @GetMapping("/sso/callback")
    public String finish(@RequestParam(required = false) String code,
                         @RequestParam(required = false) String state,
                         HttpServletResponse resp,
                         Model model) {
        model.addAttribute("sso", LabAuth.sso());
        String[] started = state == null ? null : STATES.remove(state);
        if (!LabAuth.sso() || code == null || started == null || System.currentTimeMillis() > Long.parseLong(started[1])) {
            model.addAttribute("error", "The single sign-on did not complete. Start again.");
            return "login";
        }
        String username = null;
        try {
            String form = "grant_type=authorization_code&code=" + encoded(code) + "&redirect_uri=" + encoded(started[0])
                    + "&client_id=" + CLIENT_ID + "&client_secret=" + encoded(LabAuth.idpClientSecret());
            HttpResponse<String> token = HTTP.send(HttpRequest.newBuilder(URI.create(LabAuth.idpRealm() + "/token"))
                    .timeout(Duration.ofSeconds(15)).header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form)).build(), HttpResponse.BodyHandlers.ofString());
            JsonNode access = JSON.readTree(token.body()).get("access_token");
            if (token.statusCode() == 200 && access != null) {
                HttpResponse<String> info = HTTP.send(HttpRequest.newBuilder(URI.create(LabAuth.idpRealm() + "/userinfo"))
                        .timeout(Duration.ofSeconds(15)).header("Authorization", "Bearer " + access.asText())
                        .GET().build(), HttpResponse.BodyHandlers.ofString());
                JsonNode name = JSON.readTree(info.body()).get("preferred_username");
                if (info.statusCode() == 200 && name != null) username = name.asText();
            }
        } catch (Exception e) {
            username = null;
        }
        List<Map<String, Object>> rows = username == null ? List.of()
                : jdbc.queryForList("SELECT id, username, role, full_name FROM users WHERE username = ?", username);
        if (rows.isEmpty()) {
            model.addAttribute("error", "No ClaimDesk account belongs to that single sign-on user.");
            return "login";
        }
        Map<String, Object> r = rows.get(0);
        Sessions.User u = new Sessions.User();
        u.id = ((Number) r.get("id")).longValue();
        u.username = String.valueOf(r.get("username"));
        u.role = String.valueOf(r.get("role"));
        u.fullName = String.valueOf(r.get("full_name"));
        Cookie c = new Cookie("SID", Sessions.put(u));
        c.setPath("/");
        resp.addCookie(c);
        return "redirect:/dashboard";
    }

    private static String encoded(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
