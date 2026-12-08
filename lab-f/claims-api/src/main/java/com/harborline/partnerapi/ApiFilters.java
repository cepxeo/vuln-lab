package com.harborline.partnerapi;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * What every request passes before a controller, in this order: the token
 * (who is calling), the role guard (what only an adjuster may do), the method
 * override (for clients behind proxies that pass GET and POST only).
 */
@Configuration
public class ApiFilters {
    public static final String CALLER = "partnerapi.caller";
    public static final String CUSTOMER = "claims-customer";
    public static final String ADJUSTER = "claims-adjuster";

    private static final Pattern ONE_CLAIM = Pattern.compile("^/api/v2/claims/\\d+/?$");
    private static final List<String> OVERRIDES = List.of("PUT", "PATCH", "DELETE");

    static void refuse(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"status\":" + status + ",\"message\":\"" + message + "\"}");
    }

    private static FilterRegistrationBean<OncePerRequestFilter> registration(OncePerRequestFilter filter, String name, int order) {
        FilterRegistrationBean<OncePerRequestFilter> bean = new FilterRegistrationBean<>(filter);
        bean.setName(name);
        bean.setOrder(order);
        bean.addUrlPatterns("/*");
        return bean;
    }

    @Bean
    public FilterRegistrationBean<OncePerRequestFilter> tokenFilterRegistration() {
        return registration(tokenFilter(), "tokenFilter", 1);
    }

    private static OncePerRequestFilter tokenFilter() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                String path = request.getRequestURI();
                if (!path.startsWith("/api/")) {
                    chain.doFilter(request, response);
                    return;
                }
                if ("OPTIONS".equals(request.getMethod())) {
                    response.setStatus(204);
                    response.setHeader("Access-Control-Allow-Origin", "https://partners.harborline.test");
                    response.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE");
                    response.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-HTTP-Method-Override");
                    return;
                }
                String header = String.valueOf(request.getHeader("Authorization"));
                if (!header.regionMatches(true, 0, "Bearer ", 0, 7)) {
                    response.setHeader("WWW-Authenticate",
                            "Bearer realm=\"acmelab\", authorization_uri=\"" + Tokens.issuer() + "\"");
                    refuse(response, 401, "an access token is needed");
                    return;
                }
                // PA2: /api/v1 was retired when the mobile app moved to v2, and is
                // still routed. Its tokens are not checked for expiry (the old app
                // could not renew them), and its controller asks for no role.
                boolean retired = path.equals("/api/v1") || path.startsWith("/api/v1/");
                try {
                    request.setAttribute(CALLER, Tokens.caller(header.substring(7).trim(), !retired));
                } catch (Tokens.Refused refused) {
                    if (refused.unavailable) {
                        refuse(response, 503, refused.getMessage());
                    } else {
                        response.setHeader("WWW-Authenticate",
                                "Bearer realm=\"acmelab\", authorization_uri=\"" + Tokens.issuer() + "\"");
                        refuse(response, 401, "the access token is not accepted");
                    }
                    return;
                }
                if (!retired) response.setHeader("Link", "</api/v1>; rel=\"predecessor-version\"");
                chain.doFilter(request, response);
            }
        };
    }

    @Bean
    public FilterRegistrationBean<OncePerRequestFilter> roleGuardFilterRegistration() {
        return registration(roleGuardFilter(), "roleGuardFilter", 2);
    }

    private static OncePerRequestFilter roleGuardFilter() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                Tokens.Caller caller = (Tokens.Caller) request.getAttribute(CALLER);
                // Deleting a claim is for adjusters. PA3: the method is read here,
                // before the override below changes it.
                if (caller != null && "DELETE".equals(request.getMethod())
                        && ONE_CLAIM.matcher(request.getRequestURI()).matches() && !caller.has(ADJUSTER)) {
                    refuse(response, 403, "adjusters only");
                    return;
                }
                chain.doFilter(request, response);
            }
        };
    }

    @Bean
    public FilterRegistrationBean<OncePerRequestFilter> methodOverrideFilterRegistration() {
        return registration(methodOverrideFilter(), "methodOverrideFilter", 3);
    }

    private static OncePerRequestFilter methodOverrideFilter() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                String wanted = request.getHeader("X-HTTP-Method-Override");
                if ("POST".equals(request.getMethod()) && wanted != null
                        && OVERRIDES.contains(wanted.trim().toUpperCase(Locale.ROOT))) {
                    final String method = wanted.trim().toUpperCase(Locale.ROOT);
                    chain.doFilter(new HttpServletRequestWrapper(request) {
                        @Override
                        public String getMethod() {
                            return method;
                        }
                    }, response);
                    return;
                }
                chain.doFilter(request, response);
            }
        };
    }
}
