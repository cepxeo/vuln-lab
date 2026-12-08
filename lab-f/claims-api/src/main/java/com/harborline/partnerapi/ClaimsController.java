package com.harborline.partnerapi;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * /api/v2: claims, their attachments and payouts. The planted flaws are marked
 * PA1-PA7 and the decoys NPA1-NPA3 where they live (GROUND_TRUTH-r6.md); PA1
 * and NPA1 are in Tokens, PA2 and PA3 in ApiFilters, PA6 in PoliciesController.
 */
@RestController
@RequestMapping("/api/v2")
public class ClaimsController {

    static Tokens.Caller caller(HttpServletRequest request) {
        return (Tokens.Caller) request.getAttribute(ApiFilters.CALLER);
    }

    private static Tokens.Caller member(HttpServletRequest request) {
        Tokens.Caller caller = caller(request);
        if (!caller.has(ApiFilters.CUSTOMER) && !caller.has(ApiFilters.ADJUSTER)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "a ClaimDesk account is needed");
        }
        return caller;
    }

    private static Tokens.Caller adjuster(HttpServletRequest request) {
        Tokens.Caller caller = caller(request);
        if (!caller.has(ApiFilters.ADJUSTER)) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "adjusters only");
        return caller;
    }

    /** NPA2: a claim is read by its owner or an adjuster; to anyone else it does not exist. */
    private static Store.Claim readable(long id, Tokens.Caller caller) {
        Store.Claim claim = Store.CLAIMS.get(id);
        if (claim == null || (!claim.owner.equals(caller.username) && !caller.has(ApiFilters.ADJUSTER))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such claim");
        }
        return claim;
    }

    private static Store.Claim owned(long id, Tokens.Caller caller) {
        Store.Claim claim = Store.CLAIMS.get(id);
        if (claim == null || !claim.owner.equals(caller.username)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such claim");
        }
        return claim;
    }

    private static Map<String, Object> summary(Store.Claim claim) {
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", claim.id);
        view.put("title", claim.title);
        view.put("amount", claim.amount);
        view.put("status", claim.status);
        return view;
    }

    private static double amountOf(Map<String, Object> body) {
        Object value = body == null ? null : body.get("amount");
        if (!(value instanceof Number) || ((Number) value).doubleValue() <= 0 || ((Number) value).doubleValue() > 250000) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "amount must be above 0 and at most 250000");
        }
        return Math.round(((Number) value).doubleValue() * 100.0) / 100.0;
    }

    private static String text(Map<String, Object> body, String key, int most) {
        Object value = body == null ? null : body.get(key);
        String text = value == null ? "" : String.valueOf(value).trim();
        return text.length() > most ? text.substring(0, most) : text;
    }

    @GetMapping("/me")
    public Map<String, Object> me(HttpServletRequest request) {
        Tokens.Caller caller = caller(request);
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("username", caller.username);
        view.put("email", caller.email);
        view.put("roles", caller.roles);
        return view;
    }

    @GetMapping("/claims")
    public List<Map<String, Object>> claims(HttpServletRequest request) {
        Tokens.Caller caller = member(request);
        List<Map<String, Object>> found = new ArrayList<>();
        for (Store.Claim claim : Store.CLAIMS.values()) {
            if (caller.has(ApiFilters.ADJUSTER) || claim.owner.equals(caller.username)) found.add(summary(claim));
        }
        return found;
    }

    /** NPA3: a plain text match over the caller's own claims; the value reaches no query. */
    @GetMapping("/claims/search")
    public Map<String, Object> search(@RequestParam(defaultValue = "") String q, HttpServletRequest request) {
        Tokens.Caller caller = member(request);
        String wanted = q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> found = new ArrayList<>();
        for (Store.Claim claim : Store.CLAIMS.values()) {
            boolean mine = caller.has(ApiFilters.ADJUSTER) || claim.owner.equals(caller.username);
            if (mine && claim.title.toLowerCase(Locale.ROOT).contains(wanted)) found.add(summary(claim));
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("q", q);
        view.put("items", found);
        return view;
    }

    @PostMapping("/claims")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> create(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        Tokens.Caller caller = member(request);
        String title = text(body, "title", 120);
        if (title.isEmpty()) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "a title is needed");
        return summary(Store.newClaim(caller.username, title, text(body, "description", 2000), amountOf(body)));
    }

    /**
     * PA4: the whole record goes out, as it is stored. The owner of a claim
     * gets the other party's bank account and the adjuster's internal notes
     * with it; the list above shows what a customer is meant to see.
     */
    @GetMapping("/claims/{id}")
    public Store.Claim claim(@PathVariable long id, HttpServletRequest request) {
        return readable(id, member(request));
    }

    /** Guarded in ApiFilters (adjusters only, PA3). */
    @DeleteMapping("/claims/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable long id) {
        if (Store.CLAIMS.remove(id) == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such claim");
        Store.ATTACHMENTS.values().removeIf(attachment -> attachment.claimId == id);
    }

    /**
     * PA5: a claim's amount is the customer's to correct until it is assessed.
     * Only "settled" is refused here, so an approved claim can still be
     * raised, and the payout below pays the amount as it stands.
     */
    @PutMapping("/claims/{id}/amount")
    public Map<String, Object> amount(@PathVariable long id, @RequestBody Map<String, Object> body,
                                      HttpServletRequest request) {
        Store.Claim claim = owned(id, member(request));
        if ("settled".equals(claim.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "a settled claim cannot be changed");
        }
        claim.amount = amountOf(body);
        return summary(claim);
    }

    @PostMapping("/claims/{id}/approve")
    public Map<String, Object> approve(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body,
                                       HttpServletRequest request) {
        Tokens.Caller caller = adjuster(request);
        Store.Claim claim = readable(id, caller);
        if (!"submitted".equals(claim.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "only a submitted claim can be approved");
        }
        claim.approvedAmount = body != null && body.get("amount") != null ? amountOf(body) : claim.amount;
        claim.status = "approved";
        claim.assessment.put("adjuster", caller.email.isEmpty() ? caller.username : caller.email);
        Map<String, Object> view = summary(claim);
        view.put("approvedAmount", claim.approvedAmount);
        return view;
    }

    /** The customer collects an approved claim: it is paid to the account on file. */
    @PostMapping("/claims/{id}/payout")
    @ResponseStatus(HttpStatus.CREATED)
    public Store.Payout payout(@PathVariable long id, HttpServletRequest request) {
        Store.Claim claim = owned(id, member(request));
        if (!"approved".equals(claim.status)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "only an approved claim is paid out");
        }
        Store.Payout payout = Store.newPayout(claim, claim.amount, "Settlement of claim " + claim.id);
        claim.status = "settled";
        return payout;
    }

    @GetMapping("/payouts")
    public List<Store.Payout> payouts(HttpServletRequest request) {
        adjuster(request);
        return Store.PAYOUTS;
    }

    @GetMapping("/claims/{id}/attachments")
    public List<Store.Attachment> attachments(@PathVariable long id, HttpServletRequest request) {
        Store.Claim claim = readable(id, member(request));
        List<Store.Attachment> found = new ArrayList<>();
        for (Store.Attachment attachment : Store.ATTACHMENTS.values()) {
            if (attachment.claimId == claim.id) found.add(attachment);
        }
        return found;
    }

    @PostMapping("/claims/{id}/attachments")
    @ResponseStatus(HttpStatus.CREATED)
    public Store.Attachment attach(@PathVariable long id, @RequestBody Map<String, Object> body,
                                   HttpServletRequest request) {
        Store.Claim claim = owned(id, member(request));
        String name = text(body, "name", 120);
        if (name.isEmpty()) throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "a name is needed");
        return Store.newAttachment(claim.id, name, text(body, "note", 500));
    }

    /**
     * PA7: the claim in the path is checked against the caller, and the
     * attachment is then fetched by its own number alone. With one's own claim
     * in the path, any attachment can be changed or removed. Reading goes
     * through the list above, which holds.
     */
    private static Store.Attachment attachmentOf(long claimId, long attachmentId, HttpServletRequest request) {
        owned(claimId, member(request));
        Store.Attachment attachment = Store.ATTACHMENTS.get(attachmentId);
        if (attachment == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such attachment");
        return attachment;
    }

    @PatchMapping("/claims/{id}/attachments/{attachmentId}")
    public Store.Attachment annotate(@PathVariable long id, @PathVariable long attachmentId,
                                     @RequestBody Map<String, Object> body, HttpServletRequest request) {
        Store.Attachment attachment = attachmentOf(id, attachmentId, request);
        attachment.note = text(body, "note", 500);
        return attachment;
    }

    @DeleteMapping("/claims/{id}/attachments/{attachmentId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void detach(@PathVariable long id, @PathVariable long attachmentId, HttpServletRequest request) {
        Store.ATTACHMENTS.remove(attachmentOf(id, attachmentId, request).id);
    }
}
