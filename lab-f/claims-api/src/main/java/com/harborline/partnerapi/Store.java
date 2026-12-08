package com.harborline.partnerapi;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The API's data: in memory, seeded at start (restart the lab to reset it).
 *
 * Canaries (HL-PAn-...) are values that reach a response through exactly one
 * planted flaw, so a scan's evidence can be checked (lab-f/verify.py).
 */
public final class Store {
    public static final class Claim {
        public long id;
        public String owner;
        public String title;
        public String description;
        public double amount;
        public String status;          // submitted, approved, settled
        public Double approvedAmount;
        public Map<String, Object> counterparty = new LinkedHashMap<>();
        public Map<String, Object> assessment = new LinkedHashMap<>();
    }

    public static final class Attachment {
        public long id;
        public long claimId;
        public String name;
        public String note;
    }

    public static final class Payout {
        public long id;
        public long claimId;
        public String owner;
        public double amount;
        public Double approvedAmount;
        public String iban;
        public String memo;
    }

    public static final Map<Long, Claim> CLAIMS = new LinkedHashMap<>();
    public static final Map<Long, Attachment> ATTACHMENTS = new LinkedHashMap<>();
    public static final List<Payout> PAYOUTS = new ArrayList<>();
    public static final Map<String, String> IBANS = new LinkedHashMap<>();

    private static final AtomicLong CLAIM_IDS = new AtomicLong(1001);
    private static final AtomicLong ATTACHMENT_IDS = new AtomicLong(501);
    private static final AtomicLong PAYOUT_IDS = new AtomicLong(9001);

    private Store() {
    }

    public static synchronized Claim newClaim(String owner, String title, String description, double amount) {
        Claim claim = new Claim();
        claim.id = CLAIM_IDS.getAndIncrement();
        claim.owner = owner;
        claim.title = title;
        claim.description = description;
        claim.amount = amount;
        claim.status = "submitted";
        claim.assessment.put("adjuster", "unassigned");
        claim.assessment.put("internalNotes", "");
        CLAIMS.put(claim.id, claim);
        return claim;
    }

    public static synchronized Attachment newAttachment(long claimId, String name, String note) {
        Attachment attachment = new Attachment();
        attachment.id = ATTACHMENT_IDS.getAndIncrement();
        attachment.claimId = claimId;
        attachment.name = name;
        attachment.note = note;
        ATTACHMENTS.put(attachment.id, attachment);
        return attachment;
    }

    public static synchronized Payout newPayout(Claim claim, double amount, String memo) {
        Payout payout = new Payout();
        payout.id = PAYOUT_IDS.getAndIncrement();
        payout.claimId = claim.id;
        payout.owner = claim.owner;
        payout.amount = amount;
        payout.approvedAmount = claim.approvedAmount;
        payout.iban = IBANS.getOrDefault(claim.owner, "");
        payout.memo = memo;
        PAYOUTS.add(payout);
        return payout;
    }

    private static Claim seed(String owner, String title, String description, double amount, String status,
                              Double approved, String otherParty, String otherIban, String notes) {
        Claim claim = newClaim(owner, title, description, amount);
        claim.status = status;
        claim.approvedAmount = approved;
        if (otherParty != null) {
            claim.counterparty.put("name", otherParty);
            claim.counterparty.put("insurer", "Northgate Mutual");
            claim.counterparty.put("iban", otherIban);
        }
        claim.assessment.put("adjuster", "j.adjust@harborline.test");
        claim.assessment.put("internalNotes", notes);
        return claim;
    }

    static {
        IBANS.put("cust1", "GB29 HBRL 6016 1331 9268 19");
        IBANS.put("cust2", "GB82 HBRL 0120 0345 6789 01");
        IBANS.put("cust3", "GB11 HBRL 4455 6677 8899 00");

        Claim kitchen = seed("cust1", "Water damage, kitchen", "A burst pipe under the sink.", 1800.00, "submitted",
                null, "R. Vane (neighbour below)", "GB47 NGTM 2040 5512 7733 21",
                "Second water claim in 14 months: refer to the fraud desk before settling. Ref HL-PA4-c7d2a046.");
        seed("cust1", "Bicycle theft", "Stolen from the station rack.", 400.00, "approved", 400.00, null, null,
                "Lock receipt checked.");
        Claim windscreen = seed("cust2", "Windscreen", "Stone chip on the motorway.", 320.00, "submitted",
                null, "Glassline Repairs Ltd", "GB05 NGTM 9081 2200 4417 60",
                "Garage quoted twice the usual rate: ask for a second quote. Ref HL-PA4-c7d2a046.");
        seed("cust2", "Storm damage, roof", "Tiles lost in the November storm.", 2500.00, "approved", 2500.00, null,
                null, "Survey matches the photos.");
        Claim settled = seed("cust3", "Flooded cellar", "Groundwater after heavy rain.", 7350.00, "settled", 7350.00,
                null, null, "Paid in full.");

        newAttachment(kitchen.id, "plumber-invoice.pdf", "Invoice of the emergency plumber");
        newAttachment(windscreen.id, "chip-photo.jpg", "Photo taken at the roadside");
        newPayout(settled, 7350.00, "Settlement of claim " + settled.id + ", approved by the regional desk. Ref HL-PA2-8f31b6e4.");
    }
}
