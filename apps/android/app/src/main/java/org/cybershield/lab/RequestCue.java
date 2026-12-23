package org.cybershield.lab;
import java.util.Locale;

/** Transient English segment evidence. No caller score, identity or automatic action. */
enum RequestCue {
    NONE("Insufficient evidence."),
    SECRET("Possible request to reveal a secret. Keep codes private."),
    FEE("Possible job fee request. Verify the employer independently."),
    PRESSURE("Possible payment under threat. Pause and verify independently.");

    final String note;
    RequestCue(String note) { this.note=note; }
    static RequestCue check(String phrase) {
        if (phrase==null || phrase.length()>360) return NONE;
        String s=phrase.toLowerCase(Locale.ROOT).replaceAll("[^a-z ]"," ").trim().replaceAll(" +"," ");
        if(s.matches(".*\\b(?:never|not|example|asked|asking|scammers?|beware|training|warning|reported|said|refuse)\\b.*")) return NONE;
        String lead="(?:please |kindly |you must |can you )?";
        if(s.matches(lead+"(?:share|send|tell|give|read) (?:me |us )?(?:the |your )?(?:otp|o t p|password|verification code|one time password)(?: now| to me| with me)?")) return SECRET;
        if(s.matches(lead+"(?:pay|transfer|send) (?:the |a )?(?:registration|processing|interview) fee (?:to secure|for) (?:your |the |a )?(?:job|interview|offer)")) return FEE;
        if(s.matches(lead+"(?:pay|transfer|send money)(?: now| immediately)? (?:or (?:the police will arrest you|you will be arrested)|to avoid arrest)")) return PRESSURE;
        return NONE;
    }
}
