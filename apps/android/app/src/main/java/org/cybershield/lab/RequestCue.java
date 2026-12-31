package org.cybershield.lab;
import java.util.Locale;

/** Transient English segment evidence. No caller score, identity or automatic action. */
enum RequestCue {
    NONE("Insufficient evidence."),
    SECRET("Possible request to reveal a secret. Keep codes private."),
    FEE("Possible job fee request. Verify the employer independently."),
    REMOTE("Remote access request. Do not grant control of your device."),
    OFFER("Payment for a promised return. Verify the offer independently."),
    PRESSURE("Possible payment under threat. Pause and verify independently.");

    final String note;
    RequestCue(String note) { this.note=note; }
    static RequestCue check(String phrase) {
        if (phrase==null || phrase.length()>360) return NONE;
        String s=phrase.toLowerCase(Locale.ROOT).replaceAll("[^a-z ]"," ").trim().replaceAll(" +"," ");
        if(s.matches(".*\\b(?:never|not|example|asked|asking|scammers?|beware|training|warning|reported|said|refuse)\\b.*")) return NONE;
        if(s.matches(".*(?:tell|send|give|share|read) (?:me |us )?(?:the |your )?(?:otp|o t p|password|upi pin|cvv|c v v|card details|verification code)(?: you just received| now| with me)?")) return SECRET;
        if(s.matches(".*(?:transfer|pay|send) .*to (?:receive|secure) your (?:appointment letter|job offer)")) return FEE;
        if(s.matches(".*arrested unless you (?:immediately )?(?:transfer|send|pay) money.*")) return PRESSURE;
        if(s.matches(".*(?:install|download) (?:any desk|team viewer|this remote access app).*")) return REMOTE;
        if(s.matches(".*(?:send money|pay|deposit) .*guaranteed (?:investment )?returns.*")) return OFFER;
        String lead="(?:please |kindly |you must |can you )?";
        if(s.matches(lead+"(?:share|send|tell|give|read) (?:me |us )?(?:the |your )?(?:otp|o t p|password|verification code|one time password)(?: now| to me| with me)?")) return SECRET;
        if(s.matches(lead+"(?:pay|transfer|send) (?:the |a )?(?:registration|processing|interview) fee (?:to secure|for) (?:your |the |a )?(?:job|interview|offer)")) return FEE;
        if(s.matches(lead+"(?:pay|transfer|send money)(?: now| immediately)? (?:or (?:the police will arrest you|you will be arrested)|to avoid arrest)")) return PRESSURE;
        return NONE;
    }
}
