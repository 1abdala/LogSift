package com.logsift.rule;

import com.logsift.config.RuleProperties;
import com.logsift.domain.EventType;
import org.springframework.stereotype.Component;

/** N or more failed SSH logins from one IP within W (default: 5 within 10 minutes). */
@Component
public class BruteForceRule extends SlidingWindowRule {

    public static final String NAME = "SSH_BRUTE_FORCE";

    public BruteForceRule(RuleProperties properties) {
        super(properties.bruteForce());
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return threshold() + " or more failed SSH logins from the same IP within " + windowText();
    }

    @Override
    public EventSelector selector() {
        return new EventSelector(EventType.LOGIN_FAILURE, null);
    }
}
