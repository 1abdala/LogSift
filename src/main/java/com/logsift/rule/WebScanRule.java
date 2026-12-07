package com.logsift.rule;

import com.logsift.config.RuleProperties;
import com.logsift.domain.EventType;
import org.springframework.stereotype.Component;

/** N or more HTTP 404 responses for one IP within W (default: 20 within 5 minutes). */
@Component
public class WebScanRule extends SlidingWindowRule {

    public static final String NAME = "WEB_SCAN";

    public WebScanRule(RuleProperties properties) {
        super(properties.webScan());
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public String description() {
        return threshold() + " or more HTTP 404 responses for the same IP within " + windowText();
    }

    @Override
    public EventSelector selector() {
        return new EventSelector(EventType.HTTP_REQUEST, 404);
    }
}
