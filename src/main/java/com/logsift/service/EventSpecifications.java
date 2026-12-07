package com.logsift.service;

import com.logsift.domain.LogEvent;
import com.logsift.dto.EventSearchCriteria;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.jpa.domain.Specification;

import java.util.ArrayList;
import java.util.List;

/**
 * Builds the dynamic WHERE clause for event search with the JPA Criteria API.
 * Each supplied filter adds one predicate; all predicates are combined with AND.
 * Values are bound as parameters, never concatenated into SQL, so input cannot inject SQL.
 */
final class EventSpecifications {

    private EventSpecifications() {
    }

    static Specification<LogEvent> matching(EventSearchCriteria c) {
        return (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (c.from() != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("eventTime"), c.from()));
            }
            if (c.to() != null) {
                predicates.add(cb.lessThanOrEqualTo(root.get("eventTime"), c.to()));
            }
            if (c.severity() != null) {
                predicates.add(cb.equal(root.get("severity"), c.severity()));
            }
            if (c.sourceType() != null) {
                predicates.add(cb.equal(root.get("sourceType"), c.sourceType()));
            }
            if (c.eventType() != null) {
                predicates.add(cb.equal(root.get("eventType"), c.eventType()));
            }
            if (c.sourceIp() != null) {
                predicates.add(cb.equal(root.get("sourceIp"), c.sourceIp()));
            }
            if (c.username() != null) {
                predicates.add(cb.equal(root.get("username"), c.username()));
            }
            if (c.keyword() != null) {
                // Substring search. A leading % cannot use a B-tree index, so this scans the rows
                // that the other filters leave; see README "Known limitations".
                // MySQL's default collation is case-insensitive, so no lower() is needed.
                predicates.add(cb.like(root.get("message"), "%" + escapeLike(c.keyword()) + "%", '\\'));
            }
            return cb.and(predicates.toArray(Predicate[]::new));
        };
    }

    /** % and _ are wildcards in LIKE; escape them so a keyword such as "100%" is literal. */
    static String escapeLike(String value) {
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
