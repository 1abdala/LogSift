package com.logsift.repository;

import com.logsift.domain.Alert;
import com.logsift.domain.AlertStatus;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;

public interface AlertRepository extends JpaRepository<Alert, Long> {

    /** Derived query: Spring Data builds "where status = ?" from the method name. */
    Page<Alert> findByStatus(AlertStatus status, Pageable pageable);

    long countByStatus(AlertStatus status);

    /**
     * Active alerts of the same rule and IP whose time span overlaps [from, to].
     * Two ranges overlap when each one starts before the other one ends.
     */
    @Query("""
            select a from Alert a
            where a.ruleName = :ruleName
              and a.sourceIp = :sourceIp
              and a.status in :statuses
              and a.firstSeen <= :to
              and a.lastSeen >= :from
            order by a.lastSeen desc
            """)
    List<Alert> findOverlapping(@Param("ruleName") String ruleName,
                                @Param("sourceIp") String sourceIp,
                                @Param("statuses") Collection<AlertStatus> statuses,
                                @Param("from") LocalDateTime from,
                                @Param("to") LocalDateTime to);
}
