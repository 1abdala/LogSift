package com.logsift.repository;

import com.logsift.domain.EventType;
import com.logsift.domain.LogEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;

/**
 * JpaSpecificationExecutor adds findAll(Specification, Pageable): the WHERE clause is built
 * at runtime from whichever filters the user supplied.
 * The @Query methods use JPQL: it queries entities and fields (LogEvent, e.sourceIp),
 * not tables and columns; Hibernate translates it to MySQL SQL.
 */
public interface LogEventRepository extends JpaRepository<LogEvent, Long>, JpaSpecificationExecutor<LogEvent> {

    /** Interface-based projection: Spring Data returns only these two columns, not whole entities. */
    interface IpTime {
        String getSourceIp();

        LocalDateTime getEventTime();
    }

    interface TimeRange {
        LocalDateTime getMinTime();

        LocalDateTime getMaxTime();
    }

    @Query("select distinct e.sourceIp from LogEvent e where e.job.id = :jobId and e.sourceIp is not null")
    List<String> findDistinctSourceIpsByJobId(@Param("jobId") long jobId);

    @Query("select min(e.eventTime) as minTime, max(e.eventTime) as maxTime from LogEvent e where e.job.id = :jobId")
    TimeRange findTimeRangeByJobId(@Param("jobId") long jobId);

    /**
     * Timestamps of the events a rule counts, for a set of IPs and a time range,
     * ordered so they can be grouped by IP in one pass.
     * Served by index idx_events_type_ip_time (event_type, source_ip, event_time).
     */
    @Query("""
            select e.sourceIp as sourceIp, e.eventTime as eventTime
            from LogEvent e
            where e.eventType = :eventType
              and (:httpStatus is null or e.httpStatus = :httpStatus)
              and e.sourceIp in :ips
              and e.eventTime between :from and :to
            order by e.sourceIp, e.eventTime
            """)
    List<IpTime> findRuleCandidates(@Param("eventType") EventType eventType,
                                    @Param("httpStatus") Integer httpStatus,
                                    @Param("ips") Collection<String> ips,
                                    @Param("from") LocalDateTime from,
                                    @Param("to") LocalDateTime to);
}
