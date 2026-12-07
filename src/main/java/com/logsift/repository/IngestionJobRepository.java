package com.logsift.repository;

import com.logsift.domain.IngestionJob;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Spring Data generates the implementation at startup (a proxy), giving us save,
 * findById, findAll(Pageable), count, delete ... without writing any SQL.
 */
public interface IngestionJobRepository extends JpaRepository<IngestionJob, Long> {

    /** Derived query: "where content_sha256 = ?", served by the unique index. */
    Optional<IngestionJob> findByContentSha256(String contentSha256);
}
