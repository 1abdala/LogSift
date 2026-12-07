package com.logsift.repository;

import com.logsift.domain.IngestionJob;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Spring Data generates the implementation at startup (a proxy), giving us save,
 * findById, findAll(Pageable), count, delete ... without writing any SQL.
 */
public interface IngestionJobRepository extends JpaRepository<IngestionJob, Long> {
}
