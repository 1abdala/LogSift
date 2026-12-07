package com.logsift.service;

import com.logsift.domain.IngestionJob;
import com.logsift.dto.IngestionJobResponse;
import com.logsift.dto.PageResponse;
import com.logsift.exception.NotFoundException;
import com.logsift.repository.IngestionJobRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Read-only queries on ingestion jobs. readOnly lets Hibernate skip dirty checking. */
@Service
@Transactional(readOnly = true)
public class JobService {

    private final IngestionJobRepository jobRepository;

    public JobService(IngestionJobRepository jobRepository) {
        this.jobRepository = jobRepository;
    }

    public PageResponse<IngestionJobResponse> list(int page, int size) {
        PageRequest request = PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "startedAt", "id"));
        return PageResponse.from(jobRepository.findAll(request).map(IngestionJobResponse::from));
    }

    public IngestionJobResponse get(long id) {
        IngestionJob job = jobRepository.findById(id)
                .orElseThrow(() -> new NotFoundException("Ingestion job " + id + " not found"));
        return IngestionJobResponse.from(job);
    }
}
