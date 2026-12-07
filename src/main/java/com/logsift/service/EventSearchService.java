package com.logsift.service;

import com.logsift.domain.LogEvent;
import com.logsift.dto.EventResponse;
import com.logsift.dto.EventSearchCriteria;
import com.logsift.dto.PageResponse;
import com.logsift.repository.LogEventRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class EventSearchService {

    private final LogEventRepository eventRepository;

    public EventSearchService(LogEventRepository eventRepository) {
        this.eventRepository = eventRepository;
    }

    /**
     * readOnly transaction: one connection for the page query and the count query, entities
     * mapped to DTOs while the persistence context is still open, and Hibernate skips
     * dirty checking because nothing will be written.
     */
    @Transactional(readOnly = true)
    public PageResponse<EventResponse> search(EventSearchCriteria criteria) {
        Sort.Direction direction = Sort.Direction.fromString(criteria.direction());
        // Secondary sort on id makes paging stable when many events share the same timestamp.
        Sort sort = Sort.by(direction, criteria.sort()).and(Sort.by(direction, "id"));
        PageRequest pageRequest = PageRequest.of(criteria.page(), criteria.size(), sort);

        Page<LogEvent> page = eventRepository.findAll(EventSpecifications.matching(criteria), pageRequest);
        return PageResponse.from(page.map(EventResponse::from));
    }
}
