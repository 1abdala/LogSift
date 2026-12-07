package com.logsift.controller;

import com.logsift.dto.EventResponse;
import com.logsift.dto.EventSearchCriteria;
import com.logsift.dto.PageResponse;
import com.logsift.service.EventSearchService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springdoc.core.annotations.ParameterObject;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Tag(name = "Events", description = "Search parsed log events")
public class EventController {

    private final EventSearchService searchService;

    public EventController(EventSearchService searchService) {
        this.searchService = searchService;
    }

    @Operation(summary = "Search events",
            description = "All filters are optional and combined with AND. Times are ISO-8601 UTC, e.g. 2026-03-05T14:00:00. "
                    + "keyword is a substring match on the message.")
    @GetMapping("/api/events")
    public PageResponse<EventResponse> search(@Valid @ModelAttribute @ParameterObject EventSearchCriteria criteria) {
        return searchService.search(criteria);
    }
}
