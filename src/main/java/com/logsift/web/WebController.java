package com.logsift.web;

import com.logsift.controller.IngestionController;
import com.logsift.domain.AlertStatus;
import com.logsift.domain.EventType;
import com.logsift.domain.Severity;
import com.logsift.domain.SourceType;
import com.logsift.dto.EventSearchCriteria;
import com.logsift.dto.StatsResponse;
import com.logsift.dto.UploadResponse;
import com.logsift.exception.DuplicateUploadException;
import com.logsift.exception.IngestionException;
import com.logsift.exception.InvalidStatusTransitionException;
import com.logsift.exception.NotFoundException;
import com.logsift.service.AlertService;
import com.logsift.service.EventSearchService;
import com.logsift.service.IngestionService;
import com.logsift.service.JobService;
import com.logsift.service.StatsService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.validation.ObjectError;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.util.Arrays;

/**
 * Server-rendered pages. @Controller (not @RestController): methods return a template
 * name, and Thymeleaf renders templates/NAME.html with the Model's attributes.
 * It calls the same services as the REST API, so there is no duplicated business logic.
 *
 * <p>Forms use Post/Redirect/Get: a POST handler redirects to a GET page and passes the
 * result as a "flash attribute" (stored in the session for exactly one request). Refreshing
 * the page then repeats the harmless GET, not the upload.
 */
@Controller
public class WebController {

    private static final int ALERTS_PAGE_SIZE = 25;

    private final IngestionService ingestionService;
    private final JobService jobService;
    private final EventSearchService eventSearchService;
    private final AlertService alertService;
    private final StatsService statsService;

    public WebController(IngestionService ingestionService, JobService jobService,
                         EventSearchService eventSearchService, AlertService alertService,
                         StatsService statsService) {
        this.ingestionService = ingestionService;
        this.jobService = jobService;
        this.eventSearchService = eventSearchService;
        this.alertService = alertService;
        this.statsService = statsService;
    }

    /** @ModelAttribute methods run before every handler: these lists fill the drop-downs. */
    @ModelAttribute("sourceTypes")
    public SourceType[] sourceTypes() {
        return SourceType.values();
    }

    @ModelAttribute("severities")
    public Severity[] severities() {
        return Severity.values();
    }

    @ModelAttribute("eventTypes")
    public EventType[] eventTypes() {
        return EventType.values();
    }

    @ModelAttribute("alertStatuses")
    public AlertStatus[] alertStatuses() {
        return AlertStatus.values();
    }

    // ---------------------------------------------------------------- upload / dashboard

    @GetMapping("/")
    public String home(Model model) {
        StatsResponse stats = statsService.stats(null);
        model.addAttribute("stats", stats);
        model.addAttribute("maxHourly", stats.eventsPerHour().stream()
                .mapToLong(StatsResponse.HourCount::count).max().orElse(0));
        model.addAttribute("openAlerts", alertService.countOpen());
        model.addAttribute("jobs", jobService.list(0, 10).content());
        return "upload";
    }

    @PostMapping("/upload")
    public String upload(@RequestParam("file") MultipartFile file,
                         @RequestParam("sourceType") SourceType sourceType,
                         RedirectAttributes redirect) {
        if (file.isEmpty()) {
            redirect.addFlashAttribute("error", "Please choose a non-empty file.");
            return "redirect:/";
        }
        try {
            UploadResponse result = UploadResponse.from(
                    ingestionService.ingest(IngestionController.safeFileName(file), sourceType, file));
            redirect.addFlashAttribute("result", result);
        } catch (DuplicateUploadException | IngestionException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/";
    }

    // ---------------------------------------------------------------- events

    /**
     * BindingResult right after the @Valid parameter tells Spring not to throw on invalid
     * input: errors are collected and shown on the page instead.
     */
    @GetMapping("/events")
    public String events(@Valid @ModelAttribute("criteria") EventSearchCriteria criteria,
                         BindingResult binding, HttpServletRequest request, Model model) {
        if (binding.hasErrors()) {
            model.addAttribute("errors", binding.getAllErrors().stream().map(WebController::describe).toList());
            // If a value could not even be converted, the record was not constructed.
            model.addAttribute("criteria", criteria != null ? criteria : EventSearchCriteria.empty());
            return "events";
        }
        model.addAttribute("page", eventSearchService.search(criteria));
        // Keep the current filters in the pagination links, only the page number changes.
        String base = ServletUriComponentsBuilder.fromRequest(request).replaceQueryParam("page").build().toUriString();
        model.addAttribute("pageLinkPrefix", base + (base.contains("?") ? "&" : "?") + "page=");
        return "events";
    }

    // ---------------------------------------------------------------- alerts

    @GetMapping("/alerts")
    public String alerts(@RequestParam(required = false) AlertStatus status,
                         @RequestParam(defaultValue = "0") int page, Model model) {
        model.addAttribute("page", alertService.list(status, Math.max(page, 0), ALERTS_PAGE_SIZE));
        model.addAttribute("selectedStatus", status);
        return "alerts";
    }

    /** HTML forms can only send GET or POST, so the page uses POST where the API uses PATCH. */
    @PostMapping("/alerts/{id}/status")
    public String changeAlertStatus(@PathVariable long id, @RequestParam AlertStatus status,
                                    RedirectAttributes redirect) {
        try {
            alertService.changeStatus(id, status);
            redirect.addFlashAttribute("message", "Alert #" + id + " is now " + status + ".");
        } catch (InvalidStatusTransitionException | NotFoundException e) {
            redirect.addFlashAttribute("error", e.getMessage());
        }
        return "redirect:/alerts";
    }

    private static String describe(ObjectError error) {
        String[] codes = error.getCodes();
        boolean typeMismatch = codes != null && Arrays.asList(codes).contains("typeMismatch");
        if (error instanceof FieldError fe) {
            return fe.getField() + ": " + (typeMismatch ? "invalid value '" + fe.getRejectedValue() + "'" : fe.getDefaultMessage());
        }
        return error.getDefaultMessage();
    }
}
