package com.logsift.controller;

import com.logsift.domain.SourceType;
import com.logsift.dto.IngestionJobResponse;
import com.logsift.dto.PageResponse;
import com.logsift.dto.UploadResponse;
import com.logsift.exception.BadRequestException;
import com.logsift.service.IngestionService;
import com.logsift.service.JobService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;

/**
 * Thin controller: translate HTTP to a service call and back. No business logic here.
 * @RestController = @Controller + @ResponseBody: return values are written as JSON.
 */
@RestController
@Tag(name = "Ingestion", description = "Upload log files and inspect ingestion jobs")
public class IngestionController {

    private final IngestionService ingestionService;
    private final JobService jobService;

    public IngestionController(IngestionService ingestionService, JobService jobService) {
        this.ingestionService = ingestionService;
        this.jobService = jobService;
    }

    @Operation(summary = "Upload a log file", description = "multipart/form-data with 'file' and 'sourceType' (AUTH_LOG or ACCESS_LOG). "
            + "Parses the file, stores events, runs detection rules and returns the ingestion job.")
    @PostMapping(path = "/api/uploads", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<UploadResponse> upload(@RequestParam("file") MultipartFile file,
                                                 @RequestParam("sourceType") SourceType sourceType) throws IOException {
        if (file.isEmpty()) {
            throw new BadRequestException("Uploaded file is empty");
        }
        UploadResponse response;
        try (InputStream in = file.getInputStream()) {
            response = UploadResponse.from(ingestionService.ingest(safeFileName(file), sourceType, in));
        }
        // 201 Created with a Location header pointing at the new job resource.
        URI location = ServletUriComponentsBuilder.fromCurrentContextPath()
                .path("/api/jobs/{id}").buildAndExpand(response.job().id()).toUri();
        return ResponseEntity.created(location).body(response);
    }

    @Operation(summary = "List ingestion jobs, newest first")
    @GetMapping("/api/jobs")
    public PageResponse<IngestionJobResponse> listJobs(@RequestParam(defaultValue = "0") @Min(0) int page,
                                                       @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return jobService.list(page, size);
    }

    @Operation(summary = "Get one ingestion job")
    @GetMapping("/api/jobs/{id}")
    public IngestionJobResponse getJob(@PathVariable long id) {
        return jobService.get(id);
    }

    /** Never trust the client's file name: strip any path and limit the length. */
    static String safeFileName(MultipartFile file) {
        String name = StringUtils.getFilename(StringUtils.cleanPath(
                file.getOriginalFilename() == null ? "" : file.getOriginalFilename()));
        if (!StringUtils.hasText(name)) {
            return "upload.log";
        }
        return name.length() > 255 ? name.substring(0, 255) : name;
    }
}
