package com.logsift.integration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end test against a REAL MySQL 8.4 running in Docker (Testcontainers).
 * Unlike the unit tests, this exercises everything the mocks skip: Flyway migrations,
 * Hibernate schema validation, JDBC batch inserts, JPQL/SQL queries and indexes,
 * transactions, JSON serialisation and the exception handler.
 *
 * <p>@SpringBootTest starts the full application context. Most tests use MockMvc (the real
 * Spring MVC stack, called in-process); RANDOM_PORT also starts the embedded Tomcat on a free
 * port for the one test that needs real HTTP behaviour (session handling).
 * The container is static: started once and shared by all tests in this class.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
@Testcontainers
class LogSiftIT {

    @Container
    @ServiceConnection // overrides spring.datasource.url/username/password with the container's
    static MySQLContainer<?> mysql = new MySQLContainer<>("mysql:8.4");

    @LocalServerPort
    private int port;

    @Autowired
    private MockMvc mvc;

    @Autowired
    private JdbcTemplate jdbc;

    /** Each test starts from empty tables, so tests do not depend on each other's order. */
    @BeforeEach
    void cleanDatabase() {
        jdbc.update("DELETE FROM alerts");
        jdbc.update("DELETE FROM log_events");
        jdbc.update("DELETE FROM ingestion_jobs");
    }

    private ResultActions upload(String sampleFile, String sourceType) throws Exception {
        byte[] content = Files.readAllBytes(Path.of("samples", sampleFile));
        return mvc.perform(multipart("/api/uploads")
                .file(new MockMultipartFile("file", sampleFile, MediaType.TEXT_PLAIN_VALUE, content))
                .param("sourceType", sourceType));
    }

    @Test
    void uploadSamplesThenSearchEventsAndAlerts() throws Exception {
        // 1. Upload auth.log: 28 lines, 3 deliberately malformed, one brute-force attack.
        upload("auth.log", "AUTH_LOG")
                .andExpect(status().isCreated())
                .andExpect(header().string("Location", endsWith("/api/jobs/" + lastJobId())))
                .andExpect(jsonPath("$.job.status").value("COMPLETED"))
                .andExpect(jsonPath("$.job.linesRead").value(28))
                .andExpect(jsonPath("$.job.linesParsed").value(25))
                .andExpect(jsonPath("$.job.linesFailed").value(3))
                .andExpect(jsonPath("$.job.errorSample", hasSize(3)))
                .andExpect(jsonPath("$.alertsTriggered").value(1));

        // 2. Upload access.log: 45 lines, 3 malformed, one web scanner.
        upload("access.log", "ACCESS_LOG")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.job.linesRead").value(45))
                .andExpect(jsonPath("$.job.linesParsed").value(42))
                .andExpect(jsonPath("$.job.linesFailed").value(3))
                .andExpect(jsonPath("$.alertsTriggered").value(1));

        // 3. Search events from the database.
        mvc.perform(get("/api/events").param("sourceIp", "203.0.113.45").param("eventType", "LOGIN_FAILURE"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(8))
                .andExpect(jsonPath("$.content[0].message").value(endsWith("port 40008 ssh2"))); // newest first

        mvc.perform(get("/api/events")
                        .param("sourceIp", "203.0.113.77")
                        .param("from", "2026-03-05T14:20:00")
                        .param("to", "2026-03-05T14:21:12")
                        .param("severity", "WARNING"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(25));

        mvc.perform(get("/api/events").param("keyword", "wp-login"))
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].httpStatus").value(404));

        // 4. Exactly two alerts: brute force (8 failures) and web scan (25 x 404).
        //    The slow attacker 198.51.100.77 (6 failures, 4 min apart) must NOT be alerted.
        mvc.perform(get("/api/alerts"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.content[?(@.ruleName == 'SSH_BRUTE_FORCE')].sourceIp").value(contains("203.0.113.45")))
                .andExpect(jsonPath("$.content[?(@.ruleName == 'SSH_BRUTE_FORCE')].eventCount").value(contains(8)))
                .andExpect(jsonPath("$.content[?(@.ruleName == 'WEB_SCAN')].sourceIp").value(contains("203.0.113.77")))
                .andExpect(jsonPath("$.content[?(@.ruleName == 'WEB_SCAN')].eventCount").value(contains(25)))
                .andExpect(jsonPath("$.content[*].status").value(contains("OPEN", "OPEN")));

        // 5. Statistics computed by GROUP BY queries.
        mvc.perform(get("/api/stats"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalEvents").value(67))
                .andExpect(jsonPath("$.logins.failed").value(16))
                .andExpect(jsonPath("$.logins.successful").value(3))
                .andExpect(jsonPath("$.eventsBySeverity.ERROR").value(1))
                .andExpect(jsonPath("$.topSourceIps[0].sourceIp").value("203.0.113.77"))
                .andExpect(jsonPath("$.topSourceIps[0].count").value(28))
                .andExpect(jsonPath("$.eventsPerHour", hasSize(24)));
    }

    @Test
    void alertStatusLifeCycle() throws Exception {
        upload("access.log", "ACCESS_LOG").andExpect(status().isCreated());
        long alertId = jdbc.queryForObject("SELECT id FROM alerts WHERE rule_name = 'WEB_SCAN'", Long.class);

        changeStatus(alertId, "ACKNOWLEDGED").andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACKNOWLEDGED"));
        changeStatus(alertId, "RESOLVED").andExpect(status().isOk());
        changeStatus(alertId, "ACKNOWLEDGED")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("Cannot change alert status from RESOLVED to ACKNOWLEDGED"));

        // The change was committed to the database, not just held in memory.
        String stored = jdbc.queryForObject("SELECT status FROM alerts WHERE id = ?", String.class, alertId);
        assertThat(stored).isEqualTo("RESOLVED");

        mvc.perform(get("/api/alerts").param("status", "OPEN")).andExpect(jsonPath("$.totalElements").value(0));
        changeStatus(999_999, "RESOLVED").andExpect(status().isNotFound());
    }

    private ResultActions changeStatus(long id, String status) throws Exception {
        return mvc.perform(patch("/api/alerts/{id}/status", id)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"" + status + "\"}"));
    }

    @Test
    void duplicateUploadIsRejectedAndDoesNotCreateFalseAlerts() throws Exception {
        // Regression test for DEBUGGING.md bug #2, against the real UNIQUE constraint.
        upload("auth.log", "AUTH_LOG").andExpect(status().isCreated());

        upload("auth.log", "AUTH_LOG")
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("This file was already uploaded as job " + lastJobId()));

        mvc.perform(get("/api/alerts")).andExpect(jsonPath("$.totalElements").value(1));
        mvc.perform(get("/api/events").param("sourceIp", "198.51.100.77"))
                .andExpect(jsonPath("$.totalElements").value(6)); // not 12
    }

    @Test
    void timestampsAreStoredInUtcWithoutShifting() throws Exception {
        // samples/access.log has "16:20:00 +0200" for /health -> 14:20:00 UTC. This also proves
        // that writing (JDBC) and reading (Hibernate) do not shift times by the JVM's zone.
        upload("access.log", "ACCESS_LOG");

        mvc.perform(get("/api/events").param("keyword", "/health"))
                .andExpect(jsonPath("$.content[0].eventTime").value("2026-03-05T14:20:00"));
        String raw = jdbc.queryForObject("SELECT CAST(event_time AS CHAR) FROM log_events WHERE message LIKE 'GET /health%'",
                String.class);
        assertThat(raw).isEqualTo("2026-03-05 14:20:00.000");
    }

    @Test
    void invalidRequestsGetConsistentJsonErrors() throws Exception {
        mvc.perform(get("/api/events").param("size", "1000").param("sort", "password"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.path").value("/api/events"))
                .andExpect(jsonPath("$.fieldErrors[*].field").value(containsInAnyOrder("size", "sort")));

        mvc.perform(get("/api/events").param("from", "2026-03-05T15:00:00").param("to", "2026-03-05T14:00:00"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors[0].field").value("timeRangeValid"));

        mvc.perform(multipart("/api/uploads")
                        .file(new MockMultipartFile("file", "x.log", "text/plain", "x".getBytes()))
                        .param("sourceType", "WINDOWS_EVTX"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors[0].message").value(endsWith("allowed values: [AUTH_LOG, ACCESS_LOG]")));

        mvc.perform(multipart("/api/uploads")
                        .file(new MockMultipartFile("file", "empty.log", "text/plain", new byte[0]))
                        .param("sourceType", "AUTH_LOG"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Uploaded file is empty"));

        mvc.perform(get("/api/jobs/12345")).andExpect(status().isNotFound());
    }

    @Test
    void webFormRedirectDoesNotPutSessionIdInUrl() throws Exception {
        // Regression test for DEBUGGING.md bug #3. Needs real Tomcat: MockMvc does not do URL
        // rewriting. A first request without cookies is exactly when Tomcat would add ;jsessionid.
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
        HttpRequest post = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/alerts/999999/status"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("status=RESOLVED"))
                .build();

        HttpResponse<Void> response = client.send(post, HttpResponse.BodyHandlers.discarding());

        assertThat(response.statusCode()).isEqualTo(302);
        assertThat(response.headers().firstValue("Location")).hasValueSatisfying(location -> {
            assertThat(location).endsWith("/alerts");
            assertThat(location).doesNotContainIgnoringCase("jsessionid");
        });
        assertThat(response.headers().firstValue("Set-Cookie")).hasValueSatisfying(
                cookie -> assertThat(cookie).startsWith("JSESSIONID="));
    }

    private long lastJobId() {
        Long id = jdbc.queryForObject("SELECT MAX(id) FROM ingestion_jobs", Long.class);
        return id == null ? 0 : id;
    }
}
