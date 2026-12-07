# Debugging log

Real bugs found while building LogSift. Each entry records the symptom, how it was
investigated, the root cause, the fix, and the test that now guards against it.
Bug numbers match the references in code comments (e.g. `DEBUGGING.md, bug #2`).

---

## Bug #1: Access-log regex could never match a valid line

**Symptom.** Found while re-reading `AccessLogParser` before running its tests for the first
time. The pattern was built with string slicing (`QUOTED.substring(1)`) and was hard to read,
so I wrote out the final concatenated regex by hand to check it.

**Investigation.** The expanded pattern was:

```
"(?<request>(?:[^"\\]|\\.)*) (?<status>\d{3}) ...
```

After the request text, the pattern expects a **space**, but in a real line the next
character is the closing **quote**:

```
203.0.113.77 - - [05/Mar/2026:14:20:00 +0000] "GET /admin HTTP/1.1" 404 196 "-" "curl/8.0"
                                                                   ^ pattern wants ' ' here
```

The regex engine backtracks, tries shorter request strings (`GET`, `GET /admin`) and then
fails because `HTT` is not a 3-digit status. **Every valid line would have been reported as
malformed.**

**Root cause.** `substring(1)` was meant to drop the outer capturing group's `(` so a named
group could be put in front. It did that, but nothing added the closing `"` after the group.
Clever string manipulation hid a missing character.

**Fix.** Replaced it with an explicit, readable composition:

```java
private static final String QUOTED_BODY = "(?:[^\"\\\\]|\\\\.)*";   // any char except " or \, or an escaped char
... + "\"(?<request>" + QUOTED_BODY + ")\" " + ...
```

**Regression tests.** `AccessLogParserTest`: `combinedFormatLine`, `commonFormatWithoutRefererAndAgent`,
`escapedQuotesInsideRequestAndUserAgent` (request and user agent containing `\"`),
`emptyRequestFromPortScanner` (`""`) and `malformedLinesAreFailures` (unterminated quote).

**Lesson.** Write regexes so that each piece can be read on its own, and test the parser
against real lines before trusting it.

---

## Bug #2: Uploading the same file twice created a false brute-force alert

**Symptom.** During manual end-to-end testing of step 6, I uploaded `samples/auth.log`, then
`samples/access.log`, then `auth.log` **again**. The alerts list then showed a new alert:

```
SSH_BRUTE_FORCE  198.51.100.77  15:00:00 - 15:20:00  12 events  OPEN
```

`198.51.100.77` is the sample's deliberately *slow* attacker: 6 failed logins, **4 minutes
apart**, which must stay below the threshold (5 within 10 minutes). The existing alert for
`203.0.113.45` also jumped from 8 to 16 events.

**Investigation.**
1. The numbers were exact doubles: 12 = 2 x 6 failures for `198.51.100.77`, 16 = 2 x 8 for
   `203.0.113.45`. The only difference from the earlier, correct run was the repeated upload.
2. Reading `IngestionService`: every line becomes a new row with the new job's `job_id`;
   nothing compares the upload with data already stored. So the second upload stored every
   event again.
3. With each timestamp duplicated, any 10-minute window holds 3 x 2 = 6 failures, which is at
   least the threshold of 5. The rule itself was correct; its input was wrong.

**Root cause.** Ingestion had no idea whether a file had been seen before. Re-uploading
(a common real-world mistake, e.g. retrying after a slow upload) silently duplicated data,
and everything built on counts (rules, statistics) became wrong.

**Fix.** Identify an upload by the **SHA-256 of its content**:
- Flyway `V2__add_job_content_hash.sql` adds `ingestion_jobs.content_sha256 CHAR(64)` with a
  **UNIQUE** constraint.
- `IngestionService` hashes the file first and rejects a known hash with
  `DuplicateUploadException` -> **409 Conflict** ("This file was already uploaded as job 6").
- Two identical uploads at the same instant can both pass the check; the UNIQUE constraint
  makes the second `INSERT` fail (`DataIntegrityViolationException`), which is also mapped
  to 409. The database constraint is the real guarantee; the lookup only gives a nicer message.
- A FAILED job sets its hash to NULL so the file can be retried (a unique index allows many NULLs).

Rejected alternative: de-duplicating individual lines. Two identical access-log lines in the
same second can be two real requests, so dropping them would undercount attacks.

**Regression tests.**
- `IngestionServiceTest.identicalFileIsRejectedAsDuplicate`, `concurrentDuplicateCaughtByUniqueConstraint`,
  `databaseFailureMarksJobFailedAndThrows` (hash released on failure).
- `LogSiftIT.duplicateUploadIsRejectedAndDoesNotCreateFalseAlerts` against real MySQL:
  second upload gets 409, still exactly 1 alert, `198.51.100.77` still has 6 events (not 12).

---

## Bug #3: Session id leaked into redirect URLs (`;jsessionid=...`)

**Symptom.** While testing the web forms with curl in step 8, the redirect after a form POST was:

```
302 -> http://localhost:8080/alerts;jsessionid=6D94BA7043F5EC08A70EAAB56293066A
```

**Investigation.** The forms use Post/Redirect/Get with *flash attributes*, which are stored
in the HTTP session. The first request from a client has no session cookie yet, so Tomcat
cannot know whether the client accepts cookies. By default it then also encodes the session
id into redirect URLs ("URL rewriting").

**Root cause.** Servlet default session tracking modes include `URL`. A session id in a URL
ends up in browser history, proxy and server access logs, and `Referer` headers sent to other
sites. Anyone who reads those can hijack the session. That matters for a security product.

**Fix.** `application.yml`:

```yaml
server.servlet.session.tracking-modes: cookie
```

**Regression test.** `LogSiftIT.webFormRedirectDoesNotPutSessionIdInUrl` starts the real
embedded Tomcat (`RANDOM_PORT`), because MockMvc does not perform URL rewriting, and sends a
cookie-less POST with `java.net.http.HttpClient` (redirects not followed). It asserts that the
`Location` header has no `jsessionid` and that the session is set with a cookie instead.
Verified that the test **fails without the fix**:

```
Expecting actual:
  "http://localhost:16174/alerts;jsessionid=D20A28A0035BB929C22FFF85708C8062"
to end with:
  "/alerts"
```

(A first attempt to disable the fix commented out only `tracking-modes`, which left an empty
`session:` key, so the application context failed to start: a test error for the wrong reason.
The whole `server:` block had to be commented out to see the real failure.)

---

## Bug #4: Integration tests could not find Docker (HTTP 400)

**Symptom.** The first `mvn verify` failed in about 1 second, before any test ran:

```
ContainerFetchException: Can't get Docker image: RemoteDockerImage(imageName=mysql:8.4 ...)
Caused by: IllegalStateException: Could not find a valid Docker environment
```

Docker Desktop was running: `docker compose` worked and the app was connected to MySQL.

**Investigation.** Testcontainers logs every strategy it tries. The Windows named-pipe
strategy had not failed to *connect*; it got an answer:

```
NpipeSocketClientProviderStrategy: failed with exception BadRequestException (Status 400: ...)
```

`docker version` showed `server 29.10.1, api 1.57, min-api 1.40`, and the log showed
`Testcontainers version: 1.21.3`.

**Root cause.** Spring Boot 3.5.6 manages Testcontainers **1.21.3**, whose Docker client
requests an old Docker API version. Docker Engine 29 raised the minimum supported API version
and answers older requests with 400 Bad Request. Testcontainers 1.21.4 fixes this.

**Fix.** Override the managed version in `pom.xml`:

```xml
<testcontainers.version>1.21.4</testcontainers.version>
```

(I stayed on 1.x: Testcontainers 2.x renames its artifacts, which is a bigger change.)

**Regression test.** The integration suite itself (`LogSiftIT`, 6 tests). It fails at once
if the Docker client and engine stop understanding each other.

**Lesson.** "Could not find a valid Docker environment" can mean "found it, but it rejected
us". Read the per-strategy details instead of assuming Docker is down.

---

## Bug #5: `mvnw` would have been committed with Windows line endings

**Symptom.** On the very first `git add`, Git warned:

```
warning: in the working copy of 'mvnw', LF will be replaced by CRLF the next time Git touches it
```

**Root cause.** Git for Windows' default `core.autocrlf=true` converts line endings on
checkout. `mvnw` is a POSIX shell script; with CRLF endings, Linux, macOS and CI runners fail
with `/bin/sh^M: bad interpreter`.

**Fix.** `.gitattributes`: store text as LF (`* text=auto eol=lf`), but keep CRLF for Windows
batch files (`*.cmd`, `*.bat`).

**Check.** `git ls-files --eol mvnw mvnw.cmd` shows `i/lf w/lf` for `mvnw` and
`w/crlf` for `mvnw.cmd`.
