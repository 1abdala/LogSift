package com.logsift.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Title and description shown at the top of Swagger UI (/swagger-ui.html). */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI logSiftOpenApi() {
        return new OpenAPI().info(new Info()
                .title("LogSift API")
                .version("0.1.0")
                .description("Log ingestion, search and rule-based alerting for auth.log and web access logs."));
    }
}
