package com.logsift;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * Entry point. @SpringBootApplication combines:
 *  - @Configuration: this class can declare beans,
 *  - @EnableAutoConfiguration: Boot configures DataSource, JPA, Flyway, MVC... from the classpath,
 *  - @ComponentScan: finds @Component/@Service/@Repository/@Controller classes in com.logsift.**.
 * @ConfigurationPropertiesScan registers @ConfigurationProperties records such as RuleProperties.
 */
@SpringBootApplication
@ConfigurationPropertiesScan
public class LogSiftApplication {

    public static void main(String[] args) {
        SpringApplication.run(LogSiftApplication.class, args);
    }
}
