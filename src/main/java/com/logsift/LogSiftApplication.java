package com.logsift;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point. @SpringBootApplication combines:
 *  - @Configuration: this class can declare beans,
 *  - @EnableAutoConfiguration: Boot configures DataSource, JPA, Flyway, MVC... from the classpath,
 *  - @ComponentScan: finds @Component/@Service/@Repository/@Controller classes in com.logsift.**.
 */
@SpringBootApplication
public class LogSiftApplication {

    public static void main(String[] args) {
        SpringApplication.run(LogSiftApplication.class, args);
    }
}
