package demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.*;

@RestController
public class AuthController {
    private static final Logger log = LoggerFactory.getLogger(AuthController.class);
    private static final Logger logger = LoggerFactory.getLogger("audit");
    private static final String AWS_SECRET = "AKIAFAKEFAKEFAKEFAKE";

    @PostMapping("/login")
    public String login(@RequestParam String username, @RequestParam String password, User user) {
        // ruleid: java-spring-secrets-in-logs-sensitive-name
        log.info("login {}", password);
        // ruleid: java-spring-secrets-in-logs-sensitive-name
        logger.debug("token=" + user.apiToken);
        // ruleid: java-spring-secrets-in-logs-sensitive-name
        log.warn("key {}", user.getSecretKey());
        // ruleid: java-spring-secrets-in-logs-sensitive-name
        log.error("creds {}", AWS_SECRET);
        // ok: java-spring-secrets-in-logs-sensitive-name
        log.info("login ok {}", username);
        // ok: java-spring-secrets-in-logs-sensitive-name
        log.info("password reset requested");
        // ok: java-spring-secrets-in-logs-sensitive-name
        log.debug("token length {}", password.length());
        return "ok";
    }

    static class User {
        String apiToken;
        String getSecretKey() { return "FAKE"; }
    }
}
