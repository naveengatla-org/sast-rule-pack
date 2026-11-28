package demo;

import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/ops")
public class OpsController {

    // ruleid: java-spring-missing-auth-handler
    @GetMapping("/admin")
    public String admin() {
        return "admin";
    }

    // ruleid: java-spring-missing-auth-handler
    @DeleteMapping("/users/{id}")
    public void deleteUser(@PathVariable long id) {
    }

    // ok: java-spring-missing-auth-handler
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/reset")
    public void reset() {
    }

    // ok: java-spring-missing-auth-handler
    @Secured("ROLE_USER")
    @GetMapping("/me")
    public String me() {
        return "me";
    }

    // ok: java-spring-missing-auth-handler
    @GetMapping("/audit")
    @RolesAllowed("AUDITOR")
    public String audit() {
        return "audit";
    }

    // nosemgrep: java-spring-missing-auth-handler -- public endpoint
    @PostMapping("/login")
    public String login() {
        return "token";
    }
}

@RestController
@PreAuthorize("hasRole('ADMIN')")
class AdminController {

    // ok: java-spring-missing-auth-handler
    @GetMapping("/admin/stats")
    public String stats() {
        return "stats";
    }

    // ok: java-spring-missing-auth-handler
    @DeleteMapping("/admin/cache")
    public void clearCache() {
    }
}
