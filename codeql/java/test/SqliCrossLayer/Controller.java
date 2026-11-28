package demo;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.*;

@RestController
public class Controller {
    private final UserService service = new UserService();

    @GetMapping("/users")
    public List<Map<String, Object>> getUser(@RequestParam String name) {
        return service.find(name);
    }

    @GetMapping("/users/email")
    public List<Map<String, Object>> byEmail(@RequestParam String email) {
        return service.findEmail(email);
    }

    @GetMapping("/users/safe")
    public List<Map<String, Object>> getUserSafe(@RequestParam String name) {
        return service.findSafe(name);
    }
}
