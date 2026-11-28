// An app with no auth scheme at all (no Spring Security): the missing-auth rule must stay quiet.
package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class OwnerController {

    @GetMapping("/owners")
    public String owners() {
        return "[]";
    }

    @PostMapping("/owners")
    public String addOwner(@RequestParam String name) {
        return name;
    }
}
