package demo;

import java.net.URI;
import java.util.Set;
import org.springframework.web.bind.annotation.*;

@RestController
public class Controller {
    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com");
    private final HttpHelper http = new HttpHelper();

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) {
        return http.download(url);
    }

    @GetMapping("/fetch/modern")
    public String fetchModern(@RequestParam String url) {
        return http.downloadModern(url);
    }

    @GetMapping("/fetch/safe")
    public String fetchSafe(@RequestParam String url) throws Exception {
        if (!ALLOWED_HOSTS.contains(new URI(url).getHost())) {
            throw new IllegalArgumentException("host not allowed");
        }
        return http.download(url);
    }
}
