package demo;

import java.net.URI;
import java.net.URL;
import java.util.Set;
import org.springframework.web.client.RestClient;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class FetchController {
    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com");
    private static final String BASE = "https://api.example.com";
    private RestTemplate restTemplate;
    private WebClient webClient;

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) {
        // ruleid: java-spring-ssrf-taint
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/proxy")
    public Object proxy(@RequestParam("t") String target) {
        // ruleid: java-spring-ssrf-taint
        return webClient.get().uri(target).retrieve();
    }

    @GetMapping("/open")
    public Object open(@RequestParam String u) throws Exception {
        // ruleid: java-spring-ssrf-taint
        return new URL(u).openConnection();
    }

    @GetMapping("/ok-fixed")
    public String okFixed(@RequestParam String url) {
        // ok: java-spring-ssrf-taint
        return restTemplate.getForObject("https://api.example.com/status", String.class);
    }

    @GetMapping("/ok-allowlist")
    public String okAllowlist(@RequestParam String u) {
        if (!ALLOWED_HOSTS.contains(URI.create(u).getHost())) {
            throw new IllegalArgumentException("host not allowed");
        }
        // ok: java-spring-ssrf-taint
        return restTemplate.getForObject(u, String.class);
    }

    @GetMapping("/ok-id")
    public String okId(@RequestParam String id) {
        // ok: java-spring-ssrf-taint
        return restTemplate.getForObject(BASE + "/items/" + Long.parseLong(id), String.class);
    }

    private RestClient restClient;

    @GetMapping("/rest-client")
    public String viaRestClient(@RequestParam String url) {
        // ruleid: java-spring-ssrf-taint
        return restClient.get().uri(url).retrieve().body(String.class);
    }

    @GetMapping("/ok-rest-client")
    public String okRestClient(@RequestParam String url) {
        // ok: java-spring-ssrf-taint
        return restClient.get().uri("https://api.example.com/status").retrieve().body(String.class);
    }
}
