package demo;

import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

public class HttpHelper {
    private final RestTemplate restTemplate = new RestTemplate();

    private RestClient restClient;

    public String downloadModern(String url) {
        return restClient.get().uri(url).body();
    }

    public String download(String url) {
        return restTemplate.getForObject(url, String.class);
    }
}
