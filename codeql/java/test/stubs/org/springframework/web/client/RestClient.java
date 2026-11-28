package org.springframework.web.client;
public interface RestClient {
    RequestHeadersUriSpec get();
    interface RequestHeadersUriSpec {
        RequestHeadersUriSpec uri(String uri, Object... uriVariables);
        String body();
    }
}
