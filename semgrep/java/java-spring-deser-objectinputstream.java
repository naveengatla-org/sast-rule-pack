package demo;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.*;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

@RestController
public class ImportController {
    private ObjectMapper objectMapper;

    @PostMapping("/import")
    public Object importRaw(HttpServletRequest request) throws Exception {
        // ruleid: java-spring-deser-objectinputstream
        ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
        return ois.readObject();
    }

    @PostMapping("/import2")
    public Object importBytes(@RequestBody byte[] body) throws Exception {
        // ruleid: java-spring-deser-objectinputstream
        return new ObjectInputStream(new ByteArrayInputStream(body)).readObject();
    }

    @PostMapping("/ok-json")
    public Object okJson(@RequestBody byte[] body) throws Exception {
        // ok: java-spring-deser-objectinputstream
        return objectMapper.readValue(body, Order.class);
    }

    @PostMapping("/ok-filter")
    public Object okFilter(@RequestBody byte[] body) throws Exception {
        // ok: java-spring-deser-objectinputstream
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(body));
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("demo.Order;!*"));
        return ois.readObject();
    }

    @GetMapping("/ok-local")
    public Object okLocal(@RequestParam String name) throws Exception {
        // ok: java-spring-deser-objectinputstream
        return new ObjectInputStream(new FileInputStream("local.bin")).readObject();
    }

    static class Order {}
}
