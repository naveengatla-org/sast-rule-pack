package demo;

import java.sql.Statement;
import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private JdbcTemplate jdbcTemplate;
    private EntityManager em;
    private Statement stmt;

    @GetMapping("/users")
    public List<Map<String, Object>> byName(@RequestParam String name) {
        // ruleid: java-spring-sqli-taint
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
    }

    @GetMapping("/users/{id}")
    public Object byId(@PathVariable("id") String id) throws Exception {
        // ruleid: java-spring-sqli-taint
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    }

    @GetMapping("/users/email")
    public Object byEmail(@RequestParam(name = "e") String email) {
        // ruleid: java-spring-sqli-taint
        return em.createQuery("FROM User u WHERE u.email = '" + email + "'").getResultList();
    }

    @GetMapping("/search")
    public Object search(@RequestParam String q) {
        String sql = String.format("SELECT * FROM items WHERE n = '%s'", q);
        // ruleid: java-spring-sqli-taint
        return jdbcTemplate.query(sql, (rs, i) -> rs.getString(1));
    }

    @GetMapping("/ok1")
    public Object ok1(@RequestParam String name) {
        // ok: java-spring-sqli-taint
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
    }

    @GetMapping("/ok2")
    public Object ok2(@RequestParam String email) {
        // ok: java-spring-sqli-taint
        return em.createQuery("FROM User u WHERE u.email = :e").setParameter("e", email).getResultList();
    }

    @GetMapping("/ok3")
    public Object ok3(@PathVariable String id) throws Exception {
        // ok: java-spring-sqli-taint
        return stmt.executeQuery("SELECT * FROM users WHERE id = " + Integer.parseInt(id));
    }

    private JdbcClient jdbcClient;

    @GetMapping("/jdbc-client")
    public Object viaJdbcClient(@RequestParam String name) {
        // ruleid: java-spring-sqli-taint
        return jdbcClient.sql("SELECT * FROM users WHERE name = '" + name + "'").query().listOfRows();
    }

    @GetMapping("/ok-jdbc-client")
    public Object okJdbcClient(@RequestParam String name) {
        // ok: java-spring-sqli-taint
        return jdbcClient.sql("SELECT * FROM users WHERE name = ?").param(name).query().listOfRows();
    }
}
