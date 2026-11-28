package demo;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;

public class UserRepository {
    private final JdbcTemplate jdbcTemplate = new JdbcTemplate();

    public List<Map<String, Object>> findByName(String name) {
        return rawQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    private JdbcClient jdbcClient;

    public List<Map<String, Object>> findByEmail(String email) {
        return jdbcClient.sql("SELECT * FROM users WHERE email = '" + email + "'").listOfRows();
    }

    public List<Map<String, Object>> findByNameSafe(String name) {
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
    }

    // Project helper that runs raw SQL.
    public List<Map<String, Object>> rawQuery(String sql) {
        return jdbcTemplate.queryForList(sql);
    }
}
