package org.springframework.jdbc.core.simple;
import java.util.*;
public interface JdbcClient {
    StatementSpec sql(String sql);
    interface StatementSpec {
        StatementSpec param(Object value);
        List<Map<String, Object>> listOfRows();
    }
}
