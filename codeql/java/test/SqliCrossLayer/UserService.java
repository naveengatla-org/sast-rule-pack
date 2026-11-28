package demo;

import java.util.List;
import java.util.Map;

public class UserService {
    private final UserRepository repo = new UserRepository();

    public List<Map<String, Object>> find(String name) {
        return repo.findByName(name);
    }

    public List<Map<String, Object>> findEmail(String email) {
        return repo.findByEmail(email);
    }

    public List<Map<String, Object>> findSafe(String name) {
        return repo.findByNameSafe(name);
    }
}
