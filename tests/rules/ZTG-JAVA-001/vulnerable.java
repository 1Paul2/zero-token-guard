@RestController
class UserController {
    @GetMapping("/users")
    List<User> find(@RequestParam String name) {
        return jdbc.query("SELECT * FROM users WHERE name = '" + name + "'", mapper);
    }
}
