@RestController
class UserController(val jdbc: JdbcTemplate) {
    @GetMapping("/users")
    fun find(@RequestParam name: String): List<User> =
        jdbc.query("SELECT * FROM users WHERE name = ?", mapper, name)
}
