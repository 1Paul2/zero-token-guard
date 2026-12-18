@Controller
class LoginController {
    @GetMapping("/done")
    String done(@RequestParam String next) {
        return "redirect:" + next;
    }
}
