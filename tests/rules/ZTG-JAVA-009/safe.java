@Controller
class LoginController {
    @GetMapping("/done")
    String done(@RequestParam long id) {
        return "redirect:/orders/" + id;
    }
}
