@RestController
class PreviewController {
    @GetMapping("/preview")
    String preview(@RequestParam String id) {
        return restTemplate.getForObject("https://api.example.com/items/" + id, String.class);
    }
}
