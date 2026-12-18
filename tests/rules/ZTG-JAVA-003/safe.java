@RestController
class PingController {
    @GetMapping("/ping")
    String ping(@RequestParam String host) throws IOException {
        new ProcessBuilder("ping", "-c", "1", host).start();
        return "sent";
    }
}
