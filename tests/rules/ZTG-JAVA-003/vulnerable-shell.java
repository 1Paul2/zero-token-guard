@RestController
class PingController {
    @GetMapping("/ping")
    String ping(@RequestParam String host) throws IOException {
        new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
        return "sent";
    }
}
