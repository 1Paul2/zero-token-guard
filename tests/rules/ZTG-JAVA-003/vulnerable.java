@RestController
class PingController {
    @GetMapping("/ping")
    String ping(@RequestParam String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "sent";
    }
}
