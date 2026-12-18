@RestController
class FileController {
    @GetMapping("/files")
    byte[] read(@RequestParam String name) throws IOException {
        return Files.readAllBytes(Paths.get("/srv/files/" + name));
    }
}
