@RestController
class FileController {
    @GetMapping("/files")
    byte[] read(@RequestParam long id) throws IOException {
        return Files.readAllBytes(Paths.get("/srv/files/" + id + ".txt"));
    }
}
