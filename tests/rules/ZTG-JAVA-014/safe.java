@RestController
class CalcController {
    @GetMapping("/calc")
    Object calc(@RequestParam int a, @RequestParam int b) {
        return a + b;
    }
}
