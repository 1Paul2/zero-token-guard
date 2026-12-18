@RestController
class CalcController {
    @GetMapping("/calc")
    Object calc(@RequestParam String expression) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(expression).getValue();
    }
}
